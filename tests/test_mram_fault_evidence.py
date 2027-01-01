#!/usr/bin/env python3
"""Focused tests for generic MRAM fault evidence and report precedence."""

from __future__ import annotations

import ast
import hashlib
import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNTIME = SCRIPTS / "run_runtime_fault_sweep.py"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import summarize_runtime_sweep  # noqa: E402
from recovery_state import _corrupt_torn_bytes, completed_writes_before_cut  # noqa: E402


def _runtime_functions(*names: str, globals_dict=None):
    names = set(names)
    if names & {'_validated_erase_trace', 'run_trace_replay_fault_native'}:
        names.add('effective_page_size')
    names = set(names)
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in set(names)
    ]
    module = ast.Module(body=selected, type_ignores=[])
    namespace = dict(globals_dict or {})
    namespace.setdefault('postmortem_layout', {})
    exec(compile(module, str(RUNTIME), "exec"), namespace, namespace)
    from test_runtime_fault_sweep_loader import bind_runtime_geometry
    return bind_runtime_geometry(namespace)


def _hex(byte: int, width: int = 16) -> str:
    return "{:02x}".format(byte) * width


def test_exact_trace_parser_preserves_sixteen_byte_programs() -> None:
    ns = _runtime_functions(
        "_decode_exact_program_bytes",
        "_program_bytes_hex",
        "parse_mram_program_trace",
        globals_dict={"fmt_u32": lambda value: "0x{:08X}".format(value)},
    )
    trace = "1:32:16:{}:{}:{}:1\n".format(
        _hex(0x44), _hex(0x11), _hex(0x44, 8) + _hex(0xFF, 8)
    )

    events = ns["parse_mram_program_trace"](trace, 128, 0x10000000)

    assert events == [
        {
            "write_index": 1,
            "program_address": "0x10000020",
            "offset": 32,
            "program_width": 16,
            "intended_bytes": _hex(0x44),
            "pre_program_bytes": _hex(0x11),
            "post_program_bytes": _hex(0x44, 8) + _hex(0xFF, 8),
            "faulted": True,
        }
    ]


def test_exact_trace_parser_rejects_ambiguous_width() -> None:
    ns = _runtime_functions(
        "_decode_exact_program_bytes",
        "_program_bytes_hex",
        "parse_mram_program_trace",
        globals_dict={"fmt_u32": lambda value: "0x{:08X}".format(value)},
    )
    malformed = "1:0:16:{}:{}:{}:1\n".format(
        _hex(0x22, 8), _hex(0x00), _hex(0x22)
    )

    try:
        ns["parse_mram_program_trace"](malformed, 64, 0x1000)
    except ValueError as exc:
        assert "expected 32" in str(exc)
    else:
        raise AssertionError("ambiguous program width was accepted")


def test_mram_contract_validates_address_width_snapshot_and_trace() -> None:
    intended = bytes([0x22] * 16)
    pre = bytes([0x00] * 16)
    post = bytes([0x22] * 8 + [0x00] * 8)
    snapshot = post + bytes(48)
    trace = "1:0:16:{}:{}:{}:1\n".format(
        intended.hex(), pre.hex(), post.hex()
    )
    data = SimpleNamespace(
        FaultEvidenceExact=True,
        LastFaultWriteIndex=1,
        LastFaultProgramAddress=0x10000000,
        LastFaultOffset=0,
        LastFaultProgramWidth=16,
        LastFaultIntendedBytes=intended,
        LastFaultPreProgramBytes=pre,
        LastFaultPostFaultBytes=post,
        FaultMemorySnapshot=snapshot,
        ProgramTraceCount=1,
        ProgramTraceToString=lambda: trace,
        Size=64,
    )
    backend = {"data": data, "bus_base": 0x10000000}
    ns = _runtime_functions(
        "_decode_exact_program_bytes",
        "_program_bytes_hex",
        "parse_mram_program_trace",
        "collect_mram_fault_evidence",
        globals_dict={
            "backend": backend,
            "fmt_u32": lambda value: "0x{:08X}".format(value),
            "to_py_bytes": lambda value: bytearray(value) if value is not None else None,
        },
    )

    evidence, observed_snapshot, raw_snapshot = ns[
        "collect_mram_fault_evidence"
    ](0, 1)

    assert evidence["exact"] is True
    assert evidence["program_address"] == "0x10000000"
    assert evidence["program_width"] == 16
    assert evidence["post_fault_bytes"] == post.hex()
    assert evidence["write_trace_count"] == 1
    assert "write_trace" not in evidence
    assert observed_snapshot == bytearray(snapshot)
    assert raw_snapshot == snapshot

    # Explicit opt-in embeds the full prefix when requested.
    ns["embed_mram_evidence_write_trace"] = True
    ns["_embed_mram_evidence_write_trace"] = lambda: True
    opt_evidence, _, _ = ns["collect_mram_fault_evidence"](0, 1)
    assert len(opt_evidence["write_trace"]) == 1
    assert opt_evidence["write_trace_count"] == 1


def test_mram_contract_fails_closed_without_trustworthy_width() -> None:
    data = SimpleNamespace(
        FaultEvidenceExact=False,
        LastFaultWriteIndex=1,
        LastFaultProgramAddress=0x1000,
        LastFaultOffset=0,
        LastFaultProgramWidth=0,
        LastFaultIntendedBytes=b"",
        LastFaultPreProgramBytes=b"",
        LastFaultPostFaultBytes=b"",
        FaultMemorySnapshot=bytes(16),
        ProgramTraceCount=0,
        ProgramTraceToString=lambda: "",
        Size=16,
    )
    ns = _runtime_functions(
        "_decode_exact_program_bytes",
        "_program_bytes_hex",
        "parse_mram_program_trace",
        "collect_mram_fault_evidence",
        globals_dict={
            "backend": {"data": data, "bus_base": 0x1000},
            "fmt_u32": lambda value: "0x{:08X}".format(value),
            "to_py_bytes": lambda value: bytearray(value) if value is not None else None,
        },
    )

    evidence, snapshot, raw_snapshot = ns["collect_mram_fault_evidence"](0, 1)

    assert evidence["exact"] is False
    assert "inexact" in evidence["capability_error"]
    assert snapshot is None
    assert raw_snapshot is None


def test_snapshot_reports_digest_closest_image_and_compact_ranges(tmp_path: Path) -> None:
    exec_image = tmp_path / "exec.bin"
    staging_image = tmp_path / "staging.bin"
    exec_image.write_bytes(bytes([0x11] * 16))
    staging_image.write_bytes(bytes([0x22] * 16))
    actual = bytearray([0x22] * 16)
    actual[8] = 0x00
    snapshot = actual + bytearray(16)
    ns = _runtime_functions(
        "_program_bytes_hex",
        "_compact_differing_byte_ranges",
        "analyze_fault_snapshot",
        globals_dict={
            "flash_geometry": lambda: (0x10000000, 32),
            "slot_ranges": {
                "exec": (0x10000000, 0x10000010),
                "staging": (0x10000010, 0x10000020),
            },
            "success_image_hash_slot": "exec",
            "image_exec_path": str(exec_image),
            "image_staging_path": str(staging_image),
            "image_tertiary_path": "",
            "image_recovery_path": "",
            "backend": {"data": SimpleNamespace(EraseFill=0)},
            "fmt_u32": lambda value: "0x{:08X}".format(value),
            "os": __import__("os"),
        },
    )

    analysis = ns["analyze_fault_snapshot"](snapshot, boot_slot="exec")

    assert analysis["sha256"] == hashlib.sha256(snapshot).hexdigest()
    closest = analysis["closest_declared_image"]
    assert closest["name"] == "staging"
    assert closest["exact"] is False
    assert closest["differing_bytes"] == 1
    assert closest["differing_ranges"][0]["offset"] == 8
    assert closest["differing_ranges"][0]["actual_hex"] == "00"
    assert closest["differing_ranges"][0]["expected_hex"] == "22"


def test_execution_failures_precede_content_identity_failures() -> None:
    ns = _runtime_functions("recovery_failure_outcome")

    assert ns["recovery_failure_outcome"](
        {"hardfault_observed": True, "stop_reason": "vtor_captured"}, True, True
    ) == "hard_fault"
    assert ns["recovery_failure_outcome"](
        {"hardfault_observed": False, "stop_reason": "no_progress_stall"}, True, True
    ) == "no_boot"
    assert ns["recovery_failure_outcome"](
        {"hardfault_observed": False, "stop_reason": "wall_timeout(10s)"}, True, True
    ) == "timeout"


def test_summary_retains_concise_evidence_and_snapshot_identity() -> None:
    snapshot = {
        "sha256": "ab" * 32,
        "closest_declared_image": {
            "name": "candidate",
            "differing_bytes": 2,
            "differing_ranges": [{"offset": 4, "size": 2}],
        },
    }
    result = {
        "is_control": False,
        "fault_type": "w",
        "fault_at": 3,
        "fault_requested": 3,
        "fault_address": "0x10000030",
        "fault_injected": True,
        "boot_outcome": "hard_fault",
        "boot_slot": "exec",
        "fault_class": "unrecoverable",
        "mram_fault_evidence": {"exact": True, "program_width": 16},
        "fault_snapshot": snapshot,
        "signals": {"content_mismatch": True},
    }

    summary = summarize_runtime_sweep([result], expected_control_points=0)

    assert summary["exact_mram_evidence_points"] == 1
    assert summary["incomplete_mram_evidence_points"] == 0
    assert summary["fault_evidence"] == [
        {
            "fault_at": 3,
            "point_id": "w[3]",
            "operation_kind": "program",
            "fault_address": "0x10000030",
            "boot_outcome": "hard_fault",
            "exact": True,
            "program_width": 16,
            "snapshot_sha256": "ab" * 32,
            "closest_declared_image": "candidate",
            "differing_bytes": 2,
            "differing_ranges": [{"offset": 4, "size": 2}],
        }
    ]


def test_recovery_infrastructure_error_keeps_cut_evidence_outside_judged_counts() -> None:
    result = {
        "is_control": False,
        "fault_type": "w",
        "fault_at": 4,
        "fault_requested": 4,
        "fault_address": "0x10000040",
        "fault_injected": True,
        "boot_outcome": "infra_error",
        "boot_slot": None,
        "fault_class": "infrastructure_error",
        "infrastructure_error": True,
        "error_kind": "runfor_exception",
        "error": "RunFor failed during recovery",
        "mram_fault_evidence": {"exact": True, "program_width": 16},
        "fault_snapshot": {"sha256": "cd" * 32},
        "signals": {},
    }

    summary = summarize_runtime_sweep(
        [result],
        expected_fault_points=1,
        expected_control_points=0,
        planned_fault_types=["w"],
    )

    assert summary["infrastructure_error_points"] == 1
    assert summary["total_fault_points"] == 0
    assert summary["issue_points"] == 0
    assert summary["point_counts"]["kinds"]["single_cut_program"][
        "infrastructure_error"
    ] == 1
    assert summary["fault_evidence"] == [
        {
            "fault_at": 4,
            "point_id": "w[4]",
            "operation_kind": "program",
            "fault_address": "0x10000040",
            "boot_outcome": "infra_error",
            "exact": True,
            "program_width": 16,
            "snapshot_sha256": "cd" * 32,
        }
    ]


def test_mapped_mram_tracker_preserves_counters_across_firmware_reset_when_enabled() -> None:
    interface_cs = (ROOT / "peripherals" / "ITardigradeFaultInjectable.cs").read_text(
        encoding="utf-8"
    )
    tracker_cs = (ROOT / "peripherals" / "MappedMRAMTracker.cs").read_text(
        encoding="utf-8"
    )

    # The interface stays unchanged so third-party implementers keep compiling;
    # the runner probes for the property instead.
    assert "PreserveCountersAcrossReset" not in interface_cs
    assert "MramTornWordMode" not in interface_cs
    assert "public bool PreserveCountersAcrossReset { get; set; }" in tracker_cs
    assert "if(trackingStopHit || FaultEverFired)" in tracker_cs
    assert "else if(PreserveCountersAcrossReset)" in tracker_cs
    assert "if(trackingStarted)\n                {\n                    trackingStartAddress = 0;\n                }" in tracker_cs
    assert "ResetCampaignObservability();" in tracker_cs


def test_mapped_mram_tracker_suppresses_stores_after_power_loss() -> None:
    tracker_cs = (ROOT / "peripherals" / "MappedMRAMTracker.cs").read_text(
        encoding="utf-8"
    )

    assert "FaultEverFired && WriteFaultMode == 0" in tracker_cs
    assert "EraseFaultFired || writePowerLossLatched" in tracker_cs




def _extract_csharp_switch_blocks(source: str, header: str) -> list[str]:
    blocks: list[str] = []
    search_from = 0
    while True:
        idx = source.find(header, search_from)
        if idx < 0:
            break
        brace_start = source.index("{", idx)
        depth = 0
        for pos in range(brace_start, len(source)):
            if source[pos] == "{":
                depth += 1
            elif source[pos] == "}":
                depth -= 1
                if depth == 0:
                    blocks.append(source[brace_start + 1 : pos])
                    search_from = pos + 1
                    break
        else:
            raise AssertionError("unterminated switch block in C# source")
    return blocks


def _parse_csharp_switch_cases(switch_body: str) -> dict[str, str]:
    import re

    pattern = re.compile(r'(?:case\s+"([^"]+)"|(default))\s*:')
    matches = list(pattern.finditer(switch_body))
    assert matches, "no switch cases found"
    cases: dict[str, str] = {}
    for index, match in enumerate(matches):
        key = match.group(1) if match.group(1) is not None else "default"
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(switch_body)
        body = switch_body[start:end]
        assert "break;" in body, f"switch case {key!r} missing break"
        cases[key] = body.split("break;", 1)[0]
    return cases


def _translate_csharp_case_to_python(case_body: str) -> str:
    import re

    cleaned_lines: list[str] = []
    for raw_line in case_body.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if line:
            cleaned_lines.append(line)
    text = " ".join(cleaned_lines)

    def _clean_expr(expr: str) -> str:
        expr = expr.strip()
        expr = re.sub(r"\b(\d+)L\b", r"\1", expr)
        expr = re.sub(r"\(int\)\s*", "", expr)
        expr = re.sub(r"\(long\)\s*", "", expr)
        expr = expr.replace("data.Length", "len(data)")
        expr = expr.replace("&&", "and")
        expr = expr.replace("/", "//")
        return expr

    py_lines: list[str] = []
    pos = 0
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        for_match = re.match(
            r"for\(\s*var\s+(\w+)\s*=\s*([^;]+);\s*\1\s*<\s*([^;]+);\s*\1\+\+\s*\)\s*\{",
            text[pos:],
        )
        if for_match:
            var_name = for_match.group(1)
            start_expr = _clean_expr(for_match.group(2))
            end_expr = _clean_expr(for_match.group(3))
            brace_open = pos + for_match.end() - 1
            depth = 0
            for scan in range(brace_open, len(text)):
                if text[scan] == "{":
                    depth += 1
                elif text[scan] == "}":
                    depth -= 1
                    if depth == 0:
                        inner = text[brace_open + 1 : scan]
                        pos = scan + 1
                        break
            else:
                raise AssertionError("unterminated for loop in C# case")
            py_lines.append(f"for {var_name} in range(int({start_expr}), int({end_expr})):")
            inner_py = _translate_csharp_case_to_python(inner)
            for inner_line in inner_py.splitlines():
                py_lines.append("    " + inner_line)
            continue

        if_match = re.match(r"if\(([^)]+)\)\s*\{", text[pos:])
        if if_match:
            cond_expr = _clean_expr(if_match.group(1))
            brace_open = pos + if_match.end() - 1
            depth = 0
            for scan in range(brace_open, len(text)):
                if text[scan] == "{":
                    depth += 1
                elif text[scan] == "}":
                    depth -= 1
                    if depth == 0:
                        inner = text[brace_open + 1 : scan]
                        pos = scan + 1
                        break
            else:
                raise AssertionError("unterminated if block in C# case")
            py_lines.append(f"if {cond_expr}:")
            inner_py = _translate_csharp_case_to_python(inner)
            for inner_line in inner_py.splitlines():
                py_lines.append("    " + inner_line)
            continue

        semi = text.find(";", pos)
        assert semi >= 0, f"unterminated C# statement in {text[pos:]!r}"
        stmt = text[pos:semi].strip()
        pos = semi + 1
        if not stmt:
            continue
        if stmt.startswith("var "):
            stmt = stmt[4:].strip()
        if "=" in stmt:
            lhs, rhs = stmt.split("=", 1)
            py_lines.append(f"{_clean_expr(lhs)} = {_clean_expr(rhs)}")
        else:
            py_lines.append(_clean_expr(stmt))

    return "\n".join(py_lines) if py_lines else "pass"


def _run_mapped_mram_tracker_case(
    cases: dict[str, str],
    mode: str,
    pre_program: bytes,
    intended: bytes,
    erase_fill: int,
    *,
    write_index: int = 1,
    unit_offset: int = 0,
    seed: int = 0,
) -> tuple[bytes, list[int]]:
    code = _translate_csharp_case_to_python(cases.get(mode, cases["default"]))
    marked: list[int] = []

    def _apply_corrupted(buf: bytearray, wi: int, off: int, seed_val: int) -> None:
        buf[:] = _corrupt_torn_bytes(bytes(buf), wi, off, seed_val)

    ns = {
        "ProgramUnitSize": len(intended),
        "preProgram": bytearray(pre_program),
        "intended": bytearray(intended),
        "result": bytearray(intended),
        "EraseFill": erase_fill,
        "CloneBytes": lambda b: bytearray(b),
        "unitOffset": unit_offset,
        "TotalWordWrites": write_index,
        "MarkWordUncorrectableInternal": lambda off: marked.append(int(off)),
        "EffectiveMramTornWordSeed": lambda: seed,
        "MramFaults": SimpleNamespace(ApplyCorruptedTornWord=_apply_corrupted),
    }
    exec(code, ns, ns)
    return bytes(ns["result"]), marked


def _run_nvmemory_case(
    cases: dict[str, str],
    mode: str,
    previous_word: bytes,
    new_word: bytes,
    erase_fill: int,
    *,
    enforce_word_semantics: bool,
    write_index: int = 1,
    word_start: int = 0,
    seed: int = 0,
) -> tuple[bytes, list[int]]:
    code = _translate_csharp_case_to_python(cases.get(mode, cases["default"]))
    initial_storage = (
        bytearray([erase_fill] * len(new_word))
        if enforce_word_semantics
        else bytearray(new_word)
    )
    marked: list[int] = []

    def _program_word(ws: int, merged: bytearray) -> None:
        initial_storage[ws : ws + len(merged)] = merged

    def _apply_corrupted_at(ws: int, intended_buf: bytearray, wi: int) -> None:
        initial_storage[ws : ws + len(intended_buf)] = _corrupt_torn_bytes(
            bytes(intended_buf), wi, ws, seed
        )

    ns = {
        "WordSize": len(new_word),
        "wordStart": word_start,
        "offset": word_start,
        "data": bytearray(new_word),
        "previousWord": bytearray(previous_word),
        "intendedWord": bytearray(new_word),
        "mergedWord": bytearray(new_word),
        "currentWriteIndex": write_index,
        "storage": initial_storage,
        "EraseFill": erase_fill,
        "ProgramWord": _program_word,
        "MarkWordUncorrectableInternal": lambda off: marked.append(int(off)),
        "ClearUncorrectableWordInternal": lambda off: marked.remove(int(off))
        if int(off) in marked
        else None,
        "ApplyCorruptedWordAt": _apply_corrupted_at,
        "lastFaultMarkedUncorrectable": False,
        "true": True,
        "false": False,
    }
    exec(code, ns, ns)
    return bytes(ns["storage"]), marked


def test_mram_torn_word_modes_across_trace_replay_and_csharp_peripherals() -> None:
    modes = (
        "half",
        "half_retain",
        "untouched",
        "erased",
        "programmed",
        "uncorrectable",
        "corrupted",
    )
    pre_program = bytes.fromhex("10111213141516172021222324252627")
    intended = bytes.fromhex("a0a1a2a3a4a5a6a7b0b1b2b3b4b5b6b7")
    assert pre_program[8:] != intended[8:]
    test_seed = 0x12345678

    # 1. Verify trace replay across all seven modes with distinct old and new upper halves.
    replay_ns = _runtime_functions("_trace_replay_mram_torn_value")
    replay_fn = replay_ns["_trace_replay_mram_torn_value"]
    prev_u128 = int.from_bytes(pre_program, "little")
    new_u128 = int.from_bytes(intended, "little")
    expected_half_retain_u128 = int.from_bytes(
        intended[:8] + pre_program[8:], "little"
    )
    assert replay_fn(new_u128, 16, 0xFF, "half", prev_u128) == int.from_bytes(
        intended[:8] + b"\xFF" * 8, "little"
    )
    assert (
        replay_fn(new_u128, 16, 0xFF, "half_retain", prev_u128)
        == expected_half_retain_u128
    )
    assert (
        replay_fn(new_u128, 16, 0x00, "half_retain", prev_u128)
        == expected_half_retain_u128
    )
    assert replay_fn(new_u128, 16, 0xFF, "untouched", prev_u128) == prev_u128
    assert replay_fn(new_u128, 16, 0xFF, "uncorrectable", prev_u128) == prev_u128
    assert replay_fn(new_u128, 16, 0xFF, "erased", prev_u128) == int.from_bytes(
        b"\xFF" * 16, "little"
    )
    assert replay_fn(new_u128, 16, 0xFF, "programmed", prev_u128) == new_u128
    corrupted_u128 = replay_fn(
        new_u128, 16, 0xFF, "corrupted", prev_u128,
        seed=test_seed, write_index=1, offset=0
    )
    assert 3 <= bin(corrupted_u128 ^ new_u128).count("1") <= 5
    assert corrupted_u128 == int.from_bytes(
        _corrupt_torn_bytes(new_u128.to_bytes(16, "little"), 1, 0, test_seed),
        "little",
    )

    # 2. Verify MappedMRAMTracker.cs and NVMemoryController.cs word images for all modes.
    tracker_cs = (ROOT / "peripherals" / "MappedMRAMTracker.cs").read_text(
        encoding="utf-8"
    )
    nvm_cs = (ROOT / "peripherals" / "NVMemoryController.cs").read_text(
        encoding="utf-8"
    )
    for cs_text in (tracker_cs, nvm_cs):
        assert (
            'if(normalized != "half" && normalized != "half_retain"\n'
            '                   && normalized != "untouched" && normalized != "erased"\n'
            '                   && normalized != "programmed" && normalized != "uncorrectable"\n'
            '                   && normalized != "corrupted")'
        ) in cs_text
        assert (
            '"MramTornWordMode must be half, half_retain, untouched, erased, programmed, uncorrectable, or corrupted"'
            in cs_text
        )

    tracker_switches = _extract_csharp_switch_blocks(
        tracker_cs, "switch(mramTornWordMode)"
    )
    assert len(tracker_switches) == 1
    tracker_cases = _parse_csharp_switch_cases(tracker_switches[0])

    nvm_switches = _extract_csharp_switch_blocks(nvm_cs, "switch(mramTornWordMode)")
    assert len(nvm_switches) == 2
    nvm_fast_cases = _parse_csharp_switch_cases(nvm_switches[0])
    nvm_word_cases = _parse_csharp_switch_cases(nvm_switches[1])

    expected_corrupted = _corrupt_torn_bytes(intended, 1, 0, test_seed)
    assert 3 <= sum(bin(a ^ b).count("1") for a, b in zip(intended, expected_corrupted)) <= 5

    for erase_fill in (0x00, 0xFF):
        expected_by_mode = {
            "half": intended[:8] + bytes([erase_fill] * 8),
            "half_retain": intended[:8] + pre_program[8:],
            "untouched": pre_program,
            "erased": bytes([erase_fill] * 16),
            "programmed": intended,
            "uncorrectable": pre_program,
            "corrupted": expected_corrupted,
        }
        for mode in modes:
            expected_word = expected_by_mode[mode]
            expected_marked = [0] if mode == "uncorrectable" else []
            t_word, t_marked = _run_mapped_mram_tracker_case(
                tracker_cases, mode, pre_program, intended, erase_fill, seed=test_seed
            )
            assert t_word == expected_word
            assert t_marked == expected_marked

            nf_word, nf_marked = _run_nvmemory_case(
                nvm_fast_cases,
                mode,
                pre_program,
                intended,
                erase_fill,
                enforce_word_semantics=False,
                seed=test_seed,
            )
            assert nf_word == expected_word
            assert nf_marked == expected_marked

            nw_word, nw_marked = _run_nvmemory_case(
                nvm_word_cases,
                mode,
                pre_program,
                intended,
                erase_fill,
                enforce_word_semantics=True,
                seed=test_seed,
            )
            assert nw_word == expected_word
            assert nw_marked == expected_marked

    # 3. Verify every C# peripheral that exposes MramTornWordMode forwards or stores it.
    forwarding_peripherals = {
        "GenericNvmController.cs": "Nvm.MramTornWordMode = value;",
        "NVMemoryController.cs": "Nvm.MramTornWordMode = value;",
        "An521NvmInterceptor.cs": "tracker.MramTornWordMode = value;",
        "NRF52NVMC.cs": "tracker.MramTornWordMode = value;",
        "STM32F1FlashController.cs": "tracker.MramTornWordMode = value;",
        "STM32F4FastFlash.cs": "tracker.MramTornWordMode = value;",
        "STM32F4FlashController.cs": "tracker.MramTornWordMode = value;",
        "STM32H7FastFlash.cs": "tracker.MramTornWordMode = value;",
        "STM32H7FlashController.cs": "tracker.MramTornWordMode = value;",
        "STM32L4FlashController.cs": "tracker.MramTornWordMode = value;",
    }
    for filename, expected_forwarding in forwarding_peripherals.items():
        cs_source = (ROOT / "peripherals" / filename).read_text(encoding="utf-8")
        assert "public string MramTornWordMode" in cs_source
        assert expected_forwarding in cs_source

    # 4. Verify collect_mram_fault_evidence preserves the half_retain post-fault word
    #    and records word_marked_uncorrectable when set by the backend.
    post_half_retain = intended[:8] + pre_program[8:]
    snapshot = post_half_retain + bytes(48)
    trace = "1:0:16:{}:{}:{}:1\n".format(
        intended.hex(), pre_program.hex(), post_half_retain.hex()
    )
    data = SimpleNamespace(
        FaultEvidenceExact=True,
        LastFaultWriteIndex=1,
        LastFaultProgramAddress=0x10000000,
        LastFaultOffset=0,
        LastFaultProgramWidth=16,
        LastFaultIntendedBytes=intended,
        LastFaultPreProgramBytes=pre_program,
        LastFaultPostFaultBytes=post_half_retain,
        LastFaultMarkedUncorrectable=True,
        FaultMemorySnapshot=snapshot,
        ProgramTraceCount=1,
        ProgramTraceToString=lambda: trace,
        Size=64,
    )
    ns = _runtime_functions(
        "_decode_exact_program_bytes",
        "_program_bytes_hex",
        "parse_mram_program_trace",
        "collect_mram_fault_evidence",
        globals_dict={
            "backend": {"data": data, "bus_base": 0x10000000},
            "fmt_u32": lambda value: "0x{:08X}".format(value),
            "to_py_bytes": lambda value: (
                bytearray(value) if value is not None else None
            ),
        },
    )
    evidence, observed_snapshot, _ = ns["collect_mram_fault_evidence"](0, 1)
    assert evidence["exact"] is True
    assert evidence["pre_program_bytes"] == pre_program.hex()
    assert evidence["intended_bytes"] == intended.hex()
    assert evidence["post_fault_bytes"] == post_half_retain.hex()
    assert evidence["word_marked_uncorrectable"] is True
    assert evidence["uncorrectable_word_address"] == "0x10000000"
    assert bytes(observed_snapshot[:16]) == post_half_retain


def test_live_power_loss_refuses_a_torn_word_mode_the_mram_peripheral_ignores() -> None:
    source = (ROOT / "scripts" / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    import ast

    tree = ast.parse(source)
    wanted = {"_apply_mram_torn_word_mode", "_require_mram_torn_word_support"}
    funcs = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in wanted]
    assert {f.name for f in funcs} == wanted

    class Bare:
        pass

    class Capable:
        MramTornWordMode = "half"

    class UncorrectableCapable(Capable):
        UncorrectableReadCount = 0

        def MarkWordUncorrectable(self, _offset):
            pass

        def ClearUncorrectableWords(self):
            pass

        def ClearUncorrectableReadLog(self):
            pass

        def UncorrectableWordsToString(self):
            return ""

        def UncorrectableReadsToString(self):
            return ""

    def run(mode, data):
        ns = {
            "backend": {"kind": "mram", "data": data, "backend_sysbus_name": "mram"},
            "mram_torn_word": mode,
        }
        exec(compile(ast.Module(body=funcs, type_ignores=[]), "rr", "exec"), ns)
        ns["_require_mram_torn_word_support"]()
        return data

    run("half", Bare())
    for mode in ("half_retain", "untouched", "erased", "programmed", "corrupted"):
        assert run(mode, Capable()).MramTornWordMode == mode
        try:
            run(mode, Bare())
        except Exception as exc:
            assert "MramTornWordMode" in str(exc)
        else:
            raise AssertionError(
                "a non-default mode on a peripheral without the property must fail"
            )

    # uncorrectable additionally requires uncorrectable-word tracking methods.
    assert run("uncorrectable", UncorrectableCapable()).MramTornWordMode == "uncorrectable"
    try:
        run("uncorrectable", Capable())
    except Exception as exc:
        assert "uncorrectable" in str(exc)
    else:
        raise AssertionError(
            "uncorrectable mode must fail when peripheral lacks uncorrectable tracking"
        )


def test_cut_ecc_capture_keeps_an_empty_frozen_table_and_reads_live_marks_for_other_faults():
    model = SimpleNamespace(
        FaultEverFired=True, WriteFaultMode=0,
        MarkWordUncorrectable=lambda offset: None,
        FaultUncorrectableWordsToString=lambda: "",
        UncorrectableWordsToString=lambda: "0:0x10100000",
    )
    ns = _runtime_functions(
        "_mram_uncorrectable_target", "_parse_uncorrectable_words_table",
        "_snapshot_mram_fault_uncorrectable_entries", "fault_requires_immediate_stop",
        "_capture_fault_flash", "_snapshot_current_flash",
        globals_dict={
            "backend": {"kind": "mram", "data": model, "bus_base": 0x10100000},
            "was_controller_fault_injected": lambda: False,
            "fmt_u32": lambda value: "0x{:08X}".format(value),
        },
    )
    capture = ns["_snapshot_mram_fault_uncorrectable_entries"]
    assert capture() == []
    model.FaultEverFired = False
    assert [entry["offset"] for entry in capture()] == [0]
    ns["was_controller_fault_injected"] = lambda: True
    assert [entry["offset"] for entry in capture()] == [0]
    model.FaultEverFired = True
    model.WriteFaultMode = 1
    assert [entry["offset"] for entry in capture()] == [0]
    model.WriteFaultMode = 0
    model.FaultMemorySnapshot = bytes(64)
    del model.FaultUncorrectableWordsToString
    image, error = ns["_capture_fault_flash"](0, "w", "single", True)
    assert image is None
    assert error["error_kind"] == "missing_power_cut_snapshot"
    assert "FaultUncorrectableWordsToString" in error["error"]


def test_uncorrectable_read_observation_and_sweep_summary_distinguish_handled_vs_faulted() -> None:
    def _make_obs(boot_outcome, exec_ev, p2_status, remaining_text):
        data = SimpleNamespace(
            UncorrectableReadCount=1,
            LastUncorrectableReadWordAddress=0x10100200,
            MarkWordUncorrectable=lambda _o: None,
            UncorrectableReadsToString=lambda: "1:512:0x10100200:0x10100200:4:0x10000090\n",
            UncorrectableWordsToString=lambda: remaining_text,
        )
        ns = _runtime_functions(
            "_mram_uncorrectable_target",
            "_parse_uncorrectable_words_table",
            "_parse_uncorrectable_reads_table",
            "_snapshot_mram_uncorrectable_addresses",
            "collect_uncorrectable_read_observation",
            globals_dict={
                "backend": {"data": data, "bus_base": 0x10100000},
                "fmt_u32": lambda value: "0x{:08X}".format(value),
            },
        )
        return ns["collect_uncorrectable_read_observation"](
            boot_outcome,
            execution_evidence=exec_ev,
            p2_status=p2_status,
            marked_at_fault=["0x10100200"],
        )

    handled_obs = _make_obs(
        "success", {"hardfault_observed": False, "ipsr": 0}, {"reason": "vtor_captured"}, ""
    )
    assert handled_obs["read_observed"] is True
    assert handled_obs["word_address"] == "0x10100200"
    assert handled_obs["outcome"] == "recovered"
    assert handled_obs["handled"] is True
    assert handled_obs["cleared_by_recovery"] is True

    faulted_obs = _make_obs(
        "hard_fault",
        {"hardfault_observed": True, "fault_exception_active": True, "ipsr": 3},
        {"reason": "no_boot_stall(0.10s_emulated)"},
        "512:0x10100200\n",
    )
    assert faulted_obs["outcome"] == "faulted"
    assert faulted_obs["handled"] is False
    assert faulted_obs["cleared_by_recovery"] is False

    stalled_obs = _make_obs(
        "no_boot",
        {"hardfault_observed": False, "fault_exception_active": False, "ipsr": 0},
        {"reason": "no_boot_stall(0.10s_emulated)"},
        "512:0x10100200\n",
    )
    assert stalled_obs["outcome"] == "stalled"
    assert stalled_obs["handled"] is False

    summary = summarize_runtime_sweep(
        [
            {
                "is_control": False,
                "fault_at": 0,
                "fault_requested": 0,
                "fault_address": "0x10100200",
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_class": "recoverable",
                "mram_fault_evidence": {
                    "exact": True,
                    "program_width": 8,
                    "word_marked_uncorrectable": True,
                    "uncorrectable_word_address": "0x10100200",
                },
                "signals": {
                    "uncorrectable_words_at_fault": ["0x10100200"],
                    "uncorrectable_read": handled_obs,
                },
            },
            {
                "is_control": False,
                "fault_at": 1,
                "fault_requested": 1,
                "fault_address": "0x10100208",
                "fault_injected": True,
                "boot_outcome": "hard_fault",
                "boot_slot": None,
                "fault_class": "unrecoverable",
                "mram_fault_evidence": {
                    "exact": True,
                    "program_width": 8,
                    "word_marked_uncorrectable": True,
                    "uncorrectable_word_address": "0x10100208",
                },
                "signals": {
                    "uncorrectable_words_at_fault": ["0x10100208"],
                    "uncorrectable_read": faulted_obs,
                },
            },
            {
                "is_control": False,
                "fault_at": 2,
                "fault_requested": 2,
                "fault_address": "0x10100210",
                "fault_injected": True,
                "boot_outcome": "no_boot",
                "boot_slot": None,
                "fault_class": "unrecoverable",
                "signals": {
                    "uncorrectable_words_at_fault": ["0x10100210"],
                    "uncorrectable_read": stalled_obs,
                },
            },
        ],
        expected_control_points=0,
    )
    uncorr_summary = summary["mram_uncorrectable_reads"]
    assert uncorr_summary["marked_points"] == 3
    assert uncorr_summary["read_points"] == 3
    assert uncorr_summary["handled_points"] == 1
    assert uncorr_summary["faulted_points"] == 1
    assert uncorr_summary["stalled_points"] == 1
    assert len(uncorr_summary["observations"]) == 3


def test_uncorrectable_followup_boot_cycle_records_read_observation() -> None:
    """Follow-up cycles in uncorrectable mode must not crash when marked words survive cycle 0."""
    bus_base = 0x10100000
    marked_offset = 0x200
    marked_addr = "0x{:08X}".format(bus_base + marked_offset)

    class FakeMram:
        Size = 0x1000

        def __init__(self) -> None:
            self.storage = bytearray(self.Size)
            self.marked_offsets = {marked_offset}
            self.reads = [
                (1, marked_offset, bus_base + marked_offset, bus_base + marked_offset, 4, 0x10000090)
            ]

        @property
        def UncorrectableReadCount(self) -> int:
            return len(self.reads)

        @property
        def LastUncorrectableReadWordAddress(self) -> int:
            return self.reads[-1][2] if self.reads else 0

        def ReadBytes(self, offset: int, size: int) -> bytes:
            return bytes(self.storage[offset : offset + size])

        def WriteBytes(self, offset: int, data: bytes, src_offset: int, count: int) -> None:
            self.storage[offset : offset + count] = data[src_offset : src_offset + count]
            self.marked_offsets.clear()

        def MarkWordUncorrectable(self, offset: int) -> None:
            self.marked_offsets.add(int(offset))

        def ClearUncorrectableWords(self) -> None:
            self.marked_offsets.clear()
            self.reads.clear()

        def ClearUncorrectableReadLog(self) -> None:
            self.reads.clear()

        def UncorrectableWordsToString(self) -> str:
            return "".join(
                "{}:0x{:08X}\n".format(off, bus_base + off)
                for off in sorted(self.marked_offsets)
            )

        def UncorrectableReadsToString(self) -> str:
            return "".join(
                "{}:{}:0x{:08X}:0x{:08X}:{}:0x{:08X}\n".format(*row)
                for row in self.reads
            )

    def _run_scenario(
        *,
        clear_on_cycle1: bool,
        cycle1_outcome: str,
        cycle1_exec_ev: dict,
        cycle1_reason: str,
    ):
        mram = FakeMram()
        followup_calls = []

        def _restore_flash_and_boot(saved_flash: bytes) -> None:
            mram.WriteBytes(0, saved_flash, 0, len(saved_flash))

        def _reset_nvmc_for_recovery() -> None:
            ns["_clear_mram_uncorrectable_read_log"]()

        def _run_until_done(_cpu_ref, **kwargs):
            # Cycle 0's read log must be cleared while the surviving marked word remains marked.
            assert mram.marked_offsets == {marked_offset}
            assert mram.UncorrectableReadCount == 0
            followup_calls.append(kwargs.get("label"))
            mram.reads.append(
                (
                    1,
                    marked_offset,
                    bus_base + marked_offset,
                    bus_base + marked_offset + 4,
                    4,
                    0x10000094,
                )
            )
            if clear_on_cycle1:
                mram.marked_offsets.clear()
            return {
                "reason": cycle1_reason,
                "emulated_s": 0.1,
                "elapsed_s": 0.05,
                "iters": 2,
            }

        ns = _runtime_functions(
            "_mram_uncorrectable_target",
            "_parse_uncorrectable_words_table",
            "_parse_uncorrectable_reads_table",
            "_snapshot_mram_uncorrectable_offsets",
            "_snapshot_mram_uncorrectable_addresses",
            "_restore_mram_uncorrectable_offsets",
            "_clear_mram_uncorrectable_read_log",
            "collect_uncorrectable_read_observation",
            "_attach_uncorrectable_read_signals",
            "build_cycle_record",
            "_boot_followup_cycle",
            "_continue_followup_boot_cycles",
            "run_followup_boot_cycles",
            globals_dict={
                "backend": {"kind": "mram", "data": mram, "bus_base": bus_base},
                "mram_torn_word": "uncorrectable",
                "boot_cycles": 2,
                "phase2_wall_timeout_s": 5.0,
                "phase2_time_slice": "0.05",
                "_hash_bypass_active": False,
                "apply_hash_bypass": lambda: None,
                "run_boot_cycle_hook": lambda _idx, _records: None,
                "restore_flash_and_boot": _restore_flash_and_boot,
                "reset_nvmc_for_recovery": _reset_nvmc_for_recovery,
                "arm_vtor_watchpoint": lambda: None,
                "disarm_vtor_watchpoint": lambda: None,
                "run_until_done": _run_until_done,
                "monitor": SimpleNamespace(
                    Machine={
                        "sysbus.cpu": SimpleNamespace(
                            GetRegisterUnsafe=lambda _reg: 0x10000060
                        )
                    }
                ),
                "bus": SimpleNamespace(ReadDoubleWord=lambda _addr: 0x10000000),
                "as_int": int,
                "fmt_u32": lambda value: "0x{:08X}".format(value),
                "evaluate_boot_outcome": lambda *_args, **_kwargs: (
                    cycle1_outcome,
                    "exec" if cycle1_outcome == "success" else None,
                    {"recovery_execution": dict(cycle1_exec_ev)},
                ),
                "collect_semantic_state": lambda _ctx: None,
                "analyze_boot_cycles": lambda records: {
                    "requested_cycles": 2,
                    "completed_cycles": len(records),
                },
                "_time": SimpleNamespace(time=lambda: 0.0),
            },
        )
        cycle_records, analysis, _ms = ns["run_followup_boot_cycles"](
            "hard_fault",
            None,
            {"uncorrectable_words_at_fault": [marked_addr]},
            initial_status={"reason": "no_boot_stall(0.10s_emulated)"},
            fault_injected=True,
            label="fp0_followup",
        )
        return cycle_records, analysis, followup_calls

    # 1. Surviving marked word read again on cycle 1 and still faulted/unhandled.
    records, analysis, labels = _run_scenario(
        clear_on_cycle1=False,
        cycle1_outcome="hard_fault",
        cycle1_exec_ev={
            "hardfault_observed": True,
            "fault_exception_active": True,
            "ipsr": 3,
        },
        cycle1_reason="no_boot_stall(0.10s_emulated)",
    )
    assert labels == ["fp0_followup_1"]
    assert analysis["completed_cycles"] == 2
    assert len(records) == 2
    c1 = records[1]
    assert c1["cycle"] == 1
    assert c1["boot_outcome"] == "hard_fault"
    c1_sig = c1["signals"]
    assert c1_sig["followup_cycle"] == 1
    assert c1_sig["mram_torn_word_mode"] == "uncorrectable"
    assert c1_sig["uncorrectable_words_at_fault"] == [marked_addr]
    assert c1_sig["uncorrectable_words_remaining"] == [marked_addr]
    obs = c1_sig["uncorrectable_read"]
    assert obs["read_observed"] is True
    assert obs["read_count"] == 1
    assert obs["word_address"] == marked_addr
    assert obs["word_addresses"] == [marked_addr]
    assert obs["reads"] == [
        {
            "word_address": marked_addr,
            "access_address": "0x{:08X}".format(bus_base + marked_offset + 4),
            "width": 4,
            "pc": "0x10000094",
        }
    ]
    assert obs["outcome"] == "faulted"
    assert obs["handled"] is False
    assert obs["cleared_by_recovery"] is False
    assert obs["remaining_marked_words"] == [marked_addr]
    assert obs["active_exception"] == 3

    # 2. Surviving marked word read on cycle 1 and cleared during recovery.
    rec_records, _rec_analysis, _rec_labels = _run_scenario(
        clear_on_cycle1=True,
        cycle1_outcome="success",
        cycle1_exec_ev={"hardfault_observed": False, "ipsr": 0},
        cycle1_reason="vtor_captured",
    )
    rec_sig = rec_records[1]["signals"]
    assert rec_sig["uncorrectable_words_at_fault"] == [marked_addr]
    assert rec_sig["uncorrectable_words_remaining"] == []
    rec_obs = rec_sig["uncorrectable_read"]
    assert rec_obs["read_observed"] is True
    assert rec_obs["outcome"] == "recovered"
    assert rec_obs["handled"] is True
    assert rec_obs["cleared_by_recovery"] is True
    assert rec_obs["remaining_marked_words"] == []

    # 3. Follow-up stop status is forwarded so stall reasons classify as stalled.
    stall_records, _stall_analysis, _stall_labels = _run_scenario(
        clear_on_cycle1=False,
        cycle1_outcome="wrong_slot",
        cycle1_exec_ev={"hardfault_observed": False, "ipsr": 0},
        cycle1_reason="no_progress_stall(0.10s_emulated)",
    )
    stall_obs = stall_records[1]["signals"]["uncorrectable_read"]
    assert stall_obs["read_observed"] is True
    assert stall_obs["outcome"] == "stalled"
    assert stall_obs["handled"] is False
    assert stall_obs["cleared_by_recovery"] is False


def test_attach_uncorrectable_read_signals_call_sites_match_signature() -> None:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    attach_def = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_attach_uncorrectable_read_signals"
    )
    allowed_kwargs = {arg.arg for arg in attach_def.args.args}
    attach_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_attach_uncorrectable_read_signals"
    ]
    assert len(attach_calls) == 9
    for call in attach_calls:
        kw_names = [kw.arg for kw in call.keywords if kw.arg is not None]
        assert set(kw_names) <= allowed_kwargs
        assert "marked_at_fault" in kw_names
        assert "marked_offsets" not in kw_names


def test_mram_fault_evidence_bounded_size_and_no_prefix_duplication() -> None:
    """Item 161 acceptance tests 1 & 2: 16 cuts over 10,000 word writes stay compact with no write_trace bloat."""
    import json
    from audit_report import summarize_runtime_sweep

    # Build 10,000 synthetic 8-byte program events.
    events = [
        {
            "write_index": i + 1,
            "offset": (i * 8) & 0x3FFFF,
            "width": 8,
            "value": 0x1122334455667788 ^ i,
            "pre_program_value": 0xFFFFFFFFFFFFFFFF,
            "completed_value": 0x1122334455667788 ^ i,
            "pc": "0x08001234",
            "call_context": "0x08001234@0x08001000@0x20001000@0x0@0x0@" + ("ab" * 64),
        }
        for i in range(10000)
    ]
    ns = _runtime_functions(
        "_embed_mram_evidence_write_trace",
        "_deferred_mram_replay_fault_evidence",
        globals_dict={
            "backend": {"kind": "mram", "bus_base": 0x10100000},
            "tracking_start_address_config": 0x08000100,
            "program_trace_file_path": "/tmp/fake_program_trace.csv",
            "load_mram_program_trace_data": lambda _p: events,
            "fmt_u32": lambda value: "0x{:08X}".format(int(value) & 0xFFFFFFFF),
            "os": __import__("os"),
        },
    )

    cut_indices = [int(round(i * 9999 / 15.0)) for i in range(16)]
    rows = []
    for idx in cut_indices:
        ev = ns["_deferred_mram_replay_fault_evidence"](
            selected_write_index=idx,
            observed_pre_program_value=0xFFFFFFFFFFFFFFFF,
            post_fault_value=0x0000000055667788 ^ idx,
            marked_uncorrectable=False,
        )
        assert ev["exact"] is True
        assert "write_trace" not in ev
        assert ev["write_trace_count"] == idx + 1
        for required_key in (
            "backend_write_index",
            "program_address",
            "offset",
            "program_width",
            "intended_bytes",
            "pre_program_bytes",
            "post_fault_bytes",
        ):
            assert required_key in ev
        rows.append({
            "fault_at": idx,
            "fault_requested": idx,
            "fault_type": "w",
            "fault_injected": True,
            "fault_address": ev["program_address"],
            "boot_outcome": "hardfault" if idx % 3 == 0 else "success",
            "fault_class": "unrecoverable" if idx % 3 == 0 else "benign",
            "mram_fault_evidence": ev,
            "signals": {},
        })

    from profile_loader import load_profile

    minimal_profile = load_profile(
        str(ROOT / "examples" / "phase2_mram_parity" / "profile_deferred_state_search_16_uncorrectable.yaml"),
        repo_root=ROOT,
    )
    summary = summarize_runtime_sweep(rows, total_writes=10000, profile=minimal_profile)
    first_cut_states = {
        "distinct_states": len(cut_indices),
        "representatives": [
            {"operation": "program", "operation_index": idx, "state_identity": f"st_{idx}"}
            for idx in cut_indices
        ],
    }
    report = {
        "runtime_sweep_results": rows,
        "summary": {"runtime_sweep": summary},
        "first_cut_states": first_cut_states,
    }
    serialized = json.dumps(report)
    assert len(serialized) < 5 * 1024 * 1024
    # In practice, 16 cuts without O(K*N) prefixes are well under 100 KB.
    assert len(serialized) < 100_000

    # Verify summary failures still report write_trace_events counts from write_trace_count.
    failure_rows = summary.get("failures") or []
    assert failure_rows
    for f_row in failure_rows:
        f_ev = f_row.get("mram_fault_evidence") or {}
        assert "write_trace" not in f_ev
        assert f_ev.get("write_trace_events") == int(f_row["fault_at"]) + 1

    def _contains_write_trace_list(obj) -> bool:
        if isinstance(obj, dict):
            if "write_trace" in obj and isinstance(obj["write_trace"], list):
                return True
            return any(_contains_write_trace_list(v) for v in obj.values())
        if isinstance(obj, list):
            return any(_contains_write_trace_list(v) for v in obj)
        return False

    assert not _contains_write_trace_list(report["summary"]["runtime_sweep"])
    assert not _contains_write_trace_list(report["first_cut_states"])
    assert not _contains_write_trace_list(report["runtime_sweep_results"])


def test_erase_fault_evidence_omits_erase_trace_by_default_and_honors_opt_in() -> None:
    """Item 178 AT1 & AT2: erase-cut evidence omits erase_trace by default, records erase_trace_count, and honors opt-in."""
    import json
    from types import SimpleNamespace
    from profile_loader import load_profile

    total_erases = 5000
    cut_indices = [int(round(1 + i * (total_erases - 1) / 11.0)) for i in range(12)]
    erase_lines = [
        f"{idx}:{(idx * 16) & 0x3FFF0}:{idx * 2}:16:0x08002200"
        for idx in range(1, total_erases + 1)
    ]
    ctx_lines = [
        f"{idx}:0x08002200@0x08002000@0x20001000@0x0@0x0@" + ("cd" * 32)
        for idx in range(1, total_erases + 1)
    ]
    pre_bytes = bytes([0xA5] * 16)
    intended_bytes = bytes([0xFF] * 16)
    post_bytes = bytes([0xFF] * 8 + [0xA5] * 8)
    snapshot = bytes([0xFF] * 0x40000)

    def _make_backend_for_cut(e_idx: int):
        off = (e_idx * 16) & 0x3FFF0
        prefix_trace = "\n".join(erase_lines[:e_idx])
        prefix_ctx = "\n".join(ctx_lines[:e_idx])
        data = SimpleNamespace(
            EraseFaultFired=True,
            EraseFaultEvidenceExact=True,
            LastFaultWriteIndex=0,
            LastFaultEraseIndex=e_idx,
            LastFaultProgramAddress=0x10100000 + off,
            LastFaultOffset=off,
            LastFaultEraseSize=16,
            LastFaultProgramWidth=16,
            LastFaultIntendedBytes=intended_bytes,
            LastFaultPreEraseBytes=pre_bytes,
            LastFaultPreProgramBytes=pre_bytes,
            LastFaultPostEraseBytes=post_bytes,
            LastFaultPostFaultBytes=post_bytes,
            LastFaultPC=0x08002200,
            LastFaultCallContext=None,
            LastFaultWordMarkedUncorrectable=False,
            FaultMemorySnapshot=snapshot,
            EraseTraceCount=e_idx,
            EraseTraceToString=lambda _t=prefix_trace: _t,
            EraseCallContextToString=lambda _c=prefix_ctx: _c,
            Size=len(snapshot),
        )
        return {"data": data, "bus_base": 0x10100000}

    parse_ctx_calls = []

    def _counting_parse_ctx(text: str) -> dict:
        parse_ctx_calls.append(len(text))
        out = {}
        for line in text.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                out[int(k.strip())] = v.strip()
        return out

    ns = _runtime_functions(
        "_program_bytes_hex",
        "_iter_call_context_records",
        "_lookup_call_context_for_index",
        "_embed_mram_evidence_write_trace",
        "collect_mram_fault_evidence",
        "collect_mram_erase_fault_evidence",
        globals_dict={
            "backend": _make_backend_for_cut(1),
            "fmt_u32": lambda value: "0x{:08X}".format(int(value) & 0xFFFFFFFF),
            "to_py_bytes": lambda value: bytearray(value) if value is not None else None,
            "parse_call_context_map": _counting_parse_ctx,
            "os": __import__("os"),
        },
    )

    # AT1: Default (opt-in off) omits erase_trace, records erase_trace_count and faulted erase fields,
    # never materializes full call-context map, and reports erase_trace_events in summary.runtime_sweep.
    rows = []
    for e_idx in cut_indices:
        ns["backend"] = _make_backend_for_cut(e_idx)
        ev, _, _ = ns["collect_mram_erase_fault_evidence"](e_idx - 1, e_idx)
        assert ev["exact"] is True
        assert ev["operation_kind"] == "erase"
        assert "erase_trace" not in ev
        assert ev["erase_trace_count"] == e_idx
        assert ev["fault_pc"] == "0x08002200"
        assert ev["fault_call_context"] == ctx_lines[e_idx - 1].split(":", 1)[1]
        assert ev["pre_erase_bytes"] == "a5" * 16
        assert ev["intended_bytes"] == "ff" * 16
        assert ev["post_fault_bytes"] == ("ff" * 8) + ("a5" * 8)
        rows.append({
            "fault_at": e_idx - 1,
            "fault_requested": e_idx - 1,
            "fault_type": "e",
            "fault_injected": True,
            "fault_address": ev["erase_address"],
            "boot_outcome": "hardfault",
            "fault_class": "unrecoverable",
            "mram_fault_evidence": ev,
            "signals": {},
        })
    assert parse_ctx_calls == []

    minimal_profile = load_profile(
        str(ROOT / "examples" / "phase2_mram_parity" / "profile_deferred_state_search_16_uncorrectable.yaml"),
        repo_root=ROOT,
    )
    summary = summarize_runtime_sweep(rows, total_writes=total_erases, profile=minimal_profile)
    failure_rows = summary.get("failures") or []
    assert len(failure_rows) == 12
    for row_in, f_row in zip(rows, failure_rows):
        f_ev = f_row.get("mram_fault_evidence") or {}
        assert "erase_trace" not in f_ev
        assert f_ev.get("erase_trace_events") == row_in["mram_fault_evidence"]["erase_trace_count"]
    assert len(json.dumps({"runtime_sweep_results": rows, "summary": summary})) < 100_000

    # AT2: With opt-in enabled, erase_trace is embedded with per-entry call_context and length == erase_trace_count.
    ns["embed_mram_evidence_write_trace"] = True
    ns["backend"] = _make_backend_for_cut(120)
    ev_opt, _, _ = ns["collect_mram_erase_fault_evidence"](119, 120)
    assert ev_opt["exact"] is True
    assert ev_opt["erase_trace_count"] == 120
    assert isinstance(ev_opt.get("erase_trace"), list)
    assert len(ev_opt["erase_trace"]) == 120
    assert ev_opt["erase_trace"][0]["call_context"] == ctx_lines[0].split(":", 1)[1]
    assert ev_opt["erase_trace"][-1]["faulted"] is True
    assert ev_opt["erase_trace"][-1]["call_context"] == ctx_lines[119].split(":", 1)[1]
    assert len(parse_ctx_calls) == 1


def test_python_trace_replay_emits_mram_fault_evidence_from_reset_matching_live(
    tmp_path: Path, monkeypatch
) -> None:
    """Item 181 AT1: Python trace replay from reset matches live collect_mram_fault_evidence on every write cut."""
    import os
    import time as _time
    import types

    bus_base = 0x10100000
    flash_size = 0x400
    initial_image = bytearray([0xFF] * flash_size)
    initial_image[0x100:0x110] = bytes.fromhex("314c4156544752540000000000000000")

    # Four 16-byte program operations recorded from reset (no tracking_start_address).
    ops = [
        (1, 0x100, 16, bytes.fromhex("314c4156544752541111111100000000"), "0x10000044", "0x10000044@0x0@0x20001FE0"),
        (2, 0x100, 16, bytes.fromhex("314c4156544752541111111122222222"), "0x10000046", "0x10000046@0x0@0x20001FE0"),
        (3, 0x110, 16, bytes.fromhex("aabbccddeeff00112233445566778899"), "0x1000004C", "0x1000004C@0x0@0x20001FE0"),
        (4, 0x100, 16, bytes.fromhex("314c415654475254454e4f44474f5250"), "0x1000004E", "0x1000004E@0x0@0x20001FE0"),
    ]

    # Build clean calibration program_trace.csv + companion _call_context.txt.
    prog_csv = tmp_path / "cal_program_trace.csv"
    ctx_txt = tmp_path / "cal_program_trace_call_context.txt"
    sim_mem = bytearray(initial_image)
    csv_lines = [
        "write_index,program_address,offset,width,intended_hex,pre_program_hex,post_program_hex,faulted,pc"
    ]
    ctx_lines = []
    pre_by_index = {}
    for w_idx, off, width, intended, pc, ctx in ops:
        pre = bytes(sim_mem[off : off + width])
        pre_by_index[w_idx] = pre
        sim_mem[off : off + width] = intended
        csv_lines.append(
            "{},0x{:08X},{},{},{},{},{},false,{}".format(
                w_idx, bus_base + off, off, width, intended.hex(), pre.hex(), intended.hex(), pc
            )
        )
        ctx_lines.append("{}:{}".format(w_idx, ctx))
    prog_csv.write_text("\n".join(csv_lines) + "\n", encoding="utf-8")
    ctx_txt.write_text("\n".join(ctx_lines) + "\n", encoding="utf-8")

    # Minimal System.Array / System.Byte stub for run_trace_replay_fault's `import System`.
    class _FakeArray:
        @staticmethod
        def CreateInstance(_elem_type, length: int):
            return bytearray(length)

    fake_system = types.ModuleType("System")
    fake_system.Byte = int
    fake_system.Array = _FakeArray
    monkeypatch.setitem(sys.modules, "System", fake_system)

    storage = bytearray(initial_image)
    load_calls = []

    ns = _runtime_functions(
        "_decode_exact_program_bytes",
        "_program_bytes_hex",
        "_little_endian_trace_value",
        "_iter_call_context_records",
        "parse_call_context_map",
        "parse_mram_program_trace",
        "load_trace_call_context_map",
        "load_mram_program_trace_data",
        "_cached_mram_program_trace_data",
        "_mram_program_trace_events_for_replay",
        "_embed_mram_evidence_write_trace",
        "_deferred_mram_replay_fault_evidence",
        "_trace_replay_mram_torn_value",
        "collect_mram_fault_evidence",
        "_trace_replay_recovery_decision",
        "_evaluate_trace_replay_recovery",
        "run_trace_replay_fault",
        globals_dict={
            "os": os,
            "_time": _time,
            "backend": {"kind": "mram", "bus_base": bus_base, "data": SimpleNamespace(Size=flash_size)},
            "tracking_start_address_config": 0,  # Track from reset!
            "program_trace_file_path": str(prog_csv),
            "trace_file_path": "",
            "erase_trace_file_path": "",
            "trace_data_loaded": None,
            "_mram_program_trace_loaded": None,
            "_mram_program_trace_loaded_path": None,
            "erase_trace_loaded": None,
            "_writeback_snapshot_reconstruction_status": None,
            "_TRACE_REPLAY_SUPPORTED_FAULT_TYPES": frozenset(("w", "c", "p")),
            "_TRACE_REPLAY_WRITE_FAULT_TYPES": frozenset(("c", "p")),
            "_base_fault_type_code": lambda ft: str(ft),
            "writeback_active": lambda: False,
            "run_trace_replay_fault_native": lambda *a, **kw: None,
            "_validated_writeback_trace": lambda rows: list(rows),
            "completed_writes_before_cut": completed_writes_before_cut,
            "log": lambda _msg: None,
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": SimpleNamespace(IsHalted=False, GetRegisterUnsafe=lambda _r: 0x10100010)}),
            "bus": SimpleNamespace(ReadDoubleWord=lambda _addr: 0x10100000),
            "reload_images_cached": lambda: storage.__setitem__(slice(None), initial_image),
            "_hash_bypass_active": False,
            "capture_metadata_delta_snapshot": lambda: {},
            "_replay_storage_geometry": lambda: (bus_base, flash_size, 0x1000, 0xFF),
            "_replay_storage_read_bytes": lambda off, length: bytes(storage[off : off + length]),
            "_replay_storage_write_bytes": lambda off, data: storage.__setitem__(slice(off, off + len(data)), bytearray(data)),
            "to_py_bytes": lambda value: bytearray(value) if value is not None else None,
            "mram_torn_word": "half",
            "mram_torn_word_seed": 0,
            "torn_word_explicit": False,
            "_require_mram_uncorrectable_support": lambda: None,
            "_mram_uncorrectable_target": lambda: None,
            "_snapshot_mram_uncorrectable_offsets": lambda: [],
            "_restore_mram_uncorrectable_offsets": lambda _offs: None,
            "_clear_mram_uncorrectable_read_log": lambda: None,
            "_run_replay_cross_check_live_cut": lambda *a, **kw: None,
            "restore_flash_and_boot": lambda _data: None,
            "collect_semantic_state": lambda _ctx: {},
            "reset_nvmc_for_recovery": lambda: None,
            "get_effective_criteria": lambda _ft: {},
            "arm_vtor_watchpoint": lambda: None,
            "disarm_vtor_watchpoint": lambda: None,
            "run_until_done": lambda *a, **kw: {"reason": "vtor_captured", "iters": 1},
            "phase2_wall_timeout_s": 5.0,
            "phase2_time_slice": 0.01,
            "_last_recovery_setup_detail": None,
            "get_total_writes": lambda: 0,
            "as_int": int,
            "evaluate_boot_outcome": lambda *a, **kw: ("success", "exec", {}),
            "_attach_uncorrectable_read_signals": lambda *a, **kw: None,
            "merge_stop_status_signals": lambda *a, **kw: None,
            "fmt_u32": lambda value: "0x{:08X}".format(int(value) & 0xFFFFFFFF),
            "_build_fault_result": lambda fault_at, fault_type, fault_injected, fault_address, actual_writes, signals, **kw: {
                "fault_at": fault_at,
                "fault_type": fault_type,
                "fault_injected": fault_injected,
                "fault_address": "0x{:08X}".format(int(fault_address)),
                "actual_writes": actual_writes,
                "signals": signals,
                **(kw.get("extra_fields") or {}),
            },
        },
    )

    real_loader = ns["load_mram_program_trace_data"]

    def _counting_loader(path):
        load_calls.append(path)
        return real_loader(path)

    ns["load_mram_program_trace_data"] = _counting_loader

    for torn_mode in ("half", "uncorrectable"):
        ns["mram_torn_word"] = torn_mode
        ns["trace_data_loaded"] = None
        ns["_mram_program_trace_loaded"] = None
        ns["_mram_program_trace_loaded_path"] = None
        load_calls.clear()

        for fp in range(len(ops)):
            replay_row = ns["run_trace_replay_fault"](fp, "w")
            assert replay_row["fault_injected"] is True
            assert replay_row["signals"]["trace_replay_mode"] == "python"
            assert replay_row["actual_writes"] == fp
            replay_ev = replay_row.get("mram_fault_evidence")
            assert isinstance(replay_ev, dict), f"missing evidence at fp={fp} mode={torn_mode}"

            # Build equivalent live backend state as produced by --no-trace-replay.
            w_idx, off, width, intended, pc, ctx = ops[fp]
            pre = pre_by_index[w_idx]
            pre_int = int.from_bytes(pre, "little")
            intended_int = int.from_bytes(intended, "little")
            post_int = ns["_trace_replay_mram_torn_value"](
                intended_int, width, 0xFF, mode=torn_mode, previous_value=pre_int,
                seed=0, write_index=w_idx, offset=off,
            )
            post = post_int.to_bytes(width, "little")
            live_mem = bytearray(initial_image)
            trace_lines = []
            for idx_prev in range(fp):
                pw_idx, poff, pwidth, pintended, ppc, _ = ops[idx_prev]
                ppre = pre_by_index[pw_idx]
                live_mem[poff : poff + pwidth] = pintended
                trace_lines.append(
                    "{}:{}:{}:{}:{}:{}:0:{}".format(
                        pw_idx, poff, pwidth, pintended.hex(), ppre.hex(), pintended.hex(), ppc
                    )
                )
            live_mem[off : off + width] = post
            trace_lines.append(
                "{}:{}:{}:{}:{}:{}:1:{}".format(
                    w_idx, off, width, intended.hex(), pre.hex(), post.hex(), pc
                )
            )
            live_data = SimpleNamespace(
                FaultEvidenceExact=True,
                LastFaultWriteIndex=w_idx,
                LastFaultProgramAddress=bus_base + off,
                LastFaultOffset=off,
                LastFaultProgramWidth=width,
                LastFaultIntendedBytes=intended,
                LastFaultPreProgramBytes=pre,
                LastFaultPostFaultBytes=post,
                FaultMemorySnapshot=bytes(live_mem),
                ProgramTraceCount=w_idx,
                ProgramTraceToString=lambda _t="\n".join(trace_lines) + "\n": _t,
                WriteCallContextToString=lambda _c="\n".join(ctx_lines[:w_idx]) + "\n": _c,
                LastFaultMarkedUncorrectable=(torn_mode == "uncorrectable"),
                Size=flash_size,
            )
            ns["backend"] = {"kind": "mram", "bus_base": bus_base, "data": live_data}
            live_ev, _, _ = ns["collect_mram_fault_evidence"](fp, w_idx)
            ns["backend"] = {"kind": "mram", "bus_base": bus_base, "data": SimpleNamespace(Size=flash_size)}

            for field in (
                "program_address",
                "offset",
                "intended_bytes",
                "pre_program_bytes",
                "post_fault_bytes",
                "fault_pc",
                "fault_call_context",
                "word_marked_uncorrectable",
                "uncorrectable_word_address",
                "write_trace_count",
                "exact",
            ):
                assert replay_ev.get(field) == live_ev.get(field), (
                    f"mode={torn_mode} fp={fp} field={field}: replay={replay_ev.get(field)!r} != live={live_ev.get(field)!r}"
                )
            assert replay_row.get("fault_pc") == live_ev.get("fault_pc")
            assert replay_row.get("fault_call_context") == live_ev.get("fault_call_context")
            if torn_mode == "uncorrectable":
                assert replay_ev["word_marked_uncorrectable"] is True
                assert replay_ev["uncorrectable_word_address"] == live_ev["program_address"]
            else:
                assert "word_marked_uncorrectable" not in replay_ev

        # Program trace CSV is loaded and parsed once per batch, not once per cut.
        assert len(load_calls) == 1


def test_live_and_replay_mram_fault_evidence_parity_for_erase_and_program_cuts(
    tmp_path: Path, monkeypatch
) -> None:
    """Live execute and trace-replay MRAM rows produce identical default mram_fault_evidence."""
    import os
    import time as _time
    import types

    import check_report_formats
    from profile_loader import load_profile
    from recovery_state import PersistentState, apply_interrupted_operation
    from writeback_reconstruction import validate_erase_trace_data

    bus_base = 0x60000000
    flash_size = 0x200
    word_size = 8
    initial_image = bytearray([0xAA] * flash_size)

    erase_offsets = [0x100 + i * word_size for i in range(4)]
    erase_pcs = [f"0x080020{i + 1:02X}" for i in range(4)]
    erase_ctxs = [f"0x080020{i + 1:02X}@0x08002000@0x20001FE0" for i in range(4)]
    write_ops = [
        (
            i + 1,
            erase_offsets[i],
            word_size,
            (0x1122334455667700 + i).to_bytes(word_size, "little"),
            f"0x080010{i + 1:02X}",
            f"0x080010{i + 1:02X}@0x08001000@0x20001FE0",
        )
        for i in range(4)
    ]

    # Calibration files read by the real replay loader and calibration PC/context readers.
    erase_csv = tmp_path / "cal_erase_trace.csv"
    erase_ctx_txt = tmp_path / "cal_erase_trace_call_context.txt"
    erase_csv.write_text(
        "erase_index,flash_offset,writes_at_this_point,erase_size,pc\n"
        + "\n".join(
            f"{i + 1},{off},0,{word_size},{erase_pcs[i]}"
            for i, off in enumerate(erase_offsets)
        )
        + "\n",
        encoding="utf-8",
    )
    erase_ctx_txt.write_text(
        "\n".join(f"{i + 1}:{ctx}" for i, ctx in enumerate(erase_ctxs)) + "\n",
        encoding="utf-8",
    )

    prog_csv = tmp_path / "cal_program_trace.csv"
    prog_ctx_txt = tmp_path / "cal_program_trace_call_context.txt"
    pre_erased = bytes([0xFF] * word_size)
    prog_csv.write_text(
        "write_index,program_address,offset,width,intended_hex,pre_program_hex,post_program_hex,faulted,pc\n"
        + "\n".join(
            f"{w_idx},0x{bus_base + off:08X},{off},{w},{intended.hex()},{pre_erased.hex()},{intended.hex()},false,{pc}"
            for w_idx, off, w, intended, pc, _ctx in write_ops
        )
        + "\n",
        encoding="utf-8",
    )
    prog_ctx_txt.write_text(
        "\n".join(f"{w_idx}:{ctx}" for w_idx, _o, _w, _i, _p, ctx in write_ops) + "\n",
        encoding="utf-8",
    )

    class _FakeArray:
        @staticmethod
        def CreateInstance(_elem_type, length: int):
            return bytearray(length)

    fake_system = types.ModuleType("System")
    fake_system.Byte = int
    fake_system.Array = _FakeArray
    monkeypatch.setitem(sys.modules, "System", fake_system)

    def _run_pair(torn_mode: str, *, embed_trace: bool):
        if embed_trace:
            monkeypatch.setenv("TARDIGRADE_EMBED_EVIDENCE_WRITE_TRACE", "1")
        else:
            monkeypatch.delenv("TARDIGRADE_EMBED_EVIDENCE_WRITE_TRACE", raising=False)

        storage = bytearray(initial_image)
        armed = {"kind": None, "at": 0}

        class _ModelMram:
            Size = flash_size
            ProgramUnitSize = word_size
            WordSize = word_size
            EraseFill = 0xFF
            EraseFaultFired = False
            EraseFaultEvidenceExact = True
            FaultEvidenceExact = True
            FaultEverFired = False
            LastFaultInjected = False
            LastFaultWriteIndex = 0
            LastFaultEraseIndex = 0
            LastFaultProgramAddress = 0
            LastFaultAddress = 0
            LastFaultOffset = 0
            LastFaultEraseSize = word_size
            LastFaultProgramWidth = word_size
            LastFaultIntendedBytes = bytes([0xFF] * word_size)
            LastFaultPreEraseBytes = bytes([0xAA] * word_size)
            LastFaultPreProgramBytes = bytes([0xAA] * word_size)
            LastFaultPostEraseBytes = bytes([0xAA] * word_size)
            LastFaultPostFaultBytes = bytes([0xAA] * word_size)
            LastFaultPC = 0
            LastFaultCallContext = ""
            LastFaultMarkedUncorrectable = False
            LastFaultWordMarkedUncorrectable = False
            FaultMemorySnapshot = bytes(initial_image)
            TotalWordWrites = 0
            TotalPageErases = 0
            ProgramTraceCount = 0
            EraseTraceCount = 0
            _prog_trace = ""
            _prog_ctx = ""
            _erase_trace = ""
            _erase_ctx = ""
            _fault_uncorr: list[int] = []

            def ProgramTraceToString(self) -> str:
                return self._prog_trace

            def WriteCallContextToString(self) -> str:
                return self._prog_ctx

            def EraseTraceToString(self) -> str:
                return self._erase_trace

            def EraseCallContextToString(self) -> str:
                return self._erase_ctx

            def FaultUncorrectableWordsToString(self) -> str:
                return "".join(
                    f"{idx + 1}:0x{bus_base + off:08X}\n"
                    for idx, off in enumerate(self._fault_uncorr)
                )

            def ReadBytes(self, offset: int, count: int) -> bytes:
                return bytes(storage[offset : offset + count])

            def WriteBytes(self, offset: int, data: bytes, start: int = 0, count=None) -> None:
                length = len(data) if count is None else int(count)
                storage[offset : offset + length] = bytes(data[start : start + length])

        mram = _ModelMram()

        def _run_until_done(_cpu, *, label="", **_kw):
            if "_p1" not in label:
                return {"reason": "vtor_captured", "iters": 1, "emulated_s": 0.01}
            storage[:] = initial_image
            mram.TotalWordWrites = mram.TotalPageErases = 0
            mram.FaultEverFired = mram.EraseFaultFired = mram.LastFaultInjected = False
            mram.LastFaultMarkedUncorrectable = mram.LastFaultWordMarkedUncorrectable = False
            mram._fault_uncorr = []
            if armed["kind"] == "e":
                target_1 = armed["at"]
                e_lines, e_ctx_lines = [], []
                for idx_0, off in enumerate(erase_offsets):
                    idx_1 = idx_0 + 1
                    pre = bytes(storage[off : off + word_size])
                    e_lines.append(f"{idx_1}:{off}:0:{word_size}:{erase_pcs[idx_0]}")
                    e_ctx_lines.append(f"{idx_1}:{erase_ctxs[idx_0]}")
                    if idx_1 < target_1:
                        storage[off : off + word_size] = bytes([0xFF] * word_size)
                    elif idx_1 == target_1:
                        marked = torn_mode == "uncorrectable"
                        post = bytes(pre) if marked else bytes([0xFF] * (word_size // 2)) + bytes(pre[word_size // 2 :])
                        storage[off : off + word_size] = post
                        mram.TotalPageErases = idx_1
                        mram.EraseFaultFired = mram.FaultEverFired = mram.LastFaultInjected = True
                        mram.LastFaultWriteIndex = 0
                        mram.LastFaultEraseIndex = idx_1
                        mram.LastFaultOffset = off
                        mram.LastFaultProgramAddress = mram.LastFaultAddress = bus_base + off
                        mram.LastFaultEraseSize = mram.LastFaultProgramWidth = word_size
                        mram.LastFaultIntendedBytes = bytes([0xFF] * word_size)
                        mram.LastFaultPreEraseBytes = mram.LastFaultPreProgramBytes = pre
                        mram.LastFaultPostEraseBytes = mram.LastFaultPostFaultBytes = post
                        mram.LastFaultPC = int(erase_pcs[idx_0], 16)
                        mram.LastFaultCallContext = erase_ctxs[idx_0]
                        mram.LastFaultMarkedUncorrectable = mram.LastFaultWordMarkedUncorrectable = marked
                        mram._fault_uncorr = [off] if marked else []
                        mram.FaultMemorySnapshot = bytes(storage)
                        mram.EraseTraceCount = idx_1
                        mram._erase_trace = "\n".join(e_lines) + "\n"
                        mram._erase_ctx = "\n".join(e_ctx_lines) + "\n"
                        return {"reason": "fault_fired", "iters": 1, "emulated_s": 0.01}
            elif armed["kind"] == "w":
                for off in erase_offsets:
                    storage[off : off + word_size] = bytes([0xFF] * word_size)
                mram.TotalPageErases = len(erase_offsets)
                target_1 = armed["at"]
                p_lines, p_ctx_lines = [], []
                for w_idx, off, w, intended, pc, ctx in write_ops:
                    pre = bytes(storage[off : off + w])
                    p_ctx_lines.append(f"{w_idx}:{ctx}")
                    if w_idx < target_1:
                        storage[off : off + w] = intended
                        p_lines.append(f"{w_idx}:{off}:{w}:{intended.hex()}:{pre.hex()}:{intended.hex()}:0:{pc}")
                    elif w_idx == target_1:
                        marked = torn_mode == "uncorrectable"
                        post = bytes(pre) if marked else bytes(intended[: w // 2]) + bytes([0xFF] * (w - w // 2))
                        storage[off : off + w] = post
                        p_lines.append(f"{w_idx}:{off}:{w}:{intended.hex()}:{pre.hex()}:{post.hex()}:1:{pc}")
                        mram.TotalWordWrites = w_idx
                        mram.FaultEverFired = mram.LastFaultInjected = True
                        mram.LastFaultWriteIndex = w_idx
                        mram.LastFaultEraseIndex = 0
                        mram.LastFaultOffset = off
                        mram.LastFaultProgramAddress = mram.LastFaultAddress = bus_base + off
                        mram.LastFaultProgramWidth = w
                        mram.LastFaultIntendedBytes = intended
                        mram.LastFaultPreProgramBytes = pre
                        mram.LastFaultPostFaultBytes = post
                        mram.LastFaultPC = int(pc, 16)
                        mram.LastFaultCallContext = ctx
                        mram.LastFaultMarkedUncorrectable = mram.LastFaultWordMarkedUncorrectable = marked
                        mram._fault_uncorr = [off] if marked else []
                        mram.FaultMemorySnapshot = bytes(storage)
                        mram.ProgramTraceCount = w_idx
                        mram._prog_trace = "\n".join(p_lines) + "\n"
                        mram._prog_ctx = "\n".join(p_ctx_lines) + "\n"
                        return {"reason": "fault_fired", "iters": 1, "emulated_s": 0.01}
            return {"reason": "vtor_captured", "iters": 1, "emulated_s": 0.01}

        def _reset_nvmc_for_sweep(tracking_start=None):
            mram.TotalWordWrites = mram.TotalPageErases = 0
            mram.FaultEverFired = mram.EraseFaultFired = mram.LastFaultInjected = False
            mram.LastFaultMarkedUncorrectable = mram.LastFaultWordMarkedUncorrectable = False
            mram._fault_uncorr = []

        ns = _runtime_functions(
            "_base_fault_type_code",
            "_decode_exact_program_bytes",
            "_program_bytes_hex",
            "_little_endian_trace_value",
            "_iter_call_context_records",
            "_lookup_call_context_for_index",
            "parse_call_context_map",
            "parse_mram_program_trace",
            "load_trace_call_context_map",
            "load_trace_pc_map",
            "load_erase_trace_pc_map",
            "load_erase_trace_data",
            "_validated_erase_trace",
            "_get_calibration_op_pc",
            "_get_calibration_op_call_context",
            "load_mram_program_trace_data",
            "_cached_mram_program_trace_data",
            "_mram_program_trace_events_for_replay",
            "_embed_mram_evidence_write_trace",
            "_deferred_mram_replay_fault_evidence",
            "_deferred_mram_erase_replay_fault_evidence",
            "_trace_replay_mram_torn_value",
            "_trace_replay_erase_region",
            "_trace_replay_write_value",
            "_recovery_model_backend_kind",
            "_recovery_model_program_unit",
            "_recovery_model_erase_torn_word",
            "EraseCutWriteTraceError",
            "_erase_cut_write_trace_shortfall",
            "_build_trace_replay_erase_snapshot",
            "collect_mram_fault_evidence",
            "collect_mram_erase_fault_evidence",
            "build_cycle_record",
            "run_followup_boot_cycles",
            "_build_fault_result",
            "run_execute_fault",
            "_capture_fault_flash",
            "_snapshot_current_flash",
            "_trace_replay_recovery_decision",
            "_evaluate_trace_replay_recovery",
            "run_trace_replay_fault",
            globals_dict={
                "os": os,
                "_time": _time,
                "backend": {
                    "kind": "mram",
                    "bus_base": bus_base,
                    "data": mram,
                    "supports_i2c_fault": False,
                    "i2c_fault_reason": "",
                    "supports_otp_fault": False,
                    "otp_fault_reason": "",
                    "supports_command_fault": False,
                    "command_fault_reason": "",
                },
                "tracking_start_address_config": 0,
                "program_trace_file_path": str(prog_csv),
                "trace_file_path": "",
                "erase_trace_file_path": str(erase_csv),
                "trace_data_loaded": None,
                "_mram_program_trace_loaded": None,
                "_mram_program_trace_loaded_path": None,
                "erase_trace_loaded": None,
                "_calibration_write_pc_cache": None,
                "_calibration_erase_pc_cache": None,
                "_calibration_write_ctx_cache": None,
                "_calibration_erase_ctx_cache": None,
                "_writeback_snapshot_reconstruction_status": None,
                "_TRACE_REPLAY_SUPPORTED_FAULT_TYPES": frozenset(("w", "e")),
                "_TRACE_REPLAY_WRITE_FAULT_TYPES": frozenset(("b", "s", "g", "x", "d", "l", "r")),
                "_I2C_WIRE_CODE_TO_FAULT_TYPE": {},
                "_OTP_WIRE_CODES": frozenset(),
                "_WRITE_FAULT_MODE": {"w": 0},
                "writeback_active": lambda: False,
                "run_trace_replay_fault_native": lambda *a, **kw: None,
                "_validated_writeback_trace": lambda rows: list(rows),
                "completed_writes_before_cut": completed_writes_before_cut,
                "PersistentState": PersistentState,
                "apply_interrupted_operation": apply_interrupted_operation,
                "validate_erase_trace_data": validate_erase_trace_data,
                "log": lambda _msg: None,
                "monitor": SimpleNamespace(
                    Machine={"sysbus.cpu": SimpleNamespace(IsHalted=False, GetRegisterUnsafe=lambda _r: 0x08000101)},
                    Parse=lambda _cmd: None,
                ),
                "bus": SimpleNamespace(ReadDoubleWord=lambda _addr: 0x08000000),
                "restore_phase1_baseline": lambda: storage.__setitem__(slice(None), initial_image),
                "reload_images_cached": lambda: storage.__setitem__(slice(None), initial_image),
                "_hash_bypass_active": False,
                "update_sequence_enabled": False,
                "success_marker_addr": 0,
                "slot_exec_base": 0x08000000,
                "slot_exec_size": 0x1000,
                "slot_staging_base": 0x08001000,
                "slot_staging_size": 0x1000,
                "sram_start": 0x20000000,
                "sram_end": 0x20010000,
                "boot_cycles": 1,
                "max_writes_cap": 16,
                "include_erase_fault_points": True,
                "postmortem_dump_no_boot": False,
                "resume_trace_no_boot": False,
                "metadata_delta_enabled": False,
                "durability_model": "direct",
                "capture_metadata_delta_snapshot": lambda: None,
                "annotate_result_metadata_delta": lambda *a, **k: None,
                "_metadata_delta_marker_written": lambda _sig: False,
                "_replay_storage_geometry": lambda: (bus_base, flash_size, word_size, 0xFF),
                "_replay_storage_read_bytes": lambda off, length: bytes(storage[off : off + length]),
                "_replay_storage_write_bytes": lambda off, data: storage.__setitem__(
                    slice(off, off + len(data)), bytearray(data)
                ),
                "to_py_bytes": lambda value: bytearray(value) if value is not None else None,
                "to_clr_bytes": lambda value: bytes(value),
                "mram_torn_word": torn_mode,
                "mram_torn_word_seed": 0,
                "torn_word": "fixed",
                "torn_word_explicit": False,
                "torn_word_seed": 0,
                "_require_mram_uncorrectable_support": lambda: None,
                "_mram_uncorrectable_target": lambda: mram,
                "_snapshot_mram_uncorrectable_offsets": lambda: [],
                "_snapshot_mram_uncorrectable_addresses": lambda: [],
                "_snapshot_mram_fault_uncorrectable_offsets": lambda: list(mram._fault_uncorr),
                "_snapshot_mram_fault_uncorrectable_addresses": lambda: [
                    f"0x{bus_base + off:08X}" for off in mram._fault_uncorr
                ],
                "_restore_mram_uncorrectable_offsets": lambda _offs: None,
                "_clear_mram_uncorrectable_read_log": lambda: None,
                "_run_replay_cross_check_live_cut": lambda *a, **kw: None,
                "restore_flash_and_boot": lambda _data: None,
                "collect_semantic_state": lambda _ctx: None,
                "reset_nvmc_for_sweep": _reset_nvmc_for_sweep,
                "reset_nvmc_for_recovery": lambda: None,
                "reset_verification_probes": lambda: None,
                "reset_rc_injection_state": lambda enabled=False: None,
                "_fault_uses_rc_injection_return_hook": lambda _ft: False,
                "_select_point_mram_torn_word": lambda _idx: None,
                "_select_point_torn_word": lambda _idx: None,
                "_record_point_mram_torn_word": lambda _res, _tw: None,
                "_record_point_torn_word": lambda _res, _tw: None,
                "arm_fault": lambda arm_at, write_fault_mode=0: armed.update(kind="w", at=int(arm_at)),
                "arm_erase_fault": lambda arm_at, erase_fault_mode=0: armed.update(kind="e", at=int(arm_at)),
                "disarm_fault": lambda: None,
                "disarm_write_fault": lambda: None,
                "disarm_erase_fault": lambda: None,
                "was_fault_injected": lambda: bool(mram.LastFaultInjected),
                "get_last_write_address": lambda: int(mram.LastFaultAddress),
                "get_last_fault_pc": lambda: int(mram.LastFaultPC),
                "get_last_fault_call_context": lambda: mram.LastFaultCallContext or None,
                "get_total_writes": lambda: int(mram.TotalWordWrites),
                "get_total_erases": lambda: int(mram.TotalPageErases),
                "get_effective_criteria": lambda _ft: {},
                "arm_vtor_watchpoint": lambda: None,
                "disarm_vtor_watchpoint": lambda: None,
                "phase1_wall_timeout": lambda default_s=4.0: default_s,
                "phase1_max_iters": lambda default_s=4.0: 10,
                "_copy_on_boot_vtor_settle_iters": lambda: 0,
                "run_until_done": _run_until_done,
                "phase2_wall_timeout_s": 5.0,
                "phase2_time_slice": 0.01,
                "_last_recovery_setup_detail": None,
                "_last_phase1_setup_detail": None,
                "as_int": int,
                "evaluate_boot_outcome": lambda *a, **kw: ("hard_fault", None, {}),
                "classify_fault_result": lambda *a, **kw: "unrecoverable",
                "analyze_boot_cycles": lambda recs: {"cycles": len(recs)},
                "set_multiboot_cycles_run": lambda _sig, _recs: None,
                "analyze_fault_snapshot": lambda *a, **k: {"sha256": "00"},
                "persist_fault_snapshot": lambda *a, **k: None,
                "collect_verification_probe_telemetry": lambda: (None, None, None),
                "collect_function_return_probe_telemetry": lambda: None,
                "collect_terminal_error_telemetry": lambda *a, **k: None,
                "merge_verification_probe_signals": lambda _sig: None,
                "merge_function_return_probe_signals": lambda _sig: None,
                "merge_terminal_error_signals": lambda _sig, *a, **k: None,
                "attach_verification_probe_fields": lambda _res: None,
                "attach_function_return_probe_fields": lambda _res: None,
                "attach_terminal_error_fields": lambda _res, *a, **k: None,
                "attach_rc_injection_fields": lambda _res, _sig: None,
                "_apply_rc_injection_result_contract": lambda *a, **k: None,
                "_attach_function_return_probe_result_fields": lambda *a, **k: None,
                "_encode_pre_recovery_state": lambda *a, **k: None,
                "_attach_result_recovery_coverage": lambda *a, **k: None,
                "annotate_boot_span_result": lambda r: r,
                "annotate_update_sequence_result": lambda r: r,
                "_finalize_recovery_marker_precondition_result": lambda r: r,
                "_attach_uncorrectable_read_signals": lambda *a, **kw: None,
                "merge_stop_status_signals": lambda *a, **kw: None,
                "fmt_u32": lambda value: "0x{:08X}".format(int(value) & 0xFFFFFFFF),
            },
        )

        replay_erase_rows = []
        for fp in range(len(erase_offsets)):
            live_row = ns["run_execute_fault"](fp, "e")
            replay_row = ns["run_trace_replay_fault"](fp, "e")
            assert live_row["signals"].get("trace_replay_mode") == "execute"
            assert replay_row["signals"].get("trace_replay_mode") == "python"
            live_ev = live_row["mram_fault_evidence"]
            replay_ev = replay_row["mram_fault_evidence"]
            assert replay_ev["erase_trace_count"] == fp + 1
            assert replay_ev["fault_pc"] == erase_pcs[fp]
            assert replay_ev["fault_call_context"] == erase_ctxs[fp]
            assert "uncorrectable_word_addresses" not in replay_ev
            if embed_trace:
                assert "erase_trace" in live_ev and len(live_ev["erase_trace"]) == fp + 1
                assert "erase_trace" not in replay_ev
                assert {k: v for k, v in live_ev.items() if k != "erase_trace"} == replay_ev
            else:
                assert "erase_trace" not in live_ev and "erase_trace" not in replay_ev
                assert replay_ev == live_ev
            if torn_mode == "uncorrectable":
                assert replay_ev["post_erase_bytes"] == "aa" * word_size
                assert replay_ev["uncorrectable_words"] == [f"0x{bus_base + erase_offsets[fp]:08X}"]
            else:
                assert replay_ev["post_erase_bytes"] == ("ff" * 4) + ("aa" * 4)
                assert "uncorrectable_words" not in replay_ev
            check_report_formats._validate_result_row_schema(live_row)
            check_report_formats._validate_result_row_schema(replay_row)
            replay_erase_rows.append(replay_row)

        program_write_trace_counts = []
        for fp in range(len(write_ops)):
            live_row = ns["run_execute_fault"](fp, "w")
            replay_row = ns["run_trace_replay_fault"](fp, "w")
            assert live_row["signals"].get("trace_replay_mode") == "execute"
            assert replay_row["signals"].get("trace_replay_mode") == "python"
            live_ev = live_row["mram_fault_evidence"]
            replay_ev = replay_row["mram_fault_evidence"]
            assert live_ev["write_trace_count"] == fp + 1
            assert replay_ev["write_trace_count"] == fp + 1
            assert replay_ev == live_ev
            program_write_trace_counts.append(replay_ev["write_trace_count"])
            if embed_trace:
                assert len(replay_ev["write_trace"]) == fp + 1
            else:
                assert "write_trace" not in replay_ev
            check_report_formats._validate_result_row_schema(live_row)
            check_report_formats._validate_result_row_schema(replay_row)
        assert program_write_trace_counts == [1, 2, 3, 4]

        return replay_erase_rows

    replay_erase_rows = _run_pair("uncorrectable", embed_trace=False)
    _run_pair("uncorrectable", embed_trace=True)
    _run_pair("half", embed_trace=False)

    minimal_profile = load_profile(
        str(ROOT / "examples" / "erase_before_program" / "profile_erase_uncorrectable.yaml"),
        repo_root=ROOT,
    )
    summary = summarize_runtime_sweep(
        replay_erase_rows, total_writes=len(erase_offsets), profile=minimal_profile
    )
    failure_rows = summary.get("failures") or []
    assert len(failure_rows) == 4
    for fp, f_row in enumerate(failure_rows):
        f_ev = f_row["mram_fault_evidence"]
        assert f_ev["erase_trace_events"] == fp + 1
        assert f_ev["uncorrectable_words"] == [f"0x{bus_base + erase_offsets[fp]:08X}"]







class _MarkedMram:
    """MRAM stand-in exposing the uncorrectable-word tables the models print."""

    def __init__(self, bus_base: int, marked_offsets):
        self._bus_base = bus_base
        self.marked_offsets = set(marked_offsets)
        self.UncorrectableReadCount = 0
        self.LastUncorrectableReadWordAddress = 0

    def MarkWordUncorrectable(self, offset: int) -> None:
        self.marked_offsets.add(int(offset))

    def UncorrectableWordsToString(self) -> str:
        return "".join(
            "{}:0x{:08X}\n".format(off, self._bus_base + off)
            for off in sorted(self.marked_offsets)
        )

    def UncorrectableReadsToString(self) -> str:
        return ""


def _attach_marks(marked_offsets, marked_at_fault, bus_base=0x10100000, report=True):
    """Signals as the sweep runtime attaches them; ``report`` is the runtime's
    copy of ``fault_sweep.report_uncorrectable_marks``."""
    mram = _MarkedMram(bus_base, marked_offsets)
    ns = _runtime_functions(
        "_mram_uncorrectable_target",
        "_parse_uncorrectable_words_table",
        "_parse_uncorrectable_reads_table",
        "_snapshot_mram_uncorrectable_addresses",
        "collect_uncorrectable_read_observation",
        "_attach_uncorrectable_read_signals",
        globals_dict={
            "backend": {"kind": "mram", "data": mram, "bus_base": bus_base},
            "mram_torn_word": "untouched",
            "fmt_u32": lambda value: "0x{:08X}".format(value),
            "report_uncorrectable_marks": report,
        },
    )
    signals: dict = {}
    ns["_attach_uncorrectable_read_signals"](
        signals, "hard_fault", marked_at_fault=marked_at_fault
    )
    return signals


def _mark_profile(tmp_path, *, report=True, extra_memory=""):
    from profile_loader import load_profile

    source = ROOT / "examples" / "mram_ecc_record_recovery" / "profile_handled.yaml"
    text = source.read_text(encoding="utf-8")
    if extra_memory:
        text = text.replace(
            "  write_granularity: 8\n", "  write_granularity: 8\n" + extra_memory
        )
    if report:
        assert text.count("fault_sweep:\n") == 1
        text = text.replace(
            "fault_sweep:\n", "fault_sweep:\n  report_uncorrectable_marks: true\n"
        )
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(text, encoding="utf-8")
    return load_profile(profile_path, repo_root=ROOT)


def test_marks_the_cut_did_not_make_are_still_listed_after_the_boot() -> None:
    # Two marks survive the boot; this cut marked neither of them.
    signals = _attach_marks({0x200, 0x1F00}, marked_at_fault=[])

    assert signals == {
        "uncorrectable_words_remaining": ["0x10100200", "0x10101F00"],
    }
    # A boot that leaves no mark records nothing, as before.
    assert _attach_marks(set(), marked_at_fault=[]) == {}


def test_report_lists_every_surviving_mark_with_its_named_regions(tmp_path) -> None:
    from result_checks import annotate_result_checks

    profile = _mark_profile(
        tmp_path,
        extra_memory=(
            "  persistent_ranges:\n"
            "    - { name: record_b, base: 0x10100200, size: 0x20 }\n"
        ),
    )

    # Record B word (cut), a word in the staging slot, and one past both slots.
    cut_signals = _attach_marks(
        {0x208, 0x2010, 0x3FF8}, marked_at_fault=["0x10100208"]
    )
    cycle_signals = _attach_marks({0x3FF8}, marked_at_fault=["0x10100208"])
    row = {
        "fault_at": 3,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "hard_fault",
        "signals": cut_signals,
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "hard_fault", "signals": dict(cut_signals)},
            {"cycle": 1, "boot_outcome": "success", "signals": cycle_signals},
        ],
    }

    annotate_result_checks([row], profile, ROOT)

    assert row["signals"]["uncorrectable_marks"] == [
        {
            "address": "0x10100208",
            "region": "range:record_b",
            "regions": ["range:record_b", "slot:exec"],
        },
        {"address": "0x10102010", "region": "slot:staging", "regions": ["slot:staging"]},
        {"address": "0x10103FF8", "region": "slot:staging", "regions": ["slot:staging"]},
    ]
    assert row["boot_cycles"][0]["signals"]["uncorrectable_marks"] == (
        row["signals"]["uncorrectable_marks"]
    )
    assert row["boot_cycles"][1]["signals"]["uncorrectable_marks"] == [
        {"address": "0x10103FF8", "region": "slot:staging", "regions": ["slot:staging"]},
    ]


def test_mark_outside_every_named_region_is_listed_without_a_region(tmp_path) -> None:
    from result_checks import annotate_result_checks

    profile = _mark_profile(tmp_path)
    signals = _attach_marks({0x5000}, marked_at_fault=[])
    row = {
        "fault_at": 1,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "success",
        "signals": signals,
    }

    annotate_result_checks([row], profile, ROOT)

    assert row["signals"]["uncorrectable_marks"] == [
        {"address": "0x10105000", "region": None, "regions": []},
    ]

    clean = {
        "fault_at": 2,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "success",
        "signals": _attach_marks(set(), marked_at_fault=[]),
    }
    annotate_result_checks([clean], profile, ROOT)
    assert "uncorrectable_marks" not in clean["signals"]


def test_marks_are_listed_on_intermediate_recovery_boots(tmp_path) -> None:
    from result_checks import annotate_result_checks

    profile = _mark_profile(tmp_path)
    expected = [
        {"address": "0x10100210", "region": "slot:exec", "regions": ["slot:exec"]},
    ]
    # The recovery boot between two cuts reports its marks under the
    # phase-two record, and each cut of a chain under its own record.
    row = {
        "fault_at": 0,
        "fault_type": "p2:0:1:w:w",
        "fault_injected": True,
        "boot_outcome": "success",
        "signals": _attach_marks(set(), marked_at_fault=[]),
        "phase2_fault": {
            "recovery_boot_signals": _attach_marks(
                {0x210}, marked_at_fault=["0x10100210"]
            ),
        },
        "multi_fault": {
            "cuts": [
                {"recovery_boot_signals": _attach_marks({0x210}, marked_at_fault=[])},
                {"recovery_boot_signals": _attach_marks(set(), marked_at_fault=[])},
            ],
        },
    }

    annotate_result_checks([row], profile, ROOT)

    assert "uncorrectable_marks" not in row["signals"]
    assert row["phase2_fault"]["recovery_boot_signals"]["uncorrectable_marks"] == expected
    cuts = row["multi_fault"]["cuts"]
    assert cuts[0]["recovery_boot_signals"]["uncorrectable_marks"] == expected
    assert "uncorrectable_marks" not in cuts[1]["recovery_boot_signals"]


def test_mark_listing_is_off_unless_the_profile_asks_for_it(tmp_path) -> None:
    from result_checks import annotate_result_checks

    profile = _mark_profile(tmp_path, report=False)
    assert profile.fault_sweep.report_uncorrectable_marks is False
    assert not any(
        item.startswith("REPORT_UNCORRECTABLE_MARKS:") for item in profile.robot_vars(ROOT)
    )

    # A mark the cut did not make adds nothing to the row, as before the option.
    assert _attach_marks({0x200}, marked_at_fault=[], report=False) == {}
    # The existing list for a mark the cut did make is unchanged and not annotated.
    cut_signals = _attach_marks({0x200}, marked_at_fault=["0x10100200"], report=False)
    row = {
        "fault_at": 0,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "hard_fault",
        "signals": cut_signals,
    }
    before = dict(cut_signals)
    annotate_result_checks([row], profile, ROOT)
    assert {
        key: value for key, value in row["signals"].items() if key in before
    } == before
    assert "uncorrectable_marks" not in row["signals"]

    enabled = _mark_profile(tmp_path, report=True)
    assert "REPORT_UNCORRECTABLE_MARKS:true" in enabled.robot_vars(ROOT)
