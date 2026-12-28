# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import argparse
import html
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from report_formats import saved_run, write_formats


def row(index, outcome="success", **fields):
    return {"fault_type": "w", "fault_requested": index, "boot_outcome": outcome,
            "fault_injected": True, **fields}


def snapshot(changes, marks=()):
    spans = [{"address": hex(address), "size": len(bytes.fromhex(actual)),
              "actual_hex": actual, "expected_hex": "00" * len(bytes.fromhex(actual)),
              "bytes_truncated": False} for address, actual in changes]
    return {"identity_slot_base": "0x1000", "identity_slot_extent": 16,
            "uncorrectable_words": list(marks), "closest_declared_image": {
                "sha256": "a" * 64, "ranges_truncated": False, "differing_range_count": len(spans),
                "differing_bytes": sum(s["size"] for s in spans), "differing_ranges": spans}}


def audit(rows, tmp_path):
    return saved_run({"runtime_sweep_results": rows}, tmp_path / "audit.json", ROOT,
                     ROOT / "examples/phase2_mram_parity/profile_state_search.yaml")


def test_nearest_passing_sibling_and_observed_byte_ranges(tmp_path):
    left = snapshot([(0x1000, "01020304"), (0x1008, "ff")], ["0x1008"])
    right = snapshot([(0x1001, "0209"), (0x1007, "eeff")])
    failed = row(6, "no_boot", fault_snapshot=left)
    rows = [row(8, fault_snapshot=right), row(5, fault_injected=False), failed,
            row(7, "unknown"), row(6, fault_type="e"), row(4, fault_snapshot=right)]
    audit(rows, tmp_path)
    explanation = failed["failure_explanation"]
    assert explanation["passing_sibling"]["operation_index"] == 4
    assert explanation["state_comparison"]["ranges"] == [
        {"address": "0x00001000", "failing_hex": "01", "passing_hex": "00"},
        {"address": "0x00001002", "failing_hex": "0304", "passing_hex": "0900"},
        {"address": "0x00001007", "failing_hex": "00", "passing_hex": "ee"}]
    assert explanation["state_comparison"]["uncorrectable_only_in_failing"] == ["0x1008"]


@pytest.mark.parametrize("backend", ["tracker", "mram"])
def test_mram_writer_attribution_without_trace_address_map(tmp_path, backend):
    from profile_loader import load_profile
    from recovery_explanation import explain_recovery_failures
    from trace_utils import flash_base_for_profile

    platform = tmp_path / "mrampart.repl"
    platform.write_text(
        "other: Miscellaneous.MappedMRAMTracker @ sysbus 0x40000000\n"
        "    FlashBaseAddress: 0x10200000\n"
        "tracker: Miscellaneous.MappedMRAMTracker @ sysbus 0x40000100\n"
        "    FlashBaseAddress: 0x10100000\n"
        "mram: Memory.NVMemory @ sysbus 0x10100000\n"
        "    Size: 0x10000\n",
        encoding="utf-8",
    )
    parent = ROOT / "examples/log_kv_recovery/profile.yaml"
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(f"""
base_profile: {parent}
platform: {platform.name}
flash_backend: sysbus.{backend}
memory:
  trace_address_map: []
  slots:
    exec: {{base: 0x10101000, size: 0x1000}}
""", encoding="utf-8")
    profile = load_profile(profile_path, repo_root=ROOT)
    trace = tmp_path / "trace.csv"
    trace.write_text("write_index,flash_offset,value,width\n1,0x1010,0xff,8\n", encoding="utf-8")
    address = 0x10101010
    failed = row(0, "no_boot", fault_snapshot=snapshot([(address, "ff")]))
    passed = row(1, fault_snapshot=snapshot([]))
    for item in (failed, passed):
        item["fault_snapshot"]["identity_slot_base"] = "0x10101010"

    explain_recovery_failures(
        [failed, passed], profile.expect.control_outcome, None, ROOT,
        trace_file=str(trace), flash_base=flash_base_for_profile(profile),
    )
    assert failed["failure_explanation"]["state_comparison"]["ranges"][0]["operation"] == {
        "operation": "write", "operation_index": 0, "address": "0x10101010", "size": 8,
    }

    profile.memory.trace_address_map = [
        {"offset_start": 0, "offset_end": 0x10000, "address_addend": 0x10100000},
    ]
    del failed["failure_explanation"]
    assert flash_base_for_profile(profile) == 0
    explain_recovery_failures(
        [failed, passed], profile.expect.control_outcome, None, ROOT,
        trace_file=str(trace), flash_base=flash_base_for_profile(profile),
        trace_address_map=profile.memory.trace_address_map,
    )
    assert failed["failure_explanation"]["state_comparison"]["ranges"][0]["operation"] == {
        "operation": "write", "operation_index": 0, "address": "0x10101010", "size": 8,
    }


def test_incomplete_snapshot_does_not_imply_equal_bytes(tmp_path):
    left = snapshot([(0x1001, "ff")])
    left["closest_declared_image"]["differing_ranges"][0]["bytes_truncated"] = True
    failed = row(1, "hard_fault", fault_snapshot=left)
    audit([failed, row(2, fault_snapshot=snapshot([]))], tmp_path)
    assert failed["failure_explanation"]["state_comparison"]["status"] == "no_complete_common_extent"


def test_equivalent_state_path_can_supply_passing_sibling(tmp_path):
    def chain(indices):
        return {"cuts": [{"operation_index": i, "fault_type": "power_loss"} for i in indices]}
    def state(indices, outcome, identity, aliases=()):
        return row(0, outcome, fault_type="rs", recovery_state_search={
            "chain": chain(indices), "state_identity": identity, "equivalent_chains": list(map(chain, aliases))})
    failed = state([1, 5], "no_boot", "bad")
    audit([state([1], "success", "parent", [[4]]), state([0, 4], "success", "other"),
           state([2], "success", "good", [[4, 9]]), failed], tmp_path)
    assert failed["failure_explanation"]["passing_sibling"] == {
        "state_identity": "good", "fault_type": "power_loss", "operation_index": 9}


def test_recovery_endpoint_and_messages_in_all_formats(tmp_path):
    failed = row(0, "hard_fault", signals={
        "pc": "0x100000a2", "recovery_execution": {"ipsr": 3, "stop_reason": "fault",
            "fault_timing": {"fault_first_active": {
                "source": "interrupt_begin", "exception": 3, "pc": "0x1000004a"}}}})
    report = audit([failed], tmp_path)
    args = argparse.Namespace(junit=tmp_path / "junit", sarif=tmp_path / "sarif", html=tmp_path / "html")
    write_formats(args, [report], ROOT)
    explanation = failed["failure_explanation"]
    endpoint = explanation["recovery"]
    assert endpoint["exception_entry"]["pc"] == "0x1000004A" and endpoint["exception"] == "HardFault"
    assert endpoint["last_observed"]["resolution"] == "dwarf"
    message = explanation["message"]
    result = json.loads(args.sarif.read_text())["runs"][0]["results"][0]
    assert result["properties"]["points"][0]["failure_explanation"] == explanation
    assert message in result["message"]["text"]
    failure = ET.parse(args.junit).find(".//failure")
    assert failure.get("message") == message and json.loads(failure.text.split("\n", 1)[1]) == explanation
    assert message in html.unescape(args.html.read_text())


def test_state_evaluation_has_no_execution_location(tmp_path):
    failed = row(2, "hard_fault", signals={"copy_completed": False, "vector_valid": True,
                                           "vector_reset": "0x10000045"})
    audit([failed], tmp_path)
    explanation = failed["failure_explanation"]
    assert explanation["recovery"]["execution_evidence"] == "simulated_copy"
    assert "last_observed" not in explanation["recovery"]
    assert "simulated copy was interrupted" in explanation["message"]


def test_cached_state_comparison_covers_regions_ecc_and_backend_values():
    from recovery_state import PersistentState, RegionState
    from recovery_search import compare_persistent_states
    region = RegionState.from_bytes("store", 0x1000, bytes(8200))
    reference = PersistentState([region], persistent_values={"counter": b"\x00"})
    changed = PersistentState([region.write_many([(4095, b"abc"), (8199, b"z")])],
                              uncorrectable_words=[("store", 8)], persistent_values={"counter": b"\x01"})
    comparison = compare_persistent_states(changed, reference)
    assert comparison == {
        "status": "compared_persistent_state",
        "ranges": [
            {"region": "store", "address": "0x00001FFF", "failing_hex": "616263", "passing_hex": "000000"},
            {"region": "store", "address": "0x00003007", "failing_hex": "7a", "passing_hex": "00"}],
        "total_ranges": 2,
        "total_differing_bytes": 4,
        "truncated": False,
        "uncorrectable_only_in_failing": ["0x00001008"], "uncorrectable_only_in_passing": [],
        "persistent_values": [{"name": "counter", "failing_hex": "01", "passing_hex": "00"}],
    }


@pytest.mark.parametrize("damaged", ["failure", "sibling", "only"])
def test_corrupt_saved_evidence_is_reported_separately_from_missing_evidence(tmp_path, damaged):
    from debug_point import _encode_persistent_state_for_debug
    from recovery_state import PersistentState

    saved = _encode_persistent_state_for_debug(PersistentState.from_bytes(b"abcd"))
    failed = row(1, "no_boot", _pre_recovery_state=saved)
    passed = row(2, _pre_recovery_state=saved)
    victim = passed if damaged == "sibling" else failed
    victim["_pre_recovery_state"] = dict(saved, zlib_b64="AAAA")
    missing = row(3, "no_boot")
    audit([failed] if damaged == "only" else [failed, passed], tmp_path)
    explanation = failed["failure_explanation"]
    assert explanation["state_comparison"]["status"] == "corrupt_pre_recovery_state"
    assert "corrupt" in explanation["message"]
    assert explanation["recovery"]["outcome"] == "no_boot"
    audit([missing, row(4)], tmp_path)
    assert missing["failure_explanation"]["state_comparison"]["status"] == "snapshots_unavailable"


def test_comparison_is_bound_to_the_final_passing_state(tmp_path):
    def state(index, outcome, identity, **fields):
        return row(index, outcome, fault_type="rs", recovery_state_search={
            "chain": {"cuts": [{"operation_index": index, "fault_type": "power_loss"}]},
            "state_identity": identity}, **fields)
    provisional = {"status": "compared_persistent_state", "ranges": []}
    bad = state(2, "no_boot", "b", _sibling_snapshot_comparison={"sibling": "a", "comparison": provisional})
    good = state(1, "success", "a")
    audit([bad, good], tmp_path)
    assert bad["failure_explanation"]["state_comparison"] == provisional
    bad.pop("failure_explanation")
    bad["_sibling_snapshot_comparison"] = {"sibling": "a", "comparison": provisional}
    good["semantic_observation_failures"] = ["missing"]
    audit([bad, good, state(4, "success", "c")], tmp_path)
    assert bad["failure_explanation"]["passing_sibling"]["state_identity"] == "c"
    assert bad["failure_explanation"]["state_comparison"]["status"] == "snapshots_unavailable"
    assert "_sibling_snapshot_comparison" not in bad


def test_exception_entry_pc_precedes_handler_pc():
    from test_deliberate_fault_after_success import _build_harness

    def step(state, _machine, _cpu, _mem, fire_fault):
        state["pc"] = 0x10100042
        fire_fault(3)
        state["pc"] = 0x10100080
        state["instructions"] = 100
        state["virtual_time"].seconds = 0.02

    namespace, state, _, cpu = _build_harness(step_fn=step, memory_specs=[], mem_values={})
    status = namespace["run_until_done"](cpu, time_slice="0.02", max_iters=1)
    entry = status["fault_timing"]["fault_first_active"]
    assert entry["source"] == "interrupt_begin" and entry["pc"] == "0x10100042"
    assert state["pc"] == 0x10100080


def test_byte_range_attribution_and_dwarf_vs_symtab_message_shape(tmp_path):
    from elftools.elf.elffile import ELFFile
    from source_locations import SourceLocations

    dwarf_elf = ROOT / "examples/phase2_mram_parity/firmware.elf"
    dwarf_loc = SourceLocations(dwarf_elf, ROOT)
    _, dwarf_ranges, _, _, _ = dwarf_loc.index
    code_ranges = [r for r in dwarf_ranges if r[4]]
    write_pc = f"0x{code_ranges[0][0]:08X}"
    fault_pc = f"0x{code_ranges[-1][0]:08X}"
    write_resolved = dwarf_loc.resolve_pc(write_pc)
    fault_resolved = dwarf_loc.resolve_pc(fault_pc)

    left = snapshot([(0x1004, "ffffffff")])
    right = snapshot([(0x1004, "77c295f3")])
    window = {
        "operations": [
            {
                "sequence": 4,
                "operation": "write",
                "operation_index": 3,
                "address": "0x00001004",
                "width": 4,
                "value": "0xF395C277",
                "pc": write_pc,
            }
        ]
    }
    failed = row(
        3,
        "no_boot",
        fault_address="0x00001004",
        fault_pc=write_pc,
        fault_snapshot=left,
        fault_window=window,
        signals={
            "pc": fault_pc,
            "phase2_executed_instructions": 42,
            "phase2_terminal_self_branch_observation": {"pc": fault_pc},
        },
    )
    passed = row(4, "success", fault_snapshot=right)
    report = saved_run(
        {"runtime_sweep_results": [failed, passed]},
        tmp_path / "dwarf_audit.json",
        ROOT,
        ROOT / "examples/phase2_mram_parity/profile_state_search.yaml",
        elf=dwarf_elf,
    )
    args = argparse.Namespace(
        junit=tmp_path / "dwarf.junit",
        sarif=tmp_path / "dwarf.sarif",
        html=tmp_path / "dwarf.html",
    )
    write_formats(args, [report], ROOT)

    exp = failed["failure_explanation"]
    assert exp["cuts"][0]["pc"] == write_pc
    assert exp["cuts"][0]["source"]["resolution"] == "dwarf"
    span_op = exp["state_comparison"]["ranges"][0]["operation"]
    assert span_op["operation"] == "write"
    assert span_op["operation_index"] == 3
    assert span_op["pc"] == write_pc
    assert span_op["source"]["file"] == write_resolved["file"]
    assert span_op["source"]["line"] == write_resolved["line"]
    assert exp["recovery"]["last_function"]["function"] == fault_resolved["function"]
    expected_msg = (
        f"cut during {write_resolved['function']} at {write_resolved['file']}:{write_resolved['line']} "
        f"leaves 0x00001004..0x00001007 (4 bytes) holding ffffffff instead of 77c295f3; "
        f"recovery hung in self-branch (no boot) at {fault_resolved['function']} "
        f"{fault_resolved['file']}:{fault_resolved['line']}"
    )
    assert exp["message"] == expected_msg
    assert expected_msg in args.sarif.read_text()
    assert ET.parse(args.junit).find(".//failure").get("message") == expected_msg
    assert expected_msg in html.unescape(args.html.read_text())

    # Symbol-table fallback when DWARF line info is absent.
    sym_elf = ROOT / "examples/naive_copy/bootloader_bare_copy.elf"
    with sym_elf.open("rb") as stream:
        symtab = ELFFile(stream).get_section_by_name(".symtab")
        funcs = [
            s for s in symtab.iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] >= 8
        ]
    sym_pc = f"0x{((funcs[0]['st_value'] & ~1) + 2):08X}"
    sym_failed = row(
        1,
        "no_boot",
        fault_address="0x00001004",
        fault_pc=sym_pc,
        fault_snapshot=left,
        signals={"pc": sym_pc, "phase2_executed_instructions": 10},
    )
    saved_run(
        {"runtime_sweep_results": [sym_failed, row(2, "success", fault_snapshot=right)]},
        tmp_path / "sym_audit.json",
        ROOT,
        ROOT / "examples/phase2_mram_parity/profile_state_search.yaml",
        elf=sym_elf,
    )
    sym_exp = sym_failed["failure_explanation"]
    assert sym_exp["cuts"][0]["source"]["resolution"] == "symbol_table"
    assert "symbol table only" in sym_exp["message"]
    assert funcs[0].name in sym_exp["message"]


def test_two_cut_neighbouring_parent_sibling_and_p2_trace_attribution(tmp_path):
    import base64
    import zlib

    dwarf_elf = ROOT / "examples/phase2_mram_parity/firmware.elf"
    from source_locations import SourceLocations
    dwarf_loc = SourceLocations(dwarf_elf, ROOT)
    _, dwarf_ranges, _, _, _ = dwarf_loc.index
    code_ranges = [r for r in dwarf_ranges if r[4]]
    p1_pc = f"0x{code_ranges[0][0]:08X}"
    p2_pc = f"0x{code_ranges[1][0]:08X}"
    end_pc = f"0x{code_ranges[-1][0]:08X}"

    def encode_state(word_bytes):
        buf = bytearray(b"\xff" * 64)
        buf[0x30:0x34] = word_bytes
        return {
            "base_address": "0x0003FFC0",
            "size": len(buf),
            "zlib_b64": base64.b64encode(zlib.compress(bytes(buf), 1)).decode("ascii"),
        }

    failed = {
        "fault_at": 5179,
        "fault_requested": 5179,
        "fault_type": "p2",
        "fault_injected": True,
        "fault_address": "0x0003FFF0",
        "fault_pc": p2_pc,
        "boot_outcome": "wrong_image",
        "boot_slot": "exec",
        "fault_class": "wrong_image",
        "_pre_recovery_state": encode_state(b"\xff\xff\xff\xff"),
        "phase2_fault": {
            "p1_fault_at": 5179,
            "p2_fault_at": 48,
            "p1_fault_type": "w",
            "p2_fault_type": "w",
            "p1_injected": True,
            "p2_injected": True,
            "p1_fault_address": "0x0003FF34",
            "p2_fault_address": "0x0003FFF0",
            "p1_fault_pc": p1_pc,
            "p2_fault_pc": p2_pc,
            "p2_write_trace": [
                {
                    "write_index": 49,
                    "flash_offset": 0x3FFF0,
                    "address": "0x0003FFF0",
                    "value": "0xF395C277",
                    "width": 4,
                    "pc": p2_pc,
                }
            ],
            "p2_erase_trace": [],
        },
        "signals": {
            "pc": end_pc,
            "phase2_executed_instructions": 100,
            "phase2_terminal_self_branch_observation": {"pc": end_pc},
        },
    }
    passed = {
        "fault_at": 5174,
        "fault_requested": 5174,
        "fault_type": "p2",
        "fault_injected": True,
        "fault_address": "0x0003FFF0",
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "recoverable",
        "_pre_recovery_state": encode_state(b"\x77\xc2\x95\xf3"),
        "phase2_fault": {
            "p1_fault_at": 5174,
            "p2_fault_at": 35,
            "p1_fault_type": "w",
            "p2_fault_type": "w",
            "p1_injected": True,
            "p2_injected": True,
            "p1_fault_address": "0x0003DFEC",
            "p2_fault_address": "0x0003FFF0",
            "p2_write_trace": [],
            "p2_erase_trace": [],
        },
        "signals": {"pc": end_pc, "phase2_executed_instructions": 100},
    }
    saved_run(
        {"runtime_sweep_results": [passed, failed]},
        tmp_path / "p2_audit.json",
        ROOT,
        ROOT / "examples/phase2_mram_parity/profile_state_search.yaml",
        elf=dwarf_elf,
    )
    assert "_pre_recovery_state" not in failed and "_pre_recovery_state" not in passed
    exp = failed["failure_explanation"]
    assert exp["passing_sibling"] == {
        "operation_index": 35,
        "fault_type": "power_loss",
        "parent_operation_index": 5174,
    }
    assert len(exp["cuts"]) == 2
    assert exp["cuts"][1]["pc"] == p2_pc
    span = exp["state_comparison"]["ranges"][0]
    assert span["address"] == "0x0003FFF0"
    assert span["failing_hex"] == "ffffffff"
    assert span["passing_hex"] == "77c295f3"
    assert span["operation"]["operation_index"] == 48
    assert span["operation"]["pc"] == p2_pc
    assert span["operation"]["source"]["resolution"] == "dwarf"


def test_recovery_endpoint_stays_at_unsymbolized_application_pc(tmp_path):
    # Only the boot firmware has a matching ELF. All earlier PCs resolve.
    previous = "0x1000004A"
    failed = row(0, "no_boot", signals={
        "pc": "0x103e8",
        "phase2_executed_instructions": 100,
        "phase2_pc_samples": [previous],
        "phase2_pc_handoff_observation": {"indirect_branches": [{"pc": previous}]},
    }, phase2_fault={"p2_write_trace": [{"write_index": 1, "pc": previous}]})
    audit([failed], tmp_path)
    endpoint = failed["failure_explanation"]["recovery"]
    assert endpoint["last_function"] == endpoint["last_observed"] == {
        "resolution": "address_only", "pc": "0x000103E8",
    }


def test_saved_report_uses_original_endpoint_evidence(tmp_path):
    observed = {"pc": "0x000103E8", "resolution": "address_only"}
    earlier = {"pc": "0x1000004A", "function": "old_write", "resolution": "symbol_table"}
    recovery = {"last_observed": observed, "last_function": earlier}
    explanation = {"message": "recorded message", "recovery": recovery}
    failed = row(0, "no_boot", failure_explanation=explanation)
    audit([failed], tmp_path)
    assert recovery["last_function"] == observed
    assert failed["failure_explanation"]["message"] == "recorded message"


def test_missing_endpoint_pc_has_no_last_function(tmp_path):
    failed = row(0, "no_boot", signals={
        "phase2_executed_instructions": 42,
        "phase2_pc_handoff_observation": {"indirect_branches": [{"pc": "0x1000004A"}]},
    })
    audit([failed], tmp_path)
    assert "last_function" not in failed["failure_explanation"]["recovery"]


def test_call_chain_driver_skip_and_probe_field_names_in_explanation(tmp_path):
    import base64
    import struct
    import zlib
    from recovery_explanation import explain_recovery_failures

    mcu_elf = ROOT / "results/oss_validation/assets/oss_mcuboot_pr3011_move_broken.elf"
    profile_path = ROOT / "profiles/mcuboot_pr3011_move_broken.yaml"

    # Build realistic stack snapshots at nvmc_word_write (0x00003D72):
    # p1: nvmc_word_write -> nrfx_nvmc_word_write -> flash_nrf_write -> boot_write_magic -> swap_status_init
    p1_stack = bytearray(96)
    struct.pack_into("<I", p1_stack, 4, 0x000024D7)
    struct.pack_into("<I", p1_stack, 36, 0x00003E1B)
    struct.pack_into("<I", p1_stack, 68, 0x00004D99)
    p1_ctx = f"0x00003D72@0x00003DCF@0x2003FE00@0x00000000@0x00000000@{p1_stack.hex()}"

    # p2: nvmc_word_write -> nrfx_nvmc_word_write -> flash_nrf_write -> boot_write_magic -> fixup_revert
    p2_stack = bytearray(96)
    struct.pack_into("<I", p2_stack, 4, 0x000024D7)
    struct.pack_into("<I", p2_stack, 36, 0x00003E1B)
    struct.pack_into("<I", p2_stack, 68, 0x00001379)
    p2_ctx = f"0x00003D72@0x00003DCF@0x2003FE00@0x00000000@0x00000000@{p2_stack.hex()}"

    def encode_trailer_state(magic_tail_bytes):
        buf = bytearray(b"\xff" * 64)
        # Base 0x000F7FC0 -> offset 0x34..0x40 is 0x000F7FF4..0x000F7FFF (12 bytes of staging trailer magic)
        buf[0x34:0x40] = magic_tail_bytes
        return {
            "base_address": "0x000F7FC0",
            "size": len(buf),
            "zlib_b64": base64.b64encode(zlib.compress(bytes(buf), 1)).decode("ascii"),
        }

    failed = {
        "fault_at": 2,
        "fault_requested": 2,
        "fault_type": "p2",
        "fault_injected": True,
        "fault_address": "0x000F7FF0",
        "fault_pc": "0x00003D72",
        "fault_call_context": p2_ctx,
        "boot_outcome": "no_boot",
        "boot_slot": None,
        "fault_class": "brick",
        "_pre_recovery_state": encode_trailer_state(bytes(12)),
        "phase2_fault": {
            "p1_fault_at": 2,
            "p2_fault_at": 6,
            "p1_fault_type": "w",
            "p2_fault_type": "w",
            "p1_injected": True,
            "p2_injected": True,
            "p1_fault_address": "0x000F7FF8",
            "p2_fault_address": "0x000F7FF0",
            "p1_fault_pc": "0x00003D72",
            "p2_fault_pc": "0x00003D72",
            "p1_fault_call_context": p1_ctx,
            "p2_fault_call_context": p2_ctx,
            "p2_write_trace": [
                {
                    "write_index": 7,
                    "flash_offset": 0xF7FF0,
                    "address": "0x000F7FF0",
                    "value": "0x00000000",
                    "width": 4,
                    "pc": "0x00003D72",
                    "call_context": p2_ctx,
                }
            ],
            "p2_erase_trace": [],
        },
        "signals": {
            "pc": "0x000046C4",
            "phase2_executed_instructions": 500,
            "phase2_terminal_self_branch_observation": {"pc": "0x000046C4"},
        },
    }
    passed = {
        "fault_at": 2,
        "fault_requested": 2,
        "fault_type": "p2",
        "fault_injected": True,
        "fault_address": "0x00081FE8",
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "recoverable",
        "_pre_recovery_state": encode_trailer_state(bytes.fromhex("7fefd2600f5052358079b62c")),
        "phase2_fault": {
            "p1_fault_at": 2,
            "p2_fault_at": 5,
            "p1_fault_type": "w",
            "p2_fault_type": "w",
            "p1_injected": True,
            "p2_injected": True,
            "p1_fault_address": "0x000F7FF8",
            "p2_fault_address": "0x00081FE8",
            "p2_write_trace": [],
            "p2_erase_trace": [],
        },
        "signals": {"pc": "0x0000C200", "phase2_executed_instructions": 500},
    }

    report = saved_run(
        {"runtime_sweep_results": [passed, failed]},
        tmp_path / "pr3011_audit.json",
        ROOT,
        profile_path,
        elf=mcu_elf,
    )
    exp = failed["failure_explanation"]

    # Both cuts must keep the full call chain and report the first non-driver frame.
    assert [f["function"] for f in exp["cuts"][0]["call_chain"][:5]] == [
        "nvmc_word_write",
        "nrfx_nvmc_word_write",
        "flash_nrf_write",
        "boot_write_magic",
        "swap_status_init",
    ]
    assert exp["cuts"][0]["source"]["function"] == "boot_write_magic"
    assert [f["function"] for f in exp["cuts"][1]["call_chain"][:5]] == [
        "nvmc_word_write",
        "nrfx_nvmc_word_write",
        "flash_nrf_write",
        "boot_write_magic",
        "fixup_revert",
    ]
    assert exp["cuts"][1]["source"]["function"] == "boot_write_magic"

    # Traced writes in p2_write_trace also record call_chain and non-driver source.
    traced_write = failed["phase2_fault"]["p2_write_trace"][0]
    assert [f["function"] for f in traced_write["call_chain"][:5]] == [
        "nvmc_word_write",
        "nrfx_nvmc_word_write",
        "flash_nrf_write",
        "boot_write_magic",
        "fixup_revert",
    ]
    assert traced_write["source"]["function"] == "boot_write_magic"

    # Probe-provided field name on differing range and in message.
    span = exp["state_comparison"]["ranges"][0]
    assert span["field"] == "MCUboot trailer magic"
    assert span["slot"] == "staging"
    assert "cut during boot_write_magic at 0x00003E16 (symbol table only)" in exp["message"]
    assert (
        "leaves MCUboot trailer magic 0x000F7FF4..0x000F7FFF (12 bytes) "
        "holding 000000000000000000000000 instead of 7fefd2600f5052358079b62c"
    ) in exp["message"]
    assert "recovery hung in self-branch (no boot) at onoff_request (0x000046C4, symbol table only)" in exp["message"]

    # Extending driver_functions via profile list skips boot_write_magic to fixup_revert.
    failed.pop("failure_explanation")
    failed["_pre_recovery_state"] = encode_trailer_state(bytes(12))
    passed["_pre_recovery_state"] = encode_trailer_state(bytes.fromhex("7fefd2600f5052358079b62c"))
    explain_recovery_failures(
        [passed, failed],
        "success",
        mcu_elf,
        ROOT,
        driver_functions=("boot_write_magic",),
        slots={
            "exec": {"base": 0x0000C000, "size": 0x76000},
            "staging": {"base": 0x00082000, "size": 0x76000},
        },
    )
    assert failed["failure_explanation"]["cuts"][1]["source"]["function"] == "fixup_revert"
    assert "cut during fixup_revert at 0x00001376 (symbol table only)" in failed["failure_explanation"]["message"]


def test_state_comparison_bounds_ranges_and_omits_ranges_from_summary_failures(tmp_path):
    """Item 179 AT1 & AT2: cap ranges/hex previews before attribution and omit ranges from summary.failures & stdout."""
    import base64
    import json
    import zlib
    from audit_report import summarize_runtime_sweep
    from recovery_explanation import explain_recovery_failures
    from recovery_search import compare_persistent_states
    from recovery_state import PersistentState, RegionState

    # AT1: Two 128 KiB states differing in 3,000 disjoint runs.
    size = 128 * 1024
    passing_buf = bytearray(size)
    failing_buf = bytearray(size)
    # 3,000 disjoint 16-byte runs separated by 16 matching bytes (stride 32, total 96,000 bytes < 128 KiB).
    for run_idx in range(3000):
        off = run_idx * 32
        for j in range(16):
            failing_buf[off + j] = (run_idx + j + 1) & 0xFF
            if failing_buf[off + j] == 0:
                failing_buf[off + j] = 0x5A

    passing_state = PersistentState([RegionState.from_bytes("nvm", 0x10100000, bytes(passing_buf))])
    failing_state = PersistentState([RegionState.from_bytes("nvm", 0x10100000, bytes(failing_buf))])

    comp = compare_persistent_states(failing_state, passing_state)
    assert comp["status"] == "compared_persistent_state"
    assert len(comp["ranges"]) <= 64
    assert len(comp["ranges"]) == 64
    assert comp["truncated"] is True
    assert comp["total_ranges"] == 3000
    assert comp["total_differing_bytes"] == 3000 * 16

    # Also verify hex preview bounding on a single large 16 KiB differing run.
    big_fail_buf = bytearray(size)
    big_fail_buf[0:16384] = bytes([0xAA] * 16384)
    big_comp = compare_persistent_states(
        PersistentState([RegionState.from_bytes("nvm", 0x10100000, bytes(big_fail_buf))]),
        passing_state,
    )
    assert len(big_comp["ranges"]) == 1
    assert big_comp["total_ranges"] == 1
    assert big_comp["total_differing_bytes"] == 16384
    assert big_comp["truncated"] is True
    assert big_comp["ranges"][0]["hex_truncated"] is True
    assert big_comp["ranges"][0]["length"] == 16384
    assert len(big_comp["ranges"][0]["failing_hex"]) == 128
    assert len(big_comp["ranges"][0]["passing_hex"]) == 128

    # AT1 & AT2 end-to-end: 10 failing cuts over such 128 KiB / 3,000-run states + 1 passing sibling.
    def _encode_state(buf: bytearray) -> dict:
        return {
            "base_address": "0x10100000",
            "size": len(buf),
            "zlib_b64": base64.b64encode(zlib.compress(bytes(buf), 1)).decode("ascii"),
        }

    encoded_pass = _encode_state(passing_buf)
    encoded_fail = _encode_state(failing_buf)
    cal_ops = [
        {
            "kind": "write",
            "operation_index": i,
            "write_index": i + 1,
            "offset": i * 32,
            "address": f"0x{0x10100000 + i * 32:08X}",
            "width": 16,
            "pc": "0x08001000",
            "call_context": "0x08001000@0x08000F00@0x20001000@0x0@0x0@00",
        }
        for i in range(64)
    ]

    passing_row = row(
        0,
        "success",
        fault_at=0,
        fault_type="w",
        _pre_recovery_state=encoded_pass,
    )
    failing_rows = [
        row(
            i + 1,
            "hard_fault",
            fault_at=i + 1,
            fault_type="w",
            fault_class="unrecoverable",
            _pre_recovery_state=encoded_fail,
        )
        for i in range(10)
    ]
    all_rows = [passing_row] + failing_rows
    explain_recovery_failures(
        all_rows,
        "success",
        None,
        ROOT,
        flash_base=0x10100000,
        calibration_operations=cal_ops,
    )

    for f_row in failing_rows:
        exp = f_row["failure_explanation"]
        sc = exp["state_comparison"]
        assert len(sc["ranges"]) <= 64
        assert sc["truncated"] is True
        assert sc["total_ranges"] == 3000
        assert sc["total_differing_bytes"] == 3000 * 16
        assert len(json.dumps(exp)) < 100_000

    # AT2: summary.runtime_sweep.failures keeps message, cuts, passing_sibling, and totals,
    # with NO ranges arrays anywhere under summary.runtime_sweep.failures, and stdout JSON < 1 MB.
    from profile_loader import load_profile
    minimal_profile = load_profile(
        str(ROOT / "examples" / "phase2_mram_parity" / "profile_state_search.yaml"),
        repo_root=ROOT,
    )
    summary = summarize_runtime_sweep(all_rows, total_writes=3000, profile=minimal_profile)
    summary_failures = summary.get("failures") or []
    assert len(summary_failures) == 10
    for sf in summary_failures:
        f_exp = sf["failure_explanation"]
        assert f_exp.get("message")
        assert isinstance(f_exp.get("cuts"), list)
        assert f_exp.get("passing_sibling") is not None
        sc_sum = f_exp["state_comparison"]
        assert "ranges" not in sc_sum
        assert sc_sum["total_ranges"] == 3000
        assert sc_sum["total_differing_bytes"] == 3000 * 16
        assert sc_sum["truncated"] is True

    def _contains_ranges_list(obj) -> bool:
        if isinstance(obj, dict):
            if "ranges" in obj and isinstance(obj["ranges"], list):
                return True
            return any(_contains_ranges_list(v) for v in obj.values())
        if isinstance(obj, list):
            return any(_contains_ranges_list(v) for v in obj)
        return False

    assert not _contains_ranges_list(summary["failures"])
    stdout_payload = json.dumps(
        {
            "profile": "bounded_diff_test",
            "verdict": "FAIL",
            "point_counts": summary.get("point_counts"),
            "summary": {"runtime_sweep": summary},
        },
        indent=2,
        sort_keys=True,
    )
    assert len(stdout_payload) < 1_000_000


def test_format_range_label_and_probe_fields_honor_truncated_span_length() -> None:
    """Item 182 AT1 & AT2: truncated hex spans preserve full length in labels and probe-field matching."""
    from recovery_explanation import (
        _annotate_comparison_probe_fields,
        _format_range_label,
    )

    span = {
        "address": "0x00480000",
        "failing_hex": "aa" * 64,
        "passing_hex": "bb" * 64,
        "length": 128,
        "hex_truncated": True,
    }

    # AT1: Truncated span formats full length in message label.
    assert _format_range_label(span) == "0x00480000..0x0048007F (128 bytes)"

    # AT2: Truncated span matches probe fields beyond the 64-byte preview window.
    comparison = {"ranges": [dict(span)]}
    _annotate_comparison_probe_fields(
        comparison,
        [{"name": "tail_field", "start": 0x00480050, "end": 0x00480060}],
    )
    annotated = comparison["ranges"][0]
    assert annotated["field"] == "tail_field"
    assert _format_range_label(annotated) == "tail_field 0x00480000..0x0048007F (128 bytes)"

    # Out-of-bounds probe ranges past the full 128-byte span do not match.
    comparison_miss = {"ranges": [dict(span)]}
    _annotate_comparison_probe_fields(
        comparison_miss,
        [{"name": "after_span", "start": 0x00480080, "end": 0x00480090}],
    )
    assert "field" not in comparison_miss["ranges"][0]

