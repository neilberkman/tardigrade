# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path
import ast
import base64
import json
import os
import struct
import sys
import textwrap

import pytest


from test_runtime_fault_sweep_loader import with_provisioning

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from profile_loader import ProfileError, load_profile  # noqa: E402
from audit_report import summarize_runtime_sweep  # noqa: E402
from replay_cross_check import (  # noqa: E402
    ReplayCrossCheckError,
    evaluate_replay_cross_check_summary,
    first_pre_cut_trace_difference,
    format_replay_cross_check_error,
    replay_cross_check_selected,
    select_replay_cross_check_cuts,
)
from recovery_search import first_persistent_difference  # noqa: E402
from recovery_state import (  # noqa: E402
    PersistentState,
    apply_completed_operation,
    apply_interrupted_operation,
    merge_operation_traces,
)
from writeback_reconstruction import reconstruct_committed_snapshot  # noqa: E402


RUNTIME_PATH = ROOT / "scripts" / "run_runtime_fault_sweep.py"


def _runtime_functions(*names, namespace=None):
    names = set(names)
    names.discard("erase_geometry_at")
    if names & {'_validated_erase_trace', 'run_trace_replay_fault_native'}:
        names.add('effective_page_size')
    tree = ast.parse(RUNTIME_PATH.read_text(encoding="utf-8"))
    functions = [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names
    ]
    assert set(names) - {"_capture_fault_flash", "_snapshot_current_flash"} <= {
        node.name for node in functions
    }
    namespace = {} if namespace is None else namespace
    namespace.setdefault('postmortem_layout', {})
    exec(
        compile(ast.Module(body=with_provisioning(functions), type_ignores=[]), str(RUNTIME_PATH), "exec"),
        namespace,
    )
    from test_runtime_fault_sweep_loader import bind_runtime_geometry
    return bind_runtime_geometry(namespace)


def _runtime_helper_imports(*modules):
    """The names the runtime imports from its helper modules, as it binds them."""
    tree = ast.parse(RUNTIME_PATH.read_text(encoding="utf-8"))
    imports = [
        node
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module in modules
    ]
    assert {node.module for node in imports} == set(modules)
    namespace = {}
    exec(
        compile(ast.Module(body=imports, type_ignores=[]), str(RUNTIME_PATH), "exec"),
        namespace,
    )
    del namespace["__builtins__"]
    return namespace


def _flash_outcome_profile(tmp_path):
    path = tmp_path / "flash-outcomes.yaml"
    path.write_text(
        textwrap.dedent(
            """
            schema_version: 1
            name: replay_check_flash_outcomes
            platform: platforms/cortex_m4_flash_fast.repl
            bootloader:
              elf: examples/recovery_vector_fault/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20002000 }
              write_granularity: 4
              page_size: 0x1000
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            flash_backend: faultFlash
            success_criteria:
              vtor_in_slot: exec
            fault_sweep:
              fault_types: [power_loss]
              evaluation_mode: execute
              trace_replay_cross_check_every: 1
              torn_word_seed: 37
              torn_word: [fixed, untouched, programmed, partial_bits]
            """
        ).lstrip(),
        encoding="utf-8",
    )
    return load_profile(path)


def _partial_bits_cut(profile):
    draw = _runtime_functions("_mram_torn_word_for_point")[
        "_mram_torn_word_for_point"
    ]
    choices = profile.fault_sweep.torn_word_choices
    seed = profile.fault_sweep.torn_word_seed
    cut = next(
        index
        for index in range(100)
        if draw(index, choices, seed) == "partial_bits"
    )
    return cut, seed


def test_sample_selection_is_stable_across_batches_and_zero_disables():
    points = [0, 1, 99, 100, 101, 200]
    assert [point for point in points if replay_cross_check_selected(point, 100)] == [
        0,
        100,
        200,
    ]
    assert not any(replay_cross_check_selected(point, 0) for point in points)
    with pytest.raises(ReplayCrossCheckError, match="non-negative"):
        replay_cross_check_selected(0, -1)


@pytest.mark.parametrize('as_dicts', [False, True])
def test_live_cross_check_counts_programs_without_counting_stores(tmp_path, as_dicts):
    import io
    from writeback_reconstruction import (PersistentStore, export_write_trace,
        decode_write_trace_rows, write_trace_event)
    stream = io.StringIO()
    export_write_trace(stream, [PersistentStore(0,4,0x10000013,4), (1,4,0x10000015,4)])
    rows = list(decode_write_trace_rows(io.StringIO(stream.getvalue())))
    events = rows if as_dicts else [write_trace_event(row) for row in rows]
    for kind, erases in (('write', []), ('erase', [(0,1,16)])):
        assert first_pre_cut_trace_difference(kind, 0, events, events[-1:], erases, erases) is None


def test_pre_cut_write_divergence_names_the_first_different_operation():
    expected = [
        (1, 0x10, 0x11111111, 4),
        (2, 0x14, 0x22222222, 4),
        (3, 0x18, 0x33333333, 4),
    ]
    observed = [
        (1, 0x10, 0x11111111, 4),
        (2, 0x24, 0x22222222, 4),
    ]
    difference = first_pre_cut_trace_difference(
        "write", 2, expected, observed
    )
    assert difference["kind"] == "pre_cut_execution_diverged"
    assert difference["operation"] == "write"
    assert difference["sequence_position"] == 1
    assert difference["expected"]["offset"] == "0x14"
    assert difference["observed"]["offset"] == "0x24"


def test_pre_cut_erase_prefix_is_compared():
    writes = [(1, 0x10, 1, 4), (2, 0x14, 2, 4)]
    expected_erases = [(0x100, 1, 0x1000), (0x200, 2, 0x1000)]
    observed_erases = [(0x180, 1, 0x1000)]
    difference = first_pre_cut_trace_difference(
        "erase",
        1,
        writes,
        writes,
        expected_erases,
        observed_erases,
    )
    assert difference["operation"] == "erase"
    assert difference["expected"]["offset"] == "0x100"
    assert difference["observed"]["offset"] == "0x180"


def test_mismatch_reporting_names_cut_address_and_both_values():
    error = format_replay_cross_check_error(
        "write",
        17,
        "w",
        {
            "kind": "bytes",
            "address": "0x0000C123",
            "expected": "0xAA",
            "observed": "0xBB",
        },
    )
    assert "write cut 17 (w)" in error
    assert "0x0000C123" in error
    assert "replay=0xAA" in error
    assert "live=0xBB" in error

    divergence = format_replay_cross_check_error(
        "write",
        18,
        "w",
        {
            "kind": "pre_cut_execution_diverged",
            "operation": "write",
            "sequence_position": 3,
            "expected": {"offset": "0x10"},
            "observed": {"offset": "0x20"},
        },
    )
    assert "live pre-cut execution diverged from calibration" in divergence
    assert "calibration={'offset': '0x10'}" in divergence
    assert "live={'offset': '0x20'}" in divergence


def test_profile_cross_check_interval_defaults_and_validates(tmp_path):
    base = textwrap.dedent(
        """
        schema_version: 1
        name: replay_check_config
        platform: platforms/cortex_m4_flash_fast.repl
        bootloader:
          elf: examples/recovery_vector_fault/firmware.elf
          entry: 0x10000000
        memory:
          sram: { start: 0x20000000, end: 0x20002000 }
          write_granularity: 4
          page_size: 0x1000
          slots:
            exec: { base: 0x10000000, size: 0x1000 }
            staging: { base: 0x10001000, size: 0x1000 }
        flash_backend: faultFlash
        success_criteria:
          vtor_in_slot: exec
        fault_sweep:
          fault_types: [power_loss]
          evaluation_mode: execute
        """
    ).lstrip()
    default_path = tmp_path / "default.yaml"
    default_path.write_text(base)
    default = load_profile(default_path)
    assert default.fault_sweep.trace_replay_cross_check_every == 100
    assert "TRACE_REPLAY_CROSS_CHECK_EVERY:100" in default.robot_vars(ROOT)

    disabled_path = tmp_path / "disabled.yaml"
    disabled_path.write_text(
        base.replace("fault_sweep:\n", "fault_sweep:\n  trace_replay_cross_check_every: 0\n", 1)
    )
    assert load_profile(disabled_path).fault_sweep.trace_replay_cross_check_every == 0

    invalid_path = tmp_path / "invalid.yaml"
    invalid_path.write_text(
        base.replace("fault_sweep:\n", "fault_sweep:\n  trace_replay_cross_check_every: -1\n", 1)
    )
    with pytest.raises(ProfileError, match="trace_replay_cross_check_every"):
        load_profile(invalid_path)


def test_flash_list_program_cross_check_keeps_the_selected_partial_bits_state(tmp_path):
    profile = _flash_outcome_profile(tmp_path)
    cut, seed = _partial_bits_cut(profile)
    assert profile.fault_sweep.torn_word_choices[-1] == ("partial_bits", 1)

    previous = bytes.fromhex("f0ccaa55")
    operation = {
        "kind": "write",
        "write_index": cut + 1,
        "offset": 0,
        "value": 0x1180C000,
        "width": 4,
    }
    replay_state = apply_interrupted_operation(
        PersistentState.from_bytes(previous, base_address=0x1000),
        operation,
        backend_kind="flash",
        torn_word_mode="partial_bits",
        corruption_seed=seed,
    )
    replay_snapshot = replay_state.materialize()["nvm"]
    assert replay_snapshot not in (previous, bytes.fromhex("00c08011"))

    namespace = _runtime_functions(
        "_evaluate_replay_cross_check_live_cut",
        "_run_replay_cross_check_live_cut",
    )
    peripheral = type("Flash", (), {"TornWordMode": "partial_bits"})()

    expected_writes = [
        (idx, 0, 0x1180C000, 4) for idx in range(1, cut + 2)
    ]

    def run_execute_fault(fault_at, fault_type, **kwargs):
        assert fault_at == cut
        assert fault_type == "w"
        assert peripheral.TornWordMode == "partial_bits"
        expected = kwargs["replay_cross_check_expected"]
        status = namespace["_evaluate_replay_cross_check_live_cut"](
            fault_at,
            fault_type,
            expected,
            True,
            replay_snapshot,
            (),
            {"writes": list(expected_writes), "erases": []},
            kwargs["replay_cross_check_mode"],
        )
        return {"trace_replay_cross_check": status}

    namespace.update(
        {
            "PersistentState": PersistentState,
            "_writeback_snapshot_reconstruction_status": None,
            "trace_replay_cross_check_every": 1,
            "replay_cross_check_selected": replay_cross_check_selected,
            "_replay_storage_geometry": lambda: (0x1000, 4, 4, 0xFF),
            "run_execute_fault": run_execute_fault,
            "_replay_cross_check_expected_traces": lambda: (list(expected_writes), []),
            "_base_fault_type_code": lambda value: value,
            "first_pre_cut_trace_difference": first_pre_cut_trace_difference,
            "first_persistent_difference": first_persistent_difference,
            "format_replay_cross_check_error": format_replay_cross_check_error,
            "reset_verification_probes": lambda: None,
            "log": lambda _message: None,
            "_time": __import__("time"),
        }
    )
    status = namespace["_run_replay_cross_check_live_cut"](
        cut, "w", replay_snapshot, (), "python"
    )
    assert status["matched"] is True


def test_flash_list_erase_cross_check_computes_the_selected_partial_bits_state(tmp_path):
    profile = _flash_outcome_profile(tmp_path)
    cut, seed = _partial_bits_cut(profile)
    baseline = b"\x00" * ((cut + 1) * 4)
    erases = [(index * 4, 0, 4) for index in range(cut + 1)]
    namespace = _runtime_functions(
        "_recovery_model_backend_kind",
        "_recovery_model_program_unit",
        "_recovery_model_erase_torn_word",
        "EraseCutWriteTraceError",
        "_erase_cut_write_trace_shortfall",
        "_computed_erase_cross_check_state",
    )
    namespace.update(_runtime_helper_imports("recovery_state"))
    namespace.update(
        {
            "_replay_cross_check_expected_traces": lambda: ([], erases),
            "merge_operation_traces": merge_operation_traces,
            "reload_images_cached": lambda: None,
            "_hash_bypass_active": False,
            "apply_hash_bypass": lambda: None,
            "_clear_mram_uncorrectable_words": lambda: None,
            "_replay_storage_geometry": lambda: (
                0x1000,
                len(baseline),
                4,
                0xFF,
            ),
            "_replay_storage_read_bytes": lambda _offset, _size: baseline,
            "to_py_bytes": bytes,
            "PersistentState": PersistentState,
            "apply_completed_operation": apply_completed_operation,
            "apply_interrupted_operation": apply_interrupted_operation,
            "backend": {
                "kind": "fast",
                "data": type("Flash", (), {"ProgramUnitSize": 4})(),
            },
            "torn_word_explicit": True,
            "torn_word": "partial_bits",
            "torn_word_seed": seed,
            "mram_torn_word": "half",
            "mram_torn_word_seed": 0,
        }
    )
    computed = namespace["_computed_erase_cross_check_state"](
        cut, "interrupted_erase"
    )

    operations = merge_operation_traces(
        [],
        [
            {
                "erase_index": index + 1,
                "offset": offset,
                "writes_at_this_point": writes_at,
                "erase_size": size,
            }
            for index, (offset, writes_at, size) in enumerate(erases)
        ],
    )
    expected = PersistentState.from_bytes(baseline, base_address=0x1000)
    for operation in operations:
        if operation["operation_index"] == cut:
            expected = apply_interrupted_operation(
                expected,
                operation,
                fault_type="interrupted_erase",
                backend_kind="fast",
                torn_word_mode="partial_bits",
                corruption_seed=seed,
                program_unit=4,
            )
            break
        expected = apply_completed_operation(expected, operation)

    assert computed.materialize() == expected.materialize()
    target = computed.materialize()["nvm"][cut * 4 : (cut + 1) * 4]
    assert target not in (b"\x00" * 4, b"\xFF" * 4)


def test_stm32f4_cut_zero_replay_and_live_use_the_same_bootloader_baseline():
    flash_base = 0x08000000
    flash_size = 0x60000
    bootloader_offset = 0x84C
    scratch_offset = 0x40000
    scratch_size = 0x20000
    hash_bypass = bytes.fromhex("00207047")
    flash = bytearray(b"\xFF" * flash_size)
    flash[bootloader_offset : bootloader_offset + 4] = bytes.fromhex("2d4a10b1")
    cached = {}

    def apply_hash_bypass():
        flash[bootloader_offset : bootloader_offset + 4] = hash_bypass

    def cache_initial_flash():
        cached["flash"] = bytes(flash)

    namespace = _runtime_functions("cache_initial_flash_with_runtime_patches")
    namespace.update(
        {
            "_hash_bypass_active": True,
            "apply_hash_bypass": apply_hash_bypass,
            "cache_initial_flash": cache_initial_flash,
        }
    )
    namespace["cache_initial_flash_with_runtime_patches"]()

    replay, discarded = reconstruct_committed_snapshot(
        cached["flash"],
        [(1, 0x5FFD8, 0xFFFFFF02, 4)],
        [(scratch_offset, 0, scratch_size)],
        fault_at=0,
        flash_base_addr=flash_base,
        page_size=scratch_size,
        capacity=128,
    )
    live = bytearray(cached["flash"])
    live[scratch_offset : scratch_offset + scratch_size] = b"\xFF" * scratch_size

    assert discarded == 0
    assert replay[bootloader_offset : bootloader_offset + 4] == hash_bypass
    assert replay[bootloader_offset : bootloader_offset + 4] == live[
        bootloader_offset : bootloader_offset + 4
    ]
    assert replay == live


def test_summary_counts_checks_and_excludes_mismatch_verdict_from_totals():
    passed = {
        "fault_at": 0,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "recovered",
        "signals": {},
        "trace_replay_cross_check": {"checked": True, "matched": True},
    }
    mismatch = {
        "fault_at": 100,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "infra_error",
        "boot_slot": None,
        "fault_class": "infrastructure_error",
        "signals": {},
        "infrastructure_error": True,
        "error_kind": "trace_replay_cross_check_mismatch",
        "trace_replay_cross_check": {"checked": True, "matched": False},
    }
    summary = summarize_runtime_sweep(
        [passed, mismatch],
        expected_fault_points=2,
        expected_control_points=0,
    )
    assert summary["point_counts"]["trace_replay_cross_checks"] == {
        "run": 2,
        "passed": 1,
        "failed": 1,
    }
    program_counts = summary["point_counts"]["kinds"]["single_cut_program"]
    assert {
        field: program_counts[field]
        for field in (
            "requested",
            "run",
            "evaluated",
            "infrastructure_error",
            "issues",
        )
    } == {
        "requested": 2,
        "run": 2,
        "evaluated": 1,
        "infrastructure_error": 1,
        "issues": 0,
    }
    assert summary["total_fault_points"] == 1
    assert summary["infrastructure_error_points"] == 1
    assert summary["incomplete_fault_points"] == 1
    assert summary["campaign_complete"] is False
    assert "infra_error" not in summary["failure_outcomes"]


def test_runtime_forced_mismatch_becomes_cross_check_failure():
    runtime_path = ROOT / "scripts" / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"))
    function = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_evaluate_replay_cross_check_live_cut"
    )
    namespace = {
        "_base_fault_type_code": lambda value: value,
        "_replay_cross_check_expected_traces": lambda: ([(1, 0, 0x11, 1)], []),
        "first_pre_cut_trace_difference": first_pre_cut_trace_difference,
        "first_persistent_difference": first_persistent_difference,
        "format_replay_cross_check_error": format_replay_cross_check_error,
    }
    exec(
        compile(ast.Module(body=[function], type_ignores=[]), str(runtime_path), "exec"),
        namespace,
    )
    expected = PersistentState.from_bytes(b"\xFF\xFF", base_address=0x1000)
    status = namespace["_evaluate_replay_cross_check_live_cut"](
        0,
        "w",
        expected,
        True,
        b"\xFE\xFF",
        (),
        {"writes": [(1, 0, 0x11, 1)], "erases": []},
        "python",
    )
    assert status["matched"] is False
    assert status["error_kind"] == "persistent_state_mismatch"
    assert status["first_difference"]["address"] == "0x00001000"
    assert "replay=0xFF" in status["error"]
    assert "live=0xFE" in status["error"]


def test_runtime_wide_mram_cross_check_compares_upper_half_and_ecc_mark():
    runtime_path = ROOT / "scripts" / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"))
    function = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_evaluate_replay_cross_check_live_cut"
    )
    namespace = {
        "_base_fault_type_code": lambda value: value,
        "_replay_cross_check_expected_traces": lambda: (
            [(1, 0, int.from_bytes(bytes(range(16)), "little"), 16)],
            [],
        ),
        "first_pre_cut_trace_difference": first_pre_cut_trace_difference,
        "first_persistent_difference": first_persistent_difference,
        "format_replay_cross_check_error": format_replay_cross_check_error,
    }
    exec(
        compile(
            ast.Module(body=[function], type_ignores=[]),
            str(runtime_path),
            "exec",
        ),
        namespace,
    )
    expected_bytes = bytes(range(16))
    expected = PersistentState.from_bytes(
        expected_bytes,
        base_address=0x10100100,
        uncorrectable_words=(0,),
    )
    live_trace = {
        "writes": [(1, 0, int.from_bytes(expected_bytes, "little"), 16)],
        "erases": [],
    }

    matched = namespace["_evaluate_replay_cross_check_live_cut"](
        0, "w", expected, True, expected_bytes, (0,), live_trace, "python"
    )
    assert matched["matched"] is True

    changed = bytearray(expected_bytes)
    changed[15] ^= 0x80
    byte_mismatch = namespace["_evaluate_replay_cross_check_live_cut"](
        0, "w", expected, True, changed, (0,), live_trace, "python"
    )
    assert byte_mismatch["first_difference"]["address"] == "0x1010010F"

    mark_mismatch = namespace["_evaluate_replay_cross_check_live_cut"](
        0, "w", expected, True, expected_bytes, (), live_trace, "python"
    )
    assert mark_mismatch["first_difference"]["kind"] == "uncorrectable_words"


def test_runtime_wires_checks_into_native_python_erase_and_writeback_paths():
    runtime_path = ROOT / "scripts" / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"))
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }

    def calls(function_name, called_name):
        return any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == called_name
            for node in ast.walk(functions[function_name])
        )

    assert calls("run_trace_replay_fault_native", "_run_replay_cross_check_live_cut")
    assert calls("run_trace_replay_fault", "_run_replay_cross_check_live_cut")
    assert calls("_dispatch_fault_point", "_run_execute_erase_with_replay_cross_check")
    assert calls("run_execute_fault", "writeback_strip_uncommitted_from_snapshot")


def test_runtime_takes_the_write_prefix_of_every_cut_from_one_rule():
    tree = ast.parse(RUNTIME_PATH.read_text(encoding="utf-8"))
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }

    def calls(function_name, called_name):
        return any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == called_name
            for node in ast.walk(functions[function_name])
        )

    # Every builder of a replayed cut state, and the native stop index.
    for builder in (
        "_build_trace_replay_power_loss_snapshot",
        "_build_trace_replay_write_fault_snapshot",
        "_build_trace_replay_erase_snapshot",
        "_erase_cut_write_trace_shortfall",
        "_computed_erase_cross_check_state",
        "run_trace_replay_fault_native",
        "run_trace_replay_fault",
        "writeback_apply_to_trace_snapshot",
        "_native_writeback_replay",
    ):
        assert calls(builder, "completed_writes_before_cut"), builder

    def assigns(statement, name):
        return [
            node
            for node in ast.walk(statement)
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == name
                for target in node.targets
            )
        ]

    # Every live write cut: the armed write is the one after the completed
    # prefix, and nothing reassigns it on the way to arm_fault.
    armed = []
    for function in functions.values():
        for node in ast.walk(function):
            for body in (
                getattr(node, "body", None),
                getattr(node, "orelse", None),
                getattr(node, "finalbody", None),
            ):
                if not isinstance(body, list):
                    continue
                for position, statement in enumerate(body):
                    call = getattr(statement, "value", None)
                    if not (
                        isinstance(statement, ast.Expr)
                        and isinstance(call, ast.Call)
                        and isinstance(call.func, ast.Name)
                        and call.func.id == "arm_fault"
                    ):
                        continue
                    index = call.args[0]
                    assert isinstance(index, ast.Name), function.name
                    start = max(
                        earlier
                        for earlier in range(position)
                        if isinstance(body[earlier], ast.Assign)
                        and assigns(body[earlier], index.id)
                    )
                    sources = [
                        ast.unparse(assign.value)
                        for statement in body[start:position]
                        for assign in assigns(statement, index.id)
                    ]
                    armed.append((function.name, sources))
    assert sorted(name for name, _sources in armed) == [
        "_arm_multi_fault_stage",
        "_debug_prepare_and_arm_cut",
        "run_cascading_fault",
        "run_execute_fault",
        "run_phase2_fault",
        "run_phase2_fault",
        "run_phase2_fault_chain",
    ]
    for name, sources in armed:
        assert len(sources) == 1, (name, sources)
        assert "completed_writes_before_cut('write', " in sources[0], (name, sources)
        assert sources[0].endswith(" + 1"), (name, sources)


def test_live_cross_check_validates_interrupted_operation_fields_in_untouched_mode():
    """Item 186 AT1, AT2, AT3: live cross-check rejects mismatched or missing interrupted op even when retained bytes match."""
    ns = _runtime_functions("_evaluate_replay_cross_check_live_cut")
    cal_writes = [
        (1, 0x00, 0x1122334455667788, 8),
        (2, 0x08, 0xAABBCCDDEEFF0011, 8),
    ]
    cal_erases = [
        {"erase_index": 1, "flash_offset": 0x100, "writes_at_this_point": 2, "erase_size": 0x1000},
    ]
    ns.update({
        "_base_fault_type_code": lambda value: value,
        "_replay_cross_check_expected_traces": lambda: (list(cal_writes), list(cal_erases)),
        "first_pre_cut_trace_difference": first_pre_cut_trace_difference,
        "first_persistent_difference": first_persistent_difference,
        "format_replay_cross_check_error": format_replay_cross_check_error,
    })

    retained = b"\xFF" * 16
    expected_state = PersistentState.from_bytes(retained, base_address=0x00400000)

    # AT1: w[0] in untouched mode rejects mismatched payload, offset, width, or missing live entry.
    for bad_live_writes in (
        [(1, 0x00, 0x99AABBCCDDEEFF00, 8)],  # different intended payload
        [(1, 0x08, 0x1122334455667788, 8)],  # different offset/address
        [(1, 0x00, 0x11223344, 4)],          # different width
        [],                                  # omitted interrupted write
    ):
        status = ns["_evaluate_replay_cross_check_live_cut"](
            0, "w", expected_state, True, retained, (),
            {"writes": bad_live_writes, "erases": []},
            "python",
        )
        assert status["matched"] is False
        assert status["error_kind"] == "interrupted_operation_diverged"
        assert status["first_difference"]["kind"] == "interrupted_operation_diverged"
        assert status["first_difference"]["operation"] == "write"

    # AT2: w[1] in untouched mode where write 1 matches and only write 2's intended bytes differ.
    status_w1 = ns["_evaluate_replay_cross_check_live_cut"](
        1, "w", expected_state, True, retained, (),
        {
            "writes": [
                (1, 0x00, 0x1122334455667788, 8),
                (2, 0x08, 0x0102030405060708, 8),
            ],
            "erases": [],
        },
        "python",
    )
    assert status_w1["matched"] is False
    assert status_w1["error_kind"] == "interrupted_operation_diverged"
    assert status_w1["first_difference"]["expected"]["write_index"] == 2
    assert status_w1["first_difference"]["observed"]["write_index"] == 2

    # AT3: Matching interrupted operation passes for both w[0] and w[1].
    status_ok0 = ns["_evaluate_replay_cross_check_live_cut"](
        0, "w", expected_state, True, retained, (),
        {"writes": [(1, 0x00, 0x1122334455667788, 8)], "erases": []},
        "python",
    )
    assert status_ok0["matched"] is True

    status_ok1 = ns["_evaluate_replay_cross_check_live_cut"](
        1, "w", expected_state, True, retained, (),
        {"writes": list(cal_writes), "erases": []},
        "python",
    )
    assert status_ok1["matched"] is True

    # Erase cut e[0] also validates interrupted erase fields (offset, writes_at_this_point, erase_size).
    for bad_live_erases in (
        [{"erase_index": 1, "flash_offset": 0x200, "writes_at_this_point": 2, "erase_size": 0x1000}],
        [{"erase_index": 1, "flash_offset": 0x100, "writes_at_this_point": 1, "erase_size": 0x1000}],
        [{"erase_index": 1, "flash_offset": 0x100, "writes_at_this_point": 2, "erase_size": 0x2000}],
        [],
    ):
        status_e_bad = ns["_evaluate_replay_cross_check_live_cut"](
            0, "e", expected_state, True, retained, (),
            {"writes": list(cal_writes), "erases": bad_live_erases},
            "computed_erase",
        )
        assert status_e_bad["matched"] is False
        assert status_e_bad["error_kind"] == "interrupted_operation_diverged"
        assert status_e_bad["first_difference"]["operation"] == "erase"

    status_e_ok = ns["_evaluate_replay_cross_check_live_cut"](
        0, "e", expected_state, True, retained, (),
        {"writes": list(cal_writes), "erases": list(cal_erases)},
        "computed_erase",
    )
    assert status_e_ok["matched"] is True


def _execute_fault_cross_check_harness():
    """run_execute_fault and its cross-check helpers over a fake fast backend."""
    ns = _runtime_functions(
        "_start_point_budget",
        "_clear_point_budget",
        "_point_budget_remaining_s",
        "_point_budget_elapsed_s",
        "_point_budget_is_exceeded",
        "_point_budget_timeout_reason",
        "_replay_cross_check_not_run_status",
        "_evaluate_replay_cross_check_live_cut",
        "_replay_cross_check_failure_result",
        "_run_replay_cross_check_live_cut",
        "run_execute_fault",
        "collect_mram_fault_evidence",
        "collect_mram_erase_fault_evidence",
        "_capture_fault_flash",
        "_snapshot_current_flash",
    )

    clock = [100.0]

    class _FakeTime:
        @staticmethod
        def time():
            return clock[0]

    flash_bytes = b"\xFF" * 16
    cal_writes = [(1, 0x00, 0x11223344, 4)]
    cal_erases = [(0x00, 0, 16)]

    state = {
        "injected": False,
        "p1_status": {},
        "live_trace": {"writes": [], "erases": []},
        "live_snapshot": flash_bytes,
    }

    fake_cpu = type("Cpu", (), {"IsHalted": False, "GetRegisterUnsafe": lambda self, _r: 0x08000000})()
    fake_bus = type("Bus", (), {"ReadDoubleWord": lambda self, _a: 0x08000000})()
    fake_monitor = type("Monitor", (), {"Machine": {"sysbus.cpu": fake_cpu}})()
    fake_flash = type(
        "Flash",
        (),
        {
            "Flash": type("Mem", (), {"ReadBytes": lambda self, _o, n: state["live_snapshot"][:n]})(),
            "FlashSize": len(flash_bytes),
            "FaultFlashSnapshot": None,
        },
    )()

    def fake_run_until_done(*_a, **_kw):
        # Advance simulated wall time if this scenario consumes budget.
        advance = state.get("advance_s", 0.0)
        if advance:
            clock[0] += advance
        return dict(state["p1_status"])

    def fake_evaluate_boot_outcome(_vtor, _pc, fault_injected=False, effective_criteria=None, p2_status=None):
        signals = {}
        if isinstance(p2_status, dict) and p2_status.get("point_budget_exceeded"):
            signals["point_budget_exceeded"] = True
            return "timeout", None, signals
        return "success", "exec", signals

    def fake_build_fault_result(
        fault_at,
        fault_type,
        fault_injected,
        fault_address,
        actual_writes,
        signals,
        boot_outcome="unknown",
        boot_slot=None,
        eff_criteria=None,
        p2_status=None,
        extra_fields=None,
        **_kw,
    ):
        row = {
            "fault_at": int(fault_at),
            "fault_requested": int(fault_at),
            "fault_type": str(fault_type),
            "fault_injected": bool(fault_injected),
            "fault_address": "0x{:08X}".format(int(fault_address)),
            "actual_writes": int(actual_writes),
            "boot_outcome": boot_outcome,
            "boot_slot": boot_slot,
            "fault_class": "incomplete" if boot_outcome == "timeout" else "recovered",
            "signals": dict(signals),
        }
        if extra_fields:
            row.update(extra_fields)
        if (isinstance(p2_status, dict) and p2_status.get("point_budget_exceeded")) or ns[
            "_point_budget_is_exceeded"
        ]():
            row["timeout"] = True
            row["point_budget_exceeded"] = True
            row["signals"]["point_budget_exceeded"] = True
            row["point_budget_s"] = float(ns["point_budget_s"])
            row["point_elapsed_s"] = round(ns["_point_budget_elapsed_s"](), 3)
            row["boot_outcome"] = "timeout"
            row["fault_class"] = "incomplete"
        return row

    ns.update(_runtime_helper_imports("recovery_state"))
    ns.update(
        {
            "_time": _FakeTime(),
            "point_budget_s": 1.0,
            "_active_point_start_t": None,
            "_active_point_deadline": None,
            "_active_point_budget_exceeded": False,
            "PersistentState": PersistentState,
            "_writeback_snapshot_reconstruction_status": None,
            "trace_replay_cross_check_every": 1,
            "replay_cross_check_selected": replay_cross_check_selected,
            "_replay_storage_geometry": lambda: (0x00400000, len(flash_bytes), 16, 0xFF),
            "_replay_cross_check_expected_traces": lambda: (list(cal_writes), list(cal_erases)),
            "first_pre_cut_trace_difference": first_pre_cut_trace_difference,
            "first_persistent_difference": first_persistent_difference,
            "format_replay_cross_check_error": format_replay_cross_check_error,
            "reset_verification_probes": lambda: None,
            "log": lambda _msg: None,
            "as_int": int,
            "fmt_u32": lambda v: "0x{:08X}".format(int(v)),
            "to_py_bytes": bytes,
            "_base_fault_type_code": lambda v: v,
            "_I2C_WIRE_CODE_TO_FAULT_TYPE": {},
            "_OTP_WIRE_CODES": (),
            "_WRITE_FAULT_MODE": {"w": 0, "b": 1},
            "backend": {"kind": "fast", "data": fake_flash},
            "monitor": fake_monitor,
            "bus": fake_bus,
            "max_writes_cap": 1000,
            "mram_torn_word": "half",
            "include_erase_fault_points": True,
            "success_marker_addr": 0,
            "writeback_active": lambda: False,
            "get_effective_criteria": lambda _ft: {},
            "restore_phase1_baseline": lambda: None,
            "capture_metadata_delta_snapshot": lambda: None,
            "_fault_uses_rc_injection_return_hook": lambda _ft: False,
            "reset_rc_injection_state": lambda enabled=False: None,
            "reset_nvmc_for_sweep": lambda: None,
            "_enable_replay_cross_check_live_trace": lambda: {"token": 1},
            "_finish_replay_cross_check_live_trace": lambda _ctx: dict(state["live_trace"]),
            "get_total_erases": lambda: 0,
            "get_total_writes": lambda: 1 if state["injected"] else 0,
            "arm_erase_fault": lambda *_a, **_kw: None,
            "arm_fault": lambda *_a, **_kw: None,
            "disarm_write_fault": lambda: None,
            "disarm_erase_fault": lambda: None,
            "disarm_fault": lambda: None,
            "arm_vtor_watchpoint": lambda: None,
            "disarm_vtor_watchpoint": lambda: None,
            "phase1_wall_timeout": lambda default_s=4.0: default_s,
            "phase1_max_iters": lambda default_s=4.0: 100,
            "_copy_on_boot_vtor_settle_iters": lambda: 0,
            "_last_phase1_setup_detail": None,
            "run_until_done": fake_run_until_done,
            "was_fault_injected": lambda: state["injected"],
            "get_last_write_address": lambda: 0x00400000,
            "_snapshot_mram_fault_uncorrectable_offsets": lambda: [],
            "_snapshot_mram_fault_uncorrectable_addresses": lambda: [],
            "evaluate_boot_outcome": fake_evaluate_boot_outcome,
            "_attach_uncorrectable_read_signals": lambda *_a, **_kw: None,
            "merge_stop_status_signals": lambda signals, prefix, st: signals.update(
                {f"{prefix}_stop_reason": st.get("reason")}
            ),
            "_build_fault_result": fake_build_fault_result,
        }
    )

    return {
        "ns": ns,
        "state": state,
        "fake_flash": fake_flash,
        "flash_bytes": flash_bytes,
        "cal_erases": cal_erases,
    }


@pytest.mark.parametrize("kind", ["mram", "fast", "slow"])
@pytest.mark.parametrize("code", ["w", "e", "a"])
def test_single_cut_rejects_a_missing_frozen_snapshot(kind, code):
    harness = _execute_fault_cross_check_harness()
    ns, model = harness["ns"], harness["fake_flash"]
    model.Nvm = model
    model.Size = model.FlashSize
    model.ReadBytes = model.Flash.ReadBytes
    ns["backend"]["kind"] = kind
    harness["state"]["injected"] = True
    result = ns["run_execute_fault"](2, code)
    assert result.get("infrastructure_error") is True
    assert result["error_kind"] == "missing_power_cut_snapshot"
    assert kind in result["error"]
    assert "single" in result["error"] and "at 2" in result["error"]


def test_live_replay_cross_check_keeps_the_missing_cut_snapshot_error():
    harness = _execute_fault_cross_check_harness()
    harness["state"]["injected"] = True
    status = harness["ns"]["_run_replay_cross_check_live_cut"](
        2, "w", harness["fake_flash"].Flash.ReadBytes(0, harness["fake_flash"].FlashSize),
        (), "python",
    )
    assert status["matched"] is False
    assert status["error_kind"] == "live_check_error"
    assert "backend fast single program cut at 2" in status["error"]
    assert "missing frozen power-cut snapshot" in status["error"]


@pytest.mark.parametrize("code,injected", [("w", False), ("b", True)])
def test_single_non_cut_uses_current_memory_without_a_frozen_snapshot(code, injected):
    harness = _execute_fault_cross_check_harness()
    harness["state"]["injected"] = injected
    ns = harness["ns"]
    ns["trace_data_loaded"] = []
    result = ns["run_execute_fault"](2, code)
    assert not result.get("infrastructure_error")
    assert result["fault_injected"] is injected
    harness["state"]["injected"] = True
    assert ns["run_execute_fault"](2, "w").get("error_kind") == "missing_power_cut_snapshot"


@pytest.mark.parametrize("stop_reason", ["fault_fired", "vtor_captured"])
@pytest.mark.parametrize("raw_restore", [False, True])
@pytest.mark.parametrize("drop_restore", [False, True])
def test_slow_program_recovery_verifies_the_frozen_image_after_provisioning(stop_reason, raw_restore, drop_restore):
    harness = _execute_fault_cross_check_harness()
    ns, model, state = harness["ns"], harness["fake_flash"], harness["state"]
    frozen = model.Flash.ReadBytes(0, model.FlashSize)
    model.FaultFlashSnapshot = frozen
    model.Nvm = model
    model.Size = model.FlashSize
    def write_bytes(offset, image, start, count):
        if not drop_restore:
            current = bytearray(state['live_snapshot'])
            current[offset:offset + count] = image[start:start + count]
            state['live_snapshot'] = bytes(current)

    if raw_restore:
        model.RestoreSnapshotRaw = lambda image: write_bytes(0, image, 0, len(image))
    else:
        model.WriteBytes = write_bytes
    model.ReadBytes = lambda offset, count: state['live_snapshot'][offset:offset + count]
    ns["backend"]["kind"] = "slow"
    ns["monitor"].Parse = lambda command: None
    state.update(injected=True, p1_status={"reason": stop_reason})
    observed = []
    ns.update({
        "include_erase_fault_points": False,
        "_capture_recovery_marker_precondition": lambda: None,
        "_machine_reset": lambda **kwargs: None,
        "_clear_volatile_memory": lambda: None,
        "_verify_recovery_marker_cleared": lambda: None,
        "_bus_load_elf": lambda path: state.update(live_snapshot=bytes(model.Size)),
        "bootloader_elf": "boot.elf", "image_exec_path": "", "image_staging_path": "",
        "prime_bootloader_entry": lambda: None,
        "collect_semantic_state": lambda context: None,
        "reset_nvmc_for_recovery": lambda: None,
        "_run_recovery_boot_until_done": lambda *args, **kwargs: (
            observed.append(state["live_snapshot"]) or {"reason": "vtor_captured"}
        ),
        "phase2_wall_timeout_s": 1, "phase2_time_slice": "0.01",
        "_hash_bypass_active": False,
    })
    if drop_restore:
        with pytest.raises(RuntimeError) as error:
            ns["run_execute_fault"](2, "w")
        assert error.value.fatal_provisioning is True
        assert observed == []
    else:
        result = ns["run_execute_fault"](2, "w")
        assert observed == [frozen]
        assert result["fault_injected"] is True


def _run_replay_entry(tmp_path, mode, scenario):
    """Replay the same cut with a live cross-check and two distinct VTOR writes."""
    from types import SimpleNamespace

    from boot_cycle_analysis import analyze_boot_cycles
    from test_runtime_fault_sweep_loader import load_runtime_symbols
    from writeback_reconstruction import write_trace_csv_header

    harness = _execute_fault_cross_check_harness()
    live = harness["ns"]
    flash = harness["fake_flash"]
    flash.PageSize = len(harness["flash_bytes"])
    flash.EraseFill = 0xFF
    storage = bytearray(harness["flash_bytes"])
    flash.Flash.ReadBytes = lambda offset, length: storage[offset:offset + length]
    flash.Flash.WriteBytes = lambda offset, data: storage.__setitem__(slice(offset, offset + len(data)), data)
    flash.FaultFlashSnapshot = harness["flash_bytes"]
    writes, erases = live["_replay_cross_check_expected_traces"]()
    csv_path = tmp_path / "writes.csv"
    csv_path.write_text(
        write_trace_csv_header(has_width=True) + "\n"
        + "".join(",".join(map(str, row)) + "\n" for row in writes)
    )
    binary = tmp_path / "writes.bin"
    binary.write_bytes(b"".join(struct.pack("<III", *row[:3]) for row in writes))
    engine = SimpleNamespace(
        LastFaultEncountered=True, LastFaultAddress=live["get_last_write_address"](),
        Replay=lambda path, stop_at: stop_at - 1,
    )
    harness["state"].update(
        injected=scenario != "budget",
        advance_s=2 if scenario == "budget" else 0,
        live_trace={"writes": writes, "erases": erases},
    )
    if scenario == "mismatch":
        index, offset, value, width = writes[0]
        harness["state"]["live_trace"]["writes"] = [(index, offset, value ^ 1, width)]

    boots = []

    def run_boot(cpu, label, **kwargs):
        boots.append(label)
        slot = "staging" if kwargs.get("followup_cycle") else "exec"
        ns["on_vtor_write"](ns["slot_ranges"][slot][0])
        return {"reason": "vtor_captured", "iters": 1}

    ns = load_runtime_symbols({
        "run_trace_replay_fault_native", "run_trace_replay_fault",
        "_trace_replay_recovery_decision", "_evaluate_trace_replay_recovery",
        "_native_write_trace_is_safe", "_validate_native_write_trace_binary",
        "load_trace_data", "_build_trace_replay_power_loss_snapshot",
        "_trace_replay_read_value", "_trace_replay_erase_region",
        "_validated_writeback_trace", "_writeback_legacy_trace_width", "_writeback_flash_size",
        "arm_vtor_watchpoint", "disarm_vtor_watchpoint", "on_vtor_write",
        "evaluate_boot_outcome", "recovery_failure_outcome", "classify_fault_result",
        "normalize_signal_token", "merge_stop_status_signals", "_build_fault_result",
        "build_cycle_record", "run_followup_boot_cycles", "_continue_followup_boot_cycles",
        "_boot_followup_cycle", "analyze_boot_cycles", "set_multiboot_cycles_run",
    }, live)
    ns.update(_runtime_helper_imports("boot_outcomes", "writeback_reconstruction"))
    ns.update(
        struct=struct, to_clr_bytes=bytes,
        trace_file_path=str(csv_path), trace_file_bin_path=str(binary) if mode == "native" else "",
        erase_trace_file_path="", erase_trace_file_bin_path="", erase_trace_loaded=[],
        trace_data_loaded=None, torn_word_explicit=False, durability_model="direct",
        _TRACE_REPLAY_SUPPORTED_FAULT_TYPES={"w"}, _TRACE_REPLAY_WRITE_FAULT_TYPES=set(),
        ensure_trace_replay_engine=lambda: engine, reload_images_cached=lambda: None,
        _mram_uncorrectable_target=lambda: None,
        _hash_bypass_active=False, phase2_wall_timeout_s=5, phase2_time_slice="0.01",
        _last_recovery_setup_detail=None, reset_nvmc_for_recovery=lambda: None,
        restore_flash_and_boot=lambda data: boots.append("restore"), run_until_done=run_boot,
        postmortem_dump_no_boot=False, resume_trace_no_boot=False,
        boot_cycles=2, run_boot_cycle_hook=lambda *args: None, expected_rollback_at_cycle=None,
        _load_boot_cycle_analysis=lambda: analyze_boot_cycles,
        slot_ranges={"exec": (0x1000, 0x2000), "staging": (0x2000, 0x3000)},
        sticky_vtor={}, sticky_pc={}, success_vtor_slot="any", success_pc_slot="",
        success_image_hash=False, success_image_hash_slot="", allowed_image_hashes=[],
        success_otadata_expect=None, success_otadata_expect_scope="control",
        security_anti_rollback=False, max_reset_vector_offset=None,
        evaluate_structured_success_checks=lambda: {}, capture_boot_registers=lambda: {},
        collect_recovery_execution_evidence=lambda *args: {},
        collect_semantic_state=lambda ctx: None, merge_verification_probe_signals=lambda s: None,
        analyze_fault_snapshot=lambda *args, **kwargs: {},
        _apply_rc_injection_result_contract=lambda *args, **kwargs: None,
    )
    ns["arm_vtor_watchpoint"]()
    entry = "run_trace_replay_fault_native" if mode == "native" else "run_trace_replay_fault"
    live["_start_point_budget"](1.0)
    try:
        return ns[entry](0, "w"), boots
    finally:
        live["_clear_point_budget"]()


@pytest.mark.parametrize("mode", ["native", "python"])
def test_replay_budget_stop_skips_recovery(tmp_path, mode):
    row, boots = _run_replay_entry(tmp_path, mode, "budget")
    assert boots == []
    assert row["trace_replay_cross_check"]["checked"] is False
    assert row["signals"]["trace_replay_mode"] == mode
    assert row["boot_outcome"] == "timeout"
    assert row["recovery_skipped_reason"] == "point_budget_exceeded"
    assert row["signals"]["p2_iters"] == row["recovery_writes"] == 0
    assert len(row["boot_cycles"]) == 1


@pytest.mark.parametrize("mode", ["native", "python"])
def test_replay_evaluates_first_vtor_before_followup(tmp_path, mode):
    row, boots = _run_replay_entry(tmp_path, mode, "success")
    assert row["trace_replay_cross_check"]["matched"] is True
    assert row["signals"]["trace_replay_mode"] == mode
    assert row["boot_outcome"] == "success"
    assert row["boot_slot"] == "exec"
    assert row["signals"]["vtor_sticky"] is True
    assert row["recovery_writes"] == 1
    assert [cycle["boot_slot"] for cycle in row["boot_cycles"]] == ["exec", "staging"]
    label = "fp0_native_replay_p2" if mode == "native" else "fp0_replay_p2"
    assert boots == ["restore", label, "restore", f"fp0_{mode}_followup_1"]


def test_replay_cross_check_failure_agrees_across_backends(tmp_path):
    rows = []
    for mode in ("native", "python"):
        row, boots = _run_replay_entry(tmp_path, mode, "mismatch")
        assert boots == []
        assert row["error_kind"] == "trace_replay_cross_check_mismatch"
        assert row["infrastructure_error"] is True
        assert row["signals"].pop("trace_replay_mode") == mode
        assert row["trace_replay_cross_check"].pop("replay_mode") == mode
        rows.append(row)
    assert rows[0] == rows[1]


def test_cross_check_cut_point_budget_exceeded_vs_real_divergence():
    """Item 188 AT1 & AT2: over-budget cross-check cut reports point_budget_exceeded (not cross-check error); real divergence still fails closed."""
    harness = _execute_fault_cross_check_harness()
    ns = harness["ns"]
    state = harness["state"]
    fake_flash = harness["fake_flash"]
    flash_bytes = harness["flash_bytes"]
    cal_erases = harness["cal_erases"]
    expected_state = PersistentState.from_bytes(flash_bytes, base_address=0x00400000)

    # AT1a: Erase cross-check cut whose Phase 1 runs past 1s point budget before injection.
    state.update(
        {
            "injected": False,
            "advance_s": 1.25,
            "p1_status": {
                "reason": "wall_timeout(1.25s;point_budget)",
                "point_budget_exceeded": True,
            },
            "live_trace": {"writes": [], "erases": []},
        }
    )
    ns["_start_point_budget"](1.0)
    try:
        over_budget_row = ns["run_execute_fault"](
            0,
            fault_type="e",
            replay_cross_check_expected=expected_state,
            replay_cross_check_mode="computed_erase",
            replay_cross_check_only=False,
        )
    finally:
        ns["_clear_point_budget"]()

    assert over_budget_row["point_budget_exceeded"] is True
    assert over_budget_row["timeout"] is True
    assert over_budget_row["boot_outcome"] == "timeout"
    assert over_budget_row["fault_class"] == "incomplete"
    assert over_budget_row.get("error_kind") != "trace_replay_cross_check_error"
    assert over_budget_row.get("infrastructure_error") is not True
    assert over_budget_row.get("skip_reason") is None
    assert over_budget_row["trace_replay_cross_check"]["checked"] is False
    assert over_budget_row["trace_replay_cross_check"]["skipped_reason"] == "point_budget_exceeded"

    summary = summarize_runtime_sweep(
        [over_budget_row], expected_fault_points=1, expected_control_points=0
    )
    assert summary["timeout_points"] == 1
    assert summary["infrastructure_error_points"] == 0
    assert summary["point_counts"]["trace_replay_cross_checks"] == {
        "run": 0,
        "passed": 0,
        "failed": 0,
    }

    # AT1b: Write cross-check cut running via _run_replay_cross_check_live_cut over budget.
    ns["_start_point_budget"](1.0)
    try:
        live_status = ns["_run_replay_cross_check_live_cut"](
            0, "w", flash_bytes, (), "python"
        )
    finally:
        ns["_clear_point_budget"]()
    assert live_status["checked"] is False
    assert live_status["skipped_reason"] == "point_budget_exceeded"
    assert live_status.get("error_kind") != "live_cut_not_injected"

    # AT2a: Real divergence within budget (fault injected, live trace differs) still fails closed.
    state.update(
        {
            "injected": True,
            "advance_s": 0.1,
            "p1_status": {"reason": "fault_fired"},
            "live_trace": {
                "writes": [(1, 0x00, 0xDEADBEEF, 4)],
                "erases": list(cal_erases),
            },
            "live_snapshot": flash_bytes,
        }
    )
    fake_flash.FaultFlashSnapshot = flash_bytes
    ns["_start_point_budget"](1.0)
    try:
        diverged_row = ns["run_execute_fault"](
            0,
            fault_type="w",
            replay_cross_check_expected=expected_state,
            replay_cross_check_mode="python",
            replay_cross_check_only=False,
        )
    finally:
        ns["_clear_point_budget"]()
    assert diverged_row["infrastructure_error"] is True
    assert diverged_row["error_kind"] == "trace_replay_cross_check_mismatch"
    assert diverged_row.get("point_budget_exceeded") is not True
    assert diverged_row["trace_replay_cross_check"]["checked"] is True
    assert diverged_row["trace_replay_cross_check"]["matched"] is False
    assert diverged_row["trace_replay_cross_check"]["error_kind"] == "interrupted_operation_diverged"

    # AT2b: Non-budget missed injection within budget still reports trace_replay_cross_check_error.
    state.update(
        {
            "injected": False,
            "advance_s": 0.1,
            "p1_status": {"reason": "vtor_captured"},
            "live_trace": {"writes": [], "erases": []},
        }
    )
    ns["_start_point_budget"](1.0)
    try:
        missed_row = ns["run_execute_fault"](
            0,
            fault_type="e",
            replay_cross_check_expected=expected_state,
            replay_cross_check_mode="computed_erase",
            replay_cross_check_only=False,
        )
    finally:
        ns["_clear_point_budget"]()
    assert missed_row["infrastructure_error"] is True
    assert missed_row["error_kind"] == "trace_replay_cross_check_error"
    assert missed_row.get("point_budget_exceeded") is not True
    assert missed_row["trace_replay_cross_check"]["checked"] is True
    assert missed_row["trace_replay_cross_check"]["error_kind"] == "live_cut_not_injected"


def _rows_sharing_an_erase_cut(atomicity_outcome):
    """An interrupted_erase row and a multi_sector_atomicity row at erase index 0.

    The interrupted_erase row is a replayed cut whose live cross-check matches.
    The multi_sector_atomicity row runs live through run_execute_fault with a
    computed cross-check that either diverges or is skipped on point budget.
    """
    harness = _execute_fault_cross_check_harness()
    ns = harness["ns"]
    state = harness["state"]
    fake_flash = harness["fake_flash"]
    flash_bytes = harness["flash_bytes"]
    cal_erases = harness["cal_erases"]

    state.update(
        {
            "injected": True,
            "advance_s": 0.1,
            "p1_status": {"reason": "fault_fired"},
            "live_trace": {"writes": [], "erases": list(cal_erases)},
            "live_snapshot": flash_bytes,
        }
    )
    fake_flash.FaultFlashSnapshot = flash_bytes
    ns["_start_point_budget"](1.0)
    try:
        matched_status = ns["_run_replay_cross_check_live_cut"](
            0, "e", flash_bytes, (), "python"
        )
        assert matched_status["checked"] is True
        assert matched_status["matched"] is True
        # run_trace_replay_fault builds the replayed row and attaches the status.
        erase_row = ns["_build_fault_result"](
            0,
            "e",
            True,
            0x00400000,
            0,
            {"trace_replay_mode": "python"},
            boot_outcome="success",
            boot_slot="exec",
        )
        erase_row["trace_replay_cross_check"] = matched_status
    finally:
        ns["_clear_point_budget"]()

    if atomicity_outcome == "mismatch":
        # The computed state disagrees with what the live cut left.
        expected_state = PersistentState.from_bytes(
            b"\x00" + flash_bytes[1:], base_address=0x00400000
        )
        fake_flash.FaultFlashSnapshot = flash_bytes
    else:
        expected_state = PersistentState.from_bytes(flash_bytes, base_address=0x00400000)
        state.update(
            {
                "injected": False,
                "advance_s": 1.25,
                "p1_status": {
                    "reason": "wall_timeout(1.25s;point_budget)",
                    "point_budget_exceeded": True,
                },
            }
        )
    ns["_start_point_budget"](1.0)
    try:
        atomicity_row = ns["run_execute_fault"](
            0,
            fault_type="a",
            replay_cross_check_expected=expected_state,
            replay_cross_check_mode="computed_erase",
            replay_cross_check_only=False,
        )
    finally:
        ns["_clear_point_budget"]()
    for row in (erase_row, atomicity_row):
        assert row["trace_replay_cross_check"]["cut"]["kind"] == "erase"
        assert row["trace_replay_cross_check"]["cut"]["index"] == 0
    return [erase_row, atomicity_row]


def test_summary_fails_when_one_of_two_rows_sharing_an_erase_cut_mismatches():
    plan = select_replay_cross_check_cuts([0, 0], ["e", "a"], every=100)
    assert plan["erase"] == [0]
    rows = _rows_sharing_an_erase_cut("mismatch")

    summary = evaluate_replay_cross_check_summary(rows, cross_check_plan=plan)
    assert summary["status"] == "failed"
    assert summary["error_kind"] == "trace_replay_cross_check_failed"
    assert "erase:0" in summary["error"]
    assert summary["failed_cuts"] == [{"kind": "erase", "index": 0, "fault_type": "a"}]
    assert summary["selected"] == 2
    assert summary["checked"] == 2
    assert summary["matched"] == 1
    assert summary["failed"] == len(summary["failed_cuts"]) == 1

    # Row order does not decide the result.
    reversed_summary = evaluate_replay_cross_check_summary(
        list(reversed(rows)), cross_check_plan=plan
    )
    assert reversed_summary["status"] == "failed"
    assert reversed_summary["failed_cuts"] == summary["failed_cuts"]

    sweep = summarize_runtime_sweep(
        rows,
        expected_fault_points=2,
        expected_control_points=0,
        planned_fault_types=["e", "a"],
        trace_replay_cross_check_plan=plan,
    )
    assert sweep["trace_replay_cross_check"]["status"] == "failed"
    assert sweep["campaign_complete"] is False
    assert sweep["trace_replay_cross_check_error_kind"] == "trace_replay_cross_check_failed"

    # A failed cross-check is reported even when no plan is supplied.
    unplanned = evaluate_replay_cross_check_summary(rows)
    assert unplanned["status"] == "failed"
    assert unplanned["failed"] == len(unplanned["failed_cuts"]) == 1


def test_summary_lists_a_point_budget_skip_next_to_a_matched_row_on_the_same_erase_cut():
    plan = select_replay_cross_check_cuts([0, 0], ["e", "a"], every=100)
    rows = _rows_sharing_an_erase_cut("point_budget")

    summary = evaluate_replay_cross_check_summary(rows, cross_check_plan=plan)
    assert summary["status"] == "point_budget_exceeded"
    assert summary["error_kind"] == "trace_replay_cross_check_point_budget_exceeded"
    assert summary["point_budget_skipped_cuts"] == [
        {
            "kind": "erase",
            "index": 0,
            "fault_type": "a",
            "reason": "point_budget_exceeded",
        }
    ]
    assert summary["failed_cuts"] == []
    assert summary["missing_cuts"] == []
    assert summary["checked"] == summary["matched"] == 1
    assert summary["selected"] == summary["checked"] + len(
        summary["point_budget_skipped_cuts"]
    )


def test_sampled_default_cross_check_includes_later_cuts_and_records_indices_in_report(
    tmp_path, monkeypatch
):
    """Item 189 AT1: 9,000 program + 9,000 erase ops sampled to 12/kind checks >0 cuts and lists checked indices in report."""
    import audit_bootloader
    import base64
    from fault_plan import CalibrationInputs, build_fault_plan
    from renode_runner import CalibrationResult

    (tmp_path / "platform.repl").write_text('using "platforms/stm32f4_fast.repl"\n', encoding="utf-8")
    (tmp_path / "boot.elf").write_bytes(b"\x7fELF" + b"\x00" * 60)
    (tmp_path / "slot.bin").write_bytes(b"\x11" * 256)
    (tmp_path / "setup.resc").write_text("# setup\n", encoding="utf-8")
    (tmp_path / "suite.robot").write_text("*** Test Cases ***\n", encoding="utf-8")
    profile_path = tmp_path / "sampled_cross_check.yaml"
    profile_path.write_text(
        """
schema_version: 1
name: sampled_cross_check
platform: platform.repl
flash_backend: faultFlash
bootloader:
  elf: boot.elf
  entry: 0x08000000
setup_script: setup.resc
memory:
  sram: { start: 0x20000000, end: 0x20010000 }
  write_granularity: 4
  slots:
    exec: { base: 0x08000000, size: 0x4000 }
    staging: { base: 0x08004000, size: 0x4000 }
images:
  exec: slot.bin
  staging: slot.bin
success_criteria:
  vtor_in_slot: exec
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  sweep_strategy: full
  fault_types: [power_loss, interrupted_erase]
  include_erase_fault_points: true
  max_writes: auto
  max_writes_cap: 10000
expect:
  should_find_issues: false
""".strip()
        + "\n",
        encoding="utf-8",
    )

    profile = load_profile(profile_path, repo_root=tmp_path)
    plan = build_fault_plan(
        profile=profile,
        calibration=CalibrationInputs(max_writes=9000, total_erases=9000),
        max_cuts=24,
        repo_root=tmp_path,
    )
    prog_cuts = [
        fp for fp, ft in zip(plan.fault_points, plan.fault_types_list) if ft == "w"
    ]
    erase_cuts = [
        fp for fp, ft in zip(plan.fault_points, plan.fault_types_list) if ft == "e"
    ]
    assert len(prog_cuts) == 12
    assert len(erase_cuts) == 12
    # Confirm the exact failure mode: no sampled cut > 0 is divisible by default every=100.
    assert [c for c in prog_cuts if c > 0 and c % 100 == 0] == []
    assert [c for c in erase_cuts if c > 0 and c % 100 == 0] == []

    cc_plan = plan.trace_replay_cross_check_plan
    assert cc_plan is not None
    assert cc_plan["mode"] == "interval_with_later_cut_fallback"
    assert any(idx > 0 for idx in cc_plan["program"])
    assert any(idx > 0 for idx in cc_plan["erase"])
    assert cc_plan["program"][-1] == prog_cuts[-1]
    assert cc_plan["erase"][-1] == erase_cuts[-1]

    # End-to-end report assembly through audit_bootloader._main_single().
    cal_trace = tmp_path / "cal_writes.csv"
    cal_trace.write_text("write_index,flash_offset,value,width\n1,0,1,4\n", encoding="utf-8")
    cal_erase = tmp_path / "cal_erases.csv"
    cal_erase.write_text("flash_offset,writes_at_this_point,erase_size\n0,0,4096\n", encoding="utf-8")

    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda name: name)
    monkeypatch.setattr(
        audit_bootloader,
        "run_calibration",
        lambda **_kw: CalibrationResult(
            total_writes=9000,
            total_erases=9000,
            trace_file=str(cal_trace),
            erase_trace_file=str(cal_erase),
            trace_file_bin=None,
            erase_trace_file_bin=None,
            stop_reason="vtor_captured",
            elapsed_s=0.1,
            emulated_s=0.1,
        ),
    )

    def fake_sweep(**kwargs):
        robot_vars = list(kwargs.get("robot_vars") or ())
        selected_cuts = None
        for var in robot_vars:
            if isinstance(var, str) and var.startswith("TRACE_REPLAY_CROSS_CHECK_CUTS_B64:"):
                raw = base64.b64decode(var.split(":", 1)[1]).decode("utf-8")
                decoded = json.loads(raw)
                selected_cuts = {
                    "program": set(decoded.get("program") or ()),
                    "erase": set(decoded.get("erase") or ()),
                }
        assert selected_cuts is not None
        rows = [
            {
                "fault_at": -1,
                "fault_type": "w",
                "is_control": True,
                "fault_injected": False,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": {},
            }
        ]
        for fp, ft in zip(kwargs["fault_points"], kwargs["fault_types_list"]):
            kind = "erase" if ft in ("e", "a") else "program"
            row = {
                "fault_at": int(fp),
                "fault_requested": int(fp),
                "fault_type": str(ft),
                "operation_kind": kind,
                "fault_injected": True,
                "fault_class": "recovered",
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": {},
            }
            if replay_cross_check_selected(
                fp, 100, cut_kind=kind, selected_cuts=selected_cuts
            ):
                row["trace_replay_cross_check"] = {
                    "checked": True,
                    "matched": True,
                    "cut": {"kind": "erase" if kind == "erase" else "write", "index": int(fp), "fault_type": str(ft)},
                }
            rows.append(row)
        return rows

    monkeypatch.setattr(audit_bootloader, "run_runtime_sweep", fake_sweep)
    monkeypatch.setenv("TARDIGRADE_DISABLE_SESSION_REUSE", "1")
    out_report = tmp_path / "report.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--repo-root",
            str(tmp_path),
            "--robot-suite",
            "suite.robot",
            "--renode-test",
            "renode-test",
            "--max-cuts",
            "24",
            "--output",
            str(out_report),
            "--results-dir",
            str(tmp_path / "results"),
        ],
    )
    rc = audit_bootloader._main_single()
    assert rc == 0
    report = json.loads(out_report.read_text(encoding="utf-8"))
    cc_report = report["trace_replay_cross_check"]
    assert cc_report["planned_indices"]["program"] == cc_plan["program"]
    assert cc_report["planned_indices"]["erase"] == cc_plan["erase"]
    assert cc_report["checked_indices"]["program"] == cc_plan["program"]
    assert cc_report["checked_indices"]["erase"] == cc_plan["erase"]
    assert any(idx > 0 for idx in cc_report["checked_indices"]["program"])
    assert any(idx > 0 for idx in cc_report["checked_indices"]["erase"])
    assert report["summary"]["runtime_sweep"]["trace_replay_cross_check_checked_indices"] == {
        "program": cc_plan["program"],
        "erase": cc_plan["erase"],
    }
    assert report["summary"]["runtime_sweep"]["point_counts"]["trace_replay_cross_checks"] == {
        "run": len(cc_plan["program"]) + len(cc_plan["erase"]),
        "passed": len(cc_plan["program"]) + len(cc_plan["erase"]),
        "failed": 0,
    }


def test_position_based_cross_check_selection_every_sampled(tmp_path):
    """Item 189 AT2: every_sampled: 4 over 12 sampled cuts checks positions 0, 4, and 8 regardless of operation indices."""
    # Deliberately place multiples of 100 at non-multiple-of-4 positions (1, 2, 5, 7)
    # and non-multiples of 100 at positions 0, 4, 8 to prove absolute indices are ignored.
    prog_indices = [7, 100, 200, 313, 419, 500, 611, 700, 823, 911, 1009, 1117]
    erase_indices = [13, 100, 300, 401, 521, 600, 709, 800, 937, 1021, 1103, 1213]
    fault_points = prog_indices + erase_indices
    fault_types = ["w"] * 12 + ["e"] * 12

    plan = select_replay_cross_check_cuts(
        fault_points=fault_points,
        fault_types_list=fault_types,
        every=100,
        config={"every_sampled": 4},
    )
    assert plan["mode"] == "position"
    assert plan["program_positions"] == [0, 4, 8]
    assert plan["erase_positions"] == [0, 4, 8]
    assert plan["program"] == [prog_indices[0], prog_indices[4], prog_indices[8]]
    assert plan["erase"] == [erase_indices[0], erase_indices[4], erase_indices[8]]

    # Verify runtime selection helper honors the selected cuts per kind.
    selected_map = {"program": set(plan["program"]), "erase": set(plan["erase"])}
    assert [
        pos for pos, idx in enumerate(prog_indices)
        if replay_cross_check_selected(idx, 100, cut_kind="write", selected_cuts=selected_map)
    ] == [0, 4, 8]
    assert [
        pos for pos, idx in enumerate(erase_indices)
        if replay_cross_check_selected(idx, 100, cut_kind="erase", selected_cuts=selected_map)
    ] == [0, 4, 8]

    # Also test {first: true, last: true, every_sampled: 4} and profile YAML parsing.
    plan_fl = select_replay_cross_check_cuts(
        fault_points=fault_points,
        fault_types_list=fault_types,
        every=100,
        config={"first": True, "last": True, "every_sampled": 4},
    )
    assert plan_fl["program_positions"] == [0, 4, 8, 11]
    assert plan_fl["erase_positions"] == [0, 4, 8, 11]

    # Profile YAML validation for fault_sweep.trace_replay_cross_check.
    (tmp_path / "platform.repl").write_text('using "platforms/stm32f4_fast.repl"\n', encoding="utf-8")
    (tmp_path / "boot.elf").write_bytes(b"\x7fELF" + b"\x00" * 60)
    (tmp_path / "slot.bin").write_bytes(b"\x11" * 256)
    (tmp_path / "setup.resc").write_text("# setup\n", encoding="utf-8")
    base_yaml = """
schema_version: 1
name: pos_cc_profile
platform: platform.repl
flash_backend: faultFlash
bootloader:
  elf: boot.elf
  entry: 0x08000000
setup_script: setup.resc
memory:
  sram: { start: 0x20000000, end: 0x20010000 }
  write_granularity: 4
  slots:
    exec: { base: 0x08000000, size: 0x4000 }
    staging: { base: 0x08004000, size: 0x4000 }
images:
  exec: slot.bin
  staging: slot.bin
success_criteria:
  vtor_in_slot: exec
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  fault_types: [power_loss, interrupted_erase]
  include_erase_fault_points: true
  trace_replay_cross_check:
    every_sampled: 4
expect:
  should_find_issues: false
""".strip() + "\n"
    prof_path = tmp_path / "profile.yaml"
    prof_path.write_text(base_yaml, encoding="utf-8")
    loaded = load_profile(prof_path, repo_root=tmp_path)
    assert loaded.fault_sweep.trace_replay_cross_check is not None
    assert loaded.fault_sweep.trace_replay_cross_check.every_sampled == 4
    assert loaded.fault_sweep.trace_replay_cross_check.first is None
    assert loaded.fault_sweep.trace_replay_cross_check.last is None

    bad_path = tmp_path / "bad_profile.yaml"
    bad_path.write_text(
        base_yaml.replace("every_sampled: 4", "every_sampled: -2"), encoding="utf-8"
    )
    with pytest.raises(ProfileError, match="trace_replay_cross_check"):
        load_profile(bad_path, repo_root=tmp_path)


def test_configured_replay_cross_checks_enforce_execution_report_counts_and_handle_all_live(
    tmp_path,
):
    """Item 192 AT1, AT2, AT3: enforce selected cross-checks when replayed, pass as not_applicable when all live, and report counts."""
    from audit_report import compute_verdict

    (tmp_path / "platform.repl").write_text('using "platforms/stm32f4_fast.repl"\n', encoding="utf-8")
    (tmp_path / "boot.elf").write_bytes(b"\x7fELF" + b"\x00" * 60)
    (tmp_path / "slot.bin").write_bytes(b"\x11" * 256)
    (tmp_path / "setup.resc").write_text("# setup\n", encoding="utf-8")
    profile_path = tmp_path / "first_last_cc.yaml"
    profile_path.write_text(
        """
schema_version: 1
name: first_last_cc
platform: platform.repl
flash_backend: faultFlash
bootloader:
  elf: boot.elf
  entry: 0x08000000
setup_script: setup.resc
memory:
  sram: { start: 0x20000000, end: 0x20010000 }
  write_granularity: 4
  slots:
    exec: { base: 0x08000000, size: 0x4000 }
    staging: { base: 0x08004000, size: 0x4000 }
images:
  exec: slot.bin
  staging: slot.bin
success_criteria:
  vtor_in_slot: exec
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  fault_types: [power_loss, interrupted_erase]
  include_erase_fault_points: true
  trace_replay_cross_check:
    first: true
    last: true
expect:
  should_find_issues: false
""".strip()
        + "\n",
        encoding="utf-8",
    )
    profile = load_profile(profile_path, repo_root=tmp_path)
    prog_cuts = [0, 5, 11]
    erase_cuts = [0, 3, 7]
    fault_points = prog_cuts + erase_cuts
    fault_types = ["w"] * len(prog_cuts) + ["e"] * len(erase_cuts)
    cc_plan = select_replay_cross_check_cuts(
        fault_points=fault_points,
        fault_types_list=fault_types,
        every=profile.fault_sweep.trace_replay_cross_check_every,
        config=profile.fault_sweep.trace_replay_cross_check,
    )
    assert cc_plan["program"] == [0, 11]
    assert cc_plan["erase"] == [0, 7]

    def _build_rows(*, replayed: bool, suppress=(), budget_skip=()):
        rows = [
            {
                "fault_at": -1,
                "fault_type": "w",
                "is_control": True,
                "fault_injected": False,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": {},
            }
        ]
        selected_set = {("program", i) for i in cc_plan["program"]} | {
            ("erase", i) for i in cc_plan["erase"]
        }
        for fp, ft in zip(fault_points, fault_types):
            kind = "erase" if ft == "e" else "program"
            replay_mode = (
                "python" if (replayed and kind == "program") else "execute"
            )
            row = {
                "fault_at": fp,
                "fault_requested": fp,
                "fault_type": ft,
                "operation_kind": kind,
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_class": "recovered",
                "signals": {"trace_replay_mode": replay_mode},
            }
            if replayed and (kind, fp) in selected_set:
                if (kind, fp) in suppress:
                    pass
                elif (kind, fp) in budget_skip:
                    row["timeout"] = True
                    row["point_budget_exceeded"] = True
                    row["boot_outcome"] = "timeout"
                    row["fault_class"] = "incomplete"
                    row["trace_replay_cross_check"] = {
                        "checked": False,
                        "matched": None,
                        "skipped_reason": "point_budget_exceeded",
                        "cut": {
                            "kind": "erase" if kind == "erase" else "write",
                            "index": fp,
                            "fault_type": ft,
                        },
                    }
                else:
                    row["trace_replay_cross_check"] = {
                        "checked": True,
                        "matched": True,
                        "cut": {
                            "kind": "erase" if kind == "erase" else "write",
                            "index": fp,
                            "fault_type": ft,
                        },
                    }
            rows.append(row)
        return rows

    # AT3: Normal replayed run reports 4 selected, 4 checked, 4 matched and passes.
    normal_summary = summarize_runtime_sweep(
        _build_rows(replayed=True),
        profile=profile,
        expected_fault_points=len(fault_points),
        expected_control_points=1,
        planned_fault_types=fault_types,
        trace_replay_cross_check_plan=cc_plan,
    )
    normal_cc = normal_summary["trace_replay_cross_check"]
    assert normal_cc["applicable"] is True
    assert normal_cc["status"] == "passed"
    assert normal_cc["selected"] == 4
    assert normal_cc["checked"] == 4
    assert normal_cc["matched"] == 4
    assert normal_cc["failed"] == 0
    assert normal_cc["error"] is None
    assert compute_verdict(normal_summary, profile.expect) == "PASS"

    # AT1: Selected but not run (last program cut 11 suppressed) fails verdict naming missing cross-check.
    missing_summary = summarize_runtime_sweep(
        _build_rows(replayed=True, suppress={("program", 11)}),
        profile=profile,
        expected_fault_points=len(fault_points),
        expected_control_points=1,
        planned_fault_types=fault_types,
        trace_replay_cross_check_plan=cc_plan,
    )
    missing_cc = missing_summary["trace_replay_cross_check"]
    assert missing_cc["applicable"] is True
    assert missing_cc["status"] == "missing"
    assert missing_cc["selected"] == 4
    assert missing_cc["checked"] == 3
    assert missing_cc["matched"] == 3
    assert missing_cc["missing_cuts"] == [{"kind": "program", "index": 11, "fault_type": "w"}]
    assert missing_cc["error_kind"] == "trace_replay_cross_check_missing"
    assert missing_summary["campaign_complete"] is False
    missing_verdict = compute_verdict(missing_summary, profile.expect)
    assert missing_verdict.startswith("FAIL")
    assert "trace_replay_cross_check_missing" in missing_verdict
    assert "program:11" in missing_verdict

    # Point-budget skip counts as its own named reason distinct from missing.
    budget_summary = summarize_runtime_sweep(
        _build_rows(replayed=True, budget_skip={("program", 11)}),
        profile=profile,
        expected_fault_points=len(fault_points),
        expected_control_points=1,
        planned_fault_types=fault_types,
        trace_replay_cross_check_plan=cc_plan,
    )
    budget_cc = budget_summary["trace_replay_cross_check"]
    assert budget_cc["status"] == "point_budget_exceeded"
    assert budget_cc["error_kind"] == "trace_replay_cross_check_point_budget_exceeded"
    assert budget_cc["missing_cuts"] == []
    assert budget_cc["point_budget_skipped_cuts"] == [
        {"kind": "program", "index": 11, "fault_type": "w", "reason": "point_budget_exceeded"}
    ]
    budget_verdict = compute_verdict(budget_summary, profile.expect)
    assert budget_verdict.startswith("FAIL")
    assert "trace_replay_cross_check_point_budget_exceeded" in budget_verdict
    assert "program:11" in budget_verdict

    # AT2: All live (no replayed cuts) passes and reports cross-checks as not applicable.
    live_summary = summarize_runtime_sweep(
        _build_rows(replayed=False),
        profile=profile,
        expected_fault_points=len(fault_points),
        expected_control_points=1,
        planned_fault_types=fault_types,
        trace_replay_cross_check_plan=cc_plan,
    )
    live_cc = live_summary["trace_replay_cross_check"]
    assert live_cc["applicable"] is False
    assert live_cc["status"] == "not_applicable"
    assert live_cc["reason"] == "no_replayed_cuts"
    assert live_cc["selected"] == 0
    assert live_cc["checked"] == 0
    assert live_cc["matched"] == 0
    assert live_cc["error"] is None
    assert live_summary["campaign_complete"] is True
    assert compute_verdict(live_summary, profile.expect) == "PASS"




# The first operations of a calibration export, in the tuples calibration holds
# before it writes the trace CSVs: (write_index, flash_offset, value, width,
# pc) and (erase_index, flash_offset, writes_at_this_point, erase_size, pc).
_CALIBRATION_WRITES = (
    (1, 483288, 4294967042, 4, 0x00003F16),
    (2, 483280, 37200, 4, 0x00003F16),
    (3, 483312, 4086678135, 4, 0x00003F16),
    (4, 483316, 2146423392, 4, 0x00003F16),
    (5, 483320, 256922165, 4, 0x00003F16),
    (6, 483324, 2155460140, 4, 0x00003F16),
    (7, 470992, 4294967041, 4, 0x00003F16),
    (8, 470996, 4294967041, 4, 0x00003F16),
    (9, 471000, 4294967041, 4, 0x00003F16),
    (10, 471004, 4294967041, 4, 0x00003F16),
    (11, 24576, 454742019, 4, 0x00003F16),
    (12, 24580, 459257602, 4, 0x00003F16),
    (13, 24584, 673903373, 4, 0x00003F16),
)
_CALIBRATION_ERASES = (
    (1, 479232, 0, 4096, 0x00003F3C),
    (2, 475136, 0, 4096, 0x00003F3C),
    (3, 471040, 0, 4096, 0x00003F3C),
    (4, 466944, 0, 4096, 0x00003F3C),
    (5, 962560, 6, 4096, 0x00003F3C),
    (6, 958464, 6, 4096, 0x00003F3C),
    (7, 954368, 6, 4096, 0x00003F3C),
    (8, 950272, 6, 4096, 0x00003F3C),
    (9, 40960, 6, 4096, 0x00003F3C),
    (10, 36864, 7, 4096, 0x00003F3C),
    (11, 32768, 8, 4096, 0x00003F3C),
    (12, 28672, 9, 4096, 0x00003F3C),
    (13, 24576, 10, 4096, 0x00003F3C),
)
_CALIBRATION_FLASH_SIZE = 0x100000
_CALIBRATION_PAGE_SIZE = 0x1000
_SWAP_PROGRESS_PROFILE = (
    ROOT / "profiles" / "mcuboot_head_move_nrf52_upgrade_multifault_selftest.yaml"
)


class _CalibratedBootFlash:
    """Fast-flash stand-in that runs the calibrated boot up to an armed write.

    It counts, traces and cuts writes the way the fault tracker does: every
    write advances TotalWordWrites and is traced, an erase records the write
    count it begins at, and the write whose count equals FaultAtWordWrite is
    left unprogrammed while the flash is snapshotted and the boot stops.
    """

    def GetType(self):
        return type("PeripheralType", (), {"Name": "NRF52NVMC"})()

    FlashBaseAddress = 0
    FlashSize = _CALIBRATION_FLASH_SIZE
    PageSize = _CALIBRATION_PAGE_SIZE
    EraseFill = 0xFF
    _DISARMED = 0x7FFFFFFF

    def __init__(self):
        self._baseline = bytes(range(256)) * (self.FlashSize // 256)
        self._image = bytearray(self._baseline)
        self._write_trace = []
        self._erase_trace = []
        self.WriteTraceEnabled = False
        self.EraseTraceEnabled = False
        self.armed_at = []
        self.Flash = self
        self.reset_counters()

    def restore_baseline(self):
        self._image = bytearray(self._baseline)

    def reset_counters(self):
        self.TotalWordWrites = 0
        self.TotalPageErases = 0
        self.WriteFaultMode = 0
        self.FaultAtWordWrite = self._DISARMED
        self.FaultFired = False
        self.EraseFaultFired = False
        self.DriverErrorFired = False
        self.FaultFlashSnapshot = None

    def __setattr__(self, name, value):
        if name == "FaultAtWordWrite" and value != self._DISARMED:
            self.armed_at.append(int(value))
        object.__setattr__(self, name, value)

    def ReadBytes(self, offset, count):
        return bytes(self._image[offset : offset + count])

    def WriteBytes(self, offset, data):
        self._image[offset : offset + len(data)] = bytes(data)

    def WriteTraceClear(self):
        self._write_trace = []

    def EraseTraceClear(self):
        self._erase_trace = []

    def WriteTraceToString(self):
        return "".join(
            "{}:{}:{}:{}:0x{:08X}\n".format(*record) for record in self._write_trace
        )

    def EraseTraceToString(self):
        return "".join(
            "{}:{}:{}:{}:0x{:08X}\n".format(*record) for record in self._erase_trace
        )

    def _erase(self, offset, size, pc):
        self.TotalPageErases += 1
        if self.EraseTraceEnabled:
            self._erase_trace.append(
                (self.TotalPageErases, offset, self.TotalWordWrites, size, pc)
            )
        self._image[offset : offset + size] = bytes([self.EraseFill]) * size

    def run_calibrated_boot(self):
        erases = list(_CALIBRATION_ERASES)
        for _index, offset, value, width, pc in _CALIBRATION_WRITES:
            while erases and erases[0][2] == self.TotalWordWrites:
                _erase_index, erase_offset, _writes_at, size, erase_pc = erases.pop(0)
                self._erase(erase_offset, size, erase_pc)
            self.TotalWordWrites += 1
            if self.WriteTraceEnabled:
                self._write_trace.append(
                    (self.TotalWordWrites, offset, value, width, pc)
                )
            if self.TotalWordWrites == self.FaultAtWordWrite:
                self.FaultFired = True
                self.FaultFlashSnapshot = bytes(self._image)
                return {"reason": "fault_fired"}
            self._image[offset : offset + width] = value.to_bytes(width, "little")
        for _erase_index, erase_offset, _writes_at, size, erase_pc in erases:
            self._erase(erase_offset, size, erase_pc)
        return {"reason": "vtor_captured"}


def _write_calibration_trace_files(directory):
    """Write the calibration rows to CSV with the statements the export uses."""
    from writeback_reconstruction import erase_trace_csv_header, write_trace_csv_header

    def fmt_u32(value):
        return "0x{:08X}".format(int(value) & 0xFFFFFFFF)

    trace_csv = directory / "result_trace.csv"
    with open(trace_csv, "w") as handle:
        handle.write(write_trace_csv_header(has_width=True, has_pc=True) + "\n")
        for write_idx, flash_off, value, width, pc in _CALIBRATION_WRITES:
            handle.write(
                "{},{},{},{},{}\n".format(write_idx, flash_off, value, width, fmt_u32(pc))
            )
    writer = _runtime_functions("_write_calibration_erase_trace_artifacts")
    writer.update(
        {
            "erase_trace_csv_header": erase_trace_csv_header,
            "fmt_u32": fmt_u32,
            "struct": struct,
            "os": os,
        }
    )
    erase_csv = directory / "result_erase_trace.csv"
    writer["_write_calibration_erase_trace_artifacts"](
        str(erase_csv), list(_CALIBRATION_ERASES), True
    )
    return trace_csv, erase_csv


def _calibrated_boot_harness(tmp_path, max_writes_cap):
    """The replay builders, live cut and cross-check over a calibrated boot."""
    harness = _execute_fault_cross_check_harness()
    ns = harness["ns"]
    trace_csv, erase_csv = _write_calibration_trace_files(tmp_path)
    device = _CalibratedBootFlash()
    ns.update(_runtime_helper_imports("writeback_reconstruction"))
    _runtime_functions(
        "_base_fault_type_code",
        "get_total_writes",
        "get_total_erases",
        "arm_fault",
        "_enable_replay_cross_check_live_trace",
        "_finish_replay_cross_check_live_trace",
        "parse_write_trace_map",
        "parse_erase_trace_map",
        "_replay_cross_check_expected_traces",
        "load_trace_data",
        "load_erase_trace_data",
        "_writeback_legacy_trace_width",
        "_writeback_flash_size",
        "_validated_writeback_trace",
        "_validated_erase_trace",
        "_parse_trace_replay_cross_check_cuts",
        "_trace_replay_read_value",
        "_trace_replay_write_value",
        "_trace_replay_erase_region",
        "_erase_cut_write_trace_shortfall",
        "EraseCutWriteTraceError",
        "_build_trace_replay_power_loss_snapshot",
        namespace=ns,
    )
    ns.update(
        {
            "os": os,
            "json": json,
            "base64": base64,
            "backend": {"kind": "fast", "data": device},
            "max_writes_cap": max_writes_cap,
            "trace_file_path": str(trace_csv),
            "erase_trace_file_path": str(erase_csv),
            "program_trace_file_path": "",
            "trace_data_loaded": None,
            "erase_trace_loaded": None,
            "_validated_trace_data_loaded": None,
            "torn_word_explicit": False,
            "to_clr_bytes": bytes,
            "flash_geometry": lambda: (device.FlashBaseAddress, device.FlashSize),
            "_replay_storage_geometry": lambda: (
                device.FlashBaseAddress,
                device.FlashSize,
                device.PageSize,
                device.EraseFill,
            ),
            "_require_mram_torn_word_support": lambda: None,
            "restore_phase1_baseline": device.restore_baseline,
            "reset_nvmc_for_sweep": device.reset_counters,
            "run_until_done": lambda *_a, **_kw: device.run_calibrated_boot(),
            "was_fault_injected": lambda: device.FaultFired,
        }
    )
    ns["trace_data_loaded"] = ns["load_trace_data"](str(trace_csv))
    ns["erase_trace_loaded"] = ns["load_erase_trace_data"](str(erase_csv))
    return ns, device, trace_csv, erase_csv


def _replay_and_cross_check_write_cut(ns, device, fault_at, fault_type):
    """Rebuild one write cut from the traces and cross-check it live."""
    device.restore_baseline()
    replay_bytes = ns["_build_trace_replay_power_loss_snapshot"](
        fault_at,
        fault_type,
        device.FlashBaseAddress,
        device.FlashSize,
        device.PageSize,
        device.EraseFill,
    )[1]
    return ns["_run_replay_cross_check_live_cut"](
        fault_at, fault_type, bytes(replay_bytes), (), "python"
    )


def test_swap_progress_cut_past_max_writes_cap_is_cut_live_where_it_is_replayed(
    tmp_path,
):
    from fault_plan import CalibrationInputs, build_fault_plan

    # A bounded sweep: max_writes and max_writes_cap cover the first writes,
    # and swap_progress still plans its boundary from the whole clean trace.
    max_writes_cap = 4
    ns, device, trace_csv, erase_csv = _calibrated_boot_harness(
        tmp_path, max_writes_cap
    )
    profile = load_profile(_SWAP_PROGRESS_PROFILE)
    profile.fault_sweep.max_writes_cap = max_writes_cap
    plan = build_fault_plan(
        profile,
        CalibrationInputs(
            max_writes=max_writes_cap,
            total_erases=len(_CALIBRATION_ERASES),
            trace_file=str(trace_csv),
            erase_trace_file=str(erase_csv),
        ),
        quick=True,
        repo_root=ROOT,
    )
    planned = list(zip(plan.fault_points, plan.fault_types_list))
    assert planned == [(0, "w"), (2, "w"), (3, "w"), (6, "w:sp")]
    selection = plan.trace_replay_cross_check_plan
    assert selection["mode"] == "interval_with_later_cut_fallback"
    assert selection["program"] == [0, 6]
    ns["trace_replay_cross_check_every"] = (
        profile.fault_sweep.trace_replay_cross_check_every
    )
    # The selection reaches the runtime as the audit encodes it.
    ns["trace_replay_cross_check_cuts"] = ns["_parse_trace_replay_cross_check_cuts"](
        base64.b64encode(
            json.dumps(
                {"program": selection["program"], "erase": selection["erase"]},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).decode("ascii")
    )

    statuses = {}
    for fault_at, fault_type in planned:
        status = _replay_and_cross_check_write_cut(ns, device, fault_at, fault_type)
        if status is not None:
            statuses[fault_at] = status

    assert sorted(statuses) == [0, 6]
    assert statuses[6]["cut"] == {"kind": "write", "index": 6, "fault_type": "w:sp"}
    # The live cut interrupts the write the replay stops before: write
    # fault_at + 1, with the fault_at writes before it complete and traced.
    for fault_at, status in statuses.items():
        assert status["checked"] is True, status
        assert status["live_fault_injected"] is True, status
        assert status.get("first_difference") is None, status
        assert status["matched"] is True, status
        assert status["live_trace_writes"] == fault_at + 1
    assert statuses[6]["live_trace_erases"] == 9
    assert device.armed_at == [1, 7]


def test_every_write_cut_of_a_calibrated_boot_is_cut_live_where_it_is_replayed(
    tmp_path,
):
    ns, device, _trace_csv, _erase_csv = _calibrated_boot_harness(tmp_path, 4)
    ns["trace_replay_cross_check_every"] = 1
    ns["trace_replay_cross_check_cuts"] = None

    for fault_at in range(len(_CALIBRATION_WRITES)):
        status = _replay_and_cross_check_write_cut(ns, device, fault_at, "w")
        assert status["matched"] is True, status
        assert status["live_trace_writes"] == fault_at + 1
    assert device.armed_at == list(range(1, len(_CALIBRATION_WRITES) + 1))

    # A cut index past the last write of the boot does not fire at another write.
    status = _replay_and_cross_check_write_cut(
        ns, device, len(_CALIBRATION_WRITES), "w"
    )
    assert status["matched"] is False
    assert status["live_fault_injected"] is False
    assert status["error_kind"] == "live_cut_not_injected"
