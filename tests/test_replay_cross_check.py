# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path
import ast
import json
import sys
import textwrap

import pytest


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


def _runtime_functions(*names):
    tree = ast.parse(RUNTIME_PATH.read_text(encoding="utf-8"))
    functions = [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names
    ]
    assert {node.name for node in functions} == set(names)
    namespace = {}
    exec(
        compile(ast.Module(body=functions, type_ignores=[]), str(RUNTIME_PATH), "exec"),
        namespace,
    )
    return namespace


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
            "_WRITE_FAULT_MODE": {"w": 0},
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

    (tmp_path / "platform.repl").write_text("mach create\n", encoding="utf-8")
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
    (tmp_path / "platform.repl").write_text("mach create\n", encoding="utf-8")
    (tmp_path / "boot.elf").write_bytes(b"\x7fELF" + b"\x00" * 60)
    (tmp_path / "slot.bin").write_bytes(b"\x11" * 256)
    (tmp_path / "setup.resc").write_text("# setup\n", encoding="utf-8")
    base_yaml = """
schema_version: 1
name: pos_cc_profile
platform: platform.repl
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

    (tmp_path / "platform.repl").write_text("mach create\n", encoding="utf-8")
    (tmp_path / "boot.elf").write_bytes(b"\x7fELF" + b"\x00" * 60)
    (tmp_path / "slot.bin").write_bytes(b"\x11" * 256)
    (tmp_path / "setup.resc").write_text("# setup\n", encoding="utf-8")
    profile_path = tmp_path / "first_last_cc.yaml"
    profile_path.write_text(
        """
schema_version: 1
name: first_last_cc
platform: platform.repl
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




