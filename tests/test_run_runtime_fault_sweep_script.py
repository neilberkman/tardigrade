import ast
import copy
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_runtime_fault_sweep_loader import with_provisioning

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "run_runtime_fault_sweep.py"
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))




def test_cross_check_failure_retains_the_live_fault_address():
    names = {'_replay_cross_check_failure_result', '_trace_replay_recovery_decision'}
    functions = [node for node in ast.parse(SCRIPT_PATH.read_text()).body
                 if isinstance(node, ast.FunctionDef) and node.name in names]
    namespace = {'fmt_u32': lambda v: '0x{:08X}'.format(v)}
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(SCRIPT_PATH), 'exec'), namespace)
    row, _ = namespace['_trace_replay_recovery_decision'](0, 'w',
        {'checked': True, 'matched': False, 'live_fault_injected': True,
         'first_difference': {'offset': 4}}, fault_address=0x10000004)
    assert row['fault_address'] == '0x10000004'


def test_runtime_replay_preserves_nonprogram_store_prefix(tmp_path):
    import io
    import os
    from compact_trace import CompactTrace
    from recovery_state import iter_merged_operation_traces
    from writeback_reconstruction import PersistentStore, export_write_trace
    stream = io.StringIO()
    export_write_trace(stream, [PersistentStore(0, 4, 0x10000013, 4),
                               (1, 4, 0x10000015, 4, 0x20000012)])
    path = tmp_path / "trace.csv"
    path.write_text(stream.getvalue())
    import functools
    from writeback_reconstruction import validate_write_trace_width, validate_erase_trace_data
    names = {'load_trace_data', 'load_trace_pc_map', 'load_trace_call_context_map',
             '_state_search_load_calibration_operations', '_state_search_erases_from_map',
             '_build_trace_replay_power_loss_snapshot', '_trace_replay_read_value'}
    tree = ast.parse(SCRIPT_PATH.read_text())
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    initial = bytearray(16)
    initial[4:8] = (0x10000015).to_bytes(4, 'little')
    namespace = dict(_validated_writeback_trace=validate_write_trace_width,
        os=os, CompactTrace=CompactTrace, iter_merged_operation_traces=iter_merged_operation_traces,
        phase2_state_search={}, trace_file_path=str(path), erase_trace_file_path=None,
        fmt_u32=lambda v: '0x{:08X}'.format(v),
        _validated_erase_trace=lambda entries, **kwargs: entries,
        to_py_bytes=bytes, to_clr_bytes=bytearray,
        _trace_replay_write_value=lambda image, off, value, width: image.__setitem__(slice(off, off+width), value.to_bytes(width,'little')),
        _replay_storage_read_bytes=lambda off, size: initial[off:off+size],
        _replay_storage_write_bytes=lambda off,data: None,
        backend={'kind': 'fast'}, trace_data_loaded=None, erase_trace_loaded=[],
        _snapshot_mram_uncorrectable_offsets=lambda: [],
        _trace_replay_flash_torn_value=lambda previous, *args: previous,
        torn_word_explicit=True, torn_word='untouched', torn_word_seed=0,
        completed_writes_before_cut=lambda kind,index: index)
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(SCRIPT_PATH), 'exec'), namespace)
    events = namespace['load_trace_data'](str(path))
    assert len(events) == 2 and events[0][0] < 0
    operations, programs, erases = namespace['_state_search_load_calibration_operations']()
    assert (programs, erases) == (1, 0)
    assert [operation['kind'] for operation in operations] == ['store', 'write']
    namespace['trace_data_loaded'] = events
    replay = namespace['_build_trace_replay_power_loss_snapshot'](0, 'w', 0x10000000, 16, 16, 0xFF)
    assert replay[1][4:8] == (0x10000013).to_bytes(4, 'little')
    assert replay[2] is True and replay[3] == 0x10000004
    # Both the runner and host share the width and chronology validator.
    from writeback_reconstruction import reconstruct_committed_snapshot
    image, _ = reconstruct_committed_snapshot(initial, validate_write_trace_width(events), [], 0,
        0x10000000, 16, 0, torn_word_mode='untouched')
    assert image[4:8] == (0x10000013).to_bytes(4, 'little')


def test_apply_pre_boot_state_runs_setup_script_before_pre_boot_state() -> None:
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    start = source.index("def apply_pre_boot_state():")
    end = source.index("def capture_pre_boot_state_debug():", start)
    block = source[start:end]

    assert block.index("if setup_script:") < block.index("if pre_boot_bin:")
    assert block.index("monitor.Parse('include @' + setup_script)") < block.index(
        "_write_pre_boot_value(addr, val, 'pre_boot_state[{}]'.format(i // 8))"
    )


def test_boundary_follow_up_restores_snapshot_before_setup() -> None:
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    start = source.index("def apply_pre_boot_state():")
    end = source.index("def capture_pre_boot_state_debug():", start)
    block = source[start:end]
    assert block.index("restore_boundary_persistent_snapshot(boundary_durable_state_file)") < block.index(
        "monitor.Parse('include @' + setup_script)"
    )
    assert "boundary follow-up cannot apply baseline pre_boot_state" in block


def test_boundary_snapshot_capture_is_optional_without_follow_up_relation() -> None:
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    assert "boundary_setup_env and boundary_durable_state_file" in source
    assert "boundary follow-up requires boundary_durable_state_file" in source


def _load_probe_reset_functions():
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    wanted = {
        "_terminal_error_hook",
        "reset_verification_probes",
        "reset_terminal_error_paths",
    }
    functions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in functions} == wanted

    namespace = {
        "_verification_probes_raw": "verification-config",
        "_function_return_probes_raw": "return-config",
        "_load_verification_probe_configs": lambda raw: [{"label": "verify"}],
        "_load_function_return_probe_configs": lambda raw: [{"label": "effect"}],
        "_make_verification_probe_capture": lambda cfg: {
            "label": cfg["label"],
            "reached": False,
        },
        "_make_function_return_probe_capture": lambda cfg: {
            "label": cfg["label"],
            "reached": False,
        },
        "_verification_probe_state": {
            "active_frames": [{"stale": True}],
            "captures": {"stale": {"reached": True}},
        },
        "_terminal_error_artifact_hash": "a" * 64,
        "_terminal_error_snapshot_hash": "b" * 64,
        "_terminal_error_state": {
            "selected_callsite": None,
            "patch_applied": True,
            "by_callsite": {},
            "by_sink": {},
            "paths": [{
                "config": {
                    "name": "fatal-authentication-error",
                    "required_failure_marker": {"address": 1},
                },
                "unresolved_candidates": [],
                "infrastructure_errors": [],
            }],
            "captures": {"stale": {"callsite_reached": True}},
        },
        "_terminal_marker_matches": lambda marker: (True, "0x00000001"),
        "_time": SimpleNamespace(time=lambda: 123.0),
    }
    exec(
        compile(ast.Module(body=with_provisioning(functions), type_ignores=[]), str(SCRIPT_PATH), "exec"),
        namespace,
    )
    return namespace


def test_instruction_skip_resets_all_observer_state_before_baseline_restore() -> None:
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    start = source.index("def run_instruction_skip_fault(")
    end = source.index("\ndef ", start + 1)
    block = source[start:end]

    reset = "reset_verification_probes(selected_terminal_callsite=skip_addr)"
    assert reset in block
    assert block.index(reset) < block.index("restore_phase1_baseline()")


def test_probe_resets_are_isolated_across_sequential_fault_points() -> None:
    namespace = _load_probe_reset_functions()
    reset = namespace["reset_verification_probes"]

    reset(selected_terminal_callsite=0x101)
    verification = namespace["_verification_probe_state"]
    terminal = namespace["_terminal_error_state"]
    verification["active_frames"].append({"return_addr": 0xDEAD})
    verification["captures"]["verify"]["reached"] = True
    verification["captures"]["effect"]["reached"] = True
    terminal["captures"]["fatal-authentication-error"]["callsite_reached"] = True
    terminal["patch_applied"] = True

    reset(selected_terminal_callsite=0x203)

    assert verification["active_frames"] == []
    assert verification["captures"] == {
        "verify": {"label": "verify", "reached": False},
        "effect": {"label": "effect", "reached": False},
    }
    assert terminal["selected_callsite"] == 0x202
    assert terminal["patch_applied"] is False
    assert terminal["captures"]["fatal-authentication-error"]["callsite_reached"] is False
    assert terminal["captures"]["fatal-authentication-error"]["forbidden_sink_reached"] is False


def test_shared_terminal_sink_is_recorded_for_every_campaign() -> None:
    namespace = _load_probe_reset_functions()
    state = namespace["_terminal_error_state"]
    state["observation_started_at"] = 100.0
    state["by_sink"] = {0x3000: ["reject-a", "reject-b"]}
    state["captures"] = {
        name: {
            "observation_window": 1.0 if name == "reject-a" else None,
            "forbidden_sink_reached": False,
            "first_forbidden_sink": None,
        }
        for name in ("reject-a", "reject-b")
    }

    namespace["_terminal_error_hook"](None, 0x3001)

    assert state["captures"]["reject-a"]["observation_window_expired"] is True
    assert state["captures"]["reject-a"]["forbidden_sink_reached"] is False
    assert state["captures"]["reject-b"]["forbidden_sink_reached"] is True


def _load_runtime_functions(*names: str, globals_dict: dict | None = None) -> dict:
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    wanted = set(names)
    nodes = [
        node
        for node in tree.body
        if (isinstance(node, ast.FunctionDef) and node.name in wanted)
        or (
            isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id in wanted for t in node.targets)
        )
    ]
    found = set()
    for node in nodes:
        if isinstance(node, ast.FunctionDef):
            found.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    found.add(t.id)
    missing = wanted - found
    assert not missing, f"Missing symbols in {SCRIPT_PATH}: {sorted(missing)}"

    namespace: dict = {}
    if globals_dict:
        namespace.update(globals_dict)
    exec(
        compile(ast.Module(body=with_provisioning(nodes), type_ignores=[]), str(SCRIPT_PATH), "exec"),
        namespace,
    )
    return namespace


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = float(start)

    def time(self) -> float:
        return self.now

    def advance(self, dt: float) -> None:
        self.now += float(dt)


def _build_instruction_skip_runtime_env(
    *,
    read_halfword,
    is_mapped,
    runfor_handler,
    regs: dict | None = None,
    clock: _FakeClock | None = None,
    slot_ranges: dict | None = None,
    memory_words: dict | None = None,
    success_vtor_slot: str = "exec",
    success_marker_addr: int = 0,
    success_marker_value: int = 0,
    writes_fn=None,
    cpu_model: str = "cortex-m4",
    xpsr: int = 0,
    primask: int = 0,
    faultmask: int = 0,
    basepri: int = 0,
):
    import sys

    scripts_dir = str(ROOT / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    from boot_outcomes import boot_outcome_after_stop

    clock = clock or _FakeClock()
    slot_ranges = slot_ranges or {
        "exec": (0x10002000, 0x10025000),
        "staging": (0x10025000, 0x10048000),
    }
    cpu_state = {
        "regs": dict(regs or {15: 0x10000178}),
        "insns": 0,
        "vtor": 0,
        "cfsr": 0,
        "hfsr": 0,
        "is_halted": False,
        "is_locked_up": False,
        "xpsr": int(xpsr),
        "primask": int(primask),
        "faultmask": int(faultmask),
        "basepri": int(basepri),
        "model": str(cpu_model),
        "memory_words": dict(memory_words or {}),
    }

    class _FakeCpu:
        @property
        def Model(self):
            return cpu_state["model"]

        @property
        def ExecutedInstructions(self):
            return cpu_state["insns"]

        @property
        def IsHalted(self):
            return cpu_state["is_halted"]

        @IsHalted.setter
        def IsHalted(self, value):
            cpu_state["is_halted"] = bool(value)

        @property
        def IsLockedUp(self):
            return cpu_state["is_locked_up"]

        @property
        def XProgramStatusRegister(self):
            return cpu_state["xpsr"]

        @property
        def PRIMASK(self):
            return cpu_state["primask"]

        @property
        def FAULTMASK(self):
            return cpu_state["faultmask"]

        @property
        def BASEPRI(self):
            return cpu_state["basepri"]

        def GetRegisterUnsafe(self, idx):
            return cpu_state["regs"].get(int(idx), 0)

    class _FakeBus:
        def ReadWord(self, addr):
            val = read_halfword(int(addr))
            if val is None:
                raise RuntimeError("unmapped halfword")
            return int(val) & 0xFFFF

        def ReadByte(self, addr):
            base = int(addr) & ~1
            val = read_halfword(base)
            if val is None:
                raise RuntimeError("unmapped byte")
            return ((int(val) >> (8 * (int(addr) & 1))) & 0xFF)

        def ReadDoubleWord(self, addr):
            a = int(addr) & 0xFFFFFFFF
            if a == 0xE000ED08:
                return cpu_state["vtor"]
            if a == 0xE000ED28:
                return cpu_state["cfsr"]
            if a == 0xE000ED2C:
                return cpu_state["hfsr"]
            return cpu_state["memory_words"].get(a, 0)

        def WhatPeripheralIsAt(self, addr):
            return object() if is_mapped(int(addr)) else None

    sticky_vtor = {"captured": False, "value": 0, "slot": None}
    sticky_pc = {"captured": False, "value": 0, "slot": None}

    def _capture_sticky_pc(pc_val):
        pc_norm = int(pc_val) & ~1
        for sn, (lo, hi) in slot_ranges.items():
            if lo <= pc_norm < hi:
                sticky_pc["captured"] = True
                sticky_pc["value"] = pc_norm
                sticky_pc["slot"] = sn
                return

    cpu = _FakeCpu()
    bus = _FakeBus()
    machine = {"sysbus.cpu": cpu}

    def _runfor_guard(cpu_ref, duration, wd_s, label=""):
        return runfor_handler(cpu_state, duration, wd_s, label)

    ns = _load_runtime_functions(
        "_TERMINAL_HALT_SYMBOLS",
        "_read_bus_u32_safe",
        "_read_cpu_pc_safe",
        "_read_cpu_executed_instructions_safe",
        "_slot_containing_pc",
        "_provable_terminal_self_branch",
        "_read_halfword_safe",
        "_resolve_provable_fault_self_branch_target",
        "_instruction_skip_phase1_wall_timeout",
        "_instruction_skip_stall_timeout",
        "_instruction_skip_phase1_max_iters",
        "normalize_signal_token",
        "_match_configured_image_hash",
        "run_until_done",
        "collect_recovery_execution_evidence",
        "recovery_failure_outcome",
        "evaluate_boot_outcome",
        "classify_fault_result",
        "merge_stop_status_signals",
        globals_dict={
            "_time": clock,
            "as_int": int,
            "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
            "log": lambda _msg: None,
            "bus": bus,
            "monitor": SimpleNamespace(Machine=machine, Parse=lambda _cmd: None),
            "slot_ranges": dict(slot_ranges),
            "sram_start": 0x20000000,
            "sram_end": 0x20040000,
            "sticky_vtor": sticky_vtor,
            "sticky_pc": sticky_pc,
            "success_vtor_slot": success_vtor_slot,
            "success_pc_slot": "",
            "success_vector_offset": 0,
            "success_image_hash": False,
            "success_image_hash_slot": "",
            "success_marker_addr": success_marker_addr,
            "success_marker_value": success_marker_value,
            "success_otadata_expect": {},
            "success_otadata_expect_scope": "always",
            "success_allow_fault_after_success": False,
            "success_terminal_after_reset": False,
            "security_anti_rollback": False,
            "max_reset_vector_offset": None,
            "allowed_image_hashes": [],
            "expected_exec_sha256": "",
            "image_exec_sha256": "",
            "image_staging_sha256": "",
            "expected_image_name": "",
            "expect_control_outcome": "success",
            "phase1_time_slice": "0.02",
            "runfor_watchdog_timeout_s": 300.0,
            "max_step_limit": 800000000,
            "progress_stall_timeout_s": 1.0,
            "no_boot_zero_write_slices": 10,
            "no_boot_min_emulated_s": 0.5,
            "calibration_mode": False,
            "_calibration_stop_state": {},
            "calibration_stop_address": 0,
            "_recovery_zero_vector_guard": False,
            "_recovery_erased_vector_lockup": None,
            "_run_for_with_watchdog": _runfor_guard,
            "FAULT_EXCEPTION_NUMBERS": (2, 3, 4, 5, 6),
            "boot_outcome_after_stop": boot_outcome_after_stop,
            "get_total_writes": writes_fn if writes_fn is not None else (lambda: 0),
            "get_total_erases": lambda: 0,
            "capture_console_state": lambda include_recent=False: {},
            "check_console_fatal": lambda: None,
            "fault_requires_immediate_stop": lambda: False,
            "was_otp_fault_injected": lambda: False,
            "capture_sticky_pc": _capture_sticky_pc,
            "_calibration_success_stop_observation": lambda *a, **kw: None,
            "_reset_gated_success_stop_observation": lambda *a, **kw: None,
            "collect_otadata_signals": lambda: {},
            "evaluate_structured_success_checks": lambda *_a: {"requested": False, "all_ok": True},
            "capture_boot_registers": lambda: None,
        },
    )
    return ns, cpu, cpu_state


def _summarize_single_instruction_skip_row(row: dict, severity_model: str = "security"):
    from audit_report import compute_verdict, summarize_runtime_sweep

    profile = SimpleNamespace(
        memory=SimpleNamespace(slots={}, page_size=4096),
        expect=SimpleNamespace(control_outcome="success", should_find_issues=False),
        fault_sweep=SimpleNamespace(
            instruction_skip_config=SimpleNamespace(severity_model=severity_model)
        ),
    )
    control = {
        "is_control": True,
        "fault_injected": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "signals": {},
    }
    summary = summarize_runtime_sweep(
        [control, dict(row)],
        total_writes=1,
        profile=profile,
        expected_fault_points=1,
    )
    return compute_verdict(summary, profile.expect), summary


@pytest.mark.parametrize("timed", [False, True], ids=["instant-erases", "timed-erases"])
@pytest.mark.parametrize("finishes", [False, True], ids=["repeating", "finishing"])
def test_repeated_erases_preserve_boot_completion_and_identify_instruction_limit(
    tmp_path, timed, finishes,
) -> None:
    import yaml
    from profile_loader import load_profile

    raw = yaml.safe_load((ROOT / "profiles/mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_full.yaml").read_text())
    raw["memory"]["flash_timing"] = {"program_us": 10, "erase_us": 10000} if timed else "off"
    path = tmp_path / "erases.yaml"
    path.write_text(yaml.safe_dump(raw))
    profile = load_profile(path)
    timing_vars = [v for v in profile.robot_vars(ROOT) if v.startswith("FLASH_TIMING:")]
    assert timing_vars == (["FLASH_TIMING:10,10000"] if timed else [])

    # Model the CPU's finite RAM counter and, for timed erases, busy polling.
    # The persistent bytes and the erase address repeat throughout both boots.
    clock = _FakeClock()
    erased = bytearray(b"\xff" * 4096)
    operations = []
    remaining = [600]
    slices_per_erase = 2 if timed else 1
    calls = [0]

    def runner(state, duration, watchdog_s, label):
        calls[0] += 1
        clock.advance(0.001)
        state["insns"] += 100
        if calls[0] % slices_per_erase == 0 and not state["vtor"]:
            erased[:] = b"\xff" * len(erased)
            operations.append(0x82000)
            remaining[0] -= 1
        if finishes and remaining[0] == 0:
            state["vtor"] = 0xC000
            state["regs"][15] = 0xC040
        return None

    ns, cpu, state = _build_instruction_skip_runtime_env(
        read_halfword=lambda _a: 0xBF00, is_mapped=lambda _a: True,
        runfor_handler=runner, clock=clock, regs={15: 0xE54},
        slot_ranges={"exec": (0xC000, 0x82000), "staging": (0x82000, 0xF8000)},
        memory_words={0xC000: 0x20001000, 0xC004: 0xC041},
    )
    ns["get_total_erases"] = lambda: len(operations)
    ns["max_step_limit"] = 140000
    ns["progress_stall_timeout_s"] = 0.04
    status = ns["run_until_done"](
        cpu, time_slice="0.01", max_iters=2000, wall_timeout=60,
        stop_on_fault=False, detect_instruction_skip_hang=True,
        wall_timeout_clamp_runfor=True,
    )
    outcome, slot, signals = ns["evaluate_boot_outcome"](
        0, state["regs"][15], fault_injected=True, p2_status=status,
    )
    ns["merge_stop_status_signals"](signals, "phase1", status)
    assert erased == b"\xff" * len(erased)
    assert set(operations) == {0x82000}
    assert not status["progress_stall"]["stalled"]
    if finishes:
        assert outcome == "success"
        assert len(operations) == 600
        assert signals["phase1_last_slice_operation_counts"] == {"program": 0, "erase": 0}
    else:
        assert signals["phase1_last_slice_operation_counts"] == {"program": 0, "erase": 1}
        assert status["reason"] == "instruction_limit(140000)"
        assert outcome == "timeout"
        row = dict(fault_at=0xE50, fault_type="i", fault_injected=True,
                   boot_outcome=outcome, boot_slot=slot, signals=signals)
        verdict, summary = _summarize_single_instruction_skip_row(row)
        assert summary["timeout_points"] == 1
        assert summary["instruction_limit_timeout_points"] == 1
        assert summary["storage_active_instruction_limit_timeout_points"] == 1
        assert "fault_sweep.max_step_limit" in verdict
        assert "run_duration" not in verdict
        assert "performed storage operations in the final execution slice" in verdict


@pytest.mark.parametrize("active_kind", ["program", "erase", None])
def test_instruction_limit_activity_uses_only_the_last_execution_slice(active_kind) -> None:
    clock = _FakeClock()
    counts = {"program": 0, "erase": 0}
    calls = [0]

    def runner(state, duration, watchdog_s, label):
        calls[0] += 1
        clock.advance(0.001)
        state["insns"] += 100
        if calls[0] == 1:
            counts["erase"] += 1
        elif active_kind:
            counts[active_kind] += 1
        return None

    ns, cpu, state = _build_instruction_skip_runtime_env(
        read_halfword=lambda _a: 0xBF00, is_mapped=lambda _a: True,
        runfor_handler=runner, clock=clock, writes_fn=lambda: counts["program"],
    )
    ns["get_total_erases"] = lambda: counts["erase"]
    ns["max_step_limit"] = 300
    status = ns["run_until_done"](
        cpu, time_slice="0.02", max_iters=100, stop_on_fault=False,
        detect_instruction_skip_hang=True, wall_timeout_clamp_runfor=True,
    )
    outcome, slot, signals = ns["evaluate_boot_outcome"](
        0, state["regs"][15], fault_injected=True, p2_status=status,
    )
    ns["merge_stop_status_signals"](signals, "phase1", status)
    row = dict(fault_at=0xE88, fault_type="i", fault_injected=True,
               boot_outcome=outcome, boot_slot=slot, signals=signals)
    verdict, summary = _summarize_single_instruction_skip_row(row)
    assert summary["instruction_limit_timeout_points"] == 1
    assert summary["storage_active_instruction_limit_timeout_points"] == int(active_kind is not None)
    assert ("performed storage operations" in verdict) == (active_kind is not None)
    assert "fault_sweep.max_step_limit" in verdict
    assert "run_duration" not in verdict


def test_instruction_skip_slow_bus_loops_reach_stall_and_keep_working_limits() -> None:
    from profile_loader import load_profile

    for name, control_rate, point_rate, pc, model, terminal_outcome in (
        ("nxboot_style_instruction_skip_bad_image", 29.3e6, 0.55e6, 0x10000066, "cortex-m0+", "no_boot"),
        ("mcuboot_head_move_nrf52_verify_instruction_skip", 7.0e6, 1.3e6, 0x4EF4, "cortex-m4", "hard_fault"),
    ):
        profile = load_profile(ROOT / "profiles" / (name + ".yaml"))
        fs = profile.fault_sweep
        slots = {name: (slot.base, slot.base + slot.size)
                 for name, slot in profile.memory.slots.items()}
        memory_words = {}
        for slot, path in profile.images.items():
            data = (ROOT / path).read_bytes()
            for offset in range(0, min(1024, len(data)), 4):
                memory_words[slots[slot][0] + offset] = int.from_bytes(data[offset:offset + 4], "little")
        for working in (False, True):
            clock = _FakeClock()
            writes = [0]

            def runner(state, duration, watchdog_s, label):
                instructions = int(float(duration) * 100000000)
                elapsed = instructions / point_rate
                if elapsed >= float(watchdog_s):
                    clock.advance(float(watchdog_s))
                    state["insns"] += int(float(watchdog_s) * point_rate)
                    return {"error_kind": "runfor_watchdog", "pc": hex(pc)}
                clock.advance(elapsed)
                state["insns"] += instructions
                if working:
                    writes[0] += 1
                return None

            ns, cpu, state = _build_instruction_skip_runtime_env(
                read_halfword=lambda _a: 0xBF00,
                is_mapped=lambda _a: True,
                runfor_handler=runner, regs={15: pc}, clock=clock,
                writes_fn=lambda: writes[0],
                cpu_model=model, slot_ranges=slots, memory_words=memory_words,
            )
            ns["success_vector_offset"] = profile.success_criteria.vector_table_offset
            ns["progress_stall_timeout_s"] = fs.progress_stall_timeout_s
            ns["max_step_limit"] = fs.max_step_limit or 800000000
            status = ns["run_until_done"](
                cpu, time_slice="0.02", max_iters=200, wall_timeout=10.0,
                stop_on_fault=False, detect_instruction_skip_hang=True,
                wall_timeout_clamp_runfor=True,
                instruction_skip_control_rate=control_rate,
            )
            assert status['instruction_skip_wall_timeout_s'] == 600
            outcome, slot, signals = ns["evaluate_boot_outcome"](
                0, state["regs"][15], fault_injected=True, p2_status=status
            )
            if working:
                expected_reason = ("instruction_limit(200000000)" if fs.max_step_limit
                                   else "wall_timeout(600s)")
                assert status["reason"] == expected_reason
                assert outcome == "timeout"
                assert ns["classify_fault_result"](outcome, slot, signals) == "incomplete"
            else:
                assert status["reason"].startswith("no_boot_stall(")
                assert outcome == terminal_outcome
                assert status["emulated_s"] >= fs.progress_stall_timeout_s


def test_instruction_skip_wall_budget_covers_measured_control_instructions() -> None:
    from profile_loader import load_profile

    ns = _load_runtime_functions("_instruction_skip_phase1_wall_timeout")
    for name, rate in (
        ("mcuboot_head_move_nrf52_revert_instruction_skip", 11.9e6),
        ("mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_full", 8.8e6),
        ("mcuboot_head_move_nrf52_verify_instruction_skip", 7.0e6),
        ("mcuboot_head_move_nrf52_verify_instruction_skip_probe", 10.7e6),
        ("resilient_instruction_skip_severity", 6.5e6),
        ("nxboot_style_instruction_skip_bad_image", 18.4e6),
        ("nxboot_style_instruction_skip_probe", 29.3e6),
    ):
        fs = load_profile(ROOT / "profiles" / (name + ".yaml")).fault_sweep
        limit = fs.max_step_limit or 800000000
        wall = ns["_instruction_skip_phase1_wall_timeout"](
            fs.phase1_wall_timeout_s, float(fs.run_duration), limit, rate
        )
        assert wall >= limit / rate * 4.0
    wall = ns["_instruction_skip_phase1_wall_timeout"]
    assert wall(None, 0.5, 800000000, 1e9) == 10.0
    assert wall(None, 20.0, 200000000, 1.0) == 600.0
    assert wall(900.0, 20.0, 200000000, 1.0) == 900.0


def test_instruction_skip_runtime_refuses_unreachable_stall_before_control() -> None:
    import pytest

    ns = _load_runtime_functions(
        "_instruction_skip_budgets", "_instruction_skip_stall_timeout",
        "_validate_instruction_skip_stall_budget",
        "_instruction_skip_phase1_wall_timeout", "parse_duration_seconds",
        "_instruction_skip_phase1_max_iters", "phase1_max_iters",
        "phase1_budget_duration",
        globals_dict={
            "progress_stall_timeout_s": 20.0,
            "progress_stall_timeout_configured": True,
            "max_step_limit": 200000000,
            "run_duration": "20.0", "phase1_time_slice": "0.02",
            "phase1_wall_timeout_s": None, "_instruction_skip_control_rate": 1.0,
        },
    )
    with pytest.raises(RuntimeError, match=r"max_step_limit=200000000.*progress_stall_timeout_s=20.0"):
        ns["_instruction_skip_budgets"](SimpleNamespace(PerformanceInMips=100.0))
    ns["progress_stall_timeout_s"] = 1.0
    with pytest.raises(RuntimeError, match=r"wall budget=600.0s.*progress_stall_timeout_s=1.0"):
        ns["_instruction_skip_budgets"](SimpleNamespace(PerformanceInMips=100.0))
    ns.update(
        progress_stall_timeout_configured=False, _instruction_skip_control_rate=1e6,
        run_duration="0.5",
    )
    stall, wall, iters = ns["_instruction_skip_budgets"](SimpleNamespace(PerformanceInMips=1.0))
    assert stall == 20.0
    assert iters * 0.02 > stall


def test_instruction_skip_control_measures_rate_and_supplies_point_budgets() -> None:
    clock = _FakeClock()

    def runner(state, duration, watchdog_s, label):
        clock.advance(0.1)
        state["insns"] += int(float(duration) * 100000000)
        return None

    ns, cpu, _ = _build_instruction_skip_runtime_env(
        read_halfword=lambda _a: 0xBF00,
        is_mapped=lambda _a: True,
        runfor_handler=runner,
        regs={15: 0x100}, clock=clock,
    )
    ns.update(_load_runtime_functions(
        "run_control_phase1", "phase1_wall_timeout", "phase1_max_iters",
        "phase1_budget_duration", "parse_duration_seconds",
        "_instruction_skip_budgets", "_validate_instruction_skip_stall_budget",
        globals_dict=ns,
    ))
    for value in list(ns.values()):
        if callable(value) and getattr(value, "__globals__", None) is not None:
            value.__globals__.update(ns)
    ns["run_control_phase1"].__globals__.update(
        get_optional_var=lambda *_a: "", zero_point_execute_control=False,
        run_duration="20.0", progress_stall_timeout_s=1.0,
    )
    status = ns["run_control_phase1"](cpu)
    control_ns = ns["run_control_phase1"].__globals__
    rate = control_ns["_instruction_skip_control_rate"]
    assert rate == status["executed_instructions"] / status["elapsed_s"]
    cpu.PerformanceInMips = 100.0
    budget_ns = ns["_instruction_skip_budgets"].__globals__
    budget_ns.update(
        _instruction_skip_control_rate=rate, max_step_limit=200000000,
        progress_stall_timeout_s=1.0, progress_stall_timeout_configured=True,
        phase1_wall_timeout_s=30.0, run_duration="20.0",
    )
    stall, wall, iters = ns["_instruction_skip_budgets"](cpu)
    assert stall == 1.0
    assert wall >= 200000000 / rate * 4
    assert iters * 0.02 > stall


def test_instruction_skip_wall_and_stall_budget_scaling() -> None:
    ns = _load_runtime_functions(
        "parse_duration_seconds",
        "phase1_budget_duration",
        "phase1_max_iters",
        "_instruction_skip_phase1_wall_timeout",
        "_instruction_skip_stall_timeout",
        "_instruction_skip_phase1_max_iters",
        globals_dict={
            "run_duration": "0.5",
            "phase1_time_slice": "0.02",
        },
    )
    assert ns["_instruction_skip_phase1_wall_timeout"](None, 0.5, 0, 1) == 10.0
    assert ns["_instruction_skip_phase1_wall_timeout"](None, 2.0, 0, 1) == 20.0
    assert ns["_instruction_skip_phase1_wall_timeout"](None, 20.0, 0, 1) == 200.0
    assert ns["_instruction_skip_phase1_wall_timeout"](45.0, 0.5, 0, 1) == 45.0

    # Unconfigured stall keeps the single global 20.0s default (no run_duration
    # derivation, no magic-number check); configured values are used as given.
    assert ns["_instruction_skip_stall_timeout"](20.0, configured=False) == 20.0
    assert ns["_instruction_skip_stall_timeout"](0.5, configured=False) == 20.0
    assert ns["_instruction_skip_stall_timeout"](20.0, configured=True) == 20.0
    assert ns["_instruction_skip_stall_timeout"](0.5, configured=True) == 0.5
    assert ns["_instruction_skip_stall_timeout"](2.0, configured=True) == 2.0
    assert ns["_instruction_skip_stall_timeout"](5.0, configured=True) == 5.0
    assert ns["_instruction_skip_stall_timeout"](120.0, configured=True) == 120.0
    assert ns["_instruction_skip_stall_timeout"](0.0, configured=True) == 0.0
    assert ns["_instruction_skip_stall_timeout"](-1.0, configured=True) == 0.0

    # Unconfigured max_iters matches ordinary phase1_max_iters(default_s=4.0);
    # configured positive stall adds headroom past the configured stall window.
    assert ns["_instruction_skip_phase1_max_iters"](0.5, 20.0, "0.10", stall_configured=False) == 200
    assert ns["_instruction_skip_phase1_max_iters"](0.5, 20.0, "0.02", stall_configured=False) == 200
    assert ns["_instruction_skip_phase1_max_iters"](0.5, 20.0, "0.02", stall_configured=True) >= 1050
    ns["run_duration"] = "20.0"
    assert ns["_instruction_skip_phase1_max_iters"](20.0, 20.0, "0.02", stall_configured=False) == 1000
    assert ns["_instruction_skip_phase1_max_iters"](20.0, 20.0, "0.02", stall_configured=True) >= 1050
    assert ns["_instruction_skip_phase1_max_iters"](20.0, 120.0, "0.02", stall_configured=True) >= 6050
    assert ns["_instruction_skip_phase1_max_iters"](20.0, 0.0, "0.02", stall_configured=True) == 1000


def test_progress_stall_timeout_configured_provenance_and_wiring(monkeypatch, tmp_path) -> None:
    """audit_bootloader passes explicit stall-configuration provenance through Robot/RESC."""
    import audit_bootloader as ab
    from boundary_reserved import BOUNDARY_RESERVED_VARIABLES
    from profile_loader import load_profile

    base_profile = load_profile(ROOT / "profiles" / "nxboot_style_update.yaml")
    assert base_profile.fault_sweep.progress_stall_timeout_s is None

    # Default: no CLI flag, no profile key, no env var -> (20.0, False).
    monkeypatch.delenv("OTA_PROGRESS_STALL_TIMEOUT_S", raising=False)
    monkeypatch.setattr(
        sys, "argv", ["audit_bootloader.py", "--profile", "p.yaml", "--output", "o.json"]
    )
    args_default = ab.parse_args()
    assert ab._resolve_progress_stall_timeout(args_default, base_profile, argv=[]) == (20.0, False)
    default_vars = ab._common_robot_vars(
        base_profile,
        ROOT,
        evaluation_mode="execute",
        stall_timeout=20.0,
        stall_timeout_configured=False,
        extra_robot_vars=[],
    )
    assert "PROGRESS_STALL_TIMEOUT_S:20.000000" in default_vars
    assert "PROGRESS_STALL_TIMEOUT_CONFIGURED:false" in default_vars
    fuzz_default = ab._build_fuzz_audit_command(
        Path("audit_bootloader.py"), tmp_path / "gen.yaml", tmp_path / "out.json", args_default
    )
    assert "--progress-stall-timeout-s" not in fuzz_default

    # Explicit profile value (including 20.0) -> configured=True.
    profile_explicit_20 = copy.deepcopy(base_profile)
    profile_explicit_20.fault_sweep.progress_stall_timeout_s = 20.0
    assert ab._resolve_progress_stall_timeout(
        args_default, profile_explicit_20, argv=[]
    ) == (20.0, True)
    prof_vars = profile_explicit_20.robot_vars(ROOT)
    assert "PROGRESS_STALL_TIMEOUT_S:20.0" in prof_vars
    assert "PROGRESS_STALL_TIMEOUT_CONFIGURED:true" in prof_vars
    common_explicit_20 = ab._common_robot_vars(
        profile_explicit_20,
        ROOT,
        evaluation_mode="execute",
        stall_timeout=20.0,
        stall_timeout_configured=True,
        extra_robot_vars=[],
    )
    assert "PROGRESS_STALL_TIMEOUT_CONFIGURED:true" in common_explicit_20

    # Explicit env OTA_PROGRESS_STALL_TIMEOUT_S=20 -> configured=True; profile overrides env.
    monkeypatch.setenv("OTA_PROGRESS_STALL_TIMEOUT_S", "20")
    args_env = ab.parse_args()
    assert ab._resolve_progress_stall_timeout(args_env, base_profile, argv=[]) == (20.0, True)
    profile_explicit_half = copy.deepcopy(base_profile)
    profile_explicit_half.fault_sweep.progress_stall_timeout_s = 0.5
    assert ab._resolve_progress_stall_timeout(
        args_env, profile_explicit_half, argv=[]
    ) == (0.5, True)

    # Explicit CLI --progress-stall-timeout-s 20 -> configured=True and overrides profile.
    monkeypatch.delenv("OTA_PROGRESS_STALL_TIMEOUT_S", raising=False)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            "p.yaml",
            "--output",
            "o.json",
            "--progress-stall-timeout-s",
            "20",
        ],
    )
    args_cli_20 = ab.parse_args()
    assert ab._resolve_progress_stall_timeout(
        args_cli_20, profile_explicit_half, argv=sys.argv
    ) == (20.0, True)
    fuzz_cli = ab._build_fuzz_audit_command(
        Path("audit_bootloader.py"), tmp_path / "gen.yaml", tmp_path / "out.json", args_cli_20
    )
    assert fuzz_cli[fuzz_cli.index("--progress-stall-timeout-s") + 1] == "20.0"

    # Explicit 0 (disabled) stays configured=True.
    profile_zero = copy.deepcopy(base_profile)
    profile_zero.fault_sweep.progress_stall_timeout_s = 0.0
    assert ab._resolve_progress_stall_timeout(args_default, profile_zero, argv=[]) == (0.0, True)

    # Multi-component campaign vars emit PROGRESS_STALL_TIMEOUT_CONFIGURED only when campaign-configured.
    assert "PROGRESS_STALL_TIMEOUT_CONFIGURED:true" not in ab._multi_component_campaign_robot_vars(
        [], 20.0, stall_timeout_configured=False
    )
    assert "PROGRESS_STALL_TIMEOUT_CONFIGURED:true" in ab._multi_component_campaign_robot_vars(
        [], 20.0, stall_timeout_configured=True
    )

    # Reserved-var, calibration-key, Robot, and RESC wiring.
    assert "PROGRESS_STALL_TIMEOUT_CONFIGURED" in BOUNDARY_RESERVED_VARIABLES
    assert "PROGRESS_STALL_TIMEOUT_CONFIGURED" in ab._FAULT_PHASE_ONLY_CALIBRATION_ROBOT_VARS
    robot_text = (ROOT / "tests" / "ota_fault_point.robot").read_text(encoding="utf-8")
    resc_text = (ROOT / "scripts" / "run_runtime_fault_sweep.resc").read_text(encoding="utf-8")
    assert "${PROGRESS_STALL_TIMEOUT_CONFIGURED}" in robot_text
    assert '$progress_stall_timeout_configured="${PROGRESS_STALL_TIMEOUT_CONFIGURED}"' in robot_text
    assert '$progress_stall_timeout_configured?="false"' in resc_text


def test_null_emulator_lookups_never_raise_in_halt_and_budget_helpers() -> None:
    """Missing or None-returning emulator lookups fail closed without raising."""
    # Also ensure run_until_done contains no direct GeneratorExp (IronPython 2.7
    # lazily compiles generator expressions inside large try/finally functions
    # and can fail with CLR InvalidOperationException at runtime).
    tree = ast.parse(SCRIPT_PATH.read_text(encoding="utf-8"))
    run_fn = next(
        n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "run_until_done"
    )
    code = compile(ast.Module(body=with_provisioning([run_fn]), type_ignores=[]), str(SCRIPT_PATH), "exec")
    fn_code = next(c for c in code.co_consts if hasattr(c, "co_varnames"))
    assert [
        c.co_firstlineno
        for c in fn_code.co_consts
        if hasattr(c, "co_name") and c.co_name == "<genexpr>"
    ] == []

    class _NullCpu:
        Model = None
        ExecutedInstructions = None
        XProgramStatusRegister = None
        IsLockedUp = None
        PC = None

        def GetRegisterUnsafe(self, _idx):
            return None

    class _NullBus:
        def ReadWord(self, _addr):
            return None

        def ReadByte(self, _addr):
            return None

        def ReadDoubleWord(self, _addr):
            return None

        def WhatPeripheralIsAt(self, _addr):
            return None

    class _RaisingBus:
        def ReadWord(self, _addr):
            raise RuntimeError("null key")

        def ReadByte(self, _addr):
            raise RuntimeError("null key")

        def ReadDoubleWord(self, _addr):
            raise RuntimeError("null key")

    clock = _FakeClock()
    ns, _cpu, _state = _build_instruction_skip_runtime_env(
        read_halfword=lambda _a: None,
        is_mapped=lambda _a: False,
        runfor_handler=lambda s, d, w, l: clock.advance(0.02),
        clock=clock,
    )
    null_cpu = _NullCpu()
    for broken_bus in (_NullBus(), _RaisingBus(), None):
        ns["bus"] = broken_bus
        assert ns["_read_halfword_safe"](0x100) is None
        assert ns["_read_halfword_safe"](None) is None
        assert ns["_read_bus_u32_safe"](0xE000ED08) is None
        assert ns["_read_bus_u32_safe"](None) is None
        assert ns["_provable_terminal_self_branch"](null_cpu, 0x100) is None
        assert ns["_provable_terminal_self_branch"](None, None) is None
        assert ns["_resolve_provable_fault_self_branch_target"](0x100) is None
        assert ns["_resolve_provable_fault_self_branch_target"](None) is None

    assert ns["_read_cpu_pc_safe"](null_cpu) is None
    assert ns["_read_cpu_pc_safe"](None) is None
    assert ns["_read_cpu_executed_instructions_safe"](null_cpu) is None
    assert ns["_read_cpu_executed_instructions_safe"](None) is None
    assert ns["_slot_containing_pc"](None, ns["slot_ranges"], 0) is None
    assert ns["_slot_containing_pc"](0x100, None, 0) is None
    assert ns["_instruction_skip_phase1_wall_timeout"](None, None, 0, 1) == 20.0
    assert ns["_instruction_skip_stall_timeout"](None, False) == 20.0
    assert ns["_instruction_skip_stall_timeout"](None, True) == 20.0
    assert ns["_instruction_skip_stall_timeout"](None, None) == 20.0
    assert ns["_instruction_skip_phase1_max_iters"](None, None, None) == 200
    assert ns["_instruction_skip_phase1_max_iters"](None, None, None, True) == 200

    # Drive run_until_done itself with the None-returning CPU and bus models.
    ns["bus"] = _NullBus()
    ns["progress_stall_timeout_s"] = 0.0
    status = ns["run_until_done"](
        null_cpu,
        label="null_model",
        time_slice="0.02",
        max_iters=3,
        wall_timeout=5.0,
        stop_on_fault=False,
        detect_instruction_skip_hang=True,
        wall_timeout_clamp_runfor=True,
    )
    outcome, slot, signals = ns["evaluate_boot_outcome"](
        0, 0, fault_injected=True, p2_status=status
    )
    assert status["reason"] == "budget"
    assert outcome == "timeout"
    assert slot is None
    assert ns["classify_fault_result"](outcome, slot, signals) == "incomplete"


def test_long_cpu_work_inside_profile_stall_period_reaches_wrong_slot_verdict() -> None:
    """CPU-only work inside the profile's stall period must reach a later wrong-slot boot."""
    slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
    vectors = {0x2000: 0x20000100, 0x2004: 0x2041, 0x4000: 0x20000100, 0x4004: 0x4041}
    code = {0x100 + 2 * idx: 0xBF00 for idx in range(8)}

    clock = _FakeClock()
    calls = []

    def runner(s, duration, wd, label):
        calls.append(label)
        clock.advance(0.001)
        s["insns"] += 1000
        s["regs"][15] = 0x100 + 2 * (len(calls) % 8)
        if len(calls) >= 200:
            # After 4.0 emulated seconds of CPU-only computation (inside a 20.0s
            # run_duration profile), hand off to forbidden slot staging.
            s["vtor"] = 0x4000
            s["regs"][15] = 0x4040
        return None

    ns, cpu, state = _build_instruction_skip_runtime_env(
        read_halfword=code.get,
        is_mapped=lambda _a: True,
        runfor_handler=runner,
        regs={15: 0x100},
        clock=clock,
        slot_ranges=slots,
        memory_words=vectors,
    )
    ns["success_pc_slot"] = "exec"
    stall_s = ns["_instruction_skip_stall_timeout"](20.0, configured=True)
    assert stall_s == 20.0
    ns["progress_stall_timeout_s"] = stall_s
    status = ns["run_until_done"](
        cpu,
        label="cpu_work",
        time_slice="0.02",
        max_iters=ns["_instruction_skip_phase1_max_iters"](
            20.0, stall_s, "0.02", stall_configured=True
        ),
        wall_timeout=ns["_instruction_skip_phase1_wall_timeout"](None, 20.0, 0, 1),
        stop_on_fault=False,
        detect_instruction_skip_hang=True,
        wall_timeout_clamp_runfor=True,
    )
    outcome, slot, signals = ns["evaluate_boot_outcome"](
        state["vtor"],
        state["regs"][15],
        fault_injected=True,
        effective_criteria={"vtor_slot": "exec"},
        p2_status=status,
    )
    row = {
        "is_control": False,
        "fault_injected": True,
        "fault_type": "i:0x100:nop",
        "fault_at": 0x100,
        "boot_outcome": outcome,
        "boot_slot": slot,
        "effective_success_criteria": {"vtor_slot": "exec"},
        "instruction_skip_severity_model": "security",
        "signals": signals,
    }
    row["fault_class"] = ns["classify_fault_result"](
        outcome, slot, signals, row["effective_success_criteria"]
    )
    verdict, summary = _summarize_single_instruction_skip_row(row, severity_model="security")

    assert status["reason"] == "vtor_captured"
    assert len(calls) == 201
    assert outcome == "wrong_pc"
    assert slot == "staging"
    assert summary["issue_points"] == 1
    assert verdict.startswith("FAIL")


def test_explicit_twenty_second_stall_on_short_run_duration_reaches_wrong_slot_verdict(
    monkeypatch,
) -> None:
    """Explicit progress_stall_timeout_s: 20 on a 0.5s run_duration profile is preserved."""
    import audit_bootloader as ab

    slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
    vectors = {0x2000: 0x20000100, 0x2004: 0x2041, 0x4000: 0x20000100, 0x4004: 0x4041}
    code = {0x100 + 2 * idx: 0xBF00 for idx in range(8)}

    monkeypatch.delenv("OTA_PROGRESS_STALL_TIMEOUT_S", raising=False)
    monkeypatch.setattr(
        sys, "argv", ["audit_bootloader.py", "--profile", "p.yaml", "--output", "o.json"]
    )
    args = ab.parse_args()
    profile = SimpleNamespace(
        fault_sweep=SimpleNamespace(progress_stall_timeout_s=20.0)
    )
    resolved_stall_s, stall_configured = ab._resolve_progress_stall_timeout(
        args, profile, argv=[]
    )
    assert resolved_stall_s == 20.0
    assert stall_configured is True

    clock = _FakeClock()
    calls = []

    def runner(s, duration, wd, label):
        calls.append(label)
        clock.advance(0.001)
        s["insns"] += 1000
        s["regs"][15] = 0x100 + 2 * (len(calls) % 8)
        if len(calls) >= 200:
            s["vtor"] = 0x4000
            s["regs"][15] = 0x4040
        return None

    ns, cpu, state = _build_instruction_skip_runtime_env(
        read_halfword=code.get,
        is_mapped=lambda _a: True,
        runfor_handler=runner,
        regs={15: 0x100},
        clock=clock,
        slot_ranges=slots,
        memory_words=vectors,
    )
    ns["success_pc_slot"] = "exec"
    stall_s = ns["_instruction_skip_stall_timeout"](
        resolved_stall_s, configured=stall_configured
    )
    assert stall_s == 20.0
    ns["progress_stall_timeout_s"] = stall_s
    max_iters = ns["_instruction_skip_phase1_max_iters"](
        0.5, stall_s, "0.02", stall_configured=stall_configured
    )
    assert max_iters >= 1050
    status = ns["run_until_done"](
        cpu,
        label="cpu_work_explicit_20",
        time_slice="0.02",
        max_iters=max_iters,
        wall_timeout=ns["_instruction_skip_phase1_wall_timeout"](None, 0.5, 0, 1),
        stop_on_fault=False,
        detect_instruction_skip_hang=True,
        wall_timeout_clamp_runfor=True,
    )
    outcome, slot, signals = ns["evaluate_boot_outcome"](
        state["vtor"],
        state["regs"][15],
        fault_injected=True,
        effective_criteria={"vtor_slot": "exec", "pc_slot": "exec"},
        p2_status=status,
    )
    row = {
        "is_control": False,
        "fault_injected": True,
        "fault_type": "i:0x100:nop",
        "fault_at": 0x100,
        "boot_outcome": outcome,
        "boot_slot": slot,
        "effective_success_criteria": {"vtor_slot": "exec", "pc_slot": "exec"},
        "instruction_skip_severity_model": "security",
        "signals": signals,
    }
    row["fault_class"] = ns["classify_fault_result"](
        outcome, slot, signals, row["effective_success_criteria"]
    )
    verdict, summary = _summarize_single_instruction_skip_row(row, severity_model="security")

    assert status["reason"] == "vtor_captured"
    assert len(calls) == 201
    assert outcome == "wrong_pc"
    assert slot == "staging"
    assert summary["issue_points"] == 1
    assert verdict.startswith("FAIL")


def test_instruction_skip_non_booting_stall_parity_with_power_loss() -> None:
    """Non-booting active loops match power-loss under both configured and default stall settings."""
    slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
    vectors = {0x2000: 0x20000100, 0x2004: 0x2041, 0x4000: 0x20000100, 0x4004: 0x4041}
    code = {0x100 + 2 * idx: 0xBF00 for idx in range(8)}
    budget_helpers = _load_runtime_functions(
        "parse_duration_seconds",
        "phase1_budget_duration",
        "phase1_max_iters",
    )

    def _run_model(
        *,
        fault_kind: str,
        initial_writes: int,
        wall_s_per_slice: float,
        configured_wall_s: float | None,
        configured_stall_s: float | None,
        phase1_slice: str = "0.10",
        run_duration_s: float = 0.5,
    ):
        clock = _FakeClock()
        calls = []

        def runner(s, duration, wd, label):
            calls.append(label)
            if wall_s_per_slice >= float(wd):
                clock.advance(float(wd))
                s["insns"] += 1000
                s["regs"][15] = 0x100 + 2 * (len(calls) % 8)
                s["is_halted"] = True
                return {"error_kind": "runfor_watchdog", "pc": "0x{:08X}".format(s["regs"][15])}
            clock.advance(wall_s_per_slice)
            s["insns"] += 10000
            s["regs"][15] = 0x100 + 2 * (len(calls) % 8)
            return None

        ns, cpu, state = _build_instruction_skip_runtime_env(
            read_halfword=code.get,
            is_mapped=lambda _a: True,
            runfor_handler=runner,
            regs={15: 0x100},
            clock=clock,
            slot_ranges=slots,
            memory_words=vectors,
        )
        ns["run_duration"] = str(run_duration_s)
        ns["phase1_time_slice"] = phase1_slice
        ns["parse_duration_seconds"] = budget_helpers["parse_duration_seconds"]
        ns["phase1_budget_duration"] = budget_helpers["phase1_budget_duration"]
        ns["phase1_max_iters"] = budget_helpers["phase1_max_iters"]
        ns["parse_duration_seconds"].__globals__.update(ns)
        ns["phase1_budget_duration"].__globals__.update(ns)
        ns["phase1_max_iters"].__globals__.update(ns)
        ns["get_total_writes"] = lambda: initial_writes

        stall_configured = configured_stall_s is not None
        raw_stall_s = 20.0 if configured_stall_s is None else float(configured_stall_s)

        if fault_kind == "instruction_skip":
            stall_s = ns["_instruction_skip_stall_timeout"](
                raw_stall_s, configured=stall_configured
            )
            wall_s = ns["_instruction_skip_phase1_wall_timeout"](
                configured_wall_s, run_duration_s
            , 0, 1)
            max_iters = ns["_instruction_skip_phase1_max_iters"](
                run_duration_s, stall_s, phase1_slice, stall_configured=stall_configured
            )
            ns["progress_stall_timeout_s"] = stall_s
            status = ns["run_until_done"](
                cpu,
                label="iskip_spin",
                time_slice=phase1_slice,
                max_iters=max_iters,
                wall_timeout=wall_s,
                stop_on_fault=False,
                detect_instruction_skip_hang=True,
                wall_timeout_clamp_runfor=True,
            )
            fault_type = "i:0x100:nop"
        elif fault_kind == "power_loss_phase1":
            ns["progress_stall_timeout_s"] = raw_stall_s
            status = ns["run_until_done"](
                cpu,
                label="pl_p1_spin",
                time_slice=phase1_slice,
                max_iters=ns["phase1_max_iters"](default_s=4.0, time_slice_s=phase1_slice),
                wall_timeout=120.0,
                stop_on_fault=False,
                expect_writes=True,
                zero_writes_is_brick=True,
            )
            fault_type = "w"
        elif fault_kind == "power_loss_phase2":
            ns["progress_stall_timeout_s"] = raw_stall_s
            status = ns["run_until_done"](
                cpu,
                label="pl_p2_spin",
                time_slice="0.05",
                max_iters=200,
                wall_timeout=30.0,
                stop_on_fault=False,
                expect_writes=False,
                zero_writes_is_brick=False,
                reset_already_observed=True,
            )
            fault_type = "w"
        else:
            raise AssertionError(f"unexpected fault_kind={fault_kind}")

        outcome, slot, signals = ns["evaluate_boot_outcome"](
            state["vtor"],
            state["regs"][15],
            fault_injected=True,
            effective_criteria={"vtor_slot": "exec"},
            p2_status=status,
        )
        fault_class = ns["classify_fault_result"](
            outcome, slot, signals, {"vtor_slot": "exec"}
        )
        row = {
            "is_control": False,
            "fault_injected": True,
            "fault_type": fault_type,
            "fault_at": 0x100,
            "boot_outcome": outcome,
            "boot_slot": slot,
            "fault_class": fault_class,
            "effective_success_criteria": {"vtor_slot": "exec"},
            "signals": signals,
        }
        if fault_kind == "instruction_skip":
            row["instruction_skip_severity_model"] = "security"
        verdict, summary = _summarize_single_instruction_skip_row(
            row, severity_model="security"
        )
        return status, outcome, slot, fault_class, signals, verdict, summary

    # 1. With the same explicitly configured stall period (0.5s), power-loss and
    # instruction-skip produce the same stall stop class, outcome, slot, and
    # fault_class (Phase 1 and instruction-skip share phase1_time_slice="0.10"
    # and match to the exact stop reason and emulated_s; Phase 2 uses its real
    # default phase2_time_slice="0.05").
    for initial_writes, expected_p1_reason, expected_p2_reason in (
        (0, "no_boot_stall(0.50s_emulated)", "no_boot_stall(0.55s_emulated)"),
        (4, "no_progress_stall(0.50s_emulated)", "no_progress_stall(0.55s_emulated)"),
    ):
        pl1 = _run_model(
            fault_kind="power_loss_phase1",
            initial_writes=initial_writes,
            wall_s_per_slice=0.4,
            configured_wall_s=None,
            configured_stall_s=0.5,
        )
        pl2 = _run_model(
            fault_kind="power_loss_phase2",
            initial_writes=initial_writes,
            wall_s_per_slice=0.4,
            configured_wall_s=None,
            configured_stall_s=0.5,
        )
        iskip = _run_model(
            fault_kind="instruction_skip",
            initial_writes=initial_writes,
            wall_s_per_slice=0.4,
            configured_wall_s=None,
            configured_stall_s=0.5,
        )
        for name, res, expected_reason in (
            ("power_loss_phase1", pl1, expected_p1_reason),
            ("power_loss_phase2", pl2, expected_p2_reason),
            ("instruction_skip", iskip, expected_p1_reason),
        ):
            st, outcome, slot, fclass, _sig, _verdict, _summary = res
            assert st["reason"] == expected_reason, (name, initial_writes, st["reason"])
            assert outcome == "no_boot", (name, initial_writes, outcome)
            assert slot is None, (name, initial_writes, slot)
            assert fclass == "unrecoverable", (name, initial_writes, fclass)
        assert iskip[0]["emulated_s"] == pl1[0]["emulated_s"]
        assert iskip[6]["issue_points"] == 0
        assert iskip[6]["dos_crash_points"] == 1
        assert iskip[5].startswith("PASS")

    # 2. With no stall period configured (real 20.0s default on every fault type),
    # instruction-skip and power-loss both exhaust their slice budget as timeout/incomplete.
    for phase1_slice, expected_p1_emulated_s in (("0.10", 20.0), ("0.02", 4.0)):
        for initial_writes in (0, 4):
            pl1 = _run_model(
                fault_kind="power_loss_phase1",
                initial_writes=initial_writes,
                wall_s_per_slice=0.001,
                configured_wall_s=None,
                configured_stall_s=None,
                phase1_slice=phase1_slice,
            )
            pl2 = _run_model(
                fault_kind="power_loss_phase2",
                initial_writes=initial_writes,
                wall_s_per_slice=0.001,
                configured_wall_s=None,
                configured_stall_s=None,
                phase1_slice=phase1_slice,
            )
            iskip = _run_model(
                fault_kind="instruction_skip",
                initial_writes=initial_writes,
                wall_s_per_slice=0.001,
                configured_wall_s=None,
                configured_stall_s=None,
                phase1_slice=phase1_slice,
            )
            for name, res in (
                ("power_loss_phase1", pl1),
                ("power_loss_phase2", pl2),
                ("instruction_skip", iskip),
            ):
                st, outcome, slot, fclass, _sig, verdict, summary = res
                assert st["reason"] == "budget", (name, phase1_slice, initial_writes, st["reason"])
                assert outcome == "timeout", (name, phase1_slice, initial_writes, outcome)
                assert slot is None, (name, phase1_slice, initial_writes, slot)
                assert fclass == "incomplete", (name, phase1_slice, initial_writes, fclass)
                assert summary["timeout_points"] == 1
                assert verdict.startswith("FAIL — campaign incomplete")
            assert iskip[0]["emulated_s"] == expected_p1_emulated_s
            assert pl1[0]["emulated_s"] == expected_p1_emulated_s
            assert pl2[0]["emulated_s"] == 10.0

    # 3. Slow non-booting loop (~5s per 0.10s slice) with configured 0.5s stall:
    # derived 10s host budget times out as incomplete, while an explicit
    # phase1_wall_timeout_s=60s lets it reach the stall period.
    slow_timeout = _run_model(
        fault_kind="instruction_skip",
        initial_writes=0,
        wall_s_per_slice=5.0,
        configured_wall_s=None,
        configured_stall_s=0.5,
    )
    assert str(slow_timeout[0]["reason"]).startswith("wall_timeout(")
    assert slow_timeout[1] == "timeout"
    assert slow_timeout[3] == "incomplete"

    slow_decided = _run_model(
        fault_kind="instruction_skip",
        initial_writes=0,
        wall_s_per_slice=5.0,
        configured_wall_s=60.0,
        configured_stall_s=0.5,
    )
    assert slow_decided[0]["reason"] == "no_boot_stall(0.50s_emulated)"
    assert slow_decided[1] == "no_boot"
    assert slow_decided[3] == "unrecoverable"


def test_self_branch_and_wfi_do_not_stop_early_before_delayed_redirect() -> None:
    """Delayed watchdog reset, M33 high IRQ, NMI, or NS redirect must not be masked by early halt stops."""
    slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
    vectors = {0x2000: 0x20000100, 0x2004: 0x2041, 0x4000: 0x20000100, 0x4004: 0x4041}

    redirect_cases = (
        ("watchdog_reset", "cortex-m4", {0x100: 0xE7FE}, 0x100, {}),
        ("m33_iser8_irq256", "cortex-m33", {0x100: 0xE7FE}, 0x100, {0xE000E120: 1}),
        ("external_nmi", "cortex-m4", {0x100: 0xBF30, 0x102: 0xE7FD}, 0x102, {}),
        ("trustzone_ns", "cortex-m33", {0x100: 0xE7FE}, 0x100, {0xE002E100: 1}),
    )

    for label, cpu_model, code, start_pc, extra_mem in redirect_cases:
        clock = _FakeClock()
        calls = []
        mem = dict(vectors)
        mem.update(extra_mem)

        def runner(s, duration, wd, lbl, _c=calls, _clk=clock):
            _c.append(lbl)
            _clk.advance(0.02)
            s["insns"] += 0 if start_pc == 0x102 else 100
            if len(_c) >= 4:
                s["vtor"] = 0x4000
                s["regs"][15] = 0x4040
            return None

        ns, cpu, state = _build_instruction_skip_runtime_env(
            read_halfword=code.get,
            is_mapped=lambda _a: True,
            runfor_handler=runner,
            regs={15: start_pc},
            clock=clock,
            slot_ranges=slots,
            memory_words=mem,
            cpu_model=cpu_model,
            primask=1,
        )
        ns["success_pc_slot"] = "exec"
        ns["progress_stall_timeout_s"] = 2.0
        status = ns["run_until_done"](
            cpu,
            label=label,
            time_slice="0.02",
            max_iters=120,
            wall_timeout=10.0,
            stop_on_fault=False,
            detect_instruction_skip_hang=True,
            wall_timeout_clamp_runfor=True,
        )
        outcome, slot, signals = ns["evaluate_boot_outcome"](
            state["vtor"],
            state["regs"][15],
            fault_injected=True,
            effective_criteria={"vtor_slot": "exec"},
            p2_status=status,
        )
        row = {
            "is_control": False,
            "fault_injected": True,
            "fault_type": "i:0x100:nop",
            "fault_at": 0x100,
            "boot_outcome": outcome,
            "boot_slot": slot,
            "effective_success_criteria": {"vtor_slot": "exec"},
            "instruction_skip_severity_model": "security",
            "signals": signals,
        }
        row["fault_class"] = ns["classify_fault_result"](
            outcome, slot, signals, row["effective_success_criteria"]
        )
        verdict, summary = _summarize_single_instruction_skip_row(row, severity_model="security")

        assert status["reason"] == "vtor_captured", label
        assert len(calls) == 5, label
        assert outcome == "wrong_pc", label
        assert slot == "staging", label
        assert summary["issue_points"] == 1, label
        assert verdict.startswith("FAIL"), label

    # When nothing redirects across the entire run_duration, constant-PC halt ends as no_boot_stall.
    clock_idle = _FakeClock()
    ns_idle, cpu_idle, state_idle = _build_instruction_skip_runtime_env(
        read_halfword={0x100: 0xE7FE}.get,
        is_mapped=lambda _a: True,
        runfor_handler=lambda s, d, w, l: clock_idle.advance(0.001),
        regs={15: 0x100},
        clock=clock_idle,
        slot_ranges=slots,
        memory_words=vectors,
    )
    ns_idle["progress_stall_timeout_s"] = 0.5
    st_idle = ns_idle["run_until_done"](
        cpu_idle,
        label="true_halt",
        time_slice="0.10",
        max_iters=20,
        wall_timeout=10.0,
        stop_on_fault=False,
        detect_instruction_skip_hang=True,
        wall_timeout_clamp_runfor=True,
    )
    out_idle, slot_idle, _ = ns_idle["evaluate_boot_outcome"](
        state_idle["vtor"], state_idle["regs"][15], fault_injected=True, p2_status=st_idle
    )
    assert st_idle["reason"] == "no_boot_stall(0.50s_emulated)"
    assert st_idle["emulated_s"] >= 0.5
    assert out_idle == "no_boot"
    assert slot_idle is None


def test_budget_stop_order_only_applies_to_instruction_skip_not_ordinary_recovery() -> None:
    """Budget stops without a fault are timeout for instruction-skip, while ordinary recovery keeps origin/main hard_fault."""
    slots = {"exec": (0x0000C000, 0x00082000), "staging": (0x00082000, 0x000F8000)}
    # Header magic at slot base (offset 0) instead of a vector table makes reset_vector_valid=False.
    header_words = {0x0000C000: 0x96F3B83D, 0x0000C004: 0x00000000}

    for stop_reason in ("wall_timeout(5s)", "instruction_limit(2000000)", "budget"):
        # 1. Direct recovery_failure_outcome parity on the exact same row evidence.
        ns_fn = _load_runtime_functions("recovery_failure_outcome")
        ordinary_ev = {
            "stop_reason": stop_reason,
            "reset_vector_valid": False,
            "hardfault_observed": False,
            "lockup_observed": False,
        }
        iskip_ev = dict(ordinary_ev, instruction_skip_budget_stop=True)
        assert ns_fn["recovery_failure_outcome"](ordinary_ev, False) == "hard_fault", stop_reason
        assert ns_fn["recovery_failure_outcome"](iskip_ev, False) == "timeout", stop_reason

        # 2. End-to-end through evaluate_boot_outcome for ordinary (w/e/b) vs instruction-skip.
        for is_iskip, expected_outcome, expected_class in (
            (False, "hard_fault", "unrecoverable"),
            (True, "timeout", "incomplete"),
        ):
            clock = _FakeClock()
            ns, _cpu, _state = _build_instruction_skip_runtime_env(
                read_halfword={}.get,
                is_mapped=lambda _a: True,
                runfor_handler=lambda *a: None,
                regs={15: 0x00002572},
                clock=clock,
                slot_ranges=slots,
                memory_words=header_words,
            )
            p2_status = {"reason": stop_reason}
            if is_iskip:
                p2_status["instruction_skip_mode"] = True
                if stop_reason.startswith("wall_timeout"):
                    p2_status["wall_timeout_clamped"] = True
            outcome, slot, signals = ns["evaluate_boot_outcome"](
                0,
                0x00002572,
                fault_injected=True,
                p2_status=p2_status,
            )
            assert signals["recovery_execution"]["reset_vector_valid"] is False
            assert signals["recovery_execution"]["hardfault_observed"] is False
            assert outcome == expected_outcome, (stop_reason, is_iskip)
            assert slot is None
            assert ns["classify_fault_result"](outcome, slot, signals) == expected_class


def test_watchdog_pause_does_not_bypass_vtor_settling() -> None:
    """A clamped watchdog observing a transient VTOR must time out instead of passing."""
    slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
    vectors = {0x2000: 0x20000100, 0x2004: 0x2041, 0x4000: 0x20000100, 0x4004: 0x4041}

    def _run_sequence(clamped_pause: bool):
        clock = _FakeClock()
        calls = []

        def runner(s, duration, wd, label):
            calls.append((label, float(wd)))
            first = len(calls) == 1
            s["vtor"] = 0x2000 if first else 0x4000
            s["regs"][15] = 0x2040 if first else 0x4040
            s["insns"] += 20
            if first and clamped_pause:
                s["is_halted"] = True
                clock.advance(float(wd))
                return {"error_kind": "runfor_watchdog", "pc": "0x00002040"}
            clock.advance(0.02)
            return None

        ns, cpu, state = _build_instruction_skip_runtime_env(
            read_halfword={}.get,
            is_mapped=lambda _a: True,
            runfor_handler=runner,
            regs={15: 0x100},
            clock=clock,
            slot_ranges=slots,
            memory_words=vectors,
        )
        status = ns["run_until_done"](
            cpu,
            label="transient",
            time_slice="0.02",
            max_iters=20,
            wall_timeout=20.0,
            stop_on_fault=False,
            vtor_settle_iters=2,
            detect_instruction_skip_hang=True,
            wall_timeout_clamp_runfor=True,
        )
        outcome, slot, _sig = ns["evaluate_boot_outcome"](
            state["vtor"], state["regs"][15], fault_injected=True, p2_status=status
        )
        return status, outcome, slot, calls

    normal_status, normal_outcome, normal_slot, _ = _run_sequence(clamped_pause=False)
    assert normal_status["reason"] == "vtor_captured"
    assert normal_outcome == "wrong_image"
    assert normal_slot == "staging"

    paused_status, paused_outcome, _paused_slot, paused_calls = _run_sequence(clamped_pause=True)
    assert str(paused_status["reason"]).startswith("wall_timeout(")
    assert paused_outcome == "timeout"
    assert len(paused_calls) == 1


def test_historic_app_pc_does_not_mask_later_bootloader_halt() -> None:
    """An earlier app PC must not turn a later bootloader halt into an app handoff."""
    slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
    vectors = {0x2000: 0x20000100, 0x2004: 0x2041, 0x4000: 0x20000100, 0x4004: 0x4041}
    clock = _FakeClock()
    samples = []

    def runner(s, duration, wd, label):
        samples.append(label)
        s["regs"][15] = 0x2040 if len(samples) == 1 else 0x102
        s["insns"] += int(len(samples) <= 2)
        clock.advance(0.125)
        return None

    ns, cpu, state = _build_instruction_skip_runtime_env(
        read_halfword={0x100: 0xBF30, 0x102: 0xE7FD}.get,
        is_mapped=lambda _a: True,
        runfor_handler=runner,
        regs={15: 0x100},
        clock=clock,
        slot_ranges=slots,
        memory_words=vectors,
    )
    status = ns["run_until_done"](
        cpu,
        time_slice="0.02",
        max_iters=200,
        wall_timeout=1.0,
        stop_on_fault=False,
        detect_instruction_skip_hang=True,
        wall_timeout_clamp_runfor=True,
    )
    outcome, slot, signals = ns["evaluate_boot_outcome"](
        state["vtor"],
        state["regs"][15],
        fault_injected=True,
        effective_criteria={"vtor_slot": "exec"},
        p2_status=status,
    )
    row = {
        "is_control": False,
        "fault_injected": True,
        "fault_type": "i",
        "fault_at": 1,
        "boot_outcome": outcome,
        "boot_slot": slot,
        "effective_success_criteria": {"vtor_slot": "exec"},
        "signals": signals,
    }
    row["fault_class"] = ns["classify_fault_result"](outcome, slot, signals, row["effective_success_criteria"])
    verdict, summary = _summarize_single_instruction_skip_row(row)

    assert str(status["reason"]).startswith("wall_timeout(")
    assert outcome == "timeout"
    assert summary["timeout_points"] == 1
    assert verdict.startswith("FAIL")

    # Even on no_boot_stall while sticky_pc holds an earlier app address,
    # evaluate_boot_outcome checks the current PC (in bootloader) -> no_boot.
    direct_outcome, direct_slot, _direct_sig = ns["evaluate_boot_outcome"](
        0,
        0x102,
        fault_injected=True,
        effective_criteria={"vtor_slot": "exec"},
        p2_status={"reason": "no_boot_stall(1.00s_emulated)", "instruction_skip_mode": True},
    )
    assert direct_outcome == "no_boot"
    assert direct_slot is None


def test_no_extra_run_after_deadline_or_step_limit() -> None:
    """Expired wall deadline and max_step_limit must stop immediately without extra runs."""
    slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
    vectors = {0x2000: 0x20000100, 0x2004: 0x2041, 0x4000: 0x20000100, 0x4004: 0x4041}
    poll_code = {0x100: 0x6808, 0x102: 0x2800, 0x104: 0xD0FC}

    # Case 1: wall deadline expires on slice 1 -> no second RunFor, incomplete campaign.
    clock1 = _FakeClock()
    calls1 = []

    def runner1(s, duration, wd, label):
        calls1.append((label, float(wd)))
        clock1.advance(float(wd))
        s["insns"] += 3
        s["is_halted"] = True
        return {"error_kind": "runfor_watchdog", "pc": "0x00000100"}

    ns1, cpu1, state1 = _build_instruction_skip_runtime_env(
        read_halfword=poll_code.get,
        is_mapped=lambda _a: True,
        runfor_handler=runner1,
        regs={0: 0, 1: 0x60000000, 15: 0x100},
        clock=clock1,
        slot_ranges=slots,
        memory_words=vectors,
    )
    st1 = ns1["run_until_done"](
        cpu1,
        label="deadline",
        wall_timeout=1.0,
        time_slice="0.02",
        stop_on_fault=False,
        detect_instruction_skip_hang=True,
        wall_timeout_clamp_runfor=True,
    )
    out1, _slot1, _sig1 = ns1["evaluate_boot_outcome"](
        state1["vtor"], state1["regs"][15], fault_injected=True, p2_status=st1
    )
    assert calls1 == [("deadline", 1.0)]
    assert st1["wall_time_breakdown"]["run_for_calls"] == 1
    assert str(st1["reason"]).startswith("wall_timeout(")
    assert out1 == "timeout"

    # Case 2: max_step_limit reached on slice 1 -> no settle RunFor, steps stay at limit.
    clock2 = _FakeClock()
    calls2 = []

    def runner2(s, duration, wd, label):
        calls2.append((label, float(wd)))
        clock2.advance(0.02)
        s["insns"] += 3
        s["vtor"] = 0x2000
        s["regs"][15] = 0x2040
        return None

    ns2, cpu2, state2 = _build_instruction_skip_runtime_env(
        read_halfword=poll_code.get,
        is_mapped=lambda _a: True,
        runfor_handler=runner2,
        regs={0: 0, 1: 0x60000000, 15: 0x100},
        clock=clock2,
        slot_ranges=slots,
        memory_words=vectors,
    )
    ns2["max_step_limit"] = 3
    st2 = ns2["run_until_done"](
        cpu2,
        label="steplim",
        wall_timeout=10.0,
        time_slice="0.02",
        stop_on_fault=False,
        detect_instruction_skip_hang=True,
        wall_timeout_clamp_runfor=True,
    )
    out2, _slot2, _sig2 = ns2["evaluate_boot_outcome"](
        state2["vtor"], state2["regs"][15], fault_injected=True, p2_status=st2
    )
    assert calls2 == [("steplim", 10.0)]
    assert st2["wall_time_breakdown"]["run_for_calls"] == 1
    assert st2["executed_instructions"] == 3
    assert st2["reason"] == "instruction_limit(3)"
    assert out2 == "timeout"


def test_finite_peripheral_polling_and_untaken_unmapped_load_complete_and_boot() -> None:
    """Two equal poll reads or an untaken unmapped load must never be judged a hang."""
    slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
    vectors = {0x2000: 0x20000100, 0x2004: 0x2041, 0x4000: 0x20000100, 0x4004: 0x4041}

    poll_code = {0x100: 0x6808, 0x102: 0x2800, 0x104: 0xD0FC}
    clock_p = _FakeClock()
    poll_reads = []

    def poll_runner(s, duration, wd, label):
        clock_p.advance(0.02)
        if not s["vtor"]:
            poll_reads.append(s["regs"][1])
            s["regs"][0] = int(len(poll_reads) >= 3)
            s["insns"] += 3
            if s["regs"][0] != 0:
                s["vtor"], s["regs"][15] = 0x2000, 0x2040
        return None

    ns_p, cpu_p, state_p = _build_instruction_skip_runtime_env(
        read_halfword=poll_code.get,
        is_mapped=lambda _a: True,
        runfor_handler=poll_runner,
        regs={0: 0, 1: 0x4001E400, 15: 0x100},
        clock=clock_p,
        slot_ranges=slots,
        memory_words=vectors,
    )
    st_p = ns_p["run_until_done"](
        cpu_p,
        label="poll",
        wall_timeout=10.0,
        time_slice="0.02",
        stop_on_fault=False,
        detect_instruction_skip_hang=True,
        wall_timeout_clamp_runfor=True,
    )
    out_p, slot_p, _ = ns_p["evaluate_boot_outcome"](
        state_p["vtor"], state_p["regs"][15], fault_injected=True, p2_status=st_p
    )
    assert len(poll_reads) == 3
    assert st_p["reason"] == "vtor_captured"
    assert out_p == "success"
    assert slot_p == "exec"

    counted_code = {0x100: 0xB102, 0x102: 0x6808, 0x104: 0x3B01, 0x106: 0xD1FB}
    clock_u = _FakeClock()
    data_reads = []

    def counted_runner(s, duration, wd, label):
        clock_u.advance(0.02)
        if not s["vtor"]:
            if s["regs"][2] != 0:
                data_reads.append(s["regs"][1])
            s["regs"][3] -= 1
            s["insns"] += 3
            if s["regs"][3] == 0:
                s["vtor"], s["regs"][15] = 0x2000, 0x2040
        return None

    ns_u, cpu_u, state_u = _build_instruction_skip_runtime_env(
        read_halfword=counted_code.get,
        is_mapped=lambda a: a != 0x60000000,
        runfor_handler=counted_runner,
        regs={0: 0, 1: 0x60000000, 2: 0, 3: 5, 15: 0x100},
        clock=clock_u,
        slot_ranges=slots,
        memory_words=vectors,
    )
    st_u = ns_u["run_until_done"](
        cpu_u,
        label="counted",
        wall_timeout=10.0,
        time_slice="0.02",
        stop_on_fault=False,
        detect_instruction_skip_hang=True,
        wall_timeout_clamp_runfor=True,
    )
    out_u, slot_u, _ = ns_u["evaluate_boot_outcome"](
        state_u["vtor"], state_u["regs"][15], fault_injected=True, p2_status=st_u
    )
    assert data_reads == []
    assert state_u["regs"][3] == 0
    assert st_u["reason"] == "vtor_captured"
    assert out_u == "success"
    assert slot_u == "exec"


def test_ordinary_recovery_wfi_before_timer_interrupt_is_untouched() -> None:
    """Ordinary recovery sleeping in WFI before an interrupt must boot normally."""
    slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
    vectors = {0x2000: 0x20000100, 0x2004: 0x2041, 0x4000: 0x20000100, 0x4004: 0x4041}
    clock = _FakeClock()
    calls = []

    def runner(s, duration, wd, label):
        calls.append((label, float(wd)))
        s["insns"] += int(len(calls) == 1)
        if len(calls) >= 4:
            s["vtor"], s["regs"][15] = 0x2000, 0x2040
            s["insns"] += 100
        clock.advance(0.02)
        return None

    ns, cpu, state = _build_instruction_skip_runtime_env(
        read_halfword={0x100: 0xBF30, 0x102: 0xE7FD}.get,
        is_mapped=lambda _a: True,
        runfor_handler=runner,
        regs={15: 0x102},
        clock=clock,
        slot_ranges=slots,
        memory_words=vectors,
    )
    status = ns["run_until_done"](
        cpu,
        label="phase2_recovery",
        time_slice="0.02",
        max_iters=20,
        wall_timeout=20.0,
        stop_on_fault=False,
        expect_writes=False,
        zero_writes_is_brick=False,
        reset_already_observed=True,
        effective_criteria={"vtor_slot": "exec"},
        fault_injected=True,
    )
    outcome, slot, _ = ns["evaluate_boot_outcome"](
        state["vtor"], state["regs"][15], fault_injected=True, p2_status=status
    )
    assert status["reason"] == "vtor_captured"
    assert outcome == "success"
    assert slot == "exec"


def test_post_vtor_settling_clamps_watchdog_to_remaining_budget() -> None:
    """Post-VTOR settle RunFor must receive remaining phase wall budget, not 300s."""
    slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
    vectors = {0x2000: 0x20000100, 0x2004: 0x2041, 0x4000: 0x20000100, 0x4004: 0x4041}
    clock = _FakeClock()
    calls = []

    def runner(s, duration, wd, label):
        calls.append((label, round(float(wd), 3)))
        s["vtor"], s["regs"][15] = 0x2000, 0x2040
        s["insns"] += 20
        if "post_vtor" in label:
            clock.advance(float(wd))
            return {"error_kind": "runfor_watchdog", "pc": "0x00002040"}
        clock.advance(0.9)
        return None

    ns, cpu, state = _build_instruction_skip_runtime_env(
        read_halfword={}.get,
        is_mapped=lambda _a: True,
        runfor_handler=runner,
        regs={15: 0x100},
        clock=clock,
        slot_ranges=slots,
        memory_words=vectors,
    )
    status = ns["run_until_done"](
        cpu,
        label="settle",
        time_slice="0.02",
        max_iters=20,
        wall_timeout=1.0,
        stop_on_fault=False,
        vtor_settle_iters=0,
        detect_instruction_skip_hang=True,
        wall_timeout_clamp_runfor=True,
    )
    outcome, _slot, _ = ns["evaluate_boot_outcome"](
        state["vtor"], state["regs"][15], fault_injected=True, p2_status=status
    )
    assert calls == [("settle", 1.0), ("settle_post_vtor", 0.1)]
    assert round(clock.time() - 100.0, 3) == 1.0
    assert status.get("infrastructure_error") is not True
    assert str(status["reason"]).startswith("wall_timeout(")
    assert outcome == "timeout"


def test_app_slot_wfi_stall_without_vtor_evaluates_real_image_hash_and_catches_corrupt_image() -> None:
    """WFI stall inside an app slot with skipped VTOR evaluates real content hashes and forbidden slots."""
    import hashlib

    slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
    vectors = {0x2000: 0x20000100, 0x2004: 0x2041, 0x4000: 0x20000100, 0x4004: 0x4041}
    good_payload = b"legitimate-app-v1"
    corrupt_payload = b"corrupted-app-bytes"
    good_digest = hashlib.sha256(good_payload).hexdigest()
    corrupt_digest = hashlib.sha256(corrupt_payload).hexdigest()

    def _run_app_wfi(slot_bytes: bytes, app_pc: int = 0x2054, pc_slot: str = ""):
        clock = _FakeClock()

        def runner(s, duration, wd, label):
            clock.advance(0.001)
            s["regs"][15] = app_pc
            return None

        ns, cpu, state = _build_instruction_skip_runtime_env(
            read_halfword={app_pc - 2: 0xBF30, app_pc: 0xE7FE}.get,
            is_mapped=lambda _a: True,
            runfor_handler=runner,
            regs={15: app_pc},
            clock=clock,
            slot_ranges=slots,
            memory_words=vectors,
        )
        ns.update(
            progress_stall_timeout_s=0.5,
            success_pc_slot=pc_slot,
            success_image_hash=True,
            success_image_hash_slot="exec",
            expected_exec_sha256=good_digest,
            image_exec_sha256=good_digest,
            expected_image_name="exec",
            compute_slot_hash=lambda _sn: hashlib.sha256(slot_bytes).hexdigest(),
        )
        criteria = {
            "vtor_slot": "exec",
            "pc_slot": pc_slot,
            "image_hash": True,
            "image_hash_slot": "exec",
            "expected_image": "exec",
        }
        status = ns["run_until_done"](
            cpu,
            label="app_wfi",
            wall_timeout=10.0,
            time_slice="0.10",
            max_iters=20,
            stop_on_fault=False,
            detect_instruction_skip_hang=True,
            wall_timeout_clamp_runfor=True,
        )
        outcome, slot, signals = ns["evaluate_boot_outcome"](
            state["vtor"],
            state["regs"][15],
            fault_injected=True,
            effective_criteria=criteria,
            p2_status=status,
        )
        row = {
            "is_control": False,
            "fault_injected": True,
            "fault_type": "i:0xC8",
            "fault_at": 0xC8,
            "boot_outcome": outcome,
            "boot_slot": slot,
            "effective_success_criteria": criteria,
            "signals": signals,
        }
        row["fault_class"] = ns["classify_fault_result"](outcome, slot, signals, criteria)
        verdict, summary = _summarize_single_instruction_skip_row(row)
        return status, outcome, slot, signals, verdict, summary

    st_good, out_good, slot_good, sig_good, verdict_good, sum_good = _run_app_wfi(good_payload, 0x2054)
    assert st_good["reason"] == "no_boot_stall(0.50s_emulated)"
    assert out_good == "wrong_image"
    assert slot_good == "exec"
    assert sig_good["image_hash_match"] == "exec_image"
    assert sig_good["vtor_ok"] is False
    assert sig_good["vector_table_relocated"] is False
    assert sum_good["issue_points"] == 0
    assert sum_good["security_bypass_points"] == 0
    assert sum_good["dos_crash_points"] == 1
    assert verdict_good.startswith("PASS")

    st_bad, out_bad, slot_bad, sig_bad, verdict_bad, sum_bad = _run_app_wfi(corrupt_payload, 0x2054)
    assert st_bad["reason"] == "no_boot_stall(0.50s_emulated)"
    assert out_bad == "wrong_image"
    assert slot_bad == "exec"
    assert sig_bad["image_hash_actual"] == corrupt_digest
    assert sig_bad["image_hash_match"] == "unknown"
    assert sig_bad["content_mismatch"] is True
    assert sum_bad["issue_points"] == 1
    assert verdict_bad.startswith("FAIL")

    st_forbid, out_forbid, slot_forbid, _sig_f, verdict_forbid, sum_forbid = _run_app_wfi(
        good_payload, 0x4054, pc_slot="exec"
    )
    assert st_forbid["reason"] == "no_boot_stall(0.50s_emulated)"
    assert out_forbid == "wrong_pc"
    assert slot_forbid == "staging"
    assert sum_forbid["issue_points"] == 1
    assert verdict_forbid.startswith("FAIL")


def test_setup_notice_uses_runtime_globals_and_preserves_script_exceptions(tmp_path):
    import threading
    import pytest
    from script_notices import NoticeRecorder, read_notices

    namespace = _load_runtime_functions(
        'record_notice', '_include_phase_setup', '_publish_setup_hook_context',
        globals_dict={
            'NoticeRecorder': NoticeRecorder,
            '_notice_recorders': {}, '_notice_lock': threading.RLock(),
            'get_optional_var': lambda name, default: str(tmp_path) if name == 'notice_dir' else default,
            'monitor': SimpleNamespace(Machine=None), 'bus': None,
            'backend': {'data': object()},
            'setup_once_per_machine': False, '_phase_setup_runs': set(),
        },
    )
    script = tmp_path / 'setup.py'
    script.write_text("record_notice('input not verified')\n")
    namespace['_include_phase_setup'](str(script), 'profile')
    namespace['_include_phase_setup'](str(script), 'update:install')
    assert read_notices(str(tmp_path))['entries'] == [
        {'text': 'input not verified', 'calls': 2},
    ]
    script.write_text("record_notice('recorded before failure')\nraise RuntimeError('setup failed')\n")
    with pytest.raises(RuntimeError, match='setup failed'):
        namespace['_include_phase_setup'](str(script), 'profile')
    assert 'recorded before failure' in [e['text'] for e in read_notices(str(tmp_path))['entries']]
    script.write_text("record_notice('')\n")
    with pytest.raises(ValueError, match='must not be empty'):
        namespace['_include_phase_setup'](str(script), 'profile')


def test_setup_notices_reach_passing_audit_report(tmp_path):
    import json
    import os
    import shutil
    import subprocess
    import pytest
    import yaml

    renode_test = os.environ.get('RENODE_TEST') or shutil.which('renode-test')
    if not renode_test:
        pytest.skip('requires Renode')
    setup = tmp_path / 'setup.py'
    setup.write_text(
        "import os\n"
        "record_notice('input not verified')\n"
        "first = setup_args['notice_marker']\n"
        "if not os.path.exists(first):\n"
        "    record_notice('first boot only')\n"
        "    with open(first, 'w') as stream:\n"
        "        stream.write('recorded')\n"
    )
    data = yaml.safe_load((ROOT / 'examples/phase2_mram_parity/profile_followup.yaml').read_text())
    data['setup_script'] = {'path': str(setup), 'on_recovery': True}
    data['setup_args'] = {'notice_marker': str(tmp_path / 'first-boot')}
    profile = tmp_path / 'profile.yaml'
    profile.write_text(yaml.safe_dump(data))
    for workers, suffix in [(1, '.py'), (2, '.py'), (1, '.resc')]:
        if suffix == '.resc':
            monitor_setup = setup.with_suffix('.resc')
            monitor_source = setup.read_text().replace("setup_args['notice_marker']", repr(str(tmp_path / 'first-boot')))
            monitor_setup.write_text('python \"\"\"\n' + monitor_source + '\"\"\"\n')
            data['setup_script']['path'] = str(monitor_setup)
            profile.write_text(yaml.safe_dump(data))
        (tmp_path / 'first-boot').unlink(missing_ok=True)
        output = tmp_path / 'audit-{}{}.json'.format(workers, suffix)
        completed = subprocess.run([
            sys.executable, str(ROOT / 'scripts/audit_bootloader.py'),
            '--profile', str(profile), '--repo-root', str(ROOT),
            '--renode-test', renode_test, '--output', str(output),
            '--workers', str(workers),
        ], cwd=ROOT, capture_output=True, text=True, timeout=900)
        output.with_suffix('.stdout.log').write_text(completed.stdout)
        output.with_suffix('.stderr.log').write_text(completed.stderr)
        assert completed.returncode == 0, completed.stderr
        report = json.loads(output.read_text())
        assert report['summary']['verdict_status'] == 'pass'
        assert not report['summary']['has_warnings']
        entries = report['notices']['entries']
        assert [entry['text'] for entry in entries] == ['first boot only', 'input not verified']
        assert entries[0]['calls'] == 1
        assert entries[1]['calls'] > 1
        assert report['notices']['omitted_calls'] == 0
        assert completed.stderr.count('NOTICE: "first boot only"') == 1
        assert completed.stderr.count('NOTICE: "input not verified"') == 1

    profiles = []
    for label in ['first', 'second']:
        data['name'] = 'setup_notices_' + label
        data['setup_script']['path'] = str(setup)
        data['setup_args']['notice_marker'] = str(tmp_path / ('first-boot-' + label))
        path = tmp_path / (label + '.yaml')
        path.write_text(yaml.safe_dump(data))
        profiles.extend(['--profile', str(path)])
    output_dir = tmp_path / 'multi-profile'
    completed = subprocess.run([
        sys.executable, str(ROOT / 'scripts/audit_bootloader.py'), *profiles,
        '--repo-root', str(ROOT), '--renode-test', renode_test,
        '--output-dir', str(output_dir), '--workers', '1',
    ], cwd=ROOT, capture_output=True, text=True, timeout=900)
    (tmp_path / 'multi-profile.stderr.log').write_text(completed.stderr)
    (tmp_path / 'multi-profile.stdout.log').write_text(completed.stdout)
    assert completed.returncode == 0, completed.stderr
    reports = [json.loads(path.read_text()) for path in sorted(output_dir.glob('*.json'))]
    assert len(reports) == 2
    for report in reports:
        assert report['summary']['verdict_status'] == 'pass'
        assert not report['summary']['has_warnings']
        assert [entry['text'] for entry in report['notices']['entries']] == [
            'first boot only', 'input not verified',
        ]
        assert report['notices']['entries'][0]['calls'] == 1
    assert completed.stderr.count('NOTICE: "first boot only"') == 2
    assert completed.stderr.count('NOTICE: "input not verified"') == 2


def test_warm_calibration_cache_preserves_calibration_only_notice(tmp_path):
    import json
    import os
    import shutil
    import subprocess
    import pytest
    import yaml

    renode_test = os.environ.get('RENODE_TEST') or shutil.which('renode-test')
    if not renode_test:
        pytest.skip('requires Renode')
    setup = tmp_path / 'setup.py'
    setup.write_text("if calibration_mode:\n    record_notice('calibration input not verified')\n")
    data = yaml.safe_load((ROOT / 'examples/phase2_mram_parity/profile_followup.yaml').read_text())
    data['setup_script'] = {'path': str(setup)}
    profile = tmp_path / 'profile.yaml'
    profile.write_text(yaml.safe_dump(data))
    reports = []
    for label in ['cold', 'warm']:
        output = tmp_path / (label + '.json')
        completed = subprocess.run([
            sys.executable, str(ROOT / 'scripts/audit_bootloader.py'), '--profile', str(profile),
            '--repo-root', str(ROOT), '--renode-test', renode_test, '--workers', '1',
            '--reuse-calibration', str(tmp_path / 'cache'), '--output', str(output),
        ], cwd=ROOT, capture_output=True, text=True, timeout=900)
        (tmp_path / (label + '.stderr.log')).write_text(completed.stderr)
        assert completed.returncode == 0, completed.stderr
        report = json.loads(output.read_text())
        assert report['summary']['verdict_status'] == 'pass'
        assert [entry['text'] for entry in report['notices']['entries']] == ['calibration input not verified']
        assert completed.stderr.count('NOTICE: "calibration input not verified"') == 1
        reports.append(report)
    assert reports[0]['calibration']['performed'] is True
    assert reports[1]['calibration']['performed'] is False
    assert reports[1]['calibration']['source'] == 'cache'
    assert reports[0]['notices'] == reports[1]['notices']
