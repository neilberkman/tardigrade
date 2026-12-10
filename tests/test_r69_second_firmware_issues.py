# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for Round 69 second-firmware issues (items 472-475)."""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from stimulus import StimulusAPI  # noqa: E402

RUNTIME_PATH = SCRIPTS / "run_runtime_fault_sweep.py"


def _load_runtime_nodes(*names: str, globals_dict: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    src = RUNTIME_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(RUNTIME_PATH))
    wanted = set(names)
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {n.name for n in selected} == wanted
    ns: Dict[str, Any] = dict(globals_dict or {})
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME_PATH), "exec"),
        ns,
        ns,
    )
    return ns


# ---------------------------------------------------------------------------
# Item 472: Firmware-requested CPU reset recorded as firmware_requested
# ---------------------------------------------------------------------------


class _FakePowerDomain:
    def __init__(self, initial_boots: int = 0) -> None:
        self.BootCount = initial_boots

    def StartTrial(self) -> None:
        self.BootCount = 0

    def PreparePowerOn(self) -> None:
        pass

    def BeginPowerLoss(self) -> None:
        pass

    def EndPowerLoss(self) -> None:
        pass

    def reset_boot(self) -> None:
        self.BootCount += 1


def _simulate_two_cycle_cpu_reset(
    *,
    firmware_requested: bool,
    with_power_domain: bool,
    domain_increments_on_cpu_reset: bool = False,
) -> tuple[Dict[str, Any], List[tuple[int, str]]]:
    on_reset_events: List[tuple[int, str]] = []
    role: Dict[str, Any] = {"cycle": 0, "reset_kind": "power_on"}
    dom = _FakePowerDomain() if with_power_domain else None

    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: int(role.get("cycle", 0)),
        reset_kind_provider=lambda: str(role.get("reset_kind", "power_on")),
    )
    api.on_reset(lambda boot_idx, kind: on_reset_events.append((boot_idx, kind)))

    def _sync_role_globals(updated_role: Dict[str, Any]) -> Dict[str, Any]:
        role.update(updated_role)
        return dict(role)

    ns = _load_runtime_nodes(
        "_set_next_reset_kind",
        "_reset_trial_boot_history",
        "_sync_boot_reset_kinds_from_domain",
        "_before_machine_reset",
        "_after_machine_reset",
        "_firmware_requested_reset",
        "_stimulus_machine_reset_observed",
        "_stimulus_boot_entry_observed",
        "build_cycle_record",
        "annotate_boot_span_result",
        globals_dict={
            "stimulus": api,
            "power_domain": dom,
            "_trial_boot_reset_kinds": [],
            "_next_reset_kind": "power_on",
            "_current_boot_reset_kind": "power_on",
            "_reset_domain_boot_count_seen": 0,
            "_current_boot_role": role,
            "_sync_boot_role_globals": _sync_role_globals,
            "_sync_boot_role_reset_kind": lambda rk=None: role.update(
                {"reset_kind": str(rk or ns["_current_boot_reset_kind"])}
            ),
            "get_boot_role": lambda: dict(role),
            "collect_semantic_state": lambda _ctx: None,
            "log": lambda _msg: None,
        },
    )

    # Cycle 0: power-on initial boot.
    ns["_reset_trial_boot_history"]("power_on")
    ns["_before_machine_reset"]()
    if dom is not None:
        dom.reset_boot()
    ns["_after_machine_reset"]()
    # Initial boot entry hit 1 (must not trigger unsolicited reset).
    assert ns["_stimulus_boot_entry_observed"]() is False
    cycle0 = ns["build_cycle_record"](0, "success", "exec", {})

    # Cycle 1: runner-initiated warm follow-up boot.
    ns["_set_next_reset_kind"]("warm")
    ns["_before_machine_reset"]()
    if dom is not None:
        dom.reset_boot()
    ns["_after_machine_reset"]()
    # First entry into cycle 1 (boot_entry_hits == 1).
    assert ns["_stimulus_boot_entry_observed"]() is False

    # In-run CPU reset during cycle 1 (cpu_resets=1, machine_resets=0, boot_entry_hits=2).
    if firmware_requested:
        ns["_firmware_requested_reset"]()
        if dom is not None and domain_increments_on_cpu_reset:
            dom.reset_boot()
        completed = ns["_stimulus_boot_entry_observed"]()
        assert completed is True
    else:
        if dom is not None and domain_increments_on_cpu_reset:
            dom.reset_boot()
        assert ns["_stimulus_boot_entry_observed"]() is False
        assert ns["_stimulus_boot_entry_observed"](unsolicited_reset=True) is True

    cycle1 = ns["build_cycle_record"](1, "success", "exec", {})

    result: Dict[str, Any] = {
        "boot_outcome": "success",
        "boot_slot": "exec",
        "boot_cycles": [cycle0, cycle1],
        "signals": {},
    }
    ns["annotate_boot_span_result"](result)
    return result, on_reset_events


def test_item_472_firmware_requested_cpu_reset_without_power_domain() -> None:
    """AT1: Without a power domain, firmware_reset_symbol CPU reset records firmware_requested in all four places."""
    result, on_reset_events = _simulate_two_cycle_cpu_reset(
        firmware_requested=True,
        with_power_domain=False,
    )
    assert any(kind == "firmware_requested" for _, kind in on_reset_events)
    assert result["boot_cycles"][0]["reset_kind"] == "power_on"
    assert result["boot_cycles"][1]["reset_kind"] == "firmware_requested"
    assert result["reset_kind"] == "firmware_requested"
    assert result["final_reset_kind"] == "firmware_requested"
    assert result["boot_reset_kinds"] == ["power_on", "warm", "firmware_requested"]


def test_item_472_unsolicited_cpu_reset_records_warm_in_all_four_places() -> None:
    """AT2: A CPU reset not preceded by firmware_reset_symbol records warm in all four places."""
    result, on_reset_events = _simulate_two_cycle_cpu_reset(
        firmware_requested=False,
        with_power_domain=False,
    )
    assert all(kind != "firmware_requested" for _, kind in on_reset_events)
    assert any(kind == "warm" for _, kind in on_reset_events)
    assert result["boot_cycles"][1]["reset_kind"] == "warm"
    assert result["reset_kind"] == "warm"
    assert result["final_reset_kind"] == "warm"
    assert result["boot_reset_kinds"] == ["power_on", "warm", "warm"]

    # Also verify single-cycle power_on boot with unsolicited CPU reset becomes warm (not power_on).
    role = {"cycle": 0, "reset_kind": "power_on"}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: str(role["reset_kind"]),
    )
    ns = _load_runtime_nodes(
        "_reset_trial_boot_history",
        "_before_machine_reset",
        "_after_machine_reset",
        "_stimulus_boot_entry_observed",
        "build_cycle_record",
        "annotate_boot_span_result",
        globals_dict={
            "stimulus": api,
            "power_domain": None,
            "_trial_boot_reset_kinds": [],
            "_next_reset_kind": "power_on",
            "_current_boot_reset_kind": "power_on",
            "_reset_domain_boot_count_seen": 0,
            "_current_boot_role": role,
            "get_boot_role": lambda: dict(role),
            "collect_semantic_state": lambda _ctx: None,
            "log": lambda _msg: None,
        },
    )
    ns["_reset_trial_boot_history"]("power_on")
    ns["_before_machine_reset"]()
    ns["_after_machine_reset"]()
    assert ns["_stimulus_boot_entry_observed"](unsolicited_reset=True) is True
    c0 = ns["build_cycle_record"](0, "success", "exec", {})
    single = {"boot_outcome": "success", "boot_slot": "exec", "boot_cycles": [c0], "signals": {}}
    ns["annotate_boot_span_result"](single)
    assert c0["reset_kind"] == "warm"
    assert single["reset_kind"] == "warm"
    assert single["final_reset_kind"] == "warm"
    assert single["boot_reset_kinds"] == ["power_on", "warm"]


@pytest.mark.parametrize("domain_increments", [False, True])
def test_item_472_firmware_requested_cpu_reset_with_power_domain(
    domain_increments: bool,
) -> None:
    """AT3: With a power domain present, both CPU-only and domain-counted resets record firmware_requested."""
    result, on_reset_events = _simulate_two_cycle_cpu_reset(
        firmware_requested=True,
        with_power_domain=True,
        domain_increments_on_cpu_reset=domain_increments,
    )
    assert any(kind == "firmware_requested" for _, kind in on_reset_events)
    assert result["boot_cycles"][1]["reset_kind"] == "firmware_requested"
    assert result["reset_kind"] == "firmware_requested"
    assert result["final_reset_kind"] == "firmware_requested"
    assert result["boot_reset_kinds"] == ["power_on", "warm", "firmware_requested"]


def test_item_472_machine_reset_observer_preserves_firmware_requested_with_power_domain() -> None:
    """Machine-reset completion syncs power_domain.BootCount so _sync_boot_reset_kinds_from_domain does not overwrite firmware_requested with warm."""
    role = {"cycle": 0, "reset_kind": "power_on"}
    dom = _FakePowerDomain(initial_boots=1)
    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: int(role.get("cycle", 0)),
        reset_kind_provider=lambda: str(role.get("reset_kind", "power_on")),
    )
    ns = _load_runtime_nodes(
        "_firmware_requested_reset",
        "_stimulus_machine_reset_observed",
        "_sync_boot_reset_kinds_from_domain",
        "build_cycle_record",
        "annotate_boot_span_result",
        globals_dict={
            "stimulus": api,
            "power_domain": dom,
            "_trial_boot_reset_kinds": ["power_on"],
            "_next_reset_kind": "power_loss",
            "_current_boot_reset_kind": "power_on",
            "_reset_domain_boot_count_seen": 1,
            "_current_boot_role": role,
            "get_boot_role": lambda: dict(role),
            "collect_semantic_state": lambda _ctx: None,
        },
    )
    ns["_firmware_requested_reset"]()
    dom.reset_boot()
    ns["_stimulus_machine_reset_observed"]()
    ns["_sync_boot_reset_kinds_from_domain"]()
    c0 = ns["build_cycle_record"](0, "success", "exec", {})
    row = {"boot_outcome": "success", "boot_slot": "exec", "boot_cycles": [c0], "signals": {}}
    ns["annotate_boot_span_result"](row)
    assert c0["reset_kind"] == "firmware_requested"
    assert row["reset_kind"] == "firmware_requested"
    assert row["final_reset_kind"] == "firmware_requested"
    assert row["boot_reset_kinds"] == ["power_on", "firmware_requested"]


# ---------------------------------------------------------------------------
# Item 473: Stuck exception-return / invalid-PC zero-progress boot judged as fault
# ---------------------------------------------------------------------------


def _run_item_473_scenario(
    scenario: str,
    *,
    point_budget_s: float = 10.0,
    poll_interval_s: float = 0.03,
) -> tuple[Dict[str, Any], str, str, Dict[str, Any], float]:
    import threading
    import time as _time

    state: Dict[str, Any] = {
        "pc": 0x10000100,
        "vtor": 0x10000000,
        "insns": 0,
        "ipsr": 0,
        "vtime_s": 0.0,
        "paused": threading.Event(),
    }
    vectors = {
        0x10000000: 0x20002000,
        0x10000004: 0xFFFFFFFF if scenario == "erased_ffffffff" else 0x10000041,
        0x1000000C: 0xFFFFFFFF if scenario == "erased_ffffffff" else 0x10000081,
        0x10000014: 0x10000081,
    }

    class _FakeCpu:
        def __init__(self) -> None:
            self.IsHalted = False
            self.IsLockedUp = False

        @property
        def PC(self) -> int:
            return state["pc"]

        @property
        def ExecutedInstructions(self) -> int:
            return state["insns"]

        @property
        def XProgramStatusRegister(self) -> int:
            return state["ipsr"]

        def GetRegisterUnsafe(self, reg: int) -> int:
            if reg == 15:
                return state["pc"]
            return 0

        def AddHook(self, _addr: int, _cb: Any) -> None:
            pass

        def RemoveHook(self, _addr: int, _cb: Any) -> None:
            pass

    class _FakeBus:
        def ReadDoubleWord(self, addr: int) -> int:
            if addr == 0xE000ED08:
                return state["vtor"]
            if addr in (0xE000ED28, 0xE000ED2C):
                return 0
            return vectors.get(addr, 0)

        def WhatPeripheralIsAt(self, addr: int) -> Any:
            if 0x10000000 <= addr < 0x10002000:
                return SimpleNamespace(
                    GetType=lambda: SimpleNamespace(FullName="Antmicro.Renode.Peripherals.Memory.MappedMemory")
                )
            return None

    class _FakeMachine(dict):
        @property
        def ElapsedVirtualTime(self) -> Any:
            return SimpleNamespace(TimeElapsed=SimpleNamespace(TotalSeconds=state["vtime_s"]))

        def Pause(self) -> None:
            state["paused"].set()

    cpu = _FakeCpu()
    machine = _FakeMachine({"sysbus.cpu": cpu})
    budget_start = _time.time()

    def _parse_cmd(cmd: str) -> None:
        if not cmd.startswith("emulation RunFor"):
            return
        if scenario == "stuck_exc_return_0xffff7ffe_blocking":
            # Simulates Renode spinning inside RunFor on 0xFFFF7FFE with 0 insns & 0 vtime.
            # The slice returns only once the runtime halts or pauses it.
            state["pc"] = 0xFFFF7FFE
            state["ipsr"] = 3
            hang_guard = _time.time() + 120.0
            while not cpu.IsHalted and not state["paused"].is_set():
                assert _time.time() < hang_guard, "blocked RunFor was never halted or paused"
                _time.sleep(0.01)
        elif scenario == "stuck_exc_return_0xffff7ffe_slice":
            # Simulates RunFor returning with 0 insns and 0 vtime at 0xFFFF7FFE.
            state["pc"] = 0xFFFF7FFE
            state["ipsr"] = 3
        elif scenario == "erased_ffffffff":
            state["pc"] = 0xFFFFFFFE
            state["ipsr"] = 3
        elif scenario == "busy_loop_in_range":
            # Firmware executes continuously inside pc_expected_range until point budget expires.
            # The slice returns only once the runtime halts or pauses it.
            state["pc"] = 0x10000240
            state["ipsr"] = 0
            hang_guard = _time.time() + 120.0
            while not cpu.IsHalted and not state["paused"].is_set():
                assert _time.time() < hang_guard, "busy RunFor was never halted or paused"
                state["insns"] += 100
                state["vtime_s"] += 0.005
                _time.sleep(0.01)

    def _pb_remaining() -> float:
        return point_budget_s - (_time.time() - budget_start)

    ns = _load_runtime_nodes(
        "_runfor_fetch_preflight",
        "_run_for_with_watchdog",
        "run_until_done",
        "collect_recovery_execution_evidence",
        "recovery_failure_outcome",
        "evaluate_boot_outcome",
        "classify_fault_result",
        globals_dict={
            "_time": _time,
            "as_int": int,
            "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
            "log": lambda _msg: None,
            "bus": _FakeBus(),
            "monitor": SimpleNamespace(Machine=machine, Parse=_parse_cmd),
            "slot_ranges": {"exec": (0x10000000, 0x10001000)},
            "sram_start": 0x20000000,
            "sram_end": 0x20002000,
            "sticky_vtor": {"captured": False, "value": 0, "slot": None},
            "sticky_pc": {"captured": False, "value": 0, "slot": None},
            "success_vtor_slot": "",
            "success_pc_slot": "exec",
            "success_vector_offset": 0,
            "success_image_hash": False,
            "success_image_hash_slot": "",
            "success_marker_addr": 0,
            "success_marker_value": 0,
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
            "expect_control_outcome": "success",
            "phase1_time_slice": "0.1",
            "runfor_watchdog_timeout_s": 5.0,
            "max_step_limit": 100000,
            "progress_stall_timeout_s": 5.0,
            "no_boot_zero_write_slices": 10,
            "no_boot_min_emulated_s": 0.5,
            "calibration_mode": False,
            "_calibration_stop_state": {},
            "calibration_stop_address": 0,
            "_recovery_zero_vector_guard": False,
            "_recovery_erased_vector_lockup": None,
            "_stuck_pc_poll_interval_s": poll_interval_s,
            "_point_budget_remaining_s": _pb_remaining,
            "_point_budget_timeout_reason": lambda: "wall_timeout({:.1f}s;point_budget)".format(
                point_budget_s
            ),
            "_active_point_budget_exceeded": False,
            "get_total_writes": lambda: 0,
            "get_total_erases": lambda: 0,
            "capture_console_state": lambda include_recent=False: {},
            "check_console_fatal": lambda: None,
            "fault_requires_immediate_stop": lambda: False,
            "was_otp_fault_injected": lambda: False,
            "capture_sticky_pc": lambda _pc: None,
            "_calibration_success_stop_observation": lambda *a, **kw: None,
            "_reset_gated_success_stop_observation": lambda *a, **kw: None,
            "collect_otadata_signals": lambda: {},
            "evaluate_structured_success_checks": lambda: {"requested": False, "all_ok": True},
            "capture_boot_registers": lambda: None,
            "boot_outcome_after_stop": lambda outcome, _stop_reason: outcome,
        },
    )

    t0 = _time.time()
    status = ns["run_until_done"](
        cpu, time_slice="0.1", max_iters=50, wall_timeout=max(10.0, point_budget_s)
    )
    elapsed = _time.time() - t0
    outcome, slot, signals = ns["evaluate_boot_outcome"](
        state["vtor"], state["pc"], fault_injected=True, p2_status=status
    )
    fault_class = ns["classify_fault_result"](outcome, slot, signals)
    return status, outcome, fault_class, signals, elapsed


@pytest.mark.parametrize(
    "scenario",
    ["stuck_exc_return_0xffff7ffe_blocking", "stuck_exc_return_0xffff7ffe_slice"],
)
def test_item_473_stuck_exc_return_0xffff7ffe_judged_as_lockup_inside_budget(
    scenario: str,
) -> None:
    """AT1: Stuck at 0xFFFF7FFE with zero progress is judged as hard_fault / cpu_lockup well inside point budget."""
    from audit_report import (
        result_has_initial_timeout,
        result_is_infrastructure_error,
        summarize_runtime_sweep,
    )

    # The blocking RunFor returns only when the runtime stops it, and the point
    # budget is far beyond the detection on any host, so the lockup verdict
    # below can only come from the detection.
    status, outcome, fault_class, signals, _ = _run_item_473_scenario(
        scenario, point_budget_s=120.0, poll_interval_s=0.03
    )
    assert status["reason"] == "cpu_lockup"
    assert not status.get("point_budget_exceeded")
    assert not status.get("infrastructure_error")
    assert outcome == "hard_fault"
    assert fault_class == "unrecoverable"
    rec_exec = signals["recovery_execution"]
    assert rec_exec["lockup_observed"] is True
    assert rec_exec["lockup_kind"] == "cpu_lockup"
    assert rec_exec["lockup_observation"]["pc"] == "0xFFFF7FFE"
    row = {
        "fault_at": 1,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": outcome,
        "boot_slot": None,
        "fault_class": fault_class,
        "signals": signals,
    }
    assert result_is_infrastructure_error(row) is False
    assert result_has_initial_timeout(row) is False
    ctrl = {
        "is_control": True,
        "fault_at": 0,
        "fault_type": "control",
        "fault_injected": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "control",
        "signals": {},
    }
    from result_checks import annotate_result_checks

    profile = SimpleNamespace(
        name="test_473",
        expect=SimpleNamespace(
            should_find_issues=False,
            allow_control_only_issues=False,
            allow_semantic_only_issues=False,
            required_issue_reasons=[],
            ignored_issue_fault_types=[],
            expected_outcome="success",
            control_outcome="success",
            points=[],
            known_findings=[],
            brick_rate_min=None,
            brick_rate_max=None,
        ),
        fault_sweep=SimpleNamespace(
            boot_cycles=1,
            metadata_delta=None,
            fail_on_unclassified_findings=False,
            allow_followup_timeout=False,
        ),
        invariants=[],
        invariant_config={},
        semantic_assertions={},
        state_probe=None,
        update_sequence=[],
        success_criteria=SimpleNamespace(
            boot_register_values=None,
            memory_checks=[],
        ),
        memory=SimpleNamespace(write_granularity=4, page_size=4096, slots={}),
        partitions=[],
    )
    annotate_result_checks([ctrl, row], profile)
    report = summarize_runtime_sweep([ctrl, row], profile=profile)
    assert row["status"] == "cut_and_judged"
    assert report.get("timeouts", 0) == 0
    assert report["bricks"] == 1


def test_item_473_erased_0xffffffff_still_judged_as_erased_vector_lockup() -> None:
    """AT2: Erased vector 0xFFFFFFFF still classifies as lockup_erased_vector."""
    status, outcome, fault_class, signals, _ = _run_item_473_scenario(
        "erased_ffffffff", point_budget_s=120.0, poll_interval_s=0.03
    )
    assert status["reason"] == "lockup_erased_vector"
    assert outcome == "hard_fault"
    assert fault_class == "unrecoverable"
    assert signals["recovery_execution"]["lockup_observed"] is True
    assert signals["recovery_execution"]["erased_vector_lockup"] is True


def test_item_473_busy_loop_in_expected_range_still_hits_point_budget_timeout() -> None:
    """AT3: Executing busy loop inside pc_expected_range still hits point-budget timeout."""
    status, outcome, _fault_class, _signals, _ = _run_item_473_scenario(
        "busy_loop_in_range", point_budget_s=0.25, poll_interval_s=0.03
    )
    assert status.get("point_budget_exceeded") is True
    assert "point_budget" in str(status.get("reason") or "")
    assert outcome == "timeout"


# ---------------------------------------------------------------------------
# Item 474: Missing named phase records reported by semantic_assertions & stimulus_completion
# ---------------------------------------------------------------------------


def _make_item_474_profile(*, include_stimulus_completion: bool = False) -> Any:
    from profile_loader import (
        ExpectConfig,
        FaultSweepConfig,
        MemoryConfig,
        SecurityPolicyConfig,
        SuccessCriteria,
    )

    return SimpleNamespace(
        name="test_474",
        expect=ExpectConfig(
            should_find_issues=False,
            control_outcome="success",
        ),
        fault_sweep=FaultSweepConfig(
            boot_cycles=2,
        ),
        invariants=["stimulus_completion"] if include_stimulus_completion else [],
        invariant_config=(
            {
                "stimulus_completion": {
                    "scopes": {
                        "clean_phases": {
                            "require_stimulus_present": True,
                            "require_exchanges": ["seed_state"],
                        }
                    }
                }
            }
            if include_stimulus_completion
            else {}
        ),
        semantic_assertions={
            "phases": {
                "seeded": {"records.table": "verifies", "records.log": "verifies"},
            },
            "all_cycles": {"records.table": "absent"},
        },
        state_probe=None,
        update_sequence=[
            SimpleNamespace(name="seeded", fault_injection=False),
            SimpleNamespace(name="operation", fault_injection=True),
        ],
        success_criteria=SuccessCriteria(),
        security_policy=SecurityPolicyConfig(),
        memory=MemoryConfig(
            sram_start=0x20000000,
            sram_end=0x20004000,
            write_granularity=4,
            page_size=4096,
            slots={},
        ),
        partitions=[],
        write_ordering=[],
        chain_corpus=None,
        state_search=None,
        performance_budget=None,
        profile_path=None,
        source_path=None,
    )


def _make_item_474_control_row(phase_records: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "is_control": True,
        "fault_at": 0,
        "fault_type": "control",
        "fault_injected": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "control",
        "signals": {},
        "semantic_state": {"records": {"table": "absent"}},
        "boot_cycles": [
            {
                "cycle": 0,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "semantic_state": {"records": {"table": "absent"}},
            },
            {
                "cycle": 1,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "semantic_state": {"records": {"table": "absent"}},
            },
        ],
        "update_sequence": {
            "fault_phase": "operation",
            "phases": ["seeded", "operation"],
            "clean_phases": ["seeded"],
            "phase_records": phase_records,
        },
    }


def test_item_474_missing_named_phase_record_reported_on_control_and_rejudge() -> None:
    """AT1: Control row with empty phase_records fails semantic_observation naming 'seeded', including via rejudge."""
    from rejudge_report import rejudge_report
    from result_checks import annotate_result_checks

    profile = _make_item_474_profile()
    ctrl = _make_item_474_control_row(phase_records=[])
    annotate_result_checks([ctrl], profile)
    assert ctrl["effective_failed_checks"] == [
        {"kind": "semantic_observation", "name": "phases.seeded"}
    ]
    obs = ctrl["semantic_observation_failures"]
    assert len(obs) == 1
    assert obs[0]["phase_name"] == "seeded"
    assert obs[0]["path"] == "phases.seeded"
    assert obs[0]["actual"] == "<missing phase record>"
    assert obs[0]["reason"] == "missing_phase_record"
    assert any(
        d.get("kind") == "semantic_observation" and "seeded" in str(d)
        for d in ctrl.get("failed_checks_detail", [])
    )

    # Also verify through rejudge_report end-to-end.
    saved_report = {
        "profile": "test_474",
        "runtime_sweep_results": [_make_item_474_control_row(phase_records=[])],
        "summary": {},
        "verdict": "PASS",
    }
    rejudged = rejudge_report(saved_report, profile)
    rejudged_ctrl = rejudged["runtime_sweep_results"][0]
    assert {
        "kind": "semantic_observation",
        "name": "phases.seeded",
    } in rejudged_ctrl["effective_failed_checks"]
    assert any(
        f.get("phase_name") == "seeded" and f.get("actual") == "<missing phase record>"
        for f in rejudged_ctrl.get("semantic_observation_failures", [])
    )


def test_item_474_renamed_phase_record_reports_missing_named_phase() -> None:
    """AT2: Control row whose phase record is named 'configured' fails semantic_observation naming 'seeded'."""
    from result_checks import annotate_result_checks

    profile = _make_item_474_profile()
    ctrl = _make_item_474_control_row(
        phase_records=[
            {
                "phase_name": "configured",
                "fault_injection": False,
                "semantic_state": {"records": {"table": "verifies", "log": "verifies"}},
            }
        ]
    )
    annotate_result_checks([ctrl], profile)
    assert ctrl["effective_failed_checks"] == [
        {"kind": "semantic_observation", "name": "phases.seeded"}
    ]
    obs = ctrl["semantic_observation_failures"]
    assert len(obs) == 1
    assert obs[0]["phase_name"] == "seeded"
    assert obs[0]["path"] == "phases.seeded"
    assert obs[0]["actual"] == "<missing phase record>"


def test_item_474_present_matching_phase_record_passes_cleanly() -> None:
    """AT3: Control row carrying a valid 'seeded' phase record has no failed checks."""
    from result_checks import annotate_result_checks

    profile = _make_item_474_profile()
    ctrl = _make_item_474_control_row(
        phase_records=[
            {
                "phase_name": "seeded",
                "fault_injection": False,
                "semantic_state": {"records": {"table": "verifies", "log": "verifies"}},
            }
        ]
    )
    annotate_result_checks([ctrl], profile)
    assert ctrl.get("effective_failed_checks", []) == []
    assert ctrl.get("semantic_observation_failures", []) == []
    assert ctrl.get("semantic_assertion_failures", []) == []


def test_item_474_stimulus_completion_requires_clean_phase_records() -> None:
    """stimulus_completion clean_phases scope fails closed when a clean update_sequence phase record is missing or renamed."""
    from result_checks import annotate_result_checks

    profile = _make_item_474_profile(include_stimulus_completion=True)
    ok_stim = {
        "has_stimulus": True,
        "expected": 1,
        "completed": 1,
        "pending": 0,
        "rejected": 0,
        "timed_out": 0,
        "cancelled": 0,
        "intentionally_cancelled": 0,
        "producer_failed": 0,
        "all_completed": True,
        "failed": False,
        "errors": [],
        "exchanges": [{"label": "seed_state", "status": "completed"}],
    }

    # Missing phase record -> invariant violation naming seeded.
    ctrl_empty = _make_item_474_control_row(phase_records=[])
    ctrl_empty["stimulus_status"] = dict(ok_stim)
    for c in ctrl_empty["boot_cycles"]:
        c["stimulus_status"] = dict(ok_stim)
    annotate_result_checks([ctrl_empty], profile)
    assert {
        "kind": "invariant",
        "name": "stimulus_completion",
    } in ctrl_empty["effective_failed_checks"]
    inv_v = ctrl_empty["invariant_violations"]
    assert any(
        v["name"] == "stimulus_completion"
        and v["details"].get("phase_name") == "seeded"
        and v["details"].get("reason") == "missing_phase_record"
        for v in inv_v
    )

    # Renamed phase record ('configured') -> invariant violation naming seeded.
    ctrl_renamed = _make_item_474_control_row(
        phase_records=[
            {
                "phase_name": "configured",
                "fault_injection": False,
                "semantic_state": {"records": {"table": "verifies", "log": "verifies"}},
                "stimulus_status": dict(ok_stim),
            }
        ]
    )
    ctrl_renamed["stimulus_status"] = dict(ok_stim)
    for c in ctrl_renamed["boot_cycles"]:
        c["stimulus_status"] = dict(ok_stim)
    annotate_result_checks([ctrl_renamed], profile)
    assert {
        "kind": "invariant",
        "name": "stimulus_completion",
    } in ctrl_renamed["effective_failed_checks"]
    assert any(
        v["name"] == "stimulus_completion"
        and v["details"].get("phase_name") == "seeded"
        and v["details"].get("reason") == "missing_phase_record"
        for v in ctrl_renamed["invariant_violations"]
    )

    # Present matching 'seeded' phase record -> passes both semantic and stimulus checks.
    ctrl_ok = _make_item_474_control_row(
        phase_records=[
            {
                "phase_name": "seeded",
                "fault_injection": False,
                "semantic_state": {"records": {"table": "verifies", "log": "verifies"}},
                "stimulus_status": dict(ok_stim),
            }
        ]
    )
    ctrl_ok["stimulus_status"] = dict(ok_stim)
    for c in ctrl_ok["boot_cycles"]:
        c["stimulus_status"] = dict(ok_stim)
    annotate_result_checks([ctrl_ok], profile)
    assert ctrl_ok.get("effective_failed_checks", []) == []
    assert ctrl_ok.get("invariant_violations", []) == []



