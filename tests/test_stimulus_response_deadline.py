"""Tests for Item 125: stimulus response deadlines and skippable dynamic frames."""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNTIME = SCRIPTS / "run_runtime_fault_sweep.py"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from fault_inject import FaultResult  # noqa: E402
from invariants import InvariantViolation, check_stimulus_completion  # noqa: E402
from profile_loader import ProfileError, _parse_stimulus_early_stop  # noqa: E402
from stimulus import StimulusAPI, StimulusError  # noqa: E402


def _load_run_until_done(extra_globals: Dict[str, Any]) -> Dict[str, Any]:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    wanted = {"run_until_done", "merge_stop_status_signals"}
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in selected} == wanted
    ns = dict(extra_globals)
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"),
        ns,
        ns,
    )
    return ns


class _FakeCPU:
    def __init__(self, pc: int = 0x10000100) -> None:
        self.PC = pc
        self.IsHalted = False
        self.IsLockedUp = False
        self.ExecutedInstructions = 0
        self.XProgramStatusRegister = 0

    def GetRegisterUnsafe(self, reg: int) -> int:
        if reg == 15:
            return self.PC
        return 0

    def AddHook(self, _addr: int, _cb: Any) -> None:
        pass

    def RemoveHook(self, _addr: int, _cb: Any) -> None:
        pass


class _FakeBus:
    def __init__(self) -> None:
        self.words: Dict[int, int] = {0xE000ED08: 0x10000000, 0x20001000: 0}

    def ReadDoubleWord(self, addr: int) -> int:
        return int(self.words.get(int(addr), 0))


class _FakeMonitor:
    def __init__(self) -> None:
        self.Machine = None

    def Parse(self, _cmd: str) -> None:
        pass


def _make_live_env(
    *,
    api: StimulusAPI,
    bus: _FakeBus,
    ses_cfg: Dict[str, Any],
    runfor_handler: Any,
):
    slot_ranges = {"exec": (0x10000000, 0x10010000)}
    sticky_vtor = {"value": 0, "slot": None, "captured": False}
    sticky_pc = {"value": 0, "slot": None, "captured": False}

    def _capture_pc(pc_val: int) -> bool:
        norm = int(pc_val) & ~1
        for sn, (lo, hi) in slot_ranges.items():
            if lo <= norm < hi:
                sticky_pc["value"] = norm
                sticky_pc["slot"] = sn
                sticky_pc["captured"] = True
                return True
        return False

    def _reset_gated_obs(cpu_ref, _reset_obs, **_kwargs):
        if int(getattr(cpu_ref, "XProgramStatusRegister", 0)) in (2, 3, 4, 5, 6):
            return {"boot_outcome": "hard_fault", "boot_slot": None, "signals": {}}
        if bus.ReadDoubleWord(0x20001000) >= 10:
            return {"boot_outcome": "success", "boot_slot": "exec", "signals": {"memory_checks_ok": True}}
        return None

    env: Dict[str, Any] = {
        "_time": __import__("time"),
        "as_int": lambda v: int(v),
        "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
        "log": lambda _msg: None,
        "monitor": _FakeMonitor(),
        "bus": bus,
        "backend": {"kind": "mram", "data": None},
        "slot_ranges": slot_ranges,
        "success_vtor_slot": "exec",
        "success_pc_slot": "exec",
        "success_vector_offset": 0,
        "success_terminal_after_reset": True,
        "success_allow_fault_after_success": False,
        "success_checks_config": {
            "memory_checks": [
                {"address": 0x20001000, "width": 4, "op": "ge", "value": 10}
            ]
        },
        "sram_start": 0x20000000,
        "sram_end": 0x20020000,
        "success_checks_parse_error": None,
        "_mram_address_is_uncorrectable": None,
        "calibration_mode": False,
        "calibration_stop_address": None,
        "calibration_stop_on_success": False,
        "_calibration_stop_state": {},
        "_calibration_success_stop_observation": lambda *_a, **_k: None,
        "_reset_gated_success_stop_observation": _reset_gated_obs,
        "_accepts_fault_timing_kwarg": lambda _fn: False,
        "_accepts_kwarg": lambda _fn, _k: False,
        "sticky_vtor": sticky_vtor,
        "sticky_pc": sticky_pc,
        "capture_sticky_pc": _capture_pc,
        "observe_indirect_pc_handoff": lambda *_a, **_k: None,
        "get_total_writes": lambda: 0,
        "get_total_erases": lambda: 0,
        "fault_requires_immediate_stop": lambda: False,
        "was_otp_fault_injected": lambda: False,
        "check_console_fatal": lambda: None,
        "capture_console_state": lambda **_k: {},
        "phase1_time_slice": "0.1",
        "max_step_limit": 100_000_000,
        "progress_stall_timeout_s": 5.0,
        "expect_control_outcome": "success",
        "no_boot_zero_write_slices": 5,
        "no_boot_min_emulated_s": 1.0,
        "_recovery_zero_vector_guard": False,
        "_recovery_erased_vector_lockup": None,
        "_has_fault_status_regs": False,
        "_run_for_with_watchdog": runfor_handler,
        "runfor_watchdog_timeout_s": 60.0,
        "stimulus": api,
        "stimulus_early_stop_config": ses_cfg,
        "fault_handler_early_stop_config": {"mode": "off", "symbols": [], "addresses": []},
        "_stimulus_wall_time_s": lambda: 0.0,
        "poll_success_checks": True,
    }
    ns = _load_run_until_done(env)
    return ns, env


@pytest.mark.parametrize("explicit_timeout", [0.4, None])
def test_unanswered_request_expires_at_deadline_and_preserves_live_success(
    explicit_timeout: float | None,
) -> None:
    """Acceptance test 1: dropped reply expires before budget/stall and preserves live success."""
    clock = {"t": 0.0}
    delivered: List[bytes] = []
    installed: Dict[str, Any] = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: installed.setdefault(sym, cb),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        time_provider=lambda: clock["t"],
    )
    api.queue_frame(
        "uart",
        b"REQ0",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=0,
        response_predicate=lambda r: r == b"ACK0",
        label="req0",
    )
    api.queue_frame(
        "uart",
        b"REQ1",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=0,
        response_predicate=lambda r: r == b"ACK1",
        handoff="response",
        label="req1_dependent",
    )

    bus = _FakeBus()
    slices = {"n": 0}

    def fake_runfor(cpu_ref, _duration, _wd, label=""):
        slices["n"] += 1
        clock["t"] = round(slices["n"] * 0.2, 6)
        cpu_ref.ExecutedInstructions += 500
        cpu_ref.PC = 0x10000100 + slices["n"] * 4
        # Target scheduler keeps advancing 0x20001000 >= 10 while dropping the reply!
        bus.words[0x20001000] = 10 + slices["n"]
        if slices["n"] == 1:
            installed["idle"]()
        return None

    ses_cfg: Dict[str, Any] = {"mode": "immediate", "settle_s": 0.0}
    if explicit_timeout is not None:
        ses_cfg["response_timeout_s"] = explicit_timeout

    ns, _env = _make_live_env(
        api=api, bus=bus, ses_cfg=ses_cfg, runfor_handler=fake_runfor
    )
    cpu = _FakeCPU()
    status = ns["run_until_done"](
        cpu,
        time_slice="0.2",
        max_iters=10,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
        reset_already_observed=True,
    )

    # Released cleanly as success_terminal BEFORE hitting budget (10 iters) or no_boot_stall!
    assert status["reason"] == "success_terminal_after_reset"
    assert status["iters"] < 10
    assert delivered == [b"REQ0"]  # Dependent REQ1 was cancelled, never sent!
    assert api.has_pending() is False

    events = api.report()
    assert any(ev["status"] == "response_timeout" and ev["label"] == "req0" for ev in events)
    assert any(
        ev["status"] == "cancelled"
        and ev["label"] == "req1_dependent"
        and ev["reason"] == "response timeout"
        for ev in events
    )

    st = api.status(boot_index=0)
    assert st["timed_out"] == 1
    assert st["cancelled"] == 1
    assert st["pending"] == 0
    assert st["failed"] is True
    assert st["all_completed"] is False

    # Live-boot invariant runs on boot_outcome=="success" and observes response_timeout!
    fr = FaultResult(
        fault_at=1,
        boot_outcome="success",
        boot_slot="exec",
        nvm_state=None,
        raw_log="",
        is_control=False,
    )
    with pytest.raises(InvariantViolation) as exc_info:
        check_stimulus_completion(
            fr,
            result_dict={"boot_outcome": "success", "stimulus_status": st},
        )
    assert exc_info.value.details["finding_code"] == "stimulus_incomplete"
    assert exc_info.value.details["reason"] == "response_timeout"


def test_answered_request_before_deadline_still_halts_mid_slice() -> None:
    """Acceptance test 2: reply before deadline matches and halts mid-slice."""
    clock = {"t": 0.0}
    delivered: List[bytes] = []
    installed: Dict[str, Any] = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: installed.setdefault(sym, cb),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        time_provider=lambda: clock["t"],
    )
    api.queue_frame(
        "uart",
        b"REQ0",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=0,
        response_predicate=lambda r: r == b"ACK0",
        response_timeout_s=1.0,
        label="req0",
    )

    bus = _FakeBus()
    slices = {"n": 0}

    def fake_runfor(cpu_ref, _duration, _wd, label=""):
        slices["n"] += 1
        clock["t"] = round(slices["n"] * 0.2, 6)
        cpu_ref.ExecutedInstructions += 500
        cpu_ref.PC = 0x10000100 + slices["n"] * 4
        bus.words[0x20001000] = 15
        if slices["n"] == 1:
            installed["idle"]()
            api.observe_response(b"ACK0")
        return None

    ns, _env = _make_live_env(
        api=api,
        bus=bus,
        ses_cfg={"mode": "immediate", "settle_s": 0.0, "response_timeout_s": 1.0},
        runfor_handler=fake_runfor,
    )
    cpu = _FakeCPU()
    status = ns["run_until_done"](
        cpu,
        time_slice="0.2",
        max_iters=10,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
        reset_already_observed=True,
    )

    assert status["reason"] == "success_terminal_after_reset"
    assert status["iters"] == 1
    assert status["stimulus_early_stop"]["halted_mid_slice"] is True
    assert any(ev["status"] == "response_matched" for ev in api.report())
    assert api.status(boot_index=0)["all_completed"] is True


def test_faulted_boot_exits_immediately_without_waiting_for_response_deadline() -> None:
    """Acceptance test 3: IPSR==3 exits immediately without waiting for response_timeout_s."""
    clock = {"t": 0.0}
    delivered: List[bytes] = []
    installed: Dict[str, Any] = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: installed.setdefault(sym, cb),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        time_provider=lambda: clock["t"],
    )
    api.queue_frame(
        "uart",
        b"REQ0",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=0,
        response_predicate=lambda r: r == b"ACK0",
        response_timeout_s=5.0,
    )
    bus = _FakeBus()
    slices = {"n": 0}

    def fake_runfor(cpu_ref, _duration, _wd, label=""):
        slices["n"] += 1
        clock["t"] = round(slices["n"] * 0.2, 6)
        cpu_ref.ExecutedInstructions += 100
        if slices["n"] == 1:
            installed["idle"]()
            cpu_ref.XProgramStatusRegister = 3  # HardFault!
        return None

    ns, _env = _make_live_env(
        api=api,
        bus=bus,
        ses_cfg={"mode": "immediate", "settle_s": 0.0, "response_timeout_s": 5.0},
        runfor_handler=fake_runfor,
    )
    cpu = _FakeCPU()
    status = ns["run_until_done"](
        cpu,
        time_slice="0.2",
        max_iters=20,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
        reset_already_observed=True,
    )
    assert status["iters"] == 1
    assert "hard_fault" in str(status["reason"]) or "fault" in str(status["reason"])
    assert not any(ev["status"] == "response_timeout" for ev in api.report())


def test_callable_frame_none_and_skip_empty_complete_without_hanging_predicate() -> None:
    """Requirement 3: callable returning None (or b'' with skip_empty=True) skips cleanly."""
    delivered: List[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _s, _cb: object(),
        hook_remover=lambda _t: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )

    api.queue_frame(
        "uart",
        lambda: None,
        response_predicate=lambda r: r == b"ok",
        label="dynamic_none",
    )
    api.queue_frame(
        "uart",
        lambda: b"",
        response_predicate=lambda r: r == b"ok",
        skip_empty=True,
        label="dynamic_empty_skip",
    )
    assert delivered == []
    assert api.has_pending() is False
    st = api.status(boot_index=0)
    assert st["skipped"] == 2
    assert st["completed"] == 2
    assert st["pending"] == 0
    assert st["all_completed"] is True
    assert st["failed"] is False

    # Negative check: without skip_empty, empty bytes still deliver and await response.
    api2 = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _s, _cb: object(),
        hook_remover=lambda _t: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api2.queue_frame(
        "uart",
        lambda: b"",
        response_predicate=lambda r: r == b"ok",
        skip_empty=False,
    )
    assert delivered == [b""]
    assert api2.has_pending() is True


def test_response_timeout_validation_positive_and_negative() -> None:
    assert _parse_stimulus_early_stop(
        {"mode": "immediate", "response_timeout_s": 0.75}
    ) == {"mode": "immediate", "settle_s": 0.0, "response_timeout_s": 0.75}

    for bad in (0, 0.0, -0.5, True, "0.5", float("nan"), float("inf")):
        with pytest.raises(ProfileError, match="response_timeout_s"):
            _parse_stimulus_early_stop({"mode": "immediate", "response_timeout_s": bad})

    api = StimulusAPI(
        peripheral_resolver=lambda _name: (lambda _b: None),
        hook_installer=lambda _s, _cb: object(),
        hook_remover=lambda _t: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    for bad in (0, -1.0, True, "bad", float("inf")):
        with pytest.raises(StimulusError, match="response_timeout_s"):
            api.queue_frame("uart", b"x", response_timeout_s=bad)


def test_multistep_handoff_exchange_completes_when_total_exceeds_response_timeout() -> None:
    """Item 153 acceptance test 1: 10-step handoff='response' completes in 0.5s with response_timeout_s=0.2."""
    clock = [0.0]
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _s, _cb: object(),
        hook_remover=lambda _t: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        time_provider=lambda: clock[0],
    )
    for idx in range(10):
        expected_resp = f"ok_{idx}"
        api.queue_frame(
            "uart",
            f"req_{idx}".encode("ascii"),
            label=f"step_{idx}",
            idle_symbol="idle_loop",
            quiet_gap=0,
            handoff="response" if idx > 0 else None,
            response_predicate=lambda r, exp=expected_resp: str(r) == exp,
            response_timeout_s=0.2,
        )

    criteria_held_since = 0.0
    # Deliver step 0 at t=0.0.
    assert api.pump("idle_loop") == 1
    assert len(delivered) == 1

    # Complete each step in 0.05s (total 0.50s > 0.20s response_timeout_s), polling
    # expire_overdue_responses at every 0.025s tick along the way.
    for idx in range(10):
        clock[0] = round(idx * 0.05 + 0.025, 6)
        expired_mid = api.expire_overdue_responses(
            now_s=clock[0],
            default_timeout_s=0.2,
            criteria_held_since_s=criteria_held_since,
        )
        assert expired_mid == [], f"premature expiry during step {idx} at t={clock[0]}"

        clock[0] = round((idx + 1) * 0.05, 6)
        matched = api.observe_response(f"ok_{idx}")
        assert matched == [idx + 1]

        expired_post = api.expire_overdue_responses(
            now_s=clock[0],
            default_timeout_s=0.2,
            criteria_held_since_s=criteria_held_since,
        )
        assert expired_post == [], f"premature expiry after step {idx} at t={clock[0]}"

    assert len(delivered) == 10
    status = api.status(0)
    assert status["completed"] == 10
    assert status["timed_out"] == 0
    assert status["cancelled"] == 0
    assert status["all_completed"] is True
    assert not any(ev["status"] == "response_timeout" for ev in api.report())


def test_multistep_handoff_stalled_step_expires_after_per_step_timeout() -> None:
    """Item 153 acceptance test 2: dropped reply on step 5 expires ~0.2s after step 5 delivery."""
    clock = [0.0]
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _s, _cb: object(),
        hook_remover=lambda _t: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        time_provider=lambda: clock[0],
    )
    for idx in range(10):
        expected_resp = f"ok_{idx}"
        api.queue_frame(
            "uart",
            f"req_{idx}".encode("ascii"),
            label=f"step_{idx}",
            idle_symbol="idle_loop",
            quiet_gap=0,
            handoff="response" if idx > 0 else None,
            response_predicate=lambda r, exp=expected_resp: str(r) == exp,
            response_timeout_s=0.2,
        )

    criteria_held_since = 0.0
    assert api.pump("idle_loop") == 1

    # Steps 0..4 succeed at 0.05s each -> step 5 is delivered at t=0.25s.
    for idx in range(5):
        clock[0] = round((idx + 1) * 0.05, 6)
        assert api.observe_response(f"ok_{idx}") == [idx + 1]
    assert len(delivered) == 6  # steps 0..5 delivered

    # Drop step 5's reply: at t=0.40 (0.15s after step 5 delivery, 0.40s after criteria_held),
    # step 5 must NOT have expired yet and steps 6..9 must NOT expire prematurely.
    clock[0] = 0.40
    assert (
        api.expire_overdue_responses(
            now_s=clock[0],
            default_timeout_s=0.2,
            criteria_held_since_s=criteria_held_since,
        )
        == []
    )

    # At t=0.45 (0.20s after step 5 delivery at t=0.25), step 5 expires and cancels steps 6..9.
    clock[0] = 0.45
    expired = api.expire_overdue_responses(
        now_s=clock[0],
        default_timeout_s=0.2,
        criteria_held_since_s=criteria_held_since,
    )
    assert expired == [6]  # 1-based id of step_5

    events = api.report()
    timeout_events = [ev for ev in events if ev["status"] == "response_timeout"]
    assert len(timeout_events) == 1
    assert timeout_events[0]["label"] == "step_5"
    assert abs(timeout_events[0]["delivered_at_s"] - 0.25) < 1e-6
    assert abs(timeout_events[0]["timed_out_at_s"] - 0.45) < 1e-6
    assert abs(timeout_events[0]["elapsed_s"] - 0.20) < 1e-6

    cancelled_labels = [ev["label"] for ev in events if ev["status"] == "cancelled"]
    assert cancelled_labels == ["step_6", "step_7", "step_8", "step_9"]
    assert api.has_pending(0) is False
    status = api.status(0)
    assert status["completed"] == 5
    assert status["timed_out"] == 1
    assert status["cancelled"] == 4
    assert status["all_completed"] is False
