# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for opt-in stimulus-aware completion stop (Item 94)."""

from __future__ import annotations

import ast
import base64
import json
import sys
import textwrap
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNTIME = SCRIPTS / "run_runtime_fault_sweep.py"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from profile_loader import (  # noqa: E402
    ProfileError,
    _parse_stimulus_early_stop,
    load_profile,
)
from stimulus import StimulusAPI  # noqa: E402


def _load_run_until_done(extra_globals: dict, *, include_structured_eval: bool = False) -> dict:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    wanted = {"run_until_done", "merge_stop_status_signals"}
    if include_structured_eval:
        wanted.add("evaluate_structured_success_checks")
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name in wanted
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
    def __init__(self, pc=0x10000100):
        self.PC = pc
        self.IsHalted = False
        self.IsLockedUp = False
        self.ExecutedInstructions = 0
        self.XProgramStatusRegister = 0

    def GetRegisterUnsafe(self, reg):
        if reg == 15:
            return self.PC
        return 0

    def AddHook(self, _addr, _cb):
        pass

    def RemoveHook(self, _addr, _cb):
        pass


class _FakeBus:
    def __init__(self, vtor=0):
        self.vtor = vtor

    def ReadDoubleWord(self, addr):
        if addr == 0xE000ED08:
            return self.vtor
        return 0


class _FakeMonitor:
    def __init__(self):
        self.Machine = None

    def Parse(self, _cmd):
        pass


def _make_runtime_env(
    *,
    stimulus_api: StimulusAPI,
    stimulus_early_stop_config: dict,
    runfor_handler,
    pc_in_slot: str | None = "exec",
    vtor_in_slot: str = "",
    slot_ranges: dict | None = None,
    poll_success_checks: bool = False,
    reset_gated_obs_fn=None,
):
    bus = _FakeBus(vtor=0)
    sticky_vtor = {"value": 0, "slot": None, "captured": False}
    sticky_pc = {"value": 0, "slot": None, "captured": False}
    if slot_ranges is None:
        slot_ranges = {"exec": (0x10000000, 0x10010000)}

    def _capture_pc(pc_val):
        norm = int(pc_val) & ~1
        for sn, (lo, hi) in slot_ranges.items():
            if lo <= norm < hi:
                sticky_pc["value"] = norm
                sticky_pc["slot"] = sn
                sticky_pc["captured"] = True
                return True
        return False

    env = {
        "_time": __import__("time"),
        "as_int": lambda v: int(v),
        "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
        "log": lambda _msg: None,
        "monitor": _FakeMonitor(),
        "bus": bus,
        "backend": {"kind": "mram", "data": None},
        "slot_ranges": slot_ranges,
        "success_vtor_slot": vtor_in_slot,
        "success_pc_slot": pc_in_slot,
        "success_vector_offset": 0,
        "success_terminal_after_reset": bool(poll_success_checks),
        "success_allow_fault_after_success": False,
        "success_checks_config": {},
        "calibration_mode": False,
        "calibration_stop_address": None,
        "calibration_stop_on_success": False,
        "_calibration_stop_state": {},
        "_calibration_success_stop_observation": lambda *_a, **_k: None,
        "_reset_gated_success_stop_observation": (
            reset_gated_obs_fn
            if reset_gated_obs_fn is not None
            else (lambda *_a, **_k: {"boot_outcome": "success", "boot_slot": "exec", "signals": {}})
        ),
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
        "stimulus": stimulus_api,
        "stimulus_early_stop_config": stimulus_early_stop_config,
        "fault_handler_early_stop_config": {"mode": "off", "symbols": [], "addresses": []},
        "_stimulus_wall_time_s": lambda: 0.0,
    }
    return _load_run_until_done(env), env


def test_profile_loader_parses_stimulus_early_stop(tmp_path: Path):
    assert _parse_stimulus_early_stop(None) == {"mode": "off", "settle_s": 0.0}
    assert _parse_stimulus_early_stop(False) == {"mode": "off", "settle_s": 0.0}
    assert _parse_stimulus_early_stop("off") == {"mode": "off", "settle_s": 0.0}
    assert _parse_stimulus_early_stop(True) == {"mode": "immediate", "settle_s": 0.0}
    assert _parse_stimulus_early_stop("immediate") == {"mode": "immediate", "settle_s": 0.0}
    assert _parse_stimulus_early_stop("halt") == {"mode": "immediate", "settle_s": 0.0}
    assert _parse_stimulus_early_stop("slice") == {"mode": "slice", "settle_s": 0.0}
    assert _parse_stimulus_early_stop({"mode": "slice", "settle_s": 0.05}) == {
        "mode": "slice",
        "settle_s": 0.05,
    }
    assert _parse_stimulus_early_stop({"mode": True, "settle_s": 0}) == {
        "mode": "immediate",
        "settle_s": 0.0,
    }

    with pytest.raises(ProfileError):
        _parse_stimulus_early_stop("bogus")
    with pytest.raises(ProfileError):
        _parse_stimulus_early_stop({"mode": "immediate", "extra": 1})
    with pytest.raises(ProfileError):
        _parse_stimulus_early_stop({"mode": "slice", "settle_s": -0.1})
    with pytest.raises(ProfileError):
        _parse_stimulus_early_stop({"mode": "slice", "settle_s": True})

    (tmp_path / "app.bin").write_bytes(b"\x00" * 64)
    (tmp_path / "boot.elf").write_bytes(b"\x7fELF")
    (tmp_path / "chip.repl").write_text('using "platforms/cortex_m4_flash_fast.repl"\n', encoding="utf-8")
    prof_path = tmp_path / "profile.yaml"
    prof_path.write_text(
        textwrap.dedent(
            """
            schema_version: 1
            name: stim_early_stop_test
            platform: chip.repl
            flash_backend: faultFlash
            bootloader:
              elf: boot.elf
              entry: 0x00000000
            memory:
              sram: { start: 0x20000000, end: 0x20004000 }
              page_size: 4096
              slots:
                exec:
                  base: 0x10000000
                  size: 0x10000
            images:
              exec: app.bin
            success_criteria:
              pc_in_slot: exec
            expect:
              control_outcome: success
            fault_sweep:
              mode: runtime
              evaluation_mode: execute
              phase2_time_slice: "0.2"
              stimulus_early_stop:
                mode: immediate
                settle_s: 0.0
            """
        ).strip()
        + "\n",
        encoding="utf-8",
    )
    prof = load_profile(prof_path, strict=True)
    assert prof.fault_sweep.stimulus_early_stop == {"mode": "immediate", "settle_s": 0.0}
    rvars = prof.robot_vars(tmp_path)
    b64_entries = [v for v in rvars if v.startswith("STIMULUS_EARLY_STOP_B64:")]
    assert len(b64_entries) == 1
    decoded = json.loads(base64.b64decode(b64_entries[0].split(":", 1)[1]).decode("utf-8"))
    assert decoded == {"mode": "immediate", "settle_s": 0.0}


def test_stimulus_api_pending_completion_and_observers():
    boot = {"idx": 0}
    delivered = []
    installed = {}
    completions = []
    queued_events = []

    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: boot["idx"],
        reset_kind_provider=lambda: "power_on",
    )
    api.set_completion_observer(lambda b_idx, ev: completions.append((b_idx, ev)))
    api.set_queue_observer(lambda b_idx, fid: queued_events.append((b_idx, fid)))

    assert not api.has_items_for_boot(0)
    assert not api.has_pending(0)
    assert not api.is_complete_for_boot(0)

    api.queue_frame(
        "uart",
        b"req0",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"ok0",
    )
    api.queue_frame(
        "uart",
        b"req1",
        boot_index=1,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"ok1",
    )
    assert queued_events == [(0, 1), (1, 2)]
    assert api.has_pending(0) is True
    assert api.pending_count(0) == 1
    assert api.pending_count(1) == 1

    # Deliver boot 0 frame; still awaiting response_predicate.
    installed["idle"]()
    assert delivered == [b"req0"]
    assert api.has_pending(0) is True
    assert completions == []

    # Matching boot 0 response completes boot 0 even though boot 1 still has a queued frame.
    api.observe_response(b"ok0")
    assert api.has_pending(0) is False
    assert api.is_complete_for_boot(0) is True
    assert api.has_pending(1) is True
    assert len(completions) == 1
    assert completions[0][0] == 0
    assert completions[0][1]["status"] == "response_matched"

    # Advance to boot 1 (follow-up cycle) and complete boot 1.
    api.begin_machine_reset("warm")
    assert api.is_complete_for_boot(1) is False
    api.after_machine_reset()
    assert api.boot_index == 1
    assert api.has_pending(1) is True
    installed["idle"]()
    assert delivered == [b"req0", b"req1"]
    api.observe_response(b"ok1")
    assert api.is_complete_for_boot(1) is True
    assert len(completions) == 2
    assert completions[1][0] == 1


def test_run_until_done_defers_pc_captured_across_short_slices_until_stimulus_completes():
    delivered = []
    installed = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame(
        "uart",
        b"cmd1",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"resp1",
    )
    api.queue_frame(
        "uart",
        b"cmd2",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"resp2",
    )

    slice_calls = []

    def fake_runfor(cpu_ref, duration, _wd, label=""):
        slice_calls.append(duration)
        idx = len(slice_calls)
        cpu_ref.ExecutedInstructions += 1000
        # PC is already in exec slot from slice 1, but stimulus takes 3 slices.
        if idx == 1:
            installed["idle"]()  # deliver cmd1
        elif idx == 2:
            api.observe_response(b"resp1")
            installed["idle"]()  # deliver cmd2
        elif idx == 3:
            api.observe_response(b"resp2")
        return None

    ns, _env = _make_runtime_env(
        stimulus_api=api,
        stimulus_early_stop_config={"mode": "slice", "settle_s": 0.0},
        runfor_handler=fake_runfor,
    )
    cpu = _FakeCPU(pc=0x10000100)
    status = ns["run_until_done"](
        cpu,
        time_slice="0.2",
        max_iters=20,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    assert status["reason"] == "pc_captured"
    assert status["iters"] == 3
    assert len(slice_calls) == 3
    assert delivered == [b"cmd1", b"cmd2"]
    assert status["stimulus_early_stop"]["mode"] == "slice"
    assert status["stimulus_early_stop"]["triggered"] is True
    assert status["stimulus_early_stop"]["deferred_slices"] == 2
    assert status["stimulus_early_stop"]["halted_mid_slice"] is False

    sig = {}
    ns["merge_stop_status_signals"](sig, "phase2", status)
    assert sig["phase2_stimulus_early_stop"]["deferred_slices"] == 2


def test_run_until_done_immediate_mode_halts_cpu_mid_slice_and_cancels_on_dynamic_requeue():
    delivered = []
    installed = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame(
        "uart",
        b"first",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"ok1",
    )

    cpu = _FakeCPU(pc=0x10000100)
    halt_trace = []

    def fake_runfor(cpu_ref, _duration, _wd, label=""):
        cpu_ref.ExecutedInstructions += 500
        if len(halt_trace) == 0:
            # Slice 1: deliver first frame, match response (which halts CPU),
            # then dynamically queue a second frame right after observe_response!
            installed["idle"]()
            api.observe_response(b"ok1")
            halted_after_first = cpu_ref.IsHalted
            api.queue_frame(
                "uart",
                b"second",
                boot_index=0,
                idle_symbol="idle",
                quiet_gap=1,
                response_predicate=lambda r: r == b"ok2",
            )
            halted_after_requeue = cpu_ref.IsHalted
            halt_trace.append((halted_after_first, halted_after_requeue))
        else:
            # Slice 2: deliver second frame and match final response -> stays halted!
            installed["idle"]()
            api.observe_response(b"ok2")
            halt_trace.append((cpu_ref.IsHalted, cpu_ref.IsHalted))
        return None

    ns, _env = _make_runtime_env(
        stimulus_api=api,
        stimulus_early_stop_config={"mode": "immediate", "settle_s": 0.0},
        runfor_handler=fake_runfor,
    )
    status = ns["run_until_done"](
        cpu,
        time_slice="4.5",
        max_iters=10,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    assert status["reason"] == "pc_captured"
    assert status["iters"] == 2
    assert halt_trace == [(True, False), (True, True)]
    assert status["stimulus_early_stop"]["triggered"] is True
    assert status["stimulus_early_stop"]["halted_mid_slice"] is True
    assert status["stimulus_early_stop"]["deferred_slices"] == 1
    assert delivered == [b"first", b"second"]


def test_run_until_done_settle_s_waits_after_stimulus_completion():
    delivered = []
    installed = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame(
        "uart",
        b"only",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"done",
    )
    calls = {"n": 0}

    def fake_runfor(cpu_ref, _duration, _wd, label=""):
        calls["n"] += 1
        cpu_ref.ExecutedInstructions += 200
        if calls["n"] == 1:
            installed["idle"]()
            api.observe_response(b"done")
        return None

    ns, _env = _make_runtime_env(
        stimulus_api=api,
        stimulus_early_stop_config={"mode": "immediate", "settle_s": 0.2},
        runfor_handler=fake_runfor,
    )
    cpu = _FakeCPU(pc=0x10000100)
    status = ns["run_until_done"](
        cpu,
        time_slice="0.1",
        max_iters=10,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    assert status["reason"] == "pc_captured"
    # Slice 1 completes stimulus at 0.1s; settle_s=0.2 requires waiting until 0.3s (slice 3).
    assert status["iters"] == 3
    assert status["stimulus_early_stop"]["halted_mid_slice"] is False
    assert status["stimulus_early_stop"]["deferred_slices"] == 2


def test_run_until_done_stimulus_early_stop_respects_memory_checks_and_defers_success_terminal():
    delivered = []
    installed = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame(
        "uart",
        b"check",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"ok",
    )
    state = {"slice": 0, "mem_ready": True}

    def fake_runfor(cpu_ref, _duration, _wd, label=""):
        state["slice"] += 1
        cpu_ref.ExecutedInstructions += 200
        if state["slice"] == 1:
            installed["idle"]()
        elif state["slice"] == 2:
            api.observe_response(b"ok")
        return None

    def fake_reset_obs(*_a, **_k):
        if state["mem_ready"]:
            return {"boot_outcome": "success", "boot_slot": "exec", "signals": {}}
        return None

    ns, _env = _make_runtime_env(
        stimulus_api=api,
        stimulus_early_stop_config={"mode": "immediate", "settle_s": 0.0},
        runfor_handler=fake_runfor,
        poll_success_checks=True,
        reset_gated_obs_fn=fake_reset_obs,
    )
    cpu = _FakeCPU(pc=0x10000100)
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
    assert status["iters"] == 2
    assert status["stimulus_early_stop"]["deferred_slices"] == 1
    assert status["stimulus_early_stop"]["halted_mid_slice"] is True
    assert status["stimulus_early_stop"]["triggered"] is True


def test_run_until_done_default_off_does_not_defer_pc_captured():
    delivered = []
    installed = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame(
        "uart",
        b"pending",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"ok",
    )

    ns, _env = _make_runtime_env(
        stimulus_api=api,
        stimulus_early_stop_config={"mode": "off", "settle_s": 0.0},
        runfor_handler=lambda c, *_a, **_k: (
            setattr(c, "ExecutedInstructions", c.ExecutedInstructions + 100) or None
        ),
    )
    cpu = _FakeCPU(pc=0x10000100)
    status = ns["run_until_done"](
        cpu,
        time_slice="0.2",
        max_iters=10,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    assert status["reason"] == "pc_captured"
    assert status["iters"] == 1
    assert "stimulus_early_stop" not in status


def test_run_until_done_defers_vtor_captured_and_stalls_cleanly_if_stimulus_hangs():
    delivered = []
    installed = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame(
        "uart",
        b"ping",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"pong",
    )
    slices = {"n": 0}

    def fake_runfor(cpu_ref, _duration, _wd, label=""):
        slices["n"] += 1
        cpu_ref.ExecutedInstructions += 100
        if slices["n"] == 1:
            installed["idle"]()
        elif slices["n"] == 2:
            api.observe_response(b"pong")
        return None

    ns, env = _make_runtime_env(
        stimulus_api=api,
        stimulus_early_stop_config={"mode": "slice", "settle_s": 0.0},
        runfor_handler=fake_runfor,
        pc_in_slot=None,
        vtor_in_slot="exec",
    )
    env["bus"].vtor = 0x10000000
    ns["vtor_settle_iters"] = 0
    ns["_post_vtor_fault_active"] = lambda: False
    cpu = _FakeCPU(pc=0x10000100)
    status = ns["run_until_done"](
        cpu,
        time_slice="0.2",
        max_iters=10,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    assert status["reason"] == "vtor_captured"
    assert status["iters"] == 2
    assert status["stimulus_early_stop"]["deferred_slices"] == 1
    assert status["stimulus_early_stop"]["triggered"] is True

    # Stuck stimulus (response never arrives) still hits progress_stall_timeout_s.
    api2 = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api2.queue_frame(
        "uart",
        b"never_answered",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"ok",
    )
    ns2, env2 = _make_runtime_env(
        stimulus_api=api2,
        stimulus_early_stop_config={"mode": "immediate", "settle_s": 0.0},
        runfor_handler=lambda c, *_a, **_k: (
            setattr(c, "ExecutedInstructions", c.ExecutedInstructions + 100) or None
        ),
    )
    ns2["progress_stall_timeout_s"] = 0.6
    status2 = ns2["run_until_done"](
        _FakeCPU(pc=0x10000100),
        time_slice="0.2",
        max_iters=20,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    assert status2["reason"].startswith("no_boot_stall(")
    assert status2["iters"] < 10


def test_stimulus_synchronous_loopback_response_during_deliver_and_rollback():
    completions = []
    api = None

    def loopback(frame):
        api.observe_response(b"ok:" + bytes(frame))

    installed = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: loopback,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.set_completion_observer(lambda boot_idx, evt: completions.append((boot_idx, evt)))
    api.queue_frame(
        "uart",
        b"ping",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"ok:ping",
        label="loopback_ping",
    )

    installed["idle"]()
    assert api.pending_count(0) == 0
    assert api.is_complete_for_boot(0) is True
    events = api.report(0)
    assert [e["status"] for e in events] == ["delivered", "response_matched"]
    # Completion observer fires exactly once (not duplicated by _pump_impl).
    assert len(completions) == 1
    assert completions[0][0] == 0
    assert completions[0][1]["status"] == "response_matched"

    # Delivery exception rolls back delivered flag and event log cleanly.
    def failing_peripheral(_frame):
        raise RuntimeError("uart offline")

    api_err = StimulusAPI(
        peripheral_resolver=lambda _name: failing_peripheral,
        hook_installer=lambda sym, cb: (sym, cb),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    with pytest.raises(RuntimeError, match="uart offline"):
        api_err.queue_frame("uart", b"boom", boot_index=0)
    assert api_err.pending_count(0) == 1
    assert api_err.report(0) == []


def test_run_until_done_pc_progress_prevents_false_stall_while_stimulus_pending():
    delivered = []
    installed = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame(
        "uart",
        b"slow_cmd",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"slow_ok",
    )
    step = [0]

    def fake_runfor(cpu_ref, _duration, _wd, label=""):
        step[0] += 1
        cpu_ref.ExecutedInstructions += 500
        # Advance PC on every slice while firmware processes the request.
        cpu_ref.PC = 0x10000100 + step[0] * 4
        if step[0] == 1:
            installed["idle"]()
        elif step[0] == 5:
            api.observe_response(b"slow_ok")
        return None

    ns, env = _make_runtime_env(
        stimulus_api=api,
        stimulus_early_stop_config={"mode": "slice", "settle_s": 0.0},
        runfor_handler=fake_runfor,
        vtor_in_slot="exec",
    )
    env["bus"].vtor = 0x10000000
    ns["vtor_settle_iters"] = 0
    ns["_post_vtor_fault_active"] = lambda: False
    ns["progress_stall_timeout_s"] = 0.4  # shorter than 5 * 0.2 = 1.0s
    status = ns["run_until_done"](
        _FakeCPU(pc=0x10000100),
        time_slice="0.2",
        max_iters=10,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    assert status["reason"] == "vtor_captured"
    assert status["iters"] == 5
    assert status["stimulus_early_stop"]["triggered"] is True
    assert status["stimulus_early_stop"]["deferred_slices"] == 4


def test_immediate_mode_does_not_halt_fire_and_forget_or_unmet_memory_checks():
    """Item 115 #1: immediate mode must not halt mid-slice on fire-and-forget
    delivery or before configured memory_checks hold when poll_success_checks=False."""
    delivered = []
    installed = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    # Fire-and-forget setup frame (response_predicate=None).
    api.queue_frame(
        "uart",
        b"init_store_req",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=None,
    )

    mem_words = {0x20000100: 0}
    halted_after_delivery = []

    class _MemBus(_FakeBus):
        def ReadDoubleWord(self, addr):
            if addr in mem_words:
                return mem_words[addr]
            return super().ReadDoubleWord(addr)

    def fake_runfor(cpu_ref, _duration, _wd, label=""):
        cpu_ref.ExecutedInstructions += 500
        # Queue frame into UART mid-slice while memory_check is still 0.
        installed["idle"]()
        halted_after_delivery.append(cpu_ref.IsHalted)
        # Firmware only drains UART and writes the postcondition if CPU was not halted!
        if not cpu_ref.IsHalted:
            mem_words[0x20000100] = 0xCAFEBABE
        return None

    ns, env = _make_runtime_env(
        stimulus_api=api,
        stimulus_early_stop_config={"mode": "immediate", "settle_s": 0.0},
        runfor_handler=fake_runfor,
        poll_success_checks=False,
    )
    ns["bus"] = _MemBus()
    ns["sram_start"] = 0x20000000
    ns["sram_end"] = 0x20004000
    ns["success_checks_parse_error"] = None
    ns["success_checks_config"] = {
        "memory_checks": [
            {
                "name": "init_done",
                "address": 0x20000100,
                "width": 4,
                "expected_value": 0xCAFEBABE,
            }
        ]
    }
    cpu = _FakeCPU(pc=0x10000100)
    status = ns["run_until_done"](
        cpu,
        time_slice="0.5",
        max_iters=10,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    assert halted_after_delivery == [False]
    assert mem_words[0x20000100] == 0xCAFEBABE
    assert status["stimulus_early_stop"]["halted_mid_slice"] is False
    assert status["reason"] == "pc_captured"

    # Also verify response-matched immediate mode checks memory_checks even when
    # poll_success_checks=False: refuse mid-slice halt when unmet, allow once met.
    api2 = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api2.queue_frame(
        "uart",
        b"ping",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"pong",
    )
    mem_words2 = {0x20000100: 0}
    halted_obs = []

    class _MemBus2(_FakeBus):
        def ReadDoubleWord(self, addr):
            if addr in mem_words2:
                return mem_words2[addr]
            return super().ReadDoubleWord(addr)

    def fake_runfor2(cpu_ref, _duration, _wd, label=""):
        cpu_ref.ExecutedInstructions += 500
        installed["idle"]()
        api2.observe_response(b"pong")
        halted_obs.append(cpu_ref.IsHalted)
        return None

    ns2, _env2 = _make_runtime_env(
        stimulus_api=api2,
        stimulus_early_stop_config={"mode": "immediate", "settle_s": 0.0},
        runfor_handler=fake_runfor2,
        poll_success_checks=False,
    )
    ns2["bus"] = _MemBus2()
    ns2["sram_start"] = 0x20000000
    ns2["sram_end"] = 0x20004000
    ns2["success_checks_parse_error"] = None
    ns2["success_checks_config"] = {
        "memory_checks": [
            {
                "name": "flag",
                "address": 0x20000100,
                "width": 4,
                "expected_value": 1,
            }
        ]
    }
    status2 = ns2["run_until_done"](
        _FakeCPU(pc=0x10000100),
        time_slice="0.5",
        max_iters=10,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    # memory_check was 0 != 1, so immediate mode must NOT halt mid-slice.
    assert halted_obs == [False]
    assert status2["stimulus_early_stop"]["halted_mid_slice"] is False


@pytest.mark.parametrize("use_runtime_eval_fn", [True, False])
def test_immediate_mode_structured_checks_positive_and_negative_mid_slice_halt(
    use_runtime_eval_fn,
):
    """Item 121: paired positive + negative mid-slice halt with memory_checks,
    config_checks, and bootloader_integrity via both evaluate_structured_success_checks
    and the evaluate_success_checks fallback."""

    class _FakeTimeElapsed:
        def __init__(self, us=0):
            self.TotalMicroseconds = us

    class _FakeElapsedVirtualTime:
        def __init__(self):
            self.TimeElapsed = _FakeTimeElapsed(0)

    class _FakeMachine:
        def __init__(self):
            self.ElapsedVirtualTime = _FakeElapsedVirtualTime()

    def _run_scenario(
        *,
        checks_config: dict,
        mem_initial: dict[int, int],
        update_at_0_3s: dict[int, int] | None,
        update_at_1_2s: dict[int, int] | None,
        time_slice: str = "5.0",
    ):
        delivered = []
        installed = {}
        api = StimulusAPI(
            peripheral_resolver=lambda _name: delivered.append,
            hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
            hook_remover=lambda _tok: None,
            boot_index_provider=lambda: 0,
            reset_kind_provider=lambda: "power_on",
        )
        api.queue_frame(
            "uart",
            b"status_req",
            boot_index=0,
            idle_symbol="idle",
            quiet_gap=1,
            response_predicate=lambda r: r == b"status_ok",
        )
        mem = dict(mem_initial)
        machine = _FakeMachine()
        halted_at_0_4s = []

        class _MemBus(_FakeBus):
            def ReadDoubleWord(self, addr):
                if addr in mem:
                    return mem[addr]
                return super().ReadDoubleWord(addr)

        # Simulate a 5.0s slice stepped in 0.1s increments (1000 insns per 0.1s while unhalted).
        def fake_runfor(cpu_ref, duration, _wd, label=""):
            steps = int(round(float(duration) / 0.1))
            for idx in range(1, steps + 1):
                if cpu_ref.IsHalted:
                    break
                t_us = int(round(idx * 100_000))
                machine.ElapsedVirtualTime.TimeElapsed.TotalMicroseconds = t_us
                cpu_ref.ExecutedInstructions += 1000
                if idx == 3 and update_at_0_3s:
                    mem.update(update_at_0_3s)
                if idx == 4:
                    installed["idle"]()
                    api.observe_response(b"status_ok")
                    halted_at_0_4s.append(cpu_ref.IsHalted)
                if idx == 12 and update_at_1_2s:
                    mem.update(update_at_1_2s)
            return None

        _ns_unused, base_env = _make_runtime_env(
            stimulus_api=api,
            stimulus_early_stop_config={"mode": "immediate", "settle_s": 0.0},
            runfor_handler=fake_runfor,
            poll_success_checks=False,
        )
        base_env["monitor"].Machine = machine
        base_env["bus"] = _MemBus()
        base_env["sram_start"] = 0x20000000
        base_env["sram_end"] = 0x20004000
        base_env["success_checks_parse_error"] = None
        base_env["success_checks_config"] = checks_config
        ns = _load_run_until_done(
            base_env, include_structured_eval=use_runtime_eval_fn
        )
        if use_runtime_eval_fn:
            assert callable(ns.get("evaluate_structured_success_checks"))
        else:
            assert "evaluate_structured_success_checks" not in ns

        cpu = _FakeCPU(pc=0x10000100)
        status = ns["run_until_done"](
            cpu,
            time_slice=time_slice,
            max_iters=4,
            expect_writes=False,
            zero_writes_is_brick=False,
            stop_on_fault=False,
        )
        return status, halted_at_0_4s, mem

    # 1. Positive: memory_checks (0x20001000 >= 1) becomes true at 0.3s, stimulus
    #    completes at 0.4s inside a 5.0s slice -> halts mid-slice immediately!
    mem_cfg = {
        "memory_checks": [
            {
                "name": "liveness",
                "address": 0x20001000,
                "width": 4,
                "op": "ge",
                "expected_value": 1,
            }
        ]
    }
    pos_status, pos_halted, _ = _run_scenario(
        checks_config=mem_cfg,
        mem_initial={0x20001000: 0},
        update_at_0_3s={0x20001000: 1},
        update_at_1_2s=None,
    )
    assert pos_halted == [True]
    assert pos_status["reason"] == "pc_captured"
    ses_pos = pos_status["stimulus_early_stop"]
    assert ses_pos["triggered"] is True
    assert ses_pos["halted_mid_slice"] is True
    assert ses_pos["completed_at_virtual_s"] == pytest.approx(0.4)
    assert ses_pos["stopped_at_emulated_s"] < 1.0
    assert ses_pos["stopped_at_emulated_s"] == pytest.approx(0.4)
    # 4 * 1000 = 4000 instructions vs 50 * 1000 = 50000 for full 5.0s slice.
    assert pos_status["executed_instructions"] == 4000

    # 2. Negative: memory_checks unmet at 0.4s (still 0), met at 1.2s -> must NOT
    #    halt at 0.4s and must allow firmware to reach 1.2s and write 1 cleanly.
    neg_status, neg_halted, neg_mem = _run_scenario(
        checks_config=mem_cfg,
        mem_initial={0x20001000: 0},
        update_at_0_3s=None,
        update_at_1_2s={0x20001000: 1},
    )
    assert neg_halted == [False]
    assert neg_mem[0x20001000] == 1
    assert neg_status["stimulus_early_stop"]["halted_mid_slice"] is False
    assert neg_status["executed_instructions"] == 50000

    # 3. Positive + negative for config_checks and bootloader_integrity together.
    combined_cfg = {
        "config_checks": [
            {"address": 0x20001004, "expected": 0xA5A50001},
        ],
        "bootloader_integrity": True,
        "bootloader_region": {"base": 0x00000000, "size": 0x10000},
    }
    comb_pos_status, comb_pos_halted, _ = _run_scenario(
        checks_config=combined_cfg,
        mem_initial={0x20001004: 0, 0x00000000: 0x20003F00, 0x00000004: 0x00000101},
        update_at_0_3s={0x20001004: 0xA5A50001},
        update_at_1_2s=None,
    )
    assert comb_pos_halted == [True]
    assert comb_pos_status["stimulus_early_stop"]["halted_mid_slice"] is True
    assert comb_pos_status["stimulus_early_stop"]["stopped_at_emulated_s"] < 1.0

    # Invalid bootloader reset vector (non-Thumb, outside region) blocks mid-slice halt.
    comb_neg_status, comb_neg_halted, _ = _run_scenario(
        checks_config=combined_cfg,
        mem_initial={0x20001004: 0xA5A50001, 0x00000000: 0x20003F00, 0x00000004: 0x00000000},
        update_at_0_3s=None,
        update_at_1_2s=None,
    )
    assert comb_neg_halted == [False]
    assert comb_neg_status["stimulus_early_stop"]["halted_mid_slice"] is False


def test_slice_mode_remains_active_for_calibration_clean_followups():
    """Item 115 #2: clean update_sequence / follow-up cycles run during calibration
    must defer pc_captured until pending read-back stimulus completes."""
    delivered = []
    installed = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame(
        "uart",
        b"readback_1",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"rb1",
    )
    api.queue_frame(
        "uart",
        b"readback_2",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"rb2",
    )
    step = [0]

    def fake_runfor(cpu_ref, _duration, _wd, label=""):
        step[0] += 1
        cpu_ref.ExecutedInstructions += 500
        if step[0] == 1:
            installed["idle"]()
        elif step[0] == 2:
            api.observe_response(b"rb1")
            installed["idle"]()
        elif step[0] == 3:
            api.observe_response(b"rb2")
        return None

    ns, _env = _make_runtime_env(
        stimulus_api=api,
        stimulus_early_stop_config={"mode": "slice", "settle_s": 0.0},
        runfor_handler=fake_runfor,
    )
    # Simulate calibration_mode=True during clean follow-up (stop_on_fault=False).
    ns["calibration_mode"] = True
    status = ns["run_until_done"](
        _FakeCPU(pc=0x10000100),
        time_slice="0.5",
        max_iters=10,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
        followup_cycle=True,
    )
    assert status["reason"] == "pc_captured"
    assert status["iters"] == 3
    assert status["stimulus_early_stop"]["mode"] == "slice"
    assert status["stimulus_early_stop"]["deferred_slices"] == 2
    assert status["stimulus_early_stop"]["triggered"] is True
    assert delivered == [b"readback_1", b"readback_2"]


@pytest.mark.parametrize("ses_mode", ["slice", "immediate"])
def test_hard_faulted_boot_with_pending_stimulus_does_not_loop_to_max_step_limit(ses_mode):
    """Item 115 #3: a boot entering HardFault (IPSR=3, non-self-branch loop)
    with pending host stimulus must stop instead of deferring to max_step_limit."""
    delivered = []
    installed = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: (installed.__setitem__(sym, cb) or (sym, cb)),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame(
        "uart",
        b"never_answered_after_fault",
        boot_index=0,
        idle_symbol="idle",
        quiet_gap=1,
        response_predicate=lambda r: r == b"ok",
    )
    step = [0]

    def fake_runfor(cpu_ref, _duration, _wd, label=""):
        step[0] += 1
        cpu_ref.ExecutedInstructions += 1_000_000
        # Non-self-branch fault handler loop: PC changes every slice while IPSR=3!
        cpu_ref.XProgramStatusRegister = 3
        cpu_ref.PC = 0x10000400 + (step[0] % 4) * 4
        return None

    ns, _env = _make_runtime_env(
        stimulus_api=api,
        stimulus_early_stop_config={"mode": ses_mode, "settle_s": 0.0},
        runfor_handler=fake_runfor,
    )
    ns["max_step_limit"] = 50_000_000
    status = ns["run_until_done"](
        _FakeCPU(pc=0x10000100),
        time_slice="0.5",
        max_iters=50,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    # Must stop immediately on slice 1 instead of deferring to instruction_limit.
    assert status["reason"] == "pc_captured"
    assert status["iters"] == 1
    assert not status["reason"].startswith("instruction_limit")
    ses_obs = status.get("stimulus_early_stop") or {}
    assert ses_obs.get("deferred_slices", 0) == 0
    assert ses_obs.get("triggered", False) is False

    # Also test fault BEFORE pc_captured (PC outside exec slot, varying inside
    # non-self-branch HardFault handler): stalls cleanly instead of hitting max_step_limit.
    step2 = [0]

    def fake_runfor_pre_slot(cpu_ref, _duration, _wd, label=""):
        step2[0] += 1
        cpu_ref.ExecutedInstructions += 1_000_000
        cpu_ref.XProgramStatusRegister = 3
        cpu_ref.PC = 0x00000400 + (step2[0] % 4) * 4
        return None

    ns2, _env2 = _make_runtime_env(
        stimulus_api=api,
        stimulus_early_stop_config={"mode": ses_mode, "settle_s": 0.0},
        runfor_handler=fake_runfor_pre_slot,
    )
    ns2["progress_stall_timeout_s"] = 1.0
    ns2["max_step_limit"] = 50_000_000
    status2 = ns2["run_until_done"](
        _FakeCPU(pc=0x00000100),
        time_slice="0.5",
        max_iters=50,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    assert status2["reason"].startswith("no_boot_stall(")
    assert status2["iters"] <= 3
    assert not status2["reason"].startswith("instruction_limit")



