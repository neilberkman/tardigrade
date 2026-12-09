# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for round 70 items 445 and 446."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from invariants import FaultResult, InvariantViolation, check_stimulus_completion  # noqa: E402
from stimulus import StimulusAPI  # noqa: E402
from tests.test_stimulus_early_stop import _FakeCPU, _make_runtime_env  # noqa: E402


# ---------------------------------------------------------------------------
# Item 445: stimulus_early_stop last-slice expiry & off-vs-on behavior + docs
# ---------------------------------------------------------------------------


def test_item_445_undelivered_frame_at_last_slice_classifies_success_plus_stimulus_incomplete() -> None:
    """With stimulus_early_stop on, an undelivered frame at the last slice expires
    and releases the boot as success (not timeout), while stimulus_completion reports
    stimulus_incomplete. With stimulus_early_stop off, the boot stops immediately
    and the frame is reported undelivered.
    """
    # Mode = immediate (active): frame is never delivered; default deadline > remaining
    # time or stall disabled so budget runs out at max_iters.
    api_on = StimulusAPI(
        peripheral_resolver=lambda _name: (lambda _data: None),
        hook_installer=lambda _sym, _cb: (_sym, _cb),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api_on.queue_frame(
        "uart",
        b"ping",
        boot_index=0,
        idle_symbol="idle_never_reached",
        quiet_gap=1,
        response_predicate=lambda r: r == b"OK",
    )
    ns_on, env_on = _make_runtime_env(
        stimulus_api=api_on,
        stimulus_early_stop_config={"mode": "immediate", "settle_s": 0.0, "response_timeout_s": 5.0},
        runfor_handler=lambda c, *_a, **_k: (
            setattr(c, "ExecutedInstructions", c.ExecutedInstructions + 100) or None
        ),
        pc_in_slot=None,
        vtor_in_slot="exec",
    )
    env_on["bus"].vtor = 0x10000000
    ns_on["vtor_settle_iters"] = 0
    ns_on["progress_stall_timeout_s"] = 0.0
    ns_on["_post_vtor_fault_active"] = lambda: False

    status_on = ns_on["run_until_done"](
        _FakeCPU(pc=0x10000100),
        time_slice="0.2",
        max_iters=3,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    # Released with deferred success stop reason, NOT 'budget' (which would map to timeout).
    assert status_on["reason"] == "vtor_captured"
    assert status_on["stimulus_early_stop"]["triggered"] is True
    assert status_on["stimulus_early_stop"]["timed_out_frames"] == [1]
    st_on = api_on.status(0)
    assert st_on["timed_out"] == 1
    assert st_on["pending"] == 0
    assert st_on["failed"] is True
    cycles_on = [{"cycle": 0, "boot_outcome": "success", "boot_slot": "exec", "stimulus_status": st_on}]
    with pytest.raises(InvariantViolation) as exc_on:
        check_stimulus_completion(
            FaultResult(
                fault_at=1,
                boot_outcome="success",
                boot_slot="exec",
                nvm_state=None,
                raw_log="",
                is_control=False,
            ),
            result_dict={"boot_cycles": cycles_on, "stimulus_status": api_on.status()},
            boot_cycles=cycles_on,
            invariant_config={},
        )
    assert exc_on.value.details["finding_code"] == "stimulus_incomplete"

    # Mode = off: stops immediately on first success check; frame stays undelivered.
    api_off = StimulusAPI(
        peripheral_resolver=lambda _name: (lambda _data: None),
        hook_installer=lambda _sym, _cb: (_sym, _cb),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api_off.queue_frame(
        "uart",
        b"ping",
        boot_index=0,
        idle_symbol="idle_never_reached",
        quiet_gap=1,
        response_predicate=lambda r: r == b"OK",
    )
    ns_off, env_off = _make_runtime_env(
        stimulus_api=api_off,
        stimulus_early_stop_config={"mode": "off"},
        runfor_handler=lambda c, *_a, **_k: (
            setattr(c, "ExecutedInstructions", c.ExecutedInstructions + 100) or None
        ),
        pc_in_slot=None,
        vtor_in_slot="exec",
    )
    env_off["bus"].vtor = 0x10000000
    ns_off["vtor_settle_iters"] = 0
    ns_off["_post_vtor_fault_active"] = lambda: False

    status_off = ns_off["run_until_done"](
        _FakeCPU(pc=0x10000100),
        time_slice="0.2",
        max_iters=3,
        expect_writes=False,
        zero_writes_is_brick=False,
        stop_on_fault=False,
    )
    assert status_off["reason"] == "vtor_captured"
    assert status_off["iters"] == 1
    st_off = api_off.status(0)
    assert st_off["delivered"] == 0
    assert st_off["pending"] == 1
    assert st_off["failed"] is True


def test_item_445_docs_explain_off_vs_active_and_default_deadline() -> None:
    perf_doc = (ROOT / "docs" / "performance-tuning.md").read_text(encoding="utf-8")
    assert "With `off` (the default), a recovery boot stops at its first success signal" in perf_doc
    assert "default response deadline is half" in perf_doc
    assert "stimulus_incomplete" in perf_doc


# ---------------------------------------------------------------------------
# Item 446: reset_cancelled on reset-kind mismatch, session routing, None predicate
# ---------------------------------------------------------------------------


def test_item_446_reset_kind_mismatch_records_reset_cancelled_and_passes_stimulus_completion() -> None:
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _sym, _cb: None,
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame(
        "uart0",
        b"only-after-fw-reset",
        boot_index=0,
        require_previous_reset_kind="firmware_requested",
        label="fw_reset_frame",
    )
    api.pump(None)

    assert delivered == []
    events = api.report()
    assert events[-1]["status"] == "reset_cancelled"
    st = api.status(0)
    assert st["cancelled"] == 0
    assert st["intentionally_cancelled"] == 1
    assert st["failed"] is False
    assert st["all_completed"] is True

    # Passes check_stimulus_completion on a power_on control boot.
    cycles_ctl = [{"cycle": 0, "boot_outcome": "success", "boot_slot": "exec", "stimulus_status": st}]
    check_stimulus_completion(
        FaultResult(
            fault_at=0,
            boot_outcome="success",
            boot_slot="exec",
            nvm_state=None,
            raw_log="",
            is_control=True,
        ),
        result_dict={"boot_cycles": cycles_ctl, "stimulus_status": api.status()},
        boot_cycles=cycles_ctl,
        invariant_config={},
    )


class _FakeUart:
    def __init__(self, name: str) -> None:
        self.name = name
        self.tx: list[int] = []
        self._handlers: list = []

    def WriteChar(self, b: int) -> None:
        self.tx.append(int(b))

    def emit_rx(self, payload: bytes) -> None:
        for byte_val in payload:
            for h in list(self._handlers):
                h(byte_val)

    @property
    def CharReceived(self):
        return _EventProxy(self._handlers)

    @CharReceived.setter
    def CharReceived(self, _value) -> None:
        pass


class _EventProxy:
    def __init__(self, handlers: list) -> None:
        self._handlers = handlers

    def __iadd__(self, cb):
        self._handlers.append(cb)
        return self

    def __isub__(self, cb):
        if cb in self._handlers:
            self._handlers.remove(cb)
        return self


def test_item_446_session_response_routing_and_none_predicate_ignores_echo_lines() -> None:
    uart0 = _FakeUart("uart0")
    uart1 = _FakeUart("uart1")
    periphs = {"sysbus.uart0": uart0, "sysbus.uart1": uart1}

    hooks: dict = {}
    api = StimulusAPI(
        peripheral_resolver=lambda name: periphs[name] if isinstance(name, str) else name,
        hook_installer=lambda sym, cb: (hooks.__setitem__(sym, cb) or sym),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    sess0 = api.uart_session("sysbus.uart0", delimiter=b"\n", paced=False)
    sess1 = api.uart_session("sysbus.uart1", delimiter=b"\n", paced=False)

    # Predicate returns None for echoed/log lines, True for b"OK", False for b"ERR".
    def ok_or_ignore(line: bytes):
        if line == b"OK":
            return True
        if line == b"ERR":
            return False
        return None

    api.queue_frame(sess0, b"PING\n", idle_symbol="idle0", quiet_gap=0, response_predicate=ok_or_ignore, label="u0_ping")
    api.queue_frame(sess1, b"OTHER\n", idle_symbol="idle1", quiet_gap=0, response_predicate=lambda line: line == b"READY", label="u1_other")
    hooks["idle0"]()
    hooks["idle1"]()

    # Traffic on uart1 (even b"ERR") must NOT reject uart0's waiting frame!
    uart1.emit_rx(b"ERR\n")
    st_mid = api.status(0)
    assert st_mid["rejected"] == 1  # only u1_other rejected
    u0_events = [e for e in api.report() if e.get("label") == "u0_ping"]
    assert all(e["status"] != "response_rejected" for e in u0_events)

    # Echo line + log line on uart0 are ignored (predicate returned None), then b"OK" completes it.
    uart0.emit_rx(b"PING\n")
    uart0.emit_rx(b"[log] processing\n")
    assert api.has_pending(0) is True
    uart0.emit_rx(b"OK\n")

    u0_statuses = [e["status"] for e in api.report() if e.get("label") == "u0_ping"]
    assert "response_matched" in u0_statuses
    assert "response_rejected" not in u0_statuses
    assert api.has_pending(0) is False


def test_item_446_docs_describe_reset_cancelled_session_routing_and_none_predicate() -> None:
    doc = (ROOT / "docs" / "writing-profiles.md").read_text(encoding="utf-8")
    assert "reset_cancelled" in doc
    assert "only to waiting frames queued on that session or" in doc
    assert 'return `None` to ignore' in doc or '`None` to ignore the line as unrelated' in doc
