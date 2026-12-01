#!/usr/bin/env python3
"""Regression coverage for point-local, tick-paced host stimulus."""

from __future__ import annotations

import ast
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNTIME = SCRIPTS / "run_runtime_fault_sweep.py"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from stimulus import StimulusAPI  # noqa: E402
from profile_loader import FaultSweepConfig  # noqa: E402


def _runtime_nodes(*names: str, globals_dict=None):
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    wanted = set(names)
    selected = [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in wanted
    ]
    assert {node.name for node in selected} == wanted
    namespace = dict(globals_dict or {})
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"),
        namespace,
        namespace,
    )
    return namespace


def test_tick_counter_and_scheduler_gate_control_delivery() -> None:
    values = {"ticks": 7, "scheduler": 0}
    delivered: list[bytes] = []
    installed: dict[str, object] = {}
    removed: list[object] = []

    def install(symbol, callback):
        token = (symbol, callback)
        installed[symbol] = callback
        return token

    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=install,
        hook_remover=removed.append,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        symbol_value_reader=values.__getitem__,
        default_tick_counter="ticks",
        default_scheduler_gate="scheduler",
    )
    api.queue_frame(
        "uart",
        b"request",
        idle_symbol="idle",
        quiet_gap=2,
        not_before_tick=10,
        response_predicate=lambda value: value == b"ok",
    )
    idle = installed["idle"]

    idle()  # Scheduler is not running.
    values.update(scheduler=1, ticks=9)
    idle()  # Before the requested tick.
    values["ticks"] = 10
    idle()  # Establish the first eligible tick.
    idle()  # Repeated hits in one tick do not advance the gap.
    values["ticks"] = 11
    idle()
    assert delivered == []
    values["ticks"] = 12
    idle()

    assert delivered == [b"request"]
    assert removed == []  # Awaiting the response still needs the hook.
    assert api.observe_response(b"ok") == [1]
    assert len(removed) == 1
    event = api.report()[0]
    assert event["delivered_at_tick"] == 12
    assert event["tick_counter"] == "ticks"


def test_stimulus_profile_defaults_are_retained() -> None:
    config = FaultSweepConfig(
        stimulus_tick_counter_symbol="scheduler_ticks",
        stimulus_scheduler_state_symbol="scheduler_running",
    )

    assert config.stimulus_tick_counter_symbol == "scheduler_ticks"
    assert config.stimulus_scheduler_state_symbol == "scheduler_running"


def test_reset_observation_activates_future_boot_and_clear_isolates_points() -> None:
    installed: list[tuple[str, object]] = []
    removed: list[object] = []
    delivered: list[bytes] = []
    reset_generation = {"value": 3}

    def install(symbol, callback):
        token = (symbol, callback)
        installed.append(token)
        return token

    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=install,
        hook_remover=removed.append,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        reset_generation_provider=lambda: reset_generation["value"],
    )
    calls: list[str] = []
    api.once("point setup", lambda: calls.append("first"))
    api.queue_frame("uart", b"next", boot_index=1, idle_symbol="idle", quiet_gap=1)
    assert installed == []

    assert api.observe_reset("firmware_requested") == 1
    assert api.boot_index == 1
    assert api.previous_reset_kind == "firmware_requested"
    assert len(installed) == 1
    installed[-1][1]()
    assert delivered == []  # The reset routine ran, but reset is not complete.
    reset_generation["value"] += 1
    installed[-1][1]()
    assert delivered == [b"next"]
    assert len(removed) == 1

    api.clear()
    assert api.report() == []
    api.once("point setup", lambda: calls.append("second"))
    assert calls == ["first", "second"]


def test_unpaced_next_boot_frame_waits_for_reset_completion() -> None:
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame("uart", b"after", boot_index=1)

    api.observe_reset("firmware_requested")
    assert delivered == []
    api.after_machine_reset()
    assert delivered == [b"after"]


def test_probe_memory_reads_selected_peripheral_without_system_bus() -> None:
    class RawMemory:
        Size = 0x100

        def __init__(self):
            self.reads = []

        def ReadBytes(self, offset, count):
            self.reads.append((offset, count))
            return bytearray(range(offset, offset + count))

    class Bus:
        def ReadBytes(self, *_args):
            raise AssertionError("system bus path must not be used")

    raw = RawMemory()
    ns = _runtime_nodes(
        "ProbeMemory",
        globals_dict={
            "fmt_u32": lambda value: "0x{:08X}".format(value),
            "_mram_uncorrectable_words_in_range": lambda _start, _end: [],
        },
    )
    probe = ns["ProbeMemory"](
        Bus(), {"kind": "mram", "data": raw, "bus_base": 0x1000}
    )

    assert probe.read_range(0x1004, 3) == b"\x04\x05\x06"
    assert raw.reads == [(4, 3)]


def test_point_start_clears_stimulus_and_setup_once_scope() -> None:
    events: list[str] = []

    class API:
        def clear(self):
            events.append("clear")

    phase_runs = {"profile:setup.resc"}
    ns = _runtime_nodes(
        "_begin_fault_point",
        globals_dict={"_phase_setup_runs": phase_runs, "stimulus": API()},
    )
    ns["_begin_fault_point"]()

    assert phase_runs == set()
    assert events == ["clear"]


def test_firmware_reset_hook_updates_runtime_and_stimulus() -> None:
    observed: list[str] = []

    class API:
        def observe_reset(self, kind):
            observed.append(kind)
            return 1

    role = {"cycle": 0, "reset_kind": "power_on"}
    ns = _runtime_nodes(
        "_firmware_requested_reset",
        globals_dict={
            "_next_reset_kind": "power_loss",
            "_current_boot_reset_kind": "power_on",
            "_current_boot_role": role,
            "_sync_boot_role_globals": lambda active: observed.append(
                "role:{}:{}".format(active["cycle"], active["reset_kind"])
            ),
            "stimulus": API(),
        },
    )
    ns["_firmware_requested_reset"]()

    assert ns["_next_reset_kind"] == "firmware_requested"
    assert ns["_current_boot_reset_kind"] == "firmware_requested"
    assert role == {"cycle": 1, "reset_kind": "firmware_requested"}
    assert observed == ["firmware_requested", "role:1:firmware_requested"]


def test_setup_include_publishes_raw_probe_context() -> None:
    parsed: list[str] = []

    class Monitor:
        def Parse(self, command):
            parsed.append(command)

    ns = _runtime_nodes(
        "_include_phase_setup",
        globals_dict={
            "setup_once_per_machine": True,
            "_phase_setup_runs": set(),
            "_publish_setup_hook_context": lambda: parsed.append("context"),
            "monitor": Monitor(),
        },
    )

    assert ns["_include_phase_setup"]("setup.resc", "profile") is True
    assert ns["_include_phase_setup"]("setup.resc", "profile") is False
    assert parsed == ["context", "include @setup.resc"]
