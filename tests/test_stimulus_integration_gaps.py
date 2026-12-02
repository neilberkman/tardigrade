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

    assert delivered == [b"request"]
    assert len(removed) == 1  # Response callbacks do not need the idle hook.
    assert api.observe_response(b"ok") == [1]
    assert len(removed) == 1
    event = api.report()[0]
    assert event["delivered_at_tick"] == 11
    assert event["tick_counter"] == "ticks"


def test_multiple_frames_are_fifo_and_restart_the_inter_frame_gap() -> None:
    values = {"ticks": 0}
    delivered: list[bytes] = []
    installed: list[object] = []
    removed: list[object] = []

    def install(_symbol, callback):
        installed.append(callback)
        return callback

    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=install,
        hook_remover=removed.append,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        symbol_value_reader=values.__getitem__,
    )
    api.queue_frame(
        "uart",
        b"first",
        idle_symbol="idle",
        quiet_gap=2,
        tick_counter="ticks",
        not_before_tick=5,
    )
    api.queue_frame(
        "uart", b"second", idle_symbol="idle", quiet_gap=2, tick_counter="ticks"
    )
    idle = installed[-1]

    for tick in (0, 1, 2, 3, 4):
        values["ticks"] = tick
        idle()
    assert delivered == []

    for tick in (5, 6, 7):
        values["ticks"] = tick
        idle()
    assert delivered == [b"first"]

    idle()  # A repeated hit at tick 7 cannot consume the next frame's gap.
    values["ticks"] = 8
    idle()
    assert delivered == [b"first", b"second"]


def test_quiet_time_before_deadline_counts_only_while_line_is_idle() -> None:
    values = {"ticks": 6, "idle": True}
    delivered: list[bytes] = []
    installed: list[object] = []

    def install(_symbol, callback):
        installed.append(callback)
        return callback

    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=install,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        symbol_value_reader=values.__getitem__,
    )
    api.queue_frame(
        "uart", b"continuous", idle_symbol="idle", quiet_gap=3,
        tick_counter="ticks", not_before_tick=10,
        line_idle=lambda: values["idle"],
    )
    callback = installed[-1]
    callback()
    values["ticks"] = 9
    callback()
    values["ticks"] = 10
    callback()
    assert delivered == [b"continuous"]

    values.update(ticks=7, idle=False)
    api.queue_frame(
        "uart", b"late-idle", idle_symbol="idle", quiet_gap=3,
        tick_counter="ticks", not_before_tick=10,
        line_idle=lambda: values["idle"],
    )
    callback = installed[-1]
    callback()
    values.update(ticks=9, idle=True)
    callback()
    values["ticks"] = 10
    callback()
    assert delivered == [b"continuous"]
    values["ticks"] = 12
    callback()
    assert delivered == [b"continuous", b"late-idle"]


def test_response_wait_removes_hook_and_reinstalls_it_for_next_frame() -> None:
    values = {"ticks": 10}
    delivered: list[bytes] = []
    installed: list[object] = []
    removed: list[object] = []

    def install(_symbol, callback):
        installed.append(callback)
        return callback

    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=install,
        hook_remover=removed.append,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        symbol_value_reader=values.__getitem__,
    )
    api.queue_frame(
        "uart",
        b"request",
        idle_symbol="idle",
        quiet_gap=0,
        tick_counter="ticks",
        response_predicate=lambda response: response == b"ok",
    )
    api.queue_frame(
        "uart", b"followup", idle_symbol="idle", quiet_gap=1, tick_counter="ticks"
    )

    installed[-1]()
    assert delivered == [b"request"]
    assert len(removed) == 1
    assert len(installed) == 1

    assert api.observe_response(b"ok") == [1]
    assert len(installed) == 2
    installed[-1]()  # Establish the follow-up baseline at tick 10.
    assert delivered == [b"request"]
    values["ticks"] = 11
    installed[-1]()
    assert delivered == [b"request", b"followup"]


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
    assert api.reset_pending is True
    assert api.pump(None) is None
    api.after_machine_reset()
    assert delivered == [b"after"]
    assert api.reset_pending is False


def test_response_matching_is_scoped_to_the_originating_boot() -> None:
    current = {"boot": 0}
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: current["boot"],
        reset_kind_provider=lambda: "warm" if current["boot"] else "power_on",
    )
    first = api.queue_frame(
        "uart", b"first", response_predicate=lambda value: value == b"ack"
    )
    api.begin_machine_reset()
    current["boot"] = 1
    second = api.queue_frame(
        "uart", b"second", response_predicate=lambda value: value == b"ack"
    )
    assert delivered == [b"first"]
    api.after_machine_reset()
    assert delivered == [b"first", b"second"]

    assert api.observe_response(b"ack") == [second]
    assert first != second
    assert [
        event["id"] for event in api.report(boot_index=1)
        if event["status"] == "response_matched"
    ] == [second]


def test_pre_reset_hook_queue_cannot_deliver_into_the_outgoing_boot() -> None:
    role = {"cycle": 0}
    delivered: list[tuple[int, bytes]] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: (
            lambda frame: delivered.append((role["cycle"], frame))
        ),
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: role["cycle"],
        reset_kind_provider=lambda: "warm" if role["cycle"] else "power_on",
    )

    api.begin_machine_reset()
    role["cycle"] = 1  # The follow-up role is published before its hook runs.
    api.queue_frame("uart", b"new-boot")
    assert delivered == []
    api.after_machine_reset()
    assert delivered == [(1, b"new-boot")]


def test_followup_runner_marks_transition_before_role_and_hook() -> None:
    source = RUNTIME.read_text(encoding="utf-8")
    block = source.split(
        "def _continue_followup_boot_cycles(", 1
    )[1].split("\ndef run_followup_boot_cycles(", 1)[0]

    begin = block.index("_stimulus_api.begin_machine_reset()")
    publish_role = block.index("_set_role_fn(\n", begin)
    hook = block.index("run_boot_cycle_hook(cycle_index, cycle_records)", publish_role)
    reset = block.index("restore_flash_and_boot(current_flash)", hook)
    complete = block.index("_stimulus_api.after_machine_reset()", reset)

    assert begin < publish_role < hook < reset < complete


def test_clear_resets_observed_boot_index_for_a_new_boot_tree() -> None:
    provided = {"boot": 0}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: provided["boot"],
        reset_kind_provider=lambda: "power_on",
    )

    assert api.observe_reset() == 1
    assert api.boot_index == 1
    api.clear()
    assert api.boot_index == 0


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


def test_probe_memory_prefers_raw_contract_and_has_explicit_bus_reads() -> None:
    class RawMemory:
        Size = 0x100

        def __init__(self):
            self.raw_reads = []

        def ReadBytesRaw(self, offset, count):
            self.raw_reads.append((offset, count))
            return bytearray([0xA5] * count)

        def ReadBytes(self, *_args):
            raise AssertionError("fault-observing ReadBytes must not be used")

    class Bus:
        def __init__(self):
            self.reads = []

        def ReadBytes(self, address, count):
            self.reads.append((address, count))
            return bytearray([0x5A] * count)

    raw = RawMemory()
    bus = Bus()
    ns = _runtime_nodes(
        "ProbeMemory",
        globals_dict={
            "fmt_u32": lambda value: "0x{:08X}".format(value),
            "_mram_uncorrectable_words_in_range": lambda _start, _end: [],
        },
    )
    probe = ns["ProbeMemory"](
        bus, {"kind": "mram", "data": raw, "bus_base": 0x1000}
    )

    assert probe.read_range(0x1008, 2) == b"\xA5\xA5"
    assert raw.raw_reads == [(8, 2)]
    assert probe.bus_read_range(0x2000, 3) == b"\x5A\x5A\x5A"
    assert bus.reads == [(0x2000, 3)]


def test_point_start_clears_stimulus_and_setup_once_scope() -> None:
    events: list[str] = []

    class API:
        def clear(self):
            events.append("clear")

    phase_runs = {"profile:setup.resc"}
    ns = _runtime_nodes(
        "_begin_boot_tree",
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


def test_machine_reset_observation_completes_pending_stimulus_reset() -> None:
    events: list[str] = []

    class API:
        reset_pending = True

        def after_machine_reset(self):
            events.append("complete")

    ns = _runtime_nodes(
        "_stimulus_machine_reset_observed", globals_dict={"stimulus": API()}
    )
    ns["_stimulus_machine_reset_observed"]()

    assert events == ["complete"]


def test_firmware_reset_symbol_resolution_can_be_deferred_and_retried() -> None:
    attempts: list[str] = []

    def install(symbol, _callback):
        attempts.append(symbol)
        if len(attempts) == 1:
            raise RuntimeError("not loaded yet")
        return ["token"]

    ns = _runtime_nodes(
        "_install_firmware_reset_hook",
        globals_dict={
            "_firmware_reset_hook_tokens": [],
            "firmware_reset_symbol": "request_reset",
            "_install_stimulus_symbol_hook": install,
            "_firmware_requested_reset": lambda *_args: None,
        },
    )

    assert ns["_install_firmware_reset_hook"](required=False) is False
    assert ns["_install_firmware_reset_hook"](required=True) is True
    assert ns["_firmware_reset_hook_tokens"] == ["token"]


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
            "_install_firmware_reset_hook": lambda required=False: parsed.append(
                "reset:{}".format(required)
            ),
            "monitor": Monitor(),
        },
    )

    assert ns["_include_phase_setup"]("setup.resc", "profile") is True
    assert ns["_include_phase_setup"]("setup.resc", "profile") is False
    assert parsed == ["context", "include @setup.resc", "reset:True"]


def test_probe_context_exposes_matching_setup_and_boot_hook_names() -> None:
    class Probe:
        read_range = object()
        bus_read_range = object()
        uncorrectable_words = object()
        torn_words = object()

    ns = _runtime_nodes(
        "_probe_memory_context",
        globals_dict={
            "ProbeMemory": lambda _bus, _backend: Probe(),
            "bus": object(),
            "backend": {},
        },
    )
    context = ns["_probe_memory_context"]()

    assert context["read_range"] is context["raw_read_range"]
    assert context["uncorrectable_words"] is context["raw_uncorrectable_words"]
    assert context["torn_words"] is context["raw_torn_words"]
    assert context["bus_read_range"] is Probe.bus_read_range


def test_independent_runtime_boot_trees_clear_local_setup_and_stimulus() -> None:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }
    for name in (
        "restore_phase1_baseline",
        "_run_clean_update_phase",
        "_state_search_boot_state",
    ):
        lookups = [
            node
            for node in ast.walk(functions[name])
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == "_begin_boot_tree"
        ]
        assert lookups, name
        if name == "restore_phase1_baseline":
            calls = [
                node
                for node in ast.walk(functions[name])
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "_begin_tree_fn"
            ]
            assert len(calls) >= 2  # Entry plus clean-update-to-fault transition.
