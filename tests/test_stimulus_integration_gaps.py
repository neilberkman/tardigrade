#!/usr/bin/env python3
"""Regression coverage for point-local, tick-paced host stimulus."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest


from test_runtime_fault_sweep_loader import with_provisioning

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
        compile(ast.Module(body=with_provisioning(selected), type_ignores=[]), str(RUNTIME), "exec"),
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
    assert installed == []
    reset_generation["value"] += 1
    api.after_machine_reset()
    assert len(installed) == 1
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


def test_followup_reset_advances_beyond_an_in_run_reset_boot() -> None:
    role = {"cycle": 0}
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: role["cycle"],
        reset_kind_provider=lambda: "warm" if role["cycle"] else "power_on",
    )

    assert api.observe_reset("firmware_requested") == 1
    api.after_machine_reset()
    first = api.queue_frame(
        "uart", b"first", response_predicate=lambda value: value == b"ack"
    )
    assert delivered == [b"first"]

    api.begin_machine_reset()
    role["cycle"] = 1
    physical_boot_index = api.boot_index
    second = api.queue_frame(
        "uart",
        b"second",
        boot_index=physical_boot_index,
        response_predicate=lambda value: value == b"ack",
    )
    assert physical_boot_index == 2
    assert delivered == [b"first"]
    api.after_machine_reset()

    assert delivered == [b"first", b"second"]
    assert api.observe_response(b"ack") == [second]
    assert first != second
    assert [event["id"] for event in api.report(boot_index=1)] == [first]
    assert [event["id"] for event in api.report(boot_index=2)] == [
        second,
        second,
    ]


def test_paced_frame_does_not_cache_an_outgoing_cpu_hook_during_reset() -> None:
    role = {"cycle": 0}
    installed: list[tuple[str, object]] = []

    def install(symbol, callback):
        token = (symbol, callback)
        installed.append(token)
        return token

    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=install,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: role["cycle"],
        reset_kind_provider=lambda: "warm" if role["cycle"] else "power_on",
    )

    api.begin_machine_reset()
    role["cycle"] = 1
    api.queue_frame("uart", b"paced", idle_symbol="idle")
    assert installed == []

    api.after_machine_reset()
    assert [symbol for symbol, _callback in installed] == ["idle"]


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
    assert api.previous_reset_kind == "warm"


def test_followup_runner_marks_transition_before_role_and_hook() -> None:
    source = RUNTIME.read_text(encoding="utf-8")
    block = source.split(
        "def _continue_followup_boot_cycles(", 1
    )[1].split("\ndef run_followup_boot_cycles(", 1)[0]

    begin = block.index("_stimulus_api.begin_machine_reset()")
    publish_role = block.index("_set_role_fn(\n", begin)
    hook = block.index("run_boot_cycle_hook(cycle_index, cycle_records)", publish_role)
    reset = block.index("restore_flash_and_boot(current_flash)", hook)

    assert begin < publish_role < hook < reset
    assert "_stimulus_api.after_machine_reset()" not in block[reset:]

    restore = source.split("def restore_flash_and_boot(saved_flash):", 1)[1].split(
        "\ndef _load_images_mapping(", 1
    )[0]
    contents = source.split(
        "def _restore_flash_and_boot_contents(saved_flash):", 1
    )[1].split("\ndef restore_flash_and_boot(saved_flash):", 1)[0]
    prepare = contents.index("prepare_recovery_shell_state()")
    snapshot = contents.index("load_machine_snapshot(_cached_recovery_snapshot_path)")
    prime = contents.index("prime_bootloader_entry()")
    restore_contents = restore.index("_restore_flash_and_boot_contents(saved_flash)")
    complete = restore.index("_stimulus_api.after_machine_reset()")

    assert prepare < prime
    assert snapshot < prime
    assert restore_contents < complete

    hook = source.split("def run_boot_cycle_hook(next_cycle_index, cycle_records):", 1)[
        1
    ].split("\ndef run_boot_cycle_hook_fault(", 1)[0]
    assert "int(_stimulus_api.boot_index)" in hook
    assert "'boot_index': _stimulus_boot_index" in hook

    cycle_record = source.split("def build_cycle_record(", 1)[1].split(
        "\ndef _boot_followup_cycle(", 1
    )[0]
    assert "_stimulus_api.drain_report()" in cycle_record


def _run_restore_flash_and_boot(snapshot: bool, *, fail_setup: bool = False):
    events: list[str] = []

    class Clock:
        value = 0.0

        @classmethod
        def time(cls):
            cls.value += 0.01
            return cls.value

    class Flash:
        def WriteBytes(self, _offset, _data):
            self.data = bytes(_data)
            events.append("flash_overlay")

        def ReadBytes(self, offset, count):
            return self.data[offset:offset + count]

    class Data:
        pass

    data = Data()
    data.Flash = Flash()

    class Stimulus:
        def after_machine_reset(self):
            events.append("stimulus_after")

    def prepare():
        events.append("prepare_shell")
        if fail_setup:
            raise RuntimeError("setup failed")

    namespace = _runtime_nodes(
        "_restore_flash_and_boot_contents",
        "restore_flash_and_boot",
        globals_dict={
            "_time": Clock,
            "_capture_recovery_marker_precondition": lambda: events.append("capture"),
            "enable_machine_snapshots": bool(snapshot),
            "prepare_recovery_shell_state": prepare,
            "get_machine_snapshot_path": lambda _kind: "recovery.save",
            "save_machine_snapshot": lambda _path: events.append("snapshot_save"),
            "load_machine_snapshot": lambda _path: events.append("snapshot_load"),
            "_verify_recovery_marker_cleared": lambda: events.append("verify_marker"),
            "backend": {"kind": "fast", "data": data},
            "get_boot_role": lambda: {"phase": "recovery"},
            "setup_script": "",
            "update_sequence_enabled": False,
            "prime_bootloader_entry": lambda: events.append("prime_entry"),
            "stimulus": Stimulus(),
            "_cached_recovery_snapshot_path": "recovery.save" if snapshot else None,
            "_last_recovery_setup_detail": {},
            "_next_reset_kind": "warm",
            "_trial_boot_reset_kinds": [],
        },
    )
    namespace["restore_flash_and_boot"](b"persistent")
    return events, namespace


@pytest.mark.parametrize(
    ("snapshot", "path_event"),
    [(False, "prepare_shell"), (True, "snapshot_load")],
)
def test_restore_paths_deliver_stimulus_only_after_recovery_setup(
    snapshot: bool, path_event: str
) -> None:
    events, namespace = _run_restore_flash_and_boot(snapshot)

    assert path_event in events
    assert events.index(path_event) < events.index("flash_overlay")
    assert events.index("flash_overlay") < events.index("prime_entry")
    assert events[-1] == "stimulus_after"
    assert namespace["_defer_stimulus_after_machine_reset"] is False


def test_restore_clears_stimulus_deferral_when_recovery_setup_raises() -> None:
    events: list[str] = []

    class Stimulus:
        def after_machine_reset(self):
            events.append("stimulus_after")

    namespace = _runtime_nodes(
        "_restore_flash_and_boot_contents",
        "restore_flash_and_boot",
        globals_dict={
            "_time": type("Clock", (), {"time": staticmethod(lambda: 0.0)}),
            "_capture_recovery_marker_precondition": lambda: None,
            "backend": {"kind": "fast", "data": object(), "otp": None},
            "enable_machine_snapshots": False,
            "prepare_recovery_shell_state": lambda: (_ for _ in ()).throw(
                RuntimeError("setup failed")
            ),
            "_cached_recovery_snapshot_path": None,
            "_last_recovery_setup_detail": {},
            "stimulus": Stimulus(),
        },
    )

    with pytest.raises(RuntimeError, match="setup failed"):
        namespace["restore_flash_and_boot"](b"persistent")

    assert namespace["_defer_stimulus_after_machine_reset"] is False
    assert events == []


def test_restore_delivery_hold_survives_generation_advance_and_all_pump_paths() -> None:
    generation = {"value": 0}
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        reset_generation_provider=lambda: generation["value"],
    )

    def restore_contents(_saved_flash):
        generation["value"] += 1
        api.queue_frame("uart", b"setup-frame", boot_index=1)
        assert api.pump(None) is None
        assert api.after_machine_reset() is False
        assert delivered == []

    namespace = _runtime_nodes(
        "restore_flash_and_boot",
        globals_dict={
            "stimulus": api,
            "_restore_flash_and_boot_contents": restore_contents,
        },
    )

    api.begin_machine_reset()
    api.queue_frame("uart", b"hook-frame", boot_index=1)
    assert delivered == []
    namespace["restore_flash_and_boot"](b"persistent")

    assert delivered == [b"hook-frame", b"setup-frame"]
    assert api.reset_pending is False


def test_restore_exception_releases_delivery_hold_without_delivering() -> None:
    generation = {"value": 0}
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        reset_generation_provider=lambda: generation["value"],
    )

    def fail_restore(_saved_flash):
        api.begin_machine_reset()
        generation["value"] += 1
        api.queue_frame("uart", b"after-failure", boot_index=1)
        raise RuntimeError("setup failed")

    namespace = _runtime_nodes(
        "restore_flash_and_boot",
        globals_dict={
            "stimulus": api,
            "_restore_flash_and_boot_contents": fail_restore,
        },
    )

    with pytest.raises(RuntimeError, match="setup failed"):
        namespace["restore_flash_and_boot"](b"persistent")

    assert delivered == []
    assert api.after_machine_reset() is True
    assert delivered == [b"after-failure"]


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
        globals_dict={"_phase_setup_runs": phase_runs, "stimulus": API(),
                      'backend': {'data': object()},
                      'monitor': __import__('types').SimpleNamespace(Parse=lambda command: None)},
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


def test_reset_handler_entry_completes_cpu_domain_stimulus_reset() -> None:
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame("uart", b"boot-one", boot_index=1)
    api.observe_reset("firmware_requested")
    namespace = _runtime_nodes(
        "_stimulus_boot_entry_observed",
        globals_dict={"stimulus": api, "_next_reset_kind": "firmware_requested"},
    )

    assert namespace["_stimulus_boot_entry_observed"]() is True
    assert api.reset_pending is False
    assert api.previous_reset_kind == "firmware_requested"
    assert delivered == [b"boot-one"]
    assert namespace["_next_reset_kind"] == "power_loss"


def test_reset_handler_entry_waits_for_stimulus_delivery_hold() -> None:
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame("uart", b"boot-one", boot_index=1)
    api.hold_delivery()
    api.observe_reset("firmware_requested")
    namespace = _runtime_nodes(
        "_stimulus_boot_entry_observed",
        globals_dict={"stimulus": api, "_next_reset_kind": "firmware_requested"},
    )

    assert namespace["_stimulus_boot_entry_observed"]() is False
    assert api.reset_pending is True
    assert delivered == []

    api.release_delivery()
    assert api.reset_pending is False
    assert delivered == [b"boot-one"]


def test_firmware_reset_symbol_installs_boot_entry_observer_without_terminal_gate() -> None:
    source = RUNTIME.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(RUNTIME))
    run_point = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "run_until_done"
    )
    condition = next(
        node.test for node in ast.walk(run_point)
        if isinstance(node, ast.If)
        and any(
            isinstance(child, ast.Name) and child.id == "approved_dwell_state"
            for child in ast.walk(node.test)
        )
        and any(
            isinstance(child, ast.Constant)
            and child.value == "firmware_reset_symbol"
            for child in ast.walk(node.test)
        )
    )

    namespace = {
        "terminal_after_reset": False,
        "approved_dwell_state": None,
        "firmware_reset_symbol": "request_reset",
    }
    assert eval(compile(ast.Expression(condition), str(RUNTIME), "eval"), namespace)


def test_unsolicited_machine_reset_advances_boot_and_isolates_responses() -> None:
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "warm",
    )
    first = api.queue_frame(
        "uart", b"first", response_predicate=lambda response: response == b"ack"
    )
    second = api.queue_frame(
        "uart", b"second", boot_index=1,
        response_predicate=lambda response: response == b"ack",
    )
    namespace = _runtime_nodes(
        "_stimulus_machine_reset_observed", globals_dict={"stimulus": api}
    )

    namespace["_stimulus_machine_reset_observed"]()

    assert api.boot_index == 1
    assert delivered == [b"first", b"second"]
    assert api.observe_response(b"ack") == [second]
    assert first != second


def test_explicit_firmware_reset_kind_survives_stale_provider() -> None:
    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )

    api.observe_reset("firmware_requested")
    api.after_machine_reset()
    api.after_machine_reset()

    assert api.previous_reset_kind == "firmware_requested"


def test_generation_completion_consumes_explicit_kind_before_next_reset() -> None:
    generation = {"value": 0}
    provider = {"kind": "power_on"}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: provider["kind"],
        reset_generation_provider=lambda: generation["value"],
    )

    api.observe_reset("firmware_requested")
    generation["value"] += 1
    api.pump(None)
    assert api.previous_reset_kind == "firmware_requested"
    api.after_machine_reset()
    assert api.previous_reset_kind == "firmware_requested"

    api.begin_machine_reset()
    provider["kind"] = "warm"
    api.after_machine_reset()

    assert api.previous_reset_kind == "warm"


def test_new_transition_clears_uncompleted_explicit_reset_kind() -> None:
    provider = {"kind": "power_on"}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: provider["kind"],
    )

    api.observe_reset("firmware_requested")
    api.begin_machine_reset()
    provider["kind"] = "warm"
    api.after_machine_reset()

    assert api.previous_reset_kind == "warm"


def test_unsolicited_reset_after_firmware_reset_records_warm_kind() -> None:
    role = {"cycle": 0, "reset_kind": "power_on"}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: role["reset_kind"],
    )
    namespace = _runtime_nodes(
        "_firmware_requested_reset",
        "_stimulus_machine_reset_observed",
        globals_dict={
            "stimulus": api,
            "_current_boot_role": role,
            "_next_reset_kind": "power_loss",
            "_current_boot_reset_kind": "power_on",
        },
    )

    namespace["_firmware_requested_reset"]()
    namespace["_stimulus_machine_reset_observed"]()
    assert api.previous_reset_kind == "firmware_requested"

    namespace["_stimulus_machine_reset_observed"]()

    assert api.boot_index == 2
    assert api.previous_reset_kind == "warm"
    assert namespace["_current_boot_reset_kind"] == "warm"
    assert role == {"cycle": 2, "reset_kind": "warm"}


def test_snapshot_load_rebinds_reset_observer_and_firmware_hook() -> None:
    events: list[str] = []

    class EventSource:
        def __init__(self):
            self.handlers = []

        def __iadd__(self, callback):
            self.handlers.append(callback)
            return self

        def __isub__(self, callback):
            self.handlers.remove(callback)
            return self

        def fire(self, machine):
            for callback in list(self.handlers):
                callback(machine)

    class Machine:
        def __init__(self, name):
            self.name = name
            self.MachineReset = EventSource()
            self.firmware_callbacks = []

    old_machine = Machine("old")
    new_machine = Machine("new")

    class Monitor:
        Machine = old_machine

        def Parse(self, command):
            events.append(command)
            if command.startswith("Load @"):
                self.Machine = new_machine

    monitor = Monitor()

    class API:
        reset_pending = False

        def before_machine_reset(self):
            events.append("before")

        def after_machine_reset(self):
            events.append("after")
            self.reset_pending = False

        def begin_machine_reset(self):
            events.append("begin")
            self.reset_pending = True

        def observe_reset(self, kind):
            events.append("observe:" + kind)
            self.reset_pending = True
            return 1

    api = API()

    def install_symbol(_symbol, callback):
        token = (monitor.Machine, callback)
        monitor.Machine.firmware_callbacks.append(callback)
        return [token]

    def remove_symbol(tokens):
        for machine, callback in tokens:
            machine.firmware_callbacks.remove(callback)

    namespace = _runtime_nodes(
        "_firmware_requested_reset",
        "_stimulus_machine_reset_observed",
        "_install_stimulus_machine_reset_hook",
        "_remove_stimulus_machine_reset_hook",
        "_install_firmware_reset_hook",
        "_remove_tardigrade_boot_hooks",
        "_restore_tardigrade_boot_hooks",
        "load_machine_snapshot",
        'save_machine_snapshot', '_provisioning_storage_identity', '_snapshot_current_flash',
        '_mram_uncorrectable_target', '_suspend_cpu_interrupt_begin_hooks',
        '_resume_cpu_interrupt_begin_hooks',
        globals_dict={
            "monitor": monitor,
            '_provisioning_snapshot_identities': {},
            'backend': {'kind': 'mram', 'data': __import__('types').SimpleNamespace(
                Size=4, ReadBytes=lambda offset, count: bytes(count))},
            'hashlib': __import__('hashlib'),
            "stimulus": api,
            "firmware_reset_symbol": "request_reset",
            "_install_stimulus_symbol_hook": install_symbol,
            "_remove_stimulus_symbol_hook": remove_symbol,
            "_firmware_reset_hook_tokens": [],
            "_stimulus_machine_reset_delegate": None,
            "_stimulus_machine_reset_source": None,
            "_machine_selector": "new",
            "refresh_runtime_handles": lambda: events.append("refresh"),
            "log": events.append,
            "_next_reset_kind": "power_loss",
            "_current_boot_reset_kind": "power_on",
        },
    )
    assert namespace["_install_stimulus_machine_reset_hook"]() is True
    assert namespace["_install_firmware_reset_hook"]() is True

    namespace['save_machine_snapshot']('recovery.save')
    namespace["load_machine_snapshot"]("recovery.save")

    assert old_machine.MachineReset.handlers == []
    assert old_machine.firmware_callbacks == []
    assert len(new_machine.MachineReset.handlers) == 1
    assert len(new_machine.firmware_callbacks) == 1
    before_old_fire = list(events)
    old_machine.MachineReset.fire(old_machine)
    assert events == before_old_fire

    new_machine.firmware_callbacks[0]()
    new_machine.MachineReset.fire(new_machine)
    assert events[-2:] == ["observe:firmware_requested", "after"]
    assert "refresh" in events


def test_cycle_record_drains_stimulus_across_physical_boots_without_leakage() -> None:
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "warm",
    )
    api.queue_frame("uart", b"before-reset")
    api.observe_reset("firmware_requested")
    api.after_machine_reset()
    api.queue_frame("uart", b"after-reset")
    namespace = _runtime_nodes(
        "build_cycle_record",
        globals_dict={
            "stimulus": api,
            "collect_semantic_state": lambda _context: None,
            "_current_boot_reset_kind": "firmware_requested",
        },
    )

    first = namespace["build_cycle_record"](0, "success", "a", {})
    api.queue_frame("uart", b"next-cycle")
    second = namespace["build_cycle_record"](1, "success", "a", {})

    assert [event["boot_index"] for event in first["stimulus"]] == [0, 1]
    assert first["stimulus_event_bounds"] == {"start": 0, "end": 2}
    assert [event["frame_hex"] for event in first["stimulus"]] == [
        "6265666f72652d7265736574", "61667465722d7265736574"
    ]
    assert second["stimulus_event_bounds"] == {"start": 2, "end": 3}
    assert [event["frame_hex"] for event in second["stimulus"]] == [
        "6e6578742d6379636c65"
    ]


def test_cancel_pending_preserves_history_and_once_scope() -> None:
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    once_calls: list[str] = []
    api.once("setup", lambda: once_calls.append("first"))
    api.queue_frame("uart", b"earlier")
    first = api.queue_frame("uart", b"a", boot_index=1)
    second = api.queue_frame("uart", b"b", boot_index=1)

    assert api.cancel_pending(1, reason="sequence complete") == [first, second]
    assert api.once("setup", lambda: once_calls.append("again")) is None
    assert delivered == [b"earlier"]
    assert [(event["id"], event["status"]) for event in api.report()] == [
        (1, "delivered"),
        (first, "cancelled"),
        (second, "cancelled"),
    ]
    assert once_calls == ["first"]


@pytest.mark.parametrize(
    ("reset_kind", "expected_delivery", "expected_status"),
    [
        ("warm", [], "reset_cancelled"),
        ("firmware_requested", [b"request"], "delivered"),
    ],
)
def test_required_previous_reset_kind_controls_delivery(
    reset_kind: str, expected_delivery: list[bytes], expected_status: str
) -> None:
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame(
        "uart",
        b"request",
        boot_index=1,
        require_previous_reset_kind="firmware_requested",
    )

    if reset_kind == "firmware_requested":
        api.observe_reset(reset_kind)
    else:
        api.begin_machine_reset()
    api.after_machine_reset()

    assert delivered == expected_delivery
    assert api.report()[-1]["status"] == expected_status


def test_on_boot_is_once_per_physical_boot_and_not_snapshot_restore() -> None:
    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    observed: list[tuple[int, str]] = []

    api.on_boot(lambda index, kind: observed.append((index, kind)))
    api.before_machine_reset()
    api.after_machine_reset()  # Restoring a snapshot does not start a new boot.
    api.observe_reset("firmware_requested")
    api.after_machine_reset()
    api.before_machine_reset()
    api.after_machine_reset()

    assert observed == [(0, "power_on"), (1, "firmware_requested")]


def test_on_reset_runs_at_entry_before_next_boot_even_while_held() -> None:
    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    observed: list[tuple[str, int, str]] = []
    api.on_reset(
        lambda index, kind: observed.append(("reset", index, kind))
    )
    api.on_boot(lambda index, kind: observed.append(("boot", index, kind)))

    api.hold_delivery()
    api.observe_reset("firmware_requested")
    assert observed == [
        ("boot", 0, "power_on"),
        ("reset", 0, "firmware_requested"),
    ]
    api.after_machine_reset()
    assert len(observed) == 2
    api.release_delivery()
    api.after_machine_reset()
    assert observed[-1] == ("boot", 1, "firmware_requested")

    api.before_machine_reset()
    api.after_machine_reset()  # Snapshot restore of boot 1.
    assert observed.count(("reset", 0, "firmware_requested")) == 1
    assert len(observed) == 3

    api.observe_reset("warm")
    assert observed[-1] == ("reset", 1, "warm")


def test_response_handoff_delivers_tickless_fifo_without_another_idle_hit() -> None:
    delivered: list[bytes] = []
    hooks: dict[str, object] = {}

    def install(symbol, callback):
        hooks[symbol] = callback
        return callback

    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=install,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    for index, frame in enumerate((b"one", b"two", b"three")):
        api.queue_frame(
            "uart",
            frame,
            idle_symbol="line_idle",
            quiet_gap=0,
            response_predicate=lambda value, expected=index: value == expected,
            handoff="response" if index else None,
        )

    hooks["line_idle"]()
    assert delivered == [b"one"]
    assert api.observe_response(0) == [1]
    assert delivered == [b"one", b"two"]
    assert api.observe_response(1) == [2]
    assert delivered == [b"one", b"two", b"three"]
    assert api.observe_response(2) == [3]
    assert [
        event.get("handoff")
        for event in api.report()
        if event["status"] == "delivered"
    ] == [None, "response", "response"]


def test_response_handoff_waits_for_not_before_tick_then_uses_idle_hook() -> None:
    values = {"ticks": 20}
    delivered: list[bytes] = []
    hooks: dict[str, object] = {}

    def install(symbol, callback):
        hooks[symbol] = callback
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
        "uart", b"one", idle_symbol="idle", quiet_gap=0,
        response_predicate=lambda value: value == b"ok",
    )
    api.queue_frame(
        "uart", b"two", idle_symbol="idle", quiet_gap=0,
        tick_counter="ticks", not_before_tick=50, handoff="response",
    )

    hooks["idle"]()
    api.observe_response(b"ok")
    assert delivered == [b"one"]
    values["ticks"] = 50
    hooks["idle"]()
    assert delivered == [b"one", b"two"]
    delivered_event = next(
        event for event in api.report()
        if event["id"] == 2 and event["status"] == "delivered"
    )
    assert "handoff" not in delivered_event


def test_callable_frames_use_delivery_state_and_rejection_cancels_fifo() -> None:
    values = {"value": "one"}
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    frame = lambda: values["value"].encode("ascii")
    api.queue_frame("uart", frame, response_predicate=lambda value: value == b"ok")
    api.queue_frame("uart", frame, response_predicate=lambda value: value == b"ok")
    third = api.queue_frame("uart", frame)

    assert delivered == [b"one"]
    values["value"] = "two"
    assert api.observe_response(b"ok") == [1]
    assert delivered == [b"one", b"two"]
    values["value"] = "three"
    assert api.observe_response(b"no") == []

    assert delivered == [b"one", b"two"]
    assert any(
        event["id"] == 2 and event["status"] == "response_rejected"
        for event in api.report()
    )
    assert any(
        event["id"] == third and event["status"] == "cancelled"
        for event in api.report()
    )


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
        Machine = object()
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
            'bus': object(), 'backend': {'data': object()},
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


# --- delivery modes ----------------------------------------------------------


class _DeliveryRig:
    """A StimulusAPI on recorded hooks, as the runtime installs them."""

    def __init__(self, busy=None, reset_kind="power_on"):
        self.sent: list[bytes] = []
        self.hooks: dict[str, object] = {}
        self.busy = busy
        kwargs = {}
        if busy is not None:
            kwargs["operation_busy_provider"] = lambda: self.busy["value"]
        self.api = StimulusAPI(
            peripheral_resolver=lambda _name: self.sent.append,
            hook_installer=self._install,
            hook_remover=self._remove,
            boot_index_provider=lambda: 0,
            reset_kind_provider=lambda: reset_kind,
            **kwargs
        )

    def _install(self, symbol, callback):
        self.hooks[symbol] = callback
        return symbol

    def _remove(self, token):
        self.hooks.pop(token, None)

    def hit(self, symbol):
        self.hooks[symbol]()


def _accept(expected):
    return lambda response: True if response == expected else None


def test_idle_delivery_waits_for_the_previous_response_and_reports_no_modes() -> None:
    rig = _DeliveryRig()
    rig.api.queue_frame("uart", b"one", idle_symbol="idle", response_predicate=_accept(b"r1"))
    rig.api.queue_frame("uart", b"two", idle_symbol="idle", response_predicate=_accept(b"r2"))

    rig.hit("idle")
    assert rig.sent == [b"one"]
    assert "idle" not in rig.hooks  # nothing to release until the response

    rig.api.observe_response(b"r1")
    rig.hit("idle")
    assert rig.sent == [b"one", b"two"]
    status = rig.api.status()
    assert "delivery_modes" not in status
    assert all("delivery" not in event for event in rig.api.report())


def test_back_to_back_frame_follows_without_waiting_for_the_response() -> None:
    rig = _DeliveryRig()
    rig.api.queue_frame("uart", b"one", idle_symbol="idle", response_predicate=_accept(b"r1"))
    rig.api.queue_frame(
        "uart", b"two", idle_symbol="idle", quiet_gap=5,
        line_idle=lambda: False, response_predicate=_accept(b"r2"),
        delivery="back_to_back",
    )
    rig.api.queue_frame("uart", b"three", idle_symbol="idle", delivery="back_to_back")

    rig.hit("idle")

    assert rig.sent == [b"one", b"two", b"three"]
    delivered = [event for event in rig.api.report() if event["status"] == "delivered"]
    assert [event.get("delivery") for event in delivered] == [
        None, "back_to_back", "back_to_back",
    ]
    status = rig.api.status()
    assert status["delivery_modes"] == {
        "idle": 1, "back_to_back": 2, "during_operation": 0,
    }
    assert status["pending"] == 2
    assert rig.api.status("all")["delivery_modes"] == status["delivery_modes"]


def test_overlapping_requests_take_one_response_each_in_order() -> None:
    rig = _DeliveryRig()
    rig.api.queue_frame("uart", b"one", response_predicate=lambda r: r == b"ok")
    rig.api.queue_frame(
        "uart", b"two", response_predicate=lambda r: r == b"ok",
        delivery="back_to_back",
    )
    assert rig.sent == [b"one", b"two"]

    assert rig.api.observe_response(b"ok") == [1]
    assert rig.api.status()["completed"] == 1
    assert rig.api.observe_response(b"ok") == [2]
    assert rig.api.status()["all_completed"] is True


def test_during_operation_frame_is_sent_when_the_operation_symbol_is_reached() -> None:
    rig = _DeliveryRig()
    rig.api.queue_frame("uart", b"write", idle_symbol="idle", response_predicate=_accept(b"done"))
    rig.api.queue_frame(
        "uart", b"read", idle_symbol="idle",
        delivery="during_operation", operation_symbol="nvm_program",
        after_operations=1,
    )
    # The operation hook is armed only once the frame before it has been sent.
    assert "nvm_program" not in rig.hooks

    rig.hit("idle")
    assert rig.sent == [b"write"]
    assert "nvm_program" in rig.hooks

    rig.hit("nvm_program")  # let pass (after_operations=1)
    assert rig.sent == [b"write"]
    rig.hit("nvm_program")
    assert rig.sent == [b"write", b"read"]
    assert "nvm_program" not in rig.hooks

    event = [e for e in rig.api.report() if e["status"] == "delivered"][-1]
    assert event["delivery"] == "during_operation"
    assert event["operation"] == {"source": "symbol", "symbol": "nvm_program"}
    assert rig.api.status()["delivery_modes"] == {
        "idle": 1, "back_to_back": 0, "during_operation": 1,
    }


def test_during_operation_frame_is_sent_when_an_idle_hit_finds_the_memory_busy() -> None:
    rig = _DeliveryRig(busy={"value": False})
    rig.api.queue_frame("uart", b"write", idle_symbol="idle", response_predicate=_accept(b"done"))
    rig.api.queue_frame("uart", b"read", idle_symbol="idle", delivery="during_operation")

    rig.hit("idle")
    rig.hit("idle")
    assert rig.sent == [b"write"]  # memory idle: nothing in progress

    rig.busy["value"] = True
    rig.hit("idle")
    assert rig.sent == [b"write", b"read"]
    event = [e for e in rig.api.report() if e["status"] == "delivered"][-1]
    assert event["delivery"] == "during_operation"
    assert event["operation"] == {"source": "busy"}


def test_during_operation_frame_left_unsent_fails_stimulus_status() -> None:
    rig = _DeliveryRig(busy={"value": False})
    rig.api.queue_frame("uart", b"read", idle_symbol="idle", delivery="during_operation")
    rig.hit("idle")

    status = rig.api.status()
    assert rig.sent == []
    assert status["failed"] is True
    assert status["errors"] == [{"id": 1, "label": None, "kind": "undelivered"}]
    assert status["delivery_modes"] == {
        "idle": 0, "back_to_back": 0, "during_operation": 0,
    }


def test_operation_count_restarts_after_a_machine_reset() -> None:
    boot = {"index": 0}
    rig = _DeliveryRig()
    rig.api._boot_index = lambda: boot["index"]
    rig.api.queue_frame(
        "uart", b"read", boot_index=1, idle_symbol="idle",
        delivery="during_operation", operation_symbol="nvm_program",
        after_operations=1,
    )
    assert rig.hooks == {}

    rig.api.begin_machine_reset("warm")
    boot["index"] = 1
    rig.api.after_machine_reset()
    rig.hit("nvm_program")
    assert rig.sent == []
    rig.hit("nvm_program")
    assert rig.sent == [b"read"]


def test_exchange_steps_can_be_sent_back_to_back() -> None:
    rig = _DeliveryRig()
    session_bytes: list[bytes] = []

    class _Uart:
        def WriteChar(self, value):
            session_bytes.append(bytes(bytearray([int(value) & 0xFF])))

    uart = _Uart()
    rig.api._resolve_peripheral = lambda _spec: uart
    rig.api.queue_exchange(
        uart,
        [b"A\n", {"frame": b"B\n", "delivery": "back_to_back"}, b"C\n"],
        match_response=[b"a", b"b", b"c"],
        paced=False,
        label="burst",
    )

    assert b"".join(session_bytes) == b"A\nB\n"
    status = rig.api.status()
    assert status["delivery_modes"] == {
        "idle": 1, "back_to_back": 1, "during_operation": 0,
    }
    assert status["exchanges"][0]["pending_steps"] == 3


def _exchange_rig(**rig_kwargs):
    rig = _DeliveryRig(**rig_kwargs)
    session_bytes: list[bytes] = []

    class _Uart:
        def WriteChar(self, value):
            session_bytes.append(bytes(bytearray([int(value) & 0xFF])))

    uart = _Uart()
    rig.api._resolve_peripheral = lambda _spec: uart
    return rig, uart, session_bytes


def test_response_does_not_release_a_step_waiting_for_its_memory_operation() -> None:
    rig, uart, session_bytes = _exchange_rig()
    rig.api.queue_exchange(
        uart,
        [
            b"W",
            {
                "frame": b"R",
                "delivery": "during_operation",
                "operation_symbol": "nvm",
                "after_operations": 2,
            },
        ],
        idle_symbol="idle",
        paced=False,
        match_response=[b"ok", b"read"],
    )

    rig.hit("idle")
    # The default response handoff answers W before any hit of the symbol.
    rig.api.observe_response(b"ok")

    assert b"".join(session_bytes) == b"W"
    assert "nvm" in rig.hooks
    assert rig.api.status()["delivery_modes"] == {
        "idle": 1, "back_to_back": 0, "during_operation": 0,
    }

    rig.hit("nvm")
    rig.hit("nvm")
    assert b"".join(session_bytes) == b"W"
    rig.hit("nvm")
    assert b"".join(session_bytes) == b"WR"
    delivered = [event for event in rig.api.report() if event["status"] == "delivered"]
    assert delivered[-1]["delivery"] == "during_operation"
    assert delivered[-1]["operation"] == {"source": "symbol", "symbol": "nvm"}
    assert "handoff" not in delivered[-1]
    assert rig.api.status()["delivery_modes"] == {
        "idle": 1, "back_to_back": 0, "during_operation": 1,
    }


def test_frame_whose_producer_sends_nothing_is_not_counted_as_sent() -> None:
    rig = _DeliveryRig()
    rig.api.queue_frame("uart", b"one", idle_symbol="idle", response_predicate=_accept(b"r1"))
    rig.api.queue_frame("uart", lambda: None, idle_symbol="idle", delivery="back_to_back")
    rig.api.queue_frame(
        "uart", b"", idle_symbol="idle", delivery="back_to_back", skip_empty=True
    )
    rig.api.queue_frame("uart", b"four", idle_symbol="idle", delivery="back_to_back")

    rig.hit("idle")

    assert rig.sent == [b"one", b"four"]
    statuses = [event["status"] for event in rig.api.report()]
    assert statuses == ["delivered", "skipped", "skipped", "delivered"]
    assert rig.api.status()["delivery_modes"] == {
        "idle": 1, "back_to_back": 1, "during_operation": 0,
    }


def test_echoes_of_overlapping_requests_are_consumed_once_each() -> None:
    rig = _DeliveryRig()
    strict = lambda response: response == b"ok"  # anything else is a rejection
    rig.api.queue_frame(
        "uart", b"W", idle_symbol="idle", skip_echo=True, response_predicate=strict,
        label="write",
    )
    rig.api.queue_frame(
        "uart", b"R", idle_symbol="idle", skip_echo=True, response_predicate=strict,
        delivery="back_to_back", label="read",
    )
    rig.hit("idle")
    assert rig.sent == [b"W", b"R"]

    # Both frames are pending when each echo arrives.
    rig.api.observe_response(b"W")
    rig.api.observe_response(b"R")

    events = [
        (event["status"], event.get("label"))
        for event in rig.api.report()
        if event["status"] != "delivered"
    ]
    assert events == [("echo_skipped", "write"), ("echo_skipped", "read")]

    first, second = (item["id"] for item in rig.api._queued)
    assert rig.api.observe_response(b"ok") == [first]
    assert rig.api.observe_response(b"ok") == [second]
    assert rig.api.status()["pending"] == 0


def test_operation_hook_honors_the_required_previous_reset_kind() -> None:
    rig = _DeliveryRig()
    rig.api.queue_frame(
        "uart", b"x", idle_symbol="idle",
        delivery="during_operation", operation_symbol="nvm",
        require_previous_reset_kind="warm",
    )

    # The operation symbol is reached before the idle hook ever runs; the
    # boot followed a power-on reset, not the warm reset the frame requires.
    rig.hit("nvm")

    assert rig.sent == []
    assert [(event["status"], event["reason"]) for event in rig.api.report()] == [
        (
            "reset_cancelled",
            "previous reset kind mismatch: required warm, observed power_on",
        )
    ]


_RESET_MISMATCH = (
    "reset_cancelled",
    "previous reset kind mismatch: required warm, observed power_on",
)


def _frame_events(rig):
    """(frame, status) of every delivery and cancellation, in order."""
    labels = {int(item["id"]): item.get("label") for item in rig.api._queued}
    return [
        (labels[event["id"]], event["status"])
        for event in rig.api.report()
        if event["status"] in ("delivered", "reset_cancelled")
    ]


@pytest.mark.parametrize("reset_kind", ["power_on", "warm"])
def test_frame_queued_behind_a_sent_one_keeps_its_required_previous_reset_kind(
    reset_kind,
) -> None:
    rig = _DeliveryRig(reset_kind=reset_kind)
    rig.api.queue_frame(
        "uart", b"A", idle_symbol="idle", label="A", response_predicate=_accept(b"ok")
    )
    rig.hit("idle")
    assert rig.sent == [b"A"]

    # Queued after the idle hook ran, so no pump has looked at them yet: the
    # response to A hands off to B, and C follows B back-to-back.
    rig.api.queue_frame("uart", b"B", idle_symbol="idle", label="B", handoff="response")
    rig.api.queue_frame(
        "uart", b"C", idle_symbol="idle", label="C",
        delivery="back_to_back", require_previous_reset_kind="warm",
    )
    rig.api.observe_response(b"ok")

    if reset_kind == "warm":
        assert rig.sent == [b"A", b"B", b"C"]
        assert _frame_events(rig) == [("A", "delivered"), ("B", "delivered"), ("C", "delivered")]
        return
    # C is cancelled when the response arrives, before B is handed off.
    assert rig.sent == [b"A", b"B"]
    assert _frame_events(rig) == [
        ("A", "delivered"), ("C", "reset_cancelled"), ("B", "delivered"),
    ]
    cancelled, = [e for e in rig.api.report() if e["status"] == "reset_cancelled"]
    assert (cancelled["status"], cancelled["reason"]) == _RESET_MISMATCH
    assert rig.api.status()["pending"] == 0


@pytest.mark.parametrize("reset_kind", ["power_on", "warm"])
def test_frame_queued_by_a_running_producer_keeps_its_required_previous_reset_kind(
    reset_kind,
) -> None:
    rig = _DeliveryRig(reset_kind=reset_kind)

    def produce():
        # The successor does not exist until the frame before it is produced.
        rig.api.queue_frame(
            "uart", b"C", idle_symbol="idle", label="C",
            delivery="back_to_back", require_previous_reset_kind="warm",
        )
        rig.api.queue_frame("uart", b"D", idle_symbol="idle", label="D", delivery="back_to_back")
        return b"B"

    rig.api.queue_frame("uart", produce, idle_symbol="idle", label="B")
    rig.hit("idle")

    if reset_kind == "warm":
        assert rig.sent == [b"B", b"C", b"D"]
        return
    # C is cancelled before a byte of it is written, and the frame behind it
    # is still sent.
    assert rig.sent == [b"B", b"D"]
    assert _frame_events(rig) == [
        ("B", "delivered"), ("C", "reset_cancelled"), ("D", "delivered"),
    ]


@pytest.mark.parametrize("queue_on_every_call", [False, True])
@pytest.mark.parametrize("reset_kind", ["power_on", "warm"])
@pytest.mark.parametrize(
    "release", ["queued_without_idle_symbol", "held_until_boot", "idle_symbol"]
)
def test_producer_that_queues_a_frame_sends_its_own_frame_once(
    release, reset_kind, queue_on_every_call
) -> None:
    rig = _DeliveryRig(reset_kind=reset_kind)
    # Without an idle symbol a frame is sent as soon as it may go, so queueing
    # one pumps the FIFO at once, also from inside a producer of that FIFO.
    options = {"idle_symbol": "idle"} if release == "idle_symbol" else {}
    calls = []

    def produce():
        calls.append("B")
        if queue_on_every_call or len(calls) == 1:
            rig.api.queue_frame(
                "uart", b"C", label="C", delivery="back_to_back",
                require_previous_reset_kind="warm", **options
            )
        return b"B"

    if release == "held_until_boot":
        # As the runtime queues declared frames: held, released, then the boot.
        rig.api.hold_delivery()
    rig.api.queue_frame(
        "uart", b"A", label="A", response_predicate=_accept(b"ok"), **options
    )
    rig.api.queue_frame("uart", produce, label="B", delivery="back_to_back", **options)
    if release == "held_until_boot":
        rig.api.release_delivery()
        rig.api.after_machine_reset()
    if release == "idle_symbol":
        rig.hit("idle")
    rig.api.observe_response(b"ok")

    warm = reset_kind == "warm"
    assert calls == ["B"]
    assert rig.sent == ([b"A", b"B", b"C"] if warm else [b"A", b"B"])
    # One delivery per frame id, and the mode counts agree with the bytes.
    assert _frame_events(rig) == [
        ("A", "delivered"), ("B", "delivered"),
        ("C", "delivered" if warm else "reset_cancelled"),
    ]
    status = rig.api.status()
    assert status["delivered"] == len(rig.sent)
    assert status["delivery_modes"] == {
        "idle": 1, "back_to_back": 2 if warm else 1, "during_operation": 0,
    }
    assert status["pending"] == 0


def test_producer_that_queues_a_plain_frame_runs_once() -> None:
    # No delivery mode, no idle symbol: the frame at the head of its FIFO is
    # produced while it is still the next frame to send.
    rig = _DeliveryRig()
    calls = []

    def produce():
        calls.append("B")
        rig.api.queue_frame("uart", b"C", label="C")
        return b"B"

    rig.api.queue_frame("uart", produce, label="B")

    assert calls == ["B"]
    assert rig.sent == [b"B", b"C"]
    assert _frame_events(rig) == [("B", "delivered"), ("C", "delivered")]
    assert "delivery_modes" not in rig.api.status()


@pytest.mark.parametrize("first_frame", ["returns_none", "empty_skipped", "reset_mismatch"])
def test_operation_hook_moves_to_the_next_frame_when_the_first_is_not_sent(first_frame) -> None:
    rig = _DeliveryRig()
    first = {
        "returns_none": {"frame": lambda: None},
        "empty_skipped": {"frame": b"", "skip_empty": True},
        "reset_mismatch": {"frame": b"X", "require_previous_reset_kind": "warm"},
    }[first_frame]
    operation = {"delivery": "during_operation"}
    if first_frame == "reset_mismatch":
        # With an idle symbol a queued frame is not looked at until a hook runs.
        operation["idle_symbol"] = "idle"

    def operation_hooks():
        return sorted(set(rig.hooks) - {"idle"})

    def queue_both():
        rig.api.queue_frame(
            "uart", first.pop("frame"), label="X", operation_symbol="program",
            **dict(operation, **first)
        )
        rig.api.queue_frame("uart", b"Y", label="Y", operation_symbol="erase", **operation)

    if first_frame == "reset_mismatch":
        # Queued by a producer that an operation runs, after the boot's own
        # reset check: the mismatch is found when `program` is reached.
        def start():
            queue_both()
            return b"S"

        rig.api.queue_frame("uart", start, label="S", operation_symbol="start", **operation)
        rig.hit("start")
        assert rig.sent == [b"S"]
    else:
        rig.api.hold_delivery()
        queue_both()
        rig.api.release_delivery()
        rig.api.after_machine_reset()
    assert operation_hooks() == ["program"]

    # The first frame's operation is reached and nothing is sent for it. The
    # frame behind it waits for another operation, whose hook has to be there.
    rig.hit("program")
    assert b"X" not in rig.sent and b"Y" not in rig.sent
    assert operation_hooks() == ["erase"]
    rig.hit("erase")
    assert rig.sent[-1] == b"Y"
    assert rig.hooks == {}
    assert rig.api.status()["pending"] == 0


def test_operation_hook_moves_on_after_a_frame_is_sent() -> None:
    rig = _DeliveryRig()
    operation = {"delivery": "during_operation"}
    rig.api.hold_delivery()
    rig.api.queue_frame("uart", b"X", operation_symbol="program", **operation)
    rig.api.queue_frame("uart", b"Y", operation_symbol="erase", **operation)
    rig.api.release_delivery()
    rig.api.after_machine_reset()

    assert sorted(rig.hooks) == ["program"]
    rig.hit("program")
    assert rig.sent == [b"X"] and sorted(rig.hooks) == ["erase"]
    rig.hit("erase")
    assert rig.sent == [b"X", b"Y"] and rig.hooks == {}


def test_response_handoff_skips_a_frame_whose_required_previous_reset_kind_differs() -> None:
    rig = _DeliveryRig()
    calls = []
    rig.api.queue_frame(
        "uart", b"A", idle_symbol="idle", label="A", response_predicate=_accept(b"ok")
    )
    rig.hit("idle")

    def restricted():
        calls.append("B")
        return b"B"

    rig.api.queue_frame(
        "uart", restricted, idle_symbol="idle", label="B",
        handoff="response", require_previous_reset_kind="warm",
    )
    rig.api.queue_frame("uart", b"D", idle_symbol="idle", label="D", handoff="response")
    rig.api.observe_response(b"ok")

    # The restricted frame's producer never runs; the handoff goes to the
    # next frame that may be sent on this boot.
    assert calls == []
    assert rig.sent == [b"A", b"D"]
    assert _frame_events(rig) == [
        ("A", "delivered"), ("B", "reset_cancelled"), ("D", "delivered"),
    ]
    assert rig.api.report()[-1].get("handoff") == "response"


def test_exchange_step_overrides_operation_options_without_repeating_delivery() -> None:
    rig, uart, session_bytes = _exchange_rig()
    rig.api.queue_exchange(
        uart,
        [{"frame": b"R", "operation_symbol": "erase", "after_operations": 2}],
        delivery="during_operation",
        operation_symbol="program",
        paced=False,
        match_response=[b"read"],
    )

    assert sorted(rig.hooks) == ["erase"]
    rig.hit("erase")
    rig.hit("erase")
    assert session_bytes == []
    rig.hit("erase")
    assert b"".join(session_bytes) == b"R"

    # A step that leaves during_operation does not inherit the exchange's
    # operation options; one that sets them under another mode is refused.
    other, other_uart, other_bytes = _exchange_rig()
    other.api.queue_exchange(
        other_uart,
        [b"A", {"frame": b"B", "delivery": "back_to_back"}],
        delivery="during_operation",
        operation_symbol="program",
        paced=False,
        match_response=[b"a", b"b"],
    )
    other.hit("program")
    assert b"".join(other_bytes) == b"AB"
    refused, refused_uart, _bytes = _exchange_rig()
    with pytest.raises(Exception, match="require delivery='during_operation'"):
        refused.api.queue_exchange(
            refused_uart,
            [{"frame": b"B", "delivery": "back_to_back", "operation_symbol": "erase"}],
            delivery="during_operation",
            operation_symbol="program",
            paced=False,
        )


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"delivery": "eager"}, "delivery must be one of"),
        ({"operation_symbol": "nvm_program"}, "require delivery='during_operation'"),
        ({"delivery": "back_to_back", "after_operations": 1}, "require delivery"),
        ({"delivery": "during_operation"}, "requires an operation_symbol"),
        (
            {"delivery": "during_operation", "idle_symbol": "idle"},
            "exposes a busy state",
        ),
        (
            {"delivery": "during_operation", "idle_symbol": "idle", "after_operations": 2},
            "after_operations requires an operation_symbol",
        ),
        (
            {"delivery": "during_operation", "operation_symbol": "f", "after_operations": -1},
            "non-negative integer",
        ),
    ],
)
def test_invalid_delivery_options_are_refused(options, message) -> None:
    rig = _DeliveryRig()
    with pytest.raises(Exception, match=message):
        rig.api.queue_frame("uart", b"x", **options)
    assert rig.api.status()["expected"] == 0


def test_busy_polling_refuses_a_backend_without_a_busy_state() -> None:
    rig = _DeliveryRig(busy={"value": None})
    with pytest.raises(Exception, match="exposes a busy state"):
        rig.api.queue_frame("uart", b"x", idle_symbol="idle", delivery="during_operation")
