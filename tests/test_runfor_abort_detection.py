import ast
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_run_runtime_fault_sweep_script import _FakeClock


ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "scripts" / "run_runtime_fault_sweep.py"


def _runtime_namespace():
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    wanted = {
        "_runfor_fetch_preflight",
        "_run_for_with_watchdog",
        "_runfor_error_status",
        "classify_fault_result",
        "recovery_failure_outcome",
    }
    functions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in functions} == wanted
    namespace = {
        "as_int": int,
        "fmt_u32": lambda value: f"0x{int(value) & 0xFFFFFFFF:08X}",
        "_time": _FakeClock(),
    }
    exec(
        compile(ast.Module(body=functions, type_ignores=[]), str(RUNTIME), "exec"),
        namespace,
    )
    return namespace


class _RuntimeType:
    def __init__(self, name: str, interfaces: tuple[str, ...] = ()) -> None:
        self.FullName = name
        self._interfaces = [SimpleNamespace(FullName=item) for item in interfaces]

    def GetInterfaces(self):
        return self._interfaces


class _Peripheral:
    def __init__(self, name: str, interfaces: tuple[str, ...] = ()) -> None:
        self._type = _RuntimeType(name, interfaces)

    def GetType(self):
        return self._type


class _CPU:
    def __init__(self, pc: int) -> None:
        self.pc = pc
        self.IsHalted = False

    def GetRegisterUnsafe(self, register: int) -> int:
        assert register == 15
        return self.pc


def test_runfor_preflight_reports_controller_nvm_fetch_with_exact_pc() -> None:
    namespace = _runtime_namespace()
    namespace["bus"] = SimpleNamespace(
        WhatPeripheralIsAt=lambda address: _Peripheral(
            "Antmicro.Renode.Peripherals.Memory.NVMemory"
        )
    )

    error = namespace["_runfor_fetch_preflight"](_CPU(0x100001B5))

    assert error == {
        "error_kind": "instruction_fetch_non_executable_peripheral",
        "pc": "0x100001B4",
        "peripheral": "Antmicro.Renode.Peripherals.Memory.NVMemory",
        "message": (
            "Trying to execute code outside RAM or ROM at 0x100001B4 "
            "(peripheral Antmicro.Renode.Peripherals.Memory.NVMemory is not "
            "executable by this Renode build)"
        ),
    }


@pytest.mark.parametrize(
    ("pc", "peripheral_name", "stop_reason", "lockup", "expected_outcome"),
    [
        pytest.param(
            0xFFFFFFFF,
            None,
            "lockup_erased_vector",
            True,
            "hard_fault",
            id="erased-vector",
        ),
        pytest.param(
            0xEFFFFFFE,
            None,
            "cpu_lockup",
            True,
            "hard_fault",
            id="armv7m-lockup",
        ),
        pytest.param(
            0xDEADBEEF,
            None,
            "no_boot_stall(0.04s_emulated)",
            False,
            "no_boot",
            id="unmapped",
        ),
        pytest.param(
            0x40001001,
            "Antmicro.Renode.Peripherals.UART.NS16550",
            "no_boot_stall(0.04s_emulated)",
            False,
            "no_boot",
            id="register-peripheral",
        ),
    ],
)
def test_runfor_preflight_leaves_firmware_fault_fetches_to_runtime(
    pc: int,
    peripheral_name: str | None,
    stop_reason: str,
    lockup: bool,
    expected_outcome: str,
) -> None:
    namespace = _runtime_namespace()
    namespace["bus"] = SimpleNamespace(
        WhatPeripheralIsAt=lambda address: (
            _Peripheral(peripheral_name) if peripheral_name is not None else None
        )
    )
    parse_calls = []
    namespace["monitor"] = SimpleNamespace(
        Parse=parse_calls.append,
        Machine=SimpleNamespace(Pause=lambda: None),
    )

    error = namespace["_run_for_with_watchdog"](
        _CPU(pc), "0.02", 1.0, label="firmware_fault"
    )
    evidence = {
        "stop_reason": stop_reason,
        "lockup_observed": lockup,
    }
    if error is not None:
        evidence = {
            "stop_reason": "runfor_infrastructure_error",
            "infrastructure_error": True,
        }
    outcome = namespace["recovery_failure_outcome"](
        evidence, execution_observed=False
    )
    fault_class = namespace["classify_fault_result"](outcome, None, {})

    if peripheral_name is None and pc != 0xEFFFFFFE:
        assert error["error_kind"] == "unmapped_fetch"
        assert error["firmware_boot_fault"]
        outcome = namespace["recovery_failure_outcome"](
            {"unmapped_fetch_observed": True}, execution_observed=False,
        )
        fault_class = namespace["classify_fault_result"](outcome, None, {})
        assert outcome == "no_boot"
    else:
        assert error is None
        assert outcome == expected_outcome
    assert parse_calls == ['emulation RunFor "0.02"']
    assert fault_class == "unrecoverable"


class WatchdogClock:
    """Advance on watchdog polls only while the simulated RunFor is blocked."""

    def __init__(self):
        self.now = 0.0
        self.owner = threading.current_thread()
        self.armed = threading.Event()
        self.ticks = iter(())

    def time(self):
        if threading.current_thread() is not self.owner:
            # The watchdog reads its start time before computing the deadline.
            if not self.armed.is_set():
                self.armed.set()
                return 0.0
            self.now = next(self.ticks, self.now)
        return self.now

    def block_until(self, release, *ticks):
        assert self.armed.wait(120), "watchdog never started"
        # The last tick also expires an unclamped watchdog, so ignoring a
        # point budget produces a wrong stop reason without hanging the test.
        self.ticks = iter(ticks)
        assert release.wait(120), "watchdog never released RunFor"


def test_runfor_watchdog_pauses_a_blocked_emulation_slice() -> None:
    namespace = _runtime_namespace()
    clock = namespace["_time"] = WatchdogClock()
    namespace["_stuck_pc_poll_interval_s"] = 0.01
    release = threading.Event()
    machine = SimpleNamespace(pause_calls=0)

    def pause() -> None:
        machine.pause_calls += 1
        release.set()

    def parse(command: str) -> None:
        assert command == 'emulation RunFor "0.02"'
        clock.block_until(release, 0.125, 0.25, 1.0)

    machine.Pause = pause
    namespace["monitor"] = SimpleNamespace(Parse=parse, Machine=machine)
    namespace["bus"] = SimpleNamespace(
        WhatPeripheralIsAt=lambda address: _Peripheral(
            "Antmicro.Renode.Peripherals.Memory.MappedMemory"
        )
    )
    cpu = _CPU(0x08000101)

    error = namespace["_run_for_with_watchdog"](
        cpu, "0.02", 0.25, label="deliberately_blocked"
    )
    assert clock.time() == 0.25
    assert error["error_kind"] == "runfor_watchdog"
    assert error["pc"] == "0x08000100"
    assert "watchdog expired" in error["message"]
    assert cpu.IsHalted is True
    assert machine.pause_calls == 1
    source = RUNTIME.read_text(encoding="utf-8")
    run_until = source[
        source.index("def run_until_done(") : source.index(
            "def parse_duration_seconds(", source.index("def run_until_done(")
        )
    ]
    assert "runfor_watchdog_s" in run_until
    assert "remaining_wall_s" not in run_until


def test_long_runfor_returns_to_the_guard_between_short_slices():
    namespace = _runtime_namespace()
    calls = []
    cpu = _CPU(0x100)
    namespace["bus"] = SimpleNamespace(WhatPeripheralIsAt=lambda address: _Peripheral(
        "Antmicro.Renode.Peripherals.Memory.MappedMemory"))
    namespace["monitor"] = SimpleNamespace(
        Parse=calls.append, Machine=SimpleNamespace(Pause=lambda: None))
    assert namespace["_run_for_with_watchdog"](cpu, "0.1", 10.0) is None
    assert calls == ['emulation RunFor "0.020000000"'] * 5


def _run_mid_slice_stop(monkeypatch, *, pc, cpu_model, advancing=False, settle=False, direct=False, callback=False, waits=None):
    """Schedule watchdog polls deterministically around a real runtime call."""
    from tests.test_run_runtime_fault_sweep_script import _build_instruction_skip_runtime_env

    clock = _FakeClock()
    runtime, cpu, state = _build_instruction_skip_runtime_env(
        read_halfword=lambda _address: 0xBF00,
        is_mapped=lambda address: address < 0xE0000000,
        runfor_handler=lambda *args: None,
        regs={15: 0x100},
        clock=clock,
        cpu_model=cpu_model,
        slot_ranges={"exec": (0x2000, 0x3000)},
    )
    machine = type("Machine", (dict,), {})({"sysbus.cpu": cpu})
    virtual = SimpleNamespace(TotalSeconds=0.0)
    machine.ElapsedVirtualTime = SimpleNamespace(TimeElapsed=virtual)
    pending = []

    class Event:
        def __init__(self):
            self.set_value = False

        def is_set(self):
            return self.set_value

        def set(self):
            self.set_value = True

        def wait(self, duration):
            if self.set_value or state["is_halted"]:
                return True
            if waits is not None:
                waits.append(duration)
            clock.advance(duration if duration else 0.5)
            state["insns"] += 1
            if advancing:
                virtual.TotalSeconds += 0.001
            return False

    class Thread:
        def __init__(self, target):
            self.target = target

        def start(self):
            pending.append(self.target)

        def join(self, _timeout):
            return None

    calls = []

    def parse(command):
        calls.append(command)
        state["insns"] += 100
        healthy_calls = 3 if settle == "post_vtor_settle" else 1
        if settle and len(calls) <= healthy_calls:
            state["vtor"] = 0x2000
            state["regs"][15] = 0x2040
            virtual.TotalSeconds += 0.02
            pending.pop()
            return
        # The slice makes progress before the corrupted return, then retries the fetch.
        state["regs"][15] = pc
        virtual.TotalSeconds += 0.01 if not settle else 0.002
        if hooks:
            [hook(21) for hook in list(hooks)]
        if not state["is_halted"]:
            pending.pop()()

    monitor = SimpleNamespace(Machine=machine, Parse=parse)
    runtime.update(monitor=monitor, runfor_watchdog_timeout_s=20.0)
    guard = _runtime_namespace()
    guard.update(_time=clock, bus=runtime["bus"], monitor=monitor)
    hooks = []
    if callback:
        from tests.test_run_runtime_fault_sweep_script import _load_runtime_functions
        cpu.AddHookAtInterruptBegin = hooks.append
        irq = _load_runtime_functions(
            "_dispatch_interrupt_begin", "_ensure_interrupt_begin_hook",
            globals_dict={"_active_interrupt_begin_observer": [None], "_interrupt_begin_hook_cpus": []},
        )
        guard.update(irq)
    runtime["_run_for_with_watchdog"] = guard["_run_for_with_watchdog"]
    # Replace only the scheduler; the watchdog, run loop, evidence collector,
    # evaluator and classifier all execute their production implementations.
    with monkeypatch.context() as patch:
        patch.setattr(threading, "Event", Event)
        patch.setattr(threading, "Thread", Thread)
        if direct:
            error = guard["_run_for_with_watchdog"](cpu, "0.1", 10.0)
            status = guard["_runfor_error_status"](error)
        else:
            status = runtime["run_until_done"](
                cpu, time_slice="0.02",
                max_iters=1 if settle == "post_budget_vtor" else 4,
                wall_timeout=10.0, stop_on_fault=False,
                vtor_settle_iters=1 if settle in ("post_vtor_settle", "post_budget_vtor") else 0,
                wall_timeout_clamp_runfor=settle != "post_budget_vtor",
            )
    outcome, slot, signals = runtime["evaluate_boot_outcome"](
        state["vtor"], state["regs"][15], fault_injected=True, p2_status=status,
    )
    fault_class = runtime["classify_fault_result"](outcome, slot, signals)
    return status, outcome, fault_class, signals


def test_sampled_fetch_watchdog_checks_without_a_polling_delay(monkeypatch):
    waits = []
    status, outcome, fault_class, signals = _run_mid_slice_stop(
        monkeypatch, pc=0xFFFFFFFF, cpu_model="cortex-m0+", waits=waits)
    assert status["reason"] == "unmapped_fetch"
    assert waits and set(waits) == {0.0}


@pytest.mark.parametrize("callback", [False, True])
@pytest.mark.parametrize(
    ("cpu_model", "pc"),
    [
        ("cortex-m0+", 0xFFFFFFFF),  # nxboot's stack-local return word
        ("cortex-m4", 0xFFFFFFFF),  # missing otadata_valid push
        ("cortex-m4", 0xFFFFFB48),  # missing pop falls into a literal branch
    ],
)
def test_mid_slice_terminal_cpu_keeps_progress_evidence_and_live_timeout(
    monkeypatch, cpu_model, pc, callback,
):
    status, outcome, fault_class, signals = _run_mid_slice_stop(
        monkeypatch, pc=pc, cpu_model=cpu_model, callback=callback,
    )
    assert status["reason"] == "unmapped_fetch"
    assert status["emulated_s"] == 0.01
    assert status["executed_instructions"] >= 100
    assert (outcome, fault_class) == ("no_boot", "unrecoverable")
    from tests.test_run_runtime_fault_sweep_script import _load_runtime_functions
    finalizer = _load_runtime_functions("_instruction_skip_execution_outcome")
    assert finalizer["_instruction_skip_execution_outcome"](
        outcome, cpu_model == "cortex-m4", False, status,
    ) == "no_boot"
    evidence = signals["recovery_execution"]["unmapped_fetch"]
    samples = evidence["progress_samples"]
    assert all(sample["pc"] == pc for sample in samples)
    assert evidence["ipsr"] == 0
    if callback:
        assert len(samples) == 1
        assert evidence["source"] == "instruction_fetch_bus_fault"
    else:
        assert samples[1]["instructions"] > samples[0]["instructions"]
        assert evidence["source"] == "stationary_unmapped_fetch"

    live, live_outcome, live_class, live_signals = _run_mid_slice_stop(
        monkeypatch, pc=0x100,
        cpu_model=cpu_model, advancing=True,
    )
    assert live["reason"] == "wall_timeout(10s)"
    assert (live_outcome, live_class) == ("timeout", "incomplete")
    assert not live_signals["recovery_execution"].get("lockup_observed")


@pytest.mark.parametrize("path", ["post_vtor", "post_vtor_settle", "post_budget_vtor", "timed_trigger"])
def test_terminal_cpu_observation_survives_settling_and_timed_trigger(monkeypatch, path):
    status, outcome, fault_class, signals = _run_mid_slice_stop(
        monkeypatch, pc=0xFFFFFB48, cpu_model="cortex-m4",
        settle=path if path != "timed_trigger" else False,
        direct=path == "timed_trigger",
    )
    assert status["reason"] == "unmapped_fetch"
    expected_time, expected_insns = {
        "post_vtor": (0.022, 200), "post_vtor_settle": (0.062, 400),
        "post_budget_vtor": (0.022, 200), "timed_trigger": (0.01, 100),
    }[path]
    assert status["emulated_s"] == expected_time
    assert status["executed_instructions"] > expected_insns
    assert (outcome, fault_class) == ("no_boot", "unrecoverable")
    assert signals["recovery_execution"]["unmapped_fetch"]["progress_samples"]


def test_returning_slice_past_phase_limit_keeps_historical_classification() -> None:
    from tests.test_stimulus_early_stop import _FakeCPU, _make_runtime_env

    namespace = _runtime_namespace()
    clock = namespace["_time"]
    cpu = _FakeCPU()

    def parse(command: str) -> None:
        assert command == 'emulation RunFor "0.02"'
        clock.advance(0.125)
        cpu.ExecutedInstructions += 1

    namespace["monitor"] = SimpleNamespace(Parse=parse, Machine=SimpleNamespace(Pause=lambda: None))
    runtime, _ = _make_runtime_env(
        stimulus_api=None,
        stimulus_early_stop_config={"mode": "off"},
        runfor_handler=namespace["_run_for_with_watchdog"],
        pc_in_slot=None,
    )
    runtime["_time"] = clock
    namespace["bus"] = runtime["bus"]
    status = runtime["run_until_done"](cpu, time_slice="0.02", max_iters=3, wall_timeout=0.02)
    assert status["elapsed_s"] == 0.125
    assert status["reason"] == "wall_timeout(0s)"
    assert not status.get("infrastructure_error")
    outcome = namespace["recovery_failure_outcome"](
        {"stop_reason": status["reason"]}, execution_observed=False
    )
    assert outcome == "timeout"
    assert namespace["classify_fault_result"](outcome, None, {}) == "incomplete"
    source = RUNTIME.read_text(encoding="utf-8")
    run_until = source[
        source.index("def run_until_done(") : source.index(
            "def parse_duration_seconds(", source.index("def run_until_done(")
        )
    ]
    assert "runfor_watchdog_s" in run_until
    assert "remaining_wall_s" not in run_until


def test_all_runtime_runfor_calls_are_guarded_by_the_watchdog() -> None:
    source = RUNTIME.read_text(encoding="utf-8")
    assert source.count("monitor.Parse('emulation RunFor") == 1
    wrapper = source[
        source.index("def _run_for_with_watchdog(") : source.index(
            "def _runfor_error_status(", source.index("def _run_for_with_watchdog(")
        )
    ]
    assert "monitor.Parse('emulation RunFor" in wrapper
    run_until = source[
        source.index("def run_until_done(") : source.index(
            "def parse_duration_seconds(", source.index("def run_until_done(")
        )
    ]
    assert "remaining_wall_s" not in run_until
    assert "runfor_watchdog_timeout_s" in run_until
