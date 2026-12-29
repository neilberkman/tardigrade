from __future__ import annotations

import ast
import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNTIME = SCRIPTS / "run_runtime_fault_sweep.py"
FIXTURE = ROOT / "examples" / "recovery_vector_fault"

# The runtime script puts its own directory on sys.path when it is loaded. A
# function extracted from it runs without that step and still imports the
# script's sibling modules, such as success_checks, when it is called.
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))


def _load_runtime_function(name: str, namespace: dict):
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"))
    node = next(
        item
        for item in tree.body
        if isinstance(item, ast.FunctionDef) and item.name == name
    )
    module = ast.Module(body=[node], type_ignores=[])
    ast.fix_missing_locations(module)
    exec(compile(module, str(RUNTIME), "exec"), namespace)
    return namespace[name]


class _Register:
    def __init__(self, value: int):
        self.RawValue = value


class _CPU:
    def __init__(self):
        self.SP = _Register(0x20002000)
        self.PC = _Register(0x10000041)
        self.IsHalted = True

    def GetRegisterUnsafe(self, number: int):
        assert number == 15
        return self.PC.RawValue


class _RegisterValue:
    @staticmethod
    def Create(value: int, width: int):
        assert width == 32
        return _Register(value)


def test_faulted_zero_vector_replaces_clean_shell_registers_and_halts():
    entry = 0x10000000
    cpu = _CPU()
    bus = SimpleNamespace(
        ReadDoubleWord=lambda address: {
            entry: 0,
            entry + 4: 0,
            0xE000ED08: 0,
        }[address]
    )
    monitor = SimpleNamespace(
        Machine={"sysbus.cpu": cpu},
        Parse=lambda command: None,
    )
    namespace = {
        "as_int": int,
        "bootloader_entry": entry,
        "bus": bus,
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda message: None,
        "monitor": monitor,
        "RegisterValue": _RegisterValue,
        "_recovery_zero_vector_guard": False,
    }

    prime = _load_runtime_function("prime_bootloader_entry", namespace)
    prime()

    assert cpu.SP.RawValue == 0
    assert cpu.PC.RawValue == 0
    assert cpu.IsHalted is True
    assert namespace["_recovery_zero_vector_guard"] is True


def test_recovery_primes_only_after_faulted_flash_overlay():
    source = RUNTIME.read_text(encoding="utf-8")
    tree = ast.parse(source)
    functions = {
        node.name: ast.get_source_segment(source, node)
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }

    restore_contents = functions["_restore_flash_and_boot_contents"]
    restore = functions["restore_flash_and_boot"]
    assert restore_contents.rfind("prime_bootloader_entry()") > restore_contents.find(
        "WriteBytes"
    )
    assert restore.find("_restore_flash_and_boot_contents(saved_flash)") < restore.find(
        "_stimulus_api.after_machine_reset()"
    )
    assert "prime_bootloader_entry()" not in functions["prepare_recovery_shell_state"]
    assert "if _recovery_zero_vector_guard:" in functions["run_until_done"]
    assert "'reason': 'no_boot_zero_vectors'" in functions["run_until_done"]


def test_fixture_programs_reset_vector_as_its_only_tracked_write():
    firmware = (FIXTURE / "firmware.c").read_text(encoding="utf-8")
    profile = (FIXTURE / "profile.yaml").read_text(encoding="utf-8")

    assert "vectors[1] = ((uintptr_t)Brick_Handler) | 1u;" in firmware
    assert "vectors[1] = ((uintptr_t)Reset_Handler) | 1u;" in firmware
    assert firmware.index("NVMC_CONFIG = 1u") < firmware.index(
        "vectors[1] = ((uintptr_t)Reset_Handler) | 1u;"
    )
    assert "sweep_strategy: exhaustive" in profile
    assert "max_writes_cap: 4" in profile
    assert (FIXTURE / "firmware.elf").stat().st_size < 64 * 1024
    assert (FIXTURE / "firmware.bin").stat().st_size < 1024


def _load_runtime_functions(*names: str, namespace: dict):
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"))
    wanted = set(names)
    nodes = [
        item
        for item in tree.body
        if isinstance(item, ast.FunctionDef) and item.name in wanted
    ]
    found = {item.name for item in nodes}
    assert found == wanted, f"missing functions: {sorted(wanted - found)}"
    module = ast.Module(body=nodes, type_ignores=[])
    ast.fix_missing_locations(module)
    exec(compile(module, str(RUNTIME), "exec"), namespace)
    return namespace


def test_erased_reset_and_hardfault_vector_halts_as_lockup():
    entry = 0x10000000
    cpu = _CPU()
    bus = SimpleNamespace(
        ReadDoubleWord=lambda address: {
            entry: 0x20002000,
            entry + 4: 0xFFFFFFFF,
            entry + 12: 0xFFFFFFFF,
            entry + 24: 0xFFFFFFFF,
            0xE000ED08: entry,
        }[address]
    )
    nvic = SimpleNamespace(SetLockupState=lambda value: None)
    monitor = SimpleNamespace(
        Machine={"sysbus.cpu": cpu, "sysbus.nvic": nvic},
        Parse=lambda command: None,
    )
    namespace = {
        "as_int": int,
        "bootloader_entry": entry,
        "bus": bus,
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda message: None,
        "monitor": monitor,
        "RegisterValue": _RegisterValue,
        "_recovery_zero_vector_guard": False,
        "_recovery_erased_vector_lockup": None,
    }

    prime = _load_runtime_function("prime_bootloader_entry", namespace)
    prime()

    assert cpu.PC.RawValue == 0xFFFFFFFF
    assert cpu.IsHalted is True
    assert namespace["_recovery_zero_vector_guard"] is False
    obs = namespace["_recovery_erased_vector_lockup"]
    assert isinstance(obs, dict)
    assert obs["detected"] is True
    assert obs["erased_vector_lockup"] is True
    assert obs["exception"] == 3
    assert obs["vector"] == "0xFFFFFFFF"


def test_erased_reset_with_valid_hardfault_does_not_guard_erased_usagefault():
    entry = 0x10000000
    mem = {
        entry: 0x20002000,
        entry + 4: 0xFFFFFFFF,
        entry + 12: 0x10000041,
        entry + 24: 0xFFFFFFFF,
        0xE000ED08: entry,
    }
    bus = SimpleNamespace(ReadDoubleWord=lambda address: mem[address])

    cpu = _CPU()
    namespace = {
        "as_int": int,
        "bootloader_entry": entry,
        "bus": bus,
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda message: None,
        "monitor": SimpleNamespace(
            Machine={"sysbus.cpu": cpu},
            Parse=lambda command: None,
        ),
        "RegisterValue": _RegisterValue,
        "_recovery_zero_vector_guard": False,
        "_recovery_erased_vector_lockup": None,
    }
    _load_runtime_function("prime_bootloader_entry", namespace)()
    assert cpu.IsHalted is False
    assert namespace["_recovery_erased_vector_lockup"] is None


def test_runtime_erased_vector_and_real_lockup_classify_identically():
    from tests.test_run_runtime_fault_sweep_script import _FakeClock

    def _run_scenario(mode: str, allow_fault_after_success: bool = False):
        clock = _FakeClock()
        initial_pc = {
            "initial_erased_vector": 0xFFFFFFFE,
            "initial_lockup": 0xEFFFFFFE,
            "initial_unmapped": 0xDEADBEEE,
            "initial_register_peripheral": 0x40001000,
        }.get(mode, 0x10000040)
        state = {
            "pc": initial_pc,
            "vtor": (
                0
                if mode in ("initial_unmapped", "initial_register_peripheral")
                else 0x10000000
            ),
            "ipsr": 0,
            "insns": 10,
            "pending": None,
            "acked": 0,
            "irq_hooks": [],
        }
        vectors = {
            0x10000000: 0x20002000,
            0x10000004: (
                0xFFFFFFFF
                if mode == "exc_return_zero_progress_erased"
                else 0x10000041
            ),
            0x1000000C: (
                0xFFFFFFFF
                if mode in ("erased_hf", "exc_return_zero_progress_erased")
                else 0x10000061
            ),
            0x10000014: 0x10000061,
            0x10000018: 0xFFFFFFFF if mode == "erased_hf" else 0x10000061,
        }

        class FakeNvic:
            def FindPendingInterrupt(self):
                return state["pending"]

            def AcknowledgeIRQ(self):
                state["acked"] += 1
                p = state["pending"]
                state["pending"] = None
                return p

            def SetLockupState(self, value):
                pass

        class FakeCpu:
            IsHalted = False
            IsLockedUp = False
            Model = "cortex-m0+"

            @property
            def ExecutedInstructions(self):
                return state["insns"]

            @property
            def PC(self):
                return state["pc"]

            @property
            def XProgramStatusRegister(self):
                return state["ipsr"]

            def GetRegisterUnsafe(self, idx):
                assert idx == 15
                return state["pc"]

            def AddHookAtInterruptBegin(self, cb):
                state["irq_hooks"].append(cb)

        cpu = FakeCpu()
        if mode == "initial_lockup":
            cpu.IsLockedUp = True
        nvic = FakeNvic()

        class FakeBus:
            def ReadDoubleWord(self, addr):
                if addr == 0xE000ED08:
                    return state["vtor"]
                if addr in (0xE000ED28, 0xE000ED2C):
                    return 0
                return vectors.get(int(addr), 0)

            def WhatPeripheralIsAt(self, addr):
                if 0x10000000 <= int(addr) < 0x10001000:
                    type_name = "Antmicro.Renode.Peripherals.Memory.MappedMemory"
                elif mode == "initial_register_peripheral" and int(addr) == 0x40001000:
                    type_name = "Antmicro.Renode.Peripherals.UART.NS16550"
                else:
                    return None
                runtime_type = SimpleNamespace(
                    FullName=type_name,
                    GetInterfaces=lambda: [],
                )
                return SimpleNamespace(GetType=lambda: runtime_type)

        def parse_cmd(cmd: str):
            if not cmd.startswith("emulation RunFor"):
                return
            if mode == "slow_success":
                clock.advance(0.125)
            elif mode == "erased_hf":
                state["insns"] += 5
                state["pending"] = 3
                for cb in list(state["irq_hooks"]):
                    cb(5)
            elif mode == "real_lockup":
                state["insns"] += 5
                state["pc"] = 0xEFFFFFFE
                state["ipsr"] = 3
                cpu.IsLockedUp = True
            elif mode in ("exc_return_zero_progress", "exc_return_zero_progress_erased"):
                state["pc"] = 0xFFFFFFFE
                state["ipsr"] = 3

        machine = {"sysbus.cpu": cpu, "sysbus.nvic": nvic}
        ns = {
            "_time": clock,
            "as_int": int,
            "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
            "log": lambda msg: None,
            "bus": FakeBus(),
            "monitor": SimpleNamespace(Machine=machine, Parse=parse_cmd),
            "slot_ranges": {"exec": (0x10000000, 0x10001000)},
            "sram_start": 0x20000000,
            "sram_end": 0x20002000,
            "sticky_vtor": {"captured": False, "value": 0, "slot": None},
            "sticky_pc": {"captured": False, "value": 0, "slot": None},
            "success_vtor_slot": "exec",
            "success_pc_slot": "",
            "success_vector_offset": 0,
            "success_image_hash": False,
            "success_image_hash_slot": "",
            "success_marker_addr": 0,
            "success_marker_value": 0,
            "success_otadata_expect": {},
            "success_otadata_expect_scope": "always",
            "success_allow_fault_after_success": allow_fault_after_success,
            "success_terminal_after_reset": False,
            "security_anti_rollback": False,
            "max_reset_vector_offset": None,
            "allowed_image_hashes": [],
            "expected_exec_sha256": "",
            "image_exec_sha256": "",
            "image_staging_sha256": "",
            "expect_control_outcome": "success",
            "phase1_time_slice": "0.02",
            "runfor_watchdog_timeout_s": 0.5,
            "max_step_limit": 100000,
            "progress_stall_timeout_s": 0.04,
            "no_boot_zero_write_slices": 10,
            "no_boot_min_emulated_s": 0.1,
            "calibration_mode": False,
            "_calibration_stop_state": {},
            "calibration_stop_address": 0,
            "_recovery_zero_vector_guard": False,
            "_recovery_erased_vector_lockup": (
                {
                    "detected": True,
                    "erased_vector_lockup": True,
                    "architectural_lockup": False,
                    "exception": 3,
                    "vector": "0xFFFFFFFF",
                    "vtor": "0x10000000",
                    "pc": "0xFFFFFFFF",
                    "ipsr": 3,
                    "instructions": 0,
                    "source": "prime_bootloader_entry",
                }
                if mode == "boot_erased_reset"
                else None
            ),
            "get_total_writes": lambda: 0,
            "get_total_erases": lambda: 0,
            "capture_console_state": lambda include_recent=False: {},
            "check_console_fatal": lambda: None,
            "fault_requires_immediate_stop": lambda: False,
            "was_otp_fault_injected": lambda: False,
            "capture_sticky_pc": lambda pc: None,
            "_calibration_success_stop_observation": lambda *a, **kw: None,
            "_reset_gated_success_stop_observation": lambda *a, **kw: None,
            "collect_otadata_signals": lambda: {},
            "evaluate_structured_success_checks": lambda: {"requested": False, "all_ok": True},
            "capture_boot_registers": lambda: None,
            "boot_outcome_after_stop": lambda outcome, stop_reason: outcome,
        }
        runtime_functions = [
            "run_until_done",
            "collect_recovery_execution_evidence",
            "recovery_failure_outcome",
            "evaluate_boot_outcome",
            "classify_fault_result",
        ]
        runtime_source = RUNTIME.read_text(encoding="utf-8")
        if "def _run_for_with_watchdog(" in runtime_source:
            runtime_functions[:0] = [
                "_runfor_fetch_preflight",
                "_run_for_with_watchdog",
            ]
        _load_runtime_functions(*runtime_functions, namespace=ns)
        status = ns["run_until_done"](
            cpu,
            time_slice="0.02",
            max_iters=5,
            wall_timeout=0.02 if mode == "slow_success" else 120,
        )
        outcome, _slot, signals = ns["evaluate_boot_outcome"](
            state["vtor"], state["pc"], fault_injected=True, p2_status=status
        )
        fault_class = ns["classify_fault_result"](outcome, _slot, signals)
        return status, outcome, fault_class, signals, state, cpu

    st_real, out_real, class_real, sig_real, _, cpu_real = _run_scenario("real_lockup")
    assert st_real["reason"] == "cpu_lockup"
    assert out_real == "hard_fault"
    assert class_real == "unrecoverable"
    assert sig_real["recovery_execution"]["lockup_observed"] is True
    assert sig_real["recovery_execution"].get("erased_vector_lockup") is None
    assert cpu_real.IsHalted is True

    st_slow, out_slow, class_slow, _, _, _ = _run_scenario("slow_success")
    assert st_slow["elapsed_s"] == 0.25  # The returning slice and VTOR settling.
    assert st_slow["reason"] == "vtor_captured"
    assert out_slow == "success"
    assert class_slow == "recoverable"

    st_hf, out_hf, class_hf, sig_hf, state_hf, cpu_hf = _run_scenario(
        "erased_hf", allow_fault_after_success=True
    )
    assert st_hf["reason"] == "lockup_erased_vector"
    assert out_hf == out_real == "hard_fault"
    assert class_hf == class_real == "unrecoverable"
    assert sig_hf["recovery_execution"]["lockup_observed"] is True
    assert sig_hf["recovery_execution"]["erased_vector_lockup"] is True
    assert state_hf["acked"] == 1
    assert cpu_hf.IsHalted is True

    st_boot, out_boot, class_boot, sig_boot, _, cpu_boot = _run_scenario(
        "boot_erased_reset"
    )
    assert st_boot["reason"] == "lockup_erased_vector"
    assert st_boot["iters"] == 0
    assert out_boot == out_real == "hard_fault"
    assert class_boot == class_real == "unrecoverable"
    assert sig_boot["recovery_execution"]["lockup_observed"] is True
    assert sig_boot["recovery_execution"]["erased_vector_lockup"] is True
    assert cpu_boot.IsHalted is True

    # Item 144 Acceptance Test 3: PC >= 0xFFFFFFF0 with zero instructions while
    # reset and HardFault vectors are valid non-erased addresses must classify
    # as cpu_lockup, NOT lockup_erased_vector.
    st_loop, out_loop, class_loop, sig_loop, _, _ = _run_scenario(
        "exc_return_zero_progress"
    )
    assert st_loop["reason"] == "cpu_lockup"
    assert out_loop == out_real == "hard_fault"
    assert class_loop == class_real == "unrecoverable"
    assert sig_loop["recovery_execution"]["lockup_observed"] is True
    assert sig_loop["recovery_execution"]["lockup_kind"] == "cpu_lockup"
    assert sig_loop["recovery_execution"].get("erased_vector_lockup") is None

    # Paired positive: when VTOR reset/HardFault vectors ARE erased (0xFFFFFFFF),
    # PC >= 0xFFFFFFF0 with zero instructions classifies as lockup_erased_vector.
    st_loop_erased, out_le, class_le, sig_le, _, _ = _run_scenario(
        "exc_return_zero_progress_erased"
    )
    assert st_loop_erased["reason"] == "lockup_erased_vector"
    assert out_le == "hard_fault"
    assert class_le == "unrecoverable"
    assert sig_le["recovery_execution"]["lockup_observed"] is True
    assert sig_le["recovery_execution"]["lockup_kind"] == "lockup_erased_vector"
    assert sig_le["recovery_execution"]["erased_vector_lockup"] is True

    status, outcome, fault_class, signals, _, _ = _run_scenario("initial_erased_vector")
    assert status["reason"] == "unmapped_fetch"
    assert outcome == "no_boot"
    assert fault_class == "unrecoverable"
    assert signals["recovery_execution"]["unmapped_fetch_observed"] is True

    status, outcome, fault_class, signals, _, _ = _run_scenario("initial_lockup")
    assert status["reason"] == "cpu_lockup"
    assert outcome == "hard_fault"
    assert fault_class == "unrecoverable"
    assert signals["recovery_execution"]["lockup_observed"] is True

    for mode in ("initial_unmapped", "initial_register_peripheral"):
        status, outcome, fault_class, _, _, _ = _run_scenario(mode)
        if mode == "initial_unmapped":
            assert status["reason"] == "unmapped_fetch"
        else:
            assert status["reason"].startswith("no_boot_stall")
        assert outcome == "no_boot"
        assert fault_class == "unrecoverable"


def test_erased_vector_fixture_loads_and_targets_erased_reset_and_hardfault():
    from profile_loader import load_profile

    profile = load_profile(FIXTURE / "profile_erased_vector.yaml", strict=True)
    assert profile.name == "recovery_vector_fault_erased_vector"
    src = (FIXTURE / "erased_vector.c").read_text(encoding="utf-8")
    assert "NVMC_ERASEPAGE" in src
    assert "vectors[3] == 0xFFFFFFFFu" in src
    assert 'udf #0' in src
    assert (FIXTURE / "erased_vector.elf").stat().st_size < 64 * 1024
    assert (FIXTURE / "erased_vector.bin").stat().st_size < 8192


def test_unmapped_fetch_abort_classifies_as_no_boot_not_infra_error():
    """Item 144 Acceptance Test 1: unmapped instruction fetch at 0x60000001 classifies as
    no_boot / unmapped_fetch (a firmware finding), never infra_error."""
    import time as _time

    state = {"pc": 0x60000001, "vtor": 0x10000000, "insns": 4, "ipsr": 0}
    vectors = {
        0x10000000: 0x20002000,
        0x10000004: 0x60000001,
        0x1000000C: 0x10000061,
    }

    class _FakeEvent:
        def __init__(self):
            self.handlers = []

        def __iadd__(self, cb):
            self.handlers.append(cb)
            return self

        def __isub__(self, cb):
            if cb in self.handlers:
                self.handlers.remove(cb)
            return self

        def fire(self, mach, cur_state):
            for cb in list(self.handlers):
                cb(mach, SimpleNamespace(CurrentState=cur_state))

    class _AbortingMachine(dict):
        def __init__(self, entries):
            super().__init__(entries)
            self.StateChanged = _FakeEvent()
            self.IsAborted = False

        def Pause(self):
            pass

    class _Cpu:
        IsHalted = False
        IsLockedUp = False
        Model = "cortex-m4"

        @property
        def ExecutedInstructions(self):
            return state["insns"]

        @property
        def PC(self):
            return state["pc"]

        @property
        def XProgramStatusRegister(self):
            return state["ipsr"]

        def GetRegisterUnsafe(self, idx):
            assert idx == 15
            return state["pc"]

    cpu = _Cpu()
    machine = _AbortingMachine({"sysbus.cpu": cpu})
    bus = SimpleNamespace(
        ReadDoubleWord=lambda addr: (
            state["vtor"]
            if addr == 0xE000ED08
            else (0 if addr in (0xE000ED28, 0xE000ED2C) else vectors.get(int(addr), 0))
        ),
        WhatPeripheralIsAt=lambda addr: None,
    )

    def parse_abort(cmd: str):
        assert cmd.startswith("emulation RunFor")
        machine.IsAborted = True
        machine.StateChanged.fire(machine, "Aborted")

    ns = {
        "_time": _time,
        "as_int": int,
        "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
        "log": lambda _m: None,
        "bus": bus,
        "monitor": SimpleNamespace(Machine=machine, Parse=parse_abort),
        "slot_ranges": {"exec": (0x10000000, 0x10001000)},
        "sram_start": 0x20000000,
        "sram_end": 0x20002000,
        "sticky_vtor": {"captured": False, "value": 0, "slot": None},
        "sticky_pc": {"captured": False, "value": 0, "slot": None},
        "success_vtor_slot": "exec",
        "success_pc_slot": "",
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
        "phase1_time_slice": "0.02",
        "runfor_watchdog_timeout_s": 0.5,
        "max_step_limit": 100000,
        "progress_stall_timeout_s": 0.04,
        "no_boot_zero_write_slices": 10,
        "no_boot_min_emulated_s": 0.1,
        "calibration_mode": False,
        "_calibration_stop_state": {},
        "calibration_stop_address": 0,
        "_recovery_zero_vector_guard": False,
        "_recovery_erased_vector_lockup": None,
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
        "boot_outcome_after_stop": lambda outcome, _r: outcome,
    }
    _load_runtime_functions(
        "_runfor_fetch_preflight",
        "_run_for_with_watchdog",
        "run_until_done",
        "collect_recovery_execution_evidence",
        "recovery_failure_outcome",
        "evaluate_boot_outcome",
        "classify_fault_result",
        namespace=ns,
    )
    status = ns["run_until_done"](cpu, time_slice="0.02", max_iters=3)
    assert status["reason"] == "unmapped_fetch"
    assert not status.get("infrastructure_error")
    assert status["unmapped_fetch"]["pc"] == "0x60000000"
    assert status["unmapped_fetch"]["reset_vector"] == "0x60000001"
    outcome, _slot, signals = ns["evaluate_boot_outcome"](
        state["vtor"], state["pc"], fault_injected=True, p2_status=status
    )
    fault_class = ns["classify_fault_result"](outcome, _slot, signals)
    assert outcome == "no_boot"
    assert fault_class == "unrecoverable"
    assert signals["recovery_execution"]["unmapped_fetch_observed"] is True
    assert signals["recovery_execution"]["infrastructure_error"] is False


def test_cortex_m_always_on_lockup_detector_works_with_custom_nvic_name_and_fhes_off():
    """Item 144 Acceptance Test 2: Cortex-M erased-vector & double-fault lockup detection
    works without any consumer lockup peripheral, even when fault_handler_early_stop is off
    and NVIC is registered under a non-default sysbus name."""
    import time as _time

    state = {"pc": 0x10000040, "vtor": 0x10000000, "insns": 10, "ipsr": 3, "pending": 3, "irq_hooks": []}

    class _CustomNvic:
        def GetType(self):
            return SimpleNamespace(Name="NVIC")

        def FindPendingInterrupt(self):
            return state["pending"]

        def AcknowledgeIRQ(self):
            p = state["pending"]
            state["pending"] = None
            return p

    class _Cpu:
        IsHalted = False
        IsLockedUp = False
        Model = "cortex-m4"

        @property
        def ExecutedInstructions(self):
            return state["insns"]

        @property
        def PC(self):
            return state["pc"]

        @property
        def XProgramStatusRegister(self):
            return state["ipsr"]

        def GetRegisterUnsafe(self, idx):
            assert idx == 15
            return state["pc"]

        def AddHookAtInterruptBegin(self, cb):
            state["irq_hooks"].append(cb)

    cpu = _Cpu()
    custom_nvic = _CustomNvic()

    class _Machine(dict):
        def GetRegisteredPeripherals(self):
            return [cpu, custom_nvic]

        def Pause(self):
            pass

    # Test 1: double-fault lockup escalation (IPSR == 3, pending == 3) with valid vectors & fhes=off!
    vectors = {0x10000000: 0x20002000, 0x10000004: 0x10000041, 0x1000000C: 0x10000061}
    bus = SimpleNamespace(
        ReadDoubleWord=lambda addr: (
            state["vtor"]
            if addr == 0xE000ED08
            else (0 if addr in (0xE000ED28, 0xE000ED2C) else vectors.get(int(addr), 0))
        ),
        WhatPeripheralIsAt=lambda _addr: SimpleNamespace(
            GetType=lambda: SimpleNamespace(FullName="Antmicro.Renode.Peripherals.Memory.MappedMemory")
        ),
    )

    def parse_double_fault(_cmd: str):
        state["insns"] += 2
        for cb in list(state["irq_hooks"]):
            cb(5)

    ns = {
        "_time": _time,
        "as_int": int,
        "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
        "log": lambda _m: None,
        "bus": bus,
        "monitor": SimpleNamespace(Machine=_Machine({"sysbus.cpu": cpu}), Parse=parse_double_fault),
        "fault_handler_early_stop_config": {"mode": "off"},
        "slot_ranges": {"exec": (0x10000000, 0x10001000)},
        "sram_start": 0x20000000,
        "sram_end": 0x20002000,
        "sticky_vtor": {"captured": False, "value": 0, "slot": None},
        "sticky_pc": {"captured": False, "value": 0, "slot": None},
        "success_vtor_slot": "exec",
        "success_pc_slot": "",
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
        "phase1_time_slice": "0.02",
        "runfor_watchdog_timeout_s": 0.5,
        "max_step_limit": 100000,
        "progress_stall_timeout_s": 0.04,
        "no_boot_zero_write_slices": 10,
        "no_boot_min_emulated_s": 0.1,
        "calibration_mode": False,
        "_calibration_stop_state": {},
        "calibration_stop_address": 0,
        "_recovery_zero_vector_guard": False,
        "_recovery_erased_vector_lockup": None,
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
        "boot_outcome_after_stop": lambda outcome, _r: outcome,
    }
    _load_runtime_functions(
        "_runfor_fetch_preflight",
        "_run_for_with_watchdog",
        "run_until_done",
        "collect_recovery_execution_evidence",
        "recovery_failure_outcome",
        "evaluate_boot_outcome",
        "classify_fault_result",
        namespace=ns,
    )
    st_df = ns["run_until_done"](cpu, time_slice="0.02", max_iters=3)
    assert st_df["reason"] == "cpu_lockup"
    assert cpu.IsHalted is True

    # Test 2: pre-slice erased vector table (0xFF) halts immediately at iters == 0!
    state["pc"] = 0xFFFFFFFF
    vectors[0x10000004] = 0xFFFFFFFF
    vectors[0x1000000C] = 0xFFFFFFFF
    cpu.IsHalted = False
    st_erased = ns["run_until_done"](cpu, time_slice="0.02", max_iters=3)
    assert st_erased["reason"] == "lockup_erased_vector"
    assert st_erased["iters"] == 0
    assert cpu.IsHalted is True
