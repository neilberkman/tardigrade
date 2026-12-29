# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for recovery boot path parity between computed-source and live cuts."""

from __future__ import annotations

import ast
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_runtime_fault_sweep_loader import with_provisioning

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from recovery_explanation import explain_recovery_failures  # noqa: E402
from recovery_state import (  # noqa: E402
    PersistentState,
    apply_interrupted_operation,
    completed_writes_before_cut,
)
from report_points import annotate_point_ids, point_label  # noqa: E402

SWEEP_PATH = SCRIPTS / "run_runtime_fault_sweep.py"
POWER_RESET_CS_PATH = ROOT / "peripherals" / "PowerResetDomain.cs"


def _load_sweep_defs(names: set[str], namespace: dict) -> None:
    source = SWEEP_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SWEEP_PATH))
    selected = []
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module in ("fault_types", "storage_provisioning"):
            selected.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name in names:
            selected.append(node)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in names:
                    selected.append(node)
                    break
    module = ast.Module(body=with_provisioning(selected), type_ignores=[])
    exec(compile(module, str(SWEEP_PATH), "exec"), namespace)


def test_replayed_cut_arms_the_same_recovery_stops_and_signals(tmp_path):
    import base64
    import json
    from profile_loader import load_profile
    from elf_symbols import symbol_source
    from test_resolve_symbol import _write_minimal_elf32
    from test_run_runtime_fault_sweep_script import _build_instruction_skip_runtime_env, _FakeClock

    profile = load_profile(ROOT / 'examples/volatile_marker_recovery/profile_marker_only.yaml')
    variables = dict(item.split(':', 1) for item in profile.robot_vars(ROOT))
    halt_config = json.loads(base64.b64decode(variables['FAULT_HANDLER_EARLY_STOP_B64']))
    elf = tmp_path / 'boot.elf'
    _write_minimal_elf32(elf, [('Brick_Handler', 0x10000013, 0x12)])
    symbols = symbol_source(elf)
    source_tree = ast.parse(SWEEP_PATH.read_text())
    live_function = next(n for n in source_tree.body if isinstance(n, ast.FunctionDef) and n.name == 'run_execute_fault')
    # Execute the live recovery call site itself, including its keyword values.
    live_call = next(n.value for n in ast.walk(live_function)
                     if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'phase2_status' for t in n.targets)
                     and isinstance(n.value, ast.Call)
                     and any(k.arg == 'reset_already_observed' for k in n.value.keywords))
    observed = []
    for path in ('live', 'replay'):
        clock = _FakeClock()
        hooks = {}
        installed = []
        def runfor(state, duration, _watchdog, _label):
            clock.advance(duration)
            state['insns'] += 1
            if 0x10000012 in hooks:
                hooks[0x10000012](cpu, 0x10000012)
            return None
        ns, cpu, state = _build_instruction_skip_runtime_env(
            read_halfword=lambda addr: 0xE7FE if addr == 0x10000012 else 0xBF00,
            is_mapped=lambda _addr: True, runfor_handler=runfor, clock=clock,
            regs={15: 0x10000012}, cpu_model='cortex-m0',
            slot_ranges={name: (slot.base, slot.base + slot.size) for name, slot in profile.memory.slots.items()},
            success_vtor_slot='', success_marker_addr=profile.success_criteria.marker_address,
            success_marker_value=profile.success_criteria.marker_value)
        def add_hook(address, callback):
            hooks[address] = callback
            installed.append(address)
        cpu.AddHook = add_hook
        cpu.RemoveHook = lambda address, callback: hooks.pop(address, None)
        ns.update(fault_handler_early_stop_config=halt_config,
                  progress_stall_timeout_s=profile.fault_sweep.progress_stall_timeout_s,
                  _elf_symbol_sources={'bootloader': symbols}, _elf_symbol_ranges=None,
                  _symbols_elf_path='', _bootloader_elf_path=str(elf),
                  phase2_wall_timeout_s=120, phase2_time_slice='0.05',
                  _last_recovery_setup_detail={}, fault_at=0, fault_injected=True,
                  eff_criteria={}, cpu_ref=cpu, get_effective_criteria=lambda _fault: {},
                  arm_vtor_watchpoint=lambda: None, disarm_vtor_watchpoint=lambda: None)
        _load_sweep_defs({'_load_elf_symbol_sources', '_resolve_elf_symbol_addresses',
                          '_elf_symbol_context', '_evaluate_trace_replay_recovery'}, ns)
        if path == 'live':
            status = eval(compile(ast.Expression(live_call), str(SWEEP_PATH), 'eval'), ns)
            outcome, slot, signals = ns['evaluate_boot_outcome'](0, 0x10000012,
                fault_injected=True, effective_criteria={}, p2_status=status)
        else:
            signals, result = ns['_evaluate_trace_replay_recovery']('w', True, 'replay',
                False, lambda _start: (None, 0, 0), clock.time(), 0, 0, 0)
            status = result['p2_status']
            outcome = result['boot_outcome']
        observed.append((status['reason'], outcome, signals['execution_observed'],
                         signals['liveness_established'], installed, sorted(hooks)))
    assert observed[0] == observed[1]
    assert observed[0][:4] == ('fault_handler_early_stop(configured_halt_symbol)', 'no_boot', False, False)
    assert observed[0][4:] == ([0x10000012], [])


def test_power_reset_domain_enables_released_cpu_time_handles_on_every_reset_path() -> None:
    cs_text = POWER_RESET_CS_PATH.read_text(encoding="utf-8")
    assert "private void EnableReleasedCpuTimeHandles()" in cs_text
    assert "cpu.TimeHandle.Enabled = true;" in cs_text
    for method_header in (
        "public void PowerRestored()",
        "public void Reset()",
        "private void WarmReset(Source source)",
    ):
        start = cs_text.index(method_header)
        end = cs_text.index("\n        }", start)
        body = cs_text[start:end]
        assert "EnableReleasedCpuTimeHandles();" in body, (
            f"{method_header} must re-enable released CPU time handles"
        )


def test_machine_reset_and_prime_bootloader_entry_reenable_time_handles_after_mid_quantum_halt() -> None:
    time_handle_main = SimpleNamespace(Enabled=False)
    time_handle_aux = SimpleNamespace(Enabled=False)
    time_handle_halted = SimpleNamespace(Enabled=False)

    cpu_main = SimpleNamespace(
        IsHalted=False,
        TimeHandle=time_handle_main,
        PC=0,
        SP=SimpleNamespace(RawValue=0),
        VectorTableOffset=0,
        SetRegisterUnsafe=lambda reg, val: None,
        GetRegisterUnsafe=lambda reg: 0x08000101 if reg == 15 else 0x20001000,
    )
    cpu_aux = SimpleNamespace(
        IsHalted=False,
        TimeHandle=time_handle_aux,
    )
    cpu_halted = SimpleNamespace(
        IsHalted=True,
        TimeHandle=time_handle_halted,
    )

    bus = SimpleNamespace(
        GetCPUs=lambda: [cpu_main, cpu_aux, cpu_halted],
        ReadDoubleWord=lambda addr: 0x20001000 if addr == 0x08000000 else 0x08000101,
    )
    machine = {
        "sysbus.cpu": cpu_main,
        "sysbus.cpu_aux": cpu_aux,
        "sysbus.cpu_halted": cpu_halted,
    }
    monitor = SimpleNamespace(
        Machine=machine,
        Parse=lambda cmd: None,
    )

    ns = {
        "_time": time,
        "os": __import__("os"),
        "monitor": monitor,
        "bus": bus,
        "RegisterValue": SimpleNamespace(Create=lambda val, bits: val),
        "as_int": int,
        "fmt_u32": lambda val: f"0x{int(val) & 0xFFFFFFFF:08X}",
        "log": lambda msg: None,
        "bootloader_entry": 0x08000000,
        "sram_start": 0x20000000,
        "sram_end": 0x20010000,
        "platform_repl": "platforms/cortex_m0_mram.repl",
        "backend": {"kind": "mram", "data": SimpleNamespace(
            Size=4, ReadBytes=lambda offset, count: bytes(count))},
        'hashlib': __import__('hashlib'),
        "power_domain": None,
        "_machine_selector": "0",
        "refresh_runtime_handles": lambda: None,
        "reset_sticky_handoff_state": lambda: None,
        "_set_preserve_counters_across_reset": lambda flag: None,
        "_configure_tracking_start_address": lambda addr=None: None,
        "_configure_python_tracking_gate": lambda force=False, address=None: None,
        "_clear_sticky_observations": lambda: None,
        "_reinstall_pc_handoff_hooks": lambda: None,
        "_reinstall_function_return_probes": lambda: None,
        "_reinstall_rc_injection_hooks": lambda: None,
        "_reinstall_interrupt_timing_hook": lambda: None,
        "_reinstall_calibration_stop_hook": lambda: None,
    }
    _load_sweep_defs(
        {
            "_RESET_DOMAIN_FAMILIES",
            "_enable_released_cpu_time_handles",
            "_detect_reset_family",
            "_after_machine_reset",
            "_machine_reset",
            "prime_bootloader_entry",
            "load_machine_snapshot",
            'save_machine_snapshot', '_provisioning_storage_identity',
            '_snapshot_current_flash', '_mram_uncorrectable_target',
            '_provisioning_snapshot_identities', '_suspend_cpu_interrupt_begin_hooks',
            '_resume_cpu_interrupt_begin_hooks',
        },
        ns,
    )

    assert ns["_detect_reset_family"]("platforms/cortex_m0_mram.repl") == "generic"

    # 1. After _machine_reset(), every unhalted CPU's TimeHandle is re-enabled.
    time_handle_main.Enabled = False
    time_handle_aux.Enabled = False
    time_handle_halted.Enabled = False
    ns["_machine_reset"](apply_tracking_gate=False)
    assert time_handle_main.Enabled is True
    assert time_handle_aux.Enabled is True
    assert time_handle_halted.Enabled is False

    # 2. After prime_bootloader_entry(), a mid-quantum disabled TimeHandle is re-enabled.
    time_handle_main.Enabled = False
    time_handle_aux.Enabled = False
    cpu_main.IsHalted = True
    ns["prime_bootloader_entry"]()
    assert cpu_main.IsHalted is False
    assert time_handle_main.Enabled is True
    assert time_handle_aux.Enabled is True

    # 3. After load_machine_snapshot(), released CPUs have TimeHandle re-enabled.
    time_handle_main.Enabled = False
    time_handle_aux.Enabled = False
    ns['save_machine_snapshot']('/tmp/fake.save')
    ns["load_machine_snapshot"]("/tmp/fake.save")
    assert time_handle_main.Enabled is True
    assert time_handle_aux.Enabled is True


def test_setup_script_runs_on_recovery_with_boot_role_after_snapshot_and_marks_restore(
    tmp_path: Path,
) -> None:
    pre_boot_file = tmp_path / "pre_boot.bin"
    pre_boot_file.write_bytes((0x20000400).to_bytes(4, "little") + (0x12345678).to_bytes(4, "little"))

    events: list[tuple] = []
    monitor_vars: dict[str, str] = {}
    sram_words: dict[int, int] = {}
    mram_storage = bytearray(64)
    uncorrectable_marks: set[int] = set()

    def parse_cmd(cmd: str) -> None:
        cmd_str = cmd.strip()
        if cmd_str.startswith("$") and "=" in cmd_str:
            name, val = cmd_str.split("=", 1)
            monitor_vars[name.strip()] = val.strip()
            return
        if cmd_str.startswith("include @"):
            events.append(
                (
                    "setup_script",
                    dict(ns["get_boot_role"]()),
                    monitor_vars.get("$boot_phase"),
                    monitor_vars.get("$boot_generation"),
                    monitor_vars.get("$boot_source"),
                    monitor_vars.get("$boot_reset_kind"),
                    monitor_vars.get("$boot_cut_index"),
                    bytes(mram_storage[:8]),
                    sorted(uncorrectable_marks),
                )
            )
            return

    class FakeMram:
        Size = 64

        def ReadBytes(self, offset, count):
            return bytes(mram_storage[offset:offset + count])

        def RestoreSnapshotRaw(self, data: bytes) -> None:
            mram_storage[: len(data)] = data
            events.append(("restore_flash", bytes(mram_storage[:8])))

        def WriteBytes(self, offset: int, data: bytes, start: int = 0, count: int | None = None) -> None:
            length = len(data) if count is None else count
            mram_storage[offset : offset + length] = data[start : start + length]
            events.append(("restore_flash", bytes(mram_storage[:8])))

    def write_dword(addr: int, val: int) -> None:
        sram_words[int(addr)] = int(val)
        events.append(("pre_boot_write", int(addr), int(val)))

    ns = {
        "_time": time,
        "json": __import__("json"),
        "struct": __import__("struct"),
        "integer_types": (int,),
        "_json_safe": lambda v: v,
        "_json_dump_text": lambda v: __import__("json").dumps(v, sort_keys=True),
        "fmt_u32": lambda val: f"0x{int(val) & 0xFFFFFFFF:08X}",
        "as_int": int,
        "log": lambda msg: None,
        "monitor": SimpleNamespace(Parse=parse_cmd),
        "bus": SimpleNamespace(
            WriteDoubleWord=write_dword,
            ReadDoubleWord=lambda addr: sram_words.get(int(addr), 0),
            ReadBytes=lambda addr, count: bytes(
                (sram_words.get(int(addr) + offset // 4 * 4, 0) >> (8 * (offset % 4))) & 0xff
                for offset in range(count)),
        ),
        "backend": {"kind": "mram", "data": FakeMram()},
        "boundary_phase": "",
        "pre_boot_bin": str(pre_boot_file),
        "setup_script": "examples/recovery_boot_path_parity/setup.resc",
        "update_sequence_enabled": False,
        "enable_machine_snapshots": False,
        "reset_mode": "warm",
        "bootloader_elf": "firmware.elf",
        "_cached_recovery_snapshot_path": None,
        "_last_recovery_setup_detail": None,
        "apply_boundary_setup_environment": lambda: None,
        "_capture_recovery_marker_precondition": lambda: events.append(("capture_precondition",)),
        "_machine_reset": lambda apply_tracking_gate=True: events.append(("machine_reset",)),
        "_clear_volatile_memory": lambda: (sram_words.clear(), events.append(("clear_volatile",))),
        "_verify_recovery_marker_cleared": lambda: events.append(("verify_marker_cleared",)),
        "_bus_load_elf": lambda path: events.append(("load_elf", path)),
        "restore_hw_init": lambda: events.append(("restore_hw_init",)),
        "_clear_mram_uncorrectable_words": lambda: (
            uncorrectable_marks.clear(),
            events.append(("clear_uncorrectable",)),
        ),
        "_restore_mram_uncorrectable_offsets": lambda offsets: (
            uncorrectable_marks.update(int(o) for o in offsets),
            events.append(("restore_uncorrectable", sorted(uncorrectable_marks))),
        ),
        "prime_bootloader_entry": lambda: events.append(("prime_bootloader_entry",)),
    }
    _load_sweep_defs(
        {
            "_FAULT_CODE_TO_NAME",
            "_base_fault_type_code",
            "_set_monitor_hook_var",
            "_build_boot_role_cut",
            "_copy_boot_role",
            "get_boot_role",
            "_sync_boot_role_globals",
            "_sync_boot_role_reset_kind",
            "_set_boot_role",
            "_export_boot_role_to_monitor",
            "apply_pre_boot_state",
            "prepare_recovery_shell_state",
            "_restore_flash_and_boot_contents",
            "restore_flash_and_boot",
        },
        ns,
    )

    # First-operation boot: setup_script runs with first_operation role, then pre_boot_state, then prime_bootloader_entry.
    ns["apply_pre_boot_state"]()
    setup_events = [e for e in events if e[0] == "setup_script"]
    assert len(setup_events) == 1
    first_role = setup_events[0][1]
    assert first_role["phase"] == "first_operation"
    assert first_role["generation"] == 0
    assert first_role["source"] == "live_injection"
    assert first_role["is_computed_source"] is False
    assert first_role["is_live_injection"] is True
    assert first_role["preceding_cut"] is None
    assert first_role["preceding_cuts"] == []
    assert first_role["reset_kind"] == "power_on"
    assert [e[0] for e in events] == [
        "setup_script",
        "pre_boot_write",
        "prime_bootloader_entry",
    ]

    # Recovery boot: reset -> clear volatile -> restore flash & uncorrectable marks -> setup_script -> prime_bootloader_entry.
    events.clear()
    cut_record = {
        "cut": 1,
        "operation": "write",
        "operation_index": 3,
        "fault_type": "w",
        "address": "0x00004010",
    }
    ns["_set_boot_role"](
        phase="recovery",
        generation=1,
        source="computed_source",
        preceding_cut=cut_record,
        preceding_cuts=[cut_record],
        reset_kind="power_loss",
        cycle=0,
    )
    ns["_pending_recovery_uncorrectable_offsets"] = [16]
    faulted_image = b"\xAA\xBB\xCC\xDD\x11\x22\x33\x44" + bytes(56)
    ns["restore_flash_and_boot"](faulted_image)

    event_names = [e[0] for e in events]
    assert event_names == [
        "capture_precondition",
        "machine_reset",
        "clear_volatile",
        "verify_marker_cleared",
        "load_elf",
        "restore_hw_init",
        "restore_flash",
        "clear_uncorrectable",
        "restore_uncorrectable",
        "setup_script",
        "prime_bootloader_entry",
    ]
    assert "pre_boot_write" not in event_names
    rec_setup = next(e for e in events if e[0] == "setup_script")
    rec_role = rec_setup[1]
    assert rec_role["phase"] == "recovery"
    assert rec_role["generation"] == 1
    assert rec_role["source"] == "computed_source"
    assert rec_role["is_computed_source"] is True
    assert rec_role["is_live_injection"] is False
    assert rec_role["reset_kind"] == "power_loss"
    assert rec_role["preceding_cut"]["operation"] == "write"
    assert rec_role["preceding_cut"]["operation_index"] == 3
    assert rec_role["preceding_cut"]["fault_type"] == "power_loss"
    assert rec_role["preceding_cut"]["address"] == "0x00004010"
    assert rec_setup[2] == '"recovery"'
    assert rec_setup[3] == "1"
    assert rec_setup[4] == '"computed_source"'
    assert rec_setup[5] == '"power_loss"'
    assert rec_setup[6] == "3"
    # Persistent bytes and uncorrectable marks were already restored before setup_script ran!
    assert rec_setup[7] == b"\xAA\xBB\xCC\xDD\x11\x22\x33\x44"
    assert rec_setup[8] == [16]


@pytest.mark.parametrize("cached", [False, True])
@pytest.mark.parametrize("drop_restore", [False, True])
def test_recovery_restores_separate_otp_before_setup_after_reset_or_shell_reload(cached, drop_restore):
    otp_bytes = bytearray([0xA5])
    flash_bytes = bytearray(16)
    observed = []
    otp = SimpleNamespace(
        TestSnapshot=lambda: bytes(otp_bytes),
        TestRestore=lambda image: otp_bytes.__setitem__(slice(None), image),
    )
    flash = SimpleNamespace(
        WriteBytes=lambda offset, image: None if drop_restore else flash_bytes.__setitem__(slice(offset, offset + len(image)), image),
        ReadBytes=lambda offset, count: flash_bytes[offset:offset + count],
    )
    def reset_storage(*args, **kwargs):
        otp_bytes[:] = b'\x00'
        flash_bytes[:] = bytes(len(flash_bytes))
    ns = {
        "_time": time,
        "backend": {"kind": "fast", "data": SimpleNamespace(Flash=flash), "otp": otp},
        "enable_machine_snapshots": cached, "_cached_recovery_snapshot_path": "shell",
        "reset_mode": "warm", "bootloader_elf": "boot.elf", "setup_script": "setup.resc",
        "_capture_recovery_marker_precondition": lambda: None,
        "_verify_recovery_marker_cleared": lambda: None,
        "_machine_reset": reset_storage, "load_machine_snapshot": reset_storage,
        "_clear_volatile_memory": lambda: None,
        "_bus_load_elf": lambda path: None, "restore_hw_init": lambda: None,
        "monitor": SimpleNamespace(Parse=lambda command: observed.append(bytes(otp_bytes))
                                   if command.startswith("include @") else None),
        "prime_bootloader_entry": lambda: observed.append(bytes(otp_bytes)),
    }
    _load_sweep_defs({"prepare_recovery_shell_state", "_restore_flash_and_boot_contents", "restore_flash_and_boot"}, ns)
    for value in (0xA5, 0x5A):
        otp_bytes[:] = bytes([value])
        image = bytes(range(16))
        if drop_restore:
            with pytest.raises(RuntimeError) as error:
                ns["restore_flash_and_boot"](image)
            assert error.value.fatal_provisioning is True
            assert observed == []
        else:
            ns["restore_flash_and_boot"](image)
            assert observed[-2:] == [bytes([value]), bytes([value])]
            assert flash_bytes == image


def test_robot_recovery_probe_restores_and_verifies_bytes_before_guest_execution(monkeypatch):
    import runpy
    import struct

    monkeypatch.setitem(sys.modules, 'System', SimpleNamespace(
        Byte=int, Array=SimpleNamespace(CreateInstance=lambda element, count: bytearray(count))))

    class BootReached(Exception):
        pass

    storage = bytearray(range(256)) * 16

    class Flash:
        def ReadBytes(self, offset, count):
            return bytes(storage[offset:offset + count])

        def WriteBytes(self, offset, image):
            assert not model.FaultFired
            storage[offset:offset + len(image)] = image

    model = SimpleNamespace(Flash=Flash(), FlashSize=len(storage), FaultFired=True)
    frozen = model.Flash.ReadBytes(0, len(storage))
    model.FaultFlashSnapshot = frozen
    storage[-1] ^= 0xff
    boot_memory = {}

    class Bus:
        def ReadBytes(self, address, count):
            return bytes(boot_memory.get(address + offset, 0) for offset in range(count))

        def ReadDoubleWord(self, address):
            return struct.unpack('<I', self.ReadBytes(address, 4))[0]

        def WriteDoubleWord(self, address, value):
            boot_memory.update(enumerate(struct.pack('<I', value), address))

        def WriteWord(self, address, value):
            boot_memory.update(enumerate(struct.pack('<H', value), address))

    class Machine(dict):
        SystemBus = Bus()

    cpu = SimpleNamespace(IsHalted=False, SP=SimpleNamespace(RawValue=0),
                          PC=SimpleNamespace(RawValue=0))

    def parse(command):
        if command.startswith('emulation RunFor'):
            assert storage == frozen
            raise BootReached
        if command == 'machine Reset':
            storage[:] = bytes(len(storage))
        words = command.split()
        if len(words) == 3 and words[1] in ('SP', 'PC'):
            setattr(cpu, words[1], SimpleNamespace(RawValue=int(words[2], 0)))

    monitor = SimpleNamespace(Machine=Machine({'sysbus.cpu': cpu}), Parse=parse)
    probe = runpy.run_path(str(ROOT / 'tests/fixtures/power_cut_capture/recovery.py'),
                           init_globals={'monitor': monitor})
    with pytest.raises(BootReached):
        probe['restore_and_read_cut'](str(ROOT), model, 'flash', 0x10000000, frozen)


def test_computed_source_and_live_recovery_boots_share_identical_hook_sequence_and_boot_role() -> None:
    def run_recovery_path(mode: str) -> tuple[list[tuple[str, dict]], dict]:
        trace: list[tuple[str, dict]] = []
        mram_bytes = bytearray(64)
        marks: set[int] = set()
        time_handle = SimpleNamespace(Enabled=False)
        cpu = SimpleNamespace(
            IsHalted=False,
            TimeHandle=time_handle,
            PC=0x10000000,
            SP=SimpleNamespace(RawValue=0x20001000),
            VectorTableOffset=0x10000000,
            SetRegisterUnsafe=lambda reg, val: None,
            GetRegisterUnsafe=lambda reg: 0x10000021 if reg == 15 else 0x20001000,
        )

        class FakeMram:
            Size = 64
            ProgramUnitSize = 8
            WordSize = 8
            EraseFill = 0x00
            TotalWordWrites = 1
            TotalPageErases = 0
            FaultEverFired = True
            EraseFaultFired = False
            LastFaultInjected = True
            FaultEvidenceExact = True
            LastFaultWriteIndex = 1
            LastFaultProgramAddress = 0x10000008
            LastFaultOffset = 8
            LastFaultProgramWidth = 8
            LastFaultIntendedBytes = "1122334455667788"
            LastFaultPreProgramBytes = "0000000000000000"
            LastFaultPostFaultBytes = "1122334400000000"
            FaultMemorySnapshot = bytes(
                b"\x00" * 8 + b"\x11\x22\x33\x44\x00\x00\x00\x00" + b"\x00" * 48
            )
            ProgramTraceCount = 1
            EraseTraceCount = 0
            EraseTraceEnabled = False

            def ProgramTraceClear(self) -> None:
                pass

            def EraseTraceClear(self) -> None:
                pass

            def ProgramTraceToString(self) -> str:
                return "1:8:8:1122334455667788:0000000000000000:1122334400000000:1:0x10000010"

            def EraseTraceToString(self) -> str:
                return ""

            def RestoreSnapshotRaw(self, data: bytes) -> None:
                mram_bytes[: len(data)] = data
                trace.append(("restore_snapshot", dict(ns["get_boot_role"]())))

            def ReadBytes(self, offset: int, count: int) -> bytes:
                return bytes(mram_bytes[offset : offset + count])

            def WriteBytes(self, offset: int, data: bytes, start: int = 0, count: int | None = None) -> None:
                length = len(data) if count is None else count
                mram_bytes[offset : offset + length] = data[start : start + length]
                trace.append(("restore_snapshot", dict(ns["get_boot_role"]())))

        fake_mram = FakeMram()

        def parse_cmd(cmd: str) -> None:
            cmd_str = cmd.strip()
            if cmd_str.startswith("include @"):
                role = ns["get_boot_role"]()
                if role["phase"] == "recovery":
                    trace.append(("setup_script", dict(role)))

        def collect_semantic_state(context: dict):
            enriched = ns["_enrich_context_with_boot_role"](context)
            role = dict(enriched["boot_role"])
            stage = f"state_probe:{enriched.get('stage')}:cycle={enriched.get('cycle', 0)}"
            trace.append((stage, role))
            return {"stage": enriched.get("stage"), "boot_role": role}

        def run_boot_cycle_hook(cycle_index: int, cycle_records: list):
            role = dict(ns["get_boot_role"]())
            trace.append((f"boot_cycle_hook:cycle={cycle_index}", role))

        def run_until_done(cpu_ref, *, label: str, **kwargs):
            role = dict(ns["get_boot_role"]())
            if role["phase"] == "recovery":
                assert cpu_ref.TimeHandle.Enabled is True
                trace.append((f"run_recovery_cpu:cycle={role['cycle']}", role))
            else:
                # Simulate mid-quantum halt on phase 1 cut
                cpu_ref.TimeHandle.Enabled = False
            return {"reason": "fault_fired" if "_p1" in label else "vtor_captured", "iters": 1, "emulated_s": 0.01}

        ns = {
            "_time": time,
            "os": __import__("os"),
            "json": __import__("json"),
            "struct": __import__("struct"),
            "integer_types": (int,),
            "_json_safe": lambda v: v,
            "_json_dump_text": lambda v: __import__("json").dumps(v, sort_keys=True),
            "fmt_u32": lambda val: f"0x{int(val) & 0xFFFFFFFF:08X}",
            "as_int": int,
            "to_py_bytes": bytes,
            "to_clr_bytes": bytes,
            "log": lambda msg: None,
            "RegisterValue": SimpleNamespace(Create=lambda val, bits: val),
            "monitor": SimpleNamespace(
                Machine={"sysbus.cpu": cpu},
                Parse=parse_cmd,
            ),
            "bus": SimpleNamespace(
                GetCPUs=lambda: [cpu],
                ReadDoubleWord=lambda addr: 0x20001000 if addr == 0x10000000 else 0x10000021,
                WriteDoubleWord=lambda addr, val: None,
            ),
            "backend": {
                "kind": "mram",
                "data": fake_mram,
                "bus_base": 0x10000000,
                "supports_i2c_fault": False,
                "i2c_fault_reason": "",
                "supports_otp_fault": False,
                "otp_fault_reason": "",
                "supports_command_fault": False,
                "command_fault_reason": "",
            },
            "power_domain": None,
            "bootloader_entry": 0x10000000,
            "bootloader_elf": "firmware.elf",
            "sram_start": 0x20000000,
            "sram_end": 0x20010000,
            "slot_exec_base": 0x10000000,
            "slot_exec_size": 0x1000,
            "slot_staging_base": 0x10001000,
            "slot_staging_size": 0x1000,
            "slot_ranges": {"exec": (0x10000000, 0x10001000)},
            "success_marker_addr": 0,
            "boundary_phase": "",
            "pre_boot_bin": "",
            "setup_script": "examples/recovery_boot_path_parity/setup.resc",
            "update_sequence_enabled": False,
            "enable_machine_snapshots": False,
            "reset_mode": "warm",
            "_cached_recovery_snapshot_path": None,
            "_last_recovery_setup_detail": None,
            "_last_phase1_setup_detail": None,
            "_hash_bypass_active": False,
            "boot_cycles": 2,
            "phase2_time_slice": "0.01",
            "phase2_wall_timeout_s": 5.0,
            "max_writes_cap": 100,
            "completed_writes_before_cut": completed_writes_before_cut,
            "tracking_start_address_config": 0,
            "recovery_tracking_start_address": None,
            "phase2_state_search": {"enabled": True, "max_cuts": 1},
            "mram_torn_word": "half",
            "mram_torn_word_choices": [],
            "mram_torn_word_seed": 0,
            "torn_word": "half",
            "torn_word_explicit": False,
            "torn_word_choices": [],
            "torn_word_seed": 0,
            "postmortem_dump_no_boot": False,
            "resume_trace_no_boot": False,
            "metadata_delta_enabled": False,
            "durability_model": "direct",
            "writeback_active": lambda: False,
            "apply_boundary_setup_environment": lambda: None,
            "_capture_recovery_marker_precondition": lambda: None,
            "_machine_reset": lambda apply_tracking_gate=True: (
                ns["_before_machine_reset"](),
                ns["_after_machine_reset"](),
                trace.append(("machine_reset", dict(ns["get_boot_role"]())))
                if ns["get_boot_role"]()["phase"] == "recovery"
                else None,
            ),
            "_clear_volatile_memory": lambda: (
                trace.append(("clear_volatile", dict(ns["get_boot_role"]())))
                if ns["get_boot_role"]()["phase"] == "recovery"
                else None
            ),
            "_verify_recovery_marker_cleared": lambda: None,
            "_bus_load_elf": lambda path: None,
            "restore_hw_init": lambda: None,
            "_clear_mram_uncorrectable_words": lambda: marks.clear(),
            "_restore_mram_uncorrectable_offsets": lambda offsets: (
                marks.update(int(o) for o in offsets),
                trace.append(("restore_uncorrectable", dict(ns["get_boot_role"]())))
                if (offsets and ns["get_boot_role"]()["phase"] == "recovery")
                else None,
            ),
            "_snapshot_mram_fault_uncorrectable_offsets": lambda: [8],
            "_snapshot_mram_fault_uncorrectable_addresses": lambda: ["0x10000008"],
            "_snapshot_mram_uncorrectable_offsets": lambda: sorted(marks),
            "_snapshot_mram_uncorrectable_addresses": lambda: [
                f"0x{0x10000000 + o:08X}" for o in sorted(marks)
            ],
            "_clear_mram_uncorrectable_read_log": lambda: None,
            "_mram_uncorrectable_target": lambda: fake_mram,
            "_attach_uncorrectable_read_signals": lambda *a, **k: None,
            "restore_phase1_baseline": lambda: (
                ns["_reset_trial_boot_history"]("power_on"),
                ns["_before_machine_reset"](),
                ns["_after_machine_reset"](),
                ns["_set_boot_role"](
                    phase="first_operation",
                    generation=0,
                    source="live_injection",
                    preceding_cut=None,
                    preceding_cuts=(),
                    reset_kind="power_on",
                    cycle=0,
                ),
            ),
            "capture_metadata_delta_snapshot": lambda: None,
            "annotate_result_metadata_delta": lambda *a, **k: None,
            "_metadata_delta_marker_written": lambda sig: False,
            "reset_verification_probes": lambda: None,
            "reset_rc_injection_state": lambda enabled=False: None,
            "_fault_uses_rc_injection_return_hook": lambda ft: False,
            "_select_point_mram_torn_word": lambda idx: None,
            "_select_point_torn_word": lambda idx: None,
            "_record_point_mram_torn_word": lambda res, tw: None,
            "_record_point_torn_word": lambda res, tw: None,
            "reset_nvmc_for_sweep": lambda tracking_start=None: None,
            "reset_nvmc_for_recovery": lambda tracking_start=0: trace.append(
                ("reset_nvmc_for_recovery", dict(ns["get_boot_role"]()))
            ),
            "_recovery_tracking_start": lambda inherit_first_gate=True: 0,
            "get_total_writes": lambda: 1,
            "get_total_erases": lambda: 0,
            "arm_fault": lambda arm_at, write_fault_mode=0: None,
            "disarm_fault": lambda: None,
            "disarm_erase_fault": lambda: None,
            "arm_vtor_watchpoint": lambda: None,
            "disarm_vtor_watchpoint": lambda: None,
            "phase1_wall_timeout": lambda default_s=4.0: default_s,
            "phase1_max_iters": lambda default_s=4.0: 10,
            "_copy_on_boot_vtor_settle_iters": lambda: 0,
            "run_until_done": run_until_done,
            "was_fault_injected": lambda: True,
            "get_last_write_address": lambda: 0x10000008,
            "get_last_fault_pc": lambda: 0x10000010,
            "get_last_fault_call_context": lambda: "0x10000010",
            "collect_mram_fault_evidence": lambda sel, exp: (
                {
                    "exact": True,
                    "program_address": "0x10000008",
                    "fault_pc": "0x10000010",
                    "fault_call_context": "0x10000010",
                },
                bytearray(fake_mram.FaultMemorySnapshot),
                fake_mram.FaultMemorySnapshot,
            ),
            "get_effective_criteria": lambda ft: {"vtor_in_slot": "exec"},
            "evaluate_boot_outcome": lambda *a, **k: ("success", "exec", {}),
            "merge_stop_status_signals": lambda *a, **k: None,
            "collect_semantic_state": collect_semantic_state,
            "run_boot_cycle_hook": run_boot_cycle_hook,
            "analyze_boot_cycles": lambda recs: {"final_outcome": "success", "cycles": len(recs)},
            "set_multiboot_cycles_run": lambda sig, recs: None,
            "classify_fault_result": lambda *a, **k: "recoverable",
            "analyze_fault_snapshot": lambda *a, **k: {"sha256": "00"},
            "persist_fault_snapshot": lambda *a, **k: None,
            "collect_verification_probe_telemetry": lambda: (None, None, None),
            "collect_function_return_probe_telemetry": lambda: None,
            "collect_terminal_error_telemetry": lambda *a, **k: None,
            "merge_verification_probe_signals": lambda sig: None,
            "merge_function_return_probe_signals": lambda sig: None,
            "merge_terminal_error_signals": lambda sig, *a, **k: None,
            "attach_verification_probe_fields": lambda res: None,
            "attach_function_return_probe_fields": lambda res: None,
            "attach_terminal_error_fields": lambda res, *a, **k: None,
            "attach_rc_injection_fields": lambda res, sig: None,
            "_apply_rc_injection_result_contract": lambda *a, **k: None,
            "_attach_function_return_probe_result_fields": lambda *a, **k: None,
            "_encode_pre_recovery_state": lambda *a, **k: None,
            "_attach_result_recovery_coverage": lambda *a, **k: None,
            "annotate_boot_span_result": lambda r: r,
            "annotate_update_sequence_result": lambda r: r,
            "_finalize_recovery_marker_precondition_result": lambda r: r,
            "_state_search_begin_observation": lambda: (None, None),
            "_state_search_timestamp": lambda ops, clk: None,
            "_set_next_reset_kind": lambda kind: ns.__setitem__("_next_reset_kind", kind),
            "_TRACE_REPLAY_WRITE_FAULT_TYPES": frozenset(("b", "s", "g", "x", "d", "l", "r")),
            "_I2C_WIRE_CODE_TO_FAULT_TYPE": {},
            "_OTP_WIRE_CODES": frozenset(),
            "_WRITE_FAULT_MODE": {"w": 0},
        }
        _load_sweep_defs(
            {
                "_FAULT_CODE_TO_NAME",
                "_base_fault_type_code",
                "_reset_trial_boot_history",
                "_sync_boot_reset_kinds_from_domain",
                "_before_machine_reset",
                "_after_machine_reset",
                "_set_monitor_hook_var",
                "_build_boot_role_cut",
                "_copy_boot_role",
                "get_boot_role",
                "_sync_boot_role_globals",
                "_sync_boot_role_reset_kind",
                "_set_boot_role",
                "_export_boot_role_to_monitor",
                "_enrich_context_with_boot_role",
                "_enable_released_cpu_time_handles",
                "prime_bootloader_entry",
                "prepare_recovery_shell_state",
                "_restore_flash_and_boot_contents",
                "restore_flash_and_boot",
                "build_cycle_record",
                "_boot_followup_cycle",
                "_continue_followup_boot_cycles",
                "run_followup_boot_cycles",
                "_build_fault_result",
                "run_execute_fault",
                "_capture_fault_flash",
                "_snapshot_current_flash",
                "_state_search_trace_target",
                "_state_search_should_capture_trace",
                "_state_search_mark_addresses",
                "_state_search_resolve_recovery_trace",
                "_state_search_boot_state",
            },
            ns,
        )

        # Normalize duplicate restore_uncorrectable calls after restore_flash_and_boot
        if mode == "computed_source":
            state = PersistentState.from_bytes(
                bytearray(fake_mram.FaultMemorySnapshot),
                name="nvm",
                base_address=0x10000000,
                uncorrectable_words=(("nvm", 8),),
            )
            chain = [
                {
                    "cut": 1,
                    "operation": "write",
                    "operation_index": 0,
                    "fault_type": "power_loss",
                    "address": "0x10000008",
                    "pc": "0x10000010",
                    "call_context": "0x10000010",
                }
            ]
            result, _, _ = ns["_state_search_boot_state"](state, chain, 1)
        else:
            result = ns["run_execute_fault"](0, fault_type="w")

        # Collapse idempotent back-to-back restore_uncorrectable events for sequence comparison
        filtered: list[tuple[str, dict]] = []
        for name, role in trace:
            if name == "restore_uncorrectable" and any(n == "restore_uncorrectable" and r["cycle"] == role["cycle"] for n, r in filtered):
                continue
            filtered.append((name, role))
        return filtered, result

    computed_trace, computed_result = run_recovery_path("computed_source")
    live_trace, live_result = run_recovery_path("live_injection")

    computed_steps = [step for step, _ in computed_trace]
    live_steps = [step for step, _ in live_trace]
    assert computed_steps == live_steps == [
        "machine_reset",
        "clear_volatile",
        "restore_snapshot",
        "restore_uncorrectable",
        "setup_script",
        "state_probe:fault_snapshot:cycle=0",
        "reset_nvmc_for_recovery",
        "run_recovery_cpu:cycle=0",
        "state_probe:boot_cycle:cycle=0",
        "boot_cycle_hook:cycle=1",
        "machine_reset",
        "clear_volatile",
        "restore_snapshot",
        "restore_uncorrectable",
        "setup_script",
        "reset_nvmc_for_recovery",
        "run_recovery_cpu:cycle=1",
        "state_probe:boot_cycle:cycle=1",
        "state_probe:post_boot:cycle=0",
    ]

    for (comp_step, comp_role), (live_step, live_role) in zip(computed_trace, live_trace):
        assert comp_step == live_step
        assert comp_role["phase"] == live_role["phase"] == "recovery"
        assert comp_role["generation"] == live_role["generation"] == 1
        assert comp_role["reset_kind"] == live_role["reset_kind"]
        assert comp_role["cycle"] == live_role["cycle"]
        assert comp_role["preceding_cut"]["operation"] == live_role["preceding_cut"]["operation"] == "write"
        assert comp_role["preceding_cut"]["operation_index"] == live_role["preceding_cut"]["operation_index"] == 0
        assert comp_role["preceding_cut"]["address"] == live_role["preceding_cut"]["address"] == "0x10000008"
        assert comp_role["source"] == "computed_source"
        assert comp_role["is_computed_source"] is True
        assert comp_role["is_live_injection"] is False
        assert live_role["source"] == "live_injection"
        assert live_role["is_computed_source"] is False
        assert live_role["is_live_injection"] is True

    assert computed_result["boot_role"]["source"] == "computed_source"
    assert live_result["boot_role"]["source"] == "live_injection"
    assert computed_result["signals"]["boot_reset_kinds"] == ["power_on", "power_loss", "warm"]
    assert live_result["signals"]["boot_reset_kinds"] == ["power_on", "power_loss", "warm"]


def test_recovery_explanation_passes_boot_role_to_state_probe_describe_ranges() -> None:
    seen_contexts: list[dict] = []

    class ProbeWithBootRole:
        @staticmethod
        def describe_ranges(context: dict):
            seen_contexts.append(dict(context))
            return [
                {
                    "start": 0x10000000,
                    "end": 0x10000008,
                    "name": f"{context['boot_phase']}_g{context['boot_generation']}_{context['boot_source']}",
                }
            ]

    rows = [
        {
            "fault_at": 0,
            "fault_requested": 0,
            "fault_type": "rs",
            "fault_injected": True,
            "boot_outcome": "no_boot",
            "fault_class": "unrecoverable",
            "signals": {
                "trace_replay_mode": "computed_recovery_state",
                "recovery_state_generation": 2,
                "pc": "0x10000010",
            },
            "recovery_state_search": {
                "generation": 2,
                "state_identity": "bad",
                "chain": {
                    "cuts": [
                        {"operation": "write", "operation_index": 0, "fault_type": "power_loss", "address": "0x10000000"},
                        {"operation": "write", "operation_index": 1, "fault_type": "power_loss", "address": "0x10000004"},
                    ]
                },
            },
            "fault_snapshot": {
                "sha256": "11" * 32,
                "identity_slot_base": "0x10000000",
                "identity_slot_extent": 64,
                "closest_declared_image": {
                    "name": "exec",
                    "sha256": "aa" * 32,
                    "ranges_truncated": False,
                    "differing_bytes": 4,
                    "differing_range_count": 1,
                    "differing_ranges": [
                        {
                            "address": "0x10000000",
                            "size": 4,
                            "actual_hex": "deadbeef",
                            "expected_hex": "00000000",
                            "bytes_truncated": False,
                        }
                    ],
                },
            },
        },
        {
            "fault_at": 0,
            "fault_requested": 0,
            "fault_type": "rs",
            "fault_injected": True,
            "boot_outcome": "success",
            "fault_class": "recoverable",
            "signals": {
                "trace_replay_mode": "computed_recovery_state",
                "recovery_state_generation": 2,
            },
            "recovery_state_search": {
                "generation": 2,
                "state_identity": "good",
                "chain": {
                    "cuts": [
                        {"operation": "write", "operation_index": 0, "fault_type": "power_loss", "address": "0x10000000"},
                        {"operation": "write", "operation_index": 2, "fault_type": "power_loss", "address": "0x10000008"},
                    ]
                },
            },
            "fault_snapshot": {
                "sha256": "22" * 32,
                "identity_slot_base": "0x10000000",
                "identity_slot_extent": 64,
                "closest_declared_image": {
                    "name": "exec",
                    "sha256": "aa" * 32,
                    "ranges_truncated": False,
                    "differing_bytes": 0,
                    "differing_range_count": 0,
                    "differing_ranges": [],
                },
            },
        },
    ]

    explain_recovery_failures(
        rows,
        expected="success",
        elf=None,
        root=ROOT,
        flash_base=0x10000000,
        state_probe=ProbeWithBootRole(),
        state_probe_config={"layout": {"header_base": 0x10000000}},
    )

    assert len(seen_contexts) == 1
    ctx = seen_contexts[0]
    role = ctx["boot_role"]
    assert role["phase"] == "recovery"
    assert role["generation"] == 2
    assert role["source"] == "computed_source"
    assert role["is_computed_source"] is True
    assert role["is_live_injection"] is False
    assert role["reset_kind"] == "power_loss"
    assert len(role["preceding_cuts"]) == 2
    assert ctx["config"] == {"layout": {"header_base": 0x10000000}}
    assert role["preceding_cut"]["operation_index"] == 1
    assert rows[0]["failure_explanation"]["state_comparison"]["ranges"][0]["field"] == (
        "recovery_g2_computed_source"
    )


def test_recovery_explanation_records_describe_ranges_error() -> None:
    class BrokenProbe:
        @staticmethod
        def describe_ranges(context: dict):
            raise KeyError(context["config"]["missing"])

    rows = [
        {
            "fault_at": 0, "fault_requested": 0, "fault_type": "w",
            "fault_injected": True, "boot_outcome": "no_boot",
            "fault_class": "unrecoverable", "signals": {},
            "fault_snapshot": {"sha256": "11" * 32},
        },
        {
            "fault_at": 1, "fault_requested": 1, "fault_type": "w",
            "fault_injected": True, "boot_outcome": "success",
            "signals": {}, "fault_snapshot": {"sha256": "22" * 32},
        },
    ]
    explain_recovery_failures(
        rows, expected="success", elf=None, root=ROOT,
        state_probe=BrokenProbe(), state_probe_config={},
    )
    assert "KeyError" in rows[0]["failure_explanation"]["probe_ranges_error"]


def test_build_boot_role_cut_resolves_fault_type_from_fault_code() -> None:
    from renode_runner import _validate_batch_results

    ns: dict = {
        "fmt_u32": lambda val: f"0x{int(val) & 0xFFFFFFFF:08X}",
        "as_int": int,
        "_I2C_WIRE_CODE_TO_FAULT_TYPE": {},
        "_OTP_WIRE_CODES": frozenset(),
    }
    _load_sweep_defs(
        {
            "_FAULT_CODE_TO_NAME",
            "_base_fault_type_code",
            "_build_boot_role_cut",
        },
        ns,
    )
    build_cut = ns["_build_boot_role_cut"]

    for wire_code, expected_name, expected_op, expected_id in (
        ("e", "interrupted_erase", "erase", "e[3]"),
        ("a", "multi_sector_atomicity", "erase", "a[3]"),
        ("w", "power_loss", "write", "w[3]"),
        ("w:sp", "swap_progress", "write", "w:sp[3]"),
    ):
        cut = build_cut(
            {"cut": 1, "fault_at": 3, "fault_code": wire_code, "address": 0x60000118}
        )
        assert cut["fault_type"] == expected_name
        assert cut["fault_code"] == wire_code
        assert cut["operation"] == expected_op
        assert "point_id" not in cut
        assert point_label(cut) == expected_id
        annotated = dict(cut)
        annotate_point_ids(annotated)
        assert annotated["point_id"] == expected_id

    # Direct helper behavior for seeded clustered bit-corruption codes: resolves
    # fault_type via base code 'b' while keeping the supplied fault_code.
    for seeded_code in ("b:7", "b:13"):
        seeded_cut = build_cut(
            {"cut": 1, "fault_at": 3, "fault_code": seeded_code, "address": 0x60000118}
        )
        assert seeded_cut["fault_type"] == "bit_corruption"
        assert seeded_cut["fault_code"] == seeded_code
        assert seeded_cut["operation"] == "write"
        assert seeded_cut["fault_at"] == 3
        assert "point_id" not in seeded_cut

    # Planned seeded points routed through the real dispatcher, batch-result
    # validator, and host point-id annotator keep their seed and stay distinct.
    seen_seeds: list[int] = []
    backend_data = SimpleNamespace(CorruptionSeed=0)
    dispatch_ns: dict = {
        "backend": {"kind": "fast", "data": backend_data},
        "writeback_active": lambda: False,
        "run_trace_replay_fault": object(),
        "run_execute_fault": lambda fp, fault_type="w": (
            seen_seeds.append(int(backend_data.CorruptionSeed))
            or {
                "fault_at": int(fp),
                "fault_type": str(fault_type),
                "fault_injected": True,
                "boot_outcome": "success",
                "signals": {},
            }
        ),
    }
    _load_sweep_defs(
        {
            "_base_fault_type_code",
            "_is_clean_control_fault_point",
            "_dispatch_fault_point",
        },
        dispatch_ns,
    )
    planned_codes = ["b:7", "b:13"]
    dispatched_rows = [
        dispatch_ns["_dispatch_fault_point"](
            3, wire_code, dispatch_ns["run_execute_fault"]
        )
        for wire_code in planned_codes
    ]
    assert seen_seeds == [7, 13]
    assert backend_data.CorruptionSeed == 0
    validated_rows = _validate_batch_results(dispatched_rows, [3, 3], planned_codes)
    annotate_point_ids(validated_rows)
    assert [row["point_id"] for row in validated_rows] == ["b:7[3]", "b:13[3]"]
    assert [row["signals"]["corruption_seed"] for row in validated_rows] == [7, 13]

    replay_erase_cut = build_cut(
        {
            "cut": 1,
            "operation": "erase",
            "operation_index": 3,
            "fault_at": 3,
            "fault_type": "e",
            "address": "0x60000118",
        }
    )
    live_erase_cut = build_cut(
        {"cut": 1, "fault_at": 3, "fault_code": "e", "address": 0x60000118}
    )
    assert live_erase_cut == replay_erase_cut

    # Without either fault_type or fault_code, preserve baseline defaults even for erase ops.
    op_only_erase = build_cut({"operation": "erase", "operation_index": 1})
    assert op_only_erase == {
        "cut": 1,
        "cut_index": 0,
        "operation": "erase",
        "operation_index": 1,
        "fault_at": 1,
        "fault_type": "power_loss",
        "fault_code": "w",
        "address": "0x00000000",
    }
    named_erase = build_cut(
        {"operation": "erase", "operation_index": 1, "fault_type": "interrupted_erase"}
    )
    assert named_erase["fault_type"] == "interrupted_erase"
    assert named_erase["fault_code"] == "e"


def test_live_and_replay_recovery_boot_role_cut_parity(
    tmp_path: Path, monkeypatch
) -> None:
    import types

    bus_base = 0x60000000
    flash_size = 0x200
    word_size = 8
    initial_image = bytearray([0xAA] * flash_size)
    erase_offsets = [0x100 + i * word_size for i in range(3)]
    erase_trace = [(off, 0, word_size) for off in erase_offsets]
    write_trace = [(i + 1, erase_offsets[i], 0x1122334455667700 + i, word_size) for i in range(3)]

    class _FakeArray:
        @staticmethod
        def CreateInstance(_elem_type, length: int):
            return bytearray(length)

    fake_system = types.ModuleType("System")
    fake_system.Byte = int
    fake_system.Array = _FakeArray
    monkeypatch.setitem(sys.modules, "System", fake_system)

    def _run_mode(mode: str, cuts: list[tuple[str, int]]):
        storage = bytearray(initial_image)
        setup_roles: list[tuple[str, int, dict]] = []
        active = {"ft": "w", "fp": 0}
        cpu = SimpleNamespace(
            IsHalted=False,
            TimeHandle=SimpleNamespace(Enabled=True),
            PC=0x08000100,
            SP=SimpleNamespace(RawValue=0x20001000),
            VectorTableOffset=0x08000000,
            SetRegisterUnsafe=lambda _r, _v: None,
            GetRegisterUnsafe=lambda r: 0x08000101 if r == 15 else 0x20001000,
        )

        class _ModelNvm:
            Size = flash_size
            FlashSize = flash_size
            ProgramUnitSize = word_size
            WordSize = word_size
            EraseFill = 0xFF
            TotalWordWrites = 0
            TotalPageErases = 0
            FaultEverFired = False
            EraseFaultFired = False
            FaultEvidenceExact = True
            EraseFaultEvidenceExact = True
            LastFaultInjected = False
            LastFaultWriteIndex = 0
            LastFaultEraseIndex = 0
            LastFaultAddress = 0
            LastFaultProgramAddress = 0
            LastFaultOffset = 0
            LastFaultProgramWidth = word_size
            LastFaultEraseSize = word_size
            LastFaultIntendedBytes = bytes([0xFF] * word_size)
            LastFaultPreProgramBytes = bytes([0xAA] * word_size)
            LastFaultPreEraseBytes = bytes([0xAA] * word_size)
            LastFaultPostFaultBytes = bytes([0xAA] * word_size)
            LastFaultPostEraseBytes = bytes([0xAA] * word_size)
            LastFaultPC = 0x08001000
            FaultFlashSnapshot = bytes(initial_image)
            FaultMemorySnapshot = bytes(initial_image)
            ProgramTraceCount = 0
            EraseTraceCount = 0
            _prog_trace = ""
            _erase_trace = ""

            def ProgramTraceToString(self) -> str:
                return self._prog_trace

            def EraseTraceToString(self) -> str:
                return self._erase_trace

            def RestoreSnapshotRaw(self, data: bytes) -> None:
                storage[: len(data)] = data

            def ReadBytes(self, offset: int, count: int) -> bytes:
                return bytes(storage[offset : offset + count])

            def WriteBytes(self, offset: int, data: bytes, start: int = 0, count=None) -> None:
                length = len(data) if count is None else int(count)
                storage[offset : offset + length] = data[start : start + length]

        nvm = _ModelNvm()
        armed = {"kind": None, "at": 0}

        def _run_until_done(_cpu, *, label: str, **_kw):
            if "_p1" not in label:
                return {"reason": "vtor_captured", "iters": 1, "emulated_s": 0.01}
            storage[:] = initial_image
            idx = max(0, armed["at"] - 1)
            off = erase_offsets[idx]
            nvm.LastFaultInjected = True
            nvm.FaultEverFired = True
            nvm.LastFaultOffset = off
            nvm.LastFaultAddress = bus_base + off
            nvm.LastFaultProgramAddress = bus_base + off
            nvm.LastFaultProgramWidth = word_size
            nvm.LastFaultEraseSize = word_size
            if armed["kind"] == "e":
                e_lines = []
                for step in range(idx + 1):
                    step_off = erase_offsets[step]
                    step_pc = 0x08002001 + step
                    e_lines.append(
                        f"{step + 1}:{step_off}:0:{word_size}:0x{step_pc:08X}"
                    )
                    if step < idx:
                        storage[step_off : step_off + word_size] = bytes(
                            [0xFF] * word_size
                        )
                    else:
                        pre = bytes(storage[step_off : step_off + word_size])
                        post = bytes([0xFF] * (word_size // 2)) + pre[word_size // 2 :]
                        storage[step_off : step_off + word_size] = post
                        nvm.LastFaultIntendedBytes = bytes([0xFF] * word_size)
                        nvm.LastFaultPreEraseBytes = pre
                        nvm.LastFaultPreProgramBytes = pre
                        nvm.LastFaultPostEraseBytes = post
                        nvm.LastFaultPostFaultBytes = post
                nvm.TotalPageErases = armed["at"]
                nvm.LastFaultEraseIndex = armed["at"]
                nvm.LastFaultWriteIndex = 0
                nvm.EraseFaultFired = True
                nvm.LastFaultPC = 0x08002001 + idx
                nvm.EraseTraceCount = armed["at"]
                nvm._erase_trace = "\n".join(e_lines) + "\n"
            else:
                p_lines = []
                for step in range(idx + 1):
                    _w_idx, step_off, step_val, step_w = write_trace[step]
                    step_pc = 0x08001001 + step
                    intended = int(step_val).to_bytes(step_w, "little")
                    pre = bytes(storage[step_off : step_off + step_w])
                    if step < idx:
                        storage[step_off : step_off + step_w] = intended
                        p_lines.append(
                            f"{step + 1}:{step_off}:{step_w}:{intended.hex()}:{pre.hex()}:{intended.hex()}:0:0x{step_pc:08X}"
                        )
                    else:
                        post = intended[: step_w // 2] + pre[step_w // 2 :]
                        storage[step_off : step_off + step_w] = post
                        p_lines.append(
                            f"{step + 1}:{step_off}:{step_w}:{intended.hex()}:{pre.hex()}:{post.hex()}:1:0x{step_pc:08X}"
                        )
                        nvm.LastFaultIntendedBytes = intended
                        nvm.LastFaultPreProgramBytes = pre
                        nvm.LastFaultPostFaultBytes = post
                nvm.TotalWordWrites = armed["at"]
                nvm.LastFaultWriteIndex = armed["at"]
                nvm.LastFaultEraseIndex = 0
                nvm.EraseFaultFired = False
                nvm.LastFaultPC = 0x08001001 + idx
                nvm.ProgramTraceCount = armed["at"]
                nvm._prog_trace = "\n".join(p_lines) + "\n"
            snap = bytes(storage)
            nvm.FaultFlashSnapshot = snap
            nvm.FaultMemorySnapshot = snap
            backend_obj["data"].FaultFlashSnapshot = snap
            return {"reason": "fault_fired", "iters": 1, "emulated_s": 0.01}

        def _setup_hook(_path: str, _scope: str) -> None:
            setup_roles.append((active["ft"], active["fp"], ns["get_boot_role"]()))

        def _reset_nvmc_for_sweep(tracking_start=None) -> None:
            nvm.TotalWordWrites = 0
            nvm.TotalPageErases = 0
            nvm.LastFaultWriteIndex = 0
            nvm.LastFaultEraseIndex = 0
            nvm.ProgramTraceCount = 0
            nvm.EraseTraceCount = 0
            nvm._prog_trace = ""
            nvm._erase_trace = ""
            nvm.FaultEverFired = False
            nvm.EraseFaultFired = False
            nvm.LastFaultInjected = False

        if mode == "live_slow":
            backend_obj = {
                "kind": "slow",
                "bus_base": bus_base,
                "data": SimpleNamespace(
                    Nvm=nvm,
                    FlashSize=flash_size,
                    FaultFlashSnapshot=bytes(initial_image),
                ),
            }
        else:
            backend_obj = {
                "kind": "fast",
                "bus_base": bus_base,
                "data": SimpleNamespace(
                    Flash=nvm,
                    FlashSize=flash_size,
                    PageSize=word_size,
                    EraseFill=0xFF,
                    FaultFlashSnapshot=bytes(initial_image),
                ),
            }

        ns: dict = {
            "os": __import__("os"),
            "_time": time,
            "backend": backend_obj,
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": cpu}, Parse=lambda _cmd: None),
            "bus": SimpleNamespace(ReadDoubleWord=lambda _a: 0x08000000),
            "as_int": int,
            "fmt_u32": lambda v: f"0x{int(v) & 0xFFFFFFFF:08X}",
            "to_py_bytes": lambda b: bytes(b) if b is not None else None,
            "to_clr_bytes": lambda b: bytes(b),
            "log": lambda _m: None,
            "PersistentState": PersistentState,
            "apply_interrupted_operation": apply_interrupted_operation,
            "completed_writes_before_cut": completed_writes_before_cut,
            "_I2C_WIRE_CODE_TO_FAULT_TYPE": {},
            "_OTP_WIRE_CODES": frozenset(),
            "_WRITE_FAULT_MODE": {"w": 0},
            "_TRACE_REPLAY_SUPPORTED_FAULT_TYPES": frozenset(("w", "e")),
            "_TRACE_REPLAY_WRITE_FAULT_TYPES": frozenset(("b", "s", "g", "x", "d", "l", "r")),
            "slot_exec_base": 0x08000000,
            "slot_exec_size": 0x1000,
            "slot_staging_base": 0x08001000,
            "slot_staging_size": 0x1000,
            "slot_load_addresses": {},
            "sram_start": 0x20000000,
            "sram_end": 0x20010000,
            "bootloader_elf": "boot.elf",
            "image_exec_path": "",
            "image_staging_path": "",
            "setup_script": "setup.resc",
            "enable_machine_snapshots": False,
            "reset_mode": "cold",
            "update_sequence_enabled": False,
            "_hash_bypass_active": False,
            "success_marker_addr": 0,
            "boot_cycles": 2,
            "max_writes_cap": 16,
            "include_erase_fault_points": True,
            "tracking_start_address_config": 0,
            "program_trace_file_path": "",
            "trace_file_path": "",
            "erase_trace_file_path": "",
            "trace_data_loaded": list(write_trace),
            "erase_trace_loaded": list(erase_trace),
            "_writeback_snapshot_reconstruction_status": None,
            "writeback_active": lambda: False,
            "run_trace_replay_fault_native": lambda *a, **k: None,
            "_validated_writeback_trace": lambda rows: list(rows),
            "mram_torn_word": "half",
            "mram_torn_word_seed": 0,
            "torn_word": "fixed",
            "torn_word_explicit": False,
            "torn_word_seed": 0,
            "postmortem_dump_no_boot": False,
            "resume_trace_no_boot": False,
            "metadata_delta_enabled": False,
            "durability_model": "direct",
            "phase1_wall_timeout": lambda default_s=4.0: default_s,
            "phase1_max_iters": lambda default_s=4.0: 10,
            "phase2_wall_timeout_s": 5.0,
            "phase2_time_slice": 0.01,
            "_copy_on_boot_vtor_settle_iters": lambda: 0,
            "_last_recovery_setup_detail": None,
            "_last_phase1_setup_detail": None,
            "_last_boot_cycle_records": None,
            "_last_followup_boundary_summary": None,
            "boot_cycle_hook": "",
            "skip_followup_on_terminal_fault": False,
            "power_domain": None,
            "_current_boot_reset_kind": "power_on",
            "_next_reset_kind": "power_loss",
            "_trial_boot_reset_kinds": ["power_on"],
            "_machine_reset": lambda apply_tracking_gate=True: None,
            "_clear_volatile_memory": lambda: None,
            "_capture_recovery_marker_precondition": lambda: None,
            "_verify_recovery_marker_cleared": lambda: None,
            "_bus_load_elf": lambda _p: None,
            "_bus_load_binary": lambda *_a: None,
            "restore_hw_init": lambda: None,
            "prime_bootloader_entry": lambda: None,
            "restore_phase1_baseline": lambda: storage.__setitem__(slice(None), initial_image),
            "reload_images_cached": lambda: storage.__setitem__(slice(None), initial_image),
            "_replay_storage_geometry": lambda: (bus_base, flash_size, word_size, 0xFF),
            "_replay_storage_read_bytes": lambda off, n: bytes(storage[off : off + n]),
            "_replay_storage_write_bytes": lambda off, d: storage.__setitem__(slice(off, off + len(d)), bytearray(d)),
            "reset_nvmc_for_sweep": _reset_nvmc_for_sweep,
            "reset_nvmc_for_recovery": lambda: None,
            "reset_verification_probes": lambda: None,
            "reset_rc_injection_state": lambda enabled=False: None,
            "_fault_uses_rc_injection_return_hook": lambda _ft: False,
            "arm_fault": lambda arm_at, write_fault_mode=0: armed.update(kind="w", at=int(arm_at)),
            "arm_erase_fault": lambda arm_at, erase_fault_mode=0: armed.update(kind="e", at=int(arm_at)),
            "disarm_fault": lambda: None,
            "disarm_write_fault": lambda: None,
            "disarm_erase_fault": lambda: None,
            "was_fault_injected": lambda: bool(nvm.LastFaultInjected),
            "get_last_write_address": lambda: int(nvm.LastFaultAddress),
            "get_last_fault_pc": lambda: int(nvm.LastFaultPC),
            "get_last_fault_call_context": lambda: None,
            "get_total_writes": lambda: int(nvm.TotalWordWrites),
            "get_total_erases": lambda: int(nvm.TotalPageErases),
            "get_effective_criteria": lambda _ft: {},
            "arm_vtor_watchpoint": lambda: None,
            "disarm_vtor_watchpoint": lambda: None,
            "run_until_done": _run_until_done,
            "_include_phase_setup": _setup_hook,
            "apply_boundary_setup_environment": lambda: None,
            "collect_semantic_state": lambda _ctx: None,
            "capture_metadata_delta_snapshot": lambda: None,
            "annotate_result_metadata_delta": lambda *a, **k: None,
            "_metadata_delta_marker_written": lambda _sig: False,
            "analyze_fault_snapshot": lambda *a, **k: {"sha256": "00"},
            "persist_fault_snapshot": lambda *a, **k: None,
            "_select_point_mram_torn_word": lambda _i: None,
            "_select_point_torn_word": lambda _i: None,
            "_record_point_mram_torn_word": lambda _r, _t: None,
            "_record_point_torn_word": lambda _r, _t: None,
            "_snapshot_mram_uncorrectable_offsets": lambda: [],
            "_snapshot_mram_fault_uncorrectable_offsets": lambda: [],
            "_snapshot_mram_fault_uncorrectable_addresses": lambda: [],
            "_restore_mram_uncorrectable_offsets": lambda _o: None,
            "_clear_mram_uncorrectable_read_log": lambda: None,
            "_mram_uncorrectable_target": lambda: None,
            "_run_replay_cross_check_live_cut": lambda *a, **k: None,
            "evaluate_boot_outcome": lambda *a, **k: ("success", "exec", {}),
            "classify_fault_result": lambda *a, **k: "recoverable",
            "analyze_boot_cycles": lambda recs: {"cycles": len(recs)},
            "set_multiboot_cycles_run": lambda _s, _r: None,
            "collect_verification_probe_telemetry": lambda: (None, None, None),
            "collect_function_return_probe_telemetry": lambda: None,
            "collect_terminal_error_telemetry": lambda *a, **k: None,
            "merge_verification_probe_signals": lambda _s: None,
            "merge_function_return_probe_signals": lambda _s: None,
            "merge_terminal_error_signals": lambda _s, *a, **k: None,
            "attach_verification_probe_fields": lambda _r: None,
            "attach_function_return_probe_fields": lambda _r: None,
            "attach_terminal_error_fields": lambda _r, *a, **k: None,
            "attach_rc_injection_fields": lambda _r, _s: None,
            "_apply_rc_injection_result_contract": lambda *a, **k: None,
            "_attach_function_return_probe_result_fields": lambda *a, **k: None,
            "_encode_pre_recovery_state": lambda *a, **k: None,
            "_attach_result_recovery_coverage": lambda *a, **k: None,
            "annotate_boot_span_result": lambda r: r,
            "annotate_update_sequence_result": lambda r: r,
            "_finalize_recovery_marker_precondition_result": lambda r: r,
            "_attach_uncorrectable_read_signals": lambda *a, **k: None,
            "merge_stop_status_signals": lambda *a, **k: None,
            "prepare_cold_reset": lambda apply_tracking_gate=True: None,
            "run_boot_cycle_hook": lambda *_a, **_k: None,
            "_snapshot_current_flash": lambda: bytes(storage),
        }
        _load_sweep_defs(
            {
                "_FAULT_CODE_TO_NAME",
                "_base_fault_type_code",
                "_decode_exact_program_bytes",
                "_program_bytes_hex",
                "parse_mram_program_trace",
                "_current_boot_role",
                "_set_monitor_hook_var",
                "_build_boot_role_cut",
                "_copy_boot_role",
                "get_boot_role",
                "_sync_boot_role_globals",
                "_sync_boot_role_reset_kind",
                "_set_boot_role",
                "_export_boot_role_to_monitor",
                "_trace_replay_erase_region",
                "_trace_replay_write_value",
                "_recovery_model_backend_kind",
                "_recovery_model_program_unit",
                "_recovery_model_erase_torn_word",
                "EraseCutWriteTraceError",
                "_erase_cut_write_trace_shortfall",
                "_build_trace_replay_erase_snapshot",
                "collect_mram_fault_evidence",
                "collect_mram_erase_fault_evidence",
                "prepare_recovery_shell_state",
                "_restore_flash_and_boot_contents",
                "restore_flash_and_boot",
                "build_cycle_record",
                "_boot_followup_cycle",
                "_continue_followup_boot_cycles",
                "run_followup_boot_cycles",
                "_build_fault_result",
                "run_execute_fault",
                "_capture_fault_flash",
                "_snapshot_current_flash",
                "_trace_replay_recovery_decision",
                "_evaluate_trace_replay_recovery",
                "run_trace_replay_fault",
            },
            ns,
        )
        rows = []
        for ft, fp in cuts:
            active["ft"] = ft
            active["fp"] = fp
            if mode == "replay":
                rows.append(ns["run_trace_replay_fault"](fp, fault_type=ft))
            else:
                rows.append(ns["run_execute_fault"](fp, fault_type=ft))
        annotate_point_ids(rows)
        return rows, setup_roles

    live_fast_rows, live_fast_setup = _run_mode(
        "live_fast", [("e", 1), ("w", 1), ("w:sp", 1), ("a", 1)]
    )
    live_slow_rows, live_slow_setup = _run_mode(
        "live_slow", [("e", 1), ("w", 1), ("w:sp", 1), ("a", 1)]
    )
    replay_rows, replay_setup = _run_mode(
        "replay", [("e", 1), ("w", 1), ("w:sp", 1)]
    )

    expected_names = {
        "e": "interrupted_erase",
        "w": "power_loss",
        "w:sp": "swap_progress",
        "a": "multi_sector_atomicity",
    }
    for mode_label, rows in (
        ("live_fast", live_fast_rows),
        ("live_slow", live_slow_rows),
        ("replay", replay_rows),
    ):
        expected_replay_mode = "python" if mode_label == "replay" else "execute"
        expected_boot_source = (
            "computed_source" if mode_label == "replay" else "live_injection"
        )
        for row in rows:
            ft = row["fault_type"]
            exp_id = f"{ft}[{row['fault_at']}]"
            exp_name = expected_names[ft]
            assert row["point_id"] == exp_id, f"{mode_label}: {row}"
            assert (
                row["boot_outcome"] == "success"
            ), f"{mode_label} {exp_id}: boot_outcome={row.get('boot_outcome')} error={row.get('error')}"
            assert not row.get(
                "infrastructure_error"
            ), f"{mode_label} {exp_id}: infra={row.get('error_kind')} {row.get('error')}"
            assert (
                row["signals"].get("trace_replay_mode") == expected_replay_mode
            ), f"{mode_label} {exp_id}: signals={row['signals']}"
            if mode_label == "live_slow":
                ev = row.get("mram_fault_evidence") or {}
                assert ev.get("exact") is True, f"{mode_label} {exp_id}: evidence={ev}"
                expected_op_kind = "erase" if ft in ("e", "a") else "program"
                assert (
                    ev.get("operation_kind") == expected_op_kind
                ), f"{mode_label} {exp_id}: evidence={ev}"
            assert (
                row["boot_role"]["source"] == expected_boot_source
            ), f"{mode_label} {exp_id}: boot_role={row['boot_role']}"
            assert (
                len(row["boot_role"]["preceding_cuts"]) == 1
            ), f"{mode_label} {exp_id}: preceding_cuts={row['boot_role']['preceding_cuts']}"
            assert (
                len(row["boot_cycles"]) == 2
            ), f"{mode_label} {exp_id}: boot_cycles={row['boot_cycles']}"
            assert [
                c["boot_role"]["cycle"] for c in row["boot_cycles"]
            ] == [0, 1], f"{mode_label} {exp_id}: boot_cycles={row['boot_cycles']}"
            for cycle in row["boot_cycles"]:
                assert (
                    cycle["boot_role"]["source"] == expected_boot_source
                ), f"{mode_label} {exp_id}: cycle boot_role={cycle['boot_role']}"
                assert (
                    len(cycle["boot_role"]["preceding_cuts"]) == 1
                ), f"{mode_label} {exp_id}: cycle preceding_cuts={cycle['boot_role']['preceding_cuts']}"
            for cut in (
                row["boot_role"]["cut"],
                row["boot_role"]["preceding_cut"],
                row["boot_role"]["preceding_cuts"][0],
                *[c["boot_role"]["cut"] for c in row["boot_cycles"]],
                *[c["boot_role"]["preceding_cut"] for c in row["boot_cycles"]],
                *[c["boot_role"]["preceding_cuts"][0] for c in row["boot_cycles"]],
            ):
                assert cut["fault_type"] == exp_name, f"{mode_label} {exp_id}: {cut}"
                assert cut["fault_code"] == ft, f"{mode_label} {exp_id}: {cut}"
                assert cut["point_id"] == exp_id, f"{mode_label} {exp_id}: {cut}"

    slow_erase_row = next(r for r in live_slow_rows if r["fault_type"] == "e")
    assert slow_erase_row["boot_outcome"] == "success"
    assert slow_erase_row["mram_fault_evidence"]["exact"] is True
    assert slow_erase_row["boot_role"]["cut"]["fault_type"] == "interrupted_erase"
    assert slow_erase_row["boot_role"]["cut"]["point_id"] == "e[1]"

    # At setup-script time, the cut carries the resolved runtime keys and no point_id.
    required_runtime_keys = {
        "cut",
        "cut_index",
        "operation",
        "operation_index",
        "fault_at",
        "fault_type",
        "fault_code",
        "address",
    }
    for mode_label, setup_events in (
        ("live_fast", live_fast_setup),
        ("live_slow", live_slow_setup),
        ("replay", replay_setup),
    ):
        e_roles = [
            role
            for ft, fp, role in setup_events
            if ft == "e" and fp == 1 and role.get("phase") == "recovery"
        ]
        assert [
            r["cycle"] for r in e_roles
        ] == [0, 1], f"{mode_label}: setup script cycles on e[1] recovery={e_roles}"
        for role in e_roles:
            expected_boot_source = (
                "computed_source" if mode_label == "replay" else "live_injection"
            )
            assert role["source"] == expected_boot_source
            assert len(role["preceding_cuts"]) == 1
            for cut in (role["cut"], role["preceding_cut"], role["preceding_cuts"][0]):
                assert required_runtime_keys.issubset(cut.keys())
                assert "point_id" not in cut
                assert cut["fault_type"] == "interrupted_erase"
                assert cut["fault_code"] == "e"
                assert cut["operation"] == "erase"
