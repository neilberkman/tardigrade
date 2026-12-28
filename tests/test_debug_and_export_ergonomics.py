"""Tests for Item 142: symbols_elf auto-load, first-fault in pc_in_slot, GDB latch, --allow-renode-version."""

from __future__ import annotations

import ast
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import debug_point
import export_repro
import report_formats


RUNTIME = SCRIPTS_DIR / "run_runtime_fault_sweep.py"


def _write_two_elf_profile(tmp_path: Path) -> tuple[Path, Path, Path]:
    repl = tmp_path / "board.repl"
    repl.write_text('using "platforms/cortex_m4_flash_fast.repl"\n', encoding="utf-8")
    from tests.test_resolve_symbol import _write_minimal_elf32
    loader_elf = _write_minimal_elf32(tmp_path / 'loader.elf', [('loader_entry', 0x10000001, 0x12)])
    app_elf = _write_minimal_elf32(tmp_path / 'app.elf', [('app_entry', 0x10000101, 0x12)])
    img_exec = tmp_path / "exec.bin"
    img_exec.write_bytes(b"\x00\x00\x02\x20\x01\x01\x00\x10" + b"\x11" * 248)
    img_staging = tmp_path / "staging.bin"
    img_staging.write_bytes(b"\x00\x00\x02\x20\x01\x01\x00\x10" + b"\x22" * 248)

    prof_path = tmp_path / "profile.yaml"
    prof_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "name": "two_elf_debug",
                "platform": "board.repl",
                "flash_backend": "faultFlash",
                "bootloader": {"elf": "loader.elf", "entry": "0x00000000"},
                "symbols_elf": "app.elf",
                "memory": {
                    "sram": {"start": "0x20000000", "end": "0x20020000"},
                    "slots": {
                        "exec": {"base": "0x10000000", "size": "0x10000"},
                        "staging": {"base": "0x10010000", "size": "0x10000"},
                    },
                    "write_granularity": 4,
                },
                "images": {"exec": "exec.bin", "staging": "staging.bin"},
                "success_criteria": {"pc_in_slot": "exec"},
                "fault_sweep": {"mode": "runtime", "evaluation_mode": "execute"},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    return prof_path, loader_elf, app_elf


def test_symbols_elf_autoloaded_by_debug_point_and_report_formats(tmp_path: Path):
    prof_path, loader_elf, app_elf = _write_two_elf_profile(tmp_path)
    report_data = {
        "schema_version": 2,
        "engine": "renode-test",
        "profile": "two_elf_debug",
        "profile_path": str(prof_path),
        "summary": {"runtime_sweep": {}},
        "verdict": "FAIL",
        "runtime_sweep_results": [
            {
                "fault_at": 1,
                "fault_type": "w",
                "fault_injected": True,
                "fault_address": "0x10000004",
                "boot_outcome": "hard_fault",
                "fault_class": "unrecoverable",
                "signals": {},
            }
        ],
    }
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report_data), encoding="utf-8")

    # 1. debug_point resolves bootloader.elf into elf_path and symbols_elf into symbols_elf_path.
    target = debug_point.resolve_debug_target(
        report=report_path,
        point="w:1",
        profile=prof_path,
        repo_root=tmp_path,
    )
    assert target.elf_path == loader_elf.resolve()
    assert target.symbols_elf_path == app_elf.resolve()

    # Explicit --elf overrides symbols_elf_path too.
    from tests.test_resolve_symbol import _write_minimal_elf32
    custom_elf = _write_minimal_elf32(tmp_path / 'custom.elf', [('app_entry', 0x10000201, 0x12)])
    target_override = debug_point.resolve_debug_target(
        report=report_path,
        point="w:1",
        profile=prof_path,
        elf=custom_elf,
        repo_root=tmp_path,
    )
    assert target_override.elf_path == custom_elf.resolve()
    assert target_override.symbols_elf_path == custom_elf.resolve()

    # 2. report_formats.saved_run resolves symbols_elf automatically when --elf is omitted.
    run = report_formats.saved_run(
        report_data,
        report_path,
        tmp_path,
        profile_path=prof_path,
        elf=None,
        explain=False,
    )
    assert Path(run.elf).resolve() == app_elf.resolve()

    # 3. Printed GDB command uses symbols_elf (app.elf) without manual -ex "symbol-file ...".
    cmd_str = debug_point.format_gdb_command("arm-none-eabi-gdb", target.symbols_elf_path, 3333)
    assert str(app_elf.resolve()) in cmd_str
    assert "symbol-file" not in cmd_str


def test_debug_gdb_poll_loop_latches_auto_pause_after_user_continue():
    source = RUNTIME.read_text(encoding="utf-8")
    assert "gdb_auto_pause_latched = False" in source
    assert "if not is_continuing and gdb_awaiting_resume:" in source
    assert "if is_continuing and not gdb_auto_pause_latched and not gdb_awaiting_resume:" in source


def test_debug_first_fault_catches_application_fault_inside_pc_in_slot():
    """Acceptance test 2: ROM hands off to pc_in_slot at 0.01s; app hits HardFault at 0.5s."""
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    wanted = {
        "_debug_boot_entry",
        "_debug_slot_containing",
        "_debug_note_boot_entry",
        "_debug_handoff_observed",
        "_debug_stimulus_pending",
        "_debug_first_fault_handoff_complete",
        "_debug_run_to_first_fault",
        "_debug_check_first_fault_now",
        "_debug_collect_fault_handler_addresses",
        "_debug_is_terminal_halt_pc",
        "capture_sticky_pc",
    }
    selected = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            selected.append(node)
        elif isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id in wanted for t in node.targets
        ):
            selected.append(node)

    EXEC_BASE = 0x10000000
    ROM_PC = 0x00000100
    APP_PC = EXEC_BASE + 0x200
    FAULT_PC = EXEC_BASE + 0x40
    handoff_slice = 5     # 0.01 s
    fault_slice = 250     # 0.50 s

    def run_scenario(*, with_checks: bool, with_symbols_elf: bool, fault_at_slice: int | None, outcome: str = "memory_checks_unmet"):
        state = {"slice": 0, "pc": ROM_PC, "ipsr": 0, "vtor": 0, "block_hook": None}

        class Cpu:
            IsHalted = False
            IsLockedUp = False
            MaximumBlockSize = 64
            Model = "cortex-m4"

            @property
            def XProgramStatusRegister(self):
                return 0x61000000 | state["ipsr"]

            def GetRegisterUnsafe(self, idx):
                assert idx == 15
                return state["pc"]

            def SetHookAtBlockBegin(self, hook):
                state["block_hook"] = hook

            def ClearHookAtBlockBegin(self):
                state["block_hook"] = None

        class Bus:
            def ReadDoubleWord(self, addr):
                if addr == 0xE000ED08:
                    return state["vtor"]
                if addr == 0xE000ED28:
                    return 0x00010000 if state["ipsr"] else 0
                if addr == 12:
                    return FAULT_PC | 1
                return 0

            def ReadWord(self, addr):
                return 0xBF00

        cpu = Cpu()
        sticky_vtor = {"value": 0, "slot": None, "captured": False}
        sticky_pc = {"value": 0, "slot": None, "captured": False}

        def apply_slice():
            s = state["slice"]
            if s < handoff_slice:
                state["pc"], state["ipsr"] = ROM_PC + 2 * (s % 4), 0
            elif fault_at_slice is not None and s >= fault_at_slice:
                state["pc"], state["ipsr"] = FAULT_PC, 3
            else:
                state["pc"], state["ipsr"] = APP_PC + 2 * (s % 4), 0

        def prepare():
            state["slice"] = 0
            cpu.IsHalted = False
            apply_slice()

        def run_for(cpu_ref, duration, watchdog_s, label=""):
            state["slice"] += 1
            apply_slice()
            if state["block_hook"] is not None:
                state["block_hook"](cpu_ref, state["pc"])
            return None

        ns = {
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": cpu}, Parse=lambda _c: None),
            "bus": Bus(),
            "as_int": int,
            "slot_ranges": {"exec": (EXEC_BASE, EXEC_BASE + 0x1000)},
            "success_pc_slot": "exec",
            "success_vector_offset": 0,
            "bootloader_entry": 0,
            "sticky_vtor": sticky_vtor,
            "sticky_pc": sticky_pc,
            "arm_vtor_watchpoint": lambda: (
                sticky_vtor.update(value=0, slot=None, captured=False),
                sticky_pc.update(value=0, slot=None, captured=False),
            ),
            "disarm_vtor_watchpoint": lambda: None,
            "parse_duration_seconds": lambda default=2.0: 1.0,
            "runfor_watchdog_timeout_s": 300.0,
            "_run_for_with_watchdog": run_for,
            "_cpu_supports_fault_status_registers": lambda _c=None: True,
            "check_console_fatal": lambda: None,
            "evaluate_boot_outcome": lambda *a, **kw: (outcome, "exec", {}),
            "success_checks_config": (
                {"memory_checks": [{"address": 0x20000040, "op": "nonzero"}]}
                if with_checks
                else {}
            ),
            "symbols_elf": "/tmp/app.elf" if with_symbols_elf else "",
            "firmware_elf": "",
            "success_terminal_after_reset": False,
        }
        exec(compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"), ns, ns)
        reason = ns["_debug_run_to_first_fault"](prepare)
        return reason, state["slice"], state["pc"]

    # Positive 1: memory_checks unmet at ROM handoff -> continues and catches HardFault at 0.5s.
    reason1, slice1, pc1 = run_scenario(with_checks=True, with_symbols_elf=False, fault_at_slice=fault_slice)
    assert reason1 == "cpu_exception(3)"
    assert slice1 == fault_slice
    assert pc1 == FAULT_PC

    # Positive 2: separate symbols_elf with pc_in_slot -> continues and catches HardFault at 0.5s.
    reason2, slice2, pc2 = run_scenario(with_checks=False, with_symbols_elf=True, fault_at_slice=fault_slice)
    assert reason2 == "cpu_exception(3)"
    assert slice2 == fault_slice
    assert pc2 == FAULT_PC

    # Negative: full passing boot (memory_checks met -> outcome == 'success') ends promptly with no fault.
    with pytest.raises(RuntimeError, match="no fault occurred during boot"):
        run_scenario(with_checks=True, with_symbols_elf=False, fault_at_slice=None, outcome="success")


def test_export_repro_allows_compatible_renode_version_when_permitted(tmp_path: Path):
    prof_path, _loader_elf, _app_elf = _write_two_elf_profile(tmp_path)
    nvm_bytes = b"\xff" * 0x20000
    snap_path = tmp_path / "fault_snap.bin"
    snap_path.write_bytes(nvm_bytes)
    report = {
        "schema_version": 2,
        "profile": "two_elf_debug",
        "profile_path": str(prof_path),
        "engine": "renode-test",
        "renode_version": "1.17.0",
        "runtime_sweep_results": [
            {
                "fault_at": 1,
                "fault_type": "w",
                "fault_injected": True,
                "fault_address": "0x10000004",
                "boot_outcome": "no_boot",
                "boot_slot": None,
                "fault_class": "unrecoverable",
                "fault_snapshot_file": str(snap_path),
                "fault_snapshot_sha256": hashlib.sha256(nvm_bytes).hexdigest(),
                "signals": {},
            }
        ],
        "summary": {"runtime_sweep": {}},
        "verdict": "FAIL",
    }
    report_path = tmp_path / "report_1170.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")

    # Default refuses 1.17.0 with actionable --allow-renode-version hint.
    with pytest.raises(export_repro.ExportReproError, match=r"Renode 1\.17\.0.*Renode 1\.17\.1.*--allow-renode-version 1\.17\.0"):
        export_repro.export_reproducer(
            report=report_path,
            profile=prof_path,
            output=tmp_path / "bundle_denied",
            point="w:1",
            repo_root=tmp_path,
        )

    # Matching --allow-renode-version 1.17.0 succeeds and records source Renode version.
    bundle_dir = tmp_path / "bundle_1170"
    export_repro.export_reproducer(
        report=report_path,
        profile=prof_path,
        output=bundle_dir,
        point="w:1",
        allow_renode_version="1.17.0",
        repo_root=tmp_path,
    )
    meta = json.loads((bundle_dir / "state" / "persistent_state.json").read_text(encoding="utf-8"))
    assert meta["renode_version"] == "1.17.0"
    assert meta["source_renode_version"] == "1.17.0"
    assert meta["bundle_renode_version"] == export_repro.REPRO_RENODE_VERSION

    # Wildcard 1.17.x also permits 1.17.0, while mismatched 1.16.1 still rejects.
    assert export_repro._version_matches_allow_spec("1.17.0", "1.17.x") is True
    assert export_repro._version_matches_allow_spec("1.16.1", "1.17.0") is False
