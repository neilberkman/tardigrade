#!/usr/bin/env python3
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""`debug --stop-at first-fault` on a target whose success slot is entered at reset.

The first part drives the run-to-first-fault search against a scripted CPU and
needs no emulator. The last test runs the live fixture checks in
``tests/run_debug_reset_entry.py`` when ``RENODE_TEST`` names a ``renode-test``
and an Arm toolchain and GDB are installed.
"""

from __future__ import annotations

import ast
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "scripts" / "run_runtime_fault_sweep.py"
FIXTURE = ROOT / "tests" / "fixtures" / "debug_reset_entry"

BOOT_STAGE_RESET_PC = 0x00001D10
EXEC_BASE = 0x10000000
EXEC_RESET_PC = 0x1000010C
EXEC_BUSY_PC = 0x100000D6
FAULT_HANDLER = 0x10000046
SLICE_S = 0.002
SEARCH_FUNCTIONS = (
    "_debug_run_to_first_fault",
    "_debug_check_first_fault_now",
    "_debug_collect_fault_handler_addresses",
    "_debug_is_terminal_halt_pc",
    "capture_sticky_pc",
)
# Present only once the search knows about boots that start in a slot.
OPTIONAL_NAMES = (
    "_debug_boot_entry",
    "_debug_slot_containing",
    "_debug_note_boot_entry",
    "_debug_handoff_observed",
)


def _load_search(namespace: dict) -> dict:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    wanted = set(SEARCH_FUNCTIONS) | set(OPTIONAL_NAMES)
    selected = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            selected.append(node)
        elif isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id in wanted
            for target in node.targets
        ):
            selected.append(node)
    found = {node.name for node in selected if isinstance(node, ast.FunctionDef)}
    assert set(SEARCH_FUNCTIONS) <= found
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"),
        namespace,
        namespace,
    )
    return namespace


def _load_runtime_function(name: str):
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == name
    ]
    assert len(selected) == 1, "runtime function {!r} is missing".format(name)
    namespace = {}
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"),
        namespace,
        namespace,
    )
    return namespace[name]


def test_debug_loop_detection_requires_a_terminal_instruction():
    repeated_terminal_pc = _load_runtime_function(
        "_debug_is_repeated_terminal_pc"
    )

    assert repeated_terminal_pc(0x100000DE, 0x100000DF, True)
    assert not repeated_terminal_pc(0x100000DE, 0x100000DF, False)
    assert not repeated_terminal_pc(0x100000DC, 0x100000DF, True)
    assert not repeated_terminal_pc(None, 0x100000DF, True)


def test_entry_fault_observer_defers_to_a_gdb_breakpoint_for_one_poll():
    defer_pause = _load_runtime_function("_debug_defer_entry_fault_pause")

    pending, pause = defer_pause(None, "cpu_exception(3)")
    assert pending == "cpu_exception(3)"
    assert pause is False

    pending, pause = defer_pause(pending, "cpu_exception(3)")
    assert pending == "cpu_exception(3)"
    assert pause is True

    assert defer_pause(pending, None) == (None, False)


class _ScriptedBoot:
    """A boot whose CPU state after each 2 ms slice comes from ``timeline``.

    ``timeline(slice_index)`` returns ``(pc, ipsr, vtor)``; slice 0 is the
    state at reset, before anything has run.
    """

    def __init__(self, timeline, *, success_pc_slot="exec", run_duration_s=0.1):
        self.timeline = timeline
        self.slice = 0
        self.prepares = 0
        self.slices_run = []
        self.block_hook = None
        self.pc = 0
        self.ipsr = 0
        self.vtor = 0
        self.paused = 0
        boot = self

        class Cpu:
            IsHalted = False
            IsLockedUp = False
            MaximumBlockSize = 64
            Model = "cortex-m4"

            @property
            def XProgramStatusRegister(self):
                return 0x61000000 | boot.ipsr

            def GetRegisterUnsafe(self, index):
                assert index == 15
                return boot.pc

            def SetHookAtBlockBegin(self, hook):
                boot.block_hook = hook

            def ClearHookAtBlockBegin(self):
                boot.block_hook = None

        class Bus:
            def ReadDoubleWord(self, address):
                if address == 0xE000ED08:
                    return boot.vtor
                if address == 0xE000ED28:
                    return 0x00010000 if boot.ipsr else 0
                if address == EXEC_BASE + 12:
                    return FAULT_HANDLER | 1
                return 0

            def ReadWord(self, address):
                return 0xBF00  # nop: nothing here is a halt loop

        class Machine:
            def __getitem__(self, name):
                assert name == "sysbus.cpu"
                return boot.cpu

        class Monitor:
            Machine = None

            def Parse(self, command):
                if command == "machine Pause":
                    boot.paused += 1

        self.cpu = Cpu()
        monitor = Monitor()
        monitor.Machine = Machine()
        sticky_vtor = {"value": 0, "slot": None, "captured": False}
        sticky_pc = {"value": 0, "slot": None, "captured": False}

        def arm_vtor_watchpoint():
            sticky_vtor.update(value=0, slot=None, captured=False)
            sticky_pc.update(value=0, slot=None, captured=False)

        def run_for(cpu_ref, duration, watchdog_timeout_s, label=""):
            assert float(duration) == SLICE_S
            boot.slice += 1
            boot.slices_run[-1] += 1
            boot._apply()
            if boot.block_hook is not None:
                boot.block_hook(cpu_ref, boot.pc)
            return None

        self.namespace = _load_search(
            {
                "monitor": monitor,
                "bus": Bus(),
                "as_int": int,
                "slot_ranges": {
                    "exec": (EXEC_BASE, EXEC_BASE + 0x1000),
                    "staging": (EXEC_BASE + 0x1000, EXEC_BASE + 0x2000),
                },
                "success_pc_slot": success_pc_slot,
                "success_vector_offset": 0,
                "bootloader_entry": EXEC_BASE,
                "sticky_vtor": sticky_vtor,
                "sticky_pc": sticky_pc,
                "arm_vtor_watchpoint": arm_vtor_watchpoint,
                "disarm_vtor_watchpoint": lambda: None,
                "parse_duration_seconds": lambda default=2.0: run_duration_s,
                "runfor_watchdog_timeout_s": 300.0,
                "_run_for_with_watchdog": run_for,
                "_cpu_supports_fault_status_registers": lambda cpu_ref=None: True,
                "check_console_fatal": lambda: None,
                "evaluate_boot_outcome": lambda *args, **kwargs: (
                    "memory_checks_unmet", None, {},
                ),
            }
        )

    def _apply(self):
        self.pc, self.ipsr, self.vtor = self.timeline(self.slice)

    def prepare(self):
        self.prepares += 1
        self.slice = 0
        self.slices_run.append(0)
        self.cpu.IsHalted = False
        self._apply()

    def search(self):
        return self.namespace["_debug_run_to_first_fault"](self.prepare)


def _reset_entry_timeline(fault_slice, *, vtor_from_slice=None):
    """Image entered at reset: in the exec slot throughout, HardFault late."""

    def timeline(index):
        vtor = EXEC_BASE if vtor_from_slice is not None and index >= vtor_from_slice else 0
        if index == 0:
            return EXEC_RESET_PC, 0, 0
        if fault_slice is not None and index >= fault_slice:
            return FAULT_HANDLER, 3, vtor
        return EXEC_BUSY_PC + 2 * (index % 4), 0, vtor

    return timeline


def _boot_stage_timeline(handoff_slice, fault_slice, *, by_vtor):
    """Boot stage outside every slot that hands off to exec, which faults later."""

    def timeline(index):
        if index < handoff_slice:
            return BOOT_STAGE_RESET_PC + 2 * (index % 8), 0, 0
        vtor = EXEC_BASE if by_vtor else 0
        if index >= fault_slice:
            return FAULT_HANDLER, 3, vtor
        return EXEC_BUSY_PC, 0, vtor

    return timeline


def test_fault_after_reset_entry_into_success_slot_is_reported():
    boot = _ScriptedBoot(_reset_entry_timeline(fault_slice=40))

    assert boot.search() == "cpu_exception(3)"

    # Search pass, then a replay that stops in the slice holding the fault.
    assert boot.slices_run == [40, 40]
    assert boot.pc == FAULT_HANDLER
    assert boot.cpu.IsHalted is True
    assert boot.block_hook is None
    assert boot.cpu.MaximumBlockSize == 64


def test_image_that_points_vtor_at_its_own_slot_is_still_watched():
    boot = _ScriptedBoot(_reset_entry_timeline(fault_slice=40, vtor_from_slice=1))

    assert boot.search() == "cpu_exception(3)"
    assert boot.slices_run == [40, 40]


def test_reset_entry_without_fault_is_watched_for_the_whole_boot_window():
    boot = _ScriptedBoot(_reset_entry_timeline(fault_slice=None), run_duration_s=1.2)

    with pytest.raises(RuntimeError, match="no fault occurred during boot"):
        boot.search()

    assert boot.slices_run == [int(1.2 / SLICE_S) + 50]


@pytest.mark.parametrize("by_vtor", [False, True], ids=["pc", "vtor"])
def test_boot_stage_handoff_still_ends_the_search(by_vtor):
    boot = _ScriptedBoot(
        _boot_stage_timeline(handoff_slice=5, fault_slice=40, by_vtor=by_vtor)
    )

    with pytest.raises(RuntimeError, match="no fault occurred during boot"):
        boot.search()

    assert boot.slices_run == [5]


def test_fault_in_the_boot_stage_is_reported_before_any_handoff():
    def timeline(index):
        if index >= 7:
            return 0x00001CFC, 3, 0
        return BOOT_STAGE_RESET_PC + 2 * (index % 8), 0, 0

    boot = _ScriptedBoot(timeline)

    assert boot.search() == "cpu_exception(3)"
    assert boot.slices_run == [7, 7]


def test_vtor_only_profile_entered_at_reset_is_watched_past_its_own_vtor_write():
    boot = _ScriptedBoot(
        _reset_entry_timeline(fault_slice=40, vtor_from_slice=3),
        success_pc_slot=None,
    )

    assert boot.search() == "cpu_exception(3)"


def _live_tools():
    renode_test = os.environ.get("RENODE_TEST", "").strip()
    if not renode_test:
        return None, "set RENODE_TEST to a renode-test executable to run the live checks"
    resolved = renode_test if os.path.isabs(renode_test) else shutil.which(renode_test)
    if not resolved or not os.path.exists(resolved):
        return None, "RENODE_TEST does not name an executable"
    if shutil.which("arm-none-eabi-gcc") is None:
        return None, "arm-none-eabi-gcc is not installed"
    if not any(shutil.which(name) for name in ("arm-none-eabi-gdb", "gdb-multiarch")):
        return None, "neither arm-none-eabi-gdb nor gdb-multiarch is installed"
    return resolved, ""


def test_live_debug_rejects_an_occupied_port(tmp_path):
    renode_test, reason = _live_tools()
    if renode_test is None:
        pytest.skip(reason)
    subprocess.run(["make", "-C", str(FIXTURE), "clean", "all"], check=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        completed = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "debug_point.py"),
                "--profile", str(FIXTURE / "profile.yaml"),
                "--reproduction", '{"FAULT_POINTS_CSV":"4","FAULT_TYPE_CSV":"w"}',
                "--port", str(port),
                "--renode-test", renode_test,
                "--timeout", "5",
                "--output", str(tmp_path / "debug.json"),
                "--ex", "continue",
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=90, check=False,
        )
    diagnostic = completed.stdout + completed.stderr
    assert completed.returncode == 2, diagnostic
    assert f"failed to start Renode GDB server on port {port}" in completed.stderr, diagnostic
    assert "target remote" not in completed.stdout, diagnostic


def test_live_debug_sessions_on_the_reset_entry_fixture(tmp_path):
    renode_test, reason = _live_tools()
    if renode_test is None:
        pytest.skip(reason)
    subprocess.run(["make", "-C", str(FIXTURE), "clean", "all"], check=True)
    completed = subprocess.run(
        [
            sys.executable,
            str(ROOT / "tests" / "run_debug_reset_entry.py"),
            "--renode-test", renode_test,
            "--output-dir", str(tmp_path / "debug_reset_entry"),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
