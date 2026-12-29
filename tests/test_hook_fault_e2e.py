#!/usr/bin/env python3
"""E2E tests for hook_fault coverage.

Validates:
  1. command_drop in _FaultInjectingHookBus silently drops writes
  2. Hook fault profile loads correctly with all 3 fault types
  3. Fault plan generates hook fault points for each fault type
  4. Hook fault result structure includes hook-fault-specific metrics
"""

from __future__ import annotations

import sys
import unittest
import time
from types import SimpleNamespace
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from test_runtime_fault_sweep_loader import load_runtime_symbols  # noqa: E402
from profile_loader import load_profile  # noqa: E402
from fault_plan import build_fault_plan, CalibrationInputs  # noqa: E402
from fault_types import FAULT_TYPE_NAME_TO_CODE  # noqa: E402

HOOK_FAULT_PROFILE = ROOT / "profiles" / "esp_idf_ota_upgrade_hook_fault.yaml"


class FaultInjectingHookBusCommandDropTest(unittest.TestCase):
    """Test that command_drop ('k') silently drops writes in the hook bus."""

    @classmethod
    def setUpClass(cls):
        runtime = load_runtime_symbols(
            {"as_int", "_HookFaultStop", "_FaultInjectingHookBus"}, {}
        )
        cls._HookFaultStop = runtime["_HookFaultStop"]
        cls._HookBus = runtime["_FaultInjectingHookBus"]

    def _make_hook_bus(self, fault_at, fault_type):
        return self._HookBus(mock.MagicMock(), fault_at, fault_type)

    def test_command_drop_suppresses_write(self):
        """command_drop should NOT call the real bus write."""
        bus = self._make_hook_bus(fault_at=0, fault_type='k')
        # Should not raise — command_drop lets execution continue
        bus.WriteDoubleWord(0x1000, 0xDEADBEEF)
        # The real bus write should NOT have been called
        bus._bus.WriteDoubleWord.assert_not_called()
        self.assertTrue(bus.fired)
        self.assertEqual(bus.fault_address, 0x1000)

    def test_command_drop_accepts_hex_address(self):
        bus = self._make_hook_bus(fault_at=0, fault_type="k")
        bus.WriteDoubleWord("0x1000", 0xAA)
        bus._bus.WriteDoubleWord.assert_not_called()
        self.assertTrue(bus.fired)
        self.assertEqual(bus.fault_address, 0x1000)

    def test_command_drop_counts_byte_and_word_writes_together(self):
        bus = self._make_hook_bus(fault_at=1, fault_type="k")
        bus.WriteDoubleWord(0x1000, 0x11)
        bus.WriteByte(0x1004, 0x22)
        bus.WriteByte(0x1005, 0x33)
        bus._bus.WriteDoubleWord.assert_called_once_with(0x1000, 0x11)
        bus._bus.WriteByte.assert_called_once_with(0x1005, 0x33)
        self.assertEqual(bus.fault_address, 0x1004)
        self.assertEqual(bus.ops, 3)

    def test_command_drop_does_not_stop_execution(self):
        """command_drop should NOT raise _HookFaultStop."""
        bus = self._make_hook_bus(fault_at=0, fault_type='k')
        # This must not raise
        bus.WriteDoubleWord(0x1000, 0xAA)
        # Subsequent writes should pass through normally
        bus.WriteDoubleWord(0x2000, 0xBB)
        bus._bus.WriteDoubleWord.assert_called_once_with(0x2000, 0xBB)

    def test_power_loss_raises_stop(self):
        """power_loss should raise _HookFaultStop (contrasting command_drop)."""
        bus = self._make_hook_bus(fault_at=0, fault_type='w')
        with self.assertRaises(self._HookFaultStop):
            bus.WriteDoubleWord(0x1000, 0xAA)

    def test_bit_corruption_continues_execution(self):
        """bit_corruption should mutate value but NOT raise _HookFaultStop."""
        bus = self._make_hook_bus(fault_at=0, fault_type='b')
        # Should not raise — bit flip corrupts data but CPU keeps running
        bus.WriteDoubleWord(0x1000, 0x0000FFFF)
        # The real bus should have been called with a mutated value
        bus._bus.WriteDoubleWord.assert_called_once()
        written_val = bus._bus.WriteDoubleWord.call_args[0][1]
        self.assertNotEqual(written_val, 0x0000FFFF)
        self.assertTrue(bus.fired)
        # Subsequent writes should pass through normally
        bus._bus.reset_mock()
        bus.WriteDoubleWord(0x2000, 0xBB)
        bus._bus.WriteDoubleWord.assert_called_once_with(0x2000, 0xBB)

    def test_command_drop_only_fires_once(self):
        """After command_drop fires, subsequent writes pass through."""
        bus = self._make_hook_bus(fault_at=1, fault_type='k')
        # Write 0: passes through (not fault index)
        bus.WriteDoubleWord(0x1000, 0x11)
        bus._bus.WriteDoubleWord.assert_called_with(0x1000, 0x11)
        self.assertFalse(bus.fired)

        # Write 1: command_drop fires, write suppressed
        bus._bus.reset_mock()
        bus.WriteDoubleWord(0x2000, 0x22)
        bus._bus.WriteDoubleWord.assert_not_called()
        self.assertTrue(bus.fired)

        # Write 2: passes through (already fired)
        bus.WriteDoubleWord(0x3000, 0x33)
        bus._bus.WriteDoubleWord.assert_called_with(0x3000, 0x33)


class HookFaultProfileLoadTest(unittest.TestCase):
    """Test that the hook_fault profile loads and parses correctly."""

    def test_profile_loads(self):
        profile = load_profile(HOOK_FAULT_PROFILE)
        self.assertEqual(profile.name, "esp_idf_ota_upgrade_hook_fault")

    def test_hook_fault_enabled(self):
        profile = load_profile(HOOK_FAULT_PROFILE)
        hf = profile.fault_sweep.hook_fault
        self.assertTrue(hf.enabled)

    def test_hook_fault_types_parsed(self):
        profile = load_profile(HOOK_FAULT_PROFILE)
        hf = profile.fault_sweep.hook_fault
        self.assertEqual(
            sorted(hf.fault_types),
            ["bit_corruption", "command_drop", "power_loss"],
        )

    def test_hook_fault_max_points(self):
        profile = load_profile(HOOK_FAULT_PROFILE)
        hf = profile.fault_sweep.hook_fault
        self.assertEqual(hf.max_points, 15)

    def test_boot_cycle_hook_configured(self):
        profile = load_profile(HOOK_FAULT_PROFILE)
        self.assertTrue(profile.fault_sweep.boot_cycle_hook)
        self.assertIn("confirm_pending_verify.py", profile.fault_sweep.boot_cycle_hook)

    def test_boot_cycles_at_least_3(self):
        profile = load_profile(HOOK_FAULT_PROFILE)
        self.assertGreaterEqual(profile.fault_sweep.boot_cycles, 3)

    def test_hook_profile_is_campaign_only_by_default(self):
        """The hook_fault profile loads but is not in the default self-test corpus."""
        from self_test import discover_profiles
        discovered = {p.name for p in discover_profiles(ROOT)}
        self.assertNotIn(HOOK_FAULT_PROFILE.name, discovered)


class HookFaultPlanGenerationTest(unittest.TestCase):
    """Test that the fault planner generates hook fault points."""

    def _build_plan(self, quick=False):
        profile = load_profile(HOOK_FAULT_PROFILE)
        cal = CalibrationInputs(max_writes=10)
        plan = build_fault_plan(profile, cal, quick=quick)
        return profile, plan

    def _hook_entries(self, plan):
        """Extract hook fault entries as (fault_point, type_code) pairs."""
        if not plan.fault_types_list:
            return []
        return [
            (fp, ft)
            for fp, ft in zip(plan.fault_points, plan.fault_types_list)
            if ft.startswith("h:")
        ]

    def test_plan_includes_hook_fault_points(self):
        _, plan = self._build_plan()
        hook_points = self._hook_entries(plan)
        self.assertGreater(len(hook_points), 0, "No hook fault points generated")

    def test_plan_covers_all_three_hook_fault_types(self):
        _, plan = self._build_plan()
        hook_points = self._hook_entries(plan)

        # Extract the hook fault type codes (last component of h:N:code)
        hook_type_codes = set()
        for _, ft in hook_points:
            parts = ft.split(":")
            if len(parts) >= 3:
                hook_type_codes.add(parts[2])

        expected_codes = {
            FAULT_TYPE_NAME_TO_CODE["power_loss"],
            FAULT_TYPE_NAME_TO_CODE["bit_corruption"],
            FAULT_TYPE_NAME_TO_CODE["command_drop"],
        }
        self.assertEqual(
            hook_type_codes,
            expected_codes,
            "Hook fault plan missing types: {}".format(
                expected_codes - hook_type_codes
            ),
        )

    def test_plan_hook_point_count_respects_max_points(self):
        _, plan = self._build_plan()
        hook_points = self._hook_entries(plan)
        # max_points=15, 3 fault types => up to 15*3=45 hook points
        # Each fault index 0..14 gets 3 type variants
        self.assertEqual(len(hook_points), 15 * 3)

    def test_hook_plan_samples_within_measured_writes(self):
        import tempfile
        for measured in (0, 2, 9):
            for quick in (False, True):
                with self.subTest(measured=measured, quick=quick), tempfile.TemporaryDirectory() as directory:
                    profile = load_profile(HOOK_FAULT_PROFILE)
                    profile.fault_sweep.hook_fault.max_points = 5
                    counts = measure_hook_stage(Path(directory), measured, "h")
                    plan = build_fault_plan(
                        profile, CalibrationInputs(max_writes=10), quick=quick,
                        measure_stage=lambda request: counts,
                    )
                    points = [fp for fp, wire in self._hook_entries(plan)]
                    self.assertTrue(all(0 <= fp < min(measured, 5) for fp in points))
                    self.assertEqual(max(points, default=-1), min(measured, 5) - 1)
                    self.assertEqual(plan.secondary_stage_bounds[0]["measured"], measured)
                    self.assertEqual(plan.secondary_stage_bounds[0]["cap"], 5)


def measure_hook_stage(directory, writes, family):
    hook = directory / "confirm.py"
    hook.write_text("for index in range({}):\n    bus.WriteDoubleWord(0x1000 + 4 * index, index)\n".format(writes))
    cpu = SimpleNamespace(IsHalted=False, GetRegisterUnsafe=lambda reg: 0)
    names = {
        "_HookFaultStop", "_FaultInjectingHookBus", "run_boot_cycle_hook_fault",
        "run_hook_fault", "run_confirm_cycle_fault", "build_cycle_record",
        "_resolve_confirm_function_address",
    }
    runtime = load_runtime_symbols(names, {
        "_time": time, "boot_cycles": 3, "boot_cycle_hook": str(hook),
        "backend": {"kind": "fast", "data": SimpleNamespace()}, "as_int": int,
        "monitor": SimpleNamespace(Machine={"sysbus.cpu": cpu}, Parse=lambda command: None),
        "bus": mock.Mock(ReadDoubleWord=lambda address: 0),
        "get_effective_criteria": lambda code: {}, "log": lambda message: None,
        "restore_phase1_baseline": lambda: None, "reset_nvmc_for_recovery": lambda: None,
        "disarm_fault": lambda: None, "arm_vtor_watchpoint": lambda: None,
        "disarm_vtor_watchpoint": lambda: None,
        "run_until_done": lambda *args, **kwargs: {"reason": "vtor_captured"},
        "phase1_max_iters": lambda default_s: 100,
        "phase1_wall_timeout": lambda default_s: default_s,
        "get_total_writes": lambda: 0,
        "evaluate_boot_outcome": lambda *args, **kwargs: ("success", "exec", {}),
        "merge_stop_status_signals": lambda *args: None,
        "collect_semantic_state": lambda context: None,
        "_set_monitor_hook_var": lambda *args: None,
        "_probe_memory_context": lambda: {}, "success_vtor_slot": "exec",
        "resolve_symbol": lambda symbol: None, "resolve_symbols": lambda symbol: [],
        "_confirm_cycle_enabled": True, "_confirm_cycle_function": "0x0",
        "fmt_u32": lambda value: "0x{:08X}".format(value),
    })
    function = "run_hook_fault" if family == "h" else "run_confirm_cycle_fault"
    return runtime[function](0, measure_only=True)["stage_measurement"]


if __name__ == "__main__":
    unittest.main()
