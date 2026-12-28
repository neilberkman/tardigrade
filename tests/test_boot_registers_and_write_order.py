#!/usr/bin/env python3
"""Unit tests for boot_registers and write_order_constraints features."""

from __future__ import annotations

import ast
import copy
import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"

import sys

sys.path.insert(0, str(SCRIPTS))

from fault_inject import FaultResult  # noqa: E402
from invariants import (  # noqa: E402
    InvariantViolation,
    check_boot_registers_match,
    run_invariants,
)
from profile_loader import (  # noqa: E402
    BootRegisterDef,
    BootRegisterPreWrite,
    ProfileError,
    WriteOrderConstraint,
    load_profile,
)

# Inline import of audit function
from result_checks import _evaluate_invariants, check_write_order_constraints  # noqa: E402
from audit_bootloader import _validate_pre_calibration_profile  # noqa: E402
from sweep import validate_runtime_fault_mode_compat  # noqa: E402


class BootRegistersProfileParsingTest(unittest.TestCase):
    """Test YAML parsing of boot_registers and boot_register_values."""

    def _write_profile(self, tempdir: Path, body: str) -> Path:
        path = tempdir / "profile.yaml"
        path.write_text(textwrap.dedent(body), encoding="utf-8")
        return path

    def test_boot_registers_parses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_boot_regs
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                boot_registers:
                  - { address: 0xE000ED94, name: "MPU_CTRL" }
                  - { address: 0xE000ED98, name: "MPU_RNR" }
                success_criteria:
                  vtor_in_slot: exec
                  boot_register_values:
                    MPU_CTRL: 0x00000005
                invariants:
                  - boot_registers_match
                expect:
                  should_find_issues: false
                """,
            )
            profile = load_profile(profile_path)
            self.assertEqual(len(profile.boot_registers), 2)
            self.assertEqual(profile.boot_registers[0].name, "MPU_CTRL")
            self.assertEqual(profile.boot_registers[0].address, 0xE000ED94)
            self.assertEqual(profile.boot_registers[1].name, "MPU_RNR")
            self.assertEqual(profile.boot_registers[1].address, 0xE000ED98)
            self.assertEqual(
                profile.success_criteria.boot_register_values,
                {"MPU_CTRL": 0x00000005},
            )

    def test_boot_registers_empty_parses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_no_boot_regs
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                """,
            )
            profile = load_profile(profile_path)
            self.assertEqual(profile.boot_registers, [])
            self.assertEqual(profile.success_criteria.boot_register_values, {})

    def test_boot_registers_robot_vars(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_robot_vars
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                boot_registers:
                  - { address: 0xE000ED94, name: "MPU_CTRL" }
                  - { address: 0xE000EDA0, name: "MPU_RASR" }
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                """,
            )
            profile = load_profile(profile_path)
            robot_vars = profile.robot_vars(ROOT)
            boot_reg_var = [v for v in robot_vars if v.startswith("BOOT_REGISTERS:")]
            self.assertEqual(len(boot_reg_var), 1)
            self.assertIn("0xE000ED94=MPU_CTRL", boot_reg_var[0])
            self.assertIn("0xE000EDA0=MPU_RASR", boot_reg_var[0])

    def test_boot_registers_invalid_type_raises(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_bad_regs
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                boot_registers: "not_a_list"
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                """,
            )
            with self.assertRaises(ProfileError):
                load_profile(profile_path)


class BootRegistersInvariantTest(unittest.TestCase):
    """Test the check_boot_registers_match invariant."""

    def _make_result(self, boot_outcome: str = "success") -> FaultResult:
        return FaultResult(
            fault_at=42,
            boot_outcome=boot_outcome,
            boot_slot="exec",
            nvm_state={},
            raw_log="",
        )

    def test_matching_registers_passes(self) -> None:
        result = self._make_result()
        signals = {
            "boot_register_snapshot": {
                "MPU_CTRL": "0x00000005",
                "MPU_RASR": "0x1700003F",
            },
        }
        expected = {"MPU_CTRL": 0x00000005, "MPU_RASR": 0x1700003F}
        # Should not raise.
        check_boot_registers_match(
            result,
            boot_register_values=expected,
            result_signals=signals,
        )

    def test_mismatched_register_raises(self) -> None:
        result = self._make_result()
        signals = {
            "boot_register_snapshot": {
                "MPU_CTRL": "0x00000000",
            },
        }
        expected = {"MPU_CTRL": 0x00000005}
        with self.assertRaises(InvariantViolation) as ctx:
            check_boot_registers_match(
                result,
                boot_register_values=expected,
                result_signals=signals,
            )
        self.assertEqual(ctx.exception.invariant_name, "boot_registers_match")
        self.assertIn("MPU_CTRL", ctx.exception.description)

    def test_missing_register_raises(self) -> None:
        result = self._make_result()
        signals = {"boot_register_snapshot": {}}
        expected = {"MPU_CTRL": 0x00000005}
        with self.assertRaises(InvariantViolation):
            check_boot_registers_match(
                result,
                boot_register_values=expected,
                result_signals=signals,
            )

    def test_no_snapshot_skips(self) -> None:
        result = self._make_result()
        signals = {}
        expected = {"MPU_CTRL": 0x00000005}
        # Should not raise -- no snapshot means nothing to check.
        check_boot_registers_match(
            result,
            boot_register_values=expected,
            result_signals=signals,
        )

    def test_no_boot_skips(self) -> None:
        result = self._make_result(boot_outcome="no_boot")
        signals = {
            "boot_register_snapshot": {"MPU_CTRL": "0x00000000"},
        }
        expected = {"MPU_CTRL": 0x00000005}
        # Should not raise -- device didn't boot.
        check_boot_registers_match(
            result,
            boot_register_values=expected,
            result_signals=signals,
        )

    def test_no_expected_values_skips(self) -> None:
        result = self._make_result()
        signals = {
            "boot_register_snapshot": {"MPU_CTRL": "0x00000000"},
        }
        # Should not raise -- no expected values configured.
        check_boot_registers_match(result, result_signals=signals)

    def test_invariant_via_run_invariants(self) -> None:
        result = self._make_result()
        signals = {
            "boot_register_snapshot": {"MPU_CTRL": "0x00000000"},
        }
        expected = {"MPU_CTRL": 0x00000005}
        violations = run_invariants(
            result,
            [check_boot_registers_match],
            boot_register_values=expected,
            result_signals=signals,
        )
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].invariant_name, "boot_registers_match")


class WriteOrderConstraintsProfileParsingTest(unittest.TestCase):
    """Test YAML parsing of write_order_constraints."""

    def _write_profile(self, tempdir: Path, body: str) -> Path:
        path = tempdir / "profile.yaml"
        path.write_text(textwrap.dedent(body), encoding="utf-8")
        return path

    def test_write_order_constraints_parses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_woc
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                write_order_constraints:
                  - first: { start: 0x70100, size: 256 }
                    then: { start: 0x70000, size: 256 }
                    label: inactive_before_active
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                """,
            )
            profile = load_profile(profile_path)
            self.assertEqual(len(profile.write_order_constraints), 1)
            c = profile.write_order_constraints[0]
            self.assertEqual(c.first_start, 0x70100)
            self.assertEqual(c.first_size, 256)
            self.assertEqual(c.then_start, 0x70000)
            self.assertEqual(c.then_size, 256)
            self.assertEqual(c.label, "inactive_before_active")

    def test_no_constraints_defaults_empty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_no_woc
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                """,
            )
            profile = load_profile(profile_path)
            self.assertEqual(profile.write_order_constraints, [])


class WriteOrderConstraintsCheckTest(unittest.TestCase):
    """Test check_write_order_constraints with synthetic trace data."""

    def _constraint(
        self,
        first_start: int,
        first_size: int,
        then_start: int,
        then_size: int,
        label: str = "test",
    ) -> WriteOrderConstraint:
        return WriteOrderConstraint(
            first_start=first_start,
            first_size=first_size,
            then_start=then_start,
            then_size=then_size,
            label=label,
        )

    def test_correct_order_passes(self) -> None:
        trace = [
            {"write_index": 0, "flash_offset": 0x70100, "value": 1},
            {"write_index": 1, "flash_offset": 0x70108, "value": 2},
            {"write_index": 2, "flash_offset": 0x70000, "value": 3},
            {"write_index": 3, "flash_offset": 0x70008, "value": 4},
        ]
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "inactive_first"),
        ]
        violations = check_write_order_constraints(trace, constraints)
        self.assertEqual(violations, [])

    def test_wrong_order_violates(self) -> None:
        trace = [
            {"write_index": 0, "flash_offset": 0x70000, "value": 1},
            {"write_index": 1, "flash_offset": 0x70100, "value": 2},
        ]
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "inactive_first"),
        ]
        violations = check_write_order_constraints(trace, constraints)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["label"], "inactive_first")
        self.assertEqual(violations[0]["status"], "violated")
        self.assertEqual(violations[0]["first_write_index"], 1)
        self.assertEqual(violations[0]["then_write_index"], 0)

    def test_only_first_written_passes(self) -> None:
        trace = [
            {"write_index": 0, "flash_offset": 0x70100, "value": 1},
        ]
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "test"),
        ]
        violations = check_write_order_constraints(trace, constraints)
        self.assertEqual(violations, [])

    def test_only_then_written_violates(self) -> None:
        trace = [
            {"write_index": 0, "flash_offset": 0x70000, "value": 1},
        ]
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "test"),
        ]
        violations = check_write_order_constraints(trace, constraints)
        self.assertEqual(len(violations), 1)
        self.assertIn("never written", violations[0]["reason"])

    def test_neither_written_passes(self) -> None:
        trace = [
            {"write_index": 0, "flash_offset": 0x90000, "value": 1},
        ]
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "test"),
        ]
        violations = check_write_order_constraints(trace, constraints)
        self.assertEqual(violations, [])

    def test_same_index_passes(self) -> None:
        """When first and then are at the same write_index, treat as satisfied."""
        trace = [
            {"write_index": 5, "flash_offset": 0x70100, "value": 1},
            {"write_index": 5, "flash_offset": 0x70000, "value": 2},
        ]
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "test"),
        ]
        violations = check_write_order_constraints(trace, constraints)
        self.assertEqual(violations, [])

    def test_multiple_constraints(self) -> None:
        trace = [
            {"write_index": 0, "flash_offset": 0x70100, "value": 1},
            {"write_index": 1, "flash_offset": 0x70000, "value": 2},
            {"write_index": 2, "flash_offset": 0x80000, "value": 3},
            {"write_index": 3, "flash_offset": 0x80100, "value": 4},
        ]
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "first_ok"),
            self._constraint(0x80100, 256, 0x80000, 256, "second_bad"),
        ]
        violations = check_write_order_constraints(trace, constraints)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["label"], "second_bad")

    def test_empty_trace_passes(self) -> None:
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "test"),
        ]
        violations = check_write_order_constraints([], constraints)
        self.assertEqual(violations, [])

    def test_empty_constraints_passes(self) -> None:
        trace = [
            {"write_index": 0, "flash_offset": 0x70000, "value": 1},
        ]
        violations = check_write_order_constraints(trace, [])
        self.assertEqual(violations, [])


class BootRegisterPreWritesProfileParsingTest(unittest.TestCase):
    """Test YAML parsing of boot_register_pre_writes."""

    def _write_profile(self, tempdir: Path, body: str) -> Path:
        path = tempdir / "profile.yaml"
        path.write_text(textwrap.dedent(body), encoding="utf-8")
        return path

    def test_pre_writes_parses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_pre_writes
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                boot_register_pre_writes:
                  - { address: 0xE000ED98, value: 0x00000000 }
                  - { address: 0xE000ED00, value: 0x00000001 }
                boot_registers:
                  - { address: 0xE000ED94, name: "MPU_CTRL" }
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                """,
            )
            profile = load_profile(profile_path)
            self.assertEqual(len(profile.boot_register_pre_writes), 2)
            self.assertEqual(profile.boot_register_pre_writes[0].address, 0xE000ED98)
            self.assertEqual(profile.boot_register_pre_writes[0].value, 0x00000000)
            self.assertEqual(profile.boot_register_pre_writes[1].address, 0xE000ED00)
            self.assertEqual(profile.boot_register_pre_writes[1].value, 0x00000001)

    def test_no_pre_writes_defaults_empty(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_no_pre_writes
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                """,
            )
            profile = load_profile(profile_path)
            self.assertEqual(profile.boot_register_pre_writes, [])

    def test_pre_writes_robot_vars(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_pre_writes_rv
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                boot_register_pre_writes:
                  - { address: 0xE000ED98, value: 0x00000000 }
                boot_registers:
                  - { address: 0xE000ED94, name: "MPU_CTRL" }
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                """,
            )
            profile = load_profile(profile_path)
            robot_vars = profile.robot_vars(ROOT)
            pw_var = [v for v in robot_vars if v.startswith("BOOT_REGISTER_PRE_WRITES:")]
            self.assertEqual(len(pw_var), 1)
            self.assertIn("0xE000ED98=0x00000000", pw_var[0])

    def test_pre_writes_invalid_type_raises(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_bad_pre_writes
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                boot_register_pre_writes: "not_a_list"
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                """,
            )
            with self.assertRaises(ProfileError):
                load_profile(profile_path)

    def test_pre_writes_missing_value_raises(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_bad_pre_writes2
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                boot_register_pre_writes:
                  - { address: 0xE000ED98 }
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                """,
            )
            with self.assertRaises(ProfileError):
                load_profile(profile_path)


class BidirectionalWriteOrderConstraintParsingTest(unittest.TestCase):
    """Test YAML parsing of bidirectional write_order_constraints."""

    def _write_profile(self, tempdir: Path, body: str) -> Path:
        path = tempdir / "profile.yaml"
        path.write_text(textwrap.dedent(body), encoding="utf-8")
        return path

    def test_bidirectional_parses(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_bidir_woc
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                write_order_constraints:
                  - first: { start: 0x70100, size: 256 }
                    then: { start: 0x70000, size: 256 }
                    bidirectional: true
                    label: "no_interleave"
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                """,
            )
            profile = load_profile(profile_path)
            self.assertEqual(len(profile.write_order_constraints), 1)
            c = profile.write_order_constraints[0]
            self.assertTrue(c.bidirectional)
            self.assertEqual(c.label, "no_interleave")

    def test_bidirectional_defaults_false(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_default_bidir
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                write_order_constraints:
                  - first: { start: 0x70100, size: 256 }
                    then: { start: 0x70000, size: 256 }
                    label: "strict"
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                """,
            )
            profile = load_profile(profile_path)
            c = profile.write_order_constraints[0]
            self.assertFalse(c.bidirectional)


class BidirectionalWriteOrderCheckTest(unittest.TestCase):
    """Test check_write_order_constraints with bidirectional mode."""

    def _constraint(
        self,
        first_start: int,
        first_size: int,
        then_start: int,
        then_size: int,
        label: str = "test",
        bidirectional: bool = False,
    ) -> WriteOrderConstraint:
        return WriteOrderConstraint(
            first_start=first_start,
            first_size=first_size,
            then_start=then_start,
            then_size=then_size,
            label=label,
            bidirectional=bidirectional,
        )

    def test_bidir_first_before_then_passes(self) -> None:
        """Normal order passes in bidirectional mode."""
        trace = [
            {"write_index": 0, "flash_offset": 0x70100, "value": 1},
            {"write_index": 1, "flash_offset": 0x70108, "value": 2},
            {"write_index": 2, "flash_offset": 0x70000, "value": 3},
            {"write_index": 3, "flash_offset": 0x70008, "value": 4},
        ]
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "bidir", bidirectional=True),
        ]
        violations = check_write_order_constraints(trace, constraints)
        self.assertEqual(violations, [])

    def test_bidir_then_before_first_passes(self) -> None:
        """Reverse order passes in bidirectional mode."""
        trace = [
            {"write_index": 0, "flash_offset": 0x70000, "value": 1},
            {"write_index": 1, "flash_offset": 0x70008, "value": 2},
            {"write_index": 2, "flash_offset": 0x70100, "value": 3},
            {"write_index": 3, "flash_offset": 0x70108, "value": 4},
        ]
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "bidir", bidirectional=True),
        ]
        violations = check_write_order_constraints(trace, constraints)
        self.assertEqual(violations, [])

    def test_bidir_interleaved_violates(self) -> None:
        """Interleaved writes violate in bidirectional mode."""
        trace = [
            {"write_index": 0, "flash_offset": 0x70100, "value": 1},
            {"write_index": 1, "flash_offset": 0x70000, "value": 2},
            {"write_index": 2, "flash_offset": 0x70108, "value": 3},
            {"write_index": 3, "flash_offset": 0x70008, "value": 4},
        ]
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "bidir", bidirectional=True),
        ]
        violations = check_write_order_constraints(trace, constraints)
        self.assertEqual(len(violations), 1)
        self.assertIn("interleaved", violations[0]["reason"])

    def test_bidir_only_one_region_passes(self) -> None:
        """Only one region written -- no interleaving possible."""
        trace = [
            {"write_index": 0, "flash_offset": 0x70000, "value": 1},
        ]
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "bidir", bidirectional=True),
        ]
        violations = check_write_order_constraints(trace, constraints)
        self.assertEqual(violations, [])

    def test_non_bidir_reverse_order_still_violates(self) -> None:
        """Non-bidirectional constraint still violates on reverse order."""
        trace = [
            {"write_index": 0, "flash_offset": 0x70000, "value": 1},
            {"write_index": 1, "flash_offset": 0x70008, "value": 2},
            {"write_index": 2, "flash_offset": 0x70100, "value": 3},
        ]
        constraints = [
            self._constraint(0x70100, 256, 0x70000, 256, "strict", bidirectional=False),
        ]
        violations = check_write_order_constraints(trace, constraints)
        self.assertEqual(len(violations), 1)


class HookFaultCommandDropTest(unittest.TestCase):
    """Test that command_drop is accepted in hook_fault.fault_types."""

    def _write_profile(self, tempdir: Path, body: str) -> Path:
        path = tempdir / "profile.yaml"
        path.write_text(textwrap.dedent(body), encoding="utf-8")
        return path

    def test_hook_bus_refuses_a_fault_it_cannot_apply(self) -> None:
        runner = SCRIPTS / "run_runtime_fault_sweep.py"
        tree = ast.parse(runner.read_text(encoding="utf-8"))
        bus_class = next(node for node in tree.body if isinstance(node, ast.ClassDef)
                         and node.name == "_FaultInjectingHookBus")
        namespace = {"as_int": int}
        exec(compile(ast.Module(body=[bus_class], type_ignores=[]), str(runner), "exec"), namespace)
        bus = namespace["_FaultInjectingHookBus"]
        with self.assertRaisesRegex(RuntimeError, "hook fault type s.*not implemented"):
            bus(object(), 0, "s")
        self.assertFalse(bus(object(), 0, "k").fired)

    def test_command_drop_accepted_in_hook_fault(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_hook_cmd_drop
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                fault_sweep:
                  boot_cycles: 2
                  boot_cycle_hook: examples/phase2_mram_parity/hook.py
                  hook_fault:
                    enabled: true
                    fault_types: [command_drop]
                """,
            )
            profile = load_profile(profile_path)
            self.assertIn("command_drop", profile.fault_sweep.hook_fault.fault_types)


class HookFaultMultiFaultWarningTest(unittest.TestCase):
    """Test that enabling both hook_fault and multi_fault produces a warning."""

    def _write_profile(self, tempdir: Path, body: str) -> Path:
        path = tempdir / "profile.yaml"
        path.write_text(textwrap.dedent(body), encoding="utf-8")
        return path

    def test_hook_and_multi_fault_warns(self) -> None:
        import warnings as _warnings

        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_hook_multi_warn
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                fault_sweep:
                  boot_cycles: 2
                  boot_cycle_hook: examples/phase2_mram_parity/hook.py
                  hook_fault:
                    enabled: true
                    fault_types: [power_loss]
                  multi_fault:
                    enabled: true
                """,
            )
            with _warnings.catch_warnings(record=True) as caught:
                _warnings.simplefilter("always")
                load_profile(profile_path)
            msgs = [str(w.message) for w in caught]
            self.assertTrue(
                any("hook_fault and multi_fault" in m for m in msgs),
                "Expected warning about hook_fault + multi_fault interaction, "
                "got: {}".format(msgs),
            )

    def test_hook_only_no_warning(self) -> None:
        import warnings as _warnings

        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            profile_path = self._write_profile(
                tempdir,
                """
                schema_version: 1
                name: test_hook_only
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                success_criteria:
                  vtor_in_slot: exec
                expect:
                  should_find_issues: false
                fault_sweep:
                  boot_cycles: 2
                  boot_cycle_hook: examples/phase2_mram_parity/hook.py
                  hook_fault:
                    enabled: true
                    fault_types: [power_loss]
                """,
            )
            with _warnings.catch_warnings(record=True) as caught:
                _warnings.simplefilter("always")
                load_profile(profile_path)
            msgs = [str(w.message) for w in caught]
            self.assertFalse(
                any("hook_fault and multi_fault" in m for m in msgs),
                "Should not warn when multi_fault is not enabled, "
                "got: {}".format(msgs),
            )


_REGISTER_TARGET = {
    "platform": "platforms/cortex_m4_flash_fast.repl",
    "flash_backend": "faultFlash",
    "bootloader": {
        "elf": "examples/vulnerable_ota/firmware.elf",
        "entry": 0x10000000,
    },
    "memory": {
        "sram": {"start": 0x20000000, "end": 0x20020000},
        "write_granularity": 4,
        "slots": {
            "exec": {"base": 0x10000000, "size": 0x2000},
            "staging": {"base": 0x10002000, "size": 0x2000},
        },
    },
    "images": {"staging": "examples/vulnerable_ota/firmware.bin"},
}
_EXPECTED_REGISTER = {"mpu_ctrl": 0x00000007}


def _register_profile(**fields) -> dict:
    """An execute-mode profile that captures ``mpu_ctrl`` and expects its value."""
    profile = {
        "schema_version": 1,
        "name": "boot_register_values",
        **copy.deepcopy(_REGISTER_TARGET),
        "boot_registers": [{"address": 0xE000ED94, "name": "mpu_ctrl"}],
        "success_criteria": {
            "vtor_in_slot": "exec",
            "boot_register_values": dict(_EXPECTED_REGISTER),
        },
        "invariants": ["boot_registers_match"],
        "expect": {"should_find_issues": False},
    }
    profile.update(fields)
    return profile


def _sequence_profile(*, top=None, clean=None, faulted=None, **fields) -> dict:
    """A two-phase update sequence; each argument is that block's register values."""

    def criteria(values):
        # A clean phase names the image it leaves in the exec slot.
        block = {"vtor_in_slot": "exec", "expected_image": "staging"}
        if values:
            block["boot_register_values"] = dict(values)
        return block

    phases = [
        {"name": "first_update", "fault_injection": False},
        {"name": "second_update", "fault_injection": True},
    ]
    for phase, values in zip(phases, (clean, faulted), strict=True):
        phase["images"] = {"staging": "examples/vulnerable_ota/firmware.bin"}
        if values is not None:
            phase["success_criteria"] = criteria(values)
    return _register_profile(
        success_criteria=criteria(top),
        fault_sweep={
            "mode": "runtime",
            "evaluation_mode": "execute",
            "fault_types": ["power_loss"],
        },
        update_sequence=phases,
        **fields,
    )


def _component_profile(*, top=None, component=None, component_sweep=None, **fields) -> dict:
    """Two components; ``component`` is the first one's register values."""

    def criteria(values):
        block = {"vtor_in_slot": "exec"}
        if values:
            block["boot_register_values"] = dict(values)
        return block

    components = [
        {"name": name, **copy.deepcopy(_REGISTER_TARGET), "success_criteria": criteria(None)}
        for name in ("mcu_a", "mcu_b")
    ]
    components[0]["success_criteria"] = criteria(component)
    if component_sweep is not None:
        components[0]["fault_sweep"] = component_sweep
    return _register_profile(
        success_criteria=criteria(top),
        multi_component={"fault_matrix": "cross_product", "components": components},
        **fields,
    )


class BootRegisterValuesComparedTest(unittest.TestCase):
    """A profile that sets expected register values loads only when a row is compared with them."""

    def _load(self, profile: dict):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "profile.yaml"
            path.write_text(yaml.safe_dump(profile, sort_keys=False), encoding="utf-8")
            return load_profile(path)

    def _refused(self, profile: dict, message: str) -> None:
        with self.assertRaisesRegex(ProfileError, message):
            self._load(profile)

    def test_values_load_with_the_invariant_a_captured_register_and_execute_mode(self) -> None:
        profile = self._load(_register_profile())
        self.assertEqual(profile.success_criteria.boot_register_values, _EXPECTED_REGISTER)
        self.assertEqual(profile.fault_sweep.evaluation_mode, "execute")

    def test_values_load_under_the_strict_preset(self) -> None:
        profile = self._load(_register_profile(invariants=["strict"]))
        self.assertEqual(profile.success_criteria.boot_register_values, _EXPECTED_REGISTER)

    def test_values_are_refused_without_the_invariant(self) -> None:
        for invariants in ([], ["slot_integrity"], ["default"]):
            with self.subTest(invariants=invariants):
                self._refused(
                    _register_profile(invariants=invariants),
                    r"^success_criteria\.boot_register_values requires "
                    r"boot_registers_match under invariants",
                )

    def test_a_value_is_refused_when_no_boot_register_has_its_name(self) -> None:
        profile = _register_profile()
        profile["success_criteria"]["boot_register_values"]["mpu_rasr"] = 0x1700003F
        self._refused(
            profile,
            r"^success_criteria\.boot_register_values\.mpu_rasr: no boot_registers "
            r"entry has this name.*\(boot_registers names: mpu_ctrl\)",
        )

    def test_values_are_refused_without_boot_registers(self) -> None:
        profile = _register_profile()
        del profile["boot_registers"]
        self._refused(
            profile,
            r"^success_criteria\.boot_register_values\.mpu_ctrl: no boot_registers "
            r"entry has this name.*\(boot_registers names: none\)",
        )

    def test_values_are_refused_under_state_evaluation(self) -> None:
        self._refused(
            _register_profile(fault_sweep={"evaluation_mode": "state"}),
            r"^success_criteria\.boot_register_values requires "
            r"fault_sweep\.evaluation_mode 'execute'",
        )

    def test_values_are_refused_on_a_platform_that_defaults_to_state_evaluation(self) -> None:
        profile = _register_profile(
            platform="platforms/cortex_m0_nvm.repl", flash_backend="nvm_ctrl"
        )
        profile["memory"]["write_granularity"] = 8
        self._refused(
            profile,
            r"^success_criteria\.boot_register_values requires "
            r"fault_sweep\.evaluation_mode 'execute'",
        )

    def test_an_audit_switched_to_state_evaluation_is_refused(self) -> None:
        profile = self._load(_register_profile())
        validate_runtime_fault_mode_compat(profile, "execute")
        with self.assertRaisesRegex(
            ProfileError,
            r"success_criteria\.boot_register_values requires evaluation_mode 'execute'",
        ):
            _validate_pre_calibration_profile(
                profile, ROOT, eval_mode="state", strict=False
            )

    def test_an_update_sequence_compares_the_values_its_fault_phase_inherits(self) -> None:
        profile = self._load(_sequence_profile(top=_EXPECTED_REGISTER))
        self.assertEqual(profile.success_criteria.boot_register_values, _EXPECTED_REGISTER)
        self._refused(
            _sequence_profile(top=_EXPECTED_REGISTER, invariants=[]),
            r"^success_criteria\.boot_register_values requires boot_registers_match",
        )

    def test_an_update_sequence_compares_the_values_of_its_fault_phase(self) -> None:
        profile = self._load(_sequence_profile(clean={}, faulted=_EXPECTED_REGISTER))
        self.assertEqual(profile.success_criteria.boot_register_values, _EXPECTED_REGISTER)
        self._refused(
            _sequence_profile(clean={}, faulted=_EXPECTED_REGISTER, invariants=[]),
            r"^update_sequence\[1\]\.success_criteria\.boot_register_values requires "
            r"boot_registers_match",
        )

    def test_values_in_a_clean_phase_of_an_update_sequence_are_refused(self) -> None:
        self._refused(
            _sequence_profile(clean=_EXPECTED_REGISTER),
            r"^update_sequence\[0\]\.success_criteria\.boot_register_values is "
            r"compared with no row: the rows of an update_sequence profile",
        )

    def test_top_level_values_are_refused_when_the_fault_phase_has_its_own_criteria(self) -> None:
        self._refused(
            _sequence_profile(top=_EXPECTED_REGISTER, faulted={}),
            r"^success_criteria\.boot_register_values is compared with no row: "
            r"the rows of an update_sequence profile",
        )

    def test_component_values_load_and_are_checked(self) -> None:
        profile = self._load(_component_profile(component=_EXPECTED_REGISTER))
        self.assertEqual(
            profile.component_profiles()[0].success_criteria.boot_register_values,
            _EXPECTED_REGISTER,
        )
        self._refused(
            _component_profile(component=_EXPECTED_REGISTER, invariants=[]),
            r"^multi_component\.mcu_a\.success_criteria\.boot_register_values "
            r"requires boot_registers_match",
        )
        self._refused(
            _component_profile(component=_EXPECTED_REGISTER, boot_registers=[]),
            r"^multi_component\.mcu_a\.success_criteria\.boot_register_values"
            r"\.mpu_ctrl: no boot_registers entry has this name",
        )

    def test_component_values_are_refused_under_the_components_state_evaluation(self) -> None:
        self._refused(
            _component_profile(
                component=_EXPECTED_REGISTER,
                component_sweep={"evaluation_mode": "state"},
            ),
            r"^multi_component\.mcu_a\.success_criteria\.boot_register_values "
            r"requires fault_sweep\.evaluation_mode 'execute'",
        )

    def test_top_level_values_of_a_multi_component_profile_are_refused(self) -> None:
        self._refused(
            _component_profile(top=_EXPECTED_REGISTER),
            r"^success_criteria\.boot_register_values is compared with no row: "
            r"the rows of a multi_component profile",
        )


if __name__ == "__main__":
    unittest.main()


class BootRegisterValuesDecideNoBootTest(unittest.TestCase):
    """Expected register values are compared after a boot; they are not a check the boot waits for."""

    def _load(self, profile: dict):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "profile.yaml"
            path.write_text(yaml.safe_dump(profile, sort_keys=False), encoding="utf-8")
            return load_profile(path)

    def _profile(self, *, criteria: dict, sweep: dict | None = None) -> dict:
        fault_sweep = {"mode": "runtime", "evaluation_mode": "execute"}
        fault_sweep.update(sweep or {})
        return _register_profile(
            success_criteria={"boot_register_values": dict(_EXPECTED_REGISTER), **criteria},
            fault_sweep=fault_sweep,
        )

    def test_register_values_alone_do_not_make_a_boot_terminal_after_reset(self) -> None:
        with self.assertRaisesRegex(
            ProfileError,
            r"^success_criteria\.terminal_after_reset requires an observable "
            r"success_criteria check$",
        ):
            self._load(self._profile(criteria={"terminal_after_reset": True}))
        loaded = self._load(
            self._profile(criteria={"terminal_after_reset": True, "vtor_in_slot": "exec"})
        )
        self.assertTrue(loaded.success_criteria.terminal_after_reset)

    def test_register_values_alone_do_not_allow_a_fault_after_success(self) -> None:
        with self.assertRaisesRegex(
            ProfileError,
            r"^success_criteria\.allow_fault_after_success requires an observable "
            r"success_criteria check$",
        ):
            self._load(self._profile(criteria={"allow_fault_after_success": True}))
        loaded = self._load(
            self._profile(criteria={"allow_fault_after_success": True, "vtor_in_slot": "exec"})
        )
        self.assertTrue(loaded.success_criteria.allow_fault_after_success)

    def test_register_values_alone_do_not_stop_calibration(self) -> None:
        stop = {"calibration_stop": {"success_criteria": True}}
        with self.assertRaisesRegex(
            ProfileError,
            r"^fault_sweep\.calibration_stop\.success_criteria requires an observable "
            r"success_criteria check$",
        ):
            self._load(self._profile(criteria={}, sweep=stop))
        loaded = self._load(self._profile(criteria={"vtor_in_slot": "exec"}, sweep=stop))
        self.assertTrue(loaded.fault_sweep.calibration_stop.success_criteria)


def _boot(cycle: int, outcome: str, mpu_ctrl: str | None) -> dict:
    """One boot of a row as the runtime records it; ``mpu_ctrl`` None for no snapshot."""
    signals = {"vtor": "0x10000000"}
    if mpu_ctrl is not None:
        signals["boot_register_snapshot"] = {"mpu_ctrl": mpu_ctrl}
    return {"cycle": cycle, "boot_outcome": outcome, "boot_slot": "exec", "signals": signals}


def _row_of_boots(*boots: dict, judged: int = 0) -> dict:
    """A row whose own outcome and signals are those of ``boots[judged]``."""
    own = boots[judged]
    return {
        "fault_at": 3,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": own["boot_outcome"],
        "boot_slot": own["boot_slot"],
        "signals": dict(own["signals"]),
        "boot_cycles": [dict(boot) for boot in boots],
    }


class BootRegisterValuesOnBootCyclesTest(unittest.TestCase):
    """The expected values are compared with every boot a row recorded."""

    @classmethod
    def setUpClass(cls) -> None:
        profile = _register_profile(
            fault_sweep={"mode": "runtime", "evaluation_mode": "execute", "boot_cycles": 3}
        )
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "profile.yaml"
            path.write_text(yaml.safe_dump(profile, sort_keys=False), encoding="utf-8")
            cls.profile = load_profile(path)

    def _violations(self, row: dict) -> list:
        return _evaluate_invariants(row, self.profile)

    def test_matching_registers_on_every_cycle_pass(self) -> None:
        row = _row_of_boots(
            _boot(0, "success", "0x00000007"),
            _boot(1, "success", "0x00000007"),
            _boot(2, "success", "0x00000007"),
        )
        self.assertEqual(self._violations(row), [])

    def test_a_wrong_register_on_a_follow_up_cycle_is_a_violation(self) -> None:
        row = _row_of_boots(
            _boot(0, "success", "0x00000007"),
            _boot(1, "success", "0x00000007"),
            _boot(2, "success", "0x00000005"),
        )
        violations = self._violations(row)
        self.assertEqual([v["name"] for v in violations], ["boot_registers_match"])
        self.assertEqual(
            violations[0]["description"],
            "Boot register mismatch after fault: "
            "mpu_ctrl: expected 0x00000007, got 0x00000005 (boot cycle 2)",
        )
        self.assertEqual(
            violations[0]["details"]["mismatches"],
            [{
                "register": "mpu_ctrl",
                "expected": "0x00000007",
                "actual": "0x00000005",
                "boot_cycles": [2],
            }],
        )

    def test_a_follow_up_cycle_is_compared_when_the_first_boot_did_not_succeed(self) -> None:
        row = _row_of_boots(
            _boot(0, "no_boot", "0x00000000"),
            _boot(1, "success", "0x00000005"),
        )
        violations = self._violations(row)
        self.assertEqual([v["name"] for v in violations], ["boot_registers_match"])
        self.assertIn("got 0x00000005 (boot cycle 1)", violations[0]["description"])
        # The boot that did not succeed is not compared.
        self.assertNotIn("0x00000000", violations[0]["description"])

    def test_a_follow_up_cycle_that_did_not_succeed_is_not_compared(self) -> None:
        row = _row_of_boots(
            _boot(0, "success", "0x00000007"),
            _boot(1, "no_boot", "0x00000000"),
        )
        self.assertEqual(self._violations(row), [])

    def test_a_follow_up_cycle_without_a_snapshot_is_not_compared(self) -> None:
        row = _row_of_boots(
            _boot(0, "success", "0x00000007"),
            _boot(1, "success", None),
        )
        self.assertEqual(self._violations(row), [])

    def test_a_register_not_captured_on_a_follow_up_cycle_is_a_violation(self) -> None:
        row = _row_of_boots(
            _boot(0, "success", "0x00000007"),
            _boot(1, "success", "0x00000007"),
        )
        row["boot_cycles"][1]["signals"]["boot_register_snapshot"] = {}
        violations = self._violations(row)
        self.assertEqual(
            violations[0]["description"],
            "Boot register mismatch after fault: mpu_ctrl: not captured (boot cycle 1)",
        )

    def test_the_same_wrong_value_on_every_boot_is_reported_once(self) -> None:
        row = _row_of_boots(
            _boot(0, "success", "0x00000005"),
            _boot(1, "success", "0x00000005"),
        )
        violations = self._violations(row)
        self.assertEqual(len(violations), 1)
        self.assertEqual(
            violations[0]["description"],
            "Boot register mismatch after fault: mpu_ctrl: expected 0x00000007, got 0x00000005",
        )
        self.assertEqual(violations[0]["details"]["mismatches"][0]["boot_cycles"], [0, 1])

    def test_different_wrong_values_are_each_reported(self) -> None:
        row = _row_of_boots(
            _boot(0, "success", "0x00000005"),
            _boot(1, "success", "0x00000001"),
            _boot(2, "success", "0x00000001"),
        )
        violations = self._violations(row)
        self.assertEqual(
            violations[0]["description"],
            "Boot register mismatch after fault: "
            "mpu_ctrl: expected 0x00000007, got 0x00000005; "
            "mpu_ctrl: expected 0x00000007, got 0x00000001 (boot cycles 1, 2)",
        )

    def test_a_row_judged_by_its_last_boot_has_its_earlier_boots_compared(self) -> None:
        row = _row_of_boots(
            _boot(0, "success", "0x00000005"),
            _boot(1, "success", "0x00000007"),
            judged=1,
        )
        violations = self._violations(row)
        self.assertEqual(
            violations[0]["description"],
            "Boot register mismatch after fault: "
            "mpu_ctrl: expected 0x00000007, got 0x00000005 (boot cycle 0)",
        )

    def test_a_row_of_one_boot_reports_as_it_did(self) -> None:
        row = _row_of_boots(_boot(0, "success", "0x00000005"))
        del row["boot_cycles"]
        violations = self._violations(row)
        self.assertEqual(
            violations[0]["description"],
            "Boot register mismatch after fault: mpu_ctrl: expected 0x00000007, got 0x00000005",
        )
        self.assertEqual(
            violations[0]["details"]["mismatches"],
            [{"register": "mpu_ctrl", "expected": "0x00000007", "actual": "0x00000005"}],
        )
