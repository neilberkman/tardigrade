#!/usr/bin/env python3
"""Regression coverage for profile, planner, and runtime registry contracts."""

from __future__ import annotations

import base64
import ast
import contextlib
import io
import json
import os
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from fault_inject import BootloaderRegionConfig  # noqa: E402
from fault_plan import CalibrationInputs, build_fault_plan  # noqa: E402
from profile_loader import (  # noqa: E402
    InitialStateConfig,
    ProfileError,
    load_profile,
)
from renode_runner import profile_robot_timeout_minutes  # noqa: E402
from test_recovery_boot_path_parity import _load_sweep_defs  # noqa: E402


BASE_PROFILE = """
schema_version: 1
name: hardening_test
description: public regression fixture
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
fault_sweep:
  mode: runtime
  max_writes: 8
  fault_types: [power_loss]
expect:
  should_find_issues: false
"""


class ProfilePlannerHardeningTest(unittest.TestCase):
    def _load(self, suffix: str = "", *, strict: bool = False):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "profile.yaml"
            path.write_text(
                textwrap.dedent(BASE_PROFILE + "\n" + suffix),
                encoding="utf-8",
            )
            return load_profile(path, strict=strict)

    def test_unknown_main_fault_type_is_rejected(self) -> None:
        with self.assertRaisesRegex(ProfileError, "unknown_fault"):
            self._load(
                """
fault_sweep:
  fault_types: [unknown_fault]
"""
            )

    def test_explicit_empty_main_fault_types_disable_write_faults(self) -> None:
        profile = self._load(
            """
fault_sweep:
  mode: runtime
  max_writes: 8
  fault_types: []
  boot_cycles: 3
  boot_cycle_hook: examples/esp_idf_ota/hooks/confirm_pending_verify.py
  hook_fault:
    enabled: true
    fault_types: [power_loss]
    max_points: 2
"""
        )
        self.assertEqual(profile.fault_sweep.fault_types, [])
        plan = build_fault_plan(
            profile,
            CalibrationInputs(max_writes=8),
            quick=False,
        )
        self.assertEqual(plan.fault_types_list, ["h:0:w", "h:1:w"])

    def test_profile_name_accepts_safe_identifier_punctuation(self) -> None:
        profile = self._load('name: "Release-1.2_alpha"')
        self.assertEqual(profile.name, "Release-1.2_alpha")

    def test_initial_state_names_cannot_escape_work_directories(self) -> None:
        for strict in (False, True):
            with self.subTest(strict=strict), self.assertRaisesRegex(
                ProfileError,
                "initial_states.*safe identifier",
            ):
                self._load(
                    """
initial_states:
  - name: ../../outside
""",
                    strict=strict,
                )

    def test_profile_name_rejects_path_tokens(self) -> None:
        for value in ("../escape", "nested/escape", "nested\\escape"):
            with self.subTest(value=value), self.assertRaisesRegex(
                ProfileError,
                "name: expected safe identifier",
            ):
                self._load('name: "{}"'.format(value.replace("\\", "\\\\")))

    def test_quoted_false_boolean_is_rejected_even_in_strict_mode(self) -> None:
        with self.assertRaisesRegex(ProfileError, "expected boolean"):
            self._load(
                """
success_criteria:
  vtor_in_slot: exec
  image_hash: "false"
""",
                strict=True,
            )

    def test_quoted_false_campaign_enable_is_rejected(self) -> None:
        with self.assertRaisesRegex(ProfileError, "multi_fault.enabled.*boolean"):
            self._load(
                """
fault_sweep:
  mode: runtime
  max_writes: 8
  fault_types: [power_loss]
  multi_fault:
    enabled: "false"
"""
            )

    def test_strict_partial_staging_explicit_true_remains_enabled(self) -> None:
        profile = self._load(
            """
fault_sweep:
  mode: runtime
  max_writes: 8
  fault_types: [power_loss]
  partial_staging:
    enabled: true
""",
            strict=True,
        )
        self.assertEqual(profile.fault_sweep.partial_staging, {"enabled": True})

    def test_strict_partial_staging_explicit_false_is_disabled(self) -> None:
        profile = self._load(
            """
fault_sweep:
  mode: runtime
  max_writes: 8
  fault_types: [power_loss]
  partial_staging:
    enabled: false
""",
            strict=True,
        )
        self.assertIsNone(profile.fault_sweep.partial_staging)

    def test_strict_partial_staging_enabled_requires_boolean(self) -> None:
        with self.assertRaisesRegex(
            ProfileError,
            "partial_staging.enabled: expected boolean",
        ):
            self._load(
                """
fault_sweep:
  mode: runtime
  max_writes: 8
  fault_types: [power_loss]
  partial_staging:
    enabled: "false"
""",
                strict=True,
            )

    def test_multi_faults_per_run_has_resource_ceiling(self) -> None:
        with self.assertRaisesRegex(ProfileError, "max_faults_per_run exceeds"):
            self._load(
                """
fault_sweep:
  mode: runtime
  max_writes: 8
  fault_types: [power_loss]
  multi_fault:
    enabled: true
    max_faults_per_run: 65
"""
            )

    def test_explicit_multi_fault_sequences_cannot_exceed_max_pairs(self) -> None:
        with self.assertRaisesRegex(ProfileError, "exceeding max_pairs=1"):
            self._load(
                """
fault_sweep:
  mode: runtime
  max_writes: 8
  fault_types: [power_loss]
  multi_fault:
    enabled: true
    strategy: explicit
    max_pairs: 1
    sequences:
      - [0, 1]
      - [2, 3]
"""
            )

    def test_classification_only_fault_type_is_rejected(self) -> None:
        with self.assertRaisesRegex(ProfileError, "classification label"):
            self._load(
                """
fault_sweep:
  fault_types: [bootloader_region_write]
"""
            )

    def test_duplicate_fault_types_are_rejected(self) -> None:
        with self.assertRaisesRegex(ProfileError, "duplicate fault type"):
            self._load(
                """
fault_sweep:
  max_writes: 2
  fault_types: [power_loss, power_loss]
"""
            )

    def test_known_but_unsupported_phase2_type_is_rejected(self) -> None:
        with self.assertRaisesRegex(ProfileError, "unsupported recovery-phase"):
            self._load(
                """
fault_sweep:
  fault_types: [power_loss]
  phase2_fault:
    enabled: true
    fault_types: [command_drop]
"""
            )

    def test_phase2_state_search_is_one_deterministic_runtime_plan(self) -> None:
        profile = self._load(
            """
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  max_writes: 8
  fault_types: [power_loss]
  phase2_fault:
    enabled: true
    fault_types: [power_loss]
    state_search:
      enabled: true
      plan_only: true
      first_cuts:
        mode: ranges
        ranges:
          - { start: 0, end: 8 }
      max_cuts: 3
      max_new_states: 44
      max_wall_time_s: 12.5
      address_ranges:
        - { start: 0x10000000, end: 0x100000FF }
      cross_check_every: 7
"""
        )
        state_search = profile.fault_sweep.phase2_fault.state_search
        self.assertTrue(state_search.enabled)
        self.assertTrue(state_search.plan_only)
        self.assertEqual(state_search.first_cut_mode, "ranges")
        self.assertEqual(state_search.first_cut_ranges, [(0, 8)])
        self.assertEqual(state_search.max_cuts, 3)
        self.assertEqual(state_search.max_new_states, 44)
        self.assertEqual(state_search.max_wall_time_s, 12.5)
        self.assertEqual(
            state_search.address_ranges, [(0x10000000, 0x100000FF)]
        )
        self.assertEqual(state_search.cross_check_every, 7)

        encoded = next(
            value.split(":", 1)[1]
            for value in profile.robot_vars(ROOT)
            if value.startswith("PHASE2_STATE_SEARCH_B64:")
        )
        decoded = json.loads(base64.b64decode(encoded))
        self.assertEqual(
            decoded["first_cuts"],
                {
                    "mode": "ranges",
                    "ranges": [{"start": 0, "end": 8}],
                    "fault_types": ["power_loss"],
                },
        )
        self.assertTrue(decoded["plan_only"])
        self.assertEqual(decoded["fault_types"], ["power_loss"])
        self.assertIn("CALIBRATION_TRACE_REQUIRED:true", profile.robot_vars(ROOT))
        robot_suite = (ROOT / "tests" / "ota_fault_point.robot").read_text()
        self.assertIn("${PHASE2_STATE_SEARCH_B64}", robot_suite)
        self.assertIn("$phase2_state_search_b64=", robot_suite)

        plan = build_fault_plan(profile, CalibrationInputs(max_writes=200))
        self.assertEqual(plan.fault_points, [0])
        self.assertEqual(plan.fault_types_list, ["rs"])

    def test_phase2_state_search_accepts_recovery_erase_cuts(self) -> None:
        profile = self._load(
            """
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  fault_types: [power_loss]
  phase2_fault:
    enabled: true
    fault_types: [power_loss, interrupted_erase]
    state_search: { enabled: true }
"""
        )

        encoded = next(
            value.split(":", 1)[1]
            for value in profile.robot_vars(ROOT)
            if value.startswith("PHASE2_STATE_SEARCH_B64:")
        )

        self.assertEqual(
            json.loads(base64.b64decode(encoded))["fault_types"],
            ["power_loss", "interrupted_erase"],
        )

    def test_phase2_state_search_defaults_are_bounded(self) -> None:
        profile = self._load(
            """
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  fault_types: [power_loss]
  phase2_fault:
    enabled: true
    state_search: { enabled: true }
"""
        )
        config = profile.fault_sweep.phase2_fault.state_search
        self.assertFalse(config.plan_only)
        self.assertNotIn("plan_only", config.to_runtime_dict())
        self.assertEqual(config.first_cut_mode, "quick")
        self.assertEqual(config.max_cuts, 2)
        self.assertEqual(config.max_new_states, 1000)
        self.assertEqual(config.max_wall_time_s, 900.0)
        self.assertEqual(config.cross_check_every, 100)

    def test_phase2_state_search_sets_runner_timeout_from_search_bound(self) -> None:
        profile = self._load(
            """
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  run_duration: "4.0"
  fault_types: [power_loss]
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      max_wall_time_s: 901
"""
        )
        self.assertEqual(profile_robot_timeout_minutes(profile), 18)

    def test_phase2_state_search_rejects_incompatible_modes(self) -> None:
        cases = {
            "explicit pairs": """
  evaluation_mode: execute
  phase2_fault:
    enabled: true
    pairs: [[1, 2]]
    state_search: { enabled: true }
""",
            "grid max": """
  evaluation_mode: execute
  phase2_fault:
    enabled: true
    max_points: 3
    state_search: { enabled: true }
""",
            "state evaluation": """
  evaluation_mode: state
  phase2_fault:
    enabled: true
    state_search: { enabled: true }
""",
            "non-halting fault": """
  evaluation_mode: execute
  phase2_fault:
    enabled: true
    fault_types: [bit_corruption]
    state_search: { enabled: true }
""",
            "writeback": """
  evaluation_mode: execute
  durability_model: writeback
  phase2_fault:
    enabled: true
    state_search: { enabled: true }
""",
        }
        for label, body in cases.items():
            with self.subTest(label=label), self.assertRaisesRegex(
                ProfileError, "state_search"
            ):
                self._load("fault_sweep:\n" + body)

    def test_phase2_state_search_validates_ranges_and_limits(self) -> None:
        invalid_fragments = (
            "first_cuts: { mode: ranges, ranges: [] }",
            "first_cuts: { mode: all, ranges: [{ start: 1, end: 2 }] }",
            "first_cuts: { mode: ranges, ranges: [{ start: 3, end: 2 }] }",
            "max_cuts: 1",
            "max_new_states: 0",
            "max_wall_time_s: 0",
            "address_ranges: [{ start: 9, end: 8 }]",
            "cross_check_every: -1",
            "plan_only: sometimes",
        )
        for fragment in invalid_fragments:
            with self.subTest(fragment=fragment), self.assertRaisesRegex(
                ProfileError, "state_search"
            ):
                self._load(
                    """
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  fault_types: [power_loss]
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      {}
""".format(fragment)
                )

    def test_top_level_bootloader_region_is_canonical(self) -> None:
        profile = self._load(
            """
bootloader_region: { base: 0x0FFF0000, size: 0x800 }
"""
        )
        self.assertIs(profile.bootloader_region, profile.memory.bootloader_region)
        self.assertEqual(profile.bootloader_region.base, 0x0FFF0000)
        variables = profile.robot_vars(ROOT)
        self.assertIn("BOOTLOADER_REGION_BASE:0x0FFF0000", variables)
        self.assertIn("BOOTLOADER_REGION_SIZE:0x00000800", variables)

    def test_memory_bootloader_region_remains_compatible(self) -> None:
        profile = self._load(
            """
memory:
  sram: { start: 0x20000000, end: 0x20020000 }
  write_granularity: 4
  bootloader_region: { base: 0x0FFF0000, size: 0x800 }
  slots:
    exec: { base: 0x10000000, size: 0x1000 }
    staging: { base: 0x10001000, size: 0x1000 }
"""
        )
        self.assertIs(profile.bootloader_region, profile.memory.bootloader_region)

    def test_conflicting_bootloader_regions_are_rejected(self) -> None:
        with self.assertRaisesRegex(ProfileError, "conflicts"):
            self._load(
                """
bootloader_region: { base: 0x0FFF0000, size: 0x800 }
memory:
  sram: { start: 0x20000000, end: 0x20020000 }
  write_granularity: 4
  bootloader_region: { base: 0x10000000, size: 0x400 }
  slots:
    exec: { base: 0x10000000, size: 0x1000 }
    staging: { base: 0x10001000, size: 0x1000 }
"""
            )

    def test_nvs_example_plans_interrupted_config_updates_without_calibration(self) -> None:
        profile = load_profile(ROOT / "examples/nvs_config_migration/profile.yaml", strict=True)
        plan = build_fault_plan(profile, CalibrationInputs(max_writes=0), quick=True)
        self.assertEqual(plan.fault_types_list, ["nv:0", "nv:1"])
        self.assertEqual(profile.expect.required_issue_reasons, ["config_check"])

        region = profile.nvs_region
        baseline = {write.address: write.u32 for write in profile.pre_boot_state}
        checks = profile.success_criteria.config_checks
        self.assertEqual(len(checks), 3)
        self.assertTrue(all(check.evaluate(baseline[check.address]) for check in checks))
        variants = profile.fault_sweep.nvs_corruption.variant_specs()
        for cut_index, variant in enumerate(variants, start=1):
            self.assertEqual(variant["mode"], "truncate")
            self.assertEqual(region.address + variant["truncate_offset"], checks[cut_index].address)
            # The completed prefix is valid, and the zero-filled tail is rejected.
            self.assertTrue(all(not check.evaluate(0) for check in checks[cut_index:]))

    def test_nvs_tuning_values_drive_plan_and_runtime_transport(self) -> None:
        profile = self._load(
            """
nvs_region: { address: 0x10002000, size: 0x1000 }
fault_sweep:
  max_writes: 1
  fault_types: [nvs_corruption]
  nvs_corruption:
    enabled: true
    modes: [bit_flip, partial_erase, truncate, scramble]
    bit_flip_counts: [2, 7]
    erase_fractions: [0.25, 0.75]
    truncate_offsets: [8, null]
    seed: 19
"""
        )
        expected = [
            {"mode": "bit_flip", "bit_flip_count": 2},
            {"mode": "bit_flip", "bit_flip_count": 7},
            {"mode": "partial_erase", "erase_fraction": 0.25},
            {"mode": "partial_erase", "erase_fraction": 0.75},
            {"mode": "truncate", "truncate_offset": 8},
            {"mode": "truncate", "truncate_offset": None},
            {"mode": "scramble"},
        ]
        self.assertEqual(profile.fault_sweep.nvs_corruption.variant_specs(), expected)
        plan = build_fault_plan(profile, CalibrationInputs(max_writes=1))
        self.assertEqual(
            [code for code in plan.fault_types_list or [] if code.startswith("nv:")],
            ["nv:{}".format(i) for i in range(len(expected))],
        )
        encoded = next(
            value.split(":", 1)[1]
            for value in profile.robot_vars(ROOT)
            if value.startswith("NVS_CORRUPTION_VARIANTS_B64:")
        )
        self.assertEqual(json.loads(base64.b64decode(encoded)), expected)

    def test_timed_bit_corruption_is_encoded_as_declared(self) -> None:
        profile = self._load(
            """
platform: platforms/cortex_m0_hybrid_nvm.repl
flash_backend: nvm_ctrl
fault_sweep:
  max_writes: 3
  fault_types: [timed_bit_corruption]
  timed_bit_corruption_config:
    pairs:
      - trigger: { address: 0x10000100 }
        corrupt_address: 0x10001000
        bit_flips: 2
"""
        )
        plan = build_fault_plan(profile, CalibrationInputs(max_writes=3))
        self.assertEqual(plan.fault_points, [0x10000100])
        self.assertEqual(
            plan.fault_types_list,
            ["tb:0x10000100:0x10001000:2"],
        )

    def test_timed_bit_corruption_symbol_trigger_is_rejected(self) -> None:
        with self.assertRaisesRegex(ProfileError, "symbol is not supported"):
            self._load(
                """
fault_sweep:
  max_writes: 1
  fault_types: [timed_bit_corruption]
  timed_bit_corruption_config:
    pairs:
      - trigger: { symbol: verify_image }
        corrupt_address: 0x10001000
"""
            )

    def test_fault_end_cannot_expand_calibrated_write_domain(self) -> None:
        profile = self._load()
        plan = build_fault_plan(
            profile,
            CalibrationInputs(max_writes=3),
            fault_end=100000,
        )
        self.assertEqual(plan.fault_points, [0, 1, 2])

    def test_combined_fault_plan_has_one_total_allocation_ceiling(self) -> None:
        profile = self._load(
            """
fault_sweep:
  max_writes: 3
  fault_types: [power_loss, bit_corruption]
"""
        )
        with mock.patch("fault_plan.MAX_PROFILE_FAULT_POINTS", 3):
            with self.assertRaisesRegex(ProfileError, "total points"):
                build_fault_plan(profile, CalibrationInputs(max_writes=3))

    def test_fixed_bound_otp_profile_generates_blow_nop_points(self) -> None:
        profile = load_profile(ROOT / "profiles/firmware_otp_blow_nop_harness.yaml")
        plan = build_fault_plan(
            profile,
            CalibrationInputs(max_writes=100, total_otp_blows=0),
        )
        self.assertEqual(plan.fault_points, [0, 1, 2, 3, 4])
        self.assertEqual(plan.fault_types_list, ["on"] * 5)

    def test_initial_state_resolution_preserves_all_execution_fields(self) -> None:
        profile = self._load(
            """
platform: platforms/cortex_m0_otp.repl
flash_backend: nvm_ctrl
nvm_controller: nvm_ctrl
otp_peripheral: otp
bootloader_region: { base: 0x0FFF0000, size: 0x800 }
boot_register_pre_writes:
  - { address: 0x40000000, value: 1 }
boot_registers:
  - { address: 0x40000000, name: status }
write_order_constraints:
  - first: { start: 0x10000000, size: 4 }
    then: { start: 0x10000004, size: 4 }
"""
        )
        multi_component_marker = object()
        profile.multi_component = multi_component_marker
        resolved = profile.resolve_initial_state(InitialStateConfig(name="seeded"))
        self.assertEqual(resolved.nvm_controller, "nvm_ctrl")
        self.assertEqual(resolved.otp_peripheral, "otp")
        self.assertIs(resolved.multi_component, multi_component_marker)
        self.assertIs(resolved.bootloader_region, profile.bootloader_region)
        self.assertEqual(resolved.boot_register_pre_writes, profile.boot_register_pre_writes)
        self.assertEqual(resolved.boot_registers, profile.boot_registers)
        self.assertEqual(resolved.write_order_constraints, profile.write_order_constraints)

    def test_strict_mode_rejects_unknown_fields(self) -> None:
        with self.assertRaisesRegex(ProfileError, "unknown field"):
            self._load("ignored_typo: true", strict=True)
        with self.assertRaisesRegex(ProfileError, "max_writse"):
            self._load(
                """
fault_sweep:
  max_writes: 8
  max_writse: 9
  fault_types: [power_loss]
""",
                strict=True,
            )
        with self.assertRaisesRegex(ProfileError, "expect.*unknown field"):
            self._load(
                """
expect:
  should_find_issues: false
  typo: true
""",
                strict=True,
            )

    def test_expect_booleans_are_typed_fail_closed(self) -> None:
        with self.assertRaisesRegex(ProfileError, "expected boolean"):
            self._load(
                """
expect:
  should_find_issues: "false"
"""
            )

    def test_expect_control_outcome_uses_canonical_vocabulary(self) -> None:
        for strict in (False, True):
            for value in (
                "protocol_typo",
                " success",
                "SUCCESS",
                "infra_error",
                "timeout",
                "skipped",
            ):
                with self.subTest(strict=strict, value=value), self.assertRaisesRegex(
                    ProfileError,
                    "control_outcome.*expected one of",
                ):
                    self._load(
                        """
expect:
  control_outcome: {!r}
""".format(value),
                        strict=strict,
                    )

    def test_initial_state_control_outcome_uses_same_vocabulary(self) -> None:
        with self.assertRaisesRegex(ProfileError, "control_outcome.*expected one of"):
            self._load(
                """
initial_states:
  - name: seeded
    expect:
      control_outcome: protocol_typo
"""
            )

    def test_campaign_resource_limits_are_bounded(self) -> None:
        with self.assertRaisesRegex(ProfileError, "max_writes.*between"):
            self._load(
                """
fault_sweep:
  max_writes: 1000001
  fault_types: [power_loss]
"""
            )
        with self.assertRaisesRegex(ProfileError, "iterations exceeds"):
            self._load(
                """
state_fuzzer:
  enabled: true
  iterations: 100001
"""
            )
        with self.assertRaisesRegex(ProfileError, "expected boolean"):
            self._load(
                """
initial_states:
  - name: quoted
    expect:
      allow_control_only_issues: "false"
"""
            )

        auxiliary_configs = {
            "phase2_fault": """
fault_sweep:
  max_writes: 1
  fault_types: [power_loss]
  phase2_fault: { enabled: true, max_points: 1000001 }
""",
            "hook_fault": """
fault_sweep:
  max_writes: 1
  fault_types: [power_loss]
  boot_cycles: 2
  boot_cycle_hook: hooks/mcuboot_mark_image_ok.py
  hook_fault: { enabled: true, max_points: 1000001 }
""",
            "confirm_cycle": """
fault_sweep:
  max_writes: 1
  fault_types: [power_loss]
  boot_cycle_hook: hooks/mcuboot_mark_image_ok.py
  confirm_cycle:
    enabled: true
    confirm_function: 0x10000100
    max_points: 1000001
""",
        }
        for config_name, profile_suffix in auxiliary_configs.items():
            with self.subTest(config_name=config_name):
                with self.assertRaisesRegex(ProfileError, "exceeds safety limit"):
                    self._load(profile_suffix)

    def test_strict_base_profile_symlink_cannot_escape(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            temp_root = Path(td)
            inside = temp_root / "inside"
            outside = temp_root / "outside"
            inside.mkdir()
            outside.mkdir()
            (outside / "base.yaml").write_text(
                textwrap.dedent(BASE_PROFILE), encoding="utf-8"
            )
            (inside / "base.yaml").symlink_to(outside / "base.yaml")
            child = inside / "child.yaml"
            child.write_text(
                "base_profile: base.yaml\nstrict_validation: true\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ProfileError, "escapes strict"):
                load_profile(child)

    def test_strict_mode_requires_observable_success_check(self) -> None:
        with self.assertRaisesRegex(ProfileError, "observable success check"):
            self._load("success_criteria: {}", strict=True)

    def test_strict_mode_rejects_absolute_and_parent_paths(self) -> None:
        with self.assertRaisesRegex(ProfileError, "relative path"):
            self._load("platform: /tmp/platform.repl", strict=True)
        with self.assertRaisesRegex(ProfileError, "relative path"):
            self._load("images: { staging: ../private/image.bin }", strict=True)
        with self.assertRaisesRegex(ProfileError, "relative path"):
            self._load(
                """
fault_sweep:
  mode: runtime
  max_writes: 8
  fault_types: [power_loss]
  partial_staging: { staging_image: /etc/hosts }
""",
                strict=True,
            )
        with self.assertRaisesRegex(ProfileError, "relative path"):
            self._load(
                """
fault_sweep:
  mode: runtime
  max_writes: 8
  fault_types: [power_loss]
  partial_staging: { staging_image: ../private/image.bin }
""",
                strict=True,
            )
        # Compatibility mode still accepts absolute paths for local development.
        platform = ROOT / "platforms/cortex_m4_flash_fast.repl"
        profile = self._load("platform: " + str(platform))
        self.assertEqual(profile.platform, str(platform))

    def test_structured_success_checks_are_encoded_for_runtime(self) -> None:
        profile = self._load(
            """
bootloader_region: { base: 0x0FFF0000, size: 0x800 }
success_criteria:
  vtor_in_slot: exec
  bootloader_integrity: true
  memory_checks:
    - { address: 0x20001000, expected_value: 5, op: ge, mask: 0xFF }
  config_checks:
    - { address: 0x20001004, nonzero: true }
"""
        )
        encoded = next(
            value.split(":", 1)[1]
            for value in profile.robot_vars(ROOT)
            if value.startswith("SUCCESS_CHECKS_B64:")
        )
        payload = json.loads(base64.b64decode(encoded).decode("utf-8"))
        self.assertEqual(payload["contract_version"], 1)
        self.assertEqual(payload["memory_checks"][0]["op"], "ge")
        self.assertTrue(payload["config_checks"][0]["nonzero"])
        self.assertTrue(payload["bootloader_integrity"])
        self.assertEqual(payload["bootloader_region"]["size"], 0x800)

    def test_runtime_registry_and_observation_contract_are_present(self) -> None:
        registry = {}
        _load_sweep_defs({"_OTP_WIRE_CODES", "_EXECUTE_ONLY_FAULT_TYPES"}, registry)
        self.assertEqual(registry["_OTP_WIRE_CODES"], {"op", "os", "od", "oo", "on"})
        self.assertLessEqual(registry["_OTP_WIRE_CODES"], registry["_EXECUTE_ONLY_FAULT_TYPES"])
        runtime = (SCRIPTS / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
        self.assertIn("def evaluate_structured_success_checks(matched_image=None):", runtime)
        self.assertIn("result['criteria_observations']", runtime)
        robot = (ROOT / "tests/ota_fault_point.robot").read_text(encoding="utf-8")
        self.assertIn("${SUCCESS_CHECKS_B64}", robot)
        self.assertIn('$success_checks_b64="${SUCCESS_CHECKS_B64}"', robot)

    def test_runtime_nvs_variants_apply_transported_tuning(self) -> None:
        runtime_path = SCRIPTS / "run_runtime_fault_sweep.py"
        runtime = runtime_path.read_text(encoding="utf-8")
        tree = ast.parse(runtime, filename=str(runtime_path))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_generate_nvs_corruption"
        )
        namespace = {}
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(runtime_path), "exec"),
            namespace,
        )
        generate = namespace["_generate_nvs_corruption"]

        bit_flipped = generate(
            b"\x00" * 8,
            {"mode": "bit_flip", "bit_flip_count": 2},
            seed=7,
        )
        self.assertEqual(sum(byte.bit_count() for byte in bit_flipped), 2)
        self.assertEqual(
            generate(
                b"\x00" * 8,
                {"mode": "partial_erase", "erase_fraction": 0.25},
            ),
            b"\x00" * 6 + b"\xFF" * 2,
        )
        self.assertEqual(
            generate(
                b"\xAA" * 8,
                {"mode": "truncate", "truncate_offset": None},
            ),
            b"\xAA" * 4 + b"\x00" * 4,
        )
        robot = (ROOT / "tests" / "ota_fault_point.robot").read_text(
            encoding="utf-8"
        )
        self.assertIn("${NVS_CORRUPTION_VARIANTS_B64}", robot)
        self.assertIn("$nvs_corruption_variants_b64=", robot)

    def test_every_committed_profile_loads(self) -> None:
        failures = []
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            for path in sorted((ROOT / "profiles").glob("*.yaml")):
                if path.name == "zephyr_settings_fcb_spi_nor_head_write_site_hunt.yaml":
                    with self.assertRaisesRegex(ProfileError, "DWARF function information"):
                        load_profile(path)
                    continue
                try:
                    load_profile(path)
                except Exception as exc:  # pragma: no cover - diagnostic payload
                    failures.append("{}: {}".format(path.name, exc))
        self.assertEqual(failures, [])

    def test_every_committed_profile_passes_strict_validation(self) -> None:
        failures = []
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            for path in sorted((ROOT / "profiles").glob("*.yaml")):
                if path.name == "zephyr_settings_fcb_spi_nor_head_write_site_hunt.yaml":
                    with self.assertRaisesRegex(ProfileError, "DWARF function information"):
                        load_profile(path, strict=True)
                    continue
                try:
                    load_profile(path, strict=True)
                except Exception as exc:  # pragma: no cover - diagnostic payload
                    failures.append("{}: {}".format(path.name, exc))
        self.assertEqual(failures, [])

    def test_boot_cycle_hook_resolves_relative_to_profile_directory_from_other_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            temp_root = Path(td)
            profile_dir = temp_root / "custom_profiles"
            other_cwd = temp_root / "other_cwd"
            hooks_dir = profile_dir / "hooks"
            hooks_dir.mkdir(parents=True)
            other_cwd.mkdir(parents=True)

            local_hook = hooks_dir / "local_hook.py"
            local_hook.write_text("pass\n", encoding="utf-8")
            phase_hook = hooks_dir / "phase_hook.py"
            phase_hook.write_text("pass\n", encoding="utf-8")
            v1_img = profile_dir / "v1.bin"
            v1_img.write_bytes(b"\x11" * 4096)
            v2_img = profile_dir / "v2.bin"
            v2_img.write_bytes(b"\x22" * 4096)

            single_profile_path = profile_dir / "single.yaml"
            single_profile_path.write_text(
                textwrap.dedent(
                    BASE_PROFILE
                    + """
fault_sweep:
  mode: runtime
  max_writes: 8
  boot_cycles: 2
  boot_cycle_hook: hooks/local_hook.py
  fault_types: [power_loss]
"""
                ),
                encoding="utf-8",
            )

            seq_profile_path = profile_dir / "sequence.yaml"
            seq_profile_path.write_text(
                textwrap.dedent(
                    BASE_PROFILE
                    + """
images:
  exec: v1.bin
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  max_writes: 8
  boot_cycles: 2
  boot_cycle_hook: hooks/local_hook.py
  fault_types: [power_loss]
update_sequence:
  - name: phase_one
    images:
      staging: v2.bin
    success_criteria:
      vtor_in_slot: exec
      expected_image: staging
    boot_cycles: 2
    boot_cycle_hook: hooks/phase_hook.py
    fault_injection: false
  - name: phase_two
    images:
      staging: v1.bin
    success_criteria:
      vtor_in_slot: exec
      expected_image: staging
    boot_cycles: 2
    fault_injection: true
"""
                ),
                encoding="utf-8",
            )

            saved_cwd = Path.cwd()
            try:
                os.chdir(other_cwd)
                single_profile = load_profile(single_profile_path)
                self.assertEqual(
                    Path(single_profile.fault_sweep.boot_cycle_hook).resolve(),
                    local_hook.resolve(),
                )
                self.assertEqual(
                    Path(
                        single_profile.resolve_path(
                            ROOT, single_profile.fault_sweep.boot_cycle_hook
                        )
                    ).resolve(),
                    local_hook.resolve(),
                )

                seq_profile = load_profile(seq_profile_path)
                self.assertEqual(
                    Path(seq_profile.update_sequence[0].boot_cycle_hook).resolve(),
                    phase_hook.resolve(),
                )
                self.assertEqual(
                    Path(seq_profile.update_sequence[1].boot_cycle_hook).resolve(),
                    local_hook.resolve(),
                )
                payload = seq_profile.update_sequence_runtime_payload(ROOT)
                assert payload is not None
                self.assertEqual(
                    Path(payload["phases"][0]["boot_cycle_hook"]).resolve(),
                    phase_hook.resolve(),
                )
                self.assertEqual(
                    Path(payload["phases"][1]["boot_cycle_hook"]).resolve(),
                    local_hook.resolve(),
                )
            finally:
                os.chdir(saved_cwd)

    def test_boot_cycle_hook_repo_root_precedence_wins_over_cwd_and_profile_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            temp_root = Path(td)
            profile_dir = temp_root / "custom_profiles"
            other_cwd = temp_root / "other_cwd"
            rel_hook = "examples/esp_idf_ota/hooks/confirm_pending_verify.py"
            (profile_dir / rel_hook).parent.mkdir(parents=True, exist_ok=True)
            (other_cwd / rel_hook).parent.mkdir(parents=True, exist_ok=True)
            (profile_dir / rel_hook).write_text("# shadow in profile_dir\n", encoding="utf-8")
            (other_cwd / rel_hook).write_text("# shadow in cwd\n", encoding="utf-8")
            repo_hook = ROOT / rel_hook
            self.assertTrue(repo_hook.is_file())

            v1_img = profile_dir / "v1.bin"
            v1_img.write_bytes(b"\x11" * 4096)
            v2_img = profile_dir / "v2.bin"
            v2_img.write_bytes(b"\x22" * 4096)

            profile_path = profile_dir / "precedence.yaml"
            profile_path.write_text(
                textwrap.dedent(
                    BASE_PROFILE
                    + f"""
images:
  exec: v1.bin
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  max_writes: 8
  boot_cycles: 2
  boot_cycle_hook: {rel_hook}
  fault_types: [power_loss]
update_sequence:
  - name: phase_one
    images:
      staging: v2.bin
    success_criteria:
      vtor_in_slot: exec
      expected_image: staging
    boot_cycles: 2
    boot_cycle_hook: {rel_hook}
    fault_injection: true
"""
                ),
                encoding="utf-8",
            )

            saved_cwd = Path.cwd()
            try:
                os.chdir(other_cwd)
                profile = load_profile(profile_path)
                self.assertEqual(
                    Path(profile.fault_sweep.boot_cycle_hook).resolve(),
                    repo_hook.resolve(),
                )
                self.assertEqual(
                    Path(profile.update_sequence[0].boot_cycle_hook).resolve(),
                    repo_hook.resolve(),
                )
                self.assertEqual(
                    Path(
                        profile.resolve_path(ROOT, profile.fault_sweep.boot_cycle_hook)
                    ).resolve(),
                    repo_hook.resolve(),
                )
            finally:
                os.chdir(saved_cwd)

    def test_boot_cycle_hook_resolves_against_load_repo_root_from_other_cwd(self) -> None:
        """A hook relative to the caller's repo root loads when cwd is elsewhere."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            consumer = root / "consumer"
            (consumer / "hooks").mkdir(parents=True)
            (consumer / "profiles").mkdir()
            elsewhere = root / "elsewhere"
            elsewhere.mkdir()
            (consumer / "hooks" / "h.py").write_text("x = 1\n")
            import yaml

            source = yaml.safe_load(
                (ROOT / "profiles" / "mcuboot_pr2199_move_broken.yaml").read_text()
            )
            source["fault_sweep"]["boot_cycle_hook"] = "hooks/h.py"
            source["platform"] = str(ROOT / source["platform"])
            source["bootloader"]["elf"] = str(ROOT / source["bootloader"]["elf"])
            source["images"] = {
                name: str(ROOT / value) for name, value in source["images"].items()
            }
            probe = source.get("state_probe")
            if isinstance(probe, dict) and probe.get("script"):
                probe["script"] = str(ROOT / probe["script"])
            profile_file = consumer / "profiles" / "p.yaml"
            profile_file.write_text(yaml.safe_dump(source))
            previous = os.getcwd()
            os.chdir(elsewhere)
            try:
                with self.assertRaisesRegex(ProfileError, "could not resolve path"):
                    load_profile(profile_file)
                profile = load_profile(profile_file, repo_root=consumer)
            finally:
                os.chdir(previous)
            self.assertEqual(
                Path(profile.fault_sweep.boot_cycle_hook),
                consumer / "hooks" / "h.py",
            )
            self.assertEqual(
                Path(profile.resolve_path(consumer, profile.fault_sweep.boot_cycle_hook)),
                consumer / "hooks" / "h.py",
            )

    def test_missing_boot_cycle_hook_raises_profile_error_listing_tried_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            temp_root = Path(td)
            profile_dir = temp_root / "custom_profiles"
            other_cwd = temp_root / "other_cwd"
            profile_dir.mkdir(parents=True)
            other_cwd.mkdir(parents=True)

            missing_rel = "hooks/missing_boot_hook.py"
            single_path = profile_dir / "missing_single.yaml"
            single_path.write_text(
                textwrap.dedent(
                    BASE_PROFILE
                    + f"""
fault_sweep:
  mode: runtime
  max_writes: 8
  boot_cycles: 2
  boot_cycle_hook: {missing_rel}
  fault_types: [power_loss]
"""
                ),
                encoding="utf-8",
            )

            v1_img = profile_dir / "v1.bin"
            v1_img.write_bytes(b"\x11" * 4096)
            missing_phase_rel = "hooks/missing_phase_hook.py"
            seq_path = profile_dir / "missing_seq.yaml"
            seq_path.write_text(
                textwrap.dedent(
                    BASE_PROFILE
                    + f"""
images:
  exec: v1.bin
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  max_writes: 8
  fault_types: [power_loss]
update_sequence:
  - name: faulted_phase
    images:
      staging: v1.bin
    success_criteria:
      vtor_in_slot: exec
      expected_image: staging
    boot_cycles: 2
    boot_cycle_hook: {missing_phase_rel}
    fault_injection: true
"""
                ),
                encoding="utf-8",
            )

            saved_cwd = Path.cwd()
            try:
                os.chdir(other_cwd)
                with self.assertRaises(ProfileError) as single_ctx:
                    load_profile(single_path)
                single_msg = str(single_ctx.exception)
                self.assertIn("fault_sweep.boot_cycle_hook", single_msg)
                self.assertIn(str(ROOT / missing_rel), single_msg)
                self.assertIn(str(other_cwd / missing_rel), single_msg)
                self.assertIn(str(profile_dir / missing_rel), single_msg)

                with self.assertRaises(ProfileError) as seq_ctx:
                    load_profile(seq_path)
                seq_msg = str(seq_ctx.exception)
                self.assertIn("update_sequence[0].boot_cycle_hook", seq_msg)
                self.assertIn(str(ROOT / missing_phase_rel), seq_msg)
                self.assertIn(str(other_cwd / missing_phase_rel), seq_msg)
                self.assertIn(str(profile_dir / missing_phase_rel), seq_msg)
            finally:
                os.chdir(saved_cwd)

    def test_profile_auxiliary_inputs_resolve_with_same_helper_and_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            temp_root = Path(td)
            profile_dir = temp_root / "custom_profiles"
            other_cwd = temp_root / "other_cwd"
            profile_dir.mkdir(parents=True)
            other_cwd.mkdir(parents=True)

            setup_file = profile_dir / "local_setup.resc"
            setup_file.write_text("# setup\n", encoding="utf-8")
            probe_file = profile_dir / "local_probe.py"
            probe_file.write_text("pass\n", encoding="utf-8")
            provider_file = profile_dir / "local_provider.py"
            provider_file.write_text("INVARIANTS = {}\n", encoding="utf-8")
            periph_file = profile_dir / "LocalPeripheral.cs"
            periph_file.write_text("// cs\n", encoding="utf-8")

            # Also shadow a repo-root file in profile_dir to verify repo_root wins.
            repo_rel_probe = "targets/mcuboot/probe.py"
            (profile_dir / "targets" / "mcuboot").mkdir(parents=True)
            (profile_dir / repo_rel_probe).write_text("# shadow\n", encoding="utf-8")

            profile_path = profile_dir / "aux_inputs.yaml"
            profile_path.write_text(
                textwrap.dedent(
                    BASE_PROFILE
                    + """
setup_script: local_setup.resc
state_probe:
  script: local_probe.py
invariant_providers:
  - local_provider.py
extra_peripherals:
  - LocalPeripheral.cs
"""
                ),
                encoding="utf-8",
            )

            saved_cwd = Path.cwd()
            try:
                os.chdir(other_cwd)
                profile = load_profile(profile_path)
                self.assertEqual(
                    Path(profile.resolve_path(ROOT, profile.setup_script)).resolve(),
                    setup_file.resolve(),
                )
                self.assertEqual(
                    Path(
                        profile.resolve_path(ROOT, profile.state_probe.script)
                    ).resolve(),
                    probe_file.resolve(),
                )
                self.assertEqual(
                    Path(
                        profile.resolve_path(ROOT, profile.invariant_providers[0])
                    ).resolve(),
                    provider_file.resolve(),
                )
                self.assertEqual(
                    Path(
                        profile.resolve_path(ROOT, profile.extra_peripherals[0])
                    ).resolve(),
                    periph_file.resolve(),
                )
                self.assertEqual(
                    Path(profile.resolve_path(ROOT, repo_rel_probe)).resolve(),
                    (ROOT / repo_rel_probe).resolve(),
                )
            finally:
                os.chdir(saved_cwd)

    def test_strict_base_profile_allows_parent_segment_inside_strict_root(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            profiles_dir = repo_dir / "profiles"
            sub_dir = profiles_dir / "sub"
            sub_dir.mkdir(parents=True)

            base_path = profiles_dir / "base.yaml"
            base_path.write_text(
                textwrap.dedent(BASE_PROFILE) + "strict_validation: true\n",
                encoding="utf-8",
            )
            child_path = sub_dir / "child.yaml"
            child_path.write_text(
                "base_profile: ../base.yaml\nname: sub_child\n",
                encoding="utf-8",
            )

            profile = load_profile(
                child_path,
                strict=True,
                strict_root=repo_dir,
            )
            self.assertEqual(profile.name, "sub_child")
            self.assertEqual(profile.platform, "platforms/cortex_m4_flash_fast.repl")

    def test_strict_base_profile_rejects_parent_segment_escaping_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            temp_root = Path(td)
            outside_base = temp_root / "outside.yaml"
            outside_base.write_text(
                textwrap.dedent(BASE_PROFILE),
                encoding="utf-8",
            )
            repo_dir = temp_root / "repo"
            sub_dir = repo_dir / "profiles"
            sub_dir.mkdir(parents=True)

            child_path = sub_dir / "child.yaml"
            child_path.write_text(
                "base_profile: ../../outside.yaml\nname: escaping_child\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                ProfileError,
                "escapes strict profile boundary",
            ):
                load_profile(
                    child_path,
                    strict=True,
                    strict_root=repo_dir,
                )

    def test_strict_base_profile_rejects_absolute_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            repo_dir.mkdir(parents=True)
            base_path = repo_dir / "base.yaml"
            base_path.write_text(
                textwrap.dedent(BASE_PROFILE) + "strict_validation: true\n",
                encoding="utf-8",
            )
            child_path = repo_dir / "child.yaml"
            child_path.write_text(
                "base_profile: {}\nname: abs_child\n".format(base_path.resolve()),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                ProfileError,
                "base_profile: strict validation requires a non-empty relative path",
            ):
                load_profile(child_path, strict=True, strict_root=repo_dir)

            with self.assertRaisesRegex(
                ProfileError,
                "base_profile: strict validation requires a non-empty relative path",
            ):
                load_profile(child_path, strict=False, strict_root=repo_dir)

    def test_strict_base_profile_default_boundary_is_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            sub_dir = repo_dir / "sub"
            sub_dir.mkdir(parents=True)

            base_path = repo_dir / "base.yaml"
            base_path.write_text(
                textwrap.dedent(BASE_PROFILE),
                encoding="utf-8",
            )
            escaping_default = sub_dir / "child.yaml"
            escaping_default.write_text(
                "base_profile: ../base.yaml\nname: default_boundary_escape\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                ProfileError,
                "escapes strict profile boundary",
            ):
                load_profile(escaping_default, strict=True)

            staying_inside_default = repo_dir / "root_child.yaml"
            staying_inside_default.write_text(
                "base_profile: sub/../base.yaml\nname: default_boundary_inside\n",
                encoding="utf-8",
            )
            profile = load_profile(staying_inside_default, strict=True)
            self.assertEqual(profile.name, "default_boundary_inside")

    def test_audit_bootloader_passes_repo_root_as_strict_root_only_when_explicit(self) -> None:
        import audit_bootloader

        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            sub_dir = repo_dir / "profiles" / "sub"
            sub_dir.mkdir(parents=True)
            child_path = sub_dir / "child.yaml"
            child_path.write_text("schema_version: 1\n", encoding="utf-8")
            out_path = Path(td) / "out.json"

            observed_calls = []

            observed_repo_roots = []

            def fake_load_profile(path, *, strict=False, strict_root=None, repo_root=None):
                observed_calls.append((Path(path), strict, strict_root))
                observed_repo_roots.append(repo_root)
                raise RuntimeError("stop after load_profile")

            with mock.patch.object(
                audit_bootloader, "load_profile", side_effect=fake_load_profile
            ):
                with mock.patch.object(
                    sys,
                    "argv",
                    [
                        "audit_bootloader.py",
                        "--profile",
                        str(child_path),
                        "--output",
                        str(out_path),
                        "--strict-profile",
                    ],
                ):
                    rc = audit_bootloader._main_single()
                    self.assertEqual(rc, audit_bootloader.EXIT_INFRA_FAILURE)

                with mock.patch.object(
                    sys,
                    "argv",
                    [
                        "audit_bootloader.py",
                        "--profile",
                        str(child_path),
                        "--output",
                        str(out_path),
                        "--strict-profile",
                        "--repo-root",
                        str(repo_dir),
                    ],
                ):
                    rc = audit_bootloader._main_single()
                    self.assertEqual(rc, audit_bootloader.EXIT_INFRA_FAILURE)

            self.assertEqual(
                observed_calls,
                [
                    (child_path, True, None),
                    (child_path, True, repo_dir),
                ],
            )
            self.assertEqual(
                observed_repo_roots,
                [audit_bootloader.REPO_ROOT, repo_dir],
            )


if __name__ == "__main__":
    unittest.main()
