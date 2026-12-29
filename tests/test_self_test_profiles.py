#!/usr/bin/env python3
"""Regression tests for generic self-test profile discovery."""

from __future__ import annotations

import sys
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from self_test import (
    build_detailed_result,
    check_verdict,
    discover_profiles,
    load_ci_shard_profile_names,
    load_self_test_profile_names,
    load_runtime_manifest,
    partition_profiles_by_name,
    partition_profiles_by_estimated_cost,
    partition_profiles_round_robin,
    run_audit,
    shard_costs_s,
    write_summary,
)
from profile_loader import load_profile
from verdicts import expectation_requires_findings


EXPLORATORY_MCUBOOT_DIFFERENTIALS: dict[str, int] = {}


class SelfTestProfileDiscoveryTests(unittest.TestCase):
    def test_unverified_mcuboot_differentials_are_explicitly_exploratory(self):
        discovered = {path.name for path in discover_profiles(ROOT)}
        for name, issue in EXPLORATORY_MCUBOOT_DIFFERENTIALS.items():
            with self.subTest(profile=name):
                path = ROOT / "profiles" / name
                raw = yaml.safe_load(path.read_text(encoding="utf-8"))
                profile = load_profile(path)
                self.assertEqual(raw["expect"]["mode"], "exploratory")
                self.assertEqual(profile.expect.mode, "exploratory")
                self.assertFalse(expectation_requires_findings(profile.expect))
                self.assertIn(f"#{issue}", raw["description"])
                self.assertTrue(raw["skip_self_test"])
                self.assertNotIn(name, discovered)

    def test_pr2214_offset_pair_uses_strict_regression_expectations(self):
        discovered = {path.name for path in discover_profiles(ROOT)}
        for family, expected_marker in (
            ("pr2214_offset", 0x00000201),
            ("pr2214_offset_geom", 0x00000102),
        ):
            profiles = {}
            for revision in ("broken", "fixed"):
                name = f"mcuboot_{family}_{revision}.yaml"
                path = ROOT / "profiles" / name
                raw = yaml.safe_load(path.read_text(encoding="utf-8"))
                profile = load_profile(path)
                with self.subTest(profile=name):
                    self.assertNotIn("mode", raw["expect"])
                    self.assertEqual(profile.expect.mode, "regression")
                    self.assertIn("#18", raw["description"])
                    self.assertFalse(raw.get("skip_self_test", False))
                    self.assertIn(name, discovered)
                profiles[revision] = (raw, profile)

            broken_raw, broken = profiles["broken"]
            fixed_raw, fixed = profiles["fixed"]
            # 429e2fea refuses the upgrade and keeps booting v1.0.0; the control
            # boot itself is the finding.
            self.assertTrue(expectation_requires_findings(broken.expect))
            self.assertEqual(broken_raw["expect"]["control_outcome"], "wrong_image")
            self.assertTrue(broken_raw["expect"]["allow_control_only_issues"])
            # 90fd59d2 swaps and boots the staged image.
            self.assertFalse(expectation_requires_findings(fixed.expect))
            self.assertEqual(fixed_raw["expect"]["control_outcome"], "success")
            self.assertEqual(
                broken_raw["success_criteria"]["marker_value"], expected_marker
            )
            for key in ("platform", "memory", "images", "update_trigger", "success_criteria"):
                with self.subTest(family=family, shared=key):
                    self.assertEqual(broken_raw[key], fixed_raw[key])

    def test_pr2206_scratch_geom_pair_is_strict_self_test_regression(self):
        discovered = {path.name for path in discover_profiles(ROOT)}
        profiles = {}
        for revision in ("broken", "fixed"):
            name = f"mcuboot_pr2206_scratch_geom_{revision}.yaml"
            path = ROOT / "profiles" / name
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            profile = load_profile(path)
            with self.subTest(profile=name):
                self.assertIn(name, discovered)
                self.assertFalse(raw.get("skip_self_test", False))
                self.assertNotIn("mode", raw["expect"])
                self.assertEqual(profile.expect.mode, "regression")
                self.assertIn("#19", raw["description"])
                self.assertEqual(raw["expect"]["control_outcome"], "success")
            profiles[revision] = (path, raw, profile)

        broken_path, broken_raw, broken = profiles["broken"]
        fixed_path, fixed_raw, fixed = profiles["fixed"]
        self.assertTrue(expectation_requires_findings(broken.expect))
        self.assertTrue(broken_raw["expect"]["should_find_issues"])
        self.assertTrue(broken_raw["expect"]["allow_semantic_only_issues"])
        self.assertEqual(broken_raw["expect"]["required_issue_reasons"], ["boot_outcome"])
        self.assertFalse(broken_raw["expect"].get("allow_control_only_issues", False))
        self.assertFalse(expectation_requires_findings(fixed.expect))
        self.assertFalse(fixed_raw["expect"]["should_find_issues"])

        for key in (
            "platform",
            "flash_backend",
            "memory",
            "images",
            "pre_boot_state",
            "success_criteria",
            "fault_sweep",
        ):
            with self.subTest(shared=key):
                self.assertEqual(broken_raw[key], fixed_raw[key])

        boot_outcome_report = {
            "verdict": "PASS",
            "summary": {
                "swap_progress_inference": {"status": "inferred", "source": "erase_trace"},
                "runtime_sweep": {
                    "issue_points": 1,
                    "bricks": 0,
                    "brick_rate": 0.0,
                    "issue_reasons": {"boot_outcome": 1, "content_criteria": 1},
                    "control": {"effective_outcome": "success", "issue_count": 0},
                    "calibration_coverage": {"status": "slot_activity"},
                },
            },
        }
        clean_report = {
            "verdict": "PASS",
            "summary": {
                "swap_progress_inference": {"status": "inferred", "source": "erase_trace"},
                "runtime_sweep": {
                    "issue_points": 0,
                    "bricks": 0,
                    "brick_rate": 0.0,
                    "issue_reasons": {},
                    "control": {"effective_outcome": "success", "issue_count": 0},
                    "calibration_coverage": {"status": "slot_activity"},
                },
            },
        }
        vtor_only_report = {
            "verdict": "PASS",
            "summary": {
                "swap_progress_inference": {"status": "inferred", "source": "erase_trace"},
                "runtime_sweep": {
                    "issue_points": 1,
                    "bricks": 0,
                    "brick_rate": 0.0,
                    "issue_reasons": {"vtor_expectation": 1},
                    "control": {"effective_outcome": "success", "issue_count": 0},
                    "calibration_coverage": {"status": "slot_activity"},
                },
            },
        }

        passed, _ = check_verdict(broken_path, broken_raw, boot_outcome_report, 0)
        self.assertTrue(passed)
        passed, _ = check_verdict(broken_path, broken_raw, clean_report, 0)
        self.assertFalse(passed)
        passed, reason = check_verdict(broken_path, broken_raw, vtor_only_report, 0)
        self.assertFalse(passed)
        self.assertIn("boot_outcome", reason)

        passed, _ = check_verdict(fixed_path, fixed_raw, clean_report, 0)
        self.assertTrue(passed)
        passed, _ = check_verdict(fixed_path, fixed_raw, boot_outcome_report, 0)
        self.assertFalse(passed)

    def test_unverified_mcuboot_differentials_are_absent_from_regression_matrices(self):
        manifest = json.loads((SCRIPTS / "self_test_runtime_manifest.json").read_text())
        names = set(EXPLORATORY_MCUBOOT_DIFFERENTIALS)
        self.assertTrue(names.isdisjoint(manifest["self_test_profiles"]))
        # Historical timing entries are estimates, not a regression allowlist.
        for path in [
            ROOT / "docs" / "oss_validation_profiles.json",
            SCRIPTS / "run_oss_validation.py",
            *(ROOT / ".github" / "workflows").glob("*.yml"),
        ]:
            text = path.read_text(encoding="utf-8")
            for name in names:
                with self.subTest(file=path.name, profile=name):
                    self.assertNotIn(Path(name).stem, text)

    def test_runtime_manifest_matches_discovered_profiles(self):
        discovered = {path.name for path in discover_profiles(ROOT)}
        _default_cost_s, profile_costs = load_runtime_manifest(ROOT)
        allowlist = load_self_test_profile_names(ROOT)
        self.assertIsNotNone(allowlist)
        self.assertEqual(allowlist, discovered)
        self.assertTrue(discovered.issubset(set(profile_costs)))

    def test_runtime_manifest_assigns_known_outlier_costs(self):
        default_cost_s, profile_costs = load_runtime_manifest(ROOT)

        self.assertGreater(default_cost_s, 0)
        self.assertIn("fault_no_crc_selftest.yaml", profile_costs)
        self.assertIn("mcuboot_head_scratch_nrf52_revert_extended.yaml", profile_costs)
        self.assertGreater(
            profile_costs["mcuboot_head_scratch_nrf52_revert_extended.yaml"],
            profile_costs["fault_no_crc_selftest.yaml"],
        )

    def test_weighted_sharding_reduces_ci_peak_cost(self):
        profiles = discover_profiles(ROOT)
        default_cost_s, profile_costs = load_runtime_manifest(ROOT)

        round_robin = partition_profiles_round_robin(profiles, 5)
        weighted = partition_profiles_by_estimated_cost(
            profiles,
            5,
            profile_costs,
            default_cost_s,
        )

        round_robin_costs = shard_costs_s(round_robin, profile_costs, default_cost_s)
        weighted_costs = shard_costs_s(weighted, profile_costs, default_cost_s)

        self.assertLess(max(weighted_costs), max(round_robin_costs))
        self.assertLessEqual(
            max(weighted_costs) - min(weighted_costs),
            max(round_robin_costs) - min(round_robin_costs),
        )

    def test_weighted_ci_shards_stay_within_one_default_profile_cost(self):
        profiles = discover_profiles(ROOT)
        default_cost_s, profile_costs = load_runtime_manifest(ROOT)
        weighted = partition_profiles_by_estimated_cost(
            profiles,
            5,
            profile_costs,
            default_cost_s,
        )
        weighted_costs = shard_costs_s(weighted, profile_costs, default_cost_s)

        self.assertLessEqual(
            max(weighted_costs) - min(weighted_costs),
            default_cost_s,
        )

    def test_ci_shards_partition_profiles_exactly_once(self):
        profiles = discover_profiles(ROOT)
        shard_profile_names = load_ci_shard_profile_names(ROOT)
        self.assertIsNotNone(shard_profile_names)
        self.assertEqual(len(shard_profile_names), 5)
        shards = partition_profiles_by_name(profiles, shard_profile_names)

        flattened = [profile for shard in shards for profile in shard]
        self.assertCountEqual(flattened, profiles)
        self.assertEqual(len(flattened), len(profiles))
        self.assertEqual(
            shards,
            partition_profiles_by_name(profiles, shard_profile_names),
        )
        default_cost_s, profile_costs = load_runtime_manifest(ROOT)
        estimated_costs = shard_costs_s(shards, profile_costs, default_cost_s)
        # Each CI shard also runs its share of 'Examples to study' and any
        # shard-specific extra steps, while self-test runs with --jobs 2.
        import check_examples_to_study

        rows = check_examples_to_study.parse_examples_to_study()
        manifest = json.loads(
            (ROOT / "scripts/self_test_runtime_manifest.json").read_text(encoding="utf-8")
        )
        example_costs = manifest.get("example_costs_s", {})
        extra_costs = manifest.get("extra_ci_shard_costs_s") or [0.0] * len(estimated_costs)
        joint_costs = [
            cost / 2
            + sum(
                float(example_costs.get(name, check_examples_to_study.DEFAULT_EXAMPLE_COST_S))
                for name, _ in check_examples_to_study.select_shard(rows, "{}/5".format(index))
            )
            + float(extra_costs[index - 1])
            for index, cost in enumerate(estimated_costs, start=1)
        ]
        self.assertLessEqual(max(joint_costs) - min(joint_costs), default_cost_s)

    def test_ci_shard_manifest_rejects_duplicates_and_omissions(self):
        cases = (
            (
                [["one.yaml"], ["one.yaml", "two.yaml"]],
                "contains duplicate one.yaml",
            ),
            (
                [["one.yaml"]],
                "must partition self_test_profiles exactly",
            ),
        )
        with tempfile.TemporaryDirectory() as td:
            manifest_path = Path(td) / "runtime_manifest.json"
            for ci_shards, message in cases:
                with self.subTest(ci_shards=ci_shards):
                    manifest_path.write_text(
                        json.dumps(
                            {
                                "self_test_profiles": ["one.yaml", "two.yaml"],
                                "ci_shards": ci_shards,
                            }
                        ),
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(ValueError, message):
                        load_ci_shard_profile_names(ROOT, str(manifest_path))

    def test_weighted_ci_shards_leave_headroom_for_timeout(self):
        profiles = discover_profiles(ROOT)
        default_cost_s, profile_costs = load_runtime_manifest(ROOT)
        weighted = partition_profiles_by_estimated_cost(
            profiles,
            5,
            profile_costs,
            default_cost_s,
        )

        # CI allows 45 minutes per shard; keep at least five minutes for
        # setup, teardown, and runtime variance beyond profile estimates.
        ci_timeout_s = 45 * 60
        required_headroom_s = 5 * 60
        self.assertLessEqual(
            max(shard_costs_s(weighted, profile_costs, default_cost_s)),
            ci_timeout_s - required_headroom_s,
        )

    def test_runtime_manifest_keeps_measured_otp_harness_cost(self):
        _default_cost_s, profile_costs = load_runtime_manifest(ROOT)
        self.assertGreaterEqual(
            profile_costs["firmware_otp_blow_nop_harness.yaml"],
            1700,
            "the long-running OTP harness must not fall back to a generic estimate",
        )

    def test_benchmark_and_execute_only_profiles_are_skipped(self):
        repo_root = ROOT
        discovered = {p.name for p in discover_profiles(repo_root)}

        self.assertNotIn("nuttx_nxboot_128.yaml", discovered)
        self.assertNotIn("security_toctou_no_protection.yaml", discovered)
        self.assertNotIn("security_toctou_with_protection.yaml", discovered)
        self.assertNotIn("fault_copy_before_validate.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_revert_extended.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_revert_write_faults_long.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_revert_rc_injection.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_revert_rc_injection_multiboot.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_revert_write_faults.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_revert_write_faults_nohashbypass.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_revert_nohashbypass.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_revert.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_seccounter_downgrade_rc_injection.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_upgrade.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_upgrade_extended_selftest.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_verify_instruction_skip.yaml", discovered)
        self.assertNotIn("mcuboot_pr2199_move_broken.yaml", discovered)
        self.assertNotIn("mcuboot_pr2199_move_fixed.yaml", discovered)
        self.assertNotIn("fault_no_crc.yaml", discovered)
        self.assertNotIn("fault_no_fallback.yaml", discovered)
        self.assertNotIn("fault_no_vector_check.yaml", discovered)
        self.assertNotIn("security_otp_blow_nop.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_stm32f4_fast_upgrade.yaml", discovered)
        self.assertNotIn("mcuboot_head_offset_stm32f4_fast_upgrade.yaml", discovered)
        self.assertNotIn("mcuboot_head_scratch_stm32f4_fast_upgrade.yaml", discovered)
        self.assertIn("fault_copy_before_validate_selftest.yaml", discovered)
        self.assertNotIn("mcuboot_head_move_nrf52_revert_extended_selftest.yaml", discovered)
        self.assertIn("mcuboot_head_move_nrf52_revert_rc_injection_selftest.yaml", discovered)
        self.assertIn("mcuboot_head_move_nrf52_revert_write_faults_selftest.yaml", discovered)
        self.assertIn("fault_no_crc_selftest.yaml", discovered)
        self.assertIn("fault_no_fallback_selftest.yaml", discovered)
        self.assertIn("fault_no_vector_check_selftest.yaml", discovered)

    def test_bounded_move_upgrade_smoke_matches_its_full_size_sibling(self):
        profiles = [
            load_profile(ROOT / "profiles" / f"mcuboot_head_move_nrf52_upgrade{suffix}.yaml")
            for suffix in ("_extended", "_extended_selftest")
        ]
        full, bounded = profiles
        self.assertEqual(bounded.bootloader_elf, full.bootloader_elf)
        self.assertEqual(
            {name: (slot.base, slot.size) for name, slot in bounded.memory.slots.items()},
            {name: (slot.base, slot.size) for name, slot in full.memory.slots.items()},
        )
        self.assertEqual(bounded.images, full.images)
        for field in ("vtor_in_slot", "marker_address", "marker_value", "image_hash"):
            self.assertEqual(
                getattr(bounded.success_criteria, field), getattr(full.success_criteria, field)
            )
        self.assertIsNone(bounded.update_trigger)
        self.assertIsNone(full.update_trigger)
        self.assertEqual(bounded.fault_sweep.fault_types, full.fault_sweep.fault_types)
        self.assertEqual(
            bounded.fault_sweep.sweep_hash_bypass_symbols,
            full.fault_sweep.sweep_hash_bypass_symbols,
        )
        self.assertLess(bounded.fault_sweep.max_writes, full.fault_sweep.max_writes_cap)
        self.assertFalse(expectation_requires_findings(full.expect))
        self.assertEqual(bounded.expect.should_find_issues, full.expect.should_find_issues)

    def test_retroactive_negative_controls_expect_no_issues(self):
        negative_controls = [
            "mcuboot_head_move_nrf52_revert_rc_injection.yaml",
            "mcuboot_head_move_nrf52_revert_rc_injection_multiboot.yaml",
            "mcuboot_head_move_nrf52_revert_write_faults.yaml",
            "mcuboot_head_move_nrf52_seccounter_downgrade_rc_injection.yaml",
            "mcuboot_head_move_stm32f4_revert_driver_error.yaml",
            "mcuboot_head_offset_nrf52_revert_rc_injection_multiboot.yaml",
            "mcuboot_head_scratch_nrf52_revert_rc_injection_multiboot.yaml",
            "mcuboot_pr2109_scratch_fixed_silent.yaml",
        ]
        for relpath in negative_controls:
            with self.subTest(profile=relpath):
                raw = yaml.safe_load((ROOT / "profiles" / relpath).read_text(encoding="utf-8"))
                expect = raw.get("expect", {}) or {}
                self.assertFalse(expect.get("should_find_issues", False), relpath)

    def test_mcuboot_scratch_fixed_profiles_expect_no_issues(self):
        for suffix in ("", "_discovery"):
            fixed_name = f"mcuboot_scratch_fixed{suffix}.yaml"
            with self.subTest(profile=fixed_name):
                fixed = load_profile(ROOT / "profiles" / fixed_name, strict=True)
                self.assertFalse(fixed.expect.should_find_issues)
                self.assertFalse(expectation_requires_findings(fixed.expect))
                self.assertTrue(
                    str(fixed.bootloader_elf).endswith("oss_mcuboot_scratch_fixed.elf")
                )

    def test_generic_stm32f4_offset_profile_stays_discovery_driven(self):
        raw = yaml.safe_load(
            (
                ROOT / "profiles" / "mcuboot_head_offset_stm32f4_upgrade.yaml"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(raw.get("update_trigger"), "auto")
        self.assertNotIn("pre_boot_state", raw)
        self.assertEqual(
            raw.get("fault_sweep", {}).get("fault_types"),
            ["power_loss", "swap_progress"],
        )
        self.assertEqual(raw.get("success_criteria", {}).get("marker_address"), 0x08020014)
        self.assertEqual(raw.get("success_criteria", {}).get("marker_value"), 0x00000101)
        self.assertNotIn("page_size", raw.get("memory", {}))

    def test_stm32f4_update_caps_have_family_headroom(self):
        names = (
            'mcuboot_stm32f4_upgrade',
            'mcuboot_head_move_stm32f4_revert',
            'mcuboot_head_move_stm32f4_revert_state_search',
            'mcuboot_head_move_stm32f4_fast_revert',
            'mcuboot_head_move_stm32f4_upgrade',
            'mcuboot_head_move_stm32f4_upgrade_state_search',
            'mcuboot_head_move_stm32f4_fast_upgrade',
            'mcuboot_head_offset_stm32f4_revert',
            'mcuboot_head_offset_stm32f4_revert_state_search',
            'mcuboot_head_offset_stm32f4_fast_revert',
            'mcuboot_head_offset_stm32f4_upgrade',
            'mcuboot_head_offset_stm32f4_upgrade_state_search',
            'mcuboot_head_offset_stm32f4_fast_upgrade',
            'mcuboot_head_move_stm32f4_revert_driver_error',
            'mcuboot_head_scratch_stm32f4_fast_upgrade',
        )
        for name in names:
            with self.subTest(profile=name):
                profile = load_profile(ROOT / "profiles" / (name + ".yaml"))
                self.assertEqual(profile.fault_sweep.max_writes, "auto")
                self.assertEqual(profile.fault_sweep.max_writes_cap, 1000000)
        bounded = load_profile(
            ROOT / "profiles/mcuboot_head_move_stm32f4_revert_selftest.yaml"
        )
        self.assertEqual(bounded.fault_sweep.max_writes, 256)
        self.assertEqual(bounded.fault_sweep.max_writes_cap, 512)

    def test_generic_nrf52_move_profile_stays_discovery_driven(self):
        raw = yaml.safe_load(
            (
                ROOT / "profiles" / "mcuboot_head_move_nrf52_upgrade.yaml"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(raw.get("update_trigger"), "auto")
        self.assertNotIn("pre_boot_state", raw)
        self.assertEqual(
            raw.get("fault_sweep", {}).get("fault_types"),
            ["power_loss", "swap_progress"],
        )
        self.assertEqual(raw.get("success_criteria", {}).get("marker_address"), 0x0000C014)
        self.assertEqual(raw.get("success_criteria", {}).get("marker_value"), 0x00000101)
        self.assertFalse(raw.get("expect", {}).get("should_find_issues"))
        self.assertNotIn("page_size", raw.get("memory", {}))

    def test_mcuboot_head_move_nrf52_single_cut_profiles_expect_no_issues(self):
        for name in (
            "mcuboot_head_move_nrf52_revert.yaml",
            "mcuboot_head_move_nrf52_revert_nohashbypass.yaml",
            "mcuboot_head_move_nrf52_upgrade.yaml",
        ):
            with self.subTest(profile=name):
                profile = load_profile(ROOT / "profiles" / name, strict=True)
                self.assertFalse(profile.expect.should_find_issues)
                self.assertFalse(expectation_requires_findings(profile.expect))
                self.assertTrue(
                    str(profile.bootloader_elf).endswith("oss_mcuboot_head_move_nrf52.elf")
                )

        writeback = load_profile(
            ROOT / "profiles" / "mcuboot_head_move_nrf52_writeback.yaml", strict=True
        )
        self.assertTrue(writeback.expect.should_find_issues)
        self.assertTrue(expectation_requires_findings(writeback.expect))

    def test_extended_nrf52_move_profile_stays_discovery_driven(self):
        raw = yaml.safe_load(
            (
                ROOT / "profiles" / "mcuboot_head_move_nrf52_upgrade_extended.yaml"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(raw.get("update_trigger"), "auto")
        self.assertNotIn("pre_boot_state", raw)
        self.assertEqual(raw.get("success_criteria", {}).get("marker_address"), 0x0000C014)
        self.assertEqual(raw.get("success_criteria", {}).get("marker_value"), 0x00000101)
        self.assertIn("swap_progress", raw.get("fault_sweep", {}).get("fault_types", []))

    def test_move_upgrade_followon_profiles_use_marker_based_discovery(self):
        for name in [
            "mcuboot_head_move_nrf52_upgrade_phase2fault.yaml",
            "mcuboot_head_move_nrf52_upgrade_multifault.yaml",
            "mcuboot_head_move_nrf52_upgrade_multifault_selftest.yaml",
        ]:
            with self.subTest(profile=name):
                raw = yaml.safe_load((ROOT / "profiles" / name).read_text(encoding="utf-8"))
                self.assertEqual(raw.get("update_trigger"), "auto")
                self.assertEqual(raw.get("success_criteria", {}).get("marker_address"), 0x0000C014)
                self.assertEqual(raw.get("success_criteria", {}).get("marker_value"), 0x00000101)
                self.assertIn("swap_progress", raw.get("fault_sweep", {}).get("fault_types", []))

    def test_offset_upgrade_profiles_use_marker_based_discovery(self):
        for name in [
            "mcuboot_head_offset_nrf52_upgrade.yaml",
            "mcuboot_head_offset_nrf52_upgrade_phase2fault.yaml",
            "mcuboot_head_offset_nrf52_upgrade_multifault.yaml",
        ]:
            with self.subTest(profile=name):
                raw = yaml.safe_load((ROOT / "profiles" / name).read_text(encoding="utf-8"))
                self.assertEqual(raw.get("update_trigger"), "auto")
                self.assertEqual(raw.get("success_criteria", {}).get("marker_address"), 0x0000C014)
                self.assertEqual(raw.get("success_criteria", {}).get("marker_value"), 0x00000101)
                self.assertIn("swap_progress", raw.get("fault_sweep", {}).get("fault_types", []))

    def test_scratch_upgrade_profiles_use_marker_based_discovery(self):
        for name in [
            "mcuboot_head_scratch_nrf52_upgrade.yaml",
            "mcuboot_head_scratch_nrf52_upgrade_extended.yaml",
            "mcuboot_head_scratch_nrf52_upgrade_phase2fault.yaml",
            "mcuboot_head_scratch_nrf52_upgrade_multifault.yaml",
        ]:
            with self.subTest(profile=name):
                raw = yaml.safe_load((ROOT / "profiles" / name).read_text(encoding="utf-8"))
                self.assertEqual(raw.get("update_trigger"), "auto")
                self.assertEqual(raw.get("success_criteria", {}).get("marker_address"), 0x0000C014)
                self.assertEqual(raw.get("success_criteria", {}).get("marker_value"), 0x00000101)
                self.assertIn("swap_progress", raw.get("fault_sweep", {}).get("fault_types", []))

    def test_remaining_generic_mcuboot_upgrades_use_discovery(self):
        expected = {
            "mcuboot_head_upgrade.yaml": (0x0000C014, 0x00010001),
            "mcuboot_offset_upgrade.yaml": (0x0000C014, 0x00010001),
            "mcuboot_head_move_small_upgrade.yaml": (0x0000C014, 0x00000101),
            "mcuboot_head_offset_small_upgrade.yaml": (0x0000C014, 0x00000101),
            "mcuboot_head_scratch_small_upgrade.yaml": (0x0000C014, 0x00000101),
            "mcuboot_head_move_stm32f4_upgrade.yaml": (0x08020014, 0x00000101),
            "mcuboot_head_offset_stm32f4_upgrade.yaml": (0x08020014, 0x00000101),
            "mcuboot_head_move_stm32f4_fast_upgrade.yaml": (0x08020014, 0x00000101),
            "mcuboot_head_offset_stm32f4_fast_upgrade.yaml": (0x08020014, 0x00000101),
            "mcuboot_head_scratch_stm32f4_upgrade.yaml": (0x08008014, 0x00000101),
            "mcuboot_head_scratch_stm32f4_fast_upgrade.yaml": (0x08008014, 0x00000101),
        }
        for name, (marker_address, marker_value) in expected.items():
            with self.subTest(profile=name):
                raw = yaml.safe_load((ROOT / "profiles" / name).read_text(encoding="utf-8"))
                self.assertEqual(raw.get("update_trigger"), "auto")
                self.assertEqual(raw.get("success_criteria", {}).get("marker_address"), marker_address)
                self.assertEqual(raw.get("success_criteria", {}).get("marker_value"), marker_value)
                self.assertNotIn("image_hash", raw.get("success_criteria", {}))
                self.assertNotIn("expected_image", raw.get("success_criteria", {}))
                fault_types = raw.get("fault_sweep", {}).get("fault_types", [])
                self.assertIn("power_loss", fault_types)
                self.assertIn("swap_progress", fault_types)

    def test_stm32_scratch_writeback_inherits_vtor_handoff_criteria(self):
        writeback = load_profile(
            ROOT / "profiles" / "mcuboot_head_scratch_stm32f4_writeback.yaml"
        )
        base = load_profile(
            ROOT / "profiles" / "mcuboot_head_scratch_stm32f4_upgrade.yaml"
        )

        for field in (
            "vtor_in_slot",
            "pc_in_slot",
            "vector_table_offset",
            "marker_address",
            "marker_value",
            "image_hash",
        ):
            with self.subTest(field=field):
                self.assertEqual(
                    getattr(writeback.success_criteria, field),
                    getattr(base.success_criteria, field),
                )
        self.assertEqual(writeback.success_criteria.vtor_in_slot, "exec")

    def test_pr2100_discovery_profiles_use_stable_revert_marker(self):
        for name in (
            "mcuboot_pr2100_broken_discovery.yaml",
            "mcuboot_pr2100_fixed_discovery.yaml",
        ):
            with self.subTest(profile=name):
                raw = yaml.safe_load(
                    (ROOT / "profiles" / name).read_text(encoding="utf-8")
                )
                self.assertNotIn("pre_boot_state", raw)
                self.assertEqual(
                    raw.get("update_trigger", {}).get("type"),
                    "mcuboot_trailer_magic",
                )
                success = raw.get("success_criteria", {})
                self.assertEqual(success.get("vtor_in_slot"), "exec")
                self.assertEqual(success.get("marker_address"), 0x0000C014)
                self.assertEqual(success.get("marker_value"), 0x00000001)
                self.assertNotIn("image_hash", success)
                self.assertNotIn("expected_image", success)

    def test_run_audit_forwards_extra_args(self):
        repo_root = ROOT
        profile_path = ROOT / "profiles" / "fault_no_crc.yaml"
        output_path = ROOT / "tmp_self_test_result.json"

        with mock.patch("self_test.subprocess.run") as mock_run:
            mock_run.return_value = mock.Mock(returncode=0, stderr="")
            run_audit(
                repo_root=repo_root,
                profile_path=profile_path,
                output_path=output_path,
                quick=False,
                renode_test="renode-test",
                extra_args=["--workers", "8"],
            )

        cmd = mock_run.call_args.kwargs["args"] if "args" in mock_run.call_args.kwargs else mock_run.call_args.args[0]
        self.assertIn("--workers", cmd)
        self.assertIn("8", cmd)

    def test_run_audit_retries_missing_report_for_clean_control_timeout(self):
        profile_path = ROOT / "profiles" / "fault_no_crc.yaml"
        with tempfile.TemporaryDirectory() as td:
            output_path = Path(td) / "audit.json"
            calls = []

            def fake_run(*args, **kwargs):
                calls.append(kwargs)
                if len(calls) == 1:
                    return mock.Mock(
                        returncode=2,
                        stderr=(
                            "INFRASTRUCTURE FAILURE: renode-test failed for "
                            "control fault_at=1000000\n"
                            "Test timeout 2 minutes exceeded"
                        ),
                    )
                output_path.write_text('{"verdict":"PASS"}', encoding="utf-8")
                return mock.Mock(returncode=0, stderr="")

            with mock.patch("self_test.subprocess.run", side_effect=fake_run):
                exit_code, report, stderr = run_audit(
                    repo_root=ROOT,
                    profile_path=profile_path,
                    output_path=output_path,
                    quick=False,
                    renode_test="renode-test",
                    extra_args=[],
                )

        self.assertEqual((exit_code, report, stderr), (0, {"verdict": "PASS"}, ""))
        self.assertEqual(len(calls), 2)
        self.assertEqual(
            calls[1]["env"]["OTA_RENODE_ROBOT_TIMEOUT_MINUTES"],
            "5.0",
        )

    def test_run_audit_timeout_retry_preserves_larger_robot_budget(self):
        profile_path = ROOT / "profiles" / "fault_no_crc.yaml"
        with tempfile.TemporaryDirectory() as td:
            output_path = Path(td) / "audit.json"
            calls = []

            def fake_run(*args, **kwargs):
                calls.append(kwargs)
                if len(calls) == 1:
                    return mock.Mock(
                        returncode=2,
                        stderr=(
                            "INFRASTRUCTURE FAILURE: renode-test failed for "
                            "control fault_at=1000000\n"
                            "Test timeout 2 minutes exceeded"
                        ),
                    )
                output_path.write_text('{"verdict":"PASS"}', encoding="utf-8")
                return mock.Mock(returncode=0, stderr="")

            with mock.patch.dict(
                "os.environ",
                {"OTA_RENODE_ROBOT_TIMEOUT_MINUTES": "10"},
                clear=False,
            ):
                with mock.patch("self_test.subprocess.run", side_effect=fake_run):
                    exit_code, report, stderr = run_audit(
                        repo_root=ROOT,
                        profile_path=profile_path,
                        output_path=output_path,
                        quick=False,
                        renode_test="renode-test",
                        extra_args=[],
                    )

        self.assertEqual((exit_code, report, stderr), (0, {"verdict": "PASS"}, ""))
        self.assertEqual(len(calls), 2)
        self.assertEqual(
            calls[1]["env"]["OTA_RENODE_ROBOT_TIMEOUT_MINUTES"],
            "10.0",
        )

    def test_run_audit_does_not_retry_non_timeout_control_failure(self):
        profile_path = ROOT / "profiles" / "fault_no_crc.yaml"
        with tempfile.TemporaryDirectory() as td:
            output_path = Path(td) / "audit.json"
            with mock.patch(
                "self_test.subprocess.run",
                return_value=mock.Mock(
                    returncode=2,
                    stderr=(
                        "INFRASTRUCTURE FAILURE: Clean control failed: "
                        "expected outcome 'success', observed 'wrong_image'"
                    ),
                ),
            ) as mock_run:
                exit_code, report, _stderr = run_audit(
                    repo_root=ROOT,
                    profile_path=profile_path,
                    output_path=output_path,
                    quick=False,
                    renode_test="renode-test",
                    extra_args=[],
                )

        self.assertEqual(exit_code, 2)
        self.assertEqual(report, {})
        self.assertEqual(mock_run.call_count, 1)

    def test_run_audit_does_not_retry_fault_point_timeout(self):
        profile_path = ROOT / "profiles" / "fault_no_crc.yaml"
        with tempfile.TemporaryDirectory() as td:
            output_path = Path(td) / "audit.json"
            with mock.patch(
                "self_test.subprocess.run",
                return_value=mock.Mock(
                    returncode=2,
                    stderr=(
                        "INFRASTRUCTURE FAILURE: RenodeTimeoutError: "
                        "renode-test timed out for fault_17 fault_at=17"
                    ),
                ),
            ) as mock_run:
                exit_code, report, _stderr = run_audit(
                    repo_root=ROOT,
                    profile_path=profile_path,
                    output_path=output_path,
                    quick=False,
                    renode_test="renode-test",
                    extra_args=[],
                )

        self.assertEqual(exit_code, 2)
        self.assertEqual(report, {})
        self.assertEqual(mock_run.call_count, 1)

    def test_run_audit_does_not_retry_exit_one_timeout(self):
        profile_path = ROOT / "profiles" / "fault_no_crc.yaml"
        with tempfile.TemporaryDirectory() as td:
            output_path = Path(td) / "audit.json"
            with mock.patch(
                "self_test.subprocess.run",
                return_value=mock.Mock(
                    returncode=1,
                    stderr=(
                        "INFRASTRUCTURE FAILURE: renode-test failed for "
                        "control fault_at=1000000\n"
                        "Test timeout 2 minutes exceeded"
                    ),
                ),
            ) as mock_run:
                exit_code, report, _stderr = run_audit(
                    repo_root=ROOT,
                    profile_path=profile_path,
                    output_path=output_path,
                    quick=False,
                    renode_test="renode-test",
                    extra_args=[],
                )

        self.assertEqual(exit_code, 1)
        self.assertEqual(report, {})
        self.assertEqual(mock_run.call_count, 1)

    def test_run_audit_does_not_retry_when_timeout_report_exists(self):
        profile_path = ROOT / "profiles" / "fault_no_crc.yaml"
        with tempfile.TemporaryDirectory() as td:
            output_path = Path(td) / "audit.json"
            output_path.write_text('{"verdict":"INCONCLUSIVE"}', encoding="utf-8")
            with mock.patch(
                "self_test.subprocess.run",
                return_value=mock.Mock(
                    returncode=2,
                    stderr=(
                        "INFRASTRUCTURE FAILURE: Clean control timed out "
                        "after 120s"
                    ),
                ),
            ) as mock_run:
                exit_code, report, _stderr = run_audit(
                    repo_root=ROOT,
                    profile_path=profile_path,
                    output_path=output_path,
                    quick=False,
                    renode_test="renode-test",
                    extra_args=[],
                )

        self.assertEqual(exit_code, 2)
        self.assertEqual(report, {"verdict": "INCONCLUSIVE"})
        self.assertEqual(mock_run.call_count, 1)

    def test_run_audit_timeout_retry_is_bounded(self):
        profile_path = ROOT / "profiles" / "fault_no_crc.yaml"
        with tempfile.TemporaryDirectory() as td:
            output_path = Path(td) / "audit.json"
            with mock.patch(
                "self_test.subprocess.run",
                return_value=mock.Mock(
                    returncode=2,
                    stderr=(
                        "INFRASTRUCTURE FAILURE: RenodeTimeoutError: "
                        "renode-test timed out for control fault_at=-1"
                    ),
                ),
            ) as mock_run:
                exit_code, report, _stderr = run_audit(
                    repo_root=ROOT,
                    profile_path=profile_path,
                    output_path=output_path,
                    quick=False,
                    renode_test="renode-test",
                    extra_args=[],
                )

        self.assertEqual(exit_code, 2)
        self.assertEqual(report, {})
        self.assertEqual(mock_run.call_count, 2)

    def test_write_summary_records_partial_progress(self):
        output_path = ROOT / "tmp_self_test_summary.json"
        try:
            write_summary(
                str(output_path),
                total=5,
                detailed_results=[
                    {"profile": "one", "passed": True},
                    {"profile": "two", "passed": False},
                ],
            )
            payload = yaml.safe_load(output_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["total_profiles"], 5)
            self.assertEqual(payload["completed_profiles"], 2)
            self.assertEqual(payload["passed"], 1)
            self.assertEqual(payload["failed"], 1)
        finally:
            output_path.unlink(missing_ok=True)

    def test_build_detailed_result_keeps_raw_audit_verdict_separate(self):
        result = build_detailed_result(
            profile="mcuboot_head_move_nrf52_revert_phase2fault_selftest",
            passed=True,
            reason="No issues found, as expected",
            exit_code=1,
            report={
                "verdict": "FAIL — found 1042 issue points",
                "target_source": {
                    "revision": "4f8c0d3e2a1b9876543210fedcba0123456789ab",
                },
                "summary": {"runtime_sweep": {"bricks": 1042, "brick_rate": 0.97}},
            },
            elapsed_s=12.3456,
        )
        self.assertTrue(result["passed"])
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["audit_verdict"], "FAIL — found 1042 issue points")
        self.assertEqual(result["bricks"], 1042)
        self.assertEqual(result["brick_rate"], 0.97)
        self.assertEqual(result["elapsed_s"], 12.346)
        self.assertEqual(
            result["target_source"]["revision"],
            "4f8c0d3e2a1b9876543210fedcba0123456789ab",
        )

    def test_check_verdict_defaults_missing_expect_to_no_issues(self):
        passed, reason = check_verdict(
            profile_path=ROOT / "profiles" / "dummy.yaml",
            profile_raw={},
            report={
                "verdict": "PASS",
                "summary": {
                    "runtime_sweep": {
                        "issue_points": 0,
                        "bricks": 0,
                        "brick_rate": 0.0,
                        "control": {"effective_outcome": "success"},
                    }
                },
            },
            exit_code=0,
        )

        self.assertTrue(passed)
        self.assertEqual(reason, "No issues found, as expected")

    def test_check_verdict_rejects_infrastructure_exit_even_with_matching_report(self):
        report = {
            "verdict": "PASS",
            "summary": {
                "runtime_sweep": {
                    "issue_points": 0,
                    "bricks": 0,
                    "brick_rate": 0.0,
                    "control": {"effective_outcome": "success"},
                }
            },
        }
        for exit_code in (-9, 2, 3, 127):
            with self.subTest(exit_code=exit_code):
                passed, reason = check_verdict(
                    profile_path=ROOT / "profiles" / "dummy.yaml",
                    profile_raw={},
                    report=report,
                    exit_code=exit_code,
                )
                self.assertFalse(passed)
                self.assertIn("infrastructure failure", reason.lower())

    def test_check_verdict_rejects_incomplete_campaign_before_expectation(self):
        report = {
            "verdict": "PASS",
            "summary": {
                "runtime_sweep": {
                    "issue_points": 0,
                    "bricks": 0,
                    "brick_rate": 0.0,
                    "control": {"effective_outcome": "success"},
                    "campaign_integrity": {
                        "complete": False,
                        "requested": 3,
                        "returned": 2,
                        "incomplete": 1,
                    },
                }
            },
        }
        for profile_raw in (
            {},
            {"expect": {"mode": "exploratory"}},
            {"expect": {"mode": "hunt"}},
        ):
            with self.subTest(profile_raw=profile_raw):
                passed, reason = check_verdict(
                    profile_path=ROOT / "profiles" / "dummy.yaml",
                    profile_raw=profile_raw,
                    report=report,
                    exit_code=1,
                )
                self.assertFalse(passed)
                self.assertIn("campaign integrity is incomplete", reason.lower())

    def test_check_verdict_rejects_infrastructure_invalid_campaign_report(self):
        report = {
            "verdict": "PASS",
            "summary": {
                "runtime_sweep": {
                    "issue_points": 3,
                    "bricks": 3,
                    "brick_rate": 1.0,
                    "control": {"effective_outcome": "success"},
                    "campaign_integrity": {
                        "complete": True,
                        "requested": 3,
                        "returned": 3,
                        "infrastructure_errors": 1,
                    },
                }
            },
        }
        passed, reason = check_verdict(
            profile_path=ROOT / "profiles" / "dummy.yaml",
            profile_raw={"expect": {"mode": "exploratory"}},
            report=report,
            exit_code=0,
        )
        self.assertFalse(passed)
        self.assertIn("infrastructure_errors", reason)

    def test_check_verdict_rejects_legacy_runtime_failure_counters_without_integrity(self):
        for field in (
            "infrastructure_error_points",
            "timeout_points",
            "missing_result_points",
            "extra_result_points",
            "malformed_result_points",
            "control_timeout_points",
            "skipped_fault_points",
            "incomplete_fault_points",
        ):
            with self.subTest(field=field):
                passed, reason = check_verdict(
                    profile_path=ROOT / "profiles" / "dummy.yaml",
                    profile_raw={"expect": {"mode": "exploratory"}},
                    report={
                        "verdict": "PASS",
                        "summary": {
                            "runtime_sweep": {
                                "issue_points": 0,
                                "bricks": 0,
                                "brick_rate": 0.0,
                                "control": {"effective_outcome": "success"},
                                field: 1,
                            }
                        },
                    },
                    exit_code=0,
                )
                self.assertFalse(passed)
                self.assertIn(field, reason)

    def test_check_verdict_rejects_malformed_runtime_failure_counters(self):
        for value in (-1, True, "0"):
            with self.subTest(value=value):
                passed, reason = check_verdict(
                    profile_path=ROOT / "profiles" / "dummy.yaml",
                    profile_raw={"expect": {"mode": "exploratory"}},
                    report={
                        "verdict": "PASS",
                        "summary": {
                            "runtime_sweep": {
                                "issue_points": 0,
                                "bricks": 0,
                                "brick_rate": 0.0,
                                "control": {"effective_outcome": "success"},
                                "timeout_points": value,
                            }
                        },
                    },
                    exit_code=0,
                )
                self.assertFalse(passed)
                self.assertIn("invalid timeout_points", reason)

    def test_check_verdict_rejects_inconclusive_top_level_verdict(self):
        passed, reason = check_verdict(
            profile_path=ROOT / "profiles" / "dummy.yaml",
            profile_raw={"expect": {"mode": "exploratory"}},
            report={"verdict": "INCONCLUSIVE -- campaign result coverage is incomplete"},
            exit_code=1,
        )
        self.assertFalse(passed)
        self.assertIn("incomplete or infrastructure-invalid", reason)

    def test_check_verdict_preserves_unassessed_ownership_without_failing_fixture(self):
        passed, reason = check_verdict(
            profile_path=ROOT / "profiles" / "dummy.yaml",
            profile_raw={},
            report={
                "verdict": "PASS — whole-device layout not assessed",
                "security_aggregate": {
                    "status": "INCONCLUSIVE",
                    "inconclusive_reasons": [
                        "summary.ownership_layout whole-device ownership was not assessed: "
                        "manifest completeness was not asserted"
                    ],
                },
                "summary": {
                    "runtime_sweep": {
                        "issue_points": 0,
                        "bricks": 0,
                        "brick_rate": 0.0,
                        "control": {"effective_outcome": "success"},
                    }
                },
            },
            exit_code=0,
        )
        self.assertTrue(passed)
        self.assertIn("whole-device ownership not assessed", reason)

    def test_check_verdict_rejects_mixed_ownership_and_runtime_inconclusive(self):
        passed, reason = check_verdict(
            profile_path=ROOT / "profiles" / "dummy.yaml",
            profile_raw={},
            report={
                "verdict": "PASS — whole-device layout not assessed",
                "security_aggregate": {
                    "status": "INCONCLUSIVE",
                    "inconclusive_reasons": [
                        "summary.ownership_layout whole-device ownership was not assessed: "
                        "manifest completeness was not asserted",
                        "summary.runtime_sweep campaign is incomplete",
                    ],
                },
            },
            exit_code=0,
        )
        self.assertFalse(passed)
        self.assertIn("runtime_sweep campaign is incomplete", reason)

    def test_check_verdict_still_allows_assertion_exit_for_expected_fixture(self):
        passed, _reason = check_verdict(
            profile_path=ROOT / "profiles" / "dummy.yaml",
            profile_raw={},
            report={
                "verdict": "PASS",
                "summary": {
                    "runtime_sweep": {
                        "issue_points": 0,
                        "bricks": 0,
                        "brick_rate": 0.0,
                        "control": {"effective_outcome": "success"},
                    }
                },
            },
            exit_code=1,
        )
        self.assertTrue(passed)

    def _check_audit_expectation(self, expect, error_field):
        from argparse import Namespace
        from self_test import _evaluate_one_profile
        from tests.test_calibration_coverage import _write_trace
        from tests.test_report_rejudge import _base_profile_dict, _build_saved_audit_report
        from tests.test_verdict_causes import _control, _point
        from trace_utils import summarize_calibration_coverage

        raw = _base_profile_dict()
        del raw["invariants"], raw["invariant_config"]
        raw["expect"].update(expect)
        raw["fault_sweep"]["mram_torn_word"] = ["untouched", "programmed"]
        args = Namespace(
            quick=False, workers=None, fault_step=None, renode_remote_server_dir=None,
            renode_test=None,
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.yaml"
            path.write_text(yaml.safe_dump(raw))
            profile = load_profile(path)
            trace = path.with_suffix(".csv")
            _write_trace(trace, ["1,0,0"])
            slots = profile.memory.slots
            coverage = summarize_calibration_coverage(
                str(trace), None, slots["exec"].base, slots
            )
            self.assertEqual(coverage["status"], "slot_activity")

            # Keep the same brick count and move the finding to the other cut.
            for matches in (True, False):
                rows = [
                    _control(),
                    _point(0, "success" if matches else "no_boot", mram_torn_word="untouched"),
                    _point(1, "no_boot" if matches else "success", mram_torn_word="programmed"),
                ]
                report = _build_saved_audit_report(path, rows=rows)
                sweep = report["summary"]["runtime_sweep"]
                sweep["calibration_coverage"] = coverage
                self.assertEqual(sweep["bricks"], 1)
                self.assertEqual(error_field in sweep, not matches)
                self.assertEqual(report["summary"]["verdict_status"], "pass" if matches else "fail")
                for status in (1, 0):
                    with mock.patch("self_test.run_audit", return_value=(status, report, "")):
                        result, detail, _ = _evaluate_one_profile(
                            repo_root=ROOT, profile_path=path, tmp_path=path.parent, args=args,
                        )
                    self.assertEqual(result[1], matches, result)
                    self.assertEqual(detail["passed"], matches)
                    if not matches:
                        self.assertEqual(result[2], sweep[error_field])
                        self.assertEqual(detail["reason"], sweep[error_field])

    def test_self_test_reports_failed_point_despite_expected_brick(self):
        self._check_audit_expectation(
            {"points": {"w[0]": {"effective_outcome": "success"}}},
            "expected_points_error",
        )

    def test_self_test_reports_missing_mode_finding_despite_expected_brick(self):
        self._check_audit_expectation(
            {"findings_per_mode": ["programmed"]}, "per_mode_findings_error"
        )

    def test_check_verdict_rejects_faults_when_control_outcome_mismatches(self):
        passed, reason = check_verdict(
            profile_path=ROOT / "profiles" / "dummy.yaml",
            profile_raw={"expect": {"should_find_issues": True}},
            report={
                "summary": {
                    "runtime_sweep": {
                        "issue_points": 3,
                        "bricks": 3,
                        "control": {"effective_outcome": "wrong_image"},
                    }
                }
            },
            exit_code=0,
        )
        self.assertFalse(passed)
        self.assertEqual(reason, "Control outcome 'wrong_image' != expected 'success'")

    def test_check_verdict_rejects_faults_when_control_is_missing(self):
        passed, reason = check_verdict(
            profile_path=ROOT / "profiles" / "dummy.yaml",
            profile_raw={"expect": {"should_find_issues": True}},
            report={
                "summary": {
                    "runtime_sweep": {
                        "issue_points": 3,
                        "bricks": 3,
                    }
                }
            },
            exit_code=0,
        )
        self.assertFalse(passed)
        self.assertEqual(reason, "Clean control result is missing")

    def test_corrupted_staging_skip_profile_control_expectations(self):
        candidate = yaml.safe_load(
            (
                ROOT
                / "profiles"
                / "mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_candidates.yaml"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(candidate["success_criteria"]["expected_image"], "exec")
        self.assertEqual(candidate["expect"]["control_outcome"], "success")
        self.assertNotIn("allow_control_only_issues", candidate["expect"])

        for name in (
            "mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_critical.yaml",
            "mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_full.yaml",
        ):
            with self.subTest(profile=name):
                raw = yaml.safe_load(
                    (ROOT / "profiles" / name).read_text(encoding="utf-8")
                )
                self.assertEqual(raw["expect"]["control_outcome"], "previous_image")
                self.assertTrue(raw["expect"]["allow_control_only_issues"])

    def test_self_test_jobs_runs_profiles_concurrently_longest_first_and_preserves_order(self):
        """self_test.py --jobs 2 overlaps profiles, dispatches longest-first, and keeps summary order."""
        import threading
        from unittest import mock
        import self_test as st

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            p_fast = td_path / "fast_a.yaml"
            p_slow = td_path / "slow_b.yaml"
            p_fail = td_path / "mid_c.yaml"
            for path in (p_fast, p_slow, p_fail):
                path.write_text(
                    "expect:\n  should_find_issues: false\n", encoding="utf-8"
                )
            manifest = td_path / "manifest.json"
            manifest.write_text(
                json.dumps(
                    {
                        "default_cost_s": 60.0,
                        "profiles": {
                            "fast_a.yaml": 10.0,
                            "slow_b.yaml": 200.0,
                            "mid_c.yaml": 80.0,
                        },
                    }
                ),
                encoding="utf-8",
            )
            out_json = td_path / "summary.json"

            # Barrier proves two profiles actually run concurrently under --jobs 2.
            barrier = threading.Barrier(2, timeout=5.0)
            start_order = []
            start_lock = threading.Lock()

            def _fake_run_audit(*, profile_path, **_kw):
                with start_lock:
                    start_order.append(profile_path.name)
                if profile_path.name in ("slow_b.yaml", "mid_c.yaml"):
                    barrier.wait()
                if profile_path.name == "mid_c.yaml":
                    return (
                        1,
                        {
                            "verdict": "FAIL",
                            "summary": {
                                "runtime_sweep": {
                                    "issue_points": 1,
                                    "bricks": 1,
                                    "control": {"effective_outcome": "success"},
                                }
                            },
                        },
                        "",
                    )
                return (
                    0,
                    {
                        "verdict": "PASS",
                        "summary": {
                            "runtime_sweep": {
                                "issue_points": 0,
                                "bricks": 0,
                                "control": {"effective_outcome": "success"},
                            }
                        },
                    },
                    "",
                )

            argv = [
                "self_test.py",
                "--jobs",
                "2",
                "--runtime-manifest",
                str(manifest),
                "--profile",
                str(p_fast),
                "--profile",
                str(p_slow),
                "--profile",
                str(p_fail),
                "--output",
                str(out_json),
            ]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(
                st, "run_audit", side_effect=_fake_run_audit
            ):
                rc = st.main()

            # Negative check: one failing profile yields exit code 1.
            self.assertEqual(rc, 1)
            # Longest-cost-first dispatch starts slow_b and mid_c together first.
            self.assertEqual(set(start_order[:2]), {"slow_b.yaml", "mid_c.yaml"})
            self.assertEqual(start_order[2], "fast_a.yaml")
            # Output summary preserves original deterministic input order.
            summary = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(
                [r["profile"] for r in summary["results"]],
                ["fast_a", "slow_b", "mid_c"],
            )
            self.assertEqual(
                [r["passed"] for r in summary["results"]],
                [True, True, False],
            )
            self.assertEqual(summary["passed"], 2)
            self.assertEqual(summary["failed"], 1)

            # Positive check: all passing profiles return exit code 0.
            argv_ok = [
                "self_test.py",
                "--jobs",
                "2",
                "--runtime-manifest",
                str(manifest),
                "--profile",
                str(p_fast),
                "--profile",
                str(p_slow),
                "--output",
                str(out_json),
            ]
            barrier2 = threading.Barrier(2, timeout=5.0)

            def _fake_ok(*, profile_path, **_kw):
                barrier2.wait()
                return (
                    0,
                    {
                        "verdict": "PASS",
                        "summary": {
                            "runtime_sweep": {
                                "issue_points": 0,
                                "bricks": 0,
                                "control": {"effective_outcome": "success"},
                            }
                        },
                    },
                    "",
                )

            with mock.patch.object(sys, "argv", argv_ok), mock.patch.object(
                st, "run_audit", side_effect=_fake_ok
            ):
                self.assertEqual(st.main(), 0)

            # Invalid --jobs 0 rejected by argparse.
            with mock.patch.object(sys, "argv", ["self_test.py", "--jobs", "0"]):
                with self.assertRaises(SystemExit) as exc_ctx:
                    st.main()
                self.assertEqual(exc_ctx.exception.code, 2)


def _read_mcuboot_image_header_and_sec_cnt(image_path: Path) -> dict:
    import struct

    data = image_path.read_bytes()
    magic, load_addr, hdr_size, prot_tlv_size, img_size, flags = struct.unpack_from(
        "<IIHHII", data, 0
    )
    if magic != 0x96F3B83D:
        raise AssertionError(f"{image_path} does not start with MCUboot magic")
    sec_cnt = None
    if prot_tlv_size > 0:
        off = hdr_size + img_size
        tmagic, tlen = struct.unpack_from("<HH", data, off)
        if tmagic != 0x6908:
            raise AssertionError(f"{image_path} protected TLV magic mismatch: 0x{tmagic:04x}")
        pos = off + 4
        end = off + tlen
        while pos + 4 <= end:
            ttype, elen = struct.unpack_from("<HH", data, pos)
            if ttype == 0x50 and elen == 4:
                sec_cnt = struct.unpack_from("<I", data, pos + 4)[0]
                break
            pos += 4 + elen
    return {
        "data": data,
        "load_addr": load_addr,
        "hdr_size": hdr_size,
        "prot_tlv_size": prot_tlv_size,
        "img_size": img_size,
        "flags": flags,
        "sec_cnt": sec_cnt,
    }


class SeccounterProfileAssetAlignmentTests(unittest.TestCase):
    def test_nrf52_seccounter_profiles_match_compiled_elf_and_signed_images(self) -> None:
        import struct
        import audit_bootloader as ab
        from fault_plan import CalibrationInputs, build_fault_plan
        from trigger_discovery import _resolve_mcuboot_flash_map, validate_compiled_flash_map

        upgrade_profiles = (
            "mcuboot_head_move_nrf52_upgrade_seccounter.yaml",
            "mcuboot_head_move_nrf52_upgrade_seccounter_phase2fault.yaml",
        )
        downgrade_profiles = (
            "mcuboot_head_move_nrf52_downgrade_rejected_seccounter.yaml",
            "mcuboot_head_move_nrf52_downgrade_rejected_seccounter_phase2fault.yaml",
        )
        phase2_profiles = {
            "mcuboot_head_move_nrf52_upgrade_seccounter_phase2fault.yaml",
            "mcuboot_head_move_nrf52_downgrade_rejected_seccounter_phase2fault.yaml",
        }

        for relname in (*upgrade_profiles, *downgrade_profiles):
            profile_path = ROOT / "profiles" / relname
            with self.subTest(profile=relname):
                ab.check_profile(profile_path, repo_root=ROOT)
                profile = load_profile(profile_path, repo_root=ROOT, strict=True)

                # Compiled ELF flash map must match declared exec and staging slots.
                elf_path = ROOT / profile.bootloader_elf
                entries, err = _resolve_mcuboot_flash_map(str(elf_path))
                self.assertIsNone(err, f"{relname}: {err}")
                self.assertIsNotNone(entries)
                by_id = {entry["area_id"]: entry for entry in entries}
                self.assertEqual(
                    profile.memory.slots["exec"].base,
                    profile.bootloader_entry + by_id[1]["off"],
                )
                self.assertEqual(profile.memory.slots["exec"].size, by_id[1]["size"])
                self.assertEqual(
                    profile.memory.slots["staging"].base,
                    profile.bootloader_entry + by_id[2]["off"],
                )
                self.assertEqual(profile.memory.slots["staging"].size, by_id[2]["size"])

                geom = validate_compiled_flash_map(profile, ROOT)
                self.assertEqual(geom["status"], "match", geom)

                # Inspect both tracked images directly from disk.
                exec_img = _read_mcuboot_image_header_and_sec_cnt(ROOT / profile.images["exec"])
                staging_img = _read_mcuboot_image_header_and_sec_cnt(ROOT / profile.images["staging"])
                self.assertIsNotNone(exec_img["sec_cnt"])
                self.assertIsNotNone(staging_img["sec_cnt"])

                self.assertTrue(profile.security_policy.anti_rollback)
                self.assertIsNotNone(profile.success_criteria.marker_address)
                self.assertEqual(
                    profile.success_criteria.marker_address,
                    profile.memory.slots["exec"].base + 0x14,
                )
                self.assertIsNotNone(profile.success_criteria.marker_value)
                marker_off = (
                    profile.success_criteria.marker_address
                    - profile.memory.slots["exec"].base
                )
                self.assertEqual(
                    profile.fault_sweep.phase2_fault.enabled,
                    relname in phase2_profiles,
                )

                if relname in upgrade_profiles:
                    self.assertGreater(staging_img["sec_cnt"], exec_img["sec_cnt"])
                    self.assertEqual(profile.security_policy.minimum_version, staging_img["sec_cnt"])
                    expected_word = struct.unpack_from("<I", staging_img["data"], marker_off)[0]
                    pre_upgrade_word = struct.unpack_from("<I", exec_img["data"], marker_off)[0]
                    self.assertNotEqual(expected_word, pre_upgrade_word)
                    self.assertEqual(profile.success_criteria.marker_value, expected_word)
                else:
                    self.assertGreater(exec_img["sec_cnt"], staging_img["sec_cnt"])
                    self.assertEqual(profile.security_policy.minimum_version, exec_img["sec_cnt"])
                    expected_word = struct.unpack_from("<I", exec_img["data"], marker_off)[0]
                    downgrade_word = struct.unpack_from("<I", staging_img["data"], marker_off)[0]
                    self.assertNotEqual(expected_word, downgrade_word)
                    self.assertEqual(profile.success_criteria.marker_value, expected_word)
                    self.assertEqual(profile.fault_sweep.fault_types, ["interrupted_erase"])

                    # Downgrade rejection erases staging (0 writes, full-slot page erases).
                    staging_sectors = (
                        profile.memory.slots["staging"].size // profile.memory.page_size
                    )
                    for quick in (True, False):
                        plan = build_fault_plan(
                            profile,
                            CalibrationInputs(max_writes=0, total_erases=staging_sectors),
                            quick=quick,
                            repo_root=ROOT,
                        )
                        self.assertGreater(
                            len(plan.fault_points),
                            0,
                            f"{relname} (quick={quick}) planned 0 fault points for erase-only downgrade",
                        )
                        self.assertTrue(
                            any(ft == "e" for ft in plan.fault_types_list),
                            f"{relname} (quick={quick}) planned no erase cuts",
                        )
                        p2_specs = [
                            ft for ft in plan.fault_types_list if str(ft).startswith("p2:")
                        ]
                        if relname in phase2_profiles:
                            self.assertEqual(
                                profile.fault_sweep.phase2_fault.first_fault_types,
                                ["interrupted_erase"],
                            )
                            self.assertEqual(
                                profile.fault_sweep.phase2_fault.fault_types,
                                ["interrupted_erase"],
                            )
                            self.assertEqual(profile.fault_sweep.phase2_fault.max_points, 1)
                            self.assertGreater(len(p2_specs), 0, relname)
                            for spec in p2_specs:
                                _tag, _p1, p2_idx, p1_code, p2_code = spec.split(":")
                                self.assertEqual(p1_code, "e")
                                self.assertEqual(p2_code, "e")
                                self.assertEqual(int(p2_idx), 0)
                        else:
                            self.assertEqual(p2_specs, [], relname)

    def test_small_upgrade_profiles_match_elf_layout_and_valid_slot1_images(self) -> None:
        import struct
        import audit_bootloader as ab
        import check_mcuboot_image_vectors as vec_check
        import check_mcuboot_images as img_check
        from trigger_discovery import _resolve_mcuboot_flash_map, validate_compiled_flash_map

        small_profiles = (
            "mcuboot_head_move_small_upgrade.yaml",
            "mcuboot_head_offset_small_upgrade.yaml",
            "mcuboot_head_scratch_small_upgrade.yaml",
        )
        for relname in small_profiles:
            profile_path = ROOT / "profiles" / relname
            with self.subTest(profile=relname):
                ab.check_profile(profile_path, repo_root=ROOT)
                profile = load_profile(profile_path, repo_root=ROOT, strict=True)
                self.assertIsNone(profile.requires_build)

                # ELF flash map matches declared 128 KiB slots.
                elf_path = ROOT / profile.bootloader_elf
                entries, err = _resolve_mcuboot_flash_map(str(elf_path))
                self.assertIsNone(err, f"{relname}: {err}")
                by_id = {entry["area_id"]: entry for entry in entries}
                self.assertEqual(
                    profile.memory.slots["exec"].base,
                    profile.bootloader_entry + by_id[1]["off"],
                )
                self.assertEqual(profile.memory.slots["exec"].size, by_id[1]["size"])
                self.assertEqual(
                    profile.memory.slots["staging"].base,
                    profile.bootloader_entry + by_id[2]["off"],
                )
                self.assertEqual(profile.memory.slots["staging"].size, by_id[2]["size"])
                geom = validate_compiled_flash_map(profile, ROOT)
                self.assertEqual(geom["status"], "match", geom)

                # Both tracked images pass header, SHA-256 TLV, RSA signature, and vector checks.
                exec_path = ROOT / profile.images["exec"]
                staging_path = ROOT / profile.images["staging"]
                for role, img_path in (("exec", exec_path), ("staging", staging_path)):
                    img_res = img_check.check_image(img_path, repo_root=ROOT)
                    self.assertEqual(img_res.status, "ok", f"{relname} {role}: {img_res.message}")
                    self.assertTrue(img_res.hash_matches, img_res.message)
                    self.assertTrue(img_res.signature_verified, img_res.message)
                prof_vec_res = img_check.check_profile_vectors(profile_path, repo_root=ROOT)
                self.assertTrue(prof_vec_res.ok, prof_vec_res.message)

                # Marker matches staging image's version word directly from disk.
                staging_img = _read_mcuboot_image_header_and_sec_cnt(staging_path)
                exec_img = _read_mcuboot_image_header_and_sec_cnt(exec_path)
                self.assertIsNotNone(profile.success_criteria.marker_address)
                self.assertEqual(
                    profile.success_criteria.marker_address,
                    profile.memory.slots["exec"].base + 0x14,
                )
                marker_off = (
                    profile.success_criteria.marker_address
                    - profile.memory.slots["exec"].base
                )
                expected_word = struct.unpack_from("<I", staging_img["data"], marker_off)[0]
                self.assertEqual(profile.success_criteria.marker_value, expected_word)
                self.assertIsNone(staging_img["sec_cnt"])
                self.assertIsNone(exec_img["sec_cnt"])

                # Staging image is padded larger than exec (not truncated), fits within the
                # 128 KiB slot, and has every core exception vector inside its signed image.
                self.assertGreater(staging_img["img_size"], exec_img["img_size"])
                self.assertLess(len(staging_img["data"]), profile.memory.slots["staging"].size)

                sram_size_kb = (profile.memory.sram_end - profile.memory.sram_start) // 1024
                app_cfg = {
                    "CONFIG_ROM_START_OFFSET": staging_img["hdr_size"],
                    "CONFIG_FLASH_BASE_ADDRESS": profile.bootloader_entry,
                    "CONFIG_FLASH_LOAD_OFFSET": (
                        profile.memory.slots["exec"].base - profile.bootloader_entry
                    ),
                    "CONFIG_FLASH_SIZE": 1024,
                    "CONFIG_SRAM_BASE_ADDRESS": profile.memory.sram_start,
                    "CONFIG_SRAM_SIZE": sram_size_kb,
                }
                self.assertEqual(vec_check.check_image(exec_img["data"], app_cfg), [])
                self.assertEqual(vec_check.check_image(staging_img["data"], app_cfg), [])

                code_lo = profile.memory.slots["exec"].base + staging_img["hdr_size"]
                code_hi = code_lo + staging_img["img_size"]
                vectors = struct.unpack_from("<16I", staging_img["data"], staging_img["hdr_size"])
                self.assertNotEqual(vectors[1], 0)
                self.assertNotEqual(vectors[2], 0)
                oob_vectors = [
                    vec
                    for vec in vectors[1:]
                    if vec != 0 and not (vec & 1 and code_lo <= (vec & ~1) < code_hi)
                ]
                self.assertEqual(
                    oob_vectors,
                    [],
                    f"{relname}: staging image has out-of-bounds core vectors {oob_vectors}",
                )


if __name__ == "__main__":
    unittest.main()
