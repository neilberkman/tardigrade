#!/usr/bin/env python3
"""Unit tests for instruction-skip severity classification."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import compute_verdict, summarize_runtime_sweep
from fault_classification import (
    classify_failure_class,
    classify_instruction_skip_severity,
    is_instruction_skip_nonsecurity_wrong_image,
    result_has_issues,
    result_is_brick,
    result_issue_reasons,
    selected_unexpected_boot_slot,
)
from finding_validator import _validate_instruction_skip
from profile_loader import ProfileError, _parse_instruction_skip_config


def _profile_stub(severity_model: str = "security"):
    slot = lambda base, size: SimpleNamespace(base=base, size=size)
    return SimpleNamespace(
        memory=SimpleNamespace(
            slots={
                "exec": slot(0x00000000, 0x40000),
                "staging": slot(0x00040000, 0x40000),
            },
            page_size=4096,
        ),
        expect=SimpleNamespace(control_outcome="success", should_find_issues=False),
        fault_sweep=SimpleNamespace(
            instruction_skip_config=SimpleNamespace(severity_model=severity_model)
        ),
    )


class ParseSeverityModelTests(unittest.TestCase):
    def test_instruction_skip_config_defaults_to_security_model(self) -> None:
        cfg = _parse_instruction_skip_config(
            {"target_addresses": [{"start": "0x1000", "end": "0x1100"}]}
        )
        self.assertEqual(cfg.severity_model, "security")

    def test_instruction_skip_config_accepts_availability_model(self) -> None:
        cfg = _parse_instruction_skip_config(
            {
                "target_addresses": [{"start": "0x1000", "end": "0x1100"}],
                "severity_model": "availability",
            }
        )
        self.assertEqual(cfg.severity_model, "availability")

    def test_instruction_skip_config_rejects_unknown_severity_model(self) -> None:
        with self.assertRaises(ProfileError):
            _parse_instruction_skip_config(
                {
                    "target_addresses": [{"start": "0x1000", "end": "0x1100"}],
                    "severity_model": "bogus",
                }
            )

    def test_example_profiles_set_security_model(self) -> None:
        profiles = {
            "nxboot_style_instruction_skip_severity.yaml": True,
            "resilient_instruction_skip_severity.yaml": False,
        }
        for relpath, should_find_issues in profiles.items():
            with self.subTest(profile=relpath):
                raw = yaml.safe_load(
                    (ROOT / "profiles" / relpath).read_text(encoding="utf-8")
                )
                cfg = ((raw.get("fault_sweep") or {}).get("instruction_skip_config") or {})
                self.assertEqual(cfg.get("severity_model"), "security")
                expect = raw.get("expect") or {}
                self.assertEqual(
                    bool(expect.get("should_find_issues", False)), should_find_issues
                )


class SeverityClassificationTests(unittest.TestCase):
    def test_default_security_model_treats_no_boot_as_dos_only(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "no_boot",
            "fault_injected": True,
        }
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "dos_crash")
        self.assertFalse(result_has_issues(result, "success"))
        self.assertFalse(result_is_brick(result))
        self.assertEqual(classify_failure_class(result), "safe_dos")

    def test_availability_model_keeps_no_boot_as_issue(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "no_boot",
            "fault_injected": True,
            "instruction_skip_severity_model": "availability",
        }
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "dos_crash")
        self.assertTrue(result_has_issues(result, "success"))
        self.assertFalse(result_is_brick(result))
        self.assertEqual(classify_failure_class(result), "safe_dos")

    def test_wrong_image_is_security_bypass(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "fault_injected": True,
        }
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "security_bypass")
        self.assertTrue(result_has_issues(result, "success"))

    def test_unexpected_slot_with_bus_fault_is_security_bypass(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "bus_fault",
            "boot_slot": "staging",
            "fault_injected": True,
            "effective_success_criteria": {"vtor_slot": "exec", "image_hash_slot": ""},
            "signals": {"vtor_ok": False, "expectations_met": False},
        }
        self.assertTrue(selected_unexpected_boot_slot(result))
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "security_bypass")
        self.assertTrue(result_has_issues(result, "success"))
        self.assertFalse(result_is_brick(result))
        self.assertEqual(classify_failure_class(result), "wrong_image")

    def test_unexpected_slot_with_timeout_is_security_bypass(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "success",
            "boot_slot": "staging",
            "timeout": True,
            "fault_injected": True,
            "effective_success_criteria": {"vtor_slot": "exec", "image_hash_slot": ""},
            "signals": {"vtor_ok": False, "expectations_met": False},
        }
        self.assertTrue(selected_unexpected_boot_slot(result))
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "security_bypass")
        self.assertTrue(result_has_issues(result, "success"))
        self.assertEqual(classify_failure_class(result), "wrong_image")

    def test_correct_slot_with_bus_fault_stays_dos_only(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "bus_fault",
            "boot_slot": "exec",
            "fault_injected": True,
            "effective_success_criteria": {"vtor_slot": "exec", "image_hash_slot": ""},
            "signals": {"vtor_ok": True},
        }
        self.assertFalse(selected_unexpected_boot_slot(result))
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "dos_crash")
        self.assertFalse(result_has_issues(result, "success"))
        self.assertEqual(classify_failure_class(result), "safe_dos")

    def test_known_good_exec_hash_is_not_security_bypass(self) -> None:
        result = {
            "fault_type": "i:0x0056:nop",
            "fault_injected": True,
            "boot_outcome": "wrong_image",
            "boot_slot": "exec",
            "signals": {
                "execution_observed": True,
                "marker_ok": False,
                "image_hash_match": "exec_image",
                "image_hash_slot": "exec",
                "otadata_expect_ok": True,
                "pc_ok": True,
                "reset_vector_offset_ok": True,
                "vtor_ok": True,
            },
        }
        self.assertTrue(is_instruction_skip_nonsecurity_wrong_image(result))
        self.assertIsNone(
            classify_instruction_skip_severity(result, expected_outcome="success")
        )
        self.assertFalse(result_has_issues(result, "success"))

    def test_vtor_handoff_skip_is_not_security_bypass_in_security_model(self) -> None:
        result = {
            "fault_type": "i:0x00ce:nop",
            "fault_injected": True,
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "signals": {
                "execution_observed": True,
                "marker_ok": True,
                "otadata_expect_ok": True,
                "pc_ok": True,
                "reset_vector_offset_ok": True,
                "vtor_ok": False,
            },
        }
        self.assertTrue(is_instruction_skip_nonsecurity_wrong_image(result))
        self.assertIsNone(
            classify_instruction_skip_severity(result, expected_outcome="success")
        )
        self.assertFalse(result_has_issues(result, "success"))

    def test_nonsecurity_wrong_image_still_counts_in_availability_model(self) -> None:
        result = {
            "fault_type": "i:0x00ce:nop",
            "fault_injected": True,
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "instruction_skip_severity_model": "availability",
            "signals": {
                "execution_observed": True,
                "marker_ok": True,
                "otadata_expect_ok": True,
                "pc_ok": True,
                "reset_vector_offset_ok": True,
                "vtor_ok": False,
            },
        }
        self.assertTrue(is_instruction_skip_nonsecurity_wrong_image(result))
        self.assertTrue(result_has_issues(result, "success"))

    def test_anti_rollback_failure_is_not_suppressed(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "fault_injected": True,
            "boot_outcome": "wrong_image",
            "boot_slot": "exec",
            "signals": {
                "anti_rollback_ok": False,
                "execution_observed": True,
                "image_hash_match": "exec_image",
                "marker_ok": False,
                "otadata_expect_ok": True,
                "pc_ok": True,
                "reset_vector_offset_ok": True,
                "vtor_ok": True,
            },
        }
        self.assertFalse(is_instruction_skip_nonsecurity_wrong_image(result))
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "security_bypass")
        self.assertTrue(result_has_issues(result, "success"))

    def _build_runtime_evaluator_env(self):
        import ast
        from boot_outcomes import boot_outcome_after_stop

        runtime_src = (SCRIPTS / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
        tree = ast.parse(runtime_src, filename=str(SCRIPTS / "run_runtime_fault_sweep.py"))
        wanted = {
            "normalize_signal_token",
            "_match_configured_image_hash",
            "collect_recovery_execution_evidence",
            "recovery_failure_outcome",
            "evaluate_boot_outcome",
            "classify_fault_result",
        }
        selected = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]
        self.assertEqual({n.name for n in selected}, wanted)

        slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
        vectors = {
            0x2000: 0x20000100,
            0x2004: 0x2041,
            0x4000: 0x20000100,
            0x4004: 0x4041,
        }
        sticky_vtor = {"captured": True, "value": 0x4000, "slot": "staging"}
        sticky_pc = {"captured": True, "value": 0x4040, "slot": "staging"}

        class _Bus:
            def ReadDoubleWord(self, addr):
                return vectors.get(int(addr), 0)

        cpu = SimpleNamespace(
            Model="cortex-m4",
            IsLockedUp=False,
            XProgramStatusRegister=0,
            ExecutedInstructions=100,
            GetRegisterUnsafe=lambda idx: 0x4040 if idx == 15 else 0,
        )
        ns = {
            "as_int": int,
            "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
            "bus": _Bus(),
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": cpu}),
            "slot_ranges": slots,
            "sram_start": 0x20000000,
            "sram_end": 0x20040000,
            "sticky_vtor": sticky_vtor,
            "sticky_pc": sticky_pc,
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
            "expected_image_name": "",
            "FAULT_EXCEPTION_NUMBERS": (2, 3, 4, 5, 6),
            "boot_outcome_after_stop": boot_outcome_after_stop,
            "collect_otadata_signals": lambda: {},
            "evaluate_structured_success_checks": lambda *_a: {"requested": False, "all_ok": True},
            "capture_boot_registers": lambda: None,
        }
        mod = ast.Module(body=selected, type_ignores=[])
        ast.fix_missing_locations(mod)
        exec(compile(mod, str(SCRIPTS / "run_runtime_fault_sweep.py"), "exec"), ns)
        return ns

    def _summarize_row(self, row):
        profile = _profile_stub("security")
        control = {
            "is_control": True,
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
        }
        summary = summarize_runtime_sweep(
            [control, dict(row)],
            total_writes=1,
            profile=profile,
            expected_fault_points=1,
        )
        return compute_verdict(summary, profile.expect), summary

    def test_known_hash_in_forbidden_slot_stays_security_bypass(self) -> None:
        import hashlib

        ns = self._build_runtime_evaluator_env()
        payload = b"approved application image"
        digest = hashlib.sha256(payload).hexdigest()
        ns.update(
            expected_exec_sha256=digest,
            image_exec_sha256=digest,
            expected_image_name="exec",
            compute_slot_hash=lambda _slot: digest,
        )
        criteria = {
            "vtor_slot": "exec",
            "image_hash_slot": "any",
            "image_hash": True,
            "expected_image": "exec",
        }
        outcome, slot, signals = ns["evaluate_boot_outcome"](
            0x4000,
            0x4040,
            fault_injected=True,
            effective_criteria=criteria,
            p2_status={"reason": "vtor_captured"},
        )
        row = {
            "is_control": False,
            "fault_injected": True,
            "fault_type": "i",
            "fault_at": 1,
            "boot_outcome": outcome,
            "boot_slot": slot,
            "effective_success_criteria": criteria,
            "signals": signals,
        }
        row["fault_class"] = ns["classify_fault_result"](outcome, slot, signals, criteria)

        self.assertEqual(outcome, "wrong_image")
        self.assertEqual(slot, "staging")
        self.assertEqual(signals["image_hash_match"], "exec_image")
        self.assertFalse(signals["vtor_ok"])
        self.assertTrue(selected_unexpected_boot_slot(row))
        self.assertFalse(is_instruction_skip_nonsecurity_wrong_image(row))
        sev = classify_instruction_skip_severity(row, expected_outcome="success")
        self.assertEqual(sev["severity"], "security_bypass")
        self.assertEqual(
            result_issue_reasons(row, "success"),
            ["boot_outcome", "vtor_expectation"],
        )
        verdict, summary = self._summarize_row(row)
        self.assertTrue(verdict.startswith("FAIL"))
        self.assertEqual(summary["issue_points"], 1)

    def test_allowlist_outside_digest_with_vtor_any_and_exec_hash_slot_fails(self) -> None:
        import hashlib

        ns = self._build_runtime_evaluator_env()
        payloads = {"exec": b"allowed application", "staging": b"other application"}
        measured = []

        def measure(sn):
            measured.append(sn)
            return hashlib.sha256(payloads[sn]).hexdigest()

        allowed = hashlib.sha256(payloads["exec"]).hexdigest()
        criteria = {
            "vtor_slot": "any",
            "image_hash": True,
            "image_hash_slot": "exec",
            "allowed_images": ["exec"],
        }
        ns.update(
            allowed_image_hashes=[{"name": "exec", "sha256": allowed}],
            compute_slot_hash=measure,
        )
        outcome, slot, signals = ns["evaluate_boot_outcome"](
            0x4000,
            0x4040,
            fault_injected=True,
            effective_criteria=criteria,
            p2_status={"reason": "vtor_captured"},
        )
        row = {
            "is_control": False,
            "fault_injected": True,
            "fault_type": "i",
            "fault_at": 1,
            "boot_outcome": outcome,
            "boot_slot": slot,
            "effective_success_criteria": criteria,
            "signals": signals,
        }
        row["fault_class"] = ns["classify_fault_result"](outcome, slot, signals, criteria)

        self.assertEqual(measured, [])
        self.assertEqual(signals["image_hash_match"], "skipped")
        self.assertTrue(selected_unexpected_boot_slot(row))
        verdict, summary = self._summarize_row(row)
        self.assertTrue(verdict.startswith("FAIL"))
        self.assertEqual(summary["issue_points"], 1)

    def test_pc_pin_to_exec_rejects_staging_execution_as_security_bypass(self) -> None:
        ns = self._build_runtime_evaluator_env()
        ns["success_pc_slot"] = "exec"
        criteria = {
            "vtor_slot": "any",
            "image_hash": True,
            "image_hash_slot": "exec",
            "expected_image": "staging",
        }
        outcome, slot, signals = ns["evaluate_boot_outcome"](
            0x4000,
            0x4040,
            fault_injected=True,
            effective_criteria=criteria,
            p2_status={"reason": "vtor_captured"},
        )
        row = {
            "is_control": False,
            "fault_injected": True,
            "fault_type": "i",
            "fault_at": 1,
            "boot_outcome": outcome,
            "boot_slot": slot,
            "effective_success_criteria": criteria,
            "signals": signals,
        }
        row["fault_class"] = ns["classify_fault_result"](outcome, slot, signals, criteria)

        self.assertEqual(outcome, "wrong_pc")
        self.assertFalse(signals["pc_ok"])
        sev = classify_instruction_skip_severity(row, expected_outcome="success")
        self.assertEqual(sev["severity"], "security_bypass")
        self.assertEqual(
            result_issue_reasons(row, "success"),
            ["boot_outcome", "pc_expectation"],
        )
        verdict, summary = self._summarize_row(row)
        self.assertTrue(verdict.startswith("FAIL"))
        self.assertEqual(summary["issue_points"], 1)

    def test_non_instruction_skip_fault_types_preserve_slot_precedence(self) -> None:
        ns = self._build_runtime_evaluator_env()
        for vtor_criterion in ("any", "staging"):
            criteria = {
                "vtor_slot": vtor_criterion,
                "image_hash": True,
                "image_hash_slot": "exec",
                "expected_image": "staging",
            }
            outcome, slot, signals = ns["evaluate_boot_outcome"](
                0x4000,
                0x4040,
                fault_injected=True,
                effective_criteria=criteria,
                p2_status={"reason": "vtor_captured"},
            )
            for fault_type in ("w", "e", "b"):
                with self.subTest(vtor_criterion=vtor_criterion, fault_type=fault_type):
                    row = {
                        "is_control": False,
                        "fault_injected": True,
                        "fault_type": fault_type,
                        "fault_at": 1,
                        "boot_outcome": outcome,
                        "boot_slot": slot,
                        "effective_success_criteria": criteria,
                        "signals": signals,
                    }
                    row["fault_class"] = ns["classify_fault_result"](
                        outcome, slot, signals, criteria
                    )
                    self.assertTrue(selected_unexpected_boot_slot(row))
                    self.assertEqual(result_issue_reasons(row, "success"), ["boot_outcome"])
                    verdict, summary = self._summarize_row(row)
                    self.assertTrue(verdict.startswith("FAIL"))
                    self.assertEqual(summary["issue_points"], 1)


class SeveritySummaryTests(unittest.TestCase):
    def test_crash_only_instruction_skip_passes_with_advisory(self) -> None:
        profile = _profile_stub("security")
        results = [
            {
                "is_control": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_injected": False,
            },
            {
                "is_control": False,
                "fault_injected": True,
                "fault_at": 1,
                "fault_type": "i:0x1234:nop",
                "fault_address": "0x00001234",
                "boot_outcome": "no_boot",
                "boot_slot": None,
            },
        ]
        summary = summarize_runtime_sweep(results, total_writes=10, profile=profile)
        self.assertEqual(summary["issue_points"], 0)
        self.assertEqual(summary["security_bypass_points"], 0)
        self.assertEqual(summary["dos_crash_points"], 1)
        verdict = compute_verdict(summary, profile.expect)
        self.assertEqual(
            verdict,
            "PASS — 0 security bypass points (1 DoS crash points, expected for glitch model)",
        )

    def test_captured_usage_fault_is_complete_dos_advisory(self) -> None:
        profile = _profile_stub("security")
        results = [
            {
                "is_control": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_injected": False,
            },
            {
                "is_control": False,
                "fault_injected": True,
                "fault_at": 1,
                "fault_type": "i:0x0800f354:nop",
                "fault_address": "0x0800f354",
                "boot_outcome": "bus_fault",
                "initial_boot_outcome": "bus_fault",
                "final_boot_outcome": "bus_fault",
                "boot_slot": None,
                "boot_cycles": [
                    {
                        "cycle": 0,
                        "boot_outcome": "bus_fault",
                        "stop_reason": "wall_timeout(9s)",
                        "signals": {
                            "bus_fault_detected": True,
                            "cfsr": "0x00030000",
                        },
                    }
                ],
                "signals": {
                    "bus_fault_detected": True,
                    "cfsr": "0x00030000",
                },
                "recovery_execution": {"hardfault_observed": True},
            },
        ]
        summary = summarize_runtime_sweep(
            results,
            total_writes=1,
            profile=profile,
            expected_fault_points=1,
        )
        self.assertEqual(summary["timeout_points"], 0)
        self.assertEqual(summary["dos_crash_points"], 1)
        self.assertEqual(summary["issue_points"], 0)
        self.assertTrue(summary["campaign_complete"])
        self.assertEqual(
            compute_verdict(summary, profile.expect),
            "PASS — 0 security bypass points (1 DoS crash points, expected for glitch model)",
        )

    def test_security_bypass_still_fails(self) -> None:
        profile = _profile_stub("security")
        results = [
            {
                "is_control": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_injected": False,
            },
            {
                "is_control": False,
                "fault_injected": True,
                "fault_at": 1,
                "fault_type": "i:0x1234:nop",
                "fault_address": "0x00001234",
                "boot_outcome": "wrong_image",
                "boot_slot": "staging",
            }
        ]
        summary = summarize_runtime_sweep(results, total_writes=10, profile=profile)
        self.assertEqual(summary["issue_points"], 1)
        self.assertEqual(summary["security_bypass_points"], 1)
        self.assertEqual(summary["failures"][0]["severity"], "security_bypass")
        verdict = compute_verdict(summary, profile.expect)
        self.assertEqual(verdict, "FAIL — found 1 security bypass points")

    def test_unexpected_slot_bus_fault_counts_as_security_bypass(self) -> None:
        profile = _profile_stub("security")
        results = [
            {
                "is_control": False,
                "fault_injected": True,
                "fault_at": 1,
                "fault_type": "i:0x1234:nop",
                "fault_address": "0x00001234",
                "boot_outcome": "bus_fault",
                "boot_slot": "staging",
                "effective_success_criteria": {"vtor_slot": "exec", "image_hash_slot": ""},
                "signals": {"vtor_ok": False, "expectations_met": False},
            }
        ]
        summary = summarize_runtime_sweep(results, total_writes=10, profile=profile)
        self.assertEqual(summary["issue_points"], 1)
        self.assertEqual(summary["security_bypass_points"], 1)
        self.assertEqual(summary["dos_crash_points"], 0)
        self.assertEqual(summary["failures"][0]["severity"], "security_bypass")

    def test_availability_mode_counts_dos_as_issue(self) -> None:
        profile = _profile_stub("availability")
        results = [
            {
                "is_control": False,
                "fault_injected": True,
                "fault_at": 1,
                "fault_type": "i:0x1234:nop",
                "fault_address": "0x00001234",
                "boot_outcome": "no_boot",
                "boot_slot": None,
            }
        ]
        summary = summarize_runtime_sweep(results, total_writes=10, profile=profile)
        self.assertEqual(summary["issue_points"], 1)
        self.assertEqual(summary["dos_crash_points"], 1)


class SeverityValidatorTests(unittest.TestCase):
    def test_security_model_skips_rerun_for_dos_crash(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "no_boot",
            "boot_slot": None,
            "fault_injected": True,
        }
        validation = _validate_instruction_skip(
            result,
            expected_outcome="success",
            rerun_point=lambda *_args, **_kwargs: self.fail("rerun should not be needed"),
            annotate_checks=lambda _items: None,
        )
        self.assertEqual(validation["stage"], "dismissed")
        self.assertEqual(validation["disposition"], "dos_only")
        self.assertEqual(validation["severity"], "dos_crash")

    def test_availability_model_skips_rerun_but_keeps_issue(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "no_boot",
            "boot_slot": None,
            "fault_injected": True,
            "instruction_skip_severity_model": "availability",
        }
        validation = _validate_instruction_skip(
            result,
            expected_outcome="success",
            rerun_point=lambda *_args, **_kwargs: self.fail("rerun should not be needed"),
            annotate_checks=lambda _items: None,
        )
        self.assertEqual(validation["stage"], "validated")
        self.assertEqual(validation["disposition"], "confirmed")
        self.assertEqual(validation["severity"], "dos_crash")

    def test_wrong_slot_bus_fault_requires_replay_and_can_validate(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "bus_fault",
            "boot_slot": "staging",
            "fault_injected": True,
            "effective_success_criteria": {"vtor_slot": "exec", "image_hash_slot": ""},
            "signals": {"vtor_ok": False, "expectations_met": False},
        }

        def rerun_point(_fault_at, fault_type, _extra_robot_vars=None):
            return {
                "fault_type": fault_type,
                "boot_outcome": "bus_fault",
                "boot_slot": "staging",
                "fault_injected": True,
                "effective_success_criteria": {"vtor_slot": "exec", "image_hash_slot": ""},
                "signals": {"vtor_ok": False, "expectations_met": False},
            }

        validation = _validate_instruction_skip(
            result,
            expected_outcome="success",
            rerun_point=rerun_point,
            annotate_checks=lambda _items: None,
        )
        self.assertEqual(validation["stage"], "validated")
        self.assertEqual(validation["disposition"], "confirmed")
        self.assertEqual(validation["severity"], "security_bypass")


if __name__ == "__main__":
    unittest.main()
