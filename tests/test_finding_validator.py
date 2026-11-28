#!/usr/bin/env python3
"""Unit tests for the adversarial finding validator."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import compute_region_breakdown, summarize_runtime_sweep
from fault_classification import (
    classify_failure_class,
    result_has_initial_timeout,
    result_has_issues,
    result_is_brick,
    result_is_timeout,
)
from finding_validator import (
    _apply_validation,
    _steady_state_status,
    _validate_instruction_skip,
    _validate_write_fault,
    validate_runtime_findings,
)


def _profile_stub():
    slot = lambda base, size: SimpleNamespace(base=base, size=size)
    return SimpleNamespace(
        memory=SimpleNamespace(
            slots={
                "exec": slot(0x00000000, 0x40000),
                "staging": slot(0x00040000, 0x40000),
            },
            page_size=4096,
        ),
        expect=SimpleNamespace(control_outcome="success"),
    )


class InstructionSkipValidationTests(unittest.TestCase):
    def test_probe_shows_later_layer_catch_dismisses_without_rerun(self) -> None:
        result = {
            "fault_type": "i:0x1234",
            "boot_outcome": "no_boot",
            "boot_slot": None,
            "fault_injected": True,
            "signals": {
                "verification_probe_classification": "first_layer_breached_second_caught",
                "verification_defense_in_depth": "held",
                "verification_bypass_detected": True,
                "verification_bypass_labels": ["hash_validation"],
                "verification_probes": {
                    "hash_validation": {
                        "reached": True,
                        "return_value": "0x00000000",
                        "bypassed": True,
                    },
                    "slot_validation": {
                        "reached": True,
                        "return_value": "0xFFFFFFFF",
                        "bypassed": False,
                    },
                },
            },
        }

        validation = _validate_instruction_skip(
            result,
            expected_outcome="success",
            rerun_point=lambda *_args, **_kwargs: self.fail("rerun should not be needed"),
            annotate_checks=lambda _items: None,
        )

        self.assertEqual(validation["stage"], "dismissed")
        self.assertEqual(validation["disposition"], "defense_in_depth")
        self.assertEqual(validation["glitch_models"]["nop"], "bypass")
        self.assertEqual(validation["defense_in_depth"], "held")
        self.assertEqual(
            validation["counterfactuals"]["defense_chain"],
            "first_layer_breached_second_caught",
        )

    def test_nop_reproduction_promotes_to_validated(self) -> None:
        result = {
            "fault_type": "i:0x1234",
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "fault_injected": True,
        }

        def rerun_point(_fault_at, fault_type, _extra_robot_vars=None):
            if fault_type.endswith(":nop"):
                return {
                    "fault_type": fault_type,
                    "boot_outcome": "wrong_image",
                    "boot_slot": "staging",
                    "fault_injected": True,
                }
            return {
                "fault_type": fault_type,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_injected": True,
            }

        validation = _validate_instruction_skip(
            result,
            expected_outcome="success",
            rerun_point=rerun_point,
            annotate_checks=lambda _items: None,
        )

        self.assertEqual(validation["stage"], "validated")
        self.assertEqual(validation["disposition"], "confirmed")
        self.assertEqual(validation["glitch_models"]["nop"], "bypass")
        self.assertEqual(validation["glitch_realism"], "common")
        self.assertEqual(validation["defense_in_depth"], "defeated")

    def test_only_secondary_model_reproduction_stays_candidate(self) -> None:
        result = {
            "fault_type": "i:0x1234",
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "fault_injected": True,
        }

        def rerun_point(_fault_at, fault_type, _extra_robot_vars=None):
            if fault_type.endswith(":branch_invert"):
                return {
                    "fault_type": fault_type,
                    "boot_outcome": "wrong_image",
                    "boot_slot": "staging",
                    "fault_injected": True,
                }
            return {
                "fault_type": fault_type,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_injected": True,
            }

        validation = _validate_instruction_skip(
            result,
            expected_outcome="success",
            rerun_point=rerun_point,
            annotate_checks=lambda _items: None,
        )

        self.assertEqual(validation["stage"], "candidate")
        self.assertEqual(validation["disposition"], "model_specific_candidate")
        self.assertEqual(validation["glitch_models"]["nop"], "no_bypass")
        self.assertEqual(validation["glitch_models"]["branch_invert"], "bypass")
        self.assertEqual(validation["glitch_realism"], "plausible")


class WriteFaultValidationTests(unittest.TestCase):
    def test_phase1_halt_marks_harness_artifact(self) -> None:
        result = {
            "fault_type": "s",
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "fault_injected": True,
            "signals": {
                "phase1_stop_reason": "fault_fired",
            },
        }

        validation = _validate_write_fault(result, expected_outcome="success")
        self.assertEqual(validation["stage"], "dismissed")
        self.assertEqual(validation["disposition"], "harness_artifact")
        self.assertEqual(validation["inverse_validation"], "harness_artifact")

    def test_post_boot_rewrite_marks_self_healed(self) -> None:
        result = {
            "fault_type": "x",
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "fault_injected": True,
            "signals": {
                "phase1_continued_after_fault": True,
                "fault_word_changed_post_boot": True,
            },
        }

        validation = _validate_write_fault(result, expected_outcome="success")
        self.assertEqual(validation["stage"], "dismissed")
        self.assertEqual(validation["disposition"], "self_healed")
        self.assertEqual(validation["self_healing"], "healed")

    def test_rc_injection_fail_closed_is_dos_only_by_default(self) -> None:
        result = {
            "fault_type": "x",
            "boot_outcome": "no_boot",
            "boot_slot": None,
            "fault_injected": True,
            "signals": {
                "phase1_continued_after_fault": True,
                "fault_word_changed_post_boot": False,
            },
        }

        validation = _validate_write_fault(result, expected_outcome="success")
        self.assertEqual(validation["stage"], "dismissed")
        self.assertEqual(validation["disposition"], "dos_only")
        self.assertEqual(validation["reasons"], ["rc_injection_fail_closed"])

    def test_rc_injection_availability_model_retains_no_boot(self) -> None:
        result = {
            "fault_type": "x",
            "boot_outcome": "no_boot",
            "boot_slot": None,
            "fault_injected": True,
            "signals": {
                "phase1_continued_after_fault": True,
                "fault_word_changed_post_boot": False,
            },
        }

        validation = _validate_write_fault(
            result,
            expected_outcome="success",
            rc_injection_severity_model="availability",
        )
        self.assertEqual(validation["stage"], "validated")
        self.assertEqual(validation["disposition"], "confirmed")

    def test_rc_injection_availability_failure_survives_later_rewrite(self) -> None:
        result = {
            "fault_type": "x",
            "boot_outcome": "no_boot",
            "boot_slot": None,
            "fault_injected": True,
            "signals": {
                "phase1_continued_after_fault": True,
                "fault_word_changed_post_boot": True,
            },
        }

        validation = _validate_write_fault(
            result,
            expected_outcome="success",
            rc_injection_severity_model="availability",
        )
        self.assertEqual(validation["stage"], "validated")
        self.assertEqual(validation["disposition"], "confirmed")
        self.assertEqual(validation["self_healing"], "healed")
        self.assertEqual(
            validation["reasons"], ["rc_injection_availability_failure"]
        )

    def test_rc_injection_availability_model_retains_bus_fault(self) -> None:
        result = {
            "fault_type": "x",
            "boot_outcome": "bus_fault",
            "boot_slot": None,
            "fault_injected": True,
            "signals": {"phase1_continued_after_fault": True},
        }

        validation = _validate_write_fault(
            result,
            expected_outcome="success",
            rc_injection_severity_model="availability",
        )
        self.assertEqual(validation["stage"], "validated")
        self.assertEqual(validation["disposition"], "confirmed")
        self.assertEqual(validation["security_property"], "availability")


def _driver_error_result(*, model, applied=True, boot_outcome="hard_fault"):
    """A g point shaped like move-nrf52-revert fault 24365 on MCUboot HEAD."""
    signals = {
        "phase1_continued_after_fault": True,
        "fault_word_changed_post_boot": False,
        "driver_error_model": model,
    }
    result = {
        "is_control": False,
        "fault_type": "g",
        "fault_at": 24365,
        "fault_injected": True,
        "boot_outcome": boot_outcome,
        "boot_slot": None,
        "signals": signals,
    }
    if model == "software_return_code":
        signals["rc_injection_model"] = "software_return_code"
        signals["rc_injection_applied"] = applied
        result["rc_injection"] = {"applied": applied}
    return result


def _validate_in_sweep(result, *, severity_model=None):
    rc_cfg = (
        None
        if severity_model is None
        else SimpleNamespace(severity_model=severity_model, require_applied=True)
    )
    profile = SimpleNamespace(
        memory=_profile_stub().memory,
        expect=SimpleNamespace(control_outcome="success"),
        fault_sweep=SimpleNamespace(
            instruction_skip_config=None,
            rc_injection_config=rc_cfg,
        ),
    )
    with mock.patch("finding_validator.build_fault_robot_vars", return_value=[]), \
         mock.patch("finding_validator._make_single_point_runner"):
        validate_runtime_findings(
            results=[result],
            profile=profile,
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="suite.robot",
            robot_vars=[],
            work_dir=ROOT,
            renode_remote_server_dir="/tmp",
        )
    return summarize_runtime_sweep([result], profile=profile)


class DriverErrorReturnCodeTests(unittest.TestCase):
    """driver_error delivered through the return hook is classified as x."""

    def test_return_hook_driver_error_fail_closed_is_dos_only(self) -> None:
        result = _driver_error_result(model="software_return_code")

        validation = _validate_write_fault(result, expected_outcome="success")
        self.assertEqual(validation["stage"], "dismissed")
        self.assertEqual(validation["disposition"], "dos_only")
        self.assertEqual(validation["reasons"], ["rc_injection_fail_closed"])
        self.assertEqual(validation["glitch_models"]["register_zero"], "observed")

    def test_return_hook_driver_error_is_not_a_brick_in_the_sweep(self) -> None:
        result = _driver_error_result(model="software_return_code")

        summary = _validate_in_sweep(result)
        self.assertEqual(result["finding_validation"]["disposition"], "dos_only")
        self.assertEqual(result["rc_injection_severity_model"], "security")
        self.assertEqual(summary["bricks"], 0)
        self.assertEqual(summary["issue_points"], 0)
        self.assertEqual(classify_failure_class(result), "safe_dos")

    def test_return_hook_driver_error_availability_model_retains_brick(self) -> None:
        result = _driver_error_result(model="software_return_code")

        summary = _validate_in_sweep(result, severity_model="availability")
        self.assertEqual(result["finding_validation"]["disposition"], "confirmed")
        self.assertEqual(result["rc_injection_severity_model"], "availability")
        self.assertEqual(summary["bricks"], 1)
        self.assertEqual(summary["issue_points"], 1)

    def test_return_hook_driver_error_availability_bus_fault_is_a_brick(self) -> None:
        result = _driver_error_result(
            model="software_return_code", boot_outcome="bus_fault"
        )
        result["rc_injection_severity_model"] = "availability"

        self.assertTrue(result_has_issues(result, "success"))
        self.assertTrue(result_is_brick(result))

    def test_status_flag_driver_error_keeps_its_classification(self) -> None:
        result = _driver_error_result(model="peripheral_status_flag")

        validation = _validate_write_fault(result, expected_outcome="success")
        self.assertEqual(validation["stage"], "validated")
        self.assertEqual(validation["disposition"], "confirmed")
        self.assertEqual(validation["glitch_models"]["register_zero"], "not_applicable")
        self.assertNotIn("rc_injection_severity_model", result)

        summary = _validate_in_sweep(_driver_error_result(model="peripheral_status_flag"))
        self.assertEqual(summary["bricks"], 1)

    def test_status_flag_driver_error_ignores_availability_model(self) -> None:
        result = _driver_error_result(
            model="peripheral_status_flag", boot_outcome="bus_fault"
        )
        result["rc_injection_severity_model"] = "availability"

        self.assertFalse(result_is_brick(result))

    def test_unapplied_return_hook_driver_error_keeps_its_classification(self) -> None:
        result = _driver_error_result(model="software_return_code", applied=False)

        validation = _validate_write_fault(result, expected_outcome="success")
        self.assertEqual(validation["stage"], "validated")
        self.assertEqual(validation["disposition"], "confirmed")


class ValidationClassificationTests(unittest.TestCase):
    def test_initial_wall_timeout_is_detected_even_when_raw_outcome_is_no_boot(self) -> None:
        result = {
            "boot_outcome": "no_boot",
            "signals": {"phase2_stop_reason": "wall_timeout(30s)"},
        }
        self.assertTrue(result_has_initial_timeout(result))
        self.assertTrue(result_is_timeout(result))

    def test_initial_instruction_limit_is_incomplete(self) -> None:
        result = {
            "boot_outcome": "no_boot",
            "signals": {"phase2_stop_reason": "instruction_limit(500000)"},
        }
        self.assertTrue(result_has_initial_timeout(result))
        self.assertTrue(result_is_timeout(result))

    def test_rc_availability_bus_fault_is_an_issue_and_brick(self) -> None:
        result = {
            "fault_type": "x",
            "fault_injected": True,
            "boot_outcome": "bus_fault",
            "rc_injection_severity_model": "availability",
        }

        self.assertTrue(result_has_issues(result, "success"))
        self.assertTrue(result_is_brick(result))
        self.assertEqual(classify_failure_class(result), "unrecoverable")

    def test_rc_availability_overrides_stale_safe_dos_class(self) -> None:
        result = {
            "fault_type": "x",
            "fault_injected": True,
            "boot_outcome": "bus_fault",
            "fault_class": "safe_dos",
            "rc_injection_severity_model": "availability",
        }

        self.assertEqual(classify_failure_class(result), "unrecoverable")

    def test_dismissed_rc_dos_is_not_counted_as_recovery(self) -> None:
        result = {
            "is_control": False,
            "fault_type": "x",
            "fault_at": 1,
            "fault_injected": True,
            "boot_outcome": "no_boot",
            "boot_slot": None,
        }
        _apply_validation(
            result,
            _validate_write_fault(result, expected_outcome="success"),
        )

        summary = summarize_runtime_sweep([result])
        self.assertEqual(summary["recoveries"], 0)
        self.assertEqual(summary["bricks"], 0)
        self.assertEqual(summary["issue_points"], 0)

    def test_budget_with_observed_execution_is_still_incomplete(self) -> None:
        result = {
            "boot_outcome": "no_boot",
            "signals": {
                "phase1_stop_reason": "budget",
                "execution_observed": True,
                "liveness_established": False,
            },
        }
        self.assertTrue(result_has_initial_timeout(result))
        self.assertTrue(result_is_timeout(result))

    def test_concrete_initial_stall_is_not_reclassified_by_followup_timeout(self) -> None:
        result = {
            "initial_boot_outcome": "no_boot",
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "no_boot", "stop_reason": "no_boot_stall(20s)"},
                {"cycle": 1, "boot_outcome": "timeout", "stop_reason": "wall_timeout(10s)"},
            ],
        }
        self.assertFalse(result_has_initial_timeout(result))
        self.assertTrue(result_is_timeout(result))

    def test_concrete_terminal_outcome_overrides_legacy_timeout_flag(self) -> None:
        result = {
            "boot_outcome": "success",
            "boot_slot": "staging",
            "timeout": True,
        }
        self.assertFalse(result_has_initial_timeout(result))
        self.assertFalse(result_is_timeout(result))

    def test_cycle_zero_terminal_outcome_overrides_copied_initial_timeout(self) -> None:
        result = {
            "initial_boot_outcome": "timeout",
            "boot_outcome": "success",
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "success", "stop_reason": "vtor_captured"},
            ],
        }
        self.assertFalse(result_has_initial_timeout(result))
        self.assertFalse(result_is_timeout(result))

    def test_captured_usage_fault_outranks_cycle_wall_budget_reason(self) -> None:
        result = {
            "fault_type": "i:0x0800f354:nop",
            "boot_outcome": "bus_fault",
            "initial_boot_outcome": "bus_fault",
            "final_boot_outcome": "bus_fault",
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
        }
        self.assertFalse(result_has_initial_timeout(result))
        self.assertFalse(result_is_timeout(result))

    def test_validator_leaves_initial_timeout_unvalidated(self) -> None:
        result = {
            "fault_injected": True,
            "fault_type": "w",
            "boot_outcome": "no_boot",
            "signals": {"phase2_stop_reason": "wall_timeout(30s)"},
        }
        profile = SimpleNamespace(
            expect=SimpleNamespace(control_outcome="success"),
            fault_sweep=None,
        )
        with mock.patch("finding_validator.build_fault_robot_vars", return_value=[]), \
             mock.patch("finding_validator._make_single_point_runner"):
            validate_runtime_findings(
                results=[result],
                profile=profile,
                repo_root=ROOT,
                renode_test="renode-test",
                robot_suite="suite.robot",
                robot_vars=[],
                work_dir=ROOT,
                renode_remote_server_dir="/tmp",
            )
        self.assertNotIn("finding_validation", result)

    def test_no_followup_boot_is_not_reported_as_persistent(self) -> None:
        result = {
            "boot_outcome": "no_boot",
            "initial_boot_outcome": "no_boot",
            "final_boot_outcome": "no_boot",
            "signals": {"multiboot_cycles_run": 0},
        }
        self.assertEqual(_steady_state_status(result), "single_boot_only")

    def test_followup_boot_preserves_persistent_status(self) -> None:
        result = {
            "boot_outcome": "no_boot",
            "initial_boot_outcome": "no_boot",
            "final_boot_outcome": "no_boot",
            "signals": {"multiboot_cycles_run": 1},
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "no_boot"},
                {"cycle": 1, "boot_outcome": "no_boot"},
            ],
        }
        self.assertEqual(_steady_state_status(result), "persistent_after_followup")

    def test_stale_followup_counter_cannot_claim_persistence(self) -> None:
        result = {
            "boot_outcome": "no_boot",
            "initial_boot_outcome": "no_boot",
            "final_boot_outcome": "no_boot",
            "signals": {"multiboot_cycles_run": 1},
            "boot_cycles": [{"cycle": 0, "boot_outcome": "no_boot"}],
        }
        self.assertEqual(_steady_state_status(result), "single_boot_only")

    def test_candidate_and_dismissed_findings_are_not_reportable(self) -> None:
        candidate = {
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "fault_injected": True,
        }
        _apply_validation(
            candidate,
            {
                "stage": "candidate",
                "disposition": "model_specific_candidate",
                "glitch_models": {},
                "glitch_realism": "plausible",
                "defense_in_depth": "partial",
                "inverse_validation": "not_applicable",
                "self_healing": "not_applicable",
            },
        )

        dismissed = {
            "boot_outcome": "no_boot",
            "boot_slot": None,
            "fault_injected": True,
        }
        _apply_validation(
            dismissed,
            {
                "stage": "dismissed",
                "disposition": "defense_in_depth",
                "glitch_models": {},
                "glitch_realism": "common",
                "defense_in_depth": "held",
                "inverse_validation": "not_applicable",
                "self_healing": "not_applicable",
            },
        )

        self.assertFalse(result_has_issues(candidate, "success"))
        self.assertFalse(result_is_brick(candidate))
        self.assertEqual(classify_failure_class(candidate), "candidate")

        self.assertFalse(result_has_issues(dismissed, "success"))
        self.assertFalse(result_is_brick(dismissed))
        self.assertEqual(classify_failure_class(dismissed), "defense_in_depth")


class ValidationReportingTests(unittest.TestCase):
    def test_initial_timeout_is_operationally_visible_not_a_security_issue(self) -> None:
        profile = _profile_stub()
        timeout = {
            "is_control": False,
            "fault_injected": True,
            "fault_at": 1,
            "fault_type": "w",
            "boot_outcome": "no_boot",
            "initial_boot_outcome": "no_boot",
            "final_boot_outcome": "no_boot",
            "signals": {
                "phase2_stop_reason": "wall_timeout(30s)",
            },
            "semantic_assertion_failures": ["unproven"],
            "invariant_violations": [{"name": "unproven"}],
        }
        summary = summarize_runtime_sweep([timeout], profile=profile)
        self.assertEqual(summary["timeout_points"], 1)
        self.assertEqual(summary["incomplete_fault_points"], 1)
        self.assertEqual(summary["issue_points"], 0)
        self.assertEqual(summary["bricks"], 0)
        self.assertFalse(result_has_issues(timeout, "success"))
        self.assertFalse(result_is_brick(timeout))
        self.assertEqual(summary["semantic_issue_points"], 0)
        self.assertEqual(summary["invariant_issue_points"], 0)
        self.assertEqual(summary["fault_type_issue_points"], {})
        self.assertFalse(summary["campaign_complete"])

        # Even contradictory copied terminal fields cannot turn an initial
        # wall timeout into a resilient rollback security aggregate.
        timeout["initial_boot_outcome"] = "success"
        timeout["final_boot_outcome"] = "wrong_image"
        timeout["boot_slot"] = "staging"
        timeout["final_boot_slot"] = "staging"
        summary = summarize_runtime_sweep([timeout], profile=profile)
        self.assertEqual(summary["resilient_rollbacks"], 0)

    def test_followup_timeout_keeps_initial_failure_point(self) -> None:
        profile = _profile_stub()
        mixed = {
            "is_control": False,
            "fault_injected": True,
            "fault_at": 1,
            "fault_type": "w",
            "boot_outcome": "no_boot",
            "initial_boot_outcome": "no_boot",
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "no_boot", "stop_reason": "no_boot_stall(20s)"},
                {"cycle": 1, "boot_outcome": "timeout", "stop_reason": "wall_timeout(10s)"},
            ],
            "multi_boot_analysis": {
                "status": "timeout",
                "initial_outcome": "no_boot",
                "final_outcome": "timeout",
            },
        }
        summary = summarize_runtime_sweep([mixed], profile=profile)
        self.assertEqual(summary["timeout_points"], 1)
        self.assertEqual(summary["issue_points"], 1)
        self.assertEqual(summary["bricks"], 1)
        self.assertFalse(summary["campaign_complete"])
        mixed["fault_region"] = "data"
        region = compute_region_breakdown([mixed], "success")["data"]
        self.assertEqual(region["timeouts"], 1)
        self.assertEqual(region["issues"], 1)
        self.assertEqual(region["bricks"], 1)
        self.assertEqual(region["recoveries"], 0)

    def test_summary_includes_validation_stages_and_evidence(self) -> None:
        profile = _profile_stub()
        validated = {
            "is_control": False,
            "fault_injected": True,
            "fault_at": 1,
            "fault_type": "i:0x1234",
            "fault_address": "0x0003FFF0",
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "finding_stage": "validated",
            "glitch_models": {"nop": "bypass"},
            "glitch_realism": "common",
            "finding_validation": {
                "stage": "validated",
                "disposition": "confirmed",
                "glitch_realism": "common",
                "counterfactuals": {"multi_boot_replay": "single_boot_only"},
                "negative_evidence": ["branch inversion did not reproduce"],
                "skeptical_summary": "Validated after adversarial replay.",
            },
        }
        candidate = {
            "is_control": False,
            "fault_injected": True,
            "fault_at": 2,
            "fault_type": "i:0x1236",
            "fault_address": "0x0003FFF4",
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "finding_stage": "candidate",
            "glitch_models": {"nop": "no_bypass", "branch_invert": "bypass"},
            "glitch_realism": "plausible",
            "finding_validation": {
                "stage": "candidate",
                "disposition": "model_specific_candidate",
                "glitch_realism": "plausible",
            },
        }
        dismissed = {
            "is_control": False,
            "fault_injected": True,
            "fault_at": 3,
            "fault_type": "x",
            "fault_address": "0x0003FFF8",
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "finding_stage": "dismissed",
            "glitch_models": {"register_zero": "observed"},
            "glitch_realism": "plausible",
            "finding_validation": {
                "stage": "dismissed",
                "disposition": "self_healed",
                "glitch_realism": "plausible",
            },
        }

        summary = summarize_runtime_sweep(
            [
                {
                    "is_control": True,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "fault_injected": False,
                },
                validated,
                candidate,
                dismissed,
            ],
            total_writes=10,
            profile=profile,
        )

        self.assertEqual(summary["issue_points"], 1)
        self.assertEqual(summary["finding_stages"]["validated"], 1)
        self.assertEqual(summary["finding_stages"]["candidate"], 1)
        self.assertEqual(summary["finding_stages"]["dismissed"], 1)
        self.assertEqual(summary["finding_stages_total"], 3)
        self.assertEqual(
            summary["finding_stages_summary"],
            "The finding validator staged 3 records: 1 validated, 1 candidate, 1 dismissed. "
            "Each record is counted in exactly one stage; validated_findings, candidate_findings "
            "and dismissed_findings repeat these counts.",
        )
        self.assertEqual(summary["validated_findings"], 1)
        self.assertEqual(summary["candidate_findings"], 1)
        self.assertEqual(summary["dismissed_findings"], 1)
        failure = summary["failures"][0]
        self.assertEqual(failure["finding_stage"], "validated")
        self.assertIn("negative_evidence", failure)
        self.assertIn("counterfactuals", failure)
        self.assertEqual(failure["skeptical_summary"], "Validated after adversarial replay.")

    def test_summary_tracks_verification_probe_outcomes(self) -> None:
        profile = _profile_stub()
        result = {
            "is_control": False,
            "fault_injected": True,
            "fault_at": "i:0x5c6",
            "fault_type": "i:0x5c6",
            "fault_address": "0x000005C6",
            "boot_outcome": "no_boot",
            "boot_slot": None,
            "finding_stage": "dismissed",
            "finding_validation": {
                "stage": "dismissed",
                "disposition": "defense_in_depth",
                "glitch_realism": "common",
            },
            "signals": {
                "verification_probe_classification": "first_layer_breached_second_caught",
                "verification_defense_in_depth": "held",
                "verification_bypass_detected": True,
                "verification_full_bypass": False,
                "verification_bypass_labels": ["hash_validation"],
                "verification_probes": {
                    "hash_validation": {"reached": True, "bypassed": True},
                    "slot_validation": {"reached": True, "bypassed": False},
                },
            },
        }

        summary = summarize_runtime_sweep([result], total_writes=10, profile=profile)
        self.assertEqual(
            summary["verification_probe_classes"]["first_layer_breached_second_caught"],
            1,
        )
        self.assertEqual(summary["verification_bypass_points"], ["i:0x5c6"])
        self.assertEqual(summary["defense_in_depth_held"], 1)


if __name__ == "__main__":
    unittest.main()
