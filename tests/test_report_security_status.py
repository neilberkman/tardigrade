"""Coverage for normalized security accounting across audit report layouts."""

from __future__ import annotations

import itertools
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import action_helpers  # noqa: E402
import report_formats  # noqa: E402
from audit_report import compute_verdict, summarize_runtime_sweep  # noqa: E402
from boot_outcomes import SUPPORTED_BOOT_OUTCOMES  # noqa: E402
from fault_inject import classify_multi_component_outcome  # noqa: E402
from partial_staging import PartialStagingResult, TruncationPoint, summarize_partial_staging  # noqa: E402
from profile_loader import ExpectConfig, load_profile, load_profile_raw  # noqa: E402
from renode_runner import normalize_classic_result  # noqa: E402
from self_test import check_verdict  # noqa: E402
from trace_utils import summarize_calibration_coverage  # noqa: E402
from action_helpers import publish_report  # noqa: E402
from report_security_status import (  # noqa: E402
    attach_security_aggregate,
    build_security_aggregate,
    validate_security_aggregate,
)
from sweep import (  # noqa: E402
    _multi_component_issue_annotation,
    _multi_component_security_counts,
)


def _report(summary, *, verdict="PASS", should_find=False, mode="regression", **extra):
    return {
        "verdict": verdict,
        "expect": {"should_find_issues": should_find, "mode": mode},
        "summary": summary,
        **extra,
    }


def test_assessed_ownership_layout_is_supported_and_clean():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
            "ownership_layout": {
                "status": "assessed",
                "complete": True,
                "regions": [],
            },
        })
    )
    assert aggregate["status"] == "CLEAN"


def test_unassessed_ownership_layout_is_inconclusive():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
            "ownership_layout": {
                "status": "not_assessed",
                "complete": False,
                "reason": "manifest completeness was not asserted",
                "regions": [],
            },
        })
    )
    assert aggregate["status"] == "INCONCLUSIVE"
    assert any(
        "whole-device ownership was not assessed" in reason
        for reason in aggregate["inconclusive_reasons"]
    )


@pytest.mark.parametrize(
    ("summary", "status", "issues"),
    [
        (
            {"runtime_sweep": {"issue_points": 0, "brick_rate": 0.0}},
            "CLEAN",
            0,
        ),
        (
            {"runtime_sweep": {"issue_points": 2, "brick_rate": 0.25}},
            "FINDINGS",
            2,
        ),
        (
            {
                "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
                "multi_fault_runtime_sweep": {
                    "issue_points": 1,
                    "brick_rate": 0.5,
                },
            },
            "FINDINGS",
            1,
        ),
        (
            {
                "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
                "partial_staging": {
                    "issue_count": 1,
                    "campaign_complete": True,
                },
            },
            "FINDINGS",
            1,
        ),
        (
            {
                "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
                "state_fuzz": {
                    "status": "completed",
                    "iterations_requested": 2,
                    "iterations_completed": 2,
                    "findings": 1,
                    "infrastructure_errors": 0,
                    "timeouts": 0,
                },
            },
            "FINDINGS",
            1,
        ),
        (
            {
                "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
                "fuzz_crash": {
                    "status": "completed",
                    "generated_profiles": 1,
                    "results": 1,
                    "security_findings": 1,
                },
            },
            "FINDINGS",
            1,
        ),
        (
            {
                "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
                "terminal_error_paths": {
                    "candidates": 1,
                    "unresolved_candidates": 0,
                    "infrastructure_errors": 0,
                },
                "terminal_error_campaign": {
                    "candidates": 1,
                    "results": [{}],
                    "findings": [{"finding": "TERMINAL_ERROR_PATH_ESCAPED"}],
                    "unresolved_candidates": [],
                    "infrastructure_errors": [],
                },
            },
            "FINDINGS",
            1,
        ),
        (
            {
                "combined": {
                    "total_fault_points": 2,
                    "split_brain": 1,
                    "all_failed": 0,
                    "degraded": 0,
                    "state_relation_violations": 0,
                    "state_relation_control_violations": 0,
                },
                "per_component": {
                    "app": {
                        "campaign_complete": True,
                        "issue_points": 0,
                        "brick_rate": 0.0,
                    },
                    "radio": {
                        "campaign_complete": True,
                        "issue_points": 0,
                        "brick_rate": 0.0,
                    },
                },
            },
            "FINDINGS",
            1,
        ),
    ],
)
def test_supported_finding_summaries_are_accounted(summary, status, issues):
    aggregate = build_security_aggregate(_report(summary))
    assert aggregate["status"] == status
    assert aggregate["issue_points"] == issues


def _canonical_multi_component_report(
    *,
    record,
    component_issue_points=0,
    control_record=None,
    control_violations=None,
):
    record = dict(record)
    record.setdefault("fault_injected", True)
    record.setdefault("component_reliable", record["reliable"])
    record.setdefault("faulted_component", "app")
    record.setdefault(
        "component_issue_reasons", ["component"] if record["component_issue"] else []
    )
    record.setdefault(
        "issue_sources",
        (
            (
                ["component"]
                if record["component_reliable"] and record["component_issue"]
                else []
            )
            + (
                ["combined_outcome"]
                if record["reliable"]
                and record["combined_outcome"] != "success"
                else []
            )
            + (
                ["state_relation"]
                if record["reliable"] and record.get("invariant_violations")
                else []
            )
        ),
    )
    control_record = control_record or {
        "fault_injected": False,
        "component_reliable": True,
        "reliable": True,
        "component_issue": False,
        "security_issue": False,
    }
    control_record = dict(control_record)
    control_record.setdefault("component_reliable", control_record["reliable"])
    control_violations = control_violations or []
    control_record.setdefault(
        "issue_sources",
        (
            (
                ["component"]
                if control_record["component_reliable"] and control_record["component_issue"]
                else []
            )
            + (
                ["state_relation"]
                if control_record["reliable"] and control_violations
                else []
            )
        ),
    )
    combined_child_outcomes = {
        "app": {
            "split_brain": "no_boot",
            "all_failed": "no_boot",
            "success": "success",
            "degraded": "no_boot",
        }.get(record["combined_outcome"], "success"),
        "radio": {
            "split_brain": "success",
            "all_failed": "no_boot",
            "success": "success",
            "degraded": "unknown",
        }.get(record["combined_outcome"], "success"),
    }
    record.setdefault(
        "per_component",
        {
            "app": {
                "boot_outcome": combined_child_outcomes["app"],
                "faulted": True,
                "observed_control": False,
                "expected_outcome": "success",
            },
            "radio": {
                "boot_outcome": combined_child_outcomes["radio"],
                "faulted": False,
                "observed_control": True,
                "expected_outcome": "success",
            },
        },
    )
    control_record.setdefault(
        "per_component",
        {
            "app": {
                "boot_outcome": "success",
                "faulted": False,
                "observed_control": True,
                "expected_outcome": "success",
            },
            "radio": {
                "boot_outcome": "success",
                "faulted": False,
                "observed_control": True,
                "expected_outcome": "success",
            },
        },
    )
    control_record.setdefault("combined_outcome", "success")
    records = [record]
    component_reliable = sum(item["component_reliable"] for item in records)
    reliable = sum(item["reliable"] for item in records)
    security_issues = sum(item["security_issue"] for item in records)
    outcome = record["combined_outcome"]
    combined = {
        "total_fault_points": len(records),
        "component_reliable_fault_points": component_reliable,
        "reliable_fault_points": reliable,
        "unreliable_fault_points": len(records) - reliable,
        "control_reliable": control_record["reliable"],
        "security_issue_points": security_issues,
        "control_security_issue_points": int(control_record["security_issue"]),
        "split_brain": int(outcome == "split_brain"),
        "all_failed": int(outcome == "all_failed"),
        "success": int(outcome == "success"),
        "degraded": int(outcome == "degraded"),
        "state_relation_violations": sum(
            1
            for violation in (record.get("invariant_violations") or [])
            if violation.get("name") == "state_relations"
        ),
        "state_relation_control_violations": sum(
            1
            for violation in control_violations
            if violation.get("name") == "state_relations"
        ),
        "expected_outcomes": {"app": "success", "radio": "success"},
        "expected_combined_outcome": "success",
    }
    return _report(
        {
            "combined": combined,
            "per_component": {
                "app": {
                    "campaign_complete": record["component_reliable"],
                    "issue_points": component_issue_points,
                    "infrastructure_error_points": int(
                        not record["component_reliable"]
                    ),
                    "brick_rate": 0.0,
                },
                "radio": {
                    "campaign_complete": True,
                    "issue_points": 0,
                    "brick_rate": 0.0,
                },
            },
        },
        combined_results=records,
        control_combined_result=control_record,
        control_invariant_violations=control_violations,
    )


def test_multi_component_exact_union_does_not_double_count_overlapping_sources():
    report = _canonical_multi_component_report(
        record={
            "fault_injected": True,
            "reliable": True,
            "component_issue": True,
            "security_issue": True,
            "combined_outcome": "split_brain",
            "invariant_violations": [{"name": "state_relations"}],
        },
        component_issue_points=1,
    )
    aggregate = build_security_aggregate(report)
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 1
    assert aggregate["finding_sources"] == {"summary.combined": 1}


def test_multi_component_semantic_only_component_finding_is_not_lost():
    report = _canonical_multi_component_report(
        record={
            "fault_injected": True,
            "reliable": True,
            "component_issue": True,
            "security_issue": True,
            "combined_outcome": "success",
        },
        component_issue_points=1,
    )
    aggregate = build_security_aggregate(report)
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 1


def test_multi_component_control_relations_count_one_control_observation():
    report = _canonical_multi_component_report(
        record={
            "fault_injected": True,
            "reliable": True,
            "component_issue": False,
            "security_issue": False,
            "combined_outcome": "success",
        },
        control_record={
            "fault_injected": False,
            "reliable": True,
            "component_issue": False,
            "security_issue": True,
        },
        control_violations=[
            {"name": "state_relations", "description": "one"},
            {"name": "state_relations", "description": "two"},
        ],
    )
    aggregate = build_security_aggregate(report)
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 1


def test_control_relation_error_preserves_inconclusive_evidence():
    report = _canonical_multi_component_report(
        record={
            "reliable": True,
            "component_issue": False,
            "security_issue": False,
            "combined_outcome": "success",
        },
        control_record={
            "fault_injected": False,
            "component_reliable": True,
            "reliable": False,
            "component_issue": False,
            "security_issue": False,
        },
        control_violations=[
            {
                "name": "state_relations_error",
                "infrastructure_error": True,
            }
        ],
    )
    aggregate = build_security_aggregate(report)
    assert aggregate["status"] == "INCONCLUSIVE"
    assert aggregate["issue_points"] == 0
    assert "summary.combined control is unreliable" in aggregate["inconclusive_reasons"]


def test_multi_component_unreliable_degraded_record_is_inconclusive_not_finding():
    report = _canonical_multi_component_report(
        record={
            "fault_injected": True,
            "reliable": False,
            "component_issue": True,
            "security_issue": False,
            "combined_outcome": "degraded",
        },
        component_issue_points=1,
    )
    aggregate = build_security_aggregate(report)
    assert aggregate["status"] == "INCONCLUSIVE"
    assert aggregate["issue_points"] == 0


def test_multi_component_local_finding_survives_unreliable_combined_context():
    report = _canonical_multi_component_report(
        record={
            "fault_injected": True,
            "component_reliable": True,
            "reliable": False,
            "component_issue": True,
            "security_issue": True,
            "combined_outcome": "success",
        },
        component_issue_points=1,
    )
    aggregate = build_security_aggregate(report)
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 1
    assert aggregate["inconclusive_reasons"] == [
        "summary.combined reports unreliable_fault_points"
    ]


def test_producer_local_finding_with_bad_supporting_control_validates():
    record = _multi_component_issue_annotation(
        {
            "fault_injected": True,
            "boot_outcome": "success",
            "semantic_assertion_failures": [{"name": "version"}],
        },
        expected_outcome="success",
        combined_outcome="split_brain",
        relation_violations=[{"name": "state_relations"}],
        require_fault=True,
        supporting_controls_reliable=False,
    )
    record.update({
        "combined_outcome": "split_brain",
        "invariant_violations": [{"name": "state_relations"}],
    })
    control = _multi_component_issue_annotation(
        {"fault_injected": False, "boot_outcome": "success"},
        expected_outcome="success",
        combined_outcome="success",
        relation_violations=[],
        require_fault=False,
    )
    report = _canonical_multi_component_report(
        record=record,
        component_issue_points=1,
        control_record=control,
    )
    report["summary"]["combined"].update(
        _multi_component_security_counts([record], control)
    )

    aggregate = build_security_aggregate(report)
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 1
    assert aggregate["inconclusive_reasons"] == [
        "summary.combined reports unreliable_fault_points"
    ]


def test_legacy_multi_component_overlap_uses_lower_bound_and_fails_closed():
    aggregate = build_security_aggregate(
        _report({
            "combined": {
                "total_fault_points": 1,
                "split_brain": 1,
                "all_failed": 0,
                "degraded": 0,
                "state_relation_violations": 1,
                "state_relation_control_violations": 0,
            },
            "per_component": {
                "app": {"issue_points": 1, "brick_rate": 0.0},
                "radio": {"issue_points": 0, "brick_rate": 0.0},
            },
        })
    )
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 1
    assert aggregate["inconclusive_reasons"] == [
        "summary.combined lacks exact unique issue accounting"
    ]


def test_canonical_multi_component_count_mismatch_is_rejected():
    report = _canonical_multi_component_report(
        record={
            "fault_injected": True,
            "reliable": True,
            "component_issue": True,
            "security_issue": True,
            "combined_outcome": "success",
        },
        component_issue_points=1,
    )
    report["summary"]["combined"]["security_issue_points"] = 0
    with pytest.raises(ValueError, match="does not match combined_results"):
        build_security_aggregate(report)


def test_canonical_multi_component_source_mismatch_is_rejected():
    report = _canonical_multi_component_report(
        record={
            "fault_injected": True,
            "reliable": False,
            "component_issue": False,
            "security_issue": False,
            "combined_outcome": "split_brain",
            "issue_sources": ["combined_outcome"],
        }
    )
    with pytest.raises(ValueError, match="issue_sources"):
        build_security_aggregate(report)


def test_canonical_nested_component_map_mismatch_is_rejected():
    report = _canonical_multi_component_report(
        record={
            "faulted_component": "app",
            "reliable": True,
            "component_issue": False,
            "security_issue": False,
            "combined_outcome": "split_brain",
        }
    )
    report["combined_results"][0]["per_component"]["app"]["faulted"] = False
    with pytest.raises(ValueError, match="fault/control map"):
        build_security_aggregate(report)


def _report_for_component_outcomes(app, radio):
    fault = normalize_classic_result(
        {"boot_outcome": app, "nvm_state": {"faulted": True}}, 0
    )
    control = normalize_classic_result({"boot_outcome": radio}, -1)
    label = classify_multi_component_outcome({"app": fault, "radio": control})
    record = _multi_component_issue_annotation(
        fault, expected_outcome="success", combined_outcome=label,
        relation_violations=[], require_fault=True,
    )
    report = _canonical_multi_component_report(
        record={**record, "combined_outcome": label},
        component_issue_points=int("component" in record["issue_sources"]),
    )
    nested = report["combined_results"][0]["per_component"]
    nested["app"]["boot_outcome"] = app
    nested["radio"]["boot_outcome"] = radio
    return report


def test_reader_accepts_producer_label_for_every_ordered_outcome_pair():
    labels = set()
    for app, radio in itertools.product(sorted(SUPPORTED_BOOT_OUTCOMES), repeat=2):
        report = _report_for_component_outcomes(app, radio)
        build_security_aggregate(report)
        labels.add(report["combined_results"][0]["combined_outcome"])
    assert labels == {"success", "all_failed", "split_brain", "degraded"}


def test_reader_rejects_changed_combined_label():
    report = _report_for_component_outcomes("success", "timeout")
    build_security_aggregate(report)
    report["combined_results"][0]["combined_outcome"] = "success"
    with pytest.raises(ValueError, match="combined_outcome does not match nested"):
        build_security_aggregate(report)


def test_canonical_combined_outcome_is_recomputed_from_nested_components():
    report = _canonical_multi_component_report(
        record={
            "reliable": True,
            "component_issue": False,
            "security_issue": False,
            "combined_outcome": "split_brain",
        }
    )
    report["combined_results"][0]["per_component"]["radio"]["boot_outcome"] = "unknown"
    with pytest.raises(ValueError, match="combined_outcome"):
        build_security_aggregate(report)


def test_expected_non_success_combined_baseline_is_not_promoted():
    report = _canonical_multi_component_report(
        record={
            "reliable": True,
            "component_issue": False,
            "security_issue": False,
            "combined_outcome": "all_failed",
        }
    )
    report["summary"]["combined"]["expected_outcomes"] = {
        "app": "no_boot",
        "radio": "no_boot",
    }
    report["summary"]["combined"]["expected_combined_outcome"] = "all_failed"
    for child in report["combined_results"][0]["per_component"].values():
        child["expected_outcome"] = "no_boot"
        child["boot_outcome"] = "no_boot"
    report["combined_results"][0]["expected_outcomes"] = {
        "app": "no_boot", "radio": "no_boot"
    }
    report["combined_results"][0]["expected_combined_outcome"] = "all_failed"
    report["combined_results"][0]["issue_sources"] = []
    report["control_combined_result"]["expected_outcomes"] = {
        "app": "no_boot", "radio": "no_boot"
    }
    report["control_combined_result"]["expected_combined_outcome"] = "all_failed"
    for child in report["control_combined_result"]["per_component"].values():
        child["expected_outcome"] = "no_boot"
        child["boot_outcome"] = "no_boot"
    report["control_combined_result"]["combined_outcome"] = "all_failed"
    report["control_state"] = report["control_combined_result"]["per_component"]
    aggregate = build_security_aggregate(report)
    assert aggregate["status"] == "CLEAN"
    assert aggregate["issue_points"] == 0


def test_relation_evaluation_error_is_inconclusive_without_becoming_finding():
    report = _canonical_multi_component_report(
        record={
            "reliable": False,
            "component_issue": False,
            "security_issue": False,
            "combined_outcome": "split_brain",
            "invariant_violations": [
                {"name": "state_relations_error", "infrastructure_error": True}
            ],
        }
    )
    aggregate = build_security_aggregate(report)
    assert aggregate["status"] == "INCONCLUSIVE"
    assert aggregate["issue_points"] == 0


def test_non_reportable_fault_class_cannot_be_promoted_by_combined_outcome():
    report = _canonical_multi_component_report(
        record={
            "reliable": False,
            "component_issue": False,
            "security_issue": False,
            "combined_outcome": "split_brain",
            "fault_class": "bus_fault",
        }
    )
    aggregate = build_security_aggregate(report)
    assert aggregate["status"] == "INCONCLUSIVE"
    assert aggregate["issue_points"] == 0


def test_initial_wrapper_missing_canonical_child_evidence_is_inconclusive():
    child_summary = {
        "combined": {
            "total_fault_points": 1,
            "component_reliable_fault_points": 1,
            "reliable_fault_points": 1,
            "unreliable_fault_points": 0,
            "control_reliable": True,
            "security_issue_points": 1,
            "control_security_issue_points": 0,
            "split_brain": 1,
            "all_failed": 0,
            "success": 0,
            "degraded": 0,
            "state_relation_violations": 0,
            "state_relation_control_violations": 0,
        },
        "per_component": {"app": {}, "radio": {}},
    }
    aggregate = build_security_aggregate(_report(
        {"initial_states": {"requested": 1, "completed": 1}},
        initial_state_results=[
            {"returncode": 0, "verdict": "PASS", "summary": child_summary}
        ],
    ))
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 1
    assert any("point evidence is missing" in reason for reason in aggregate["inconclusive_reasons"])


def test_initial_wrapper_validates_retained_canonical_child_evidence():
    child = _canonical_multi_component_report(
        record={
            "reliable": True,
            "component_issue": False,
            "security_issue": True,
            "combined_outcome": "split_brain",
        }
    )
    entry = {
        "returncode": 0,
        "verdict": "PASS",
        "summary": child["summary"],
        "combined_results": child["combined_results"],
        "control_combined_result": child["control_combined_result"],
        "control_state": child.get("control_state"),
        "control_invariant_violations": child["control_invariant_violations"],
    }
    aggregate = build_security_aggregate(_report(
        {"initial_states": {"requested": 1, "completed": 1}},
        initial_state_results=[entry],
    ))
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 1
    assert not any("canonical child" in reason for reason in aggregate["inconclusive_reasons"])


@pytest.mark.parametrize(
    "summary",
    [
        {
            "runtime_sweep": {
                "issue_points": 0,
                "brick_rate": 0.0,
                "campaign_complete": False,
            }
        },
        {
            "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
            "partial_staging": {
                "issue_count": 0,
                "campaign_complete": False,
            },
        },
        {
            "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
            "state_fuzz": {
                "status": "completed",
                "iterations_requested": 2,
                "iterations_completed": 1,
                "findings": 0,
                "infrastructure_errors": 0,
                "timeouts": 0,
            },
        },
        {
            "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
            "fuzz_crash": {
                "status": "completed",
                "generated_profiles": 2,
                "results": 1,
                "security_findings": 0,
            },
        },
        {
            "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
            "terminal_error_paths": {
                "candidates": 1,
                "unresolved_candidates": 0,
                "infrastructure_errors": 0,
            },
        },
        {
            "combined": {
                "total_fault_points": 0,
                "split_brain": 0,
                "all_failed": 0,
                "degraded": 0,
                "state_relation_violations": 0,
                "state_relation_control_violations": 0,
            },
            "per_component": {},
        },
        {"geometry_preflight": {"status": "mismatch"}},
        {"swap_progress_inference": {"status": "unavailable"}},
        {"security_state_erase": {"status": "unavailable"}},
        {"multi_fault_plan": {"sequences": 2}},
        {
            "initial_states": {
                "requested": 2,
                "completed": 1,
                "passed": 1,
            }
        },
        {"future_campaign": {"findings": 0}},
    ],
)
def test_supported_incomplete_summaries_never_publish_clean(summary):
    aggregate = build_security_aggregate(_report(summary))
    assert aggregate["status"] == "INCONCLUSIVE"
    assert aggregate["inconclusive_reasons"]


def test_security_state_static_candidates_require_runtime_campaign():
    layout = {
        "status": "analyzed",
        "findings": [{"code": "SECURITY_STATE_SHARED_ERASE_UNIT"}],
    }
    missing = build_security_aggregate(
        _report({"persistent_state_layout": layout})
    )
    assert missing["status"] == "INCONCLUSIVE"

    evaluated = build_security_aggregate(
        _report({
            "runtime_sweep": {
                "issue_points": 0,
                "brick_rate": 0.0,
                "campaign_complete": True,
            },
            "persistent_state_layout": layout,
            "security_state_erase": {
                "status": "selected",
                "cutpoints": [{"fault_at": 1}],
            },
        })
    )
    assert evaluated["status"] == "CLEAN"


@pytest.mark.parametrize(
    "summary",
    [
        {"geometry_preflight": {"status": "match"}},
        {"geometry_preflight": {"status": "ok"}},
        {
            "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
            "swap_progress_inference": {
                "status": "inferred",
                "boundary_count": 1,
            },
        },
        {"security_state_erase": {"status": "clean", "cutpoints": []}},
        {
            "runtime_sweep": {"issue_points": 0, "brick_rate": 0.0},
            "multi_fault_plan": {"sequences": 1},
            "multi_fault_runtime_sweep": {
                "issue_points": 0,
                "brick_rate": 0.0,
            },
        },
        {
            "state_fuzz": {
                "status": "completed",
                "iterations_requested": 1,
                "iterations_completed": 1,
                "findings": 0,
                "infrastructure_errors": 0,
                "timeouts": 0,
            },
        },
        {
            "fuzz_crash": {
                "status": "completed",
                "generated_profiles": 1,
                "results": 1,
                "security_findings": 0,
            },
        },
        {
            "terminal_error_paths": {
                "candidates": 1,
                "unresolved_candidates": 0,
                "infrastructure_errors": 0,
            },
            "terminal_error_campaign": {
                "candidates": 1,
                "results": [{}],
                "findings": [],
                "unresolved_candidates": [],
                "infrastructure_errors": [],
            },
        },
        {
            "persistent_state_layout": {
                "status": "analyzed",
                "findings": [],
            },
        },
        {
            "trigger_discovery": {
                "selected_strategy": "mcuboot_permanent_upgrade",
                "flash_map_check": {"status": "match"},
            },
        },
    ],
)
def test_supported_clean_summary_forms_remain_clean(summary):
    aggregate = build_security_aggregate(_report(summary))
    assert aggregate["status"] == "CLEAN"


@pytest.mark.parametrize(
    ("extra", "verdict", "status", "issues"),
    [
        (
            {"authorization_review_analysis": {
                "verdict": "FAIL",
                "findings": [{"id": "SIGNED_FIELD_NOT_REVIEWED"}],
            }},
            "FAIL -- authorization review mismatch",
            "FINDINGS",
            1,
        ),
        (
            {"authorization_review_analysis": {
                "verdict": "INCONCLUSIVE",
                "findings": [{"id": "AUTHORIZATION_REVIEW_INFRASTRUCTURE_ERROR"}],
            }},
            "INCONCLUSIVE -- authorization evidence incomplete",
            "INCONCLUSIVE",
            0,
        ),
        (
            {"boundary_campaign_results": [{"verdict": "FAIL"}]},
            "FAIL -- boundary campaign failed",
            "FINDINGS",
            1,
        ),
        (
            {"boundary_campaign_results": [{"verdict": "INCONCLUSIVE"}]},
            "INCONCLUSIVE -- boundary campaign incomplete",
            "INCONCLUSIVE",
            0,
        ),
    ],
)
def test_top_level_campaigns_are_accounted(extra, verdict, status, issues):
    aggregate = build_security_aggregate(
        _report({"runtime_sweep": {"issue_points": 0, "brick_rate": 0.0}}, verdict=verdict, **extra)
    )
    assert aggregate["status"] == status
    assert aggregate["issue_points"] == issues


def test_authorization_semantic_finding_retains_incomplete_evidence_diagnostic():
    aggregate = build_security_aggregate(
        _report(
            {"runtime_sweep": {"issue_points": 0, "brick_rate": 0.0}},
            verdict="FAIL -- authorization review mismatch",
            authorization_review_analysis={
                "verdict": "FAIL",
                "findings": [
                    {"id": "SIGNED_FIELD_NOT_REVIEWED"},
                    {"id": "AUTHORIZATION_REVIEW_INFRASTRUCTURE_ERROR"},
                ],
            },
        )
    )
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 1
    assert aggregate["inconclusive_reasons"]


def test_initial_state_matrix_accounts_for_nested_runtime_results():
    report = _report(
        {"initial_states": {"requested": 1, "completed": 1, "passed": 1}},
        should_find=True,
        initial_state_results=[{
            "returncode": 0,
            "verdict": "PASS",
            "summary": {
                "runtime_sweep": {"issue_points": 2, "brick_rate": 0.5}
            },
        }],
        boundary_campaign_results=[],
    )
    aggregate = build_security_aggregate(report)
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 2
    assert aggregate["brick_rate"] == 0.5


def test_trigger_discovery_failure_uses_report_verdict_as_fail_safe():
    aggregate = build_security_aggregate(
        _report(
            {"trigger_discovery": {"selected_strategy": None}},
            verdict="INCONCLUSIVE -- could not trigger firmware update",
        )
    )
    assert aggregate["status"] == "INCONCLUSIVE"


def test_successful_trigger_discovery_accepts_real_match_schema():
    trigger = {
        "selected_strategy": "mcuboot_permanent_upgrade",
        "failure_reason": None,
        "flash_map_check": {"status": "match"},
        "swap_algorithm": {"strategy": "swap_scratch"},
        "geometry_override": None,
        "attempts": [{"name": "mcuboot_permanent_upgrade", "selected": True}],
    }
    aggregate = build_security_aggregate(
        _report(
            {"trigger_discovery": {
                "selected_strategy": trigger["selected_strategy"],
                "flash_map_check": trigger["flash_map_check"],
            }},
            trigger_discovery=trigger,
        )
    )
    assert aggregate["status"] == "CLEAN"


def test_successful_trigger_discovery_accepts_applied_geometry_override():
    trigger = {
        "selected_strategy": "mcuboot_offset_image",
        "failure_reason": None,
        "flash_map_check": {"status": "mismatch"},
        "geometry_override": {"status": "applied"},
        "attempts": [{"name": "mcuboot_offset_image", "selected": True}],
    }
    aggregate = build_security_aggregate(
        _report(
            {"trigger_discovery": {
                "selected_strategy": trigger["selected_strategy"],
                "flash_map_check": trigger["flash_map_check"],
            }},
            trigger_discovery=trigger,
        )
    )
    assert aggregate["status"] == "CLEAN"


def test_expected_findings_without_evidence_are_inconclusive():
    aggregate = build_security_aggregate(
        _report(
            {"runtime_sweep": {"issue_points": 0, "brick_rate": 0.0}},
            should_find=True,
        )
    )
    assert aggregate["status"] == "INCONCLUSIVE"


def test_exploratory_hunt_zero_findings_is_clean():
    aggregate = build_security_aggregate(
        _report(
            {
                "runtime_sweep": {
                    "issue_points": 0,
                    "brick_rate": 0.0,
                    "campaign_complete": True,
                }
            },
            should_find=True,
            mode="hunt",
        )
    )
    assert aggregate["status"] == "CLEAN"


def test_exploratory_hunt_does_not_hide_incomplete_campaign():
    aggregate = build_security_aggregate(
        _report(
            {
                "runtime_sweep": {
                    "issue_points": 0,
                    "brick_rate": 0.0,
                    "campaign_complete": False,
                    "infrastructure_error_points": 1,
                }
            },
            should_find=True,
            mode="exploratory",
        )
    )
    assert aggregate["status"] == "INCONCLUSIVE"


def test_optional_unavailable_swap_progress_does_not_poison_complete_result():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {
                "issue_points": 0,
                "brick_rate": 0.0,
                "campaign_complete": True,
                "configured_fault_types": ["read_bit_flip"],
                "calibration_coverage": {"status": "unavailable"},
            },
            "swap_progress_inference": {"status": "unavailable"},
        })
    )
    assert aggregate["status"] == "CLEAN"


def test_unavailable_configured_swap_progress_remains_inconclusive():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {
                "issue_points": 0,
                "brick_rate": 0.0,
                "campaign_complete": True,
                "configured_fault_types": ["swap_progress"],
            },
            "swap_progress_inference": {"status": "unavailable"},
        })
    )
    assert aggregate["status"] == "INCONCLUSIVE"


def test_wire_selector_alias_is_treated_as_configured_swap_progress():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {
                "issue_points": 0,
                "brick_rate": 0.0,
                "campaign_complete": True,
                "configured_fault_types": ["w:sp"],
            },
            "swap_progress_inference": {"status": "unavailable"},
        })
    )
    assert aggregate["status"] == "INCONCLUSIVE"


def test_legacy_swap_progress_summary_remains_fail_closed_without_selector_metadata():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {
                "issue_points": 0,
                "brick_rate": 0.0,
                "campaign_complete": True,
            },
            "swap_progress_inference": {"status": "unavailable"},
        })
    )
    assert aggregate["status"] == "INCONCLUSIVE"


def test_legacy_calibration_coverage_remains_fail_closed_without_selector_metadata():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {
                "issue_points": 0,
                "brick_rate": 0.0,
                "campaign_complete": True,
                "calibration_coverage": {"status": "unavailable"},
            },
        })
    )
    assert aggregate["status"] == "INCONCLUSIVE"


@pytest.mark.parametrize("configured", [[None], [""], [1]])
def test_malformed_configured_fault_types_are_rejected(configured):
    with pytest.raises(ValueError, match="configured fault types"):
        build_security_aggregate(_report({
            "runtime_sweep": {
                "issue_points": 0,
                "brick_rate": 0.0,
                "campaign_complete": True,
                "configured_fault_types": configured,
            },
        }))


def test_missing_configured_calibration_coverage_remains_inconclusive():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {
                "issue_points": 0,
                "brick_rate": 0.0,
                "campaign_complete": True,
                "configured_fault_types": ["power_loss"],
            },
        })
    )
    assert aggregate["status"] == "INCONCLUSIVE"


def test_unavailable_configured_calibration_coverage_remains_inconclusive():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {
                "issue_points": 0,
                "brick_rate": 0.0,
                "campaign_complete": True,
                "configured_fault_types": ["power_loss"],
                "calibration_coverage": {"status": "unavailable"},
            },
        })
    )
    assert aggregate["status"] == "INCONCLUSIVE"


def _audit_report(tmp_path, *, findings=False, partial_staging=None):
    from verdicts import is_pass_verdict

    report = json.loads((ROOT / "tests/fixtures/report_formats_mram.json").read_text())
    rows = report["runtime_sweep_results"]
    *cuts, control = rows
    if not findings:
        # Give the injected points the successful observations of the clean control.
        for cut in cuts:
            for field in ("boot_outcome", "boot_slot", "fault_class", "signals"):
                cut[field] = control[field]
        report["expect"]["should_find_issues"] = False
        path = tmp_path / "clean.yaml"
        path.write_text(yaml.safe_dump({
            "base_profile": str(ROOT / report["profile_path"]),
            "expect": report["expect"],
        }))
        report["profile_path"] = str(path)
    profile = load_profile(ROOT / report["profile_path"])
    trace = tmp_path / "writes.csv"
    trace.write_text("write_index,flash_offset,value\n1,0,0\n")
    coverage = summarize_calibration_coverage(
        str(trace), None, profile.memory.slots["exec"].base, profile.memory.slots
    )
    runtime = summarize_runtime_sweep(
        rows, profile=profile, expected_fault_points=len(cuts), calibration_coverage=coverage
    )
    report["summary"] = {"runtime_sweep": runtime}
    if partial_staging is not None:
        report["summary"]["partial_staging"] = partial_staging
    report["verdict"] = compute_verdict(
        runtime, profile.expect, partial_staging_summary=partial_staging
    )
    assert is_pass_verdict(report["verdict"])
    return report


def _check_integrity_readers(tmp_path, monkeypatch, report, field, *, findings=False):
    path = tmp_path / "report.json"
    profile = ROOT / report["profile_path"]
    raw = load_profile_raw(profile)
    raw["expect"] = report["expect"]
    passed, reason = check_verdict(profile, raw, report, 0)
    aggregate = build_security_aggregate(report)
    path.write_text(json.dumps(report))
    outputs = tmp_path / "outputs"
    action = ["action_helpers.py", "publish-report", "--report", str(path),
              "--github-output", str(outputs), "--audit-exit", "0", "--regression-mode"]
    monkeypatch.setattr(sys, "argv", action)
    published = action_helpers.main()
    monkeypatch.setattr(sys, "argv", [
        "action_helpers.py", "require-conclusive-runtime-report", "--report", str(path)
    ])
    conclusive = action_helpers.main()
    sarif = tmp_path / "report.sarif"
    assert report_formats.main(["--input", str(path), "--sarif", str(sarif)]) == 0
    run = json.loads(sarif.read_text())["runs"][0]
    invocation = run["invocations"][0]

    assert not passed and field in reason
    status = "FINDINGS" if findings else "INCONCLUSIVE"
    assert aggregate["status"] == status
    assert aggregate["inconclusive_reasons"] == [reason]
    assert published == 1 and conclusive == 2
    assert f"security_status={status}\n" in outputs.read_text()
    assert invocation["executionSuccessful"] is False
    assert reason in [
        note["message"]["text"] for note in invocation["toolExecutionNotifications"]
        if note["level"] == "error"
    ]
    assert bool(run["results"]) == findings


@pytest.mark.parametrize("field", [
    "incomplete_fault_points", "missing_result_points", "extra_result_points",
    "protocol_error_points", "runner_error_points", "malformed_result_points",
    "malformed_control_points", "infrastructure_error_points",
    "control_infrastructure_error_points", "timeout_points", "control_timeout_points",
    "skipped_fault_points", "control_skipped_points", "faulted_control_points",
    "oom_kill_points", "point_budget_timeout_points", "terminal_error_unresolved_points",
    *("campaign_integrity." + key for key in (
        "incomplete", "missing_results", "extra_results", "protocol_errors",
        "runner_errors", "malformed_results", "malformed_controls",
        "infrastructure_errors", "control_infrastructure_errors", "timeouts",
        "control_timeouts", "skipped_results", "control_skipped", "not_injected",
        "faulted_controls", "oom_kills",
    )),
])
def test_readers_reject_each_integrity_counter(tmp_path, monkeypatch, field):
    report = _audit_report(tmp_path)
    assert build_security_aggregate(report)["status"] == "CLEAN"
    section = report["summary"]["runtime_sweep"]
    if "." in field:
        parent, field = field.split(".")
        section = section[parent]
    assert section[field] == 0
    section[field] = 1
    _check_integrity_readers(tmp_path, monkeypatch, report, field)


@pytest.mark.parametrize(("field", "value"), [
    ("timeout_points", False), ("control_timeout_points", None),
    ("runner_error_points", "invalid"), ("protocol_error_points", -1),
    ("runner_errors", 0.0), ("missing_results", "0"),
])
def test_readers_reject_invalid_integrity_counts(tmp_path, monkeypatch, field, value):
    report = _audit_report(tmp_path)
    runtime = report["summary"]["runtime_sweep"]
    section = runtime if field in runtime else runtime["campaign_integrity"]
    assert section[field] == 0
    section[field] = value
    _check_integrity_readers(tmp_path, monkeypatch, report, field)
    attach_security_aggregate(report)
    assert report["security_aggregate"]["status"] == "INCONCLUSIVE"


@pytest.mark.parametrize("field", ["infrastructure_error", "timeout", "complete_image_failed"])
def test_readers_reject_partial_staging_errors(tmp_path, monkeypatch, field):
    partial = summarize_partial_staging([
        PartialStagingResult(TruncationPoint(0, "empty", ""), "success", "exec", "safe_fallback"),
        PartialStagingResult(TruncationPoint(1, "full", ""), "success", "exec", "complete_image_ok"),
    ])
    report = _audit_report(tmp_path, partial_staging=partial)
    assert build_security_aggregate(report)["status"] == "CLEAN"
    partial[field] = 1
    _check_integrity_readers(tmp_path, monkeypatch, report, field)


def test_readers_preserve_findings_with_incomplete_evidence(tmp_path, monkeypatch):
    report = _audit_report(tmp_path, findings=True)
    assert build_security_aggregate(report)["inconclusive_reasons"] == []
    report["summary"]["runtime_sweep"]["campaign_integrity"]["runner_errors"] = 1
    _check_integrity_readers(tmp_path, monkeypatch, report, "runner_errors", findings=True)


def test_readers_require_a_recorded_failure_for_a_self_test_override(tmp_path):
    from verdicts import verdict_summary_fields

    report = _audit_report(tmp_path, findings=True)
    profile = ROOT / report["profile_path"]
    raw = load_profile_raw(profile)
    runtime = report["summary"]["runtime_sweep"]
    report["verdict"] = compute_verdict(runtime, ExpectConfig(should_find_issues=False))
    assert "verdict_status" not in report["summary"]
    assert not check_verdict(profile, raw, report, 1)[0]
    report["summary"].update(verdict_summary_fields(report["verdict"], sweep_summary=runtime))
    assert check_verdict(profile, raw, report, 1)[0]


def _workflow_verdict_status(tmp_path, report):
    # Execute just the Python verification command from the workflow.
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    step = next(
        step for job in workflow["jobs"].values() for step in job["steps"]
        if step.get("name") == "Verify nxboot_style execute-mode update profile"
    )
    argv = shlex.split(step["run"])
    check = argv[argv.index("-c") + 1]
    path = tmp_path / "results/nxboot_style_update.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(report))
    return subprocess.run(
        [sys.executable, "-c", check], cwd=tmp_path, env=dict(os.environ, PYTHONPATH=str(ROOT)),
        capture_output=True, text=True,
    ).returncode


@pytest.mark.parametrize(("valid", "invalid"), [
    ("PASS", "PASS\n"),
    ("PASS — details", "PASSING"),
    ("PASS", "pass"),
    ("PASS — details", "\tPASS"),
])
def test_readers_use_the_raw_verdict(tmp_path, monkeypatch, valid, invalid):
    import audit_bootloader
    import audit_report
    import markdown_summary
    import run_mram_tracker_plain_name
    import run_scenario
    import run_tracked_profiles
    from tardigrade import cli
    from verdicts import is_pass_verdict, verdict_summary_fields

    report = _audit_report(tmp_path)
    path = tmp_path / "report.json"
    outputs = tmp_path / "outputs"
    profile = ROOT / report["profile_path"]
    raw = load_profile_raw(profile)
    raw["expect"] = report["expect"]
    sweep = report["summary"]["runtime_sweep"]
    detail = "FAIL — complete state-search policy: " + audit_report.complete_state_search_policy_reason(sweep)
    assert is_pass_verdict(valid) and not is_pass_verdict(invalid)
    for verdict in (valid, invalid):
        expected = is_pass_verdict(verdict)
        report["verdict"] = verdict
        path.write_text(json.dumps(report))
        monkeypatch.setattr(sys, "argv", [
            "action_helpers.py", "publish-report", "--report", str(path),
            "--github-output", str(outputs), "--audit-exit", "0",
        ])
        action_exit = action_helpers.main()
        markdown_exit = cli.main(["report", "--markdown-summary", str(path), "--fail-on-error"])
        html = tmp_path / "report.html"
        assert report_formats.main(["--input", str(path), "--html", str(html)]) == 0
        html_passed = "metric-primary status-pass" in html.read_text()
        record = audit_bootloader._chain_corpus_delta_audit_record
        if expected:
            assert record(path, "passed")["status"] == "passed"
        else:
            with pytest.raises(ValueError):
                record(path, "passed")
        checks = run_mram_tracker_plain_name.check_report(
            "profile", report, cross_check_every=16, update_image=b""
        )
        if expected:
            baseline_errors = checks
        decisions = {
            "structured": verdict_summary_fields(verdict)["verdict_status"] == "pass",
            "Markdown": markdown_exit == 0,
            "HTML": html_passed,
            "aggregate": build_security_aggregate(report)["status"] == "CLEAN",
            "Action": action_exit == 0,
            "CI": _workflow_verdict_status(tmp_path, report) == 0,
            "self-test": check_verdict(profile, raw, report, 0)[0],
            "scenario": run_scenario._report_verdict_passes(report),
            "initial state": audit_bootloader._is_pass_verdict(verdict),
            "fixture": checks == baseline_errors,
            "ownership": audit_report.qualify_ownership_verdict(verdict, None) != verdict,
            "findings": audit_report.apply_unclassified_finding_policy(verdict, 1) != verdict,
            "search": audit_report.apply_complete_state_search_policy(verdict, sweep) == detail,
        }
        assert decisions == dict.fromkeys(decisions, expected)
        # A saved pass must agree with the raw value, even if the field went stale.
        report["summary"].update(verdict_summary_fields(valid))
        row = markdown_summary.summarize_report_row(path, report)
        assert (row["verdict_status"] == "pass") == expected
        assert run_tracked_profiles.outcome_of_run(0, report).is_pass == expected
        del report["summary"]["verdict_status"]

    # The CLI regenerates the text. Exercise its output step on both raw
    # values in addition to the end-to-end rejudge test with a saved warning.
    for verdict in (valid, invalid):
        report["verdict"] = verdict
        assert (cli._print_rejudged_verdict(report) == 0) == is_pass_verdict(verdict)


@pytest.mark.parametrize("campaign", ["authorization_review_analysis", "boundary_campaign_results"])
def test_readers_use_the_raw_auxiliary_verdict(tmp_path, campaign):
    from audit_report import assemble_audit_verdict
    from authorization_review_analyzer import analyze_authorization_review, load_trace
    from boundary_campaigns import aggregate_boundary_results
    from test_boundary_campaigns import _campaign, _observed
    from verdicts import is_pass_verdict

    report = _audit_report(tmp_path)
    if campaign == "authorization_review_analysis":
        profile = load_profile(ROOT / "profiles/authorization_review_fixed.yaml")
        child = analyze_authorization_review(
            profile.authorization_review, [load_trace(ROOT / "examples/authorization_review/fixed_trace.json")]
        )
        report[campaign] = child
    else:
        child = aggregate_boundary_results(
            _campaign(values=["capacity_plus_one"]),
            [_observed({"resolved_value": 17, "candidate_status": "rejected",
                        "follow_up_status": "rejected", "follow_up_value": 16})],
        )
        report[campaign] = [child]
    assert child["verdict"] == "PASS"
    for verdict in ("PASS", "PASS\n", "PASSING", "pass", "\tPASS", "PASS — details"):
        child["verdict"] = verdict
        expected = is_pass_verdict(verdict)
        assert (build_security_aggregate(report)["status"] == "CLEAN") == expected
        if campaign == "authorization_review_analysis":
            assembled, _ = assemble_audit_verdict(
                report["summary"]["runtime_sweep"], ExpectConfig(**report["expect"]),
                authorization_review_analysis=child,
            )
            assert is_pass_verdict(assembled) == expected


def test_confirmed_findings_take_precedence_over_incomplete_campaigns():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {
                "issue_points": 1,
                "brick_rate": 0.5,
                "campaign_complete": False,
            },
        })
    )
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 1
    assert aggregate["inconclusive_reasons"]


def test_runtime_infrastructure_error_is_not_a_confirmed_finding():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {
                "issue_points": 1,
                "brick_rate": 0.0,
                "campaign_complete": False,
                "infrastructure_error_points": 1,
                "failure_outcomes": {"infra_error": 1},
            },
        })
    )
    assert aggregate["status"] == "INCONCLUSIVE"
    assert aggregate["issue_points"] == 0
    assert aggregate["finding_sources"] == {}


def test_confirmed_runtime_finding_survives_separate_infrastructure_error():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {
                "issue_points": 2,
                "brick_rate": 0.5,
                "campaign_complete": False,
                "infrastructure_error_points": 1,
                "failure_outcomes": {"infra_error": 1, "no_boot": 1},
            },
        })
    )
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 1
    assert aggregate["inconclusive_reasons"]


def test_unreliable_control_issue_is_not_a_confirmed_finding():
    aggregate = build_security_aggregate(
        _report({
            "runtime_sweep": {
                "issue_points": 0,
                "brick_rate": 0.0,
                "campaign_complete": False,
                "control_infrastructure_error_points": 1,
                "control": {"issue_count": 1},
            },
        })
    )
    assert aggregate["status"] == "INCONCLUSIVE"
    assert aggregate["issue_points"] == 0


@pytest.mark.parametrize(
    "unreliable",
    [
        {"infrastructure_error": 1},
        {"timeout": 1},
        {"complete_image_failed": 1},
    ],
)
def test_partial_staging_unreliable_result_is_not_a_confirmed_finding(unreliable):
    aggregate = build_security_aggregate(
        _report({
            "partial_staging": {
                "issue_count": 1,
                "campaign_complete": False,
                **unreliable,
            },
        })
    )
    assert aggregate["status"] == "INCONCLUSIVE"
    assert aggregate["issue_points"] == 0


def test_partial_staging_finding_survives_separate_infrastructure_error():
    aggregate = build_security_aggregate(
        _report({
            "partial_staging": {
                "issue_count": 2,
                "campaign_complete": False,
                "partial_image_booted": 1,
                "infrastructure_error": 1,
            },
        })
    )
    assert aggregate["status"] == "FINDINGS"
    assert aggregate["issue_points"] == 1
    assert aggregate["inconclusive_reasons"]


def test_action_rejects_tampered_emitted_aggregate(tmp_path):
    report = _report(
        {"runtime_sweep": {"issue_points": 1, "brick_rate": 0.5}},
        verdict="PASS",
        should_find=True,
    )
    attach_security_aggregate(report)
    report["security_aggregate"]["status"] = "CLEAN"
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ValueError, match="does not match report evidence"):
        publish_report(path, tmp_path / "outputs", audit_exit=0, regression_mode=True)


def test_regression_mode_does_not_accept_incomplete_campaigns(tmp_path):
    report = _report(
        {"runtime_sweep": {
            "issue_points": 1,
            "brick_rate": 0.5,
            "campaign_complete": False,
        }},
        verdict="PASS",
        should_find=True,
    )
    attach_security_aggregate(report)
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")

    outputs = tmp_path / "outputs"
    assert not publish_report(path, outputs, audit_exit=0, regression_mode=True)
    written = outputs.read_text(encoding="utf-8")
    assert "security_status=FINDINGS\n" in written
    assert "verdict=FAIL\n" in written


@pytest.mark.parametrize(
    "report",
    [
        _report({"runtime_sweep": []}),
        _report({"runtime_sweep": {"issue_points": -1, "brick_rate": 0.0}}),
        _report({"runtime_sweep": {"issue_points": 0, "brick_rate": 2.0}}),
        _report({"terminal_error_campaign": {
            "candidates": 1,
            "results": [],
            "findings": {},
        }}),
        _report({"per_component": []}),
    ],
)
def test_malformed_report_evidence_is_rejected(report):
    with pytest.raises(ValueError):
        build_security_aggregate(report)


def test_malformed_emitted_aggregate_is_rejected():
    aggregate = build_security_aggregate(
        _report({"runtime_sweep": {"issue_points": 0, "brick_rate": 0.0}})
    )
    aggregate["schema_version"] = True
    with pytest.raises(ValueError, match="schema_version"):
        validate_security_aggregate(aggregate)
