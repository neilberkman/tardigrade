# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Evidence of incomplete execution in saved audit reports."""

from __future__ import annotations

from typing import Any, Mapping


# Flat sweep field, campaign_integrity counterpart and whether bounded
# state-search evidence requires the counts even when they are zero.
# Probability-gated skips are intentional and do not invalidate a sweep.
RUNTIME_INTEGRITY_COUNTERS = (
    ("incomplete_fault_points", "incomplete", True),
    ("missing_result_points", "missing_results", True),
    ("extra_result_points", "extra_results", True),
    ("protocol_error_points", "protocol_errors", True),
    ("runner_error_points", "runner_errors", True),
    ("malformed_result_points", "malformed_results", True),
    ("malformed_control_points", "malformed_controls", True),
    ("infrastructure_error_points", "infrastructure_errors", True),
    ("control_infrastructure_error_points", "control_infrastructure_errors", True),
    ("timeout_points", "timeouts", True),
    ("control_timeout_points", "control_timeouts", True),
    ("skipped_fault_points", "skipped_results", True),
    ("control_skipped_points", "control_skipped", True),
    (None, "not_injected", True),
    ("faulted_control_points", "faulted_controls", True),
    ("oom_kill_points", "oom_kills", False),
    ("point_budget_timeout_points", None, False),
    ("terminal_error_unresolved_points", None, False),
    ("infrastructure_error", None, False),
    ("timeout", None, False),
    ("complete_image_failed", None, False),
)


def report_integrity_reasons(report: Mapping[str, Any]) -> list[str]:
    """Return each failed completion flag and bad counter with its report path."""
    reasons = []

    def check_count(section, source, field):
        if field is None or field not in section:
            return
        count = section[field]
        if type(count) is not int or count < 0:
            reasons.append(f"{source} has invalid {field}")
        elif count:
            reasons.append(f"{source} reports {field}")

    def check_sweep(sweep, source):
        if not isinstance(sweep, dict):
            return
        if sweep.get("campaign_complete") is False:
            reasons.append(f"{source} campaign is incomplete")
        integrity = sweep.get("campaign_integrity", {})
        if not isinstance(integrity, dict):
            reasons.append(f"{source} has invalid campaign_integrity")
            integrity = {}
        if integrity.get("complete") is False:
            reasons.append(f"{source} campaign integrity is incomplete")
        for flat, nested, _ in RUNTIME_INTEGRITY_COUNTERS:
            check_count(sweep, source, flat)
            check_count(integrity, f"{source}.campaign_integrity", nested)

    def check_summary(summary, prefix):
        if not isinstance(summary, dict):
            return
        # Some saved runs have a flat summary instead of a runtime_sweep.
        check_sweep(summary, prefix)
        for name in (
            "runtime_sweep", "multi_fault_runtime_sweep", "combined",
            "terminal_error_campaign", "partial_staging",
        ):
            check_sweep(summary.get(name), f"{prefix}.{name}")
        components = summary.get("per_component")
        if isinstance(components, dict):
            for name, sweep in components.items():
                check_sweep(sweep, f"{prefix}.per_component.{name}")

    check_summary(report.get("summary"), "summary")
    children = report.get("initial_state_results")
    if isinstance(children, list):
        for index, child in enumerate(children):
            if isinstance(child, dict):
                check_summary(child.get("summary"), f"initial_state_results[{index}].summary")
    return reasons
