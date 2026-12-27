# SPDX-License-Identifier: Apache-2.0

"""Compare the judgments of repeated boots in sweep and state-search reports."""

from __future__ import annotations

from audit_report import summarize_expected_points
from fault_classification import (
    _effective_boot_result,
    is_resilient_rollback,
    result_has_initial_timeout,
    result_is_brick,
    result_is_infrastructure_error,
    result_is_skipped,
    result_is_timeout,
    result_issue_reasons,
    writeback_reconstruction_is_valid,
)
from point_counts import _result_torn_word_mode
from report_points import point_label


def live_replay_match(row: dict) -> bool | None:
    """Return the replay decision, or None when no live check ran."""
    check = row.get("trace_replay_cross_check")
    if isinstance(check, dict) and check.get("checked") is True:
        return check.get("matched") is True
    return None


def observation_conflict(
    left: dict, right: dict, expected: str, *, points: dict | None = None,
) -> str | None:
    """Name the first judgment that disagrees for two copies of one boot."""

    def judgment(row):
        outcome, slot = _effective_boot_result(row)
        infrastructure = result_is_infrastructure_error(row)
        timeout = result_is_timeout(row)
        # The sweep distinguishes an invalid wire value from either boolean.
        injected = row.get("fault_injected")
        return {
            "boot_outcome": row.get("boot_outcome"),
            "boot_slot": row.get("boot_slot"),
            "effective_outcome": outcome,
            "effective_slot": slot,
            "fault_class": row.get("fault_class"),
            "fault_injected": injected if type(injected) is bool else None,
            "infrastructure_error": infrastructure,
            "timeout": timeout,
            "initial_timeout": result_has_initial_timeout(row),
            "skipped": result_is_skipped(row),
            "probability_gate": (
                injected is False and not row.get("is_control") and not infrastructure
                and not timeout and str(row.get("skip_reason") or "").strip() == "probability_gate"
            ),
            "issue_reasons": result_issue_reasons(row, expected),
            "brick": result_is_brick(row),
            "resilient_rollback": is_resilient_rollback(row),
            "writeback_reconstruction": writeback_reconstruction_is_valid(row),
            "torn_word_mode": _result_torn_word_mode(row),
        }

    first, second = judgment(left), judgment(right)
    for name in first:
        if first[name] != second[name]:
            return name

    a, b = live_replay_match(left), live_replay_match(right)
    if a is not None and b is not None and a != b:
        return "trace_replay_cross_check.matched"

    # An exact-cut assertion can distinguish otherwise identical judgments.
    if points and not left.get("is_control"):
        labels = {point_label(left), point_label(right)}
        for label in sorted(labels.intersection(points)):
            required = {label: points[label]}
            records = [
                summarize_expected_points([row], required)["records"][0]
                for row in (left, right)
            ]
            failures = [{m["field"] for m in record["mismatches"]} for record in records]
            differences = failures[0] ^ failures[1]
            if differences:
                return f"expect.points.{label}.{min(differences)}"
    return None
