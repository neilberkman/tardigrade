"""Strict parsing for top-level audit verdict tokens."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional


_PASS_VERDICT = re.compile(r"^PASS(?: [^\x00-\x1f\x7f]+)?$")

EXPLORATORY_EXPECTATION_MODES = frozenset({"exploratory", "hunt"})
EXPECTATION_MODES = frozenset({"regression", "exploratory", "hunt"})


def expectation_mode(expect: Any) -> str:
    """Return the normalized expectation mode, preserving old callers."""
    mode = getattr(expect, "mode", "regression")
    if isinstance(expect, dict):
        mode = expect.get("mode", "regression")
    value = str(mode or "regression").strip().lower()
    return "exploratory" if value == "hunt" else value


def expectation_requires_findings(expect: Any) -> bool:
    """Whether a zero-finding result violates the profile expectation."""
    should_find = (
        expect.get("should_find_issues", False)
        if isinstance(expect, dict)
        else getattr(expect, "should_find_issues", False)
    )
    return bool(should_find) and expectation_mode(expect) not in EXPLORATORY_EXPECTATION_MODES


def is_exploratory_expectation(expect: Any) -> bool:
    """Whether findings are informative rather than an expectation failure."""
    return expectation_mode(expect) in EXPLORATORY_EXPECTATION_MODES


def is_pass_verdict(value: Any) -> bool:
    """Accept ``PASS`` or ``PASS`` plus printable single-line details."""
    if not isinstance(value, str):
        return False
    return _PASS_VERDICT.fullmatch(value.strip(" ")) is not None


def verdict_summary_fields(
    verdict: Any,
    *,
    sweep_summary: Any = None,
    warnings_present: Any = None,
) -> dict:
    """Return structured ``verdict_status`` and ``has_warnings`` fields."""
    text = str(verdict or "").strip()
    upper = text.upper()
    has_warnings = bool(warnings_present) or ("WARNING" in upper)
    has_infra_error = False
    if isinstance(sweep_summary, dict):
        timeouts = sweep_summary.get("timeout_points", 0)
        if type(timeouts) is int and timeouts > 0:
            has_warnings = True
        rf = sweep_summary.get("read_fault")
        if isinstance(rf, dict) and rf.get("warning"):
            has_warnings = True
        wc = sweep_summary.get("writes_cap")
        if isinstance(wc, dict) and int(wc.get("calibrated", 0) or 0) > int(wc.get("cap", 0) or 0):
            has_warnings = True
        for key in (
            "infrastructure_error_points",
            "control_infrastructure_error_points",
            "runner_error_points",
            "protocol_error_points",
        ):
            count = sweep_summary.get(key, 0)
            if type(count) is int and count > 0:
                has_infra_error = True

    if is_pass_verdict(text):
        status = "pass"
    elif (
        upper.startswith(("ERROR", "INCONCLUSIVE", "INFRASTRUCTURE"))
        or "INFRASTRUCTURE ERROR" in upper
        or "RUNNER ERROR" in upper
        or "RUNNER PROTOCOL" in upper
        or (has_infra_error and not upper.startswith("PASS"))
    ):
        status = "error"
    else:
        status = "fail"
    return {
        "verdict_status": status,
        "has_warnings": bool(has_warnings),
    }


# Verdict causes raised by findings of the sweep itself, with or without a
# command-line policy that fails the audit on them.  A sharded state search
# whose verdict has no other cause failed on what the firmware did, and still
# publishes what it discovered.
SWEEP_FINDING_VERDICT_CAUSES = frozenset({
    "sweep_findings",
    "unclassified_findings",
    "complete_search_unclassified_findings",
})

# The fields of the verdict cause the main sweep records when its state
# search stops at the configured ``max_new_states`` bound.
_NEW_STATE_BOUND_CAUSE = {
    "id": "coverage_incomplete",
    "kind": "stopped",
    "stopped_reason": "max_new_states",
}

# What ``classify_failed_verdict_causes`` returns for a verdict that rests on
# the new-state bound, alone or with sweep findings.
SEARCH_BOUND_VERDICT_CLASSES = ("search_bound", "search_bound_with_findings")


def is_new_state_bound_cause(cause: Any) -> bool:
    """Whether a verdict cause is the main sweep's search stopping at ``max_new_states``."""
    return (
        isinstance(cause, Mapping)
        and "campaign" not in cause
        and all(
            cause.get(field) == value
            for field, value in _NEW_STATE_BOUND_CAUSE.items()
        )
    )


def classify_failed_verdict_causes(causes: Any) -> Optional[str]:
    """Say what a non-PASS verdict rests on, for chain-corpus publication.

    ``"findings"``: every cause is a sweep finding.  ``"search_bound"``: the
    only cause is the state search stopping at its configured
    ``max_new_states`` bound.  ``"search_bound_with_findings"``: that cause
    and, beside it, only sweep findings.  ``None``: any other cause, a cause
    that is not recognized, or a missing or empty list.
    """
    if not isinstance(causes, list) or not causes:
        return None
    bounds = 0
    findings = 0
    for cause in causes:
        if is_new_state_bound_cause(cause):
            bounds += 1
        elif (
            isinstance(cause, Mapping)
            and cause.get("id") in SWEEP_FINDING_VERDICT_CAUSES
        ):
            findings += 1
        else:
            return None
    if bounds == 0:
        return "findings"
    if bounds > 1:
        return None
    return "search_bound_with_findings" if findings else "search_bound"


def verdict_cause_ids(causes: Any) -> List[str]:
    """Return the identifiers of ``summary.verdict_causes``, once each, in order."""
    ids: List[str] = []
    for cause in causes if isinstance(causes, list) else ():
        cause_id = cause.get("id") if isinstance(cause, Mapping) else None
        if isinstance(cause_id, str) and cause_id and cause_id not in ids:
            ids.append(cause_id)
    return ids


def recorded_verdict_causes(
    cause_ids: Any, *, stopped_at_new_state_bound: bool = False
) -> Optional[List[Dict[str, Any]]]:
    """Rebuild causes from the identifiers a shard delta records, to classify them.

    A delta keeps the identifier of each verdict cause.  The identifier is
    all ``classify_failed_verdict_causes`` reads of a finding cause.  When the
    delta's audit status says the search stopped at its new-state bound
    (*stopped_at_new_state_bound*), its ``coverage_incomplete`` identifier is
    that bound, and the bound's other fields are restored.  Returns ``None``
    when no list was recorded.
    """
    if not isinstance(cause_ids, list):
        return None
    return [
        dict(_NEW_STATE_BOUND_CAUSE)
        if stopped_at_new_state_bound and cause_id == _NEW_STATE_BOUND_CAUSE["id"]
        else {"id": cause_id}
        for cause_id in cause_ids
    ]
