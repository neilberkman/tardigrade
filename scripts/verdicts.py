"""Strict parsing for top-level audit verdict tokens."""

from __future__ import annotations

import re
from typing import Any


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
        if int(sweep_summary.get("timeout_points", 0) or 0) > 0:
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
            if int(sweep_summary.get(key, 0) or 0) > 0:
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
