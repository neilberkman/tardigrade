"""Tests for Item 149: follow-up cycle timeouts fail closed by default with explicit opt-in."""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import compute_verdict, summarize_runtime_sweep  # noqa: E402
from boot_cycle_analysis import analyze_boot_cycles  # noqa: E402
from fault_classification import result_is_timeout, result_issue_reasons  # noqa: E402
from profile_loader import ProfileError, load_profile  # noqa: E402
from report_security_status import build_security_aggregate  # noqa: E402
from result_checks import annotate_result_checks  # noqa: E402


def _write_profile(tmp_path: Path, extra: Dict[str, Any]) -> Path:
    elf = tmp_path / "bl.elf"
    elf.write_bytes(b"\x7fELF")
    img = tmp_path / "app.bin"
    img.write_bytes(b"\x11" * 64)
    data: Dict[str, Any] = {
        "schema_version": 1,
        "name": "followup_timeout_policy_test",
        "platform": str(ROOT / "platforms/cortex_m0_nvm.repl"),
        "flash_backend": "nvm_ctrl",
        "bootloader": {"elf": str(elf), "entry": 0x10000000},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20020000},
            "write_granularity": 4,
            "slots": {
                "exec": {"base": 0x10000000, "size": 0x4000},
                "staging": {"base": 0x10004000, "size": 0x4000},
            },
        },
        "images": {"staging": str(img)},
        "success_criteria": {"vtor_in_slot": "exec"},
        "fault_sweep": {"boot_cycles": 2},
        "expect": {"should_find_issues": False, "control_outcome": "success"},
    }
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(data.get(k), dict):
            merged = dict(data[k])
            merged.update(v)
            data[k] = merged
        else:
            data[k] = v
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _two_cycle_hang_results() -> List[Dict[str, Any]]:
    return [
        {
            "fault_at": -1,
            "is_control": True,
            "fault_injected": False,
            "boot_outcome": "success",
            "final_boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "success", "boot_slot": "exec"},
                {"cycle": 1, "boot_outcome": "success", "boot_slot": "exec"},
            ],
        },
        {
            "fault_at": 4,
            "fault_type": "w",
            "is_control": False,
            "fault_injected": True,
            "boot_outcome": "success",
            "initial_boot_outcome": "success",
            "final_boot_outcome": "timeout",
            "boot_slot": "exec",
            "timeout": True,
            "signals": {},
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "success", "boot_slot": "exec"},
                {
                    "cycle": 1,
                    "boot_outcome": "timeout",
                    "boot_slot": None,
                    "stop_reason": "wall_timeout(10s)",
                },
            ],
            "multi_boot_analysis": {
                "status": "timeout",
                "initial_outcome": "success",
                "final_outcome": "timeout",
            },
        },
    ]


def test_followup_hang_fails_verdict_by_default_and_marks_unverified(
    tmp_path: Path,
) -> None:
    """Acceptance test 2: cycle-1 hang after cycle-0 success fails closed by default."""
    prof = load_profile(_write_profile(tmp_path, {}))
    assert prof.allow_followup_timeout is False

    rows = _two_cycle_hang_results()
    annotate_result_checks(rows, prof, repo_root=ROOT)
    fault_row = rows[1]

    assert fault_row["followup_timeout"] is True
    assert fault_row["followup_timeout_cycles"] == [1]
    assert fault_row.get("followup_timeout_tolerated") is None
    assert fault_row["verified"] is False
    assert fault_row["status"] == "infrastructure_failure"
    assert fault_row["error_kind"] == "followup_timeout"
    assert fault_row["effective_outcome"] == "timeout"
    assert result_is_timeout(fault_row) is True

    summary = summarize_runtime_sweep(rows, total_writes=10, profile=prof)
    assert summary["timeout_points"] == 1
    assert summary["campaign_complete"] is False
    assert "tolerated_followup_timeouts" not in summary
    verdict = compute_verdict(summary, prof.expect)
    assert verdict != "PASS"
    assert verdict.startswith("FAIL")


def test_followup_dropped_reply_timeout_never_passes_silently(tmp_path: Path) -> None:
    """Acceptance test 1: dropped reply causing cycle-1 timeout fails instead of PASS."""
    prof = load_profile(
        _write_profile(tmp_path, {"stimulus": {"require_completion": True}})
    )
    rows = _two_cycle_hang_results()
    rows[1]["boot_cycles"][1]["stimulus_status"] = {
        "has_stimulus": True,
        "expected": 2,
        "delivered": 1,
        "completed": 0,
        "pending": 2,
        "rejected": 0,
        "cancelled": 0,
        "all_completed": False,
        "failed": True,
        "errors": [{"id": 1, "kind": "awaiting_response"}],
    }
    rows[1]["stimulus_status"] = dict(rows[1]["boot_cycles"][1]["stimulus_status"])
    annotate_result_checks(rows, prof, repo_root=ROOT)
    summary = summarize_runtime_sweep(rows, total_writes=10, profile=prof)
    verdict = compute_verdict(summary, prof.expect)
    assert verdict != "PASS"
    assert summary["timeout_points"] >= 1 or summary["issue_points"] >= 1
    assert rows[1]["invariant_violations"][0]["finding"] == "stimulus_incomplete"


@pytest.mark.parametrize(
    "opt_in_extra",
    [
        {"expect": {"allow_followup_timeout": True}},
        {"fault_sweep": {"allow_followup_timeout": True}},
    ],
)
def test_explicit_opt_in_tolerates_followup_timeout_and_names_it_in_report(
    tmp_path: Path, opt_in_extra: Dict[str, Any]
) -> None:
    """Acceptance test 3: explicit opt-in reports cut_and_judged, PASS, and names tolerated timeout."""
    prof = load_profile(_write_profile(tmp_path, opt_in_extra))
    assert prof.allow_followup_timeout is True

    rows = _two_cycle_hang_results()
    annotate_result_checks(rows, prof, repo_root=ROOT)
    fault_row = rows[1]

    assert fault_row["status"] == "cut_and_judged"
    assert fault_row["followup_timeout"] is True
    assert fault_row["followup_timeout_tolerated"] is True
    assert fault_row["followup_timeout_cycles"] == [1]
    assert fault_row["effective_outcome"] == "success"
    assert "error_kind" not in fault_row
    assert result_is_timeout(fault_row) is False

    summary = summarize_runtime_sweep(rows, total_writes=10, profile=prof)
    assert summary["timeout_points"] == 0
    assert summary["issue_points"] == 0
    assert summary["campaign_complete"] is True
    assert summary["tolerated_followup_timeouts"]["count"] == 1
    assert summary["tolerated_followup_timeouts"]["points"][0]["fault_at"] == 4
    assert summary["tolerated_followup_timeouts"]["points"][0][
        "followup_timeout_cycles"
    ] == [1]
    assert compute_verdict(summary, prof.expect) == "PASS"

    # Security aggregate must recognize tolerated_followup_timeouts as a known section.
    report = {
        "schema_version": 1,
        "verdict": "PASS",
        "expect": {"should_find_issues": False, "control_outcome": "success"},
        "summary": summary,
        "runtime_sweep_results": rows,
    }
    agg = build_security_aggregate(report)
    assert agg["status"] != "INCONCLUSIVE" or "tolerated_followup_timeouts" not in str(agg)


def test_allow_followup_timeout_rejects_non_boolean(tmp_path: Path) -> None:
    with pytest.raises(ProfileError, match="allow_followup_timeout"):
        load_profile(_write_profile(tmp_path, {"expect": {"allow_followup_timeout": "yes"}}))
    with pytest.raises(ProfileError, match="allow_followup_timeout"):
        load_profile(_write_profile(tmp_path, {"fault_sweep": {"allow_followup_timeout": "yes"}}))


def test_exploratory_mode_followup_timeout_fails_verdict_like_cycle0_timeout(
    tmp_path: Path,
) -> None:
    """Round 44 / Item 149 case 1: exploratory mode fails verdict on follow-up timeout just like cycle-0 timeout."""
    prof = load_profile(
        _write_profile(
            tmp_path,
            {"expect": {"mode": "exploratory", "should_find_issues": False}},
        )
    )
    assert prof.expect.mode == "exploratory"

    # Follow-up cycle timeout after passing cycle 0
    followup_rows = _two_cycle_hang_results()
    annotate_result_checks(followup_rows, prof, repo_root=ROOT)
    followup_summary = summarize_runtime_sweep(
        followup_rows, total_writes=10, profile=prof
    )
    followup_verdict = compute_verdict(followup_summary, prof.expect)

    # Initial cycle-0 timeout
    cycle0_rows = copy.deepcopy(_two_cycle_hang_results())
    cycle0_rows[1].update(
        {
            "boot_outcome": "timeout",
            "initial_boot_outcome": "timeout",
            "final_boot_outcome": "timeout",
            "boot_slot": None,
            "boot_cycles": [
                {
                    "cycle": 0,
                    "boot_outcome": "timeout",
                    "boot_slot": None,
                    "stop_reason": "wall_timeout(10s)",
                },
                {"cycle": 1, "boot_outcome": "skipped", "boot_slot": None},
            ],
            "multi_boot_analysis": {
                "status": "timeout",
                "initial_outcome": "timeout",
                "final_outcome": "timeout",
            },
        }
    )
    annotate_result_checks(cycle0_rows, prof, repo_root=ROOT)
    cycle0_summary = summarize_runtime_sweep(cycle0_rows, total_writes=10, profile=prof)
    cycle0_verdict = compute_verdict(cycle0_summary, prof.expect)

    assert followup_summary["timeout_points"] == 1
    assert cycle0_summary["timeout_points"] == 1
    assert followup_summary["campaign_complete"] is False
    assert cycle0_summary["campaign_complete"] is False
    assert followup_verdict != "PASS"
    assert followup_verdict.startswith("FAIL")
    assert cycle0_verdict.startswith("FAIL")


def test_bus_fault_cycle0_with_followup_timeout_counts_timeout_and_documents_dos_suppression(
    tmp_path: Path,
) -> None:
    """Round 44 / Item 149 case 2: bus_fault cycle 0 + cycle-1 timeout still counts as timeout.

    Under non-availability models without an unexpected boot slot, ``bus_fault``
    is classified as safe denial-of-service in ``result_issue_reasons()`` (the
    target faulted before reaching validation/invariant paths, so ``issue_points``
    suppresses all issue reasons on the bus_fault outcome). Even so, the
    unresolved cycle-1 timeout must still be counted (``timeout_points == 1``,
    ``verified == False``, ``verdict != "PASS"``), and the recorded
    ``invariant_violations`` stay attached to the row for inspection.
    """
    prof = load_profile(
        _write_profile(
            tmp_path,
            {
                "expect": {"mode": "exploratory", "should_find_issues": False},
                "stimulus": {"require_completion": True},
            },
        )
    )
    rows = _two_cycle_hang_results()
    rows[1].pop("timeout", None)
    rows[1].update(
        {
            "boot_outcome": "bus_fault",
            "initial_boot_outcome": "bus_fault",
            "final_boot_outcome": "timeout",
            "boot_slot": None,
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "bus_fault", "boot_slot": None},
                {
                    "cycle": 1,
                    "boot_outcome": "timeout",
                    "boot_slot": None,
                    "stop_reason": "wall_timeout(10s)",
                    "stimulus_status": {
                        "has_stimulus": True,
                        "expected": 1,
                        "delivered": 1,
                        "completed": 0,
                        "pending": 1,
                        "rejected": 0,
                        "cancelled": 0,
                        "all_completed": False,
                        "failed": True,
                        "errors": [{"id": 1, "kind": "awaiting_response"}],
                    },
                },
            ],
            "multi_boot_analysis": {
                "status": "timeout",
                "initial_outcome": "bus_fault",
                "final_outcome": "timeout",
            },
        }
    )

    annotate_result_checks(rows, prof, repo_root=ROOT)
    fault_row = rows[1]

    # Follow-up timeout is counted and fails the verdict even under exploratory mode.
    assert fault_row["followup_timeout"] is True
    assert fault_row["followup_timeout_cycles"] == [1]
    assert fault_row["verified"] is False
    assert fault_row["status"] == "infrastructure_failure"
    assert fault_row["error_kind"] == "followup_timeout"
    assert fault_row["effective_outcome"] == "bus_fault"
    assert result_is_timeout(fault_row) is True
    assert len(fault_row.get("invariant_violations") or []) == 1
    assert fault_row["invariant_violations"][0]["finding"] == "stimulus_incomplete"

    # Without an unexpected slot or availability model, bus_fault returns early
    # in result_issue_reasons() as safe DoS; the follow-up timeout still gates verdict.
    assert result_issue_reasons(fault_row, "success") == []

    summary = summarize_runtime_sweep(rows, total_writes=10, profile=prof)
    assert summary["timeout_points"] == 1
    assert summary["campaign_complete"] is False
    verdict = compute_verdict(summary, prof.expect)
    assert verdict != "PASS"
    assert verdict.startswith("FAIL")

    # Under an availability model (rc_injection fault_type='x'), bus_fault does
    # not return early, so both the invariant violation and follow-up timeout surface.
    avail_row = copy.deepcopy(fault_row)
    avail_row["rc_injection_severity_model"] = "availability"
    avail_row["fault_type"] = "x"
    reasons = result_issue_reasons(avail_row, "success")
    assert "invariant" in reasons
    assert "boot_outcome" in reasons
    assert result_is_timeout(avail_row) is True

    # Even when the producer also sets the broad top-level timeout=True flag,
    # the follow-up timeout still counts and fails the verdict.
    flagged_row = copy.deepcopy(fault_row)
    flagged_row["timeout"] = True
    assert result_is_timeout(flagged_row) is True


def _rows_with_cycle_outcomes(outcomes: List[str]) -> List[Dict[str, Any]]:
    """Return a clean control and one fault row whose cycles ended as given.

    The fault row's top-level fields mirror cycle 0, its final fields mirror
    the cycle analysis, and ``multi_boot_analysis`` comes from the real
    analyzer, as in a sweep result.
    """
    cycles: List[Dict[str, Any]] = []
    for index, outcome in enumerate(outcomes):
        cycle: Dict[str, Any] = {
            "cycle": index,
            "boot_outcome": outcome,
            "boot_slot": "exec" if outcome == "success" else None,
            "signals": {"execution_observed": True},
        }
        if outcome == "timeout":
            cycle["stop_reason"] = "wall_timeout(10s)"
        cycles.append(cycle)
    analysis = analyze_boot_cycles(cycles, len(cycles))
    fault_row = {
        "fault_at": 4,
        "fault_type": "w",
        "is_control": False,
        "fault_injected": True,
        "boot_outcome": cycles[0]["boot_outcome"],
        "boot_slot": cycles[0]["boot_slot"],
        "initial_boot_outcome": cycles[0]["boot_outcome"],
        "initial_boot_slot": cycles[0]["boot_slot"],
        "final_boot_outcome": analysis["final_outcome"],
        "final_boot_slot": analysis["final_slot"],
        "signals": dict(cycles[0]["signals"]),
        "boot_cycles": cycles,
        "multi_boot_analysis": analysis,
    }
    return [_two_cycle_hang_results()[0], fault_row]


@pytest.mark.parametrize(
    "outcomes",
    [
        ["success", "hard_fault", "timeout"],
        ["success", "no_boot", "no_boot", "timeout"],
        ["success", "timeout", "hard_fault", "success"],
    ],
)
def test_tolerated_followup_timeout_still_reports_another_failing_cycle(
    tmp_path: Path, outcomes: List[str]
) -> None:
    """The opt-in excuses the timed-out cycle, not a failure on another cycle."""
    prof = load_profile(
        _write_profile(
            tmp_path,
            {
                "fault_sweep": {
                    "boot_cycles": len(outcomes),
                    "allow_followup_timeout": True,
                }
            },
        )
    )
    rows = _rows_with_cycle_outcomes(outcomes)
    annotate_result_checks(rows, prof, repo_root=ROOT)
    fault_row = rows[1]

    assert fault_row["multi_boot_analysis"]["status"] == "timeout"
    assert fault_row["status"] == "cut_and_judged"
    assert fault_row["followup_timeout_tolerated"] is True
    assert fault_row["effective_outcome"] == "success"
    assert result_is_timeout(fault_row) is False
    assert result_issue_reasons(fault_row, "success") == ["recovered_after_failure"]

    summary = summarize_runtime_sweep(rows, total_writes=10, profile=prof)
    assert summary["timeout_points"] == 0
    assert summary["issue_points"] == 1
    assert summary["recovered_after_failure_points"] == 1
    assert summary["tolerated_followup_timeouts"]["count"] == 1
    assert compute_verdict(summary, prof.expect) == (
        "FAIL \u2014 found 1 issue points (0 boot mismatches, "
        "1 recovered after failure, 0 semantic, 0 invariant)"
    )


def test_tolerated_followup_timeout_does_not_hide_a_failing_last_cycle(
    tmp_path: Path,
) -> None:
    """A concrete failure on the last cycle is the outcome of a tolerated row."""
    prof = load_profile(
        _write_profile(
            tmp_path,
            {"fault_sweep": {"boot_cycles": 3, "allow_followup_timeout": True}},
        )
    )
    rows = _rows_with_cycle_outcomes(["success", "timeout", "hard_fault"])
    annotate_result_checks(rows, prof, repo_root=ROOT)
    fault_row = rows[1]

    assert fault_row["status"] == "cut_and_judged"
    assert fault_row["followup_timeout_tolerated"] is True
    assert fault_row["followup_timeout_cycles"] == [1]
    assert fault_row["effective_outcome"] == "hard_fault"
    assert result_issue_reasons(fault_row, "success") == ["boot_outcome"]

    summary = summarize_runtime_sweep(rows, total_writes=10, profile=prof)
    assert summary["bricks"] == 1
    assert summary["issue_points"] == 1
    assert compute_verdict(summary, prof.expect) == (
        "FAIL \u2014 found 1 issue points (1 boot mismatches, 0 semantic, 0 invariant)"
    )


def test_tolerated_followup_timeout_after_clean_cycles_still_passes(
    tmp_path: Path,
) -> None:
    prof = load_profile(
        _write_profile(
            tmp_path,
            {"fault_sweep": {"boot_cycles": 3, "allow_followup_timeout": True}},
        )
    )
    rows = _rows_with_cycle_outcomes(["success", "success", "timeout"])
    annotate_result_checks(rows, prof, repo_root=ROOT)
    assert rows[1]["effective_outcome"] == "success"
    assert result_issue_reasons(rows[1], "success") == []
    summary = summarize_runtime_sweep(rows, total_writes=10, profile=prof)
    assert summary["issue_points"] == 0
    assert compute_verdict(summary, prof.expect) == "PASS"


def test_default_followup_timeout_keeps_an_earlier_failing_cycle_as_a_finding(
    tmp_path: Path,
) -> None:
    """Without the opt-in the row is unverified and the failing cycle is still counted."""
    prof = load_profile(_write_profile(tmp_path, {"fault_sweep": {"boot_cycles": 3}}))
    rows = _rows_with_cycle_outcomes(["success", "hard_fault", "timeout"])
    annotate_result_checks(rows, prof, repo_root=ROOT)
    fault_row = rows[1]

    assert fault_row["status"] == "infrastructure_failure"
    assert fault_row["error_kind"] == "followup_timeout"
    assert result_issue_reasons(fault_row, "success") == ["recovered_after_failure"]

    summary = summarize_runtime_sweep(rows, total_writes=10, profile=prof)
    assert summary["timeout_points"] == 1
    assert summary["issue_points"] == 1
    assert compute_verdict(summary, prof.expect).startswith(
        "FAIL \u2014 campaign incomplete: 1 fault point(s) timed out"
    )
