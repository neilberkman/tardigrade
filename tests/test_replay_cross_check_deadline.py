"""Acceptance tests for deadline-skipped trace-replay cross-checks (Item 195)."""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from audit_report import summarize_runtime_sweep
from renode_runner import _synthetic_deadline_exceeded_results, _synthetic_failed_batch_results
from replay_cross_check import (
    evaluate_replay_cross_check_summary,
    select_replay_cross_check_cuts,
)


def _twelve_indices() -> list[int]:
    return [0, 500, 1000, 2000, 3000, 4000, 5000, 6000, 7000, 8000, 8500, 9000]


def _replayed_row(
    idx: int,
    *,
    kind: str,
    checked: bool = False,
) -> dict:
    ft = "w" if kind == "program" else "e"
    row = {
        "fault_at": idx,
        "fault_requested": idx,
        "fault_type": ft,
        "operation_kind": kind,
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "signals": {"trace_replay_mode": "native"},
    }
    if checked:
        row["trace_replay_cross_check"] = {
            "checked": True,
            "matched": True,
            "cut": {"kind": kind, "index": idx},
        }
    return row


def _plan_two_batches() -> tuple[list[int], list[str], dict]:
    indices = _twelve_indices()
    fault_points = list(indices) + list(indices)
    fault_types = ["w"] * len(indices) + ["e"] * len(indices)
    plan = select_replay_cross_check_cuts(
        fault_points=fault_points,
        fault_types_list=fault_types,
        config={"first": True, "last": True},
    )
    assert plan["program"] == [0, 9000]
    assert plan["erase"] == [0, 9000]
    return fault_points, fault_types, plan


def test_deadline_mid_batch_reports_sweep_deadline_exceeded_not_missing():
    """AT1: deadline after 8 of 12 erase cuts marks e[9000] deadline-skipped and keeps 3 checked."""
    indices = _twelve_indices()
    fault_points, fault_types, plan = _plan_two_batches()

    rows = [
        _replayed_row(idx, kind="program", checked=(idx in (0, 9000)))
        for idx in indices
    ]
    rows.extend(
        _replayed_row(idx, kind="erase", checked=(idx == 0))
        for idx in indices[:8]
    )
    rows.extend(
        _synthetic_deadline_exceeded_results(
            fault_points=indices[8:],
            fault_types_list=["e"] * 4,
            remaining_s=0.0,
        )
    )

    summary = evaluate_replay_cross_check_summary(rows, cross_check_plan=plan)
    assert summary["applicable"] is True
    assert summary["status"] == "sweep_deadline_exceeded"
    assert summary["missing_cuts"] == []
    assert summary["deadline_skipped_cuts"] == [
        {"kind": "erase", "index": 9000, "fault_type": "e", "reason": "sweep_deadline_exceeded"}
    ]
    assert summary["checked"] == 3
    assert summary["matched"] == 3
    assert summary["failed"] == 0
    assert summary["checked_indices"] == {"program": [0, 9000], "erase": [0]}
    assert summary["error_kind"] == "trace_replay_cross_check_sweep_deadline_exceeded"
    assert "erase:9000" in (summary["error"] or "")

    # Also verify through summarize_runtime_sweep().
    sweep = summarize_runtime_sweep(
        rows,
        expected_fault_points=len(fault_points),
        expected_control_points=0,
        planned_fault_types=fault_types,
        trace_replay_cross_check_plan=plan,
    )
    cc = sweep["trace_replay_cross_check"]
    assert cc["status"] == "sweep_deadline_exceeded"
    assert cc["missing_cuts"] == []
    assert cc["deadline_skipped_cuts"] == [
        {"kind": "erase", "index": 9000, "fault_type": "e", "reason": "sweep_deadline_exceeded"}
    ]
    assert cc["checked"] == 3


def test_deadline_before_any_batch_lists_every_selected_cut_as_deadline_skipped():
    """AT2: deadline before any cut runs reports sweep_deadline_exceeded, not not_applicable."""
    fault_points, fault_types, plan = _plan_two_batches()

    rows = _synthetic_deadline_exceeded_results(
        fault_points=fault_points,
        fault_types_list=fault_types,
        remaining_s=0.0,
    )

    summary = evaluate_replay_cross_check_summary(rows, cross_check_plan=plan)
    assert summary["applicable"] is True
    assert summary["status"] == "sweep_deadline_exceeded"
    assert summary["selected"] == 4
    assert summary["checked"] == 0
    assert summary["missing_cuts"] == []
    assert summary["deadline_skipped_cuts"] == [
        {"kind": "program", "index": 0, "fault_type": "w", "reason": "sweep_deadline_exceeded"},
        {"kind": "program", "index": 9000, "fault_type": "w", "reason": "sweep_deadline_exceeded"},
        {"kind": "erase", "index": 0, "fault_type": "e", "reason": "sweep_deadline_exceeded"},
        {"kind": "erase", "index": 9000, "fault_type": "e", "reason": "sweep_deadline_exceeded"},
    ]
    assert summary["error_kind"] == "trace_replay_cross_check_sweep_deadline_exceeded"


def test_real_omission_on_executed_cut_still_reports_missing():
    """AT3: a selected cut that ran with its cross-check suppressed still reports missing."""
    indices = _twelve_indices()
    _, _, plan = _plan_two_batches()

    rows = [
        _replayed_row(idx, kind="program", checked=(idx in (0, 9000)))
        for idx in indices
    ]
    rows.extend(
        _replayed_row(idx, kind="erase", checked=(idx == 0))  # e[9000] ran without cross-check!
        for idx in indices
    )

    summary = evaluate_replay_cross_check_summary(rows, cross_check_plan=plan)
    assert summary["applicable"] is True
    assert summary["status"] == "missing"
    assert summary["missing_cuts"] == [{"kind": "erase", "index": 9000, "fault_type": "e"}]
    assert summary["deadline_skipped_cuts"] == []
    assert summary["error_kind"] == "trace_replay_cross_check_missing"
    assert "erase:9000" in (summary["error"] or "")


def test_non_deadline_synthetic_not_run_infra_row_is_not_reported_as_missing():
    """Synthetic not-run infrastructure rows (e.g. OOM kill) are tracked separately from missing."""
    indices = _twelve_indices()
    _, _, plan = _plan_two_batches()

    rows = [
        _replayed_row(idx, kind="program", checked=(idx in (0, 9000)))
        for idx in indices
    ]
    rows.extend(_replayed_row(idx, kind="erase", checked=(idx == 0)) for idx in indices[:8])
    rows.extend(
        _synthetic_failed_batch_results(
            fault_points=indices[8:],
            fault_types_list=["e"] * 4,
            error="worker killed by OOM",
            timeout=False,
            error_kind="worker_oom_kill",
            oom_kill_workers=1,
        )
    )

    summary = evaluate_replay_cross_check_summary(rows, cross_check_plan=plan)
    assert summary["missing_cuts"] == []
    assert summary["deadline_skipped_cuts"] == [
        {"kind": "erase", "index": 9000, "fault_type": "e", "reason": "worker_oom_kill"}
    ]
    assert summary["status"] != "missing"


def test_live_only_run_without_deadline_remains_not_applicable():
    """Regression guard: live-only sweep with no replayed cuts and no deadline rows stays not_applicable."""
    _, _, plan = _plan_two_batches()
    rows = [
        {
            "fault_at": 0,
            "fault_type": "w",
            "operation_kind": "program",
            "fault_injected": True,
            "boot_outcome": "success",
            "signals": {"trace_replay_mode": "live"},
        }
    ]
    summary = evaluate_replay_cross_check_summary(rows, cross_check_plan=plan)
    assert summary["applicable"] is False
    assert summary["status"] == "not_applicable"
    assert summary["reason"] == "no_replayed_cuts"
    assert summary["deadline_skipped_cuts"] == []
