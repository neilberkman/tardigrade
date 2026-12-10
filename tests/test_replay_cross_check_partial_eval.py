"""Acceptance tests for evaluating selected cross-checks when live erase cross-checks ran with no replayed program cuts (item 201)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
for _p in (str(ROOT), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from renode_runner import _synthetic_failed_batch_results
from replay_cross_check import (
    evaluate_replay_cross_check_summary,
    select_replay_cross_check_cuts,
)


def _plan_item201():
    plan = select_replay_cross_check_cuts(
        [0, 5, 11, 0, 3, 7],
        ["w", "w", "w", "e", "e", "e"],
        config={"first": True, "last": True},
    )
    assert plan["program"] == [0, 11]
    assert plan["erase"] == [0, 7]
    return plan


def _live_erase_row(idx: int, *, checked: bool = False) -> dict:
    row = {
        "fault_at": idx,
        "fault_requested": idx,
        "fault_type": "e",
        "operation_kind": "erase",
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "recovered",
        "signals": {"trace_replay_mode": "execute"},
    }
    if checked:
        row["trace_replay_cross_check"] = {
            "checked": True,
            "matched": True,
            "mode": "computed_erase",
            "cut": {"kind": "erase", "index": idx},
        }
    return row


def _replayed_program_row(idx: int, *, checked: bool = False) -> dict:
    row = {
        "fault_at": idx,
        "fault_requested": idx,
        "fault_type": "w",
        "operation_kind": "program",
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "recovered",
        "signals": {"trace_replay_mode": "native"},
    }
    if checked:
        row["trace_replay_cross_check"] = {
            "checked": True,
            "matched": True,
            "cut": {"kind": "program", "index": idx},
        }
    return row


def test_no_replayed_cut_with_erase_cross_checks_does_not_report_passed():
    """Item 201 AT1 & AT2: erase cross-checks running with synthetic runner_error program rows never report 'passed' and match the 1-replayed-cut variant."""
    plan = _plan_item201()
    failed_prog_rows = _synthetic_failed_batch_results(
        [0, 5, 11],
        ["w", "w", "w"],
        "renode-test batch failed",
        timeout=False,
        error_kind="runner_error",
    )
    erase_rows = [
        _live_erase_row(0, checked=True),
        _live_erase_row(3, checked=False),
        _live_erase_row(7, checked=True),
    ]

    # AT1: no replayed program cut at all (replayed_cuts == 0, checked == 2).
    summary_no_replay = evaluate_replay_cross_check_summary(
        failed_prog_rows + erase_rows,
        cross_check_plan=plan,
    )
    assert summary_no_replay["status"] != "passed"
    assert summary_no_replay["status"] == "not_run_infrastructure_error"
    assert summary_no_replay["error_kind"] == "trace_replay_cross_check_not_run"
    assert summary_no_replay["replayed_cuts"] == 0
    assert summary_no_replay["selected"] == 4
    assert summary_no_replay["checked"] == 2
    assert summary_no_replay["matched"] == 2
    assert summary_no_replay["missing_cuts"] == []
    assert summary_no_replay["deadline_skipped_cuts"] == [
        {"kind": "program", "index": 0, "fault_type": "w", "reason": "runner_error"},
        {"kind": "program", "index": 11, "fault_type": "w", "reason": "runner_error"},
    ]

    # AT2: replacing unselected program cut 5 with a native-replayed cut gives the exact same status and cuts.
    prog_with_cut5 = [
        failed_prog_rows[0],
        _replayed_program_row(5, checked=False),
        failed_prog_rows[2],
    ]
    summary_one_replay = evaluate_replay_cross_check_summary(
        prog_with_cut5 + erase_rows,
        cross_check_plan=plan,
    )
    assert summary_one_replay["replayed_cuts"] == 1
    assert summary_one_replay["status"] == summary_no_replay["status"]
    assert summary_one_replay["error_kind"] == summary_no_replay["error_kind"]
    assert summary_one_replay["selected"] == summary_no_replay["selected"] == 4
    assert summary_one_replay["checked"] == summary_no_replay["checked"] == 2
    assert summary_one_replay["missing_cuts"] == summary_no_replay["missing_cuts"]
    assert (
        summary_one_replay["deadline_skipped_cuts"]
        == summary_no_replay["deadline_skipped_cuts"]
    )

    # Variant with empty signals dict on synthetic runner_error rows behaves identically.
    empty_sig_prog = [dict(r, signals={}) for r in failed_prog_rows]
    summary_empty_sig = evaluate_replay_cross_check_summary(
        empty_sig_prog + erase_rows,
        cross_check_plan=plan,
    )
    assert summary_empty_sig["status"] == "not_run_infrastructure_error"
    assert summary_empty_sig["deadline_skipped_cuts"] == summary_no_replay["deadline_skipped_cuts"]


def test_live_cross_check_with_executed_missing_program_cuts_reports_missing():
    """Item 201 AT1 & AT2 (real omission): when erase cross-checks ran live and selected program cuts executed without cross-checks, report 'missing' regardless of replayed_cuts."""
    plan = _plan_item201()
    live_prog_no_cc = [
        {
            "fault_at": idx,
            "fault_requested": idx,
            "fault_type": "w",
            "operation_kind": "program",
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recovered",
            "signals": {"trace_replay_mode": "execute"},
        }
        for idx in (0, 5, 11)
    ]
    erase_rows = [
        _live_erase_row(0, checked=True),
        _live_erase_row(3, checked=False),
        _live_erase_row(7, checked=True),
    ]

    summary_no_replay = evaluate_replay_cross_check_summary(
        live_prog_no_cc + erase_rows,
        cross_check_plan=plan,
    )
    assert summary_no_replay["status"] == "missing"
    assert summary_no_replay["error_kind"] == "trace_replay_cross_check_missing"
    assert summary_no_replay["selected"] == 4
    assert summary_no_replay["checked"] == 2
    assert summary_no_replay["missing_cuts"] == [
        {"kind": "program", "index": 0, "fault_type": "w"},
        {"kind": "program", "index": 11, "fault_type": "w"},
    ]

    summary_one_replay = evaluate_replay_cross_check_summary(
        [live_prog_no_cc[0], _replayed_program_row(5, checked=False), live_prog_no_cc[2]]
        + erase_rows,
        cross_check_plan=plan,
    )
    assert summary_one_replay["status"] == "missing"
    assert summary_one_replay["missing_cuts"] == summary_no_replay["missing_cuts"]


def test_all_checked_passes_and_nothing_ran_is_not_applicable():
    """Item 201 AT3 & AT4: all selected checked -> passed; no replayed cuts and no cross-checks -> not_applicable."""
    plan = _plan_item201()

    # AT3: every selected cut checked and matched -> passed.
    all_checked_rows = [
        _replayed_program_row(0, checked=True),
        _replayed_program_row(5, checked=False),
        _replayed_program_row(11, checked=True),
        _live_erase_row(0, checked=True),
        _live_erase_row(3, checked=False),
        _live_erase_row(7, checked=True),
    ]
    passed = evaluate_replay_cross_check_summary(
        all_checked_rows,
        cross_check_plan=plan,
    )
    assert passed["applicable"] is True
    assert passed["status"] == "passed"
    assert passed["selected"] == 4
    assert passed["checked"] == 4
    assert passed["matched"] == 4
    assert passed["missing_cuts"] == []
    assert passed["deadline_skipped_cuts"] == []
    assert passed["error_kind"] is None

    # AT4: live-only run with no replayed cuts and no cross-check results -> not_applicable.
    live_only_rows = [
        {
            "fault_at": idx,
            "fault_requested": idx,
            "fault_type": "w",
            "operation_kind": "program",
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recovered",
            "signals": {"trace_replay_mode": "execute"},
        }
        for idx in (0, 5, 11)
    ] + [_live_erase_row(idx, checked=False) for idx in (0, 3, 7)]
    not_app = evaluate_replay_cross_check_summary(
        live_only_rows,
        cross_check_plan=plan,
    )
    assert not_app["applicable"] is False
    assert not_app["status"] == "not_applicable"
    assert not_app["reason"] == "no_replayed_cuts"
