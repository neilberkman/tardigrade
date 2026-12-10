# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""``summary.verdict_causes``: one structured cause per source that fails a verdict."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from audit_report import (  # noqa: E402
    assemble_audit_verdict,
    ownership_plan_for_report,
    summarize_runtime_sweep,
)
from profile_loader import ExpectConfig  # noqa: E402
from recovery_search import RecoveryStateExplorer  # noqa: E402
from recovery_state import PersistentState, merge_operation_traces  # noqa: E402
import report_enums  # noqa: E402
import report_schema  # noqa: E402


_COVERED = {"status": "slot_activity", "reason": "ok"}


def _control(outcome: str = "success") -> dict:
    return {
        "is_control": True,
        "fault_at": -1,
        "fault_type": "control",
        "fault_injected": False,
        "boot_outcome": outcome,
        "boot_slot": "exec" if outcome == "success" else None,
    }


def _point(fault_at: int, outcome: str = "success", **fields) -> dict:
    row = {
        "is_control": False,
        "fault_at": fault_at,
        "fault_requested": fault_at,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": outcome,
        "boot_slot": "exec" if outcome == "success" else None,
    }
    row.update(fields)
    return row


def _assemble(rows, expect=None, *, expected_fault_points=None, coverage=None, **inputs):
    faulted = [row for row in rows if not row.get("is_control")]
    summary = summarize_runtime_sweep(
        rows,
        total_writes=max(1, len(faulted)),
        expected_fault_points=(
            len(faulted) if expected_fault_points is None else expected_fault_points
        ),
        planned_fault_types=inputs.pop("planned_fault_types", None),
        calibration_coverage=coverage or _COVERED,
    )
    return assemble_audit_verdict(
        summary,
        expect or ExpectConfig(should_find_issues=False),
        ownership_plan=ownership_plan_for_report(None),
        **inputs,
    )


def _state_search_rows(max_new_states: int) -> list:
    """Run the state explorer over three first cuts and return its sweep rows."""
    clock = [0]

    def boot(state, chain, generation):
        clock[0] += 1
        return (
            {"boot_outcome": "success", "boot_slot": "exec", "fault_injected": True},
            (),
            state,
        )

    operations = merge_operation_traces(
        [
            {"write_index": index + 1, "offset": offset, "width": 1, "value": offset}
            for index, offset in enumerate((0, 1, 2))
        ],
        [],
    )
    explorer = RecoveryStateExplorer(
        PersistentState.from_bytes(b"\xff" * 64),
        operations,
        (0, 1, 2),
        1,
        max_new_states,
        100,
        lambda: clock[0],
        boot,
        backend_kind="mram",
        torn_word_mode="uncorrectable",
        program_unit=1,
    )
    rows, search_summary = explorer.run()
    # The sweep hands the search summary to the report on the first row.
    rows[0]["recovery_state_search_summary"] = dict(search_summary)
    return rows


def test_passing_verdict_has_no_causes() -> None:
    verdict, causes = _assemble([_control(), _point(0), _point(1)])
    assert verdict == "PASS \u2014 whole-device layout not assessed"
    assert causes == []


@pytest.mark.parametrize(
    ("rows", "kwargs", "verdict", "cause"),
    [
        (
            [_control(), _point(0, "no_boot"), _point(1)],
            {},
            "FAIL \u2014 found 1 issue points (1 boot mismatches, 0 semantic, 0 invariant)",
            {"id": "sweep_findings", "reason": "found 1 issue points", "issue_points": 1},
        ),
        (
            [_control(), _point(0), _point(1)],
            {"expect": ExpectConfig(should_find_issues=True)},
            "FAIL \u2014 expected to find issues but found none",
            {
                "id": "expected_findings_missing",
                "reason": "expected to find issues but found none",
            },
        ),
        (
            [
                _control(),
                _point(
                    0,
                    invariant_violations=[
                        {"name": "records_survive", "description": "lost", "details": {}}
                    ],
                ),
                _point(1),
            ],
            {
                "expect": ExpectConfig(
                    should_find_issues=True, required_issue_reasons=["boot_outcome"]
                )
            },
            "FAIL \u2014 required issue reason boot_outcome not found",
            {
                "id": "required_issue_reason_missing",
                "reason": "required issue reason boot_outcome not found",
                "reasons": ["boot_outcome"],
            },
        ),
        (
            [_control("no_boot"), _point(0), _point(1)],
            {},
            "FAIL \u2014 control checks failed",
            {
                "id": "control_checks",
                "reason": "control checks failed",
                "issue_count": 1,
            },
        ),
        (
            [_control(), _point(0, "timeout", timeout=True), _point(1)],
            {},
            "FAIL \u2014 campaign incomplete: 1 fault point(s) timed out"
            " (WARNING: 1 points timed out \u2014 consider increasing run_duration)",
            {
                "id": "infrastructure",
                "reason": "campaign incomplete: 1 fault point(s) timed out",
                "kind": "timeouts",
            },
        ),
        (
            [_control(), _point(0, "infra_error", infrastructure_error=True), _point(1)],
            {},
            "FAIL \u2014 campaign incomplete: 1 infrastructure error(s)",
            {
                "id": "infrastructure",
                "reason": "campaign incomplete: 1 infrastructure error(s)",
                "kind": "infrastructure_errors",
            },
        ),
        (
            [_control(), _point(0), _point(1)],
            {"expected_fault_points": 3},
            "FAIL \u2014 campaign incomplete: planner/result cardinality mismatch"
            " (requested 3, returned 2; 1 missing, 0 extra)",
            {
                "id": "infrastructure",
                "reason": (
                    "campaign incomplete: planner/result cardinality mismatch"
                    " (requested 3, returned 2; 1 missing, 0 extra)"
                ),
                "kind": "result_cardinality",
            },
        ),
        (
            [_control(), _point(0), _point(1, fault_injected=False)],
            {},
            "FAIL \u2014 campaign incomplete: 1 of 2 requested fault(s) did not fire",
            {
                "id": "coverage_incomplete",
                "reason": "campaign incomplete: 1 of 2 requested fault(s) did not fire",
                "kind": "not_injected",
            },
        ),
        (
            [_control(), _point(0), _point(1, "skipped", fault_injected=False)],
            {},
            "FAIL \u2014 campaign incomplete: 1 fault point(s) were skipped",
            {
                "id": "coverage_incomplete",
                "reason": "campaign incomplete: 1 fault point(s) were skipped",
                "kind": "skipped_points",
            },
        ),
        (
            [_control()],
            {},
            "FAIL \u2014 campaign executed no fault points",
            {
                "id": "no_points_executed",
                "reason": "campaign executed no fault points",
                "kind": "none_requested",
            },
        ),
        (
            [_control(), _point(0), _point(1)],
            {
                "coverage": {
                    "status": "no_nvm_activity",
                    "reason": "Calibration produced no NVM writes or erases.",
                }
            },
            "FAIL \u2014 Calibration produced no NVM writes or erases.",
            {
                "id": "calibration_coverage",
                "reason": "Calibration produced no NVM writes or erases.",
                "status": "no_nvm_activity",
            },
        ),
    ],
)
def test_sweep_verdict_names_the_cause_that_decided_it(rows, kwargs, verdict, cause) -> None:
    assert _assemble(rows, **kwargs) == (verdict, [cause])


def test_stopped_state_search_is_coverage_incomplete_with_its_stopped_reason() -> None:
    complete = _assemble(
        [_control()] + _state_search_rows(100),
        expected_fault_points=1,
        planned_fault_types=["rs"],
    )
    assert complete == ("PASS \u2014 whole-device layout not assessed", [])

    verdict, causes = _assemble(
        [_control()] + _state_search_rows(1),
        expected_fault_points=1,
        planned_fault_types=["rs"],
    )
    assert verdict == (
        "FAIL \u2014 campaign result coverage is incomplete (stopped_reason="
        "max_new_states; raise fault_sweep.phase2_fault.state_search.max_new_states)"
    )
    assert causes == [
        {
            "id": "coverage_incomplete",
            "reason": (
                "campaign result coverage is incomplete (stopped_reason="
                "max_new_states; raise "
                "fault_sweep.phase2_fault.state_search.max_new_states)"
            ),
            "kind": "stopped",
            "stopped_reason": "max_new_states",
        }
    ]


@pytest.mark.parametrize(
    ("rows", "kwargs", "incomplete"),
    [
        ([_control(), _point(0, "timeout", timeout=True), _point(1)], {}, True),
        (
            [_control(), _point(0, "infra_error", infrastructure_error=True), _point(1)],
            {},
            True,
        ),
        ([_control(), _point(0), _point(1)], {"expected_fault_points": 3}, True),
        ([_control(), _point(0), _point(1, fault_injected=False)], {}, True),
        (
            [_control(), _point(0), _point(1, "skipped", fault_injected=False)],
            {},
            True,
        ),
        ([_control()], {}, True),
        (
            [_control()] + _state_search_rows(1),
            {"expected_fault_points": 1, "planned_fault_types": ["rs"]},
            True,
        ),
        # None of the requested faults fired: an assertion failure, as before.
        (
            [
                _control(),
                _point(0, fault_injected=False),
                _point(1, fault_injected=False),
            ],
            {},
            False,
        ),
        ([_control(), _point(0, "no_boot"), _point(1)], {}, False),
        ([_control("no_boot"), _point(0), _point(1)], {}, False),
        (
            [_control(), _point(0), _point(1)],
            {"expect": ExpectConfig(should_find_issues=True)},
            False,
        ),
    ],
)
def test_incomplete_campaign_causes_select_the_infrastructure_exit_status(
    rows, kwargs, incomplete
) -> None:
    """The audit exits 3, not 1, on a cause that reports missing evidence."""
    from audit_bootloader import _verdict_reports_incomplete_campaign

    verdict, causes = _assemble(rows, **kwargs)
    assert verdict.startswith("FAIL")
    assert _verdict_reports_incomplete_campaign(causes) is incomplete


def test_complete_search_policy_cause_separates_findings_from_other_requirements() -> None:
    """Only a search that met every other requirement failed on its findings."""
    rows = [_control()] + _state_search_rows(100)
    rows[1]["boot_outcome"] = "no_boot"
    # No corpus accounting is recorded, which the policy also requires.
    verdict, causes = _assemble(
        rows,
        expected_fault_points=1,
        planned_fault_types=["rs"],
        require_complete_state_search=True,
    )
    assert [cause["id"] for cause in causes] == [
        "sweep_findings",
        "complete_state_search_policy",
    ]


def test_new_state_bound_stop_lists_the_cause_its_evidence_raises() -> None:
    """Only exploration is truncated by the bound, so the next source is not hidden."""
    bound = {
        "id": "coverage_incomplete",
        "reason": (
            "campaign result coverage is incomplete (stopped_reason="
            "max_new_states; raise "
            "fault_sweep.phase2_fault.state_search.max_new_states)"
        ),
        "kind": "stopped",
        "stopped_reason": "max_new_states",
    }
    stopped = {"expected_fault_points": 1, "planned_fault_types": ["rs"]}

    rows = [_control()] + _state_search_rows(1)
    rows[1]["boot_outcome"] = "no_boot"
    verdict, causes = _assemble(rows, **stopped)
    assert verdict == "FAIL \u2014 " + bound["reason"]
    assert causes == [
        bound,
        {"id": "sweep_findings", "reason": "found 1 issue points", "issue_points": 1},
    ]

    verdict, causes = _assemble(
        [_control()] + _state_search_rows(1),
        expect=ExpectConfig(should_find_issues=True),
        **stopped
    )
    assert verdict == "FAIL \u2014 " + bound["reason"]
    assert causes == [
        bound,
        {
            "id": "expected_findings_missing",
            "reason": "expected to find issues but found none",
        },
    ]

    verdict, causes = _assemble(
        [_control("no_boot")] + _state_search_rows(1), **stopped
    )
    assert verdict == "FAIL \u2014 " + bound["reason"]
    assert [cause["id"] for cause in causes] == ["coverage_incomplete", "control_checks"]


def test_policy_causes_are_listed_beside_the_cause_of_a_failing_sweep() -> None:
    """A policy that leaves a failing verdict's text alone is still a cause."""
    verdict, causes = _assemble(
        [_control(), _point(0, "no_boot"), _point(1)],
        fail_on_unclassified_findings=True,
        require_complete_state_search=True,
    )
    assert verdict == (
        "FAIL \u2014 found 1 issue points (1 boot mismatches, 0 semantic, 0 invariant)"
        " (complete state-search policy: recovery_state_search is missing)"
    )
    assert causes == [
        {"id": "sweep_findings", "reason": "found 1 issue points", "issue_points": 1},
        {
            "id": "unclassified_findings",
            "reason": "1 unclassified finding state(s)",
            "count": 1,
        },
        {
            "id": "complete_state_search_policy",
            "reason": "recovery_state_search is missing",
        },
    ]


def test_unclassified_policy_fails_a_verdict_that_expected_its_findings() -> None:
    verdict, causes = _assemble(
        [_control(), _point(0, "no_boot"), _point(1)],
        expect=ExpectConfig(should_find_issues=True),
        fail_on_unclassified_findings=True,
    )
    assert verdict == "FAIL \u2014 1 unclassified finding state(s)"
    assert causes == [
        {
            "id": "unclassified_findings",
            "reason": "1 unclassified finding state(s)",
            "count": 1,
        }
    ]


def test_failed_policy_is_not_displaced_by_an_incomplete_check() -> None:
    """Missing expected findings plus a failed policy is a FAIL an incomplete check annotates."""
    expect = ExpectConfig(should_find_issues=True)
    rows = [_control(), _point(0), _point(1)]
    geometry = {"status": "mismatch", "reason": "slot size differs"}

    assert _assemble(rows, expect, geometry_preflight=geometry)[0] == (
        "INCONCLUSIVE \u2014 geometry preflight mismatch: slot size differs"
    )
    verdict, causes = _assemble(
        rows, expect, geometry_preflight=geometry, require_complete_state_search=True
    )
    assert verdict == (
        "FAIL \u2014 expected to find issues but found none"
        " (complete state-search policy: recovery_state_search is missing)"
        "; geometry preflight mismatch: slot size differs"
    )
    assert [cause["id"] for cause in causes] == [
        "expected_findings_missing",
        "complete_state_search_policy",
        "geometry_preflight",
    ]


def test_every_emitted_cause_identifier_is_declared_in_the_report_schema() -> None:
    schema = report_schema.build_audit_report_schema()
    causes = schema["properties"]["summary"]["properties"]["verdict_causes"]
    assert causes["items"]["properties"]["id"]["enum"] == list(
        report_enums.VERDICT_CAUSES
    )
    source = (ROOT / "scripts" / "audit_report.py").read_text(encoding="utf-8")
    source += (ROOT / "scripts" / "audit_bootloader.py").read_text(encoding="utf-8")
    for identifier in report_enums.VERDICT_CAUSES:
        assert '"{}"'.format(identifier) in source, identifier
