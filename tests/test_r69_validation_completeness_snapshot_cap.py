# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 69 items 423, 424, 425, 426, and 427."""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from audit_report import (
    complete_state_search_policy_reason,
    compute_verdict,
    summarize_runtime_sweep,
)
from fault_classification import (
    result_has_issues,
    result_is_brick,
    result_is_invalidated_finding,
    result_issue_reasons,
)
from finding_validator import _validate_instruction_skip
from profile_loader import ExpectConfig
from recovery_search import RecoveryStateExplorer
from report_security_status import build_security_aggregate
from verdicts import verdict_summary_fields


# ---------------------------------------------------------------------------
# Item 423: Validation replay infra error/timeout must not dismiss finding;
#           candidate findings mark security_aggregate INCONCLUSIVE
# ---------------------------------------------------------------------------


def _iskip_row() -> dict:
    return {
        "is_control": False,
        "fault_at": 0,
        "fault_requested": 0,
        "fault_type": "i:0x8000",
        "fault_injected": True,
        "boot_outcome": "wrong_image",
        "boot_slot": "exec",
    }


def test_item423_replay_exception_keeps_finding_reportable() -> None:
    row = _iskip_row()

    def _boom(_addr: int, _ft: str) -> dict:
        raise RuntimeError("emulator exited with status 137")

    validation = _validate_instruction_skip(
        row,
        expected_outcome="success",
        rerun_point=_boom,
        annotate_checks=lambda _rows: None,
    )
    row["finding_validation"] = validation

    assert validation["stage"] != "dismissed"
    assert validation["stage"] == "validated"
    assert validation["disposition"] == "replay_infrastructure_error"
    assert "replay_infrastructure_error" in validation["reasons"]
    assert validation["glitch_models"]["nop"] == "infra_error"
    assert validation["glitch_models"]["branch_invert"] == "infra_error"
    assert result_is_invalidated_finding(row) is False
    assert result_has_issues(row, "success") is True

    summary = summarize_runtime_sweep(
        [
            {"is_control": True, "fault_injected": False, "boot_outcome": "success", "boot_slot": "exec"},
            row,
        ],
        expected_fault_points=1,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    assert summary["issue_points"] == 1
    assert compute_verdict(summary, ExpectConfig(should_find_issues=False)).startswith("FAIL")


def test_item423_replay_timeout_and_mixed_infra_error_keep_finding_reportable() -> None:
    # Timeout replay row must not become no_bypass -> dismissed.
    row_timeout = _iskip_row()
    validation_timeout = _validate_instruction_skip(
        row_timeout,
        expected_outcome="success",
        rerun_point=lambda _addr, _ft: {
            "fault_injected": True,
            "boot_outcome": "timeout",
            "timeout": True,
        },
        annotate_checks=lambda _rows: None,
    )
    row_timeout["finding_validation"] = validation_timeout
    assert validation_timeout["stage"] == "validated"
    assert validation_timeout["disposition"] == "replay_infrastructure_error"
    assert "replay_timeout" in validation_timeout["reasons"]
    assert validation_timeout["glitch_models"]["nop"] == "timeout"
    assert result_has_issues(row_timeout, "success") is True

    # One model infra_error and the other no_bypass must also not dismiss.
    row_mixed = _iskip_row()

    def _mixed_rerun(_addr: int, ft: str) -> dict:
        if ft.endswith(":nop"):
            raise RuntimeError("worker killed")
        return {"fault_injected": True, "boot_outcome": "success", "boot_slot": "exec"}

    validation_mixed = _validate_instruction_skip(
        row_mixed,
        expected_outcome="success",
        rerun_point=_mixed_rerun,
        annotate_checks=lambda _rows: None,
    )
    assert validation_mixed["stage"] == "validated"
    assert validation_mixed["disposition"] == "replay_infrastructure_error"
    assert validation_mixed["glitch_models"]["nop"] == "infra_error"
    assert validation_mixed["glitch_models"]["branch_invert"] == "no_bypass"

    # Both models cleanly no_bypass remains dismissed (unchanged).
    row_clean = _iskip_row()
    validation_clean = _validate_instruction_skip(
        row_clean,
        expected_outcome="success",
        rerun_point=lambda _addr, _ft: {
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
        },
        annotate_checks=lambda _rows: None,
    )
    assert validation_clean["stage"] == "dismissed"
    assert validation_clean["disposition"] == "defense_in_depth"


def test_item423_candidate_finding_marks_security_aggregate_inconclusive() -> None:
    candidate_row = {
        "is_control": False,
        "fault_at": 0,
        "fault_requested": 0,
        "fault_type": "i:unresolvable",
        "fault_injected": True,
        "boot_outcome": "wrong_image",
        "boot_slot": "exec",
        "finding_validation": {
            "stage": "candidate",
            "disposition": "needs_mechanism_confirmation",
            "glitch_realism": "plausible",
        },
    }
    summary = summarize_runtime_sweep(
        [
            {"is_control": True, "fault_injected": False, "boot_outcome": "success", "boot_slot": "exec"},
            candidate_row,
        ],
        expected_fault_points=1,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    assert summary["candidate_findings"] == 1
    assert summary["issue_points"] == 0
    agg = build_security_aggregate(
        {
            "verdict": "PASS",
            "expect": {"should_find_issues": False, "control_outcome": "success"},
            "summary": {
                "runtime_sweep": summary,
                "ownership_layout": {"status": "assessed", "complete": True},
            },
        }
    )
    assert agg["status"] == "INCONCLUSIVE"
    assert any("candidate finding" in r for r in agg["inconclusive_reasons"])


# ---------------------------------------------------------------------------
# Item 424: Omitted first_cuts defaults to quick, documented and gated
# ---------------------------------------------------------------------------


def test_item424_profile_reference_matches_loader_default_quick() -> None:
    from profile_loader import RecoveryStateSearchConfig

    assert RecoveryStateSearchConfig().first_cut_mode == "quick"
    writing_profiles = (ROOT / "docs" / "writing-profiles.md").read_text(encoding="utf-8")
    assert "| `first_cuts` | mapping | `{mode: quick}`" in writing_profiles
    assert "| `mode` | string | `quick` |" in writing_profiles


def test_item424_complete_state_search_policy_refuses_quick_first_cuts() -> None:
    summary = {
        "campaign_integrity": {"complete": True},
        "unclassified_findings": 0,
        "recovery_state_search": {
            "complete": True,
            "stopped_reason": "complete",
            "first_cut_mode": "quick",
            "first_cut_states_computed": 3,
            "first_cuts_selected": 3,
            "states_computed": 5,
            "states_booted": 5,
            "states_reused": 0,
            "first_cuts_out_of_range": 0,
            "first_cut_programs_out_of_range": 0,
            "first_cut_erases_out_of_range": 0,
            "cross_checks_run": 1,
            "cross_checks_passed": 1,
            "corpus": {
                "configured": False,
                "entries_available": 0,
                "entries_replayed": 0,
                "entries_not_found": 0,
                "entries_deferred": 0,
                "replay_boots": 0,
                "replay_boots_counted_in_states_booted": True,
            },
        },
    }
    err = complete_state_search_policy_reason(summary, allow_empty_corpus=True)
    assert err is not None
    assert "first_cut_mode" in err and "quick" in err

    all_summary = copy.deepcopy(summary)
    all_summary["recovery_state_search"]["first_cut_mode"] = "all"
    assert complete_state_search_policy_reason(all_summary, allow_empty_corpus=True) is None
