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
    assemble_audit_verdict,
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


# ---------------------------------------------------------------------------
# Item 425: At least one live cross-check on small gen-2 searches + gate check
# ---------------------------------------------------------------------------


def test_item425_small_search_below_cross_check_every_runs_first_live_check() -> None:
    from recovery_state import PersistentState

    initial = PersistentState.from_bytes(b"\xff" * 16, name="nvm", base_address=0)
    cal_ops = [
        {"kind": "write", "write_index": 1, "offset": 0, "width": 4, "intended_hex": "01020304", "pre_hex": "ffffffff"},
        {"kind": "write", "write_index": 2, "offset": 4, "width": 4, "intended_hex": "05060708", "pre_hex": "ffffffff"},
    ]
    checked_chains: list = []

    def boot_state(state, chain, generation):
        ops = []
        if generation == 1:
            ops = [
                {"kind": "write", "write_index": 1, "offset": 8, "width": 4, "intended_hex": "aabbccdd", "pre_hex": "ffffffff"},
                {"kind": "write", "write_index": 2, "offset": 12, "width": 4, "intended_hex": "11223344", "pre_hex": "ffffffff"},
            ]
        return {"boot_outcome": "success", "fault_injected": True}, ops

    def cross_check(_state, chain, _generation, _op):
        checked_chains.append(chain)
        return {"matched": True}

    explorer = RecoveryStateExplorer(
        initial_state=initial,
        calibration_operations=cal_ops,
        first_cuts=[("write", 0), ("write", 1)],
        boot_state=boot_state,
        clock=lambda: 0.0,
        max_cuts=2,
        max_new_states=20,
        max_wall_time_s=60.0,
        address_ranges=[{"start": 0, "end": 15}],
        cross_check_every=100,
        cross_check=cross_check,
    )
    explorer.run()

    assert explorer.summary["states_booted"] < 100
    assert explorer.summary["deeper_cut_states_booted"] >= 1
    assert explorer.summary["cross_checks_run"] >= 1
    assert explorer.summary["cross_checks_passed"] == explorer.summary["cross_checks_run"]
    assert len(checked_chains) == explorer.summary["cross_checks_run"]


def test_item425_complete_search_gate_rejects_zero_cross_checks_and_disabled_interval() -> None:
    base = {
        "campaign_integrity": {"complete": True},
        "unclassified_findings": 0,
        "recovery_state_search": {
            "complete": True,
            "stopped_reason": "complete",
            "first_cut_mode": "all",
            "first_cut_states_computed": 2,
            "first_cuts_selected": 2,
            "states_computed": 5,
            "states_booted": 5,
            "deeper_cut_states_booted": 3,
            "states_reused": 0,
            "first_cuts_out_of_range": 0,
            "first_cut_programs_out_of_range": 0,
            "first_cut_erases_out_of_range": 0,
            "cross_checks_run": 0,
            "cross_checks_passed": 0,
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
    err_zero = complete_state_search_policy_reason(base, allow_empty_corpus=True)
    assert err_zero is not None
    assert "cross_checks_run must be at least 1" in err_zero

    # Passing determinism_preflight satisfies the live-verification gate.
    with_preflight = copy.deepcopy(base)
    with_preflight["recovery_state_search"]["determinism_preflight"] = [{"matched": True}]
    assert complete_state_search_policy_reason(with_preflight, allow_empty_corpus=True) is None

    # cross_check_every: 0 with no preflight fails even on single-cut searches.
    disabled = copy.deepcopy(base)
    disabled["recovery_state_search"]["states_computed"] = 2
    disabled["recovery_state_search"]["states_booted"] = 2
    disabled["recovery_state_search"]["deeper_cut_states_booted"] = 0
    disabled["recovery_state_search"]["cross_check_every"] = 0
    err_disabled = complete_state_search_policy_reason(disabled, allow_empty_corpus=True)
    assert err_disabled is not None
    assert "cross_checks_run must be at least 1" in err_disabled


# ---------------------------------------------------------------------------
# Item 426: Snapshot-start mismatch fails closed on verdict and complete gate
# ---------------------------------------------------------------------------


def test_item426_snapshot_start_eleventh_boot_mismatch_fails_verdict_and_gate() -> None:
    from recovery_state import PersistentState
    from snapshot_boot_start import SnapshotBootManager

    mgr = SnapshotBootManager(enabled=True, verify_every=10)
    mgr.active = True
    state_ok = PersistentState.from_bytes(b"\x01\x02\x03\x04", name="nvm", base_address=0)
    state_bad = PersistentState.from_bytes(b"\xff\xff\xff\xff", name="nvm", base_address=0)
    # Boot 1 verified and passed; boots 2-10 unverified; boot 11 mismatches.
    for ordinal in range(1, 12):
        mgr.note_snapshot_boot()
        if mgr.should_verify_boot(ordinal):
            if ordinal == 1:
                res = mgr.verify_against_cold_boot(
                    snapshot_result={"boot_outcome": "success", "boot_slot": "exec", "recovery_writes": 1},
                    snapshot_operations=[],
                    snapshot_final_state=state_ok,
                    cold_result={"boot_outcome": "success", "boot_slot": "exec", "recovery_writes": 1},
                    cold_operations=[],
                    cold_final_state=state_ok,
                )
                assert res["matched"] is True
            else:
                res = mgr.verify_against_cold_boot(
                    snapshot_result={"boot_outcome": "success", "boot_slot": "exec", "recovery_writes": 1},
                    snapshot_operations=[],
                    snapshot_final_state=state_ok,
                    cold_result={"boot_outcome": "no_boot", "boot_slot": "exec", "recovery_writes": 0},
                    cold_operations=[],
                    cold_final_state=state_bad,
                )
                assert res["matched"] is False

    snap_summary = mgr.summary()
    assert snap_summary["verifications_failed"] == 1
    assert snap_summary["fallback_to_cold"] is True

    sweep_summary = {
        "total_fault_points": 11,
        "bricks": 0,
        "issue_points": 0,
        "campaign_complete": True,
        "campaign_integrity": {
            "complete": True,
            "requested": 11,
            "returned": 11,
            "injected": 11,
            "control_points": 1,
            "expected_control_points": 1,
        },
        "unclassified_findings": 0,
        "recovery_state_search": {
            "complete": True,
            "stopped_reason": "complete",
            "first_cut_mode": "all",
            "first_cut_states_computed": 4,
            "first_cuts_selected": 4,
            "states_computed": 11,
            "states_booted": 11,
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
            "snapshot_start": snap_summary,
        },
    }

    verdict = compute_verdict(sweep_summary, ExpectConfig(should_find_issues=False))
    assert not verdict.startswith("PASS")
    assert verdict.startswith("INCONCLUSIVE")
    assert "snapshot_start.verifications_failed" in verdict
    assembled, causes = assemble_audit_verdict(
        sweep_summary, ExpectConfig(should_find_issues=False)
    )
    assert assembled == verdict
    assert [cause["id"] for cause in causes] == ["snapshot_verification"]
    assert "INCONCLUSIVE \u2014 " + causes[0]["reason"] == verdict

    gate_err = complete_state_search_policy_reason(sweep_summary, allow_empty_corpus=True)
    assert gate_err is not None
    assert "snapshot_start.verifications_failed" in gate_err

    agg = build_security_aggregate(
        {
            "verdict": verdict,
            "expect": {"should_find_issues": False, "control_outcome": "success"},
            "summary": {
                "runtime_sweep": sweep_summary,
                "ownership_layout": {"status": "assessed", "complete": True},
            },
        }
    )
    assert agg["status"] == "INCONCLUSIVE"
    assert any("snapshot_start.verifications_failed" in r for r in agg["inconclusive_reasons"])


# ---------------------------------------------------------------------------
# Item 427: max_writes_cap truncation recorded in summary, warnings, verdict
# ---------------------------------------------------------------------------


def test_item427_writes_cap_truncation_recorded_in_verdict_and_has_warnings() -> None:
    base_summary = {
        "total_fault_points": 3,
        "bricks": 0,
        "issue_points": 0,
        "timeout_points": 0,
        "resilient_rollbacks": 0,
    }
    # Under the cap (no writes_cap recorded): unchanged.
    v_clean = compute_verdict(base_summary, ExpectConfig(should_find_issues=False))
    assert v_clean == "PASS"
    assert verdict_summary_fields(v_clean, sweep_summary=base_summary)["has_warnings"] is False

    # Truncated by max_writes_cap: records writes_cap, has_warnings=True, verdict suffix.
    capped_summary = dict(base_summary)
    capped_summary["writes_cap"] = {"calibrated": 28672, "cap": 1000}
    v_capped = compute_verdict(capped_summary, ExpectConfig(should_find_issues=False))
    assert v_capped == "PASS (WARNING: writes 1000..28671 not cut: max_writes_cap)"
    fields = verdict_summary_fields(v_capped, sweep_summary=capped_summary)
    assert fields["verdict_status"] == "pass"
    assert fields["has_warnings"] is True
    # Even if verdict text had no WARNING substring, sweep_summary.writes_cap still sets has_warnings.
    assert verdict_summary_fields("PASS", sweep_summary=capped_summary)["has_warnings"] is True
