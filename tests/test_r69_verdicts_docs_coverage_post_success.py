# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 69 items 434-441."""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import audit_report  # noqa: E402
import fault_classification  # noqa: E402
import finding_validator  # noqa: E402
import profile_loader  # noqa: E402
import trigger_discovery  # noqa: E402
import verdicts  # noqa: E402


# ---------------------------------------------------------------------------
# Item 434: Finding-bearing FAIL takes precedence over auxiliary INCONCLUSIVE
# ---------------------------------------------------------------------------


def _assembled_verdict(*, bricks: int = 0, **inputs):
    """Assemble a verdict as the audit does, from a real sweep summary."""
    rows = [
        {
            "is_control": True,
            "fault_at": 0,
            "fault_type": "none",
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
        }
    ]
    for index in range(bricks + 2):
        outcome = "no_boot" if index < bricks else "success"
        rows.append(
            {
                "is_control": False,
                "fault_at": index + 1,
                "fault_type": "w",
                "fault_injected": True,
                "boot_outcome": outcome,
                "boot_slot": "exec" if outcome == "success" else None,
            }
        )
    summary = audit_report.summarize_runtime_sweep(
        rows,
        total_writes=len(rows) - 1,
        expected_fault_points=len(rows) - 1,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    return audit_report.assemble_audit_verdict(
        summary,
        profile_loader.ExpectConfig(
            should_find_issues=False, control_outcome="success"
        ),
        ownership_plan=audit_report.ownership_plan_for_report(None),
        **inputs,
    )


_INCOMPLETE_AUXILIARY_SOURCES = (
    (
        {"geometry_preflight": {"status": "mismatch", "reason": "slot size differs"}},
        "geometry preflight mismatch: slot size differs",
        "geometry preflight mismatch: slot size differs",
        "geometry_preflight",
    ),
    (
        {
            "state_fuzz_results": [
                {"boot_outcome": "infra_error", "infrastructure_error": True}
            ],
            "state_fuzz_summary": {
                "iterations_requested": 4,
                "iterations_completed": 4,
                "infrastructure_errors": 1,
                "findings": 0,
            },
        },
        "state-fuzz produced infrastructure errors",
        "state-fuzz campaign incomplete",
        "auxiliary_infrastructure",
    ),
    (
        {
            "fuzz_crash_results": [],
            "fuzz_crash_summary": {
                "generated_profiles": 2,
                "results": 1,
                "security_findings": 0,
            },
        },
        "fuzz-crash completed 1/2 regressions",
        "fuzz-crash completed 1/2 regressions",
        "auxiliary_infrastructure",
    ),
    (
        {
            "terminal_error_summary": {
                "candidates": 1,
                "unresolved_candidates": [],
                "infrastructure_errors": [
                    {"campaign": None, "kind": "control_not_terminal"}
                ],
                "results": [],
                "findings": [],
            }
        },
        "terminal-error campaign infrastructure failure",
        "terminal-error campaign incomplete",
        "terminal_error_infrastructure",
    ),
    (
        {"authorization_review_analysis": {"verdict": "INCONCLUSIVE", "findings": []}},
        "authorization review evidence incomplete",
        "authorization review evidence incomplete",
        "authorization_review_incomplete",
    ),
)


def test_item434_finding_bearing_fail_preserved_across_all_auxiliary_inconclusive_sources() -> None:
    """Item 434: base FAIL with findings keeps FAIL and appends each auxiliary INCONCLUSIVE reason."""
    base_fail = (
        "FAIL \u2014 found 40 issue points (40 boot mismatches, 0 semantic, 0 invariant)"
    )
    assert _assembled_verdict(bricks=40)[0] == base_fail
    for inputs, _reason, fail_note, cause_id in _INCOMPLETE_AUXILIARY_SOURCES:
        verdict, causes = _assembled_verdict(bricks=40, **inputs)
        assert verdict == "{}; {}".format(base_fail, fail_note)
        assert verdicts.verdict_summary_fields(verdict)["verdict_status"] == "fail"
        assert [cause["id"] for cause in causes] == ["sweep_findings", cause_id]


def test_finding_bearing_fail_exits_as_incomplete_when_an_auxiliary_campaign_lost_results() -> None:
    """The exit status is 3 for the sources whose note reads "campaign incomplete"."""
    from audit_bootloader import _verdict_reports_incomplete_campaign

    exits_as_incomplete = {
        cause_id: _verdict_reports_incomplete_campaign(
            _assembled_verdict(bricks=40, **inputs)[1]
        )
        for inputs, _reason, _fail_note, cause_id in _INCOMPLETE_AUXILIARY_SOURCES
        if cause_id != "auxiliary_infrastructure"
    }
    assert exits_as_incomplete == {
        "geometry_preflight": False,
        "terminal_error_infrastructure": True,
        "authorization_review_incomplete": False,
    }
    by_campaign = {
        causes[-1]["campaign"]: (
            causes[-1].get("kind"),
            _verdict_reports_incomplete_campaign(causes),
        )
        for causes in (
            _assembled_verdict(bricks=40, **inputs)[1]
            for inputs, _reason, _fail_note, cause_id in _INCOMPLETE_AUXILIARY_SOURCES
            if cause_id == "auxiliary_infrastructure"
        )
    }
    assert by_campaign == {
        "state_fuzz": ("infrastructure_errors", True),
        "fuzz_crash": (None, False),
    }


def test_item434_pass_still_downgrades_to_inconclusive_on_auxiliary_incompleteness() -> None:
    """Item 434: base PASS still becomes INCONCLUSIVE for each auxiliary incompleteness source."""
    assert _assembled_verdict()[0] == "PASS \u2014 whole-device layout not assessed"
    for inputs, reason, _fail_note, cause_id in _INCOMPLETE_AUXILIARY_SOURCES:
        verdict, causes = _assembled_verdict(**inputs)
        assert verdict == "INCONCLUSIVE \u2014 {}".format(reason)
        assert verdicts.verdict_summary_fields(verdict)["verdict_status"] == "error"
        assert [cause["id"] for cause in causes] == [cause_id]


# ---------------------------------------------------------------------------
# Items 435, 436, 439, 440: Concept docs aligned with runtime verdict & gates
# ---------------------------------------------------------------------------


def test_item435_timeout_docs_match_campaign_incomplete_verdict() -> None:
    """Item 435: docs/how-it-works.md matches the FAIL campaign-incomplete verdict on timeout."""
    control = {
        "is_control": True,
        "fault_at": 0,
        "fault_type": "none",
        "fault_injected": False,
        "boot_outcome": "success",
        "fault_class": "clean",
    }
    timed_out = {
        "fault_at": 1,
        "fault_type": "p",
        "fault_injected": True,
        "boot_outcome": "timeout",
        "timeout": True,
        "fault_class": "timeout",
    }
    summary = audit_report.summarize_runtime_sweep([control, timed_out], expected_fault_points=1)
    verdict = audit_report.compute_verdict(
        summary,
        profile_loader.ExpectConfig(should_find_issues=False, control_outcome="success"),
    )
    assert verdict.startswith("FAIL \u2014 campaign incomplete: 1 fault point(s) timed out")
    assert summary["bricks"] == 0
    assert summary["issue_points"] == 0

    how_it_works = (ROOT / "docs" / "how-it-works.md").read_text(encoding="utf-8")
    assert "Timeouts\nare not failures" not in how_it_works
    assert "not counted as a failure" not in how_it_works
    assert "FAIL \u2014 campaign incomplete: N fault point(s) timed out" in how_it_works


def test_item436_control_outcome_is_expected_outcome_for_fault_points_and_documented() -> None:
    """Item 436: under control_outcome='wrong_image', a 'success' fault point has reason 'boot_outcome'."""
    success_row = {
        "fault_at": 1,
        "fault_type": "p",
        "fault_injected": True,
        "boot_outcome": "success",
        "fault_class": "clean",
    }
    wrong_row = {
        "fault_at": 2,
        "fault_type": "p",
        "fault_injected": True,
        "boot_outcome": "wrong_image",
        "fault_class": "wrong_image",
    }
    assert "boot_outcome" in fault_classification.result_issue_reasons(
        success_row, expected_outcome="wrong_image"
    )
    assert "boot_outcome" not in fault_classification.result_issue_reasons(
        wrong_row, expected_outcome="wrong_image"
    )

    writing = (ROOT / "docs" / "writing-profiles.md").read_text(encoding="utf-8")
    assert "every faulted point is compared against" in writing


def test_item439_named_metadata_only_documented_across_concept_docs() -> None:
    """Item 439: docs explain explicitly declared metadata_fault_regions (named_metadata_only)."""
    how_it_works = (ROOT / "docs" / "how-it-works.md").read_text(encoding="utf-8")
    writing = (ROOT / "docs" / "writing-profiles.md").read_text(encoding="utf-8")
    assert "named_metadata_only" in how_it_works
    assert "named_metadata_only" in writing
    assert "metadata_only" in how_it_works


def test_item440_omitted_update_trigger_does_not_enable_discovery_and_docs_match() -> None:
    """Item 440: omitted update_trigger never enables discovery, and docs reflect auto-only rule."""
    omitted_profile = SimpleNamespace(
        auto_update_trigger=False,
        pre_boot_state=None,
        update_trigger=None,
        update_sequence=None,
        memory=SimpleNamespace(slots={"exec": object(), "staging": object()}),
        images={"staging": "staging.bin"},
        fault_sweep=SimpleNamespace(evaluation_mode="execute"),
    )
    auto_profile = SimpleNamespace(
        auto_update_trigger=True,
        pre_boot_state=None,
        update_trigger=None,
        update_sequence=None,
        memory=SimpleNamespace(slots={"exec": object(), "staging": object()}),
        images={"staging": "staging.bin"},
        fault_sweep=SimpleNamespace(evaluation_mode="execute"),
    )
    assert trigger_discovery.should_auto_discover_trigger(omitted_profile, "execute") is False
    assert trigger_discovery.should_auto_discover_trigger(auto_profile, "execute") is True
    assert trigger_discovery.should_auto_discover_trigger(auto_profile, "state") is False

    how_it_works = (ROOT / "docs" / "how-it-works.md").read_text(encoding="utf-8")
    writing = (ROOT / "docs" / "writing-profiles.md").read_text(encoding="utf-8")
    assert "either omit `update_trigger` or set `update_trigger: auto`" not in how_it_works
    assert "omit `update_trigger` or set it to `auto`" not in writing
    assert "treats `update_trigger: auto` and a missing `update_trigger` the same way" not in writing
    assert "an omitted `update_trigger` does not enable discovery" in how_it_works
    assert "an omitted `update_trigger` does not enable discovery" in writing


# ---------------------------------------------------------------------------
# Items 437 & 438: Legacy known_findings OR semantics & unclassified state count
# ---------------------------------------------------------------------------


def test_item437_legacy_lists_any_overlap_documented_and_verified() -> None:
    """Item 437: legacy finding_codes/failed_checks/failed_memory_checks form one OR test."""
    row = {
        "point_id": "w[1]",
        "state_identity": "state-1",
        "effective_failed_checks": [{"name": "header_ok"}],
    }
    classes = [
        {
            "name": "legacy_combo",
            "finding_codes": ["RECORD_LOSS"],
            "failed_checks": ["header_ok"],
        }
    ]
    summary = audit_report.summarize_known_findings([row], [row], classes)
    assert summary["counts"] == {"legacy_combo": 1}
    assert summary["unclassified"] == 0

    # exact matchers enforce independent AND requirements.
    exact_classes = [
        {
            "name": "exact_combo",
            "exactly_finding_codes": ["RECORD_LOSS"],
            "exactly_failed_checks": ["header_ok"],
        }
    ]
    exact_summary = audit_report.summarize_known_findings([row], [row], exact_classes)
    assert exact_summary["counts"] == {"exact_combo": 0}
    assert exact_summary["unclassified"] == 1

    writing = (ROOT / "docs" / "writing-profiles.md").read_text(encoding="utf-8")
    assert "form one any-overlap test" in writing


def test_item438_unclassified_counts_distinct_states_and_excludes_dismissed_candidates() -> None:
    """Item 438: without known_findings, two rows of one state count as 1; dismissed rows are excluded."""
    control = {
        "is_control": True,
        "fault_at": 0,
        "fault_type": "none",
        "fault_injected": False,
        "boot_outcome": "success",
        "fault_class": "clean",
    }
    row_a = {
        "fault_at": 1,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": "no_boot",
        "fault_class": "unrecoverable",
        "state_identity": "shared-state-deadbeef",
    }
    row_b = {
        "fault_at": 2,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": "no_boot",
        "fault_class": "unrecoverable",
        "state_identity": "shared-state-deadbeef",
    }
    sweep = audit_report.summarize_runtime_sweep([control, row_a, row_b])
    assert sweep["issue_points"] == 2
    assert sweep["unclassified_findings"] == 1

    # A row the finding validator dismissed still carries its invariant
    # violation, and does not trigger finding_without_failure.
    dismissed_row = {
        "point_id": "i[1]",
        "fault_at": 1,
        "fault_type": "i:0x8000",
        "fault_injected": True,
        "boot_outcome": "hard_fault",
        "boot_slot": None,
        "state_identity": "dismissed-state",
        "invariant_violations": [{"name": "inv1", "finding_code": "INV_FAIL"}],
    }

    def _no_rerun(*_args, **_kwargs):
        raise AssertionError("a denial-of-service skip is dismissed without a rerun")

    finding_validator._apply_validation(
        dismissed_row,
        finding_validator._validate_instruction_skip(
            dismissed_row,
            expected_outcome="success",
            rerun_point=_no_rerun,
            annotate_checks=_no_rerun,
        ),
    )
    assert dismissed_row["finding_stage"] == "dismissed"
    assert "validation" not in dismissed_row
    assert not fault_classification.result_has_issues(dismissed_row, "success")
    known_with_dismissed = audit_report.summarize_known_findings(
        [dismissed_row], [], [{"name": "catchall", "finding_codes": ["INV_FAIL"]}]
    )
    assert known_with_dismissed["unclassified"] == 0
    assert known_with_dismissed["unclassified_states"] == []

    # Semantic-observation-only row IS classified as a failure (item 420) and matched by a class.
    obs_row = {
        "point_id": "w[5]",
        "fault_at": 5,
        "fault_type": "p",
        "fault_injected": True,
        "boot_outcome": "success",
        "fault_class": "clean",
        "state_identity": "obs-state",
        "semantic_observation_failures": [{"path": "phase.missing", "reason": "missing"}],
    }
    assert fault_classification.result_has_issues(obs_row, expected_outcome="success")
    known_obs = audit_report.summarize_known_findings(
        [obs_row],
        [obs_row],
        [{"name": "obs_class", "failed_checks": ["phase.missing"]}],
    )
    assert known_obs["counts"] == {"obs_class": 1}
    assert known_obs["unclassified"] == 0

    # All five unclassified_states reasons are documented.
    writing = (ROOT / "docs" / "writing-profiles.md").read_text(encoding="utf-8")
    for reason in (
        "no_matching_class",
        "multiple_matching_classes",
        "ambiguous_point_state",
        "finding_without_failure",
        "finding_without_result_row",
    ):
        assert f"`{reason}`" in writing


# ---------------------------------------------------------------------------
# Item 441: allow_fault_after_success suppresses active-handler CFSR/HFSR
# ---------------------------------------------------------------------------


def test_item441_allow_fault_after_success_suppresses_nonzero_cfsr_hfsr() -> None:
    """Item 441: checks held + allow_fault_after_success + active fault + nonzero CFSR/HFSR => success."""
    from tests.test_deliberate_fault_after_success import CHECKS, _build_harness

    def step(state, _machine, cpu, mem, fire_fault):
        hook = state["hooks"].get(0x10100020)
        if hook is not None:
            hook(cpu, 0x10100020)
        state["pc"] = 0x10100060
        mem[0x20000200] = 1
        mem[0x20000204] = 5
        state["instructions"] = 500
        state["virtual_time"].seconds = 0.005
        fire_fault(3, set_cfsr=0x00020000, set_hfsr=0x40000000)
        state["pc"] = 0x10100080
        state["virtual_time"].seconds = 0.020

    ns, state, _m, cpu = _build_harness(
        step_fn=step,
        memory_specs=CHECKS,
        mem_values={0x20000200: 0, 0x20000204: 0},
        initial_vtor=0x10100000,
        allow_fault_after_success=True,
        cpu_model="cortex-m4",
    )
    p2_status = ns["run_until_done"](cpu, time_slice="0.02", max_iters=4)
    outcome, _cls, sigs = ns["evaluate_boot_outcome"](
        state["vtor"], state["pc"], fault_injected=False, p2_status=p2_status
    )
    assert outcome == "success"
    rec = sigs["recovery_execution"]
    assert rec["post_success_fault_suppressed"] is True
    assert rec["hardfault_observed"] is False
    assert rec["cfsr"] == "0x00020000"
    assert rec["hfsr"] == "0x40000000"
