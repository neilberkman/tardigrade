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

import audit_bootloader  # noqa: E402
import audit_report  # noqa: E402
import fault_classification  # noqa: E402
import profile_loader  # noqa: E402
import trigger_discovery  # noqa: E402
import verdicts  # noqa: E402


# ---------------------------------------------------------------------------
# Item 434: Finding-bearing FAIL takes precedence over auxiliary INCONCLUSIVE
# ---------------------------------------------------------------------------


def _fake_expect_profile(should_find_issues: bool = False):
    return SimpleNamespace(
        expect=profile_loader.ExpectConfig(
            should_find_issues=should_find_issues,
            control_outcome="success",
        )
    )


def test_item434_finding_bearing_fail_preserved_across_all_auxiliary_inconclusive_sources() -> None:
    """Item 434: base FAIL with findings keeps FAIL and appends each auxiliary INCONCLUSIVE reason."""
    base_fail = "FAIL \u2014 found 40 issue points (40 bricks, 100.0% brick rate)"
    profile = _fake_expect_profile(should_find_issues=False)

    # 1. Geometry preflight mismatch
    v_geom = audit_bootloader._aggregate_auxiliary_verdict(
        base_fail,
        profile,
        state_fuzz_results=None,
        state_fuzz_summary=None,
        fuzz_crash_results=None,
        fuzz_crash_summary=None,
        geometry_preflight={"status": "mismatch", "reason": "slot size differs"},
    )
    assert v_geom.startswith("FAIL \u2014 found 40 issue points")
    assert "geometry preflight mismatch: slot size differs" in v_geom
    assert verdicts.verdict_summary_fields(v_geom)["verdict_status"] == "fail"

    # 2. State-fuzz infrastructure error / timeout
    v_sf = audit_bootloader._aggregate_auxiliary_verdict(
        base_fail,
        profile,
        state_fuzz_results=[{"boot_outcome": "infra_error", "infrastructure_error": True}],
        state_fuzz_summary={"iterations_requested": 4, "iterations_completed": 4, "infrastructure_errors": 1, "findings": 0},
        fuzz_crash_results=None,
        fuzz_crash_summary=None,
        geometry_preflight=None,
    )
    assert v_sf.startswith("FAIL \u2014 found 40 issue points")
    assert "state-fuzz campaign incomplete" in v_sf
    assert verdicts.verdict_summary_fields(v_sf)["verdict_status"] == "fail"

    # 3. Fuzz-crash incomplete
    v_fc = audit_bootloader._aggregate_auxiliary_verdict(
        base_fail,
        profile,
        state_fuzz_results=None,
        state_fuzz_summary=None,
        fuzz_crash_results=[],
        fuzz_crash_summary={"generated_profiles": 2, "results": 1, "security_findings": 0},
        geometry_preflight=None,
    )
    assert v_fc.startswith("FAIL \u2014 found 40 issue points")
    assert "fuzz-crash completed 1/2 regressions" in v_fc
    assert verdicts.verdict_summary_fields(v_fc)["verdict_status"] == "fail"

    # 4. Terminal-error incomplete helper
    v_term = audit_bootloader._apply_auxiliary_inconclusive(
        base_fail,
        "terminal-error campaign infrastructure failure",
        "terminal-error campaign incomplete",
    )
    assert v_term.startswith("FAIL \u2014 found 40 issue points")
    assert "terminal-error campaign incomplete" in v_term
    assert verdicts.verdict_summary_fields(v_term)["verdict_status"] == "fail"

    # 5. Authorization-review incomplete helper
    v_auth = audit_bootloader._apply_auxiliary_inconclusive(
        base_fail,
        "authorization review evidence incomplete",
    )
    assert v_auth.startswith("FAIL \u2014 found 40 issue points")
    assert "authorization review evidence incomplete" in v_auth
    assert verdicts.verdict_summary_fields(v_auth)["verdict_status"] == "fail"


def test_item434_pass_still_downgrades_to_inconclusive_on_auxiliary_incompleteness() -> None:
    """Item 434: base PASS still becomes INCONCLUSIVE for each auxiliary incompleteness source."""
    profile = _fake_expect_profile(should_find_issues=False)
    v_geom = audit_bootloader._aggregate_auxiliary_verdict(
        "PASS",
        profile,
        state_fuzz_results=None,
        state_fuzz_summary=None,
        fuzz_crash_results=None,
        fuzz_crash_summary=None,
        geometry_preflight={"status": "mismatch", "reason": "slot size differs"},
    )
    assert v_geom.startswith("INCONCLUSIVE \u2014 geometry preflight mismatch")
    assert verdicts.verdict_summary_fields(v_geom)["verdict_status"] == "error"

    v_term = audit_bootloader._apply_auxiliary_inconclusive(
        "PASS",
        "terminal-error campaign infrastructure failure",
        "terminal-error campaign incomplete",
    )
    assert v_term == "INCONCLUSIVE \u2014 terminal-error campaign infrastructure failure"

    v_auth = audit_bootloader._apply_auxiliary_inconclusive(
        "PASS",
        "authorization review evidence incomplete",
    )
    assert v_auth == "INCONCLUSIVE \u2014 authorization review evidence incomplete"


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
