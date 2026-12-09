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
