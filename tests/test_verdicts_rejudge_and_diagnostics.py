# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for rejudge exit status/punctuation and diagnostic accuracy."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from action_helpers import require_bounded_state_search_report  # noqa: E402
from audit_report import (  # noqa: E402
    apply_complete_state_search_policy,
    apply_unclassified_finding_policy,
    compute_verdict,
    describe_hard_fault_signal,
    summarize_runtime_sweep,
)
from profile_loader import ExpectConfig  # noqa: E402
from renode_runner import describe_zero_op_calibration  # noqa: E402
from sweep import CleanControlFailedError, _validate_runtime_control_result  # noqa: E402
from tardigrade import cli  # noqa: E402
from test_report_rejudge import (  # noqa: E402
    _base_profile_dict,
    _build_saved_audit_report,
)


# ---------------------------------------------------------------------------
# Item 257: tardigrade report --rejudge exit code, stdout verdict, em-dash
# ---------------------------------------------------------------------------


def test_rejudge_cli_prints_verdict_and_exits_by_verdict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base_data = _base_profile_dict()
    profile_path = tmp_path / "p.yaml"
    profile_path.write_text(yaml.safe_dump(base_data, sort_keys=False), encoding="utf-8")
    original = _build_saved_audit_report(profile_path, fail_on_unclassified=True)
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(original), encoding="utf-8")

    # 1. Failing rejudge exits 1 and prints em-dash verdict line.
    fail_out = tmp_path / "rejudged_fail.json"
    rc_fail = cli.main([
        "report", "--rejudge",
        "--profile", str(profile_path),
        "--repo-root", str(ROOT),
        str(report_path),
        "--output", str(fail_out),
        "--fail-on-unclassified-findings",
    ])
    assert rc_fail == 1
    out_fail = capsys.readouterr().out.strip()
    assert out_fail.startswith("FAIL \u2014 1 unclassified finding state(s)")
    assert "FAIL --" not in out_fail
    assert json.loads(fail_out.read_text(encoding="utf-8"))["verdict"] == out_fail

    # 2. Passing rejudge (without --fail-on-unclassified-findings on exploratory profile) exits 0 and prints PASS.
    pass_out = tmp_path / "rejudged_pass.json"
    rc_pass = cli.main([
        "report", "--rejudge",
        "--profile", str(profile_path),
        "--repo-root", str(ROOT),
        str(report_path),
        "--output", str(pass_out),
    ])
    assert rc_pass == 0
    out_pass = capsys.readouterr().out.strip()
    assert out_pass.startswith("PASS")
    assert json.loads(pass_out.read_text(encoding="utf-8"))["verdict"] == out_pass


def test_policy_verdicts_use_em_dash() -> None:
    v1 = apply_unclassified_finding_policy("PASS", 3)
    assert v1 == "FAIL \u2014 3 unclassified finding state(s)"
    v2 = apply_complete_state_search_policy(
        "PASS",
        {"campaign_complete": False, "recovery_state_search": {"stopped_reason": "max_new_states"}},
    )
    assert v2.startswith("FAIL \u2014 complete state-search policy:")


# ---------------------------------------------------------------------------
# Item 255: Accurate warning/verdict diagnostics and aligned docs headings
# ---------------------------------------------------------------------------


def test_zero_op_calibration_warning_drops_stateless_and_lists_causes() -> None:
    msg = describe_zero_op_calibration(
        data={}, stop_reason="vtor_captured", expected_control_outcome="success"
    )
    assert "stateless" not in msg.lower()
    assert "flash_backend" in msg
    assert "bootloader.entry" in msg
    assert "update" in msg.lower()


def test_point_budget_timeout_verdict_names_point_budget_option() -> None:
    control = {
        "fault_at": -1,
        "fault_requested": -1,
        "fault_type": "control",
        "is_control": True,
        "fault_injected": False,
        "boot_outcome": "success",
        "signals": {},
    }
    budget_timeout = {
        "fault_at": 1,
        "fault_requested": 1,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "timeout",
        "timeout": True,
        "point_budget_exceeded": True,
        "signals": {"point_budget_exceeded": True},
    }
    summary = summarize_runtime_sweep(
        [control, budget_timeout],
        expected_fault_points=1,
        expected_control_points=1,
    )
    assert summary["timeout_points"] == 1
    assert summary["point_budget_timeout_points"] == 1
    verdict = compute_verdict(summary, ExpectConfig(should_find_issues=False))
    assert "--point-budget-s" in verdict
    assert "run_duration" not in verdict

    # Ordinary emulation-duration timeout still suggests run_duration.
    regular_timeout = {
        "fault_at": 1,
        "fault_requested": 1,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "timeout",
        "timeout": True,
        "signals": {},
    }
    reg_summary = summarize_runtime_sweep(
        [control, regular_timeout],
        expected_fault_points=1,
        expected_control_points=1,
    )
    assert reg_summary["point_budget_timeout_points"] == 0
    reg_verdict = compute_verdict(reg_summary, ExpectConfig(should_find_issues=False))
    assert "run_duration" in reg_verdict
    assert "--point-budget-s" not in reg_verdict


@pytest.mark.parametrize(
    "stopped_reason,expected_option",
    [
        ("max_new_states", "fault_sweep.phase2_fault.state_search.max_new_states"),
        ("max_wall_time_s", "fault_sweep.phase2_fault.state_search.max_wall_time_s"),
        ("max_cuts", "fault_sweep.phase2_fault.state_search.max_cuts"),
        ("coverage_plateau", "fault_sweep.phase2_fault.state_search.stop_after_no_new_coverage_states"),
    ],
)
def test_incomplete_state_search_verdict_names_stopped_reason_and_option(
    tmp_path: Path, stopped_reason: str, expected_option: str
) -> None:
    sweep_summary = {
        "requested_fault_points": 1,
        "returned_fault_points": 1,
        "injected_fault_points": 1,
        "total_fault_points": 1,
        "bricks": 0,
        "issue_points": 0,
        "campaign_complete": False,
        "campaign_integrity": {
            "complete": False,
            "requested": 1,
            "returned": 1,
            "injected": 1,
            "control_points": 1,
            "expected_control_points": 1,
        },
        "recovery_state_search": {
            "stopped_reason": stopped_reason,
            "complete": False,
            "planned_first_cut_states": 4,
            "first_cut_states_tested": 2,
            "states_explored": 2,
            "unique_states_explored": 2,
        },
    }
    verdict = compute_verdict(sweep_summary, ExpectConfig(should_find_issues=False))
    assert verdict.startswith("FAIL \u2014 campaign result coverage is incomplete")
    assert f"stopped_reason={stopped_reason}" in verdict
    assert expected_option in verdict

    # Verify action_helpers bounded state-search validator still accepts the updated verdict.
    if stopped_reason == "max_new_states":
        from test_action_helpers import _bounded_report

        bounded_payload = _bounded_report()
        bounded_payload["verdict"] = verdict
        report_file = tmp_path / "bounded.json"
        report_file.write_text(json.dumps(bounded_payload), encoding="utf-8")
        require_bounded_state_search_report(
            report_file,
            expected_max_new_states=192,
            evidence_policy="complete-first-cuts",
        )


def test_control_hard_fault_names_triggering_signal_in_error_and_verdict() -> None:
    control_row = {
        "fault_at": -1,
        "fault_requested": -1,
        "fault_type": "control",
        "is_control": True,
        "fault_injected": False,
        "boot_outcome": "hard_fault",
        "signals": {
            "recovery_execution": {
                "reset_vector_valid": False,
                "reset_vector_sp": "0xFFFFFFFF",
                "reset_vector_pc": "0xFFFFFFFF",
            }
        },
    }
    assert "recovery_execution.reset_vector_valid=False" in describe_hard_fault_signal(
        control_row["signals"]
    )

    dummy_profile = SimpleNamespace(
        expect=ExpectConfig(should_find_issues=False, control_outcome="success"),
        success_criteria=None,
    )
    with pytest.raises(CleanControlFailedError) as excinfo:
        _validate_runtime_control_result(dummy_profile, control_row)
    assert "recovery_execution.reset_vector_valid=False" in str(excinfo.value)

    summary = summarize_runtime_sweep(
        [
            control_row,
            {
                "fault_at": 1,
                "fault_requested": 1,
                "fault_type": "w",
                "fault_injected": True,
                "boot_outcome": "success",
                "signals": {},
            },
        ],
        expected_fault_points=1,
        expected_control_points=1,
    )
    assert "recovery_execution.reset_vector_valid=False" in summary["control"].get(
        "hard_fault_reason", ""
    )
    verdict = compute_verdict(summary, ExpectConfig(should_find_issues=False))
    assert "hard_fault" in verdict
    assert "recovery_execution.reset_vector_valid=False" in verdict


def test_getting_started_common_issues_quoted_strings_exist_in_code() -> None:
    doc = (ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
    match = re.search(r"^## Common issues\s*\n(.*)", doc, re.M | re.S)
    assert match is not None, "Common issues section missing from docs/getting-started.md"
    section = match.group(1)
    # Extract every double-quoted string from bold headings (**...**) in Common issues.
    headings = re.findall(r"^\*\*(.+?)\*\*$", section, re.M)
    assert len(headings) >= 4
    quoted_errors: list[str] = []
    for heading in headings:
        quoted_errors.extend(re.findall(r'"([^"]+)"', heading))
    assert quoted_errors, "Expected quoted error strings in Common issues headings"

    source_blob = "\n".join(
        p.read_text(encoding="utf-8", errors="ignore")
        for folder in (ROOT / "scripts", ROOT / "tardigrade")
        for p in folder.rglob("*.py")
    )
    for phrase in quoted_errors:
        assert phrase in source_blob, (
            f"Quoted Common issues heading phrase {phrase!r} not found in scripts/ or tardigrade/"
        )
