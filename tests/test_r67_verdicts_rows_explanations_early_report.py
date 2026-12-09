#!/usr/bin/env python3
"""Acceptance tests for Round 67 items 303, 305, 306, and 307."""

from __future__ import annotations

import ast
import json
import os
import re
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_report  # noqa: E402
import fault_classification  # noqa: E402
import renode_runner  # noqa: E402
import report_enums  # noqa: E402
import result_checks  # noqa: E402
import verdicts  # noqa: E402
from profile_loader import ExpectConfig  # noqa: E402
from report_security_status import attach_security_aggregate, build_security_aggregate  # noqa: E402


# ---------------------------------------------------------------------------
# Item 303: single verdict separator, verdict_status, security_aggregate parity
# ---------------------------------------------------------------------------


def test_item303_no_double_hyphen_verdict_literals_in_codebase() -> None:
    pat = re.compile(r"^(PASS|FAIL|INCONCLUSIVE|ERROR)\s+--\s+")
    offenders = []
    for base in (ROOT / "scripts", ROOT / "tardigrade"):
        for path in sorted(base.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if pat.match(node.value):
                        offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}: {node.value!r}")
    assert offenders == [], "Found legacy ' -- ' verdict literals:\n" + "\n".join(offenders)


@pytest.mark.parametrize(
    "verdict_text,sweep_summary,expected_status",
    [
        ("PASS \u2014 all 4 fault points recovered", {}, "pass"),
        ("FAIL \u2014 found 1 issue point", {}, "fail"),
        ("FAIL \u2014 campaign incomplete: 2 infrastructure error(s)", {"infrastructure_error_points": 2}, "error"),
        ("INCONCLUSIVE \u2014 state search stopped on coverage_plateau", {}, "error"),
        ("ERROR \u2014 Clean control failed: expected 'success', observed 'hard_fault'", {}, "error"),
    ],
)
def test_item303_verdict_status_mapping(
    verdict_text: str,
    sweep_summary: Dict[str, Any],
    expected_status: str,
) -> None:
    fields = verdicts.verdict_summary_fields(verdict_text, sweep_summary=sweep_summary)
    assert fields["verdict_status"] == expected_status
    assert fields["verdict_status"] in report_enums.VERDICT_STATUSES
    prefix = verdict_text.split(report_enums.VERDICT_SEPARATOR, 1)[0]
    assert prefix in report_enums.VERDICT_PREFIXES


def test_item303_allow_control_only_issues_verdict_and_security_aggregate_agree() -> None:
    sweep_summary = {
        "requested_fault_points": 0,
        "returned_fault_points": 0,
        "injected_fault_points": 0,
        "total_fault_points": 0,
        "bricks": 0,
        "issue_points": 0,
        "brick_rate": 0.0,
        "campaign_complete": True,
        "campaign_intentionally_control_only": True,
        "campaign_integrity": {
            "complete": True,
            "requested": 0,
            "returned": 0,
            "injected": 0,
            "control_points": 1,
            "expected_control_points": 1,
        },
        "control": {
            "boot_outcome": "success",
            "effective_outcome": "success",
            "issue_count": 0,
            "control_semantic_assertions_passed": True,
        },
    }
    expect_cfg = ExpectConfig(
        should_find_issues=True,
        control_outcome="success",
        allow_control_only_issues=True,
    )
    verdict = audit_report.compute_verdict(sweep_summary, expect_cfg)
    assert verdict.startswith("PASS \u2014 ")

    report = {
        "verdict": verdict,
        "expect": {
            "should_find_issues": True,
            "mode": "regression",
            "control_outcome": "success",
            "allow_control_only_issues": True,
        },
        "summary": {
            "runtime_sweep": sweep_summary,
            "ownership_layout": {"status": "assessed", "complete": True},
        },
    }
    agg = build_security_aggregate(report)
    assert agg["status"] in report_enums.SECURITY_AGGREGATE_STATUSES
    assert "profile expected findings but the report accounted for none" not in agg["inconclusive_reasons"]
    assert agg["status"] == "CLEAN"


# ---------------------------------------------------------------------------
# Item 305: pre-first-record runner failure writes JSON, JUnit, SARIF, HTML
# ---------------------------------------------------------------------------


def test_item305_runner_failure_before_first_record_writes_all_reports(tmp_path: Path) -> None:
    stub_runner = tmp_path / "fail_runner.sh"
    stub_runner.write_text("#!/bin/sh\necho 'simulated runner crash' >&2\nexit 3\n", encoding="utf-8")
    stub_runner.chmod(stub_runner.stat().st_mode | stat.S_IXUSR)

    out_json = tmp_path / "audit.json"
    out_junit = tmp_path / "audit.xml"
    out_sarif = tmp_path / "audit.sarif"
    out_html = tmp_path / "audit.html"

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "audit_bootloader.py"),
            "--profile",
            str(ROOT / "profiles" / "naive_copy_small_image.yaml"),
            "--repo-root",
            str(ROOT),
            "--quick",
            "--renode-test",
            str(stub_runner),
            "--results-dir",
            str(tmp_path / "results"),
            "--output",
            str(out_json),
            "--junit",
            str(out_junit),
            "--sarif",
            str(out_sarif),
            "--html",
            str(out_html),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 3
    assert out_json.is_file(), f"expected error JSON report; stderr:\n{proc.stderr}"
    assert out_junit.is_file(), "expected JUnit XML sidecar"
    assert out_sarif.is_file(), "expected SARIF sidecar"
    assert out_html.is_file(), "expected HTML sidecar"

    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["verdict"].startswith("ERROR \u2014 ")
    assert data["summary"]["verdict_status"] == "error"
    assert isinstance(data["error"], dict)
    assert "simulated runner crash" in data["error"]["message"] or "renode-test failed" in data["error"]["message"]
    assert data["error"]["exit_status"] == 3

    # JUnit contains one error case carrying the runner error text.
    junit_root = ET.fromstring(out_junit.read_text(encoding="utf-8"))
    suite = junit_root.find("testsuite")
    assert suite is not None
    assert suite.get("errors") == "1"
    err_el = suite.find(".//error")
    assert err_el is not None
    assert "renode-test failed" in (err_el.text or "") or "simulated runner crash" in (err_el.text or "")

    # SARIF marks executionSuccessful=False and includes the runner error message.
    sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
    inv = sarif["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False
    notif_texts = [n["message"]["text"] for n in inv.get("toolExecutionNotifications", [])]
    assert any("renode-test failed" in t or "simulated runner crash" in t for t in notif_texts)

    # HTML sidecar is rendered.
    assert "<html" in out_html.read_text(encoding="utf-8").lower()


# ---------------------------------------------------------------------------
# Item 306: canonical row-field enums, AST scan, and runner-error rows
# ---------------------------------------------------------------------------


def test_item306_runner_error_and_deadline_rows_carry_fault_class_type_and_operation_kind() -> None:
    # Default write sweep (fault_types_list=None) still gets fault_type='w' and operation_kind='program'.
    err_rows = renode_runner._synthetic_failed_batch_results(
        [1, 2],
        None,
        "runner crashed",
        timeout=False,
        error_kind="runner_error",
    )
    for row in err_rows:
        result_checks._finalize_result_status(row)
        assert row["boot_outcome"] == "infra_error"
        assert row["fault_class"] == "infrastructure_error"
        assert row["fault_type"] == "w"
        assert row["operation_kind"] == "program"
        assert row["status"] == "infrastructure_failure"
        assert row["failure_category"] == "infra_error"
        assert row["error_kind"] in report_enums.ROW_ERROR_KINDS

    # Erase fault type preserves 'e' and operation_kind='erase'; timeout sets fault_class='incomplete'.
    timeout_rows = renode_runner._synthetic_failed_batch_results(
        [3],
        ["e"],
        "wall timeout",
        timeout=True,
        error_kind="wall_timeout",
    )
    row = timeout_rows[0]
    result_checks._finalize_result_status(row)
    assert row["boot_outcome"] == "timeout"
    assert row["fault_class"] == "incomplete"
    assert row["fault_type"] == "e"
    assert row["operation_kind"] == "erase"
    assert row["status"] == "infrastructure_failure"
    assert row["failure_category"] == "initial_timeout"


def test_item306_classify_failure_class_covers_every_boot_outcome() -> None:
    valid_classes = set(report_enums.FAULT_CLASSES)
    for outcome in report_enums.BOOT_OUTCOMES:
        row: Dict[str, Any] = {
            "boot_outcome": outcome,
            "signals": {},
        }
        if outcome == "timeout":
            row["timeout"] = True
            row["fault_class"] = "incomplete"
        elif outcome == "infra_error":
            row["infrastructure_error"] = True
            row["fault_class"] = "infrastructure_error"
        elif outcome == "skipped":
            row["fault_class"] = "skipped"
        cls = fault_classification.classify_failure_class(row)
        assert cls in valid_classes, f"outcome {outcome!r} produced unknown fault_class {cls!r}"


def test_item306_ast_scan_row_enum_literals_belong_to_canonical_sets() -> None:
    allowed_map = {
        "boot_outcome": set(report_enums.BOOT_OUTCOMES) | set(report_enums.INTERNAL_BOOT_OUTCOMES),
        "effective_outcome": set(report_enums.EFFECTIVE_OUTCOMES),
        "fault_class": set(report_enums.FAULT_CLASSES) | set(report_enums.INTERNAL_FAULT_CLASSES),
        "operation_kind": set(report_enums.OPERATION_KINDS),
        "error_kind": set(report_enums.ROW_ERROR_KINDS),
    }
    offenders = []
    for path in sorted((ROOT / "scripts").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if (
                        isinstance(k, ast.Constant)
                        and k.value in allowed_map
                        and isinstance(v, ast.Constant)
                        and isinstance(v.value, str)
                        and v.value
                        and v.value not in allowed_map[k.value]
                    ):
                        offenders.append(f"{path.name}:{node.lineno} {k.value}={v.value!r}")
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if (
                        isinstance(t, ast.Subscript)
                        and isinstance(t.slice, ast.Constant)
                        and t.slice.value in allowed_map
                        and isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, str)
                        and node.value.value
                        and node.value.value not in allowed_map[t.slice.value]
                    ):
                        offenders.append(f"{path.name}:{node.lineno} {t.slice.value}={node.value.value!r}")
            elif isinstance(node, ast.keyword):
                if (
                    node.arg == "error_kind"
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                    and node.value.value
                    and node.value.value not in allowed_map["error_kind"]
                ):
                    offenders.append(f"{path.name}:{node.lineno} error_kind={node.value.value!r}")
    assert offenders == [], "Unregistered row enum literals:\n" + "\n".join(offenders)


# ---------------------------------------------------------------------------
# Item 307: docs/failure-explanations.md documents all statuses and fields
# ---------------------------------------------------------------------------


def test_item307_failure_explanations_doc_lists_all_statuses_and_fields() -> None:
    doc = (ROOT / "docs" / "failure-explanations.md").read_text(encoding="utf-8")
    for status in report_enums.STATE_COMPARISON_STATUSES:
        assert f"`{status}`" in doc, f"missing state_comparison.status {status!r} in docs/failure-explanations.md"
    for ev in report_enums.EXECUTION_EVIDENCE_VALUES:
        assert f"`\"{ev}\"`" in doc or f"`{ev}`" in doc, f"missing execution_evidence {ev!r}"
    for key in (
        "boot_slot",
        "execution_evidence",
        "last_observed",
        "last_function",
        "stop_reason",
        "matched_image",
        "copy_completed",
        "vector_valid",
        "completed_writes",
        "total_ranges",
        "total_differing_bytes",
        "truncated",
        "uncorrectable_only_in_failing",
        "uncorrectable_only_in_passing",
        "persistent_values",
        "passing_sibling",
        "probe_ranges_error",
        "`pc`",
        "`driver`",
        "`resolution`",
        "`region`",
        "`length`",
        "`hex_truncated`",
    ):
        assert key in doc, f"missing documented key {key} in docs/failure-explanations.md"
