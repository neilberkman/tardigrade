#!/usr/bin/env python3
"""Acceptance tests for Round 67 items 301, 313, and 314."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_report  # noqa: E402
import check_report_formats  # noqa: E402
import profile_loader  # noqa: E402
from profile_loader import ExpectConfig  # noqa: E402
from report_junit import junit_report  # noqa: E402
from report_points import ReportRun  # noqa: E402
from report_sarif import sarif_report  # noqa: E402
from tardigrade import cli as tardigrade_cli  # noqa: E402


# ---------------------------------------------------------------------------
# Item 301: JUnit XSD compliance and pinned offline schema validation
# ---------------------------------------------------------------------------


def _sample_report(
    *,
    name: str,
    verdict: str,
    rows: List[Dict[str, Any]],
    summary_extra: Dict[str, Any] | None = None,
    security_aggregate: Dict[str, Any] | None = None,
    error: str | None = None,
) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "profile": name,
        "profile_path": "profiles/naive_copy_small_image.yaml",
        "verdict": verdict,
        "expect": {"control_outcome": "success", "should_find_issues": False},
        "runtime_sweep_results": rows,
        "summary": {
            "runtime_sweep": {
                "wall_time_s": 1.25,
                **(summary_extra or {}),
            }
        },
    }
    if security_aggregate is not None:
        data["security_aggregate"] = security_aggregate
    if error is not None:
        data["error"] = error
    return data


def test_item301_junit_and_sarif_validate_against_pinned_schemas_offline(tmp_path: Path) -> None:
    scenarios = [
        (
            "passing_quick",
            _sample_report(
                name="passing_quick",
                verdict="PASS — clean",
                rows=[
                    {"is_control": True, "boot_outcome": "success", "signals": {"total_ms": 100}},
                    {
                        "fault_at": 1,
                        "fault_type": "w",
                        "operation_kind": "program",
                        "fault_injected": True,
                        "boot_outcome": "success",
                        "signals": {"total_ms": 120},
                    },
                ],
            ),
        ),
        (
            "failing_quick",
            _sample_report(
                name="failing_quick",
                verdict="FAIL — 1 brick",
                rows=[
                    {"is_control": True, "boot_outcome": "success", "signals": {"total_ms": 90}},
                    {
                        "fault_at": 2,
                        "fault_type": "w",
                        "operation_kind": "program",
                        "fault_injected": True,
                        "boot_outcome": "hard_fault",
                        "signals": {"total_ms": 150},
                    },
                ],
            ),
        ),
        (
            "execute_state_search",
            _sample_report(
                name="execute_state_search",
                verdict="FAIL — state search finding",
                rows=[
                    {"is_control": True, "boot_outcome": "success", "signals": {"total_ms": 80}},
                    {
                        "fault_at": 3,
                        "fault_type": "rs",
                        "operation_kind": "program",
                        "fault_injected": True,
                        "boot_outcome": "no_boot",
                        "recovery_state_search": {
                            "state_identity": "abc123",
                            "generation": 2,
                            "chain": {
                                "cuts": [
                                    {"operation": "write", "operation_index": 1, "fault_type": "w"},
                                    {"operation": "erase", "operation_index": 3, "fault_type": "e"},
                                ]
                            },
                        },
                        "signals": {"total_ms": 210},
                    },
                ],
            ),
        ),
        (
            "tracked_word_backend",
            _sample_report(
                name="tracked_word_backend",
                verdict="FAIL — tracked word evidence",
                rows=[
                    {"is_control": True, "boot_outcome": "success", "signals": {"total_ms": 110}},
                    {
                        "fault_at": 0,
                        "fault_type": "e",
                        "operation_kind": "erase",
                        "fault_injected": True,
                        "boot_outcome": "hard_fault",
                        "mram_fault_evidence": {
                            "contract_version": 1,
                            "operation_kind": "erase",
                            "erase_index": 0,
                            "erase_size": 1024,
                            "exact": True,
                            "erase_trace_count": 1,
                        },
                        "fault_snapshot": {
                            "sha256": "11" * 32,
                            "size": 4096,
                        },
                        "marginal_operations": {
                            "events": [
                                {
                                    "operation_kind": "program",
                                    "operation_index": 0,
                                    "address": "0x08000000",
                                }
                            ]
                        },
                        "signals": {"total_ms": 180},
                    },
                ],
            ),
        ),
        (
            "runner_errors",
            _sample_report(
                name="runner_errors",
                verdict="FAIL — campaign incomplete: 1 infrastructure error(s)",
                rows=[
                    {"is_control": True, "boot_outcome": "success", "signals": {"total_ms": 75}},
                    {
                        "fault_at": 4,
                        "fault_type": "w",
                        "operation_kind": "program",
                        "fault_injected": False,
                        "boot_outcome": "error",
                        "error_kind": "runner_crash",
                        "error": "Renode exited with code 139",
                        "signals": {"total_ms": 50},
                    },
                ],
                summary_extra={"infrastructure_error_points": 1},
            ),
        ),
    ]

    for scenario_name, payload in scenarios:
        run = ReportRun(payload, scenario_name, ROOT / payload["profile_path"])
        xml_text = junit_report([run])
        sarif_obj = sarif_report([run], ROOT)

        # Ensure no non-XSD custom attributes appear on <testcase>.
        root = ET.fromstring(xml_text)
        allowed_tc_attrs = {"name", "time", "classname", "group"}
        for tc in root.findall(".//testcase"):
            assert set(tc.attrib).issubset(allowed_tc_attrs), (
                f"{scenario_name}: illegal attributes on <testcase>: {set(tc.attrib) - allowed_tc_attrs}"
            )

        xml_path = tmp_path / f"{scenario_name}.xml"
        sarif_path = tmp_path / f"{scenario_name}.sarif"
        xml_path.write_text(xml_text, encoding="utf-8")
        sarif_path.write_text(json.dumps(sarif_obj, indent=2), encoding="utf-8")

        # Validate both via Python API (xmllint/lxml + stdlib XSD + fastjsonschema/jsonschema).
        check_report_formats.validate_junit_xml(xml_path)
        check_report_formats._validate_junit_against_xsd_stdlib(xml_text)
        check_report_formats.validate_sarif_json(sarif_obj)

        # Validate via CLI script offline.
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "check_report_formats.py"),
                "--junit",
                str(xml_path),
                "--sarif",
                str(sarif_path),
            ],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, f"{scenario_name}: {proc.stderr}\n{proc.stdout}"

    # Verify saved report rendered through `tardigrade report --junit --sarif` also validates.
    saved_json = tmp_path / "saved.json"
    saved_xml = tmp_path / "saved.xml"
    saved_sarif = tmp_path / "saved.sarif"
    saved_json.write_text(json.dumps(scenarios[3][1]), encoding="utf-8")
    rc = tardigrade_cli.main(
        [
            "report",
            "--input",
            str(saved_json),
            "--junit",
            str(saved_xml),
            "--sarif",
            str(saved_sarif),
        ]
    )
    assert rc == 0
    check_report_formats.validate_junit_xml(saved_xml)
    check_report_formats.validate_sarif_json(json.loads(saved_sarif.read_text(encoding="utf-8")))

    # Negative check: non-XSD attribute `fault_at` on <testcase> MUST be rejected.
    bad_xml = (
        '<testsuites><testsuite name="bad" tests="1" failures="0" errors="0" skipped="0">'
        '<testcase classname="bad.single_cut" name="w[0]" fault_at="0" />'
        "</testsuite></testsuites>"
    )
    with pytest.raises(Exception):
        check_report_formats.validate_junit_xml(bad_xml)
    with pytest.raises(ValueError, match="fault_at"):
        check_report_formats._validate_junit_against_xsd_stdlib(bad_xml)

    # Pinned schemas are packaged in tardigrade.runtime.
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    pkg_data = pyproject["tool"]["setuptools"]["package-data"]["tardigrade.runtime"]
    assert "schemas/*.xsd" in pkg_data
    assert "schemas/*.json" in pkg_data
    assert check_report_formats.JUNIT_XSD_PATH.is_file()
    assert check_report_formats.SARIF_SCHEMA_PATH.is_file()


# ---------------------------------------------------------------------------
# Item 313: SARIF executionSuccessful vs non-fatal coverage diagnostics
# ---------------------------------------------------------------------------


def test_item313_sarif_execution_successful_on_passing_audit_with_coverage_notes() -> None:
    ownership_reason = "summary.ownership_layout whole-device ownership was not assessed"
    geom_reason = "summary.geometry_preflight status is unavailable"
    payload = _sample_report(
        name="passing_quick",
        verdict="PASS — 0 issues",
        rows=[
            {"is_control": True, "boot_outcome": "success", "signals": {"total_ms": 100}},
            {
                "fault_at": 1,
                "fault_type": "w",
                "operation_kind": "program",
                "fault_injected": True,
                "boot_outcome": "success",
                "signals": {"total_ms": 100},
            },
        ],
        security_aggregate={
            "status": "INCONCLUSIVE",
            "inconclusive_reasons": [ownership_reason, geom_reason],
        },
    )
    sarif = sarif_report([ReportRun(payload, "passing_quick", ROOT / payload["profile_path"])], ROOT)
    check_report_formats.validate_sarif_json(sarif)

    run0 = sarif["runs"][0]
    inv = run0["invocations"][0]
    assert inv["executionSuccessful"] is True
    notifications = inv["toolExecutionNotifications"]
    assert [n["message"]["text"] for n in notifications] == [ownership_reason, geom_reason]
    assert all(n["level"] == "note" for n in notifications)
    assert run0["properties"]["inconclusive_reasons"] == [ownership_reason, geom_reason]


def test_item313_sarif_execution_unsuccessful_on_runner_error_or_missing_results() -> None:
    err_payload = _sample_report(
        name="runner_fail",
        verdict="FAIL — campaign incomplete: 1 infrastructure error(s)",
        rows=[
            {"is_control": True, "boot_outcome": "success"},
            {
                "fault_at": 1,
                "fault_type": "w",
                "fault_injected": False,
                "boot_outcome": "error",
                "error_kind": "runner_crash",
                "error": "Renode crashed",
            },
        ],
        summary_extra={"infrastructure_error_points": 1},
    )
    sarif_err = sarif_report([ReportRun(err_payload, "runner_fail", ROOT / err_payload["profile_path"])], ROOT)
    check_report_formats.validate_sarif_json(sarif_err)
    inv_err = sarif_err["runs"][0]["invocations"][0]
    assert inv_err["executionSuccessful"] is False
    assert any(n.get("level") == "error" for n in inv_err["toolExecutionNotifications"])

    missing_payload = _sample_report(
        name="missing_points",
        verdict="FAIL — campaign incomplete: 2 missing result(s)",
        rows=[{"is_control": True, "boot_outcome": "success"}],
        summary_extra={"missing_result_points": 2},
    )
    sarif_missing = sarif_report(
        [ReportRun(missing_payload, "missing_points", ROOT / missing_payload["profile_path"])],
        ROOT,
    )
    check_report_formats.validate_sarif_json(sarif_missing)
    assert sarif_missing["runs"][0]["invocations"][0]["executionSuccessful"] is False

    control_abort_payload = {
        "profile": "ctrl_abort",
        "profile_path": "profiles/naive_copy_small_image.yaml",
        "verdict": "ERROR — Clean control failed: expected outcome 'success', observed 'hard_fault'.",
        "runtime_sweep_results": [],
    }
    sarif_abort = sarif_report(
        [ReportRun(control_abort_payload, "ctrl_abort", ROOT / control_abort_payload["profile_path"])],
        ROOT,
    )
    check_report_formats.validate_sarif_json(sarif_abort)
    assert sarif_abort["runs"][0]["invocations"][0]["executionSuccessful"] is False


# ---------------------------------------------------------------------------
# Item 314: coverage-incomplete verdict names only real profile fields
# ---------------------------------------------------------------------------


def _write_profile_with_state_search_option(tmp_path: Path, key: str, value: Any) -> Path:
    base_profile = ROOT / "examples" / "phase2_mram_parity" / "profile_state_search_coverage.yaml"
    data = {
        "base_profile": str(base_profile),
        "name": f"check_{key}",
        "fault_sweep": {
            "phase2_fault": {
                "state_search": {
                    key: value,
                },
            },
        },
    }
    path = tmp_path / f"profile_{key}.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def test_item314_every_verdict_stopped_reason_option_loads_strictly(tmp_path: Path) -> None:
    all_search_stopped_reasons = [
        "max_new_states",
        "max_wall_time_s",
        "coverage_plateau",
        "determinism_preflight",
        "recovery_state_cross_check_mismatch",
        "recovery_state_read_set_mismatch",
    ]
    prefix = "fault_sweep.phase2_fault.state_search."
    sample_values = {
        "max_new_states": 50,
        "max_wall_time_s": 120,
        "max_boots_without_new_coverage": 5,
    }

    for reason in all_search_stopped_reasons:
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
                "stopped_reason": reason,
                "complete": False,
            },
        }
        verdict = audit_report.compute_verdict(sweep_summary, ExpectConfig(should_find_issues=False))
        assert f"stopped_reason={reason}" in verdict
        assert "stop_after_no_new_coverage_states" not in verdict
        assert "max_total_boots" not in verdict

        m = re.search(r"raise ([^\s)]+)", verdict)
        if reason in audit_report.STATE_SEARCH_STOPPED_REASON_OPTIONS:
            assert m is not None, f"expected raise hint for {reason}: {verdict}"
            named_option = m.group(1)
            assert named_option.startswith(prefix)
            field_name = named_option[len(prefix):]
            prof_path = _write_profile_with_state_search_option(
                tmp_path, field_name, sample_values.get(field_name, 2)
            )
            # Strict load must accept the exact option named by the verdict.
            loaded = profile_loader.load_profile(prof_path, repo_root=ROOT, allow_unknown_keys=False)
            assert getattr(loaded.fault_sweep.phase2_fault.state_search, field_name) == sample_values.get(
                field_name, 2
            )
        else:
            assert m is None, f"non-budget stopped_reason {reason!r} should not name a profile limit: {verdict}"

    # Explicit regression check for coverage_plateau.
    plateau_summary = {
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
            "stopped_reason": "coverage_plateau",
            "complete": False,
        },
    }
    plateau_verdict = audit_report.compute_verdict(plateau_summary, ExpectConfig(should_find_issues=False))
    assert "fault_sweep.phase2_fault.state_search.max_boots_without_new_coverage" in plateau_verdict
