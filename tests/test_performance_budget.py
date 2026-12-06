# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import json
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import performance_budget as performance_budget_module  # noqa: E402
from performance_budget import (  # noqa: E402
    PerformanceError,
    analyze_audit_report,
    check_budget,
    record_command,
)


def sample_report():
    return {
        "profile": "perf_fixture",
        "verdict": "PASS",
        "calibration": {
            "performed": True,
            "writes": 4,
            "erases": 0,
            "wall_time_breakdown": {
                "run_for_s": 2.0,
                "outside_run_for_s": 0.5,
                "run_for_calls": 10,
            },
        },
        "summary": {
            "runtime_sweep": {
                "point_counts": {
                    "totals": {
                        "requested": 11,
                        "run": 5,
                        "evaluated": 5,
                        "reused": 6,
                        "missing": 0,
                    },
                    "first_cut_states": {
                        "available": True,
                        "strategy": "exhaustive",
                        "cap": None,
                        "candidate_cuts": 2,
                        "distinct_states": 2,
                        "planned_states": 2,
                        "tested_states": 2,
                        "duplicate_cuts": 0,
                        "capped_states": 0,
                        "program": {
                            "candidate_cuts": 2,
                            "distinct_states": 2,
                            "planned_states": 2,
                            "tested_states": 2,
                            "duplicate_cuts": 0,
                            "capped_states": 0,
                        },
                        "erase": {
                            "candidate_cuts": 0,
                            "distinct_states": 0,
                            "planned_states": 0,
                            "tested_states": 0,
                            "duplicate_cuts": 0,
                            "capped_states": 0,
                        },
                    },
                },
                "recovery_state_search": {
                    "complete": True,
                    "stopped_reason": "complete",
                    "states_booted": 2,
                    "states_computed": 10,
                    "states_reused": 6,
                    "first_cuts_selected": 2,
                    "recovery_operations_considered": 8,
                },
            }
        },
        "runtime_sweep_results": [
            {
                "fault_type": "rs",
                "fault_at": 0,
                "signals": {
                    "phase2_wall_time_breakdown": {
                        "run_for_s": 3.0,
                        "outside_run_for_s": 1.0,
                        "run_for_calls": 4,
                    }
                },
                "recovery_state_search_summary": {"states_booted": 2},
            },
            {
                "fault_type": "control",
                "fault_at": -1,
                "is_control": True,
                "boot_cycles": [{"cycle": 0}, {"cycle": 1}],
            },
        ],
    }


def test_analyze_audit_report_counts_points_boots_and_run_for():
    result = analyze_audit_report(sample_report())

    assert result["points"] == {
        "total": 2,
        "fault": 1,
        "control": 1,
        "infrastructure_error": 0,
        "timeout": 0,
        "skipped": 0,
    }
    assert result["boots"]["state_search"] == 2
    assert result["boots"]["outcome"] == 4
    assert result["boots"]["total_observed"] == 5
    assert result["point_counts"] == {
        "requested": 11,
        "run": 5,
        "evaluated": 5,
        "reused": 6,
        "missing": 0,
    }
    assert result["first_cut_states"]["candidate_cuts"] == 2
    assert result["first_cut_states"]["program"]["tested_states"] == 2
    assert result["first_cut_states"]["erase"]["tested_states"] == 0
    assert result["state_search"] == {
        "complete": True,
        "stopped_reason": "complete",
        "states_computed": 10,
        "states_reused": 6,
        "first_cuts_selected": 2,
        "recovery_operations_considered": 8,
    }
    assert result["calibration"] == {"writes": 4, "erases": 0}
    assert result["run_for"] == {
        "records": 2,
        "calls": 14,
        "run_for_s_sum": 5.0,
        "outside_run_for_s_sum": 1.5,
        "measured_phase_s_sum": 6.5,
        "run_for_fraction": 0.769231,
    }


def test_check_budget_supports_exact_coverage_and_headroom_limits():
    measurement = {
        "schema_version": 1,
        "audit": {"points": {"fault": 8}, "boots": {"total_observed": 10}},
        "process": {"wall_time_s": 12.5, "peak_tree_rss_bytes": 1024},
    }
    budget = {
        "schema_version": 1,
        "equals": {"audit.points.fault": 8},
        "min": {"audit.boots.total_observed": 10},
        "max": {"process.wall_time_s": 20, "process.peak_tree_rss_bytes": 2048},
    }

    assert check_budget(measurement, budget) == {
        "passed": True,
        "checked": 4,
        "violations": [],
    }


def test_check_budget_reports_missing_and_exceeded_metrics():
    result = check_budget(
        {"schema_version": 1, "process": {"wall_time_s": 21.0}},
        {
            "schema_version": 1,
            "equals": {"audit.points.fault": 8},
            "max": {"process.wall_time_s": 20},
        },
    )

    assert result["passed"] is False
    assert {item["metric"] for item in result["violations"]} == {
        "audit.points.fault",
        "process.wall_time_s",
    }


def test_check_budget_treats_null_metric_as_missing():
    result = check_budget(
        {
            "schema_version": 1,
            "audit": {"state_search": {"states_computed": None}},
        },
        {
            "schema_version": 1,
            "min": {"audit.state_search.states_computed": 1},
        },
    )

    assert result["passed"] is False
    assert result["violations"][0]["reason"] == "missing metric"


def test_check_budget_equals_distinguishes_bool_from_int():
    result = check_budget(
        {
            "schema_version": 1,
            "audit": {
                "flag": True,
                "count": 0,
            },
        },
        {
            "schema_version": 1,
            "equals": {
                "audit.flag": 1,
                "audit.count": False,
            },
        },
    )

    assert result["passed"] is False
    assert {v["metric"] for v in result["violations"]} == {"audit.flag", "audit.count"}


def test_analyze_rejects_boot_time_breakdown_missing_measured_boot_wall():
    report = sample_report()
    report["runtime_sweep_results"][0]["boot_time_breakdown"] = {
        "components": {"cut_boot_s": 1.0},
    }
    with pytest.raises(PerformanceError, match="measured_boot_wall_s must be present"):
        analyze_audit_report(report)


def test_check_budget_rejects_unknown_contract_keys():
    with pytest.raises(PerformanceError, match="unknown keys"):
        check_budget(
            {"schema_version": 1},
            {"schema_version": 1, "percentile": {}},
        )


def test_check_budget_rejects_unknown_measurement_schema():
    with pytest.raises(PerformanceError, match="measurement schema_version"):
        check_budget(
            {"schema_version": 999},
            {"schema_version": 1},
        )


@pytest.mark.parametrize(
    "rows",
    [None, {}, ["not an object"]],
)
def test_analyze_rejects_missing_or_malformed_result_rows(rows):
    report = sample_report()
    if rows is None:
        del report["runtime_sweep_results"]
    else:
        report["runtime_sweep_results"] = rows

    with pytest.raises(PerformanceError, match="runtime_sweep_results"):
        analyze_audit_report(report)


def test_timeout_is_not_double_counted_as_infrastructure():
    report = sample_report()
    report["runtime_sweep_results"].append({
        "fault_type": "w",
        "error_kind": "wall_timeout",
        "status": "timeout",
    })

    result = analyze_audit_report(report)

    assert result["points"]["timeout"] == 1
    assert result["points"]["infrastructure_error"] == 0


def test_cached_calibration_time_is_not_attributed_to_consumer():
    report = sample_report()
    report["calibration"]["performed"] = False
    report["calibration"]["source"] = "cache"

    result = analyze_audit_report(report)

    assert result["boots"]["calibration"] == 0
    assert result["run_for"]["records"] == 1
    assert result["run_for"]["run_for_s_sum"] == 3.0


def test_record_command_observes_process_resources():
    result = record_command(
        [sys.executable, "-c", "value = bytearray(1024 * 1024); sum(value)"],
        0.005,
    )

    assert result["exit_code"] == 0
    assert result["wall_time_s"] >= 0
    assert result["cpu_time_s"] is None or result["cpu_time_s"] >= 0
    if result["resource_scope"]["peak_rss_available"]:
        assert result["peak_tree_rss_bytes"] >= 0
        assert result["rss_samples"] >= 1
    else:
        assert result["peak_tree_rss_bytes"] is None
        assert result["rss_samples"] == 0
    assert result["resource_scope"]["process_tree_only"] is True
    assert result["resource_scope"]["docker_daemon_or_vm_included"] is False


def test_record_command_without_psutil_reports_unavailable_rss(monkeypatch):
    monkeypatch.setattr(performance_budget_module, "psutil", None)

    result = record_command([sys.executable, "-c", "pass"], 0.005)

    assert result["exit_code"] == 0
    assert result["peak_tree_rss_bytes"] is None
    assert result["rss_samples"] == 0
    assert result["resource_scope"]["peak_rss_available"] is False


def test_cli_analyze_and_check(tmp_path):
    audit = tmp_path / "audit.json"
    measurement = tmp_path / "measurement.json"
    budget = tmp_path / "budget.json"
    audit.write_text(json.dumps(sample_report()), encoding="utf-8")
    budget.write_text(
        json.dumps({
            "schema_version": 1,
            "equals": {"audit.points.fault": 1},
            "max": {"audit.run_for.outside_run_for_s_sum": 2},
        }),
        encoding="utf-8",
    )

    analyzed = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "performance_budget.py"),
            "analyze",
            "--audit-report",
            str(audit),
            "--output",
            str(measurement),
            "--budget",
            str(budget),
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    assert analyzed.returncode == 0, analyzed.stderr
    saved = json.loads(measurement.read_text(encoding="utf-8"))
    assert saved["budget"]["passed"] is True

    checked = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "performance_budget.py"),
            "check",
            "--measurement",
            str(measurement),
            "--budget",
            str(budget),
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    assert checked.returncode == 0, checked.stderr


def test_cli_record_refuses_stale_or_missing_audit_report(tmp_path):
    report = tmp_path / "report.json"
    fresh_report = tmp_path / "fresh-report.json"
    measurement = tmp_path / "measurement.json"
    report.write_text(json.dumps(sample_report()), encoding="utf-8")

    stale = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "performance_budget.py"),
            "record",
            "--output",
            str(measurement),
            "--audit-report",
            str(report),
            "--",
            sys.executable,
            "-c",
            "pass",
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    assert stale.returncode == 2
    assert "did not refresh audit report" in stale.stderr

    report.unlink()
    missing = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "performance_budget.py"),
            "record",
            "--output",
            str(measurement),
            "--audit-report",
            str(report),
            "--",
            sys.executable,
            "-c",
            "pass",
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    assert missing.returncode == 2
    assert "did not produce audit report" in missing.stderr

    fresh_report.write_text(json.dumps(sample_report()), encoding="utf-8")
    fresh = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "performance_budget.py"),
            "record",
            "--output",
            str(measurement),
            "--audit-report",
            str(report),
            "--",
            sys.executable,
            "-c",
            (
                "import shutil; shutil.copyfile({!r}, {!r})".format(
                    str(fresh_report), str(report)
                )
            ),
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    assert fresh.returncode == 0, fresh.stderr
    saved = json.loads(measurement.read_text(encoding="utf-8"))
    assert saved["audit"]["profile"] == "perf_fixture"
