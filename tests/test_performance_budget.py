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
    assert result["boots"]["state_search_cycles"] == 2
    assert result["boots"]["outcome"] == 4
    assert result["boots"]["total_observed"] == 5
    assert result["boots"]["boot_cycles"] == 4
    assert result["boots"]["total_boot_cycles"] == 5
    assert result["boots"]["booted_states"] == 3
    assert result["boots"]["total_booted_states"] == 4
    assert result["boots"]["unit"] == "boot_cycles"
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


def test_analyze_boots_consistent_units_for_multicycle_unsharded_search():
    """Multi-cycle state search must not mix boot-cycle counts with state counts."""
    rs_rows = [
        {
            "fault_type": "rs",
            "fault_at": idx,
            "boot_cycles": [{"cycle": 0}, {"cycle": 1}],
            "boot_time_breakdown": _row_bd(2.0),
        }
        for idx in range(15)
    ]
    report = {
        "profile": "multicycle_unsharded",
        "verdict": "PASS",
        "calibration": {"performed": True, "writes": 10, "erases": 0},
        "summary": {
            "runtime_sweep": {
                "recovery_state_search": {
                    "complete": True,
                    "stopped_reason": "complete",
                    "states_booted": 15,
                    "states_computed": 15,
                    "states_reused": 0,
                    "first_cuts_selected": 15,
                    "recovery_operations_considered": 15,
                }
            }
        },
        "runtime_sweep_results": [
            {
                "fault_type": "control",
                "fault_at": -1,
                "is_control": True,
                "boot_cycles": [{"cycle": 0}, {"cycle": 1}],
                "boot_time_breakdown": _row_bd(2.0),
            },
            *rs_rows,
        ],
    }

    analyzed = analyze_audit_report(report)
    boots = analyzed["boots"]
    assert boots["unit"] == "boot_cycles"
    # 1 control (2 cycles) + 15 fault states (30 cycles) = 32 outcome cycles, 16 booted states.
    assert boots["booted_states"] == 16
    assert boots["total_booted_states"] == 17
    assert boots["boot_cycles"] == 32
    assert boots["outcome"] == 32
    assert boots["total_boot_cycles"] == 33
    assert boots["total_observed"] == 33
    assert boots["state_search"] == 15
    assert boots["state_search_cycles"] == 30
    assert analyzed["points"]["total"] == 16
    assert analyzed["boot_time_breakdown"]["booted_states"] == 16


def test_analyze_boots_includes_sharded_corpus_replay_and_excludes_reused_rows():
    """Sharded searches with replay_boots_counted_in_states_booted=False must count replay boots."""
    exploration_rows = [
        {
            "fault_type": "rs",
            "fault_at": idx,
            "boot_cycles": [{"cycle": 0}, {"cycle": 1}],
            "boot_time_breakdown": _row_bd(1.5),
        }
        for idx in range(30)
    ]
    replay_rows = [
        {
            "fault_type": "rs",
            "fault_at": 100 + idx,
            "corpus_replay_step": True,
            "boot_cycles": [{"cycle": 0}, {"cycle": 1}],
            "boot_time_breakdown": _row_bd(1.2),
        }
        for idx in range(20)
    ]
    reused_row = {
        "fault_type": "rs",
        "fault_at": 999,
        "recovery_state_search": {"reused": True},
        "boot_cycles": [{"cycle": 0}, {"cycle": 1}],
    }
    report = {
        "profile": "multicycle_sharded_replay",
        "verdict": "PASS",
        "calibration": {"performed": True, "writes": 10, "erases": 0},
        "summary": {
            "runtime_sweep": {
                "recovery_state_search": {
                    "complete": True,
                    "stopped_reason": "complete",
                    "states_booted": 30,
                    "states_computed": 31,
                    "states_reused": 1,
                    "first_cuts_selected": 10,
                    "recovery_operations_considered": 20,
                    "corpus": {
                        "replay_boots": 20,
                        "replay_boots_counted_in_states_booted": False,
                    },
                }
            }
        },
        "runtime_sweep_results": [
            {
                "fault_type": "control",
                "fault_at": -1,
                "is_control": True,
                "boot_cycles": [{"cycle": 0}, {"cycle": 1}],
                "boot_time_breakdown": _row_bd(1.5),
            },
            *exploration_rows,
            *replay_rows,
            reused_row,
        ],
    }

    analyzed = analyze_audit_report(report)
    boots = analyzed["boots"]
    assert boots["booted_states"] == 51
    assert boots["total_booted_states"] == 52
    assert boots["boot_cycles"] == 102
    assert boots["outcome"] == 102
    assert boots["total_boot_cycles"] == 103
    assert boots["total_observed"] == 103
    assert boots["state_search"] == 50
    assert boots["state_search_cycles"] == 100
    assert boots["corpus_replay"] == 20
    assert analyzed["boot_time_breakdown"]["booted_states"] == 51


def test_analyze_boots_counts_unrepresented_sharded_replay_from_summary():
    """Summary-only sharded report still adds corpus.replay_boots when uncounted in states_booted."""
    report = {
        "profile": "summary_only_sharded",
        "verdict": "PASS",
        "calibration": {"performed": False},
        "summary": {
            "runtime_sweep": {
                "recovery_state_search": {
                    "complete": True,
                    "stopped_reason": "complete",
                    "states_booted": 30,
                    "states_computed": 30,
                    "states_reused": 0,
                    "first_cuts_selected": 10,
                    "recovery_operations_considered": 10,
                    "corpus": {
                        "replay_boots": 20,
                        "replay_boots_counted_in_states_booted": False,
                    },
                }
            }
        },
        "runtime_sweep_results": [
            {
                "fault_type": "control",
                "fault_at": -1,
                "is_control": True,
                "boot_cycles": [{"cycle": 0}, {"cycle": 1}],
            }
        ],
    }

    analyzed = analyze_audit_report(report)
    boots = analyzed["boots"]
    assert boots["booted_states"] == 51
    assert boots["total_booted_states"] == 51
    assert boots["boot_cycles"] == 52
    assert boots["outcome"] == 52
    assert boots["total_observed"] == 52
    assert boots["state_search"] == 50
    assert boots["corpus_replay"] == 20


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


def _row_bd(measured_s, emu_start_s=0.0):
    cut_s = max(0.0, measured_s - emu_start_s)
    return {
        "schema_version": 1,
        "measured_boot_wall_s": measured_s,
        "components_sum_s": measured_s,
        "residual_s": 0.0,
        "tolerance_s": 0.05,
        "within_tolerance": True,
        "components": {
            "emulator_start_and_load_s": emu_start_s,
            "pre_first_persistent_read_s": 0.0,
            "cut_boot_s": cut_s,
            "followup_boots_s": 0.0,
            "state_probe_s": 0.0,
            "harness_and_stimulus_waits_s": 0.0,
        },
        "first_persistent_read": {"observable": True, "observed": False, "status": "not_observed"},
        "details": {"emulator_start_s": emu_start_s},
    }


def test_campaign_wall_time_breakdown_reconciles_all_phases():
    report = {
        "profile": "campaign_reconcile",
        "verdict": "PASS",
        "calibration": {
            "performed": True,
            "writes": 10,
            "erases": 0,
            "elapsed_s": 25.0,
            "boot_time_breakdown": _row_bd(25.0, emu_start_s=15.0),
        },
        "summary": {
            "runtime_sweep": {
                "wall_time_s": 100.0,
                "recovery_state_search": {
                    "complete": True,
                    "stopped_reason": "complete",
                    "states_booted": 3,
                    "states_computed": 5,
                    "states_reused": 2,
                    "first_cuts_selected": 2,
                    "recovery_operations_considered": 4,
                    "determinism_preflight_wall_s": 6.5,
                    "cross_check_wall_s": 4.5,
                    "checkpoint_saves": {"count": 2, "write_s": 12.0, "longest_write_s": 6.5},
                    "snapshot_start": {
                        "requested": True,
                        "active": True,
                        "capture_wall_s": 3.0,
                        "verification_wall_s": 2.5,
                    },
                    "workers": 1,
                },
            }
        },
        "runtime_sweep_results": [
            {
                "fault_type": "control",
                "fault_at": -1,
                "is_control": True,
                "boot_time_breakdown": _row_bd(20.0, emu_start_s=16.0),
            },
            {
                "fault_type": "rs",
                "fault_at": 0,
                "corpus_replay_step": True,
                "boot_time_breakdown": _row_bd(22.0, emu_start_s=17.0),
            },
            {
                "fault_type": "rs",
                "fault_at": 1,
                "boot_time_breakdown": _row_bd(14.0, emu_start_s=0.0),
            },
            {
                "fault_type": "rs",
                "fault_at": 2,
                "boot_time_breakdown": _row_bd(10.0, emu_start_s=0.0),
            },
        ],
    }

    analyzed = analyze_audit_report(report)
    camp = analyzed["campaign_wall_time_breakdown"]
    assert camp["observed_wall_s"] == pytest.approx(125.0, abs=1e-6)
    assert camp["observed_wall_source"] == "calibration_plus_runtime_sweep"
    assert camp["parallel_workers"] == 1
    assert camp["phases_s"] == {
        "calibration_s": 25.0,
        "control_s": 20.0,
        "determinism_preflight_s": 6.5,
        "corpus_replay_s": 22.0,
        "exploration_s": 24.0,
        "live_cross_checks_s": 4.5,
        "checkpoint_writes_s": 12.0,
        "snapshot_capture_s": 3.0,
        "snapshot_verification_s": 2.5,
        "report_and_other_s": 5.5,
    }
    assert camp["accounted_s"] == pytest.approx(119.5, abs=1e-6)
    assert camp["residual_s"] == pytest.approx(5.5, abs=1e-6)
    assert analyzed["boot_time_breakdown"]["snapshot_overhead"] == {
        "capture_wall_s": 3.0,
        "verification_wall_s": 2.5,
        "total_s": 5.5,
    }
    # Informational startup subtotal: 15 (cal) + 16 (control) + 17 (first batch row) = 48.
    assert camp["session_startup_s"] == pytest.approx(48.0, abs=1e-6)
    assert sum(camp["shares"].values()) == pytest.approx(1.0, abs=1e-5)

    # Parallel workers omit report_and_other_s because row boot sums exceed wall clock.
    report["summary"]["runtime_sweep"]["recovery_state_search"]["workers"] = 4
    parallel_camp = analyze_audit_report(report)["campaign_wall_time_breakdown"]
    assert parallel_camp["parallel_workers"] == 4
    assert parallel_camp["phases_s"]["report_and_other_s"] is None
    assert parallel_camp["shares"]["report_and_other"] is None

    # When calibration.elapsed_s only covers run_until_done while calibration.boot_time_breakdown
    # includes Renode startup, calibration_s uses the full measured_boot_wall_s.
    report["summary"]["runtime_sweep"]["recovery_state_search"]["workers"] = 1
    report["calibration"]["elapsed_s"] = 0.05
    cal_full_camp = analyze_audit_report(report)["campaign_wall_time_breakdown"]
    assert cal_full_camp["phases_s"]["calibration_s"] == pytest.approx(25.0, abs=1e-6)
    assert cal_full_camp["observed_wall_s"] == pytest.approx(125.0, abs=1e-6)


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


def test_pre_first_persistent_read_budget_with_tolerance_fails_on_regression(
    tmp_path: Path,
) -> None:
    """Item 228 AT2: budget check enforces pre_first_persistent_read_s within tolerance."""
    import performance_budget
    from boot_time_breakdown import build_boot_time_breakdown

    def _make_measurement(pre_read_values: list[float]) -> dict:
        rows = []
        for idx, pre_s in enumerate(pre_read_values):
            cut_s = 1.0
            bd = build_boot_time_breakdown(
                measured_boot_wall_s=pre_s + cut_s + 0.05,
                components={
                    "emulator_start_and_load_s": 0.02,
                    "pre_first_persistent_read_s": pre_s,
                    "cut_boot_s": cut_s,
                    "followup_boots_s": 0.0,
                    "state_probe_s": 0.01,
                    "harness_and_stimulus_waits_s": 0.02,
                },
                first_persistent_read={
                    "observable": True,
                    "observed": True,
                    "status": "observed",
                    "wall_s": pre_s,
                },
                details={"emulator_start_s": 0.0},
            )
            rows.append({
                "point_id": f"w[{idx}]",
                "fault_at": idx,
                "fault_type": "w",
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_time_breakdown": bd,
            })
        report = {
            "profile": {"name": "pre_read_budget_fixture", "evaluation_mode": "execute"},
            "verdict": "PASS",
            "summary": {
                "runtime_sweep": {
                    "calibration": {"total_writes": 10},
                }
            },
            "runtime_sweep_results": rows,
        }
        return {
            "schema_version": 1,
            "process": None,
            "audit": performance_budget.analyze_audit_report(report),
        }

    # Recorded baseline: 4 states x 1.0s = 4.0s total, p95 = 1.0s; allow 5% tolerance.
    budget = {
        "schema_version": 1,
        "tolerance_pct": 5.0,
        "max": {
            "audit.boot_time_breakdown.totals_s.pre_first_persistent_read_s": 4.0,
            "audit.boot_time_breakdown.percentiles_s.pre_first_persistent_read_s.p95": {
                "value": 1.0,
                "tolerance_pct": 5.0,
            },
        },
    }

    # Within +5% (4.16s total, 1.04s p95): passes.
    within = _make_measurement([1.04, 1.04, 1.04, 1.04])
    res_ok = performance_budget.check_budget(within, budget)
    assert res_ok["passed"] is True
    assert res_ok["checked"] == 2
    assert res_ok["violations"] == []

    # Exceeds +5% (+40% regression: 5.60s total, 1.40s p95): fails with both violations.
    regressed = _make_measurement([1.40, 1.40, 1.40, 1.40])
    res_fail = performance_budget.check_budget(regressed, budget)
    assert res_fail["passed"] is False
    assert len(res_fail["violations"]) == 2
    by_metric = {v["metric"]: v for v in res_fail["violations"]}
    tot_v = by_metric["audit.boot_time_breakdown.totals_s.pre_first_persistent_read_s"]
    assert tot_v["reason"] == "budget exceeded"
    assert tot_v["expected"] == 4.0
    assert tot_v["tolerance_pct"] == 5.0
    assert tot_v["effective_limit"] == pytest.approx(4.2)
    assert tot_v["actual"] == pytest.approx(5.6)

    # CLI exits non-zero on regression and 0 within tolerance.
    m_ok_path = tmp_path / "m_ok.json"
    m_fail_path = tmp_path / "m_fail.json"
    b_path = tmp_path / "budget.json"
    m_ok_path.write_text(json.dumps(within), encoding="utf-8")
    m_fail_path.write_text(json.dumps(regressed), encoding="utf-8")
    b_path.write_text(json.dumps(budget), encoding="utf-8")
    assert performance_budget.main(["check", "--measurement", str(m_ok_path), "--budget", str(b_path)]) == 0
    assert performance_budget.main(["check", "--measurement", str(m_fail_path), "--budget", str(b_path)]) == 1
