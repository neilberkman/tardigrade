# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import summarize_runtime_sweep  # noqa: E402
from boot_time_breakdown import (  # noqa: E402
    BOOT_TIME_COMPONENT_KEYS,
    BOOT_TIME_TOLERANCE_ABS_S,
    BOOT_TIME_TOLERANCE_REL,
    add_emulator_start_to_breakdown,
    boot_time_tolerance_s,
    build_boot_time_breakdown,
    compute_percentiles,
    summarize_boot_time_breakdowns,
)
from performance_budget import (  # noqa: E402
    PerformanceError,
    analyze_audit_report,
    check_budget,
)
import stimulus  # noqa: E402
from stimulus import StimulusAPI  # noqa: E402
from tardigrade.cli import main as tardigrade_cli_main  # noqa: E402


def _make_booted_row(
    fault_at,
    *,
    emulator_start_and_load_s=0.1,
    pre_first_persistent_read_s=4.0,
    cut_boot_s=2.0,
    followup_boots_s=5.0,
    state_probe_s=0.4,
    harness_and_stimulus_waits_s=0.5,
    residual_offset_s=0.0,
    first_read_observable=True,
    first_read_observed=True,
    first_read_reason=None,
    followup_cycles=None,
):
    components = {
        "emulator_start_and_load_s": emulator_start_and_load_s,
        "pre_first_persistent_read_s": pre_first_persistent_read_s,
        "cut_boot_s": cut_boot_s,
        "followup_boots_s": followup_boots_s,
        "state_probe_s": state_probe_s,
        "harness_and_stimulus_waits_s": harness_and_stimulus_waits_s,
    }
    measured = sum(components.values()) + residual_offset_s
    if followup_cycles is None and followup_boots_s > 0:
        followup_cycles = [
            {
                "cycle": 1,
                "measured_wall_s": round(followup_boots_s + 0.1, 6),
                "boot_wall_s": round(followup_boots_s, 6),
                "machine_load_s": 0.05,
                "pre_first_persistent_read_s": round(followup_boots_s * 0.6, 6),
                "boot_execution_s": round(followup_boots_s * 0.4 - 0.05, 6),
                "state_probe_s": 0.05,
                "harness_and_stimulus_waits_s": 0.05,
            }
        ]
    first_read = {
        "observable": first_read_observable,
        "observed": first_read_observed,
        "status": (
            "observed"
            if (first_read_observable and first_read_observed)
            else ("not_observed" if first_read_observable else "unobservable")
        ),
        "reason": first_read_reason,
        "wall_s": pre_first_persistent_read_s if first_read_observed else None,
        "virtual_s": 0.012 if first_read_observed else None,
        "address": "0x10100004" if first_read_observed else None,
        "offset": 4 if first_read_observed else None,
        "width": 4 if first_read_observed else None,
        "pc": "0x00001040" if first_read_observed else None,
        "operation": "read" if first_read_observed else None,
        "instructions": 1200 if first_read_observed else None,
    }
    bd = build_boot_time_breakdown(
        measured_boot_wall_s=measured,
        components=components,
        first_persistent_read=first_read,
        followup_boots=followup_cycles or [],
        details={"emulator_start_s": 0.0, "machine_load_s": emulator_start_and_load_s},
    )
    return {
        "fault_at": fault_at,
        "fault_requested": fault_at,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "recovered",
        "signals": {"total_ms": int(measured * 1000)},
        "boot_time_breakdown": bd,
    }


def test_acceptance_1_per_boot_and_campaign_components_sum_within_tolerance():
    rows = [
        _make_booted_row(
            0,
            emulator_start_and_load_s=0.12,
            pre_first_persistent_read_s=4.2,
            cut_boot_s=2.1,
            followup_boots_s=6.0,
            state_probe_s=0.35,
            harness_and_stimulus_waits_s=0.43,
            residual_offset_s=0.002,
        ),
        _make_booted_row(
            1,
            emulator_start_and_load_s=0.10,
            pre_first_persistent_read_s=4.0,
            cut_boot_s=2.5,
            followup_boots_s=5.8,
            state_probe_s=0.40,
            harness_and_stimulus_waits_s=0.50,
            residual_offset_s=-0.003,
        ),
        _make_booted_row(
            2,
            emulator_start_and_load_s=0.11,
            pre_first_persistent_read_s=4.4,
            cut_boot_s=1.9,
            followup_boots_s=6.2,
            state_probe_s=0.38,
            harness_and_stimulus_waits_s=0.41,
            residual_offset_s=0.001,
        ),
    ]
    rows[0]["boot_time_breakdown"] = add_emulator_start_to_breakdown(
        rows[0]["boot_time_breakdown"], 3.5
    )

    for row in rows:
        bd = row["boot_time_breakdown"]
        assert bd["within_tolerance"] is True
        assert abs(bd["residual_s"]) <= bd["tolerance_s"]
        for key in BOOT_TIME_COMPONENT_KEYS:
            assert key in bd["components"]

    summary = summarize_boot_time_breakdowns(rows)
    assert summary["booted_states"] == 3
    assert summary["accounting"]["tolerance_abs_s"] == BOOT_TIME_TOLERANCE_ABS_S
    assert summary["accounting"]["tolerance_rel"] == BOOT_TIME_TOLERANCE_REL
    assert summary["accounting"]["all_states_within_tolerance"] is True
    assert summary["accounting"]["campaign_within_tolerance"] is True
    assert summary["accounting"]["states_within_tolerance"] == 3
    assert summary["accounting"]["states_outside_tolerance"] == 0
    assert abs(summary["totals_s"]["residual_s"]) <= summary["accounting"]["campaign_tolerance_s"]
    assert summary["totals_s"]["emulator_start_and_load_s"] == pytest.approx(3.83, abs=1e-6)
    assert summary["percentiles_s"]["pre_first_persistent_read_s"]["p50"] == pytest.approx(4.2, abs=1e-6)
    assert summary["percentiles_s"]["pre_first_persistent_read_s"]["min"] == pytest.approx(4.0, abs=1e-6)
    assert summary["percentiles_s"]["pre_first_persistent_read_s"]["max"] == pytest.approx(4.4, abs=1e-6)
    assert summary["followup_boot_cycles"]["count"] == 3
    assert summary["first_persistent_read"]["observable_states"] == 3
    assert summary["first_persistent_read"]["observed_states"] == 3

    sweep_summary = summarize_runtime_sweep(rows, total_writes=10)
    assert "boot_time_breakdown" in sweep_summary
    assert sweep_summary["boot_time_breakdown"] == summary


def test_out_of_tolerance_residual_is_reported_not_hidden():
    row = _make_booted_row(
        0,
        emulator_start_and_load_s=0.1,
        pre_first_persistent_read_s=1.0,
        cut_boot_s=1.0,
        followup_boots_s=0.0,
        state_probe_s=0.1,
        harness_and_stimulus_waits_s=0.1,
        residual_offset_s=0.75,
    )
    bd = row["boot_time_breakdown"]
    assert bd["within_tolerance"] is False
    assert bd["residual_s"] == pytest.approx(0.75, abs=1e-6)
    assert bd["tolerance_s"] == boot_time_tolerance_s(bd["measured_boot_wall_s"])

    summary = summarize_boot_time_breakdowns([row])
    assert summary["accounting"]["all_states_within_tolerance"] is False
    assert summary["accounting"]["campaign_within_tolerance"] is False
    assert summary["accounting"]["states_outside_tolerance"] == 1
    assert summary["accounting"]["max_state_abs_residual_s"] == pytest.approx(0.75, abs=1e-6)


def test_acceptance_2_perf_check_budgets_pre_first_read_share_and_components(tmp_path):
    rows = [
        _make_booted_row(
            i,
            emulator_start_and_load_s=0.1,
            pre_first_persistent_read_s=5.0,
            cut_boot_s=2.0,
            followup_boots_s=2.0,
            state_probe_s=0.4,
            harness_and_stimulus_waits_s=0.5,
        )
        for i in range(4)
    ]
    report = {
        "profile": "boot_time_fixture",
        "verdict": "PASS",
        "calibration": {"performed": False, "writes": 10, "erases": 0},
        "summary": {"runtime_sweep": summarize_runtime_sweep(rows, total_writes=10)},
        "runtime_sweep_results": rows,
    }
    report_path = tmp_path / "audit.json"
    measurement_path = tmp_path / "measurement.json"
    pass_budget_path = tmp_path / "pass-budget.json"
    fail_budget_path = tmp_path / "fail-budget.json"
    check_out = tmp_path / "check-result.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")

    # Pre-first-persistent-read share is 5.0 / 10.0 = 0.50.
    pass_budget = {
        "schema_version": 1,
        "equals": {
            "audit.boot_time_breakdown.booted_states": 4,
            "audit.boot_time_breakdown.accounting.all_states_within_tolerance": True,
        },
        "max": {
            "audit.boot_time_breakdown.shares.pre_first_persistent_read": 0.55,
            "audit.boot_time_breakdown.percentiles_s.pre_first_persistent_read_s.p95": 5.5,
            "audit.boot_time_breakdown.totals_s.state_probe_s": 2.0,
        },
    }
    fail_budget = {
        "schema_version": 1,
        "max": {
            "audit.boot_time_breakdown.shares.pre_first_persistent_read": 0.30,
        },
    }
    pass_budget_path.write_text(json.dumps(pass_budget), encoding="utf-8")
    fail_budget_path.write_text(json.dumps(fail_budget), encoding="utf-8")

    # Analyze via `tardigrade perf analyze`
    rc_analyze = tardigrade_cli_main([
        "perf",
        "analyze",
        "--audit-report",
        str(report_path),
        "--output",
        str(measurement_path),
    ])
    assert rc_analyze == 0
    saved = json.loads(measurement_path.read_text(encoding="utf-8"))
    assert saved["audit"]["boot_time_breakdown"]["shares"]["pre_first_persistent_read"] == pytest.approx(0.5, abs=1e-6)

    # Check passing budget via `tardigrade perf check --measurement`
    rc_pass = tardigrade_cli_main([
        "perf",
        "check",
        "--measurement",
        str(measurement_path),
        "--budget",
        str(pass_budget_path),
        "--output",
        str(check_out),
    ])
    assert rc_pass == 0
    assert json.loads(check_out.read_text(encoding="utf-8"))["passed"] is True

    # Check failing budget via `tardigrade perf check --audit-report`
    rc_fail = tardigrade_cli_main([
        "perf",
        "check",
        "--audit-report",
        str(report_path),
        "--budget",
        str(fail_budget_path),
        "--output",
        str(check_out),
    ])
    assert rc_fail == 1
    fail_result = json.loads(check_out.read_text(encoding="utf-8"))
    assert fail_result["passed"] is False
    assert fail_result["violations"][0]["metric"] == (
        "audit.boot_time_breakdown.shares.pre_first_persistent_read"
    )
    assert fail_result["violations"][0]["actual"] == pytest.approx(0.5, abs=1e-6)


def test_performance_budget_rejects_malformed_boot_time_breakdown():
    report = {
        "profile": "bad_bd",
        "verdict": "PASS",
        "runtime_sweep_results": [
            {
                "fault_type": "rs",
                "fault_at": 0,
                "boot_time_breakdown": {
                    "measured_boot_wall_s": -1.0,
                    "components": {},
                },
            }
        ],
    }
    with pytest.raises(PerformanceError, match="measured_boot_wall_s"):
        analyze_audit_report(report)


def test_stimulus_api_wall_time_is_reentrant_and_resets_on_clear(monkeypatch):
    from tests.test_run_runtime_fault_sweep_script import _FakeClock

    clock = _FakeClock()
    monkeypatch.setattr(stimulus, "_time", clock)
    delivered = []

    def sink(frame):
        clock.advance(0.125)
        delivered.append(frame)

    api = StimulusAPI(
        peripheral_resolver=lambda _name: sink,
        hook_installer=lambda _sym, _cb: "tok",
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    assert api.wall_time_s == 0.0

    api.queue_frame(
        "uart0",
        b"ping",
        response_predicate=lambda resp: resp == "ok",
    )
    api.queue_frame(
        "uart0",
        b"next",
        handoff="response",
    )
    # observe_response nests _response_handoff -> _deliver and pump(None)
    matched = api.observe_response("ok")

    assert matched == [1]
    assert delivered == [b"ping", b"next"]
    # Each callback counts once, including delivery nested inside observe_response.
    assert api.wall_time_s == 0.25

    api.clear()
    assert api.wall_time_s == 0.0


def test_compute_percentiles_handles_empty_single_and_interpolated_series():
    assert compute_percentiles([])["count"] == 0
    assert compute_percentiles([])["p50"] is None

    single = compute_percentiles([1.25])
    assert single["count"] == 1
    assert single["min"] == single["p50"] == single["p99"] == single["max"] == 1.25

    series = compute_percentiles([1.0, 2.0, 3.0, 4.0, 5.0])
    assert series["min"] == 1.0
    assert series["p50"] == 3.0
    assert series["p90"] == pytest.approx(4.6, abs=1e-6)
    assert series["max"] == 5.0
    assert series["mean"] == 3.0


def test_cli_perf_subprocess_help_and_check(tmp_path):
    proc = subprocess.run(
        [sys.executable, "-m", "tardigrade.cli", "perf", "--help"],
        cwd=ROOT,
        text=True,
        capture_output=True,
    )
    assert proc.returncode == 0
    assert "record" in proc.stdout
    assert "analyze" in proc.stdout
    assert "check" in proc.stdout


def test_unobservable_first_persistent_read_emits_null_and_fails_closed(tmp_path):
    rows = [
        _make_booted_row(
            0,
            emulator_start_and_load_s=0.1,
            pre_first_persistent_read_s=0.0,
            cut_boot_s=6.0,
            followup_boots_s=2.0,
            state_probe_s=0.4,
            harness_and_stimulus_waits_s=0.5,
            first_read_observable=False,
            first_read_observed=False,
            first_read_reason="backend_read_observation_unsupported",
        ),
        _make_booted_row(
            1,
            emulator_start_and_load_s=0.1,
            pre_first_persistent_read_s=3.0,
            cut_boot_s=3.0,
            followup_boots_s=2.0,
            state_probe_s=0.4,
            harness_and_stimulus_waits_s=0.5,
            first_read_observable=True,
            first_read_observed=True,
        ),
    ]
    assert rows[0]["boot_time_breakdown"]["shares"]["pre_first_persistent_read"] is None
    assert rows[0]["boot_time_breakdown"]["within_tolerance"] is True

    summary = summarize_boot_time_breakdowns(rows)
    assert summary["first_persistent_read"]["observable_states"] == 1
    assert summary["first_persistent_read"]["unobservable_states"] == 1
    assert summary["first_persistent_read"]["unobservable_reasons"] == {
        "backend_read_observation_unsupported": 1
    }
    assert summary["totals_s"]["pre_first_persistent_read_s"] is None
    assert summary["shares"]["pre_first_persistent_read"] is None
    assert summary["percentiles_s"]["pre_first_persistent_read_s"]["count"] == 0
    assert summary["percentiles_s"]["pre_first_persistent_read_s"]["p50"] is None
    assert summary["accounting"]["all_states_within_tolerance"] is True
    assert summary["accounting"]["campaign_within_tolerance"] is True

    report = {
        "profile": "unobservable_fixture",
        "verdict": "PASS",
        "calibration": {
            "performed": True,
            "writes": 10,
            "erases": 0,
            "boot_time_breakdown": rows[0]["boot_time_breakdown"],
        },
        "summary": {"runtime_sweep": summarize_runtime_sweep(rows, total_writes=10)},
        "runtime_sweep_results": rows,
    }
    report_path = tmp_path / "audit.json"
    budget_path = tmp_path / "budget.json"
    out_path = tmp_path / "check.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    budget_path.write_text(
        json.dumps({
            "schema_version": 1,
            "max": {
                "audit.boot_time_breakdown.shares.pre_first_persistent_read": 0.35,
                "audit.boot_time_breakdown.totals_s.pre_first_persistent_read_s": 10.0,
                "audit.boot_time_breakdown.percentiles_s.pre_first_persistent_read_s.p95": 5.0,
                "audit.calibration_boot_time_breakdown.components.pre_first_persistent_read_s": 5.0,
            },
        }),
        encoding="utf-8",
    )

    rc = tardigrade_cli_main([
        "perf",
        "check",
        "--audit-report",
        str(report_path),
        "--budget",
        str(budget_path),
        "--output",
        str(out_path),
    ])
    assert rc == 1
    result = json.loads(out_path.read_text(encoding="utf-8"))
    assert result["passed"] is False
    assert result["checked"] == 4
    assert len(result["violations"]) == 4
    assert all(v["reason"] == "first_persistent_read_unobservable" for v in result["violations"])

    # Also verify legacy measurement files that recorded 0.0 fail closed.
    legacy_measurement = {
        "schema_version": 1,
        "audit": {
            "boot_time_breakdown": {
                "totals_s": {"pre_first_persistent_read_s": 0.0},
                "shares": {"pre_first_persistent_read": 0.0},
                "percentiles_s": {"pre_first_persistent_read_s": {"p50": 0.0, "p95": 0.0}},
                "first_persistent_read": {
                    "observable_states": 0,
                    "unobservable_states": 2,
                    "unobservable_reasons": {"backend_read_observation_unsupported": 2},
                },
            }
        },
    }
    legacy_check = check_budget(
        legacy_measurement,
        {
            "schema_version": 1,
            "max": {"audit.boot_time_breakdown.shares.pre_first_persistent_read": 0.35},
            "equals": {"audit.boot_time_breakdown.first_persistent_read.unobservable_states": 2},
        },
    )
    assert legacy_check["passed"] is False
    assert len(legacy_check["violations"]) == 1
    assert legacy_check["violations"][0]["metric"] == (
        "audit.boot_time_breakdown.shares.pre_first_persistent_read"
    )
    assert legacy_check["violations"][0]["reason"] == "first_persistent_read_unobservable"


def test_steady_state_percentiles_exclude_one_time_session_startup():
    rows = [
        _make_booted_row(
            i,
            emulator_start_and_load_s=0.04,
            pre_first_persistent_read_s=1.0,
            cut_boot_s=1.0,
            followup_boots_s=0.0,
            state_probe_s=0.1,
            harness_and_stimulus_waits_s=0.06,
        )
        for i in range(20)
    ]
    # Simulate two cold Renode session startups (e.g. control + first batch row).
    rows[0]["is_control"] = True
    rows[0]["boot_time_breakdown"] = add_emulator_start_to_breakdown(
        rows[0]["boot_time_breakdown"], 18.0
    )
    rows[1]["boot_time_breakdown"] = add_emulator_start_to_breakdown(
        rows[1]["boot_time_breakdown"], 18.0
    )

    summary = summarize_boot_time_breakdowns(rows)
    assert summary["session_startup"] == {"sessions": 2, "total_s": pytest.approx(36.0, abs=1e-6)}
    # Raw p95 is heavily skewed by the two 18s cold starts.
    assert summary["percentiles_s"]["emulator_start_and_load_s"]["p95"] > 15.0
    assert summary["percentiles_s"]["measured_boot_wall_s"]["p95"] > 15.0
    # Steady-state percentiles isolate per-boot speed cleanly.
    steady = summary["steady_state"]
    assert steady["totals_s"]["measured_boot_wall_s"] == pytest.approx(20 * 2.2, abs=1e-6)
    assert steady["totals_s"]["emulator_start_and_load_s"] == pytest.approx(20 * 0.04, abs=1e-6)
    assert steady["percentiles_s"]["emulator_start_and_load_s"]["p95"] == pytest.approx(0.04, abs=1e-6)
    assert steady["percentiles_s"]["measured_boot_wall_s"]["p95"] == pytest.approx(2.2, abs=1e-6)
    assert steady["percentiles_s"]["measured_boot_wall_s"]["max"] == pytest.approx(2.2, abs=1e-6)
    # Campaign totals still preserve full wall time including cold starts.
    assert summary["totals_s"]["measured_boot_wall_s"] == pytest.approx(20 * 2.2 + 36.0, abs=1e-6)
    assert summary["accounting"]["all_states_within_tolerance"] is True

    # Perf budget can gate steady-state p95 directly without cold-start inflation.
    measurement = {
        "schema_version": 1,
        "audit": {"boot_time_breakdown": summary},
    }
    checked = check_budget(
        measurement,
        {
            "schema_version": 1,
            "max": {
                "audit.boot_time_breakdown.steady_state.percentiles_s.measured_boot_wall_s.p95": 2.5,
                "audit.boot_time_breakdown.session_startup.total_s": 40.0,
            },
        },
    )
    assert checked["passed"] is True
