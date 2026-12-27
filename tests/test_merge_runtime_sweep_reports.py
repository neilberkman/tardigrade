from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from merge_runtime_sweep_reports import merge_runtime_sweep_payloads
from profile_loader import load_profile
from renode_runner import _synthetic_failed_batch_results
from tests.test_boot_time_breakdown import _make_booted_row
from tests.test_report_rejudge import (
    _base_profile_dict, _build_saved_audit_report, _live_profile_dict, _live_rows,
    run_stubbed_audit,
)
from tests.test_verdict_causes import _control, _point


def _base_payload() -> dict:
    return {
        "engine": "renode-test",
        "profile": "test-profile",
        "profile_path": None,
        "schema_version": 1,
        "calibrated_writes": 10,
        "calibrated_erases": 0,
        "setup_writes": 2,
        "quick": False,
        "heuristic": {},
        "heuristic_config": {},
        "multi_fault": None,
        "verdict": "FAIL",
        "expect": {"should_find_issues": True, "control_outcome": "success"},
        "security_policy": {},
        "git": {"commit": "deadbeef"},
        "runtime_sweep_results": [],
    }


def test_merge_runtime_sweep_payloads_recomputes_summary() -> None:
    payload_a = _base_payload()
    payload_a["runtime_sweep_results"] = [
        {"is_control": True, "boot_outcome": "success", "boot_slot": "exec"},
        {
            "fault_at": 10,
            "fault_type": "i",
            "fault_injected": True,
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
        },
    ]
    payload_b = _base_payload()
    payload_b["runtime_sweep_results"] = [
        {"is_control": True, "boot_outcome": "success", "boot_slot": "exec"},
        {
            "fault_at": 20,
            "fault_type": "i",
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
        },
    ]

    merged = merge_runtime_sweep_payloads([payload_a, payload_b])

    assert merged["fault_points_tested"] == 2
    assert len(merged["runtime_sweep_results"]) == 3
    assert sum(1 for row in merged["runtime_sweep_results"] if row.get("is_control")) == 1
    summary = merged["summary"]["runtime_sweep"]
    assert summary["total_fault_points"] == 2
    assert summary["issue_points"] == 1
    assert summary["recoveries"] == 1
    assert summary["control"]["effective_outcome"] == "success"


def _profile_path(tmp_path, *, findings=False, modes=(), **expect):
    raw = _base_profile_dict()
    del raw["invariants"], raw["invariant_config"]
    raw["expect"] = dict(should_find_issues=findings, **expect)
    if modes:
        raw["fault_sweep"]["mram_torn_word"] = list(modes)
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(raw))
    return path


def _audit_slice(profile_path, *cuts, control=None):
    report = _build_saved_audit_report(profile_path, rows=[control or _control(), *cuts])
    expect = load_profile(profile_path).expect
    report["expect"].update(
        allow_control_only_issues=expect.allow_control_only_issues,
        ignored_issue_fault_types=expect.ignored_issue_fault_types,
    )
    for entry, cut in zip(report["runtime_sweep_plan"], cuts):
        entry["torn_word_mode"] = cut.get("mram_torn_word")
    return report


def _merge_cli(tmp_path, *reports):
    paths = []
    for index, report in enumerate(reports):
        path = tmp_path / f"slice-{index}.json"
        path.write_text(json.dumps(report))
        paths.append(path)
    script = Path(__file__).resolve().parents[1] / "scripts/merge_runtime_sweep_reports.py"
    return subprocess.run(
        [sys.executable, script, *paths], capture_output=True, text=True
    )


def _merged_report(tmp_path, *reports):
    result = _merge_cli(tmp_path, *reports)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.mark.parametrize("with_profile", [True, False])
def test_merge_cli_judges_all_slices_in_either_order(tmp_path, with_profile):
    path = _profile_path(tmp_path)
    control = {**_make_booted_row(-1), **_control()}
    other_control = {**_make_booted_row(-1, cut_boot_s=1.0), **_control()}
    clean = _audit_slice(path, _point(0), control=control)
    failed = _audit_slice(path, _point(1, "no_boot"), control=other_control)
    whole = _audit_slice(path, _point(0), _point(1, "no_boot"))
    assert clean["summary"]["verdict_status"] == "pass"
    assert failed["summary"]["verdict_status"] == whole["summary"]["verdict_status"] == "fail"
    if not with_profile:
        path.unlink()

    for reports in ((clean, failed), (failed, clean)):
        merged = _merged_report(tmp_path, *reports)
        sweep = merged["summary"]["runtime_sweep"]
        assert sweep["campaign_complete"] and sweep["bricks"] == 1
        assert merged["verdict"] == whole["verdict"]


@pytest.mark.parametrize("error_kind", ["runner_error", "protocol_error"])
def test_merge_cli_verdict_fails_on_infrastructure_errors_in_either_order(tmp_path, error_kind):
    path = _profile_path(tmp_path)
    errors = _synthetic_failed_batch_results(
        [1], ["w"], "batch failed", timeout=False, error_kind=error_kind
    )
    clean = _audit_slice(path, _point(0))
    failed = _audit_slice(path, *copy.deepcopy(errors))
    whole = _audit_slice(path, _point(0), *errors)
    assert clean["summary"]["verdict_status"] == "pass"
    assert whole["summary"]["verdict_status"] == "error"

    for reports in ((clean, failed), (failed, clean)):
        merged = _merged_report(tmp_path, *reports)
        assert merged["summary"]["runtime_sweep"][f"{error_kind}_points"] == 1
        assert merged["verdict"] == whole["verdict"]


@pytest.mark.parametrize("with_profile", [True, False])
@pytest.mark.parametrize("policy", [True, ["programmed"]], ids=["all", "selected"])
def test_merge_cli_rechecks_mode_findings_across_slices(tmp_path, with_profile, policy):
    modes = ("untouched", "programmed")
    path = _profile_path(tmp_path, findings=True, modes=modes, findings_per_mode=policy)
    clean = _audit_slice(path, _point(0, mram_torn_word=modes[1]))
    first = _audit_slice(path, _point(1, "no_boot", mram_torn_word=modes[0]))
    second = _audit_slice(path, _point(2, "no_boot", mram_torn_word=modes[1]))
    whole = _audit_slice(
        path, _point(1, "no_boot", mram_torn_word=modes[0]),
        _point(2, "no_boot", mram_torn_word=modes[1]),
    )
    if not with_profile:
        path.unlink()

    failed = _merged_report(tmp_path, clean, first)
    sweep = failed["summary"]["runtime_sweep"]
    assert sweep["per_mode_finding_failures"] == [modes[1]]
    expected = first["summary"]["runtime_sweep"]
    assert sweep["per_mode_findings_error"] == expected["per_mode_findings_error"]
    assert failed["verdict"] == first["verdict"]
    undrawn = _merged_report(tmp_path, first)["summary"]["runtime_sweep"]
    assert undrawn["per_mode_finding_failures"] == [modes[1]]
    passed = _merged_report(tmp_path, first, second)
    assert whole["summary"]["verdict_status"] == "pass"
    assert "per_mode_findings_error" not in passed["summary"]["runtime_sweep"]
    assert passed["verdict"] == whole["verdict"]


def test_merge_cli_honors_explicit_no_control(tmp_path, run_stubbed_audit):
    reports = []
    for row in _live_rows(("success", "no_boot"))[1:]:
        _, _, report_path = run_stubbed_audit(_live_profile_dict(), [row], "--no-control")
        reports.append(json.loads(report_path.read_text()))
    merged = _merged_report(tmp_path, *reports)
    sweep = merged["summary"]["runtime_sweep"]
    assert sweep["campaign_complete"]
    assert sweep["campaign_integrity"]["expected_control_points"] == 0
    assert merged["verdict"] == reports[1]["verdict"]


def test_merge_cli_keeps_the_clean_verdict_calibration_gate(tmp_path):
    from audit_report import compute_verdict, summarize_runtime_sweep
    from trace_utils import summarize_calibration_coverage

    path = _profile_path(tmp_path)
    profile = load_profile(path)
    report = _audit_slice(path, _point(0))
    sweep = summarize_runtime_sweep(
        report["runtime_sweep_results"], profile=profile,
        calibration_coverage=summarize_calibration_coverage(None, None, 0, profile.memory.slots),
    )
    report["summary"]["runtime_sweep"] = sweep
    report["verdict"] = compute_verdict(sweep, profile.expect)
    path.unlink()
    merged = _merged_report(tmp_path, report)
    assert merged["summary"]["runtime_sweep"]["calibration_coverage"] == sweep["calibration_coverage"]
    assert merged["verdict"] == report["verdict"]

    other = _audit_slice(_profile_path(tmp_path), _point(1))
    result = _merge_cli(tmp_path, report, other)
    assert result.returncode != 0
    assert "calibration_coverage" in result.stderr


def test_merge_cli_restores_ignored_fault_types_without_profile(tmp_path):
    path = _profile_path(tmp_path, ignored_issue_fault_types=["power_loss"])
    report = _audit_slice(path, _point(0, "no_boot"))
    path.unlink()
    merged = _merged_report(tmp_path, report)
    assert merged["summary"]["runtime_sweep"]["ignored_issue_points"] == 1
    assert merged["verdict"] == report["verdict"]


def test_merge_cli_restores_control_only_expectation_without_profile(tmp_path):
    path = _profile_path(
        tmp_path, findings=True, allow_control_only_issues=True, control_outcome="wrong_image"
    )
    report = _audit_slice(path, control=_control("wrong_image"))
    path.unlink()
    merged = _merged_report(tmp_path, report)
    integrity = merged["summary"]["runtime_sweep"]["campaign_integrity"]
    assert integrity["intentional_control_only"]
    assert merged["verdict"] == report["verdict"]


@pytest.mark.parametrize("missing", [True, False], ids=["missing", "conflicting"])
def test_merge_cli_refuses_unknown_configured_modes(tmp_path, missing):
    path = _profile_path(
        tmp_path, findings=True, modes=("untouched", "programmed"), findings_per_mode=True
    )
    report = _audit_slice(path, _point(0, "no_boot", mram_torn_word="untouched"))
    if missing:
        path.unlink()
        del report["summary"]["runtime_sweep"]["point_counts"]["configured_modes"]
    else:
        _profile_path(
            tmp_path, findings=True, modes=("untouched", "erased"), findings_per_mode=True
        )
    result = _merge_cli(tmp_path, report)
    assert result.returncode != 0
    assert "expect.findings_per_mode" in result.stderr
    assert "configured_modes" in result.stderr


@pytest.mark.parametrize("field", ["findings_per_mode", "points"])
def test_merge_cli_refuses_lost_expectation(tmp_path, field):
    path = _profile_path(
        tmp_path, findings=True, modes=("untouched", "programmed"),
        findings_per_mode=True, points={"w[0]": {"effective_outcome": "success"}},
    )
    report = _audit_slice(path, _point(0, "no_boot", mram_torn_word="untouched"))
    path.unlink()
    del report["expect"][field]
    result = _merge_cli(tmp_path, report)
    assert result.returncode != 0
    assert f"expect.{field}" in result.stderr


def test_merge_cli_refuses_changed_profile_expectation(tmp_path):
    path = _profile_path(tmp_path)
    report = _audit_slice(path, _point(0, "no_boot"))
    _profile_path(tmp_path, findings=True)
    result = _merge_cli(tmp_path, report)
    assert result.returncode != 0
    assert "expect.should_find_issues" in result.stderr


@pytest.mark.parametrize("option", [
    "require_judged_points_per_mode",
    "require_planned_points_per_kind",
    "require_evaluated_points_per_kind",
])
def test_merge_cli_requires_profile_for_failed_coverage_check(tmp_path, option):
    path = _profile_path(tmp_path, modes=("untouched", "programmed"))
    raw = yaml.safe_load(path.read_text())
    raw["fault_sweep"]["fault_types"].append("interrupted_erase")
    raw["fault_sweep"][option] = True
    path.write_text(yaml.safe_dump(raw))
    report = _audit_slice(path, _point(0, mram_torn_word="untouched"))
    assert not report["summary"]["runtime_sweep"]["campaign_complete"]
    path.unlink()
    result = _merge_cli(tmp_path, report)
    assert result.returncode != 0
    assert f"fault_sweep.{option}" in result.stderr


@pytest.mark.parametrize("control", [False, True])
def test_merge_cli_refuses_conflicting_observations(tmp_path, control):
    path = _profile_path(tmp_path)
    clean = _audit_slice(path, _point(0))
    other = (
        _audit_slice(path, _point(1), control=_control("no_boot"))
        if control else _audit_slice(path, _point(0, "no_boot"))
    )
    for reports in ((clean, other), (other, clean)):
        result = _merge_cli(tmp_path, *reports)
        assert result.returncode != 0
        assert "conflicting runtime_sweep_results" in result.stderr
        identity = ("control",) if control else ("fault", "w", 0)
        assert str(identity) in result.stderr
        assert "boot_outcome" in result.stderr


@pytest.mark.parametrize("table", ["full", "compact", "conflicting"])
def test_merge_cli_counts_overlapping_slice_ranges_once(tmp_path, table):
    from audit_bootloader import _calibration_point_coverage
    from audit_report import summarize_runtime_sweep
    from first_cut_states import compute_first_cut_states, format_first_cut_states_for_report
    from recovery_state import merge_operation_traces
    from tests.test_first_cut_states import _make_base_state

    path = _profile_path(tmp_path)
    profile = load_profile(path)
    initial = _make_base_state()
    operations = merge_operation_traces([
        {"write_index": 1, "offset": 0, "value": 0xFFFFFFFF, "width": 4},
        {"write_index": 2, "offset": 4, "value": 0x12345678, "width": 4},
        {"write_index": 3, "offset": 4, "value": 0x12345678, "width": 4},
    ], [])

    def audit_range(start, end):
        points = list(range(start, end))
        report = _audit_slice(path, *(_point(i) for i in points))
        report["first_cut_states"] = format_first_cut_states_for_report(
            compute_first_cut_states(initial, operations, allowed_write_indices=points),
            executed_cuts=[("write", start)], sampled=table == "compact",
        )
        coverage = _calibration_point_coverage(
            profile=profile, fault_points=points, planned_fault_types=["w"] * len(points),
            calibrated_program_operations=len(operations), planned_program_operations=len(operations),
            calibrated_erases=0, fault_start=start, fault_end=end, quick=False,
            heuristic_used=False, first_cut_states_summary=report["first_cut_states"],
        )
        report["summary"]["runtime_sweep"] = summarize_runtime_sweep(
            report["runtime_sweep_results"], profile=profile, calibration_point_coverage=coverage,
        )
        return report

    first, second = audit_range(0, 2), audit_range(1, 3)
    whole = audit_range(0, 3)
    if table == "conflicting":
        reps = second["first_cut_states"]["representatives"]
        reps[0]["state_identity"] = whole["first_cut_states"]["representatives"][-1]["state_identity"]
        result = _merge_cli(tmp_path, first, second)
        assert result.returncode != 0
        assert "conflicting first_cut_states for ('w', 1) at state_identity" in result.stderr
        return
    for reports in ((first, second), (second, first)):
        merged = _merged_report(tmp_path, *reports)
        counts = merged["summary"]["runtime_sweep"]["point_counts"]
        assert counts["calibration"] == whole["summary"]["runtime_sweep"]["point_counts"]["calibration"]
        if table == "compact":
            assert not counts["first_cut_states"]["available"]
        else:
            assert merged["first_cut_states"] == whole["first_cut_states"]
            assert counts["first_cut_states"]["tested_states"] == 2


def _execute_report():
    # Control and first cut from an execute audit of the 16-byte MRAM example.
    # Keep the timing and replay records relevant to overlapping slices.
    from boot_time_breakdown import build_boot_time_breakdown

    path = Path(__file__).resolve().parents[1] / "examples/phase2_mram_parity/profile_trace_replay_16_half.yaml"
    control = {
        "is_control": True, "fault_type": "control", "operation_kind": "control",
        "fault_at": -1, "fault_requested": -1, "fault_address": "0x100000A8",
        "fault_injected": False, "boot_outcome": "success", "boot_slot": "exec",
        "fault_class": "recoverable",
        "signals": {
            "vtor": "0x10100000", "marker_actual": "0x50325041", "marker_ok": True,
            "trace_replay_mode": "execute", "phase1_ms": 200, "phase1_emulated_s": 0.02,
            "phase1_wall_time_breakdown": {
                "boot_setup_detail": {"machine_reset_s": 0.035431}, "cut_boot_s": 0.009601,
            },
        },
    }
    cut = {
        "is_control": False, "fault_type": "w", "operation_kind": "program",
        "fault_at": 0, "fault_requested": 0, "fault_address": "0x10100100",
        "fault_injected": True, "boot_outcome": "success", "boot_slot": "exec",
        "fault_class": "recoverable", "fault_snapshot_file": "first/fault_00000000_w.bin",
        "signals": {
            "vtor": "0x10100000", "marker_actual": "0x50325041", "marker_ok": True,
            "trace_replay_mode": "python", "total_ms": 468, "phase2_emulated_s": 0.05,
            "phase2_first_persistent_read": {"wall_s": 0.006293},
            "phase2_wall_time_breakdown": {"cut_boot_s": 0.005601},
        },
        "boot_time_breakdown": build_boot_time_breakdown(
            0.202652, {"cut_boot_s": 0.005601, "emulator_start_and_load_s": 0.045837,
                       "harness_and_stimulus_waits_s": 0.141388, "pre_first_persistent_read_s": 0.006293},
            executed_instructions=47, emulated_s=0.05, host_execution_s=0.011894,
        ),
        "trace_replay_cross_check": {
            "checked": True, "cut": {"fault_type": "w", "index": 0, "kind": "write"},
            "live_fault_injected": True, "live_trace_erases": 0, "live_trace_writes": 1,
            "matched": True, "replay_mode": "python", "wall_time_ms": 222,
        },
    }
    return _build_saved_audit_report(path, rows=[control, cut])


def test_merge_cli_accepts_execute_measurements_in_either_order(tmp_path):
    from chain_keys import canonical

    first = _execute_report()
    second = copy.deepcopy(first)
    control, cut = second["runtime_sweep_results"]
    timing = control["signals"]["phase1_wall_time_breakdown"]
    timing["boot_setup_detail"]["machine_reset_s"] *= 2
    timing["cut_boot_s"] *= 2
    cut["signals"]["phase2_first_persistent_read"]["wall_s"] *= 2
    cut["signals"]["phase2_wall_time_breakdown"]["cut_boot_s"] *= 2
    cut["signals"]["total_ms"] *= 2
    cut["boot_time_breakdown"]["instructions_per_host_s"] /= 2
    cut["trace_replay_cross_check"]["wall_time_ms"] *= 2
    cut["fault_snapshot_file"] = "second/fault_00000000_w.bin"

    forward = _merged_report(tmp_path, first, second)
    reverse = _merged_report(tmp_path, second, first)
    for key in ("runtime_sweep_results", "summary", "verdict"):
        assert forward[key] == reverse[key]
    assert forward["runtime_sweep_results"] == [
        min(a, b, key=canonical)
        for a, b in zip(first["runtime_sweep_results"], second["runtime_sweep_results"])
    ]
    assert forward["verdict"] == first["verdict"]


@pytest.mark.parametrize("skipped", [False, True])
def test_merge_cli_keeps_replay_check_selected_in_one_slice(tmp_path, skipped):
    from read_fault_translation import ReadFaultStats

    first = _execute_report()
    second = copy.deepcopy(first)
    cut = second["runtime_sweep_results"][1]
    if skipped:
        # Saved _replay_cross_check_not_run_status for this cut.
        cut["trace_replay_cross_check"] = {
            "checked": False, "matched": None, "cut": cut["trace_replay_cross_check"]["cut"],
            "replay_mode": "python", "live_fault_injected": False,
            "skipped_reason": "point_budget_exceeded",
        }
    else:
        del cut["trace_replay_cross_check"]
    cut["read_fault_summary"] = {"requested": False, "stats": ReadFaultStats().as_dict()}
    for reports in ((first, second), (second, first)):
        merged = _merged_report(tmp_path, *reports)
        assert merged["runtime_sweep_results"][1] == first["runtime_sweep_results"][1]
        assert merged["summary"]["runtime_sweep"]["trace_replay_cross_check"]["matched"] == 1


def test_merge_cli_names_conflicting_replay_evidence(tmp_path):
    first = _execute_report()
    second = copy.deepcopy(first)
    second["runtime_sweep_results"][1]["trace_replay_cross_check"]["matched"] = False
    result = _merge_cli(tmp_path, first, second)
    assert result.returncode != 0
    assert "trace_replay_cross_check.matched" in result.stderr


@pytest.mark.parametrize("required", [False, True])
def test_merge_cli_compares_image_when_exact_cut_requires_it(tmp_path, required):
    from tests.test_expected_points import _result

    options = {"points": {"w[0]": {"matched_allowed_image": "exec"}}} if required else {}
    path = _profile_path(tmp_path, **options)
    first = _audit_slice(path, _result(fault_type="w", operation="program"))
    second = copy.deepcopy(first)
    second["runtime_sweep_results"][1]["signals"]["matched_allowed_image"] = "staging"
    if required:
        for reports in ((first, second), (second, first)):
            result = _merge_cli(tmp_path, *reports)
            assert result.returncode == 2
            assert "expect.points.w[0].matched_allowed_image" in result.stderr
    else:
        forward = _merged_report(tmp_path, first, second)
        reverse = _merged_report(tmp_path, second, first)
        assert forward["runtime_sweep_results"] == reverse["runtime_sweep_results"]
        assert forward["verdict"] == reverse["verdict"] == first["verdict"]


def test_merge_cli_distinguishes_intentional_and_incomplete_injection(tmp_path):
    path = _profile_path(tmp_path)
    gated = _audit_slice(path, _point(0, fault_injected=False, skip_reason="probability_gate"))
    missed = _audit_slice(path, _point(0, fault_injected=False))
    result = _merge_cli(tmp_path, gated, missed)
    assert result.returncode == 2
    assert "probability_gate" in result.stderr


@pytest.mark.parametrize("field, difference", [
    ("fault_injected", "fault_injected"), ("fault_class", "fault_class"),
    ("boot_slot", "boot_slot"), ("invariant_violations", "issue_reasons"),
    ("signals.marker_ok", "issue_reasons"),
])
def test_merge_cli_names_conflicting_execute_evidence(tmp_path, field, difference):
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(_base_profile_dict()))
    first = _build_saved_audit_report(path)
    second = copy.deepcopy(first)
    cut = second["runtime_sweep_results"][2]
    if field == "signals.marker_ok":
        cut["signals"]["marker_ok"] = False
    elif field == "boot_slot":
        cut["boot_slot"] = "staging"
    else:
        del cut[field]
    for reports in ((first, second), (second, first)):
        result = _merge_cli(tmp_path, *reports)
        assert result.returncode != 0
        assert "('fault', 'w', 3)" in result.stderr
        assert difference in result.stderr


@pytest.mark.parametrize("detail", ["finding_codes", "semantic_state", "phase2_emulated_s"])
def test_merge_cli_accepts_different_details_with_same_judgment(tmp_path, detail):
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(_base_profile_dict()))
    first = _execute_report() if detail == "phase2_emulated_s" else _build_saved_audit_report(path)
    second = copy.deepcopy(first)
    cut = second["runtime_sweep_results"][-1]
    if detail == "phase2_emulated_s":
        cut["signals"]["phase2_emulated_s"] *= 2
    elif detail == "semantic_state":
        cut["semantic_state"]["a"]["epoch"] += 1
    else:
        del cut["finding_codes"]
    forward = _merged_report(tmp_path, first, second)
    reverse = _merged_report(tmp_path, second, first)
    for key in ("runtime_sweep_results", "summary", "verdict"):
        assert forward[key] == reverse[key]


@pytest.mark.parametrize("check_register", [False, True])
def test_merge_cli_compares_followup_register_by_its_judgment(tmp_path, check_register):
    from tests.test_report_rejudge import (
        _add_follow_up_cycle, _boot_register_profile, _boot_register_rows,
        _save_boot_register_audit,
    )

    profile = _boot_register_profile(invariants=("boot_registers_match",) if check_register else ())
    if not check_register:
        del profile["success_criteria"]["boot_register_values"]
    reports = []
    for captured in ("0x00000007", "0x00000005"):
        rows = _boot_register_rows()
        _add_follow_up_cycle(rows[2], captured)
        _, _, report = _save_boot_register_audit(tmp_path, profile, rows)
        reports.append(report)
    if check_register:
        result = _merge_cli(tmp_path, *reports)
        assert result.returncode != 0
        assert "issue_reasons" in result.stderr
    else:
        forward = _merged_report(tmp_path, *reports)
        reverse = _merged_report(tmp_path, *reversed(reports))
        for key in ("runtime_sweep_results", "summary", "verdict"):
            assert forward[key] == reverse[key]


def test_merge_runtime_sweep_payloads_dedupes_duplicate_fault_rows() -> None:
    payload = _base_payload()
    row = {
        "fault_at": 42,
        "fault_type": "i",
        "fault_injected": True,
        "boot_outcome": "wrong_image",
        "boot_slot": "staging",
    }
    payload["runtime_sweep_results"] = [
        {"is_control": True, "boot_outcome": "success", "boot_slot": "exec"},
        row,
    ]

    merged = merge_runtime_sweep_payloads([payload, json.loads(json.dumps(payload))])

    assert merged["fault_points_tested"] == 1
    non_control = [r for r in merged["runtime_sweep_results"] if not r.get("is_control")]
    assert non_control == [row]


def test_merge_preserves_planned_mode_for_missing_slice_result() -> None:
    profile = (
        Path(__file__).resolve().parent
        / "fixtures/mram_tracker_plain_name/profile_modes.yaml"
    )
    payload_a = _base_payload()
    payload_a["profile_path"] = str(profile)
    payload_a["runtime_sweep_plan"] = [
        {"fault_at": 0, "fault_type": "w", "torn_word_mode": "untouched"},
        {"fault_at": 1, "fault_type": "w", "torn_word_mode": "programmed"},
    ]
    payload_a["runtime_sweep_results"] = [
        {
            "fault_at": 0,
            "fault_type": "w",
            "fault_injected": True,
            "status": "cut_and_judged",
            "boot_outcome": "success",
            "boot_slot": "exec",
            "mram_torn_word": "untouched",
        }
    ]
    payload_b = _base_payload()
    payload_b["profile_path"] = str(profile)
    payload_b["runtime_sweep_plan"] = [
        {"fault_at": 2, "fault_type": "w", "torn_word_mode": "uncorrectable"}
    ]
    payload_b["runtime_sweep_results"] = [
        {
            "fault_at": 2,
            "fault_type": "w",
            "fault_injected": True,
            "status": "cut_and_judged",
            "boot_outcome": "success",
            "boot_slot": "exec",
            "mram_torn_word": "uncorrectable",
        }
    ]

    merged = merge_runtime_sweep_payloads([payload_a, payload_b])

    row = merged["summary"]["runtime_sweep"]["point_counts"]["kinds"][
        "single_cut_program"
    ]
    assert merged["fault_points_tested"] == 3
    assert sum(mode["planned"] for mode in row["modes"].values()) == 3
    assert row["modes"]["programmed"] == {
        "planned": 1,
        "evaluated": 0,
        "judged": 0,
        "findings": 0,
    }
    assert not merged["summary"]["runtime_sweep"]["campaign_integrity"][
        "complete"
    ]


def test_merge_runtime_sweep_payloads_preserves_explicit_target_source() -> None:
    payload_a = _base_payload()
    payload_b = _base_payload()
    target_source = {
        "name": "example-target",
        "repository": "https://example.invalid/target",
        "revision": "4f8c0d3e2a1b9876543210fedcba0123456789ab",
    }
    payload_a["target_source"] = target_source
    payload_b["target_source"] = dict(target_source)

    merged = merge_runtime_sweep_payloads([payload_a, payload_b])

    assert merged["target_source"] == target_source


def test_merge_runtime_sweep_payloads_rejects_mismatched_target_sources() -> None:
    payload_a = _base_payload()
    payload_b = _base_payload()
    payload_a["target_source"] = {"revision": "source-a"}
    payload_b["target_source"] = {"revision": "source-b"}

    with pytest.raises(ValueError, match="different target sources"):
        merge_runtime_sweep_payloads([payload_a, payload_b])


def test_merge_runtime_sweep_payloads_preserves_rc_injection_policy() -> None:
    payload_a = _base_payload()
    payload_b = _base_payload()
    policy = {"severity_model": "availability", "return_value": 0xFFFFFFFB}
    payload_a["rc_injection_config"] = policy
    payload_b["rc_injection_config"] = dict(policy)

    merged = merge_runtime_sweep_payloads([payload_a, payload_b])

    assert merged["rc_injection_config"] == policy


def test_merge_runtime_sweep_payloads_applies_embedded_rc_availability_policy() -> None:
    payload = _base_payload()
    payload["rc_injection_config"] = {
        "severity_model": "availability",
        "require_applied": False,
    }
    payload["runtime_sweep_results"] = [
        {
            "fault_at": 1,
            "fault_type": "x",
            "fault_injected": True,
            "boot_outcome": "bus_fault",
        }
    ]

    merged = merge_runtime_sweep_payloads([payload])
    summary = merged["summary"]["runtime_sweep"]

    assert summary["issue_points"] == 1
    assert summary["bricks"] == 1


def test_merge_availability_policy_overrides_stale_dos_only_validation() -> None:
    payload = _base_payload()
    payload["rc_injection_config"] = {
        "severity_model": "availability",
        "require_applied": False,
    }
    payload["runtime_sweep_results"] = [
        {
            "fault_at": 1,
            "fault_type": "x",
            "fault_injected": True,
            "boot_outcome": "no_boot",
            "finding_validation": {
                "stage": "dismissed",
                "disposition": "dos_only",
            },
        }
    ]

    merged = merge_runtime_sweep_payloads([payload])
    summary = merged["summary"]["runtime_sweep"]

    assert summary["issue_points"] == 1
    assert summary["bricks"] == 1


def test_merge_runtime_sweep_payloads_applies_embedded_expected_outcome() -> None:
    payload = _base_payload()
    payload["expect"]["control_outcome"] = "wrong_image"
    payload["runtime_sweep_results"] = [
        {
            "fault_at": 1,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "wrong_image",
            "boot_slot": "exec",
        }
    ]

    merged = merge_runtime_sweep_payloads([payload])
    summary = merged["summary"]["runtime_sweep"]

    assert summary["issue_points"] == 0
    assert summary["recoveries"] == 1


def test_merge_runtime_sweep_payloads_rejects_mismatched_rc_policy() -> None:
    payload_a = _base_payload()
    payload_b = _base_payload()
    payload_a["rc_injection_config"] = {"severity_model": "security"}
    payload_b["rc_injection_config"] = {"severity_model": "availability"}

    with pytest.raises(ValueError, match="different RC injection policies"):
        merge_runtime_sweep_payloads([payload_a, payload_b])


def test_merge_runtime_sweep_payloads_rejects_mismatched_expectations() -> None:
    payload_a = _base_payload()
    payload_b = _base_payload()
    payload_b["expect"]["control_outcome"] = "wrong_image"

    with pytest.raises(ValueError, match="different expectations"):
        merge_runtime_sweep_payloads([payload_a, payload_b])


def test_merge_recomputes_exact_cut_expectation_without_profile_file() -> None:
    expected = {
        "e[0]": {
            "status": "cut_and_judged",
            "matched_allowed_image": "exec",
        }
    }
    payload_a = _base_payload()
    payload_a["profile_path"] = "/moved/profile.yaml"
    payload_a["verdict"] = "PASS"
    payload_a["expect"] = {
        "should_find_issues": False,
        "control_outcome": "success",
        "points": expected,
    }
    payload_a["execution"] = {
        "not_requested_expected_points": ["e[0]"],
        "require_expected_points": False,
    }
    payload_a["runtime_sweep_results"] = [
        {"is_control": True, "boot_outcome": "success", "boot_slot": "exec"},
        {
            "fault_at": 1,
            "fault_type": "w",
            "fault_injected": True,
            "status": "cut_and_judged",
            "boot_outcome": "success",
            "boot_slot": "exec",
        },
    ]

    payload_b = json.loads(json.dumps(payload_a))
    payload_b["execution"]["not_requested_expected_points"] = []
    payload_b["runtime_sweep_results"] = [
        {
            "fault_at": 0,
            "fault_type": "e",
            "operation_kind": "erase",
            "fault_injected": True,
            "status": "cut_and_judged",
            "boot_outcome": "success",
            "boot_slot": "staging",
            "signals": {"matched_allowed_image": "staging"},
        }
    ]

    merged = merge_runtime_sweep_payloads([payload_a, payload_b])

    assert merged["verdict"].startswith("FAIL")
    assert "e[0]" in merged["verdict"]
    assert "matched_allowed_image" in merged["verdict"]
    assert merged["summary"]["runtime_sweep"]["expected_points_error"]
    assert merged["execution"]["not_requested_expected_points"] == []


def test_merge_keeps_notices_from_duplicate_rows_and_sorts_producers(tmp_path):
    from script_notices import NoticeRecorder

    profile_path = tmp_path / 'profile.yaml'
    profile_path.write_text(yaml.safe_dump(_base_profile_dict()))
    a, b = NoticeRecorder(str(tmp_path)), NoticeRecorder(str(tmp_path))
    a.record('zeta')
    a.record('shared')
    b.record('alpha')
    b.record('shared')
    first = _build_saved_audit_report(profile_path)
    second = json.loads(json.dumps(first))
    first['notices'], second['notices'] = a.summary, b.summary
    merged = merge_runtime_sweep_payloads([first, second])
    assert merged['notices'] == merge_runtime_sweep_payloads([second, first])['notices']
    assert merged['notices']['entries'] == [
        {'text': 'alpha', 'calls': 1}, {'text': 'shared', 'calls': 2},
        {'text': 'zeta', 'calls': 1},
    ]

    paths = [tmp_path / 'first.json', tmp_path / 'second.json']
    for path, report in zip(paths, [first, second]):
        path.write_text(json.dumps(report))
    output = tmp_path / 'merged.json'
    completed = subprocess.run([
        sys.executable, str(Path(__file__).resolve().parents[1] / 'scripts/merge_runtime_sweep_reports.py'),
        *(str(path) for path in paths), '--output', str(output),
    ], capture_output=True, text=True)
    assert completed.returncode == 0, completed.stderr
    assert json.loads(output.read_text())['notices'] == merged['notices']
