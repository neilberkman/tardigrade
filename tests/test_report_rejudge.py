"""Acceptance tests for `tardigrade report --rejudge` (Item 218)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from tardigrade import cli
import audit_bootloader
from audit_report import (
    apply_unclassified_finding_policy,
    compute_verdict,
    summarize_runtime_sweep,
)
from profile_loader import load_profile
from rejudge_report import RejudgeError, rejudge_report
from report_security_status import attach_security_aggregate
from result_checks import annotate_result_checks


def _base_profile_dict() -> dict:
    return {
        "schema_version": 1,
        "name": "rejudge_fixture",
        "platform": "platforms/cortex_m0_mram_tracked.repl",
        "flash_backend": "mramTracker",
        "bootloader": {
            "elf": "examples/phase2_mram_parity/firmware.elf",
            "entry": 0x10000000,
        },
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20002000},
            "write_granularity": 8,
            "page_size": 0x1000,
            "slots": {
                "exec": {"base": 0x10100000, "size": 0x2000},
                "staging": {"base": 0x10102000, "size": 0x2000},
            },
        },
        "images": {"exec": "examples/phase2_mram_parity/slot.bin"},
        "success_criteria": {
            "vtor_in_slot": "exec",
            "marker_address": 0x20000100,
            "marker_value": 0x50325041,
        },
        "invariants": ["state_relations"],
        "invariant_config": {
            "state_relations": [
                {
                    "name": "same_epoch",
                    "compare": {
                        "left": {"source": "post", "path": "a.epoch"},
                        "op": "eq",
                        "right": {"source": "post", "path": "b.epoch"},
                    },
                }
            ],
        },
        "fault_sweep": {
            "mode": "runtime",
            "evaluation_mode": "execute",
            "fault_types": ["power_loss"],
            "max_writes": 4,
            "sweep_strategy": "exhaustive",
        },
        "expect": {
            "should_find_issues": True,
            "mode": "regression",
        },
        "skip_self_test": True,
    }


def _build_saved_audit_report(
    profile_path: Path,
    *,
    fail_on_unclassified: bool = False,
    rows: list | None = None,
) -> dict:
    """Build a saved audit JSON report using the exact audit annotation/summary/verdict pipeline.

    ``rows`` replaces the default control and two cuts; the first row is the control.
    """
    profile = load_profile(profile_path, repo_root=ROOT)
    control = {
        "is_control": True,
        "fault_at": -1,
        "fault_requested": -1,
        "fault_type": "control",
        "fault_injected": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "recoverable",
        "semantic_state": {"a": {"epoch": 1}, "b": {"epoch": 1}},
        "signals": {
            "vtor": "0x10100000",
            "vtor_ok": True,
            "marker_actual": "0x50325041",
            "marker_ok": True,
            "expectations_met": True,
        },
    }
    passing_cut = {
        "point_id": "w[0]",
        "fault_at": 0,
        "fault_requested": 0,
        "fault_type": "w",
        "fault_injected": True,
        "is_control": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "recoverable",
        "semantic_state": {"a": {"epoch": 2}, "b": {"epoch": 2}},
        "signals": {
            "vtor": "0x10100000",
            "vtor_ok": True,
            "marker_actual": "0x50325041",
            "marker_ok": True,
            "expectations_met": True,
        },
    }
    failing_cut = {
        "point_id": "w[3]",
        "fault_at": 3,
        "fault_requested": 3,
        "fault_type": "w",
        "fault_injected": True,
        "is_control": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "recoverable",
        "semantic_state": {"a": {"epoch": 2}, "b": {"epoch": 1}},
        "signals": {
            "vtor": "0x10100000",
            "vtor_ok": True,
            "marker_actual": "0x50325041",
            "marker_ok": True,
            "expectations_met": True,
        },
    }
    if rows is None:
        rows = [control, passing_cut, failing_cut]
    cuts = rows[1:]
    annotate_result_checks(rows, profile, repo_root=ROOT)
    sweep_summary = summarize_runtime_sweep(
        rows,
        total_writes=4,
        profile=profile,
        expected_fault_points=len(cuts),
        expected_control_points=1,
        planned_fault_types=["w"] * len(cuts),
        repo_root=ROOT,
    )
    verdict = compute_verdict(sweep_summary, profile.expect)
    if fail_on_unclassified:
        verdict = apply_unclassified_finding_policy(
            verdict,
            int(sweep_summary.get("unclassified_findings", 0) or 0),
        )
    report = {
        "engine": "renode-test",
        "profile": profile.name,
        "profile_path": str(profile_path),
        "schema_version": 1,
        "calibrated_writes": 4,
        "fault_points_tested": len(cuts),
        "verdict": verdict,
        "expect": {
            "should_find_issues": profile.expect.should_find_issues,
            "mode": profile.expect.mode,
            "control_outcome": profile.expect.control_outcome,
            "findings_per_mode": profile.expect.findings_per_mode,
            "points": profile.expect.points,
        },
        "runtime_sweep_plan": [
            {"fault_at": cut["fault_at"], "fault_type": "w", "torn_word_mode": None}
            for cut in cuts
        ],
        "runtime_sweep_results": rows,
        "summary": {"runtime_sweep": sweep_summary},
    }
    attach_security_aggregate(report)
    return report


def test_rejudge_own_report_with_own_profile_reproduces_verdict_and_counts(tmp_path: Path):
    """Acceptance test 1: rejudging an audit's report with its own profile reproduces all verdict/count fields."""
    profile_path = tmp_path / "p.yaml"
    profile_path.write_text(yaml.safe_dump(_base_profile_dict(), sort_keys=False), encoding="utf-8")
    original = _build_saved_audit_report(profile_path, fail_on_unclassified=True)
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(original), encoding="utf-8")
    rejudged_path = tmp_path / "rejudged.json"

    rc = cli.main([
        "report",
        "--rejudge",
        "--profile",
        str(profile_path),
        "--repo-root",
        str(ROOT),
        str(report_path),
        "--output",
        str(rejudged_path),
        "--fail-on-unclassified-findings",
    ])
    assert rc == 1

    rejudged = json.loads(rejudged_path.read_text(encoding="utf-8"))
    orig_rs = original["summary"]["runtime_sweep"]
    new_rs = rejudged["summary"]["runtime_sweep"]

    assert rejudged["verdict"] == original["verdict"]
    assert rejudged["summary"]["verdict_status"] == original["summary"]["verdict_status"]
    assert new_rs["issue_points"] == orig_rs["issue_points"] == 1
    assert new_rs.get("known_finding_counts") == orig_rs.get("known_finding_counts")
    assert new_rs["unclassified_findings"] == orig_rs["unclassified_findings"] == 1
    assert rejudged["summary"]["unclassified_findings"] == original["summary"]["unclassified_findings"] == 1


def _build_missing_cut_snapshot_report(profile_path: Path) -> dict:
    from test_replay_cross_check import _execute_fault_cross_check_harness

    harness = _execute_fault_cross_check_harness()
    harness["ns"]["backend"]["backend_sysbus_name"] = "sysbus.flash"
    harness["state"]["injected"] = True
    row = harness["ns"]["run_execute_fault"](0, "w")
    control = _build_saved_audit_report(profile_path)["runtime_sweep_results"][0]
    return _build_saved_audit_report(profile_path, rows=[control, row])


def test_rejudge_and_render_missing_power_cut_snapshot_as_infrastructure(tmp_path: Path):
    import xml.etree.ElementTree as ET
    from check_report_formats import validate_audit_report_schema
    from recovery_explanation import explain_recovery_failures

    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(yaml.safe_dump(_base_profile_dict(), sort_keys=False))
    report = _build_missing_cut_snapshot_report(profile_path)
    assert report["runtime_sweep_results"][1].get("error_kind") == "missing_power_cut_snapshot"
    validate_audit_report_schema(report)
    saved = tmp_path / "missing-snapshot.json"
    saved.write_text(json.dumps(report))
    output = tmp_path / "rejudged.json"
    assert cli.main([
        "report", "--rejudge", str(saved), "--profile", str(profile_path),
        "--repo-root", str(ROOT), "--output", str(output),
    ]) == 1
    rejudged = json.loads(output.read_text())
    validate_audit_report_schema(rejudged)
    row = rejudged["runtime_sweep_results"][1]
    assert row["error_kind"] == "missing_power_cut_snapshot"
    assert row["status"] == "infrastructure_failure"
    assert rejudged["summary"]["verdict_status"] == "error"
    assert row["error"] == report["runtime_sweep_results"][1]["error"]
    explain_recovery_failures(rejudged["runtime_sweep_results"], "success", None, ROOT)
    assert "failure_explanation" not in row
    junit, sarif, html = (tmp_path / name for name in ("report.xml", "report.sarif", "report.html"))
    assert cli.main([
        "report", str(output), "--profile", str(profile_path), "--repo-root", str(ROOT),
        "--junit", str(junit), "--sarif", str(sarif), "--html", str(html),
    ]) == 0
    errors = ET.parse(junit).findall(".//error")
    assert len(errors) == 1
    assert row["error"] in errors[0].get("message")
    invocation = json.loads(sarif.read_text())["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert row["error"] in html.read_text()


@pytest.mark.parametrize("severity_model", ["security", "availability"])
@pytest.mark.parametrize("followup", ["none", "failure", "success"])
def test_instruction_skip_dos_policy_preserves_audit_and_rejudge_exit_status(
    run_stubbed_audit, monkeypatch, severity_model, followup,
):
    from boot_cycle_analysis import analyze_boot_cycles
    from finding_validator import validate_runtime_findings
    from test_instruction_skip_severity import SeveritySummaryTests

    evidence = SeveritySummaryTests()
    rows = evidence.evidence_rows()

    def replay(**kwargs):
        return copy.deepcopy(next(row for row in rows if row.get("fault_at") == kwargs["fault_at"]))

    monkeypatch.setattr("finding_validator.run_single_point", replay)
    control = next(row for row in rows if row.get("is_control"))
    for row in rows:
        if row.get("is_control") or followup == "none":
            continue
        final = copy.deepcopy(control if followup == "success" else row)
        row["boot_cycles"] = evidence.observed_cycles(row, final)
        row["multi_boot_analysis"] = analyze_boot_cycles(row["boot_cycles"], requested_cycles=2)
        row["final_boot_outcome"] = final["boot_outcome"]
        row["final_boot_slot"] = final["boot_slot"]
        if followup == "success":
            row["fault_class"] = "recoverable"
    rows = [control] + [row for row in rows if not row.get("is_control")]
    profile = yaml.safe_load((ROOT / "profiles/esp_idf_ota_upgrade_instruction_skip.yaml").read_text())
    profile["fault_sweep"]["instruction_skip_config"]["severity_model"] = severity_model

    def retain_real_validation(_rows, _robot_vars):
        monkeypatch.setattr(audit_bootloader, "validate_runtime_findings", validate_runtime_findings)

    status, profile_path, path = run_stubbed_audit(profile, rows, during_sweep=retain_real_validation)
    saved = json.loads(path.read_text())
    rejudge_status, regenerated = _rejudge_saved_report(profile_path, path)
    availability = severity_model == "availability"
    assert status == (audit_bootloader.EXIT_ASSERTION_FAILURE if availability else 0)
    assert rejudge_status == (1 if availability else 0)
    for report in (saved, regenerated):
        summary = report["summary"]["runtime_sweep"]
        assert report["summary"]["verdict_status"] == ("fail" if availability else "pass")
        assert summary["issue_points"] == (2 if availability else 0)
        assert summary["bricks"] == (2 if availability and followup == "failure" else 0)
        assert summary["dos_persistent_points"] == (2 if followup == "failure" else 0)
        if followup == "failure":
            assert "2 DoS points failed again on a fault-free boot" in report["verdict"]
        for row in report["runtime_sweep_results"]:
            if not row.get("is_control"):
                assert row["finding_validation"]["disposition"] == ("confirmed" if availability else "dos_only")
                assert row["fault_class"] == {"none": "single_boot_failure", "failure": "unrecoverable", "success": "recoverable"}[followup]


def test_rejudge_exit_checks_the_complete_regenerated_verdict(tmp_path):
    from verdicts import is_pass_verdict

    saved = json.loads((ROOT / "tests/fixtures/report_formats_mram.json").read_text())
    profile_path = ROOT / saved["profile_path"]
    profile = load_profile(profile_path)
    report = rejudge_report(saved, profile, repo_root=ROOT)
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    status, regenerated = _rejudge_saved_report(profile_path, path)
    assert is_pass_verdict(regenerated["verdict"]) and status == 0

    # Rejudge regenerates the verdict, including warnings from saved telemetry.
    # Recorded warning telemetry from the historical mixed-fault loader.
    dropped = json.loads((ROOT / "tests/fixtures/dropped_fault_types_mram.json").read_text())
    dropped[0]["missing_peripheral"] += "\n"
    report["summary"]["runtime_sweep"]["dropped_fault_types"] = dropped
    path.write_text(json.dumps(report))
    status, regenerated = _rejudge_saved_report(profile_path, path)
    assert not is_pass_verdict(regenerated["verdict"])
    assert status == 1


def test_adding_matching_known_finding_class_classifies_finding_and_drops_unclassified(
    tmp_path: Path,
):
    """Acceptance test 2: adding a covering known_findings class counts it and drops unclassified_findings by 1."""
    base_data = _base_profile_dict()
    profile_path = tmp_path / "p.yaml"
    profile_path.write_text(yaml.safe_dump(base_data, sort_keys=False), encoding="utf-8")
    original = _build_saved_audit_report(profile_path, fail_on_unclassified=True)
    assert original["summary"]["verdict_status"] == "fail"
    assert original["summary"]["runtime_sweep"]["unclassified_findings"] == 1

    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(original), encoding="utf-8")

    # Add a known_findings class covering w[3]'s STATE_RELATION_VIOLATION finding.
    updated_data = copy.deepcopy(base_data)
    updated_data["known_findings"] = {
        "epoch_split_at_write_3": {
            "finding_codes": ["STATE_RELATION_VIOLATION"],
            "cut_chain": {
                "length": 1,
                "positions": {0: {"program": [3]}},
            },
        }
    }
    updated_profile = tmp_path / "p_updated.yaml"
    updated_profile.write_text(
        yaml.safe_dump(updated_data, sort_keys=False), encoding="utf-8"
    )
    rejudged_path = tmp_path / "rejudged.json"

    rc = cli.main([
        "report",
        "--rejudge",
        "--profile",
        str(updated_profile),
        "--repo-root",
        str(ROOT),
        str(report_path),
        "--output",
        str(rejudged_path),
        "--fail-on-unclassified-findings",
    ])
    assert rc == 0

    rejudged = json.loads(rejudged_path.read_text(encoding="utf-8"))
    rs = rejudged["summary"]["runtime_sweep"]
    assert rs["issue_points"] == 1
    assert rs["known_finding_counts"] == {"epoch_split_at_write_3": 1}
    assert rs["unclassified_findings"] == 0
    assert rejudged["summary"]["unclassified_findings"] == 0
    assert rejudged["summary"]["verdict_status"] == "pass"
    assert rejudged["verdict"].startswith("PASS")


def test_non_matching_known_finding_class_leaves_counts_unchanged(tmp_path: Path):
    """Acceptance test 3: a class whose positions do not match leaves counts unchanged."""
    base_data = _base_profile_dict()
    profile_path = tmp_path / "p.yaml"
    profile_path.write_text(yaml.safe_dump(base_data, sort_keys=False), encoding="utf-8")
    original = _build_saved_audit_report(profile_path, fail_on_unclassified=True)
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(original), encoding="utf-8")

    updated_data = copy.deepcopy(base_data)
    updated_data["known_findings"] = {
        "wrong_position_class": {
            "finding_codes": ["STATE_RELATION_VIOLATION"],
            "cut_chain": {
                "length": 1,
                "positions": {0: {"program": [99]}},
            },
        }
    }
    updated_profile = tmp_path / "p_mismatch.yaml"
    updated_profile.write_text(
        yaml.safe_dump(updated_data, sort_keys=False), encoding="utf-8"
    )
    rejudged_path = tmp_path / "rejudged_mismatch.json"

    rc = cli.main([
        "report",
        "--rejudge",
        "--profile",
        str(updated_profile),
        "--repo-root",
        str(ROOT),
        str(report_path),
        "--output",
        str(rejudged_path),
        "--fail-on-unclassified-findings",
    ])
    assert rc == 1

    rejudged = json.loads(rejudged_path.read_text(encoding="utf-8"))
    rs = rejudged["summary"]["runtime_sweep"]
    assert rs["issue_points"] == 1
    assert rs["known_finding_counts"] == {"wrong_position_class": 0}
    assert rs["unclassified_findings"] == 1
    assert rejudged["summary"]["unclassified_findings"] == 1
    assert rejudged["summary"]["verdict_status"] == "fail"


def test_row_stripped_of_signals_is_refused_naming_row_and_field(tmp_path: Path, capsys):
    """Acceptance test 4: a row stripped of signals is refused naming both row and field."""
    profile_path = tmp_path / "p.yaml"
    profile_path.write_text(yaml.safe_dump(_base_profile_dict(), sort_keys=False), encoding="utf-8")
    report = _build_saved_audit_report(profile_path)
    report["runtime_sweep_results"][2].pop("signals")

    report_path = tmp_path / "stripped.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    out_path = tmp_path / "out.json"

    with pytest.raises(SystemExit) as exc_info:
        cli.main([
            "report",
            "--rejudge",
            "--profile",
            str(profile_path),
            "--repo-root",
            str(ROOT),
            str(report_path),
            "--output",
            str(out_path),
        ])
    assert exc_info.value.code != 0
    err = capsys.readouterr().err
    assert "runtime_sweep_results[2]" in err
    assert "w[3]" in err
    assert "signals" in err
    assert not out_path.exists()


def test_rejudge_reapplies_success_criteria_and_invariant_config(tmp_path: Path):
    """Rejudging re-applies updated success_criteria and invariant_config without booting."""
    base_data = _base_profile_dict()
    profile_path = tmp_path / "p.yaml"
    profile_path.write_text(yaml.safe_dump(base_data, sort_keys=False), encoding="utf-8")
    original = _build_saved_audit_report(profile_path)

    # Relax invariant_config to op: ge (2 >= 1 holds) and expect should_find_issues: false.
    relaxed_data = copy.deepcopy(base_data)
    relaxed_data["invariant_config"]["state_relations"][0]["compare"]["op"] = "ge"
    relaxed_data["expect"]["should_find_issues"] = False
    relaxed_profile = tmp_path / "p_relaxed.yaml"
    relaxed_profile.write_text(
        yaml.safe_dump(relaxed_data, sort_keys=False), encoding="utf-8"
    )
    rejudged = rejudge_report(
        original,
        load_profile(relaxed_profile, repo_root=ROOT),
        repo_root=ROOT,
    )
    assert rejudged["summary"]["runtime_sweep"]["issue_points"] == 0
    assert rejudged["summary"]["verdict_status"] == "pass"
    assert "invariant_violations" not in rejudged["runtime_sweep_results"][2]

    # Tighten marker_value so previously passing w[0] now fails marker check.
    strict_marker = copy.deepcopy(relaxed_data)
    strict_marker["success_criteria"]["marker_value"] = 0xDEADBEEF
    strict_profile = tmp_path / "p_strict_marker.yaml"
    strict_profile.write_text(
        yaml.safe_dump(strict_marker, sort_keys=False), encoding="utf-8"
    )
    rejudged_marker = rejudge_report(
        original,
        load_profile(strict_profile, repo_root=ROOT),
        repo_root=ROOT,
    )
    assert rejudged_marker["summary"]["runtime_sweep"]["issue_points"] == 2
    assert rejudged_marker["runtime_sweep_results"][1]["boot_outcome"] == "criteria_unmet"
    assert rejudged_marker["summary"]["verdict_status"] == "fail"

    # Adding a criterion whose evidence is absent from signals refuses naming row and field.
    missing_ev = copy.deepcopy(base_data)
    missing_ev["success_criteria"]["pc_in_slot"] = "exec"
    missing_profile = tmp_path / "p_missing_pc.yaml"
    missing_profile.write_text(
        yaml.safe_dump(missing_ev, sort_keys=False), encoding="utf-8"
    )
    with pytest.raises(RejudgeError) as exc_info:
        rejudge_report(
            original,
            load_profile(missing_profile, repo_root=ROOT),
            repo_root=ROOT,
        )
    assert "runtime_sweep_results[0]" in str(exc_info.value)
    assert "signals.pc_ok" in str(exc_info.value)


def test_rejudge_fails_a_report_whose_control_assertion_path_is_absent(tmp_path: Path):
    """An unobservable ``semantic_assertions.control`` path fails the saved and the rejudged verdict."""
    profile_dict = _base_profile_dict()
    profile_dict.pop("invariants")
    profile_dict.pop("invariant_config")
    profile_dict["success_criteria"] = {"vtor_in_slot": "exec"}
    profile_dict["semantic_assertions"] = {
        "control": {"semantic_state.records.key1": 1}
    }
    profile_dict["expect"] = {"should_find_issues": False, "mode": "regression"}
    profile_path = tmp_path / "p.yaml"
    profile_path.write_text(yaml.safe_dump(profile_dict, sort_keys=False), encoding="utf-8")
    profile = load_profile(profile_path, repo_root=ROOT)

    def _signals() -> dict:
        return {"vtor": "0x10100000", "vtor_ok": True, "expectations_met": True}

    rows = [
        {
            "is_control": True,
            "fault_at": -1,
            "fault_requested": -1,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "semantic_state": {"records": {}},
            "signals": _signals(),
        }
    ]
    for index in range(2):
        rows.append(
            {
                "point_id": "w[{}]".format(index),
                "fault_at": index,
                "fault_requested": index,
                "fault_type": "w",
                "fault_injected": True,
                "is_control": False,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "semantic_state": {"records": {}},
                "signals": _signals(),
            }
        )
    annotate_result_checks(rows, profile, repo_root=ROOT)
    sweep_summary = summarize_runtime_sweep(
        rows,
        total_writes=4,
        profile=profile,
        expected_fault_points=2,
        expected_control_points=1,
        planned_fault_types=["w", "w"],
        repo_root=ROOT,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    verdict = compute_verdict(sweep_summary, profile.expect)
    assert verdict == "FAIL \u2014 control checks failed"
    report = {
        "engine": "renode-test",
        "profile": profile.name,
        "profile_path": str(profile_path),
        "schema_version": 1,
        "calibrated_writes": 4,
        "fault_points_tested": 2,
        "verdict": verdict,
        "expect": {
            "should_find_issues": False,
            "mode": "regression",
            "control_outcome": "success",
            "findings_per_mode": False,
            "points": {},
        },
        "runtime_sweep_plan": [
            {"fault_at": 0, "fault_type": "w", "torn_word_mode": None},
            {"fault_at": 1, "fault_type": "w", "torn_word_mode": None},
        ],
        "runtime_sweep_results": rows,
        "summary": {"runtime_sweep": sweep_summary},
    }
    attach_security_aggregate(report)
    assert report["security_aggregate"]["status"] != "CLEAN"
    assert report["summary"]["verdict_status"] == "fail"

    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    rejudged_path = tmp_path / "rejudged.json"
    rc = cli.main([
        "report",
        "--rejudge",
        "--profile",
        str(profile_path),
        "--repo-root",
        str(ROOT),
        str(report_path),
        "--output",
        str(rejudged_path),
    ])
    assert rc == 1
    rejudged = json.loads(rejudged_path.read_text(encoding="utf-8"))
    assert rejudged["verdict"] == "FAIL \u2014 control checks failed"
    assert rejudged["summary"]["runtime_sweep"]["control"]["issue_count"] == 1
    assert rejudged["security_aggregate"]["status"] != "CLEAN"


# ---------------------------------------------------------------------------
# A saved report yields the verdict its audit printed
# ---------------------------------------------------------------------------


def _live_profile_dict(expect: dict | None = None) -> dict:
    return {
        "schema_version": 1,
        "name": "live_verdict_parity",
        "description": "stubbed audit used to compare live and rejudged verdicts",
        "platform": "platforms/cortex_m0_nvm.repl",
        "flash_backend": "nvm_ctrl",
        "bootloader": {
            "elf": "examples/vulnerable_ota/firmware.elf",
            "entry": 0x10000000,
        },
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20020000},
            "write_granularity": 8,
            "slots": {
                "exec": {"base": 0x10000000, "size": 0x38000},
                "staging": {"base": 0x10038000, "size": 0x38000},
            },
        },
        "images": {"staging": "examples/vulnerable_ota/firmware.bin"},
        "success_criteria": {"vtor_in_slot": "exec"},
        "fault_sweep": {
            "mode": "runtime",
            "max_writes": 2,
            "max_writes_cap": 2,
            "run_duration": "0.01",
        },
        "expect": expect or {"should_find_issues": False},
    }


def _live_rows(outcomes: tuple = ("success", "success")) -> list:
    def _row(**fields) -> dict:
        booted = fields["boot_outcome"] == "success"
        return {
            "boot_slot": "exec" if booted else None,
            "signals": {
                "vtor": "0x10000000" if booted else "0x00000000",
                "vtor_ok": booted,
                "expectations_met": booted,
            },
            **fields,
        }

    rows = [
        _row(
            is_control=True,
            fault_at=-1,
            fault_requested=-1,
            fault_type="control",
            fault_injected=False,
            boot_outcome="success",
        )
    ]
    for index, outcome in enumerate(outcomes):
        rows.append(
            _row(
                is_control=False,
                fault_at=index,
                fault_requested=index,
                fault_type="w",
                fault_injected=True,
                boot_outcome=outcome,
            )
        )
    return rows


@pytest.fixture
def run_stubbed_audit(monkeypatch, tmp_path):
    """Run ``audit_bootloader.main`` with only the emulator-facing stages stubbed.

    Planning and the sweep return fixed rows.  Result annotation, the sweep
    summary, verdict assembly and report writing are the audit's own code, so
    the saved report is the one a live audit writes.
    """

    def _run(profile_dict: dict, rows: list, *extra_argv: str, geometry=None,
             during_sweep=None, execute_multi_fault=False, runtime_sweep=None):
        profile_path = tmp_path / "profile.yaml"
        profile_path.write_text(
            yaml.safe_dump(profile_dict, sort_keys=False), encoding="utf-8"
        )
        fault_rows = [row for row in rows if not row.get("is_control")]
        monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda value: value)
        monkeypatch.setattr(audit_bootloader, "_common_robot_vars", lambda *a, **k: list(k.get("extra_robot_vars", ())))
        monkeypatch.setattr(
            audit_bootloader, "validate_runtime_fault_mode_compat", lambda *a, **k: None
        )
        monkeypatch.setattr(
            audit_bootloader,
            "validate_compiled_flash_map",
            lambda *a, **k: dict(geometry or {"status": "ok"}),
        )
        monkeypatch.setattr(
            audit_bootloader,
            "build_fault_plan",
            lambda **k: audit_bootloader.FaultPlan(
                fault_points=[row["fault_at"] for row in fault_rows],
                fault_types_list=[row["fault_type"] for row in fault_rows],
                heuristic_summary={},
                swap_progress_summary=None,
                security_state_erase_summary=None,
                clustered_bit_count=0,
            ),
        )
        def sweep(**kwargs):
            if during_sweep is not None:
                during_sweep(rows, kwargs["robot_vars"])
            return copy.deepcopy(rows)
        monkeypatch.setattr(audit_bootloader, "run_runtime_sweep", runtime_sweep or sweep)
        monkeypatch.setattr(audit_bootloader, "annotate_clean_trace", lambda *a, **k: None)
        monkeypatch.setattr(
            audit_bootloader, "summarize_calibration_coverage", lambda *a, **k: {}
        )
        monkeypatch.setattr(
            audit_bootloader, "validate_runtime_findings", lambda *a, **k: None
        )
        if not execute_multi_fault:
            monkeypatch.setattr(
                audit_bootloader,
                "run_multi_fault_phase",
                lambda **k: audit_bootloader.MultiFaultPhaseResult(),
            )
        monkeypatch.setattr(audit_bootloader, "git_metadata", lambda *a, **k: {})
        # Each state-fuzz scenario boots once; every such boot fails here.
        monkeypatch.setattr(
            audit_bootloader,
            "run_single_point",
            lambda **k: {
                "fault_at": 0,
                "fault_type": "control",
                "fault_injected": False,
                "boot_outcome": "no_boot",
                "boot_slot": None,
                "signals": {
                    "vtor": "0x00000000",
                    "vtor_ok": False,
                    "expectations_met": False,
                },
            },
        )
        report_path = tmp_path / "report.json"
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "audit_bootloader.py",
                "--profile",
                str(profile_path),
                "--output",
                str(report_path),
                *extra_argv,
            ],
        )
        exit_status = audit_bootloader.main()
        return exit_status, profile_path, report_path

    return _run


def _rejudge_saved_report(profile_path: Path, report_path: Path, *extra_argv: str):
    rejudged_path = report_path.with_name("rejudged-" + report_path.name)
    exit_status = cli.main([
        "report",
        "--rejudge",
        "--profile",
        str(profile_path),
        "--repo-root",
        str(ROOT),
        str(report_path),
        "--output",
        str(rejudged_path),
        *extra_argv,
    ])
    return exit_status, json.loads(rejudged_path.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("expect", "outcomes", "audit_flags", "live_exit", "verdict", "cause_ids"),
    [
        (
            {"should_find_issues": False},
            ("success", "success"),
            (),
            0,
            "PASS \u2014 whole-device layout not assessed",
            [],
        ),
        (
            {"should_find_issues": False},
            ("success", "success"),
            ("--require-complete-state-search",),
            audit_bootloader.EXIT_ASSERTION_FAILURE,
            "FAIL \u2014 complete state-search policy: recovery_state_search is missing",
            ["complete_state_search_policy"],
        ),
        (
            {"should_find_issues": True},
            ("no_boot", "success"),
            ("--fail-on-unclassified-findings",),
            audit_bootloader.EXIT_ASSERTION_FAILURE,
            "FAIL \u2014 1 unclassified finding state(s)",
            ["unclassified_findings"],
        ),
        (
            {"should_find_issues": False},
            ("no_boot", "success"),
            (),
            audit_bootloader.EXIT_ASSERTION_FAILURE,
            "FAIL \u2014 found 1 issue points (1 boot mismatches, 0 semantic, 0 invariant)",
            ["sweep_findings"],
        ),
    ],
)
def test_rejudge_reproduces_the_live_audit_verdict_without_repeating_its_flags(
    run_stubbed_audit, expect, outcomes, audit_flags, live_exit, verdict, cause_ids
):
    exit_status, profile_path, report_path = run_stubbed_audit(
        _live_profile_dict(expect), _live_rows(outcomes), *audit_flags
    )
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert exit_status == live_exit
    assert saved["verdict"] == verdict

    rejudge_exit, rejudged = _rejudge_saved_report(profile_path, report_path)
    assert rejudged["verdict"] == saved["verdict"]
    assert rejudged["summary"]["verdict_status"] == saved["summary"]["verdict_status"]
    assert rejudge_exit == (0 if not cause_ids else 1)

    assert [cause["id"] for cause in saved["summary"]["verdict_causes"]] == cause_ids
    assert rejudged["summary"]["verdict_causes"] == saved["summary"]["verdict_causes"]
    assert saved["execution"]["require_complete_state_search"] is (
        "--require-complete-state-search" in audit_flags
    )
    assert saved["execution"]["fail_on_unclassified_findings"] is (
        "--fail-on-unclassified-findings" in audit_flags
    )


def test_rejudge_can_add_a_policy_the_audit_did_not_run(run_stubbed_audit):
    _exit, profile_path, report_path = run_stubbed_audit(
        _live_profile_dict(), _live_rows()
    )
    rejudge_exit, rejudged = _rejudge_saved_report(
        profile_path, report_path, "--require-complete-state-search"
    )
    assert rejudge_exit == 1
    assert rejudged["verdict"] == (
        "FAIL \u2014 complete state-search policy: recovery_state_search is missing"
    )
    assert rejudged["summary"]["verdict_causes"] == [
        {
            "id": "complete_state_search_policy",
            "reason": "recovery_state_search is missing",
        }
    ]

    # The rejudged report records the added policy, so it stays in force.
    assert rejudged["execution"]["require_complete_state_search"] is True
    rejudged_path = report_path.with_name("rejudged-" + report_path.name)
    again_exit, again = _rejudge_saved_report(profile_path, rejudged_path)
    assert again_exit == 1
    assert again["verdict"] == rejudged["verdict"]


# ---------------------------------------------------------------------------
# Boot register values are rejudged from the saved register snapshot
# ---------------------------------------------------------------------------


def _boot_register_profile(
    expected: int = 0x00000007, *, invariants: tuple = ("boot_registers_match",)
) -> dict:
    # Registers are captured when the CPU runs, so the profile is an
    # execute-mode one.
    profile = _base_profile_dict()
    del profile["invariant_config"]
    profile.update(
        name="boot_register_rejudge",
        boot_registers=[{"address": 0xE000ED94, "name": "mpu_ctrl"}],
        success_criteria={
            "vtor_in_slot": "exec",
            "boot_register_values": {"mpu_ctrl": expected},
        },
        invariants=list(invariants),
        expect={"should_find_issues": False},
    )
    return profile


def _boot_register_rows(
    outcomes: tuple = ("success", "success"),
    captured: tuple = ("0x00000007", "0x00000007", "0x00000007"),
) -> list:
    """Control and cut rows; ``captured[i]`` is row i's register, None for no snapshot."""
    rows = _live_rows(outcomes)
    for row, value in zip(rows, captured, strict=True):
        if row["boot_outcome"] == "success":
            row["signals"]["vtor"] = "0x10100000"
        if value is not None:
            row["signals"]["boot_register_snapshot"] = {"mpu_ctrl": value}
    return rows


def _save_boot_register_audit(tmp_path: Path, profile_dict: dict, rows: list):
    """Write the profile and the report its audit saves for ``rows``."""
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        yaml.safe_dump(profile_dict, sort_keys=False), encoding="utf-8"
    )
    saved = _build_saved_audit_report(profile_path, rows=rows)
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(saved), encoding="utf-8")
    return profile_path, report_path, saved


def _invariant_violation_names(report: dict) -> list:
    return [
        [violation["name"] for violation in row.get("invariant_violations", [])]
        for row in report["runtime_sweep_results"]
    ]


def test_rejudge_accepts_matching_boot_registers_as_the_audit_did(tmp_path: Path):
    profile_path, report_path, saved = _save_boot_register_audit(
        tmp_path, _boot_register_profile(), _boot_register_rows()
    )
    assert saved["verdict"].startswith("PASS")

    rejudge_exit, rejudged = _rejudge_saved_report(profile_path, report_path)
    assert rejudge_exit == 0
    assert rejudged["verdict"].startswith(saved["verdict"])
    assert _invariant_violation_names(rejudged) == [[], [], []]


def test_rejudge_reports_the_boot_register_mismatch_the_audit_reported(tmp_path: Path):
    profile_path, report_path, saved = _save_boot_register_audit(
        tmp_path,
        _boot_register_profile(),
        _boot_register_rows(captured=("0x00000007", "0x00000007", "0x00000000")),
    )
    assert saved["verdict"].startswith("FAIL")
    assert _invariant_violation_names(saved) == [[], [], ["boot_registers_match"]]

    rejudge_exit, rejudged = _rejudge_saved_report(profile_path, report_path)
    assert rejudge_exit == 1
    assert rejudged["verdict"] == saved["verdict"]
    assert _invariant_violation_names(rejudged) == _invariant_violation_names(saved)


def test_rejudge_compares_saved_boot_registers_with_a_changed_expected_value(
    tmp_path: Path,
):
    _profile_path, report_path, saved = _save_boot_register_audit(
        tmp_path, _boot_register_profile(), _boot_register_rows()
    )
    assert saved["verdict"].startswith("PASS")

    changed = tmp_path / "changed.yaml"
    changed.write_text(
        yaml.safe_dump(_boot_register_profile(expected=0x00000005), sort_keys=False),
        encoding="utf-8",
    )
    rejudge_exit, rejudged = _rejudge_saved_report(changed, report_path)
    assert rejudge_exit == 1
    assert rejudged["verdict"].startswith("FAIL")
    assert _invariant_violation_names(rejudged) == [["boot_registers_match"]] * 3
    violation = rejudged["runtime_sweep_results"][1]["invariant_violations"][0]
    assert violation["details"]["mismatches"] == [
        {"register": "mpu_ctrl", "expected": "0x00000005", "actual": "0x00000007"}
    ]


def test_rejudge_refuses_a_booted_row_without_its_boot_register_snapshot(
    tmp_path: Path, capsys
):
    profile_path, report_path, _saved = _save_boot_register_audit(
        tmp_path,
        _boot_register_profile(),
        _boot_register_rows(captured=("0x00000007", "0x00000007", None)),
    )

    with pytest.raises(SystemExit) as exc_info:
        _rejudge_saved_report(profile_path, report_path)
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert "runtime_sweep_results[2]" in err
    assert "missing required field 'signals.boot_register_snapshot'" in err
    assert "success_criteria.boot_register_values" in err
    assert not report_path.with_name("rejudged-" + report_path.name).exists()


def test_rejudge_asks_no_boot_register_snapshot_of_a_row_that_did_not_boot(
    tmp_path: Path,
):
    profile = _boot_register_profile()
    profile["expect"] = {"should_find_issues": True}
    profile_path, report_path, saved = _save_boot_register_audit(
        tmp_path,
        profile,
        _boot_register_rows(
            outcomes=("no_boot", "success"),
            captured=("0x00000007", None, "0x00000007"),
        ),
    )
    assert saved["verdict"].startswith("PASS")

    rejudge_exit, rejudged = _rejudge_saved_report(profile_path, report_path)
    assert rejudge_exit == 0
    assert rejudged["verdict"].startswith(saved["verdict"])
    assert _invariant_violation_names(rejudged) == [[], [], []]


def test_rejudge_asks_for_the_boot_register_snapshot_of_a_row_it_makes_a_success_again(
    tmp_path: Path, capsys
):
    profile_path, report_path, _saved = _save_boot_register_audit(
        tmp_path,
        _boot_register_profile(),
        _boot_register_rows(captured=("0x00000007", "0x00000007", None)),
    )
    # The cut without a snapshot is first rejudged to a failed vtor check, so it
    # is not a success and is not asked for its registers.
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["runtime_sweep_results"][2]["signals"]["vtor"] = "0x10102000"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    rejudge_exit, unmet = _rejudge_saved_report(profile_path, report_path)
    assert rejudge_exit == 1
    assert [row["boot_outcome"] for row in unmet["runtime_sweep_results"]] == [
        "success",
        "success",
        "criteria_unmet",
    ]

    # A profile that accepts either slot makes it a success again, and its
    # registers are then judged.
    either_slot = _boot_register_profile()
    either_slot["success_criteria"]["vtor_in_slot"] = "any"
    either_slot_path = tmp_path / "either_slot.yaml"
    either_slot_path.write_text(
        yaml.safe_dump(either_slot, sort_keys=False), encoding="utf-8"
    )
    unmet_path = report_path.with_name("rejudged-" + report_path.name)
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc_info:
        _rejudge_saved_report(either_slot_path, unmet_path)
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert "runtime_sweep_results[2]" in err
    assert "missing required field 'signals.boot_register_snapshot'" in err


def test_rejudge_asks_for_the_boot_register_snapshot_under_the_strict_preset(
    tmp_path: Path, capsys
):
    _profile_path, report_path, _saved = _save_boot_register_audit(
        tmp_path,
        _boot_register_profile(),
        _boot_register_rows(captured=("0x00000007", "0x00000007", None)),
    )
    # The preset runs boot_registers_match without naming it.  Its other
    # invariants need write evidence these rows do not carry, so only the
    # rejudge uses it.
    strict = tmp_path / "strict.yaml"
    strict.write_text(
        yaml.safe_dump(_boot_register_profile(invariants=("strict",)), sort_keys=False),
        encoding="utf-8",
    )

    with pytest.raises(SystemExit) as exc_info:
        _rejudge_saved_report(strict, report_path)
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert "runtime_sweep_results[2]" in err
    assert "missing required field 'signals.boot_register_snapshot'" in err


def _add_follow_up_cycle(row: dict, captured) -> None:
    """Record a second successful boot on ``row``; ``captured`` None for no snapshot."""
    follow_up = {"vtor": "0x10100000", "vtor_ok": True, "followup_cycle": 1}
    if captured is not None:
        follow_up["boot_register_snapshot"] = {"mpu_ctrl": captured}
    row["boot_cycles"] = [
        {
            "cycle": 0,
            "boot_outcome": row["boot_outcome"],
            "boot_slot": row["boot_slot"],
            "signals": dict(row["signals"]),
        },
        {"cycle": 1, "boot_outcome": "success", "boot_slot": "exec", "signals": follow_up},
    ]


def test_rejudge_reports_a_follow_up_cycle_register_mismatch_as_the_audit_did(
    tmp_path: Path,
):
    rows = _boot_register_rows()
    _add_follow_up_cycle(rows[2], "0x00000005")
    profile_path, report_path, saved = _save_boot_register_audit(
        tmp_path, _boot_register_profile(), rows
    )
    assert saved["verdict"].startswith("FAIL")
    assert _invariant_violation_names(saved) == [[], [], ["boot_registers_match"]]

    rejudge_exit, rejudged = _rejudge_saved_report(profile_path, report_path)
    assert rejudge_exit == 1
    assert rejudged["verdict"] == saved["verdict"]
    assert _invariant_violation_names(rejudged) == _invariant_violation_names(saved)
    violation = rejudged["runtime_sweep_results"][2]["invariant_violations"][0]
    assert violation["description"].endswith(
        "mpu_ctrl: expected 0x00000007, got 0x00000005 (boot cycle 1)"
    )


def test_rejudge_refuses_a_booted_follow_up_cycle_without_its_boot_register_snapshot(
    tmp_path: Path, capsys
):
    rows = _boot_register_rows()
    _add_follow_up_cycle(rows[2], None)
    profile_path, report_path, _saved = _save_boot_register_audit(
        tmp_path, _boot_register_profile(), rows
    )

    with pytest.raises(SystemExit) as exc_info:
        _rejudge_saved_report(profile_path, report_path)
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert "runtime_sweep_results[2]" in err
    assert (
        "missing required field 'boot_cycles[1].signals.boot_register_snapshot'"
    ) in err
    assert "success_criteria.boot_register_values" in err
    assert not report_path.with_name("rejudged-" + report_path.name).exists()


def test_rejudge_refuses_a_profile_whose_boot_register_values_no_invariant_compares(
    tmp_path: Path, capsys
):
    _profile_path, report_path, _saved = _save_boot_register_audit(
        tmp_path, _boot_register_profile(), _boot_register_rows()
    )
    uncompared = tmp_path / "uncompared.yaml"
    uncompared.write_text(
        yaml.safe_dump(_boot_register_profile(invariants=()), sort_keys=False),
        encoding="utf-8",
    )

    with pytest.raises(SystemExit) as exc_info:
        _rejudge_saved_report(uncompared, report_path)
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert (
        "success_criteria.boot_register_values requires boot_registers_match "
        "under invariants"
    ) in err
    assert not report_path.with_name("rejudged-" + report_path.name).exists()


_STATE_FUZZER = {
    "enabled": True,
    "iterations": 4,
    "seed": 0,
    "metadata_model": "ab_replica",
}


def _state_fuzz_profile(expect: dict, *, capped_writes: bool = False) -> dict:
    profile = _live_profile_dict(expect)
    profile["state_fuzzer"] = dict(_STATE_FUZZER)
    if capped_writes:
        # More writes than the cap allows leaves the tail uncut and warns.
        profile["fault_sweep"]["max_writes"] = 10
    return profile


def test_state_fuzz_findings_fail_a_clean_profile_and_rejudge_agrees(run_stubbed_audit):
    exit_status, profile_path, report_path = run_stubbed_audit(
        _state_fuzz_profile({"should_find_issues": False}), _live_rows()
    )
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    findings = saved["summary"]["state_fuzz"]["findings"]
    assert findings > 0
    assert len(saved["state_fuzz_results"]) == _STATE_FUZZER["iterations"]
    assert exit_status == audit_bootloader.EXIT_ASSERTION_FAILURE
    assert saved["verdict"] == (
        "FAIL \u2014 auxiliary campaigns found {} issues".format(findings)
    )

    rejudge_exit, rejudged = _rejudge_saved_report(profile_path, report_path)
    assert rejudge_exit == 1
    assert rejudged["verdict"] == saved["verdict"]

    assert saved["summary"]["verdict_causes"] == [
        {
            "id": "auxiliary_findings",
            "reason": "auxiliary campaigns found {} issues".format(findings),
            "count": findings,
            "campaigns": {"state_fuzz": findings},
        }
    ]
    assert rejudged["summary"]["verdict_causes"] == saved["summary"]["verdict_causes"]


def test_state_fuzz_findings_satisfy_only_the_expectation_of_findings(run_stubbed_audit):
    """Auxiliary findings stand in for "found none"; a warning stays in the verdict."""
    exit_status, profile_path, report_path = run_stubbed_audit(
        _state_fuzz_profile({"should_find_issues": True}, capped_writes=True),
        _live_rows(),
    )
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert saved["summary"]["runtime_sweep"]["issue_points"] == 0
    assert saved["summary"]["state_fuzz"]["findings"] > 0
    assert exit_status == 0
    assert saved["verdict"] == (
        "PASS (WARNING: writes 2..9 not cut: max_writes_cap)"
        " \u2014 whole-device layout not assessed"
    )
    assert saved["summary"]["verdict_causes"] == []
    assert saved["summary"]["has_warnings"] is True
    assert saved["summary"]["runtime_sweep"]["writes_cap"] == {"calibrated": 10, "cap": 2}

    rejudge_exit, rejudged = _rejudge_saved_report(profile_path, report_path)
    assert rejudge_exit == 0
    assert rejudged["verdict"] == saved["verdict"]


def test_state_fuzz_findings_do_not_clear_a_failed_policy(run_stubbed_audit):
    """Another failing source keeps the verdict failing, with its reason and the warning."""
    exit_status, profile_path, report_path = run_stubbed_audit(
        _state_fuzz_profile({"should_find_issues": True}, capped_writes=True),
        _live_rows(),
        "--require-complete-state-search",
    )
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert saved["summary"]["state_fuzz"]["findings"] > 0
    assert exit_status == audit_bootloader.EXIT_ASSERTION_FAILURE
    assert saved["verdict"] == (
        "FAIL \u2014 complete state-search policy: recovery_state_search is missing"
        " (WARNING: writes 2..9 not cut: max_writes_cap)"
    )
    assert saved["summary"]["verdict_causes"] == [
        {
            "id": "complete_state_search_policy",
            "reason": "recovery_state_search is missing",
        }
    ]

    rejudge_exit, rejudged = _rejudge_saved_report(profile_path, report_path)
    assert rejudge_exit == 1
    assert rejudged["verdict"] == saved["verdict"]
    assert rejudged["summary"]["verdict_causes"] == saved["summary"]["verdict_causes"]


def test_state_fuzz_findings_do_not_supply_a_required_issue_reason(run_stubbed_audit):
    exit_status, _profile_path, report_path = run_stubbed_audit(
        _state_fuzz_profile(
            {"should_find_issues": True, "required_issue_reasons": ["boot_outcome"]}
        ),
        _live_rows(),
    )
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert saved["summary"]["state_fuzz"]["findings"] > 0
    assert exit_status == audit_bootloader.EXIT_ASSERTION_FAILURE
    assert saved["verdict"] == "FAIL \u2014 required issue reason boot_outcome not found"
    assert [cause["id"] for cause in saved["summary"]["verdict_causes"]] == [
        "required_issue_reason_missing"
    ]


def _clean_live_report(run_stubbed_audit, profile_dict: dict | None = None):
    exit_status, profile_path, report_path = run_stubbed_audit(
        profile_dict or _live_profile_dict(), _live_rows()
    )
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert exit_status == 0
    assert saved["verdict"] == "PASS \u2014 whole-device layout not assessed"
    return profile_path, report_path, saved


def _terminal_error_campaign(*, escaped: bool, control_terminal: bool = True):
    """Evaluate one terminal-error candidate with the audit's own evaluator."""
    from terminal_error_escape import (
        TerminalCallsite,
        TerminalDiscovery,
        evaluate_terminal_error_differential,
    )

    identity = "a" * 64
    discovery = TerminalDiscovery(
        candidates=[
            TerminalCallsite(
                "reject", "process_candidate", "reject_request", 0x1000,
                b"\x00\xf0\x00\xf8", "bl #0x1004", "direct_call",
            )
        ]
    )
    control = {
        "is_control": True,
        "fault_at": -1,
        "fault_type": "control",
        "fault_injected": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "signals": {
            "terminal_error_snapshot_hash": identity,
            "terminal_error_artifact_hash": identity,
            "terminal_error_paths": {
                "reject": {
                    "callsite_reached": True,
                    "control_terminal": control_terminal,
                },
            },
        },
    }
    fault = {
        "is_control": False,
        "fault_at": 0x1000,
        "fault_address": "0x1000",
        "fault_type": "i:0x1000",
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "signals": {
            "terminal_error_snapshot_hash": identity,
            "terminal_error_artifact_hash": identity,
            "terminal_error_escaped": escaped,
            "terminal_error_paths": {
                "reject": {"fault_applied": True, "forbidden_sink_reached": escaped},
            },
        },
    }
    summary = evaluate_terminal_error_differential(discovery, control, [fault])
    return summary, [control, fault]


@pytest.mark.parametrize(
    ("campaign_kwargs", "verdict", "cause_id"),
    [
        (
            {"escaped": True},
            "FAIL \u2014 terminal-error path escaped",
            "terminal_error",
        ),
        (
            {"escaped": False, "control_terminal": False},
            "INCONCLUSIVE \u2014 terminal-error campaign infrastructure failure",
            "terminal_error_infrastructure",
        ),
    ],
)
def test_rejudge_evaluates_the_saved_terminal_error_campaign(
    run_stubbed_audit, campaign_kwargs, verdict, cause_id
):
    profile_path, report_path, saved = _clean_live_report(run_stubbed_audit)
    summary, rows = _terminal_error_campaign(**campaign_kwargs)
    assert bool(summary["findings"]) is (cause_id == "terminal_error")
    saved["summary"]["terminal_error_campaign"] = summary
    saved["terminal_error_results"] = rows
    report_path.write_text(json.dumps(saved), encoding="utf-8")

    rejudge_exit, rejudged = _rejudge_saved_report(profile_path, report_path)
    assert rejudge_exit == 1
    assert rejudged["verdict"] == verdict
    assert [cause["id"] for cause in rejudged["summary"]["verdict_causes"]] == [cause_id]


def test_rejudge_evaluates_saved_fuzz_crash_regressions(run_stubbed_audit):
    profile_path, report_path, saved = _clean_live_report(run_stubbed_audit)
    # The rows and summary carry the fields run_fuzz_crash_campaign records
    # for one converted crash whose regression audit did not pass.
    saved["fuzz_crash_results"] = [
        {
            "crash_file": "crash-0001",
            "sha256": "c" * 64,
            "generated_profile": "fuzz_regression_cccccccccccc.yaml",
            "returncode": 0,
            "verdict": "FAIL \u2014 found 1 issue points (1 boot mismatches, 0 semantic, 0 invariant)",
            "security_finding": False,
            "summary": {},
        }
    ]
    saved["summary"]["fuzz_crash"] = {
        "status": "completed",
        "crash_dir": "crashes",
        "generated_profiles": 1,
        "security_findings": 0,
        "results": 1,
    }
    report_path.write_text(json.dumps(saved), encoding="utf-8")

    rejudge_exit, rejudged = _rejudge_saved_report(profile_path, report_path)
    assert rejudge_exit == 1
    assert rejudged["verdict"] == (
        "FAIL \u2014 fuzz-crash regression failed: FAIL \u2014 found 1 issue points "
        "(1 boot mismatches, 0 semantic, 0 invariant)"
    )
    assert [cause["id"] for cause in rejudged["summary"]["verdict_causes"]] == [
        "fuzz_crash_regression"
    ]


def test_rejudge_names_state_fuzz_rows_missing_from_the_report(run_stubbed_audit):
    _exit, profile_path, report_path = run_stubbed_audit(
        _state_fuzz_profile({"should_find_issues": True}), _live_rows()
    )
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert saved["verdict"].startswith("PASS")
    del saved["state_fuzz_results"]
    report_path.write_text(json.dumps(saved), encoding="utf-8")

    rejudge_exit, rejudged = _rejudge_saved_report(profile_path, report_path)
    assert rejudge_exit == 1
    assert rejudged["verdict"].startswith(
        "INCONCLUSIVE \u2014 cannot re-evaluate state_fuzz_results"
    )
    missing = [
        cause
        for cause in rejudged["summary"]["verdict_causes"]
        if cause["id"] == "verdict_input_missing"
    ]
    assert [cause["inputs"] for cause in missing] == [["state_fuzz_results"]]


def test_rejudge_names_a_terminal_error_campaign_the_report_does_not_hold(
    run_stubbed_audit, tmp_path
):
    """A profile that declares terminal error paths needs the campaign's summary."""
    _profile_path, report_path, _saved = _clean_live_report(run_stubbed_audit)
    declared = _live_profile_dict()
    declared["terminal_error_paths"] = [
        {
            "name": "reject",
            "handler_symbols": ["reject_request"],
            "containing_symbols": ["process_candidate"],
            "forbidden_sink_symbols": ["accept_request"],
        }
    ]
    declared_path = tmp_path / "declares_terminal_paths.yaml"
    declared_path.write_text(yaml.safe_dump(declared, sort_keys=False), encoding="utf-8")

    rejudge_exit, rejudged = _rejudge_saved_report(declared_path, report_path)
    assert rejudge_exit == 1
    assert rejudged["verdict"].startswith(
        "INCONCLUSIVE \u2014 cannot re-evaluate summary.terminal_error_campaign"
    )
    assert rejudged["summary"]["verdict_causes"][0]["id"] == "verdict_input_missing"
    assert rejudged["summary"]["verdict_causes"][0]["inputs"] == [
        "summary.terminal_error_campaign"
    ]


def test_geometry_preflight_failure_report_names_its_cause(run_stubbed_audit):
    """The audit stops at a flash-map mismatch; its report still says why."""
    exit_status, _profile_path, report_path = run_stubbed_audit(
        _live_profile_dict(),
        _live_rows(),
        geometry={"status": "mismatch", "reason": "slot size differs"},
    )
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert exit_status == audit_bootloader.EXIT_ASSERTION_FAILURE
    assert saved["verdict"] == (
        "INCONCLUSIVE \u2014 geometry preflight mismatch: slot size differs"
    )
    assert saved["summary"]["verdict_causes"] == [
        {
            "id": "geometry_preflight",
            "reason": "geometry preflight mismatch: slot size differs",
        }
    ]
    assert "runtime_sweep_results" not in saved


def test_rejudge_cli_keeps_recorded_notices_and_valid_report_field(tmp_path):
    from script_notices import NoticeRecorder
    from report_schema import build_audit_report_schema
    from fastjsonschema import compile as compile_schema

    profile_path = tmp_path / 'profile.yaml'
    profile_path.write_text(yaml.safe_dump(_base_profile_dict()))
    original = _build_saved_audit_report(profile_path)
    recorder = NoticeRecorder(str(tmp_path))
    recorder.record('input not verified')
    original['notices'] = recorder.summary
    source = tmp_path / 'original.json'
    source.write_text(json.dumps(original))
    output = tmp_path / 'rejudged.json'
    rc = cli.main(['report', '--rejudge', '--profile', str(profile_path),
                   '--repo-root', str(ROOT), str(source), '--output', str(output)])
    assert rc == 0
    rejudged = json.loads(output.read_text())
    assert rejudged['notices'] == original['notices']
    schema = build_audit_report_schema()['properties']['notices']
    compile_schema(schema)(rejudged['notices'])

def _observed_load_records(path):
    import ast
    import hashlib
    import os
    source = ROOT / "scripts/run_runtime_fault_sweep.py"
    tree = ast.parse(source.read_text())
    from elf_symbols import runtime_symbol_sources
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef)
             and node.name in {"image_load_provenance", "_load_elf_symbol_sources", "_input_report_path"}]
    scope = {"observed_image_loads": {("staging", str(path), 0x10038000)},
             "hashlib": hashlib, "os": os, "repo_root": str(ROOT),
             "_elf_symbol_sources": runtime_symbol_sources({}),
             "fmt_u32": lambda value: "0x{:08X}".format(value)}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), "exec"), scope)
    return scope["image_load_provenance"]()


@pytest.mark.parametrize("change", ["different", "touch", "same_bytes", "identical_copy"])
@pytest.mark.parametrize("run_kind", ["single", "component", "initial_state"])
def test_input_sha256_compares_loaded_bytes_and_keeps_report_rows_and_notices(
    tmp_path, monkeypatch, run_stubbed_audit, change, run_kind
):
    import hashlib
    import os
    image = tmp_path / "input.bin"
    original = (ROOT / "examples/vulnerable_ota/firmware.bin").read_bytes()
    image.write_bytes(original)
    data = _live_profile_dict()
    data["images"]["staging"] = str(image)
    key = "images.staging"
    if run_kind == "component":
        component = {name: copy.deepcopy(data[name]) for name in
                     ("name", "platform", "bootloader", "memory", "images", "success_criteria", "fault_sweep")}
        component["name"] = "primary"
        secondary = copy.deepcopy(component)
        secondary["name"] = "secondary"
        data["multi_component"] = {"components": [component, secondary]}
        key = "multi_component.components[0].images.staging"
    expected = hashlib.sha256(original).hexdigest()
    data["input_sha256"] = {key: expected}
    recorded_notices = []
    def during(rows, variables):
        from script_notices import NoticeRecorder
        directory = dict(item.split(":", 1) for item in variables)["NOTICE_DIR"]
        recorder = NoticeRecorder(directory)
        recorder.record("pinned input loaded")
        recorded_notices.append(recorder.summary)
        if change == "different":
            image.write_bytes(b"changed input")
        elif change == "touch":
            os.utime(image, (1, 1))
        elif change == "same_bytes":
            image.write_bytes(original)
        else:
            copy_path = image.with_suffix(".copy")
            copy_path.write_bytes(original)
            copy_path.replace(image)
        rows[0]["image_loads"] = _observed_load_records(image)
    if run_kind == "component":
        def sweep(**kwargs):
            rows = _live_rows()
            if kwargs["profile_component_name"] == "primary":
                during(rows, kwargs["robot_vars"])
            return rows
        import sweep as sweep_module
        monkeypatch.setattr(sweep_module, "run_runtime_sweep", sweep)
    options = ["--no-assert-verdict"]
    if run_kind == "initial_state":
        data["initial_states"] = [{"name": "selected"}]
        options += ["--initial-state", "selected"]
    status, profile_path, report_path = run_stubbed_audit(
        data, _live_rows(), *options, during_sweep=during
    )
    saved = json.loads(report_path.read_text())
    assert "input_digests" not in saved
    from script_notices import merge_notices
    assert saved["notices"] == merge_notices(*recorded_notices)
    if run_kind == "component":
        assert len(saved["combined_results"]) == 4
    else:
        assert len(saved["runtime_sweep_results"]) == 3
    if change == "different":
        assert status == 3
        assert saved["verdict"].startswith("ERROR")
        reason = saved["summary"]["verdict_causes"][-1]["reason"]
        assert key in reason and str(image) in reason and expected in reason
        assert hashlib.sha256(b"changed input").hexdigest() in reason
    else:
        assert status == 0, saved["verdict"]
        assert saved["summary"].get("verdict_status") != "error"


@pytest.mark.parametrize("key", ["image_symbols_elf.staging", "images.staging", "symbols_elf",
                                 "bootloader.elf", "image_header"])
def test_rejudge_checks_each_resolved_input_pin_before_using_its_contents(
    tmp_path, capsys, key
):
    from success_checks import evaluate_success_checks

    data = _live_profile_dict()
    data.update(platform="platforms/cortex_m0_mapped_faultctrl.repl", flash_backend="faultFlash")
    data["fault_sweep"]["evaluation_mode"] = "execute"
    image = tmp_path / "candidate.bin"
    elf = image.with_suffix(".elf")
    elf.write_bytes((ROOT / data["bootloader"]["elf"]).read_bytes())
    image.write_bytes((ROOT / data["images"]["staging"]).read_bytes())
    data["images"]["staging"] = str(image)
    criteria = data["success_criteria"]
    pinned = elf
    if key == "image_header":
        example = load_profile(ROOT / "profiles/mcuboot_head_scratch_stm32f4_upgrade.yaml")
        image.write_bytes((ROOT / example.images["staging"]).read_bytes())
        criteria["vector_table_offset"] = "image_header"
        pinned = image
        key = "images.staging"
    else:
        criteria["memory_checks"] = [{"symbol": "vector_table", "op": "nonzero"}]
        if key == "symbols_elf":
            data["symbols_elf"] = str(elf)
        elif key == "bootloader.elf":
            data["bootloader"]["elf"] = str(elf)
        else:
            criteria.update(image_hash=True, allowed_images=["staging"])
            if key == "images.staging":
                image.write_bytes(elf.read_bytes())
                pinned = image
    expected = hashlib.sha256(pinned.read_bytes()).hexdigest()
    data["input_sha256"] = {key: expected}
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(data))
    profile = load_profile(path, repo_root=ROOT)
    rows = _live_rows()
    for row in rows:
        row["signals"]["vtor"] = hex(profile.memory.slots["exec"].base + profile.success_criteria.vector_table_offset)
    if "memory_checks" in criteria:
        checks = profile._success_checks_runtime_dict(profile.success_criteria)
        bus = SimpleNamespace(ReadDoubleWord=lambda address: 1)
        observed = evaluate_success_checks(checks, bus, int, hex,
                                           "staging" if criteria.get("image_hash") else None)
        for row in rows:
            row["signals"]["success_checks"] = copy.deepcopy(observed)
            if "matched_image" in observed:
                row["signals"]["matched_image"] = observed["matched_image"]
    report = tmp_path / "report.json"
    report.write_text(json.dumps(_build_saved_audit_report(path, rows=rows)))
    status, rejudged = _rejudge_saved_report(path, report)
    assert status == 0
    unpinned = tmp_path / "unpinned.yaml"
    unpinned.write_text(yaml.safe_dump(dict(data, input_sha256={})))
    assert rejudged["verdict"] == _rejudge_saved_report(unpinned, report)[1]["verdict"]
    capsys.readouterr()
    pinned.write_bytes(pinned.read_bytes() + b"changed")
    actual = hashlib.sha256(pinned.read_bytes()).hexdigest()
    output = tmp_path / "refused.json"
    with pytest.raises(SystemExit) as refusal:
        cli.main(["report", "--rejudge", "--profile", str(path), "--repo-root", str(ROOT),
                  str(report), "--output", str(output)])
    assert refusal.value.code == 2
    assert not output.exists()
    assert f"input_sha256.{key}: {str(pinned)!r}: expected {expected}, actual {actual}" in capsys.readouterr().err


@pytest.mark.parametrize("key", ["firmware_elf", "image_symbols_elf.staging"])
def test_report_checks_resolved_input_pin_only_when_rendering_uses_symbols(tmp_path, capsys, key):
    data = _live_profile_dict()
    elf = tmp_path / "symbols.elf"
    elf.write_bytes((ROOT / data["bootloader"]["elf"]).read_bytes())
    data["firmware_elf"] = str(elf)
    if key == "image_symbols_elf.staging":
        data.update(platform="platforms/cortex_m0_mapped_faultctrl.repl", flash_backend="faultFlash")
        data["fault_sweep"]["evaluation_mode"] = "execute"
        image = elf.with_suffix(".bin")
        image.write_bytes((ROOT / data["images"]["staging"]).read_bytes())
        data["images"]["staging"] = str(image)
        data["success_criteria"].update(
            image_hash=True, allowed_images=["staging"],
            memory_checks=[{"symbol": "vector_table", "op": "nonzero"}],
        )
    data["input_sha256"] = {key: hashlib.sha256(elf.read_bytes()).hexdigest()}
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(data))
    report = tmp_path / "report.json"
    report.write_text(json.dumps(_build_saved_audit_report(path, rows=_live_rows(("no_boot",)))))
    args = ["report", str(report), "--profile", str(path), "--repo-root", str(ROOT)]
    assert cli.main(args + ["--sarif", str(tmp_path / "ok.sarif")]) == 0
    elf.write_bytes(b"replacement")
    assert cli.main(args + ["--junit", str(tmp_path / "results.xml")]) == 0
    with pytest.raises(SystemExit) as refusal:
        cli.main(args + ["--sarif", str(tmp_path / "refused.sarif")])
    assert refusal.value.code == 2
    assert f"input_sha256.{key}: {str(elf)!r}: expected " in capsys.readouterr().err


@pytest.mark.parametrize("evidence", ["matching", "different", "missing"])
@pytest.mark.parametrize("per_component", [False, True])
def test_rejudge_input_sha256_uses_saved_loads_without_hashing_firmware(
    tmp_path, run_stubbed_audit, capsys, evidence, per_component
):
    import hashlib
    image = tmp_path / "input.bin"
    image.write_bytes((ROOT / "examples/vulnerable_ota/firmware.bin").read_bytes())
    data = _live_profile_dict()
    data["images"]["staging"] = str(image)
    expected = hashlib.sha256(image.read_bytes()).hexdigest()
    data["input_sha256"] = {"images.staging": expected}
    rows = _live_rows()
    records = _observed_load_records(image)
    if evidence == "different":
        image.write_bytes(b"other input")
        records = _observed_load_records(image)
        image.write_bytes((ROOT / "examples/vulnerable_ota/firmware.bin").read_bytes())
    if evidence != "missing":
        rows[0]["image_loads"] = records
    status, profile_path, report_path = run_stubbed_audit(data, rows)
    saved = json.loads(report_path.read_text())
    if per_component:
        saved["image_loads_by_component"] = {"primary": saved.pop("image_loads")}
    report_path.write_text(json.dumps(saved))
    image.unlink()
    output = tmp_path / "rejudged.json"
    command = ["report", "--rejudge", "--profile", str(profile_path),
               "--repo-root", str(ROOT), str(report_path), "--output", str(output)]
    if evidence == "different":
        with pytest.raises(SystemExit) as refusal:
            cli.main(command)
        rc = refusal.value.code
    else:
        rc = cli.main(command)
    stderr = capsys.readouterr().err
    if evidence == "different":
        assert rc == 2
        assert not output.exists()
        assert "input_sha256.images.staging" in stderr and "loaded " in stderr
    else:
        assert rc == 0, stderr
        assert output.exists()
        if evidence == "missing":
            lines = [line for line in stderr.splitlines() if "pins not checked" in line]
            assert len(lines) == 1 and "images.staging" in lines[0]
