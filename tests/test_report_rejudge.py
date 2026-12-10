"""Acceptance tests for `tardigrade report --rejudge` (Item 218)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from tardigrade import cli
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
) -> dict:
    """Build a saved audit JSON report using the exact audit annotation/summary/verdict pipeline."""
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
    rows = [control, passing_cut, failing_cut]
    annotate_result_checks(rows, profile, repo_root=ROOT)
    sweep_summary = summarize_runtime_sweep(
        rows,
        total_writes=4,
        profile=profile,
        expected_fault_points=2,
        expected_control_points=1,
        planned_fault_types=["w", "w"],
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
        "fault_points_tested": 2,
        "verdict": verdict,
        "expect": {
            "should_find_issues": profile.expect.should_find_issues,
            "mode": profile.expect.mode,
            "control_outcome": profile.expect.control_outcome,
            "findings_per_mode": profile.expect.findings_per_mode,
            "points": profile.expect.points,
        },
        "runtime_sweep_plan": [
            {"fault_at": 0, "fault_type": "w", "torn_word_mode": None},
            {"fault_at": 3, "fault_type": "w", "torn_word_mode": None},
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
