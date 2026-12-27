from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from merge_runtime_sweep_reports import merge_runtime_sweep_payloads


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
    from tests.test_report_rejudge import _base_profile_dict, _build_saved_audit_report
    import yaml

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

    import subprocess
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
