#!/usr/bin/env python3
"""Acceptance tests for Round 67 items 308 and 312."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Set

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_bootloader  # noqa: E402
import audit_report  # noqa: E402
import profile_loader  # noqa: E402
import rejudge_report as rejudge_mod  # noqa: E402
from report_security_status import attach_security_aggregate  # noqa: E402
from result_checks import annotate_result_checks  # noqa: E402


def _collect_key_paths(obj: Any, prefix: str = "") -> Set[str]:
    paths: Set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            paths.add(p)
            paths.update(_collect_key_paths(v, p))
    return paths


# ---------------------------------------------------------------------------
# Item 312: state-mode rejudge, derived row fields, summary parity, multi-fault
# ---------------------------------------------------------------------------


def _build_state_mode_report(profile_path: Path) -> Dict[str, Any]:
    profile = profile_loader.load_profile(profile_path, repo_root=ROOT)
    exec_slot = profile.memory.slots["exec"]
    rows = [
        {
            "is_control": True,
            "fault_at": -1,
            "fault_type": "control",
            "fault_injected": False,
            "operation_kind": "control",
            "boot_outcome": "success",
            "initial_boot_outcome": "success",
            "fault_class": "recoverable",
            "signals": {
                "copy_completed": True,
                "operation_kind": "control",
                "vector_base": hex(exec_slot.base),
                "vector_sp": "0x20010000",
                "vector_reset": hex(exec_slot.base + 0x101),
                "vector_valid": True,
            },
        },
        {
            "is_control": False,
            "fault_at": 0,
            "fault_requested": 0,
            "fault_type": "w",
            "fault_injected": True,
            "operation_kind": "program",
            "boot_outcome": "hard_fault",
            "initial_boot_outcome": "hard_fault",
            "fault_class": "unrecoverable",
            "signals": {
                "copy_completed": False,
                "operation_kind": "program",
                "vector_base": hex(exec_slot.base),
                "vector_sp": "0xffffffff",
                "vector_reset": "0xffffffff",
                "vector_valid": False,
            },
        },
        {
            "is_control": False,
            "fault_at": 1,
            "fault_requested": 1,
            "fault_type": "w",
            "fault_injected": True,
            "operation_kind": "program",
            "boot_outcome": "hard_fault",
            "initial_boot_outcome": "hard_fault",
            "fault_class": "unrecoverable",
            "signals": {
                "copy_completed": False,
                "operation_kind": "program",
                "vector_base": hex(exec_slot.base),
                "vector_sp": "0x20010000",
                "vector_reset": hex(exec_slot.base + 0x101),
                "vector_valid": True,
            },
        },
    ]
    annotate_result_checks(rows, profile, repo_root=ROOT)
    sweep_summary = audit_report.summarize_runtime_sweep(
        rows,
        total_writes=2,
        profile=profile,
        expected_fault_points=2,
        expected_control_points=1,
        repo_root=ROOT,
    )
    audit_report.finalize_runtime_sweep_summary(sweep_summary, profile=profile)
    verdict = audit_report.compute_verdict(sweep_summary, profile.expect)
    verdict = audit_report.qualify_ownership_verdict(
        verdict, audit_report.ownership_plan_for_report(getattr(profile, "ownership_plan", None))
    )
    report: Dict[str, Any] = {
        "profile": profile.name,
        "profile_path": str(profile_path),
        "verdict": verdict,
        "expect": {
            "should_find_issues": profile.expect.should_find_issues,
            "mode": profile.expect.mode,
            "control_outcome": profile.expect.control_outcome,
        },
        "execution": {"evaluation_mode": "state"},
        "runtime_sweep_results": rows,
        "summary": {
            "runtime_sweep": sweep_summary,
            "ownership_layout": audit_report.ownership_plan_for_report(
                getattr(profile, "ownership_plan", None)
            ),
        },
    }
    attach_security_aggregate(report)
    return report


def test_item312_rejudge_state_mode_report_preserves_verdict_and_summary_keys() -> None:
    profile_path = ROOT / "profiles" / "naive_copy_small_image.yaml"
    profile = profile_loader.load_profile(profile_path, repo_root=ROOT)
    original = _build_state_mode_report(profile_path)

    rejudged = rejudge_mod.rejudge_report(original, profile, repo_root=ROOT)

    assert rejudged["verdict"] == original["verdict"]
    assert rejudged["summary"]["verdict_status"] == original["summary"]["verdict_status"]
    orig_rs = original["summary"]["runtime_sweep"]
    new_rs = rejudged["summary"]["runtime_sweep"]

    # Summary key paths, point_counts.sources, compatibility_field_scopes, and omitted known_finding_counts match.
    assert _collect_key_paths(new_rs) == _collect_key_paths(orig_rs)
    assert new_rs["point_counts"]["sources"] == ["runtime_sweep"]
    assert new_rs["compatibility_field_scopes"] == orig_rs["compatibility_field_scopes"]
    assert "known_finding_counts" not in new_rs


def test_item312_rejudge_marker_flip_updates_derived_outcomes_fault_class_and_failure_outcomes(
    tmp_path: Path,
) -> None:
    profile_data = {
        "schema_version": 1,
        "name": "rejudge_marker_sync",
        "platform": "platforms/cortex_m4_flash_fast.repl",
                       "flash_backend": "faultFlash",
        "bootloader": {"elf": "examples/vulnerable_ota/firmware.elf", "entry": 0x10000000},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20020000},
            "write_granularity": 4,
            "slots": {
                "exec": {"base": 0x10000000, "size": 0x4000},
                "staging": {"base": 0x10004000, "size": 0x4000},
            },
        },
        "images": {"staging": "examples/vulnerable_ota/firmware.bin"},
        "success_criteria": {
            "marker_address": 0x20001000,
            "marker_value": 0x11111111,
        },
        "fault_sweep": {"mode": "runtime", "evaluation_mode": "execute"},
        "expect": {"should_find_issues": False, "control_outcome": "success"},
    }
    p_orig_path = tmp_path / "orig.yaml"
    p_orig_path.write_text(yaml.safe_dump(profile_data, sort_keys=False), encoding="utf-8")
    p_orig = profile_loader.load_profile(p_orig_path, repo_root=ROOT)

    rows = [
        {
            "is_control": True,
            "fault_at": -1,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "initial_boot_outcome": "success",
            "final_boot_outcome": "success",
            "fault_class": "recoverable",
            "multi_boot_analysis": {"status": "stable_success", "final_outcome": "success"},
            "signals": {"marker_actual": "0x11111111", "marker_ok": True},
        },
        {
            "is_control": False,
            "fault_at": 1,
            "fault_requested": 1,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "success",
            "initial_boot_outcome": "success",
            "final_boot_outcome": "success",
            "fault_class": "recoverable",
            "multi_boot_analysis": {"status": "stable_success", "final_outcome": "success"},
            "signals": {"marker_actual": "0x11111111", "marker_ok": True},
        },
    ]
    annotate_result_checks(rows, p_orig, repo_root=ROOT)
    sweep_summary = audit_report.summarize_runtime_sweep(
        rows,
        total_writes=1,
        profile=p_orig,
        expected_fault_points=1,
        expected_control_points=1,
        repo_root=ROOT,
    )
    audit_report.finalize_runtime_sweep_summary(sweep_summary, profile=p_orig)
    report: Dict[str, Any] = {
        "profile": p_orig.name,
        "profile_path": str(p_orig_path),
        "verdict": audit_report.compute_verdict(sweep_summary, p_orig.expect),
        "expect": {
            "should_find_issues": p_orig.expect.should_find_issues,
            "mode": p_orig.expect.mode,
            "control_outcome": p_orig.expect.control_outcome,
        },
        "execution": {"evaluation_mode": "execute"},
        "runtime_sweep_results": rows,
        "summary": {"runtime_sweep": sweep_summary},
    }
    attach_security_aggregate(report)

    # Rejudge with a different marker_value so both rows fail marker check.
    flipped_data = copy.deepcopy(profile_data)
    flipped_data["success_criteria"]["marker_value"] = 0x22222222
    p_flip_path = tmp_path / "flip.yaml"
    p_flip_path.write_text(yaml.safe_dump(flipped_data, sort_keys=False), encoding="utf-8")
    p_flip = profile_loader.load_profile(p_flip_path, repo_root=ROOT)

    rejudged = rejudge_mod.rejudge_report(report, p_flip, repo_root=ROOT)
    cut_row = rejudged["runtime_sweep_results"][1]
    assert cut_row["boot_outcome"] == "criteria_unmet"
    assert cut_row["initial_boot_outcome"] == "criteria_unmet"
    assert cut_row["final_boot_outcome"] == "criteria_unmet"
    assert cut_row["multi_boot_analysis"]["final_outcome"] == "criteria_unmet"
    assert cut_row["effective_outcome"] == "criteria_unmet"
    assert cut_row["fault_class"] == "unrecoverable"
    assert rejudged["summary"]["runtime_sweep"]["failure_outcomes"] == {"criteria_unmet": 1}
    assert rejudged["summary"]["runtime_sweep"]["issue_points"] == 1


def test_item312_rejudge_reads_and_counts_multi_fault_runtime_sweep(tmp_path: Path) -> None:
    profile_data = {
        "schema_version": 1,
        "name": "rejudge_multifault",
        "platform": "platforms/cortex_m4_flash_fast.repl",
                       "flash_backend": "faultFlash",
        "bootloader": {"elf": "examples/vulnerable_ota/firmware.elf", "entry": 0x10000000},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20020000},
            "write_granularity": 4,
            "slots": {
                "exec": {"base": 0x10000000, "size": 0x4000},
                "staging": {"base": 0x10004000, "size": 0x4000},
            },
        },
        "images": {"staging": "examples/vulnerable_ota/firmware.bin"},
        "success_criteria": {"marker_address": 0x20001000, "marker_value": 1},
        "fault_sweep": {"mode": "runtime", "evaluation_mode": "execute"},
        "expect": {"should_find_issues": True, "control_outcome": "success"},
    }
    p_path = tmp_path / "mf.yaml"
    p_path.write_text(yaml.safe_dump(profile_data, sort_keys=False), encoding="utf-8")
    profile = profile_loader.load_profile(p_path, repo_root=ROOT)

    main_rows = [
        {
            "is_control": True,
            "fault_at": -1,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "signals": {"marker_actual": "0x1", "marker_ok": True},
        },
        {
            "is_control": False,
            "fault_at": 1,
            "fault_requested": 1,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "success",
            "signals": {"marker_actual": "0x1", "marker_ok": True},
        },
    ]
    mf_rows = [
        {
            "is_control": False,
            "fault_at": 1,
            "fault_requested": 1,
            "fault_type": "mf:1:2",
            "fault_injected": True,
            "boot_outcome": "hard_fault",
            "signals": {"marker_actual": "0x0", "marker_ok": False},
        }
    ]
    annotate_result_checks(main_rows, profile, repo_root=ROOT)
    annotate_result_checks(mf_rows, profile, repo_root=ROOT)
    rs_sum = audit_report.summarize_runtime_sweep(
        main_rows, total_writes=2, profile=profile, expected_fault_points=1, expected_control_points=1, repo_root=ROOT
    )
    mf_sum = audit_report.summarize_runtime_sweep(
        mf_rows, total_writes=2, profile=profile, expected_fault_points=1, expected_control_points=0, repo_root=ROOT
    )
    audit_report.finalize_runtime_sweep_summary(rs_sum, multi_fault_summary=mf_sum, profile=profile)
    report: Dict[str, Any] = {
        "profile": profile.name,
        "profile_path": str(p_path),
        "verdict": audit_report.compute_verdict(rs_sum, profile.expect, multi_fault_summary=mf_sum),
        "expect": {
            "should_find_issues": profile.expect.should_find_issues,
            "mode": profile.expect.mode,
            "control_outcome": profile.expect.control_outcome,
        },
        "execution": {"evaluation_mode": "execute"},
        "runtime_sweep_results": main_rows,
        "multi_fault_results": mf_rows,
        "summary": {
            "runtime_sweep": rs_sum,
            "multi_fault_runtime_sweep": mf_sum,
        },
    }
    attach_security_aggregate(report)

    rejudged = rejudge_mod.rejudge_report(report, profile, repo_root=ROOT)
    assert rejudged["verdict"].startswith("PASS")
    assert rejudged["summary"]["multi_fault_runtime_sweep"]["issue_points"] == 1
    assert rejudged["summary"]["runtime_sweep"]["point_counts"]["sources"] == [
        "runtime_sweep",
        "multi_fault_runtime_sweep",
    ]


# ---------------------------------------------------------------------------
# Item 308: fault_snapshot_file durability with and without --keep-run-artifacts
# ---------------------------------------------------------------------------


def test_item308_fault_snapshot_file_materialized_beside_report_and_survives_temp_cleanup(
    tmp_path: Path,
) -> None:
    report_path = tmp_path / "audit.json"
    with tempfile.TemporaryDirectory(prefix="ota_audit_") as temp_dir:
        temp_root = Path(temp_dir)
        snap_dir = temp_root / "audit_session" / "robot" / "snapshots"
        snap_dir.mkdir(parents=True)
        snap_w0 = snap_dir / "fault_00000000_w.bin"
        snap_w0.write_bytes(b"\xde\xad\xbe\xef" * 16)
        snap_ctrl = snap_dir / "fault_-0000001_control.bin"
        snap_ctrl.write_bytes(b"\x11\x22\x33\x44" * 16)

        payload: Dict[str, Any] = {
            "runtime_sweep_results": [
                {"is_control": True, "fault_snapshot_file": str(snap_ctrl)},
                {
                    "fault_at": 0,
                    "fault_type": "w",
                    "fault_snapshot_file": str(snap_w0),
                    "mram_fault_evidence": {
                        "contract_version": 1,
                        "exact": True,
                        "operation_kind": "program",
                        "write_trace_count": 3,
                    },
                },
                {
                    "fault_at": 1,
                    "fault_type": "w",
                    "fault_snapshot_file": str(snap_dir / "missing.bin"),
                },
            ],
            "summary": {
                "runtime_sweep": {
                    "control": {"fault_snapshot_file": str(snap_ctrl)},
                    "failures": [{"fault_at": 0, "fault_snapshot_file": str(snap_w0)}],
                }
            },
        }

        audit_bootloader._materialize_fault_snapshot_files(
            payload,
            report_output_path=report_path,
            temp_root=temp_root,
            keep_run_artifacts=False,
        )

    # Temp directory is now deleted! Every remaining fault_snapshot_file must still exist on disk.
    expected_dir = Path(str(report_path.resolve()) + ".snapshots")
    ctrl_path = Path(payload["runtime_sweep_results"][0]["fault_snapshot_file"])
    w0_path = Path(payload["runtime_sweep_results"][1]["fault_snapshot_file"])
    assert ctrl_path.parent == expected_dir
    assert w0_path.parent == expected_dir
    assert ctrl_path.read_bytes() == b"\x11\x22\x33\x44" * 16
    assert w0_path.read_bytes() == b"\xde\xad\xbe\xef" * 16
    # Shared references point to the exact same materialized file.
    assert payload["summary"]["runtime_sweep"]["control"]["fault_snapshot_file"] == str(ctrl_path)
    assert payload["summary"]["runtime_sweep"]["failures"][0]["fault_snapshot_file"] == str(w0_path)
    # Missing source snapshot was stripped rather than left dangling.
    assert "fault_snapshot_file" not in payload["runtime_sweep_results"][2]


def test_item308_keep_run_artifacts_keeps_original_snapshot_paths_without_copying(
    tmp_path: Path,
) -> None:
    report_path = tmp_path / "kept_audit.json"
    kept_dir = tmp_path / "results" / "audit_runs" / "run1" / "robot" / "snapshots"
    kept_dir.mkdir(parents=True)
    snap_file = kept_dir / "fault_00000000_w.bin"
    snap_file.write_bytes(b"\xaa\xbb\xcc\xdd")

    payload: Dict[str, Any] = {
        "runtime_sweep_results": [
            {"fault_at": 0, "fault_type": "w", "fault_snapshot_file": str(snap_file)},
        ]
    }
    audit_bootloader._materialize_fault_snapshot_files(
        payload,
        report_output_path=report_path,
        temp_root=None,
        keep_run_artifacts=True,
    )
    assert payload["runtime_sweep_results"][0]["fault_snapshot_file"] == str(snap_file)
    assert Path(payload["runtime_sweep_results"][0]["fault_snapshot_file"]).is_file()
    assert not Path(str(report_path.resolve()) + ".snapshots").exists()
