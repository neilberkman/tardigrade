"""Acceptance tests for avoiding redundant unbounded first-cut state analysis on expect.points checks (item 207)."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
for _p in (str(ROOT), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import audit_bootloader
import fault_plan as fault_plan_mod
import first_cut_states as first_cut_states_mod
import profile_loader
import write_trace_heuristic as heuristic_mod
from fault_plan import CalibrationInputs, build_fault_plan
from renode_runner import CalibrationResult


def _write_profile_and_traces(
    tmp_path: Path,
    *,
    sweep_strategy: str = "heuristic",
    expected_points: List[str] | None = None,
) -> tuple[Path, CalibrationResult]:
    expected_points = expected_points or ["w[2]", "w[15]"]
    exp_lines = ["  points:"]
    for pt in expected_points:
        exp_lines.append(f"    '{pt}':")
        exp_lines.append("      effective_outcome: success")
    profile_path = tmp_path / f"profile_{sweep_strategy}.yaml"
    profile_path.write_text(
        "\n".join(
            [
                "schema_version: 1",
                f"name: fast_plan_{sweep_strategy}",
                "description: Item 207 fast unbounded point-id derivation test",
                "platform: platforms/cortex_m4_flash_fast.repl",
                "bootloader:",
                "  elf: examples/vulnerable_ota/firmware.elf",
                "  entry: 0x10000000",
                "memory:",
                "  sram: { start: 0x20000000, end: 0x20020000 }",
                "  write_granularity: 4",
                "  slots:",
                "    exec: { base: 0x10000000, size: 0x4000 }",
                "    staging: { base: 0x10004000, size: 0x4000 }",
                "images:",
                "  staging: examples/vulnerable_ota/firmware.bin",
                "fault_sweep:",
                "  evaluation_mode: execute",
                "  max_writes: auto",
                f"  sweep_strategy: {sweep_strategy}",
                "  fault_types: [power_loss, interrupted_erase]",
                "  torn_word_choices: [half, boundary]",
                "  run_duration: 1.0",
                "  boot_cycles: 1",
                "success_criteria:",
                "  vtor_in_slot: exec",
                "expect:",
                "  control_outcome: success",
                "  should_find_issues: false",
                *exp_lines,
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    write_trace = tmp_path / f"writes_{sweep_strategy}.csv"
    write_rows = ["write_index,flash_offset,value,width"]
    for i in range(24):
        write_rows.append(f"{i + 1},0x{0x1000 + i * 4:X},0x{0x11110000 + i:08X},4")
    write_trace.write_text("\n".join(write_rows) + "\n", encoding="utf-8")

    erase_trace = tmp_path / f"erases_{sweep_strategy}.csv"
    erase_rows = ["erase_index,flash_offset,writes_at_this_point,erase_size,pc"]
    for i in range(8):
        erase_rows.append(f"{i + 1},0x{0x1000 + (i % 4) * 0x1000:X},0,0x1000,0x10000200")
    erase_trace.write_text("\n".join(erase_rows) + "\n", encoding="utf-8")

    cal = CalibrationResult(
        total_writes=24,
        total_erases=8,
        setup_writes=0,
        trace_file=str(write_trace),
        erase_trace_file=str(erase_trace),
        trace_file_bin=None,
        erase_trace_file_bin=None,
        elapsed_s=1.0,
        emulated_s=1.0,
        stop_reason="success",
    )
    return profile_path, cal


def test_point_ids_only_matches_full_unbounded_expected_points_check(
    tmp_path: Path,
):
    """Item 207 AT1: _expected_points_outside_requested_range returns identical results with point_ids_only=True across strategies and narrowings."""
    for strategy in ("heuristic", "exhaustive", "distinct_states"):
        sub = tmp_path / strategy
        sub.mkdir()
        profile_path, cal = _write_profile_and_traces(
            sub,
            sweep_strategy=strategy,
            expected_points=["w[0]", "w[7]", "w[15]", "e[0]", "e[6]"],
        )
        profile = profile_loader.load_profile(profile_path, repo_root=ROOT)
        cal_inputs = CalibrationInputs(
            max_writes=cal.total_writes,
            total_erases=cal.total_erases,
            trace_file=cal.trace_file,
            erase_trace_file=cal.erase_trace_file,
            backend_name=profile.flash_backend,
        )

        narrowings = [
            dict(max_cuts=4, fault_start=None, fault_end=None, fault_step=1, quick=False),
            dict(max_cuts=None, fault_start=2, fault_end=10, fault_step=1, quick=False),
            dict(max_cuts=None, fault_start=None, fault_end=None, fault_step=3, quick=False),
            dict(max_cuts=None, fault_start=None, fault_end=None, fault_step=1, quick=True),
        ]
        for nar in narrowings:
            requested_plan = build_fault_plan(
                profile=profile,
                calibration=cal_inputs,
                repo_root=ROOT,
                **nar,
            )
            unbounded_profile = copy.deepcopy(profile)
            unbounded_profile.fault_sweep.points = None

            full_unbounded = build_fault_plan(
                profile=unbounded_profile,
                calibration=cal_inputs,
                quick=False,
                fault_step=1,
                fault_start=None,
                fault_end=None,
                max_cuts=None,
                repo_root=ROOT,
            )
            fast_unbounded = build_fault_plan(
                profile=unbounded_profile,
                calibration=cal_inputs,
                quick=False,
                fault_step=1,
                fault_start=None,
                fault_end=None,
                max_cuts=None,
                repo_root=ROOT,
                point_ids_only=True,
                reuse_plan=requested_plan,
            )

            full_ids = audit_bootloader._fault_plan_exact_point_ids(full_unbounded)
            fast_ids = audit_bootloader._fault_plan_exact_point_ids(fast_unbounded)
            assert fast_ids == full_ids

            req_ids = audit_bootloader._fault_plan_exact_point_ids(requested_plan)
            res_full = audit_bootloader._expected_points_outside_requested_range(
                profile,
                nar["fault_start"],
                nar["fault_end"],
                planned_point_ids=full_ids,
                requested_point_ids=req_ids,
                request_narrowed=True,
            )
            res_fast = audit_bootloader._expected_points_outside_requested_range(
                profile,
                nar["fault_start"],
                nar["fault_end"],
                planned_point_ids=fast_ids,
                requested_point_ids=req_ids,
                request_narrowed=True,
            )
            assert res_fast == res_full


@pytest.mark.parametrize("strategy", ["heuristic", "distinct_states"])
def test_sampled_audit_with_expected_points_runs_first_cut_analysis_once(
    tmp_path: Path, monkeypatch, capsys, strategy: str
):
    """Item 207 AT2: with --max-cuts and expect.points, first-cut state analysis runs once per audit and report summary is unchanged."""
    profile_path, cal = _write_profile_and_traces(
        tmp_path,
        sweep_strategy=strategy,
        expected_points=["w[0]", "w[15]", "e[6]"],
    )
    out_path = tmp_path / f"report_{strategy}.json"

    fcs_calls = 0
    orig_fcs = first_cut_states_mod.analyze_profile_first_cut_states

    def counting_fcs(*args, **kwargs):
        nonlocal fcs_calls
        fcs_calls += 1
        return orig_fcs(*args, **kwargs)

    heuristic_calls = 0
    orig_classify = heuristic_mod.classify_trace

    def counting_classify(*args, **kwargs):
        nonlocal heuristic_calls
        heuristic_calls += 1
        return orig_classify(*args, **kwargs)

    def fake_run_runtime_sweep(**kwargs):
        rows: List[Dict[str, Any]] = []
        pts = kwargs["fault_points"]
        fts = kwargs["fault_types_list"] or ["w"] * len(pts)
        for fp, ft in zip(pts, fts):
            rows.append(
                {
                    "fault_at": int(fp),
                    "fault_requested": int(fp),
                    "fault_type": str(ft),
                    "fault_injected": True,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "fault_class": "recovered",
                    "signals": {},
                }
            )
        if kwargs.get("include_control"):
            rows.append(
                {
                    "fault_at": 1000000,
                    "fault_requested": 1000000,
                    "fault_type": "control",
                    "fault_injected": False,
                    "is_control": True,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "fault_class": "recovered",
                    "signals": {},
                }
            )
        return rows

    monkeypatch.setattr(first_cut_states_mod, "analyze_profile_first_cut_states", counting_fcs)
    monkeypatch.setattr(heuristic_mod, "classify_trace", counting_classify)
    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda _arg: "renode-test")
    monkeypatch.setattr(audit_bootloader, "run_calibration", lambda **_kw: cal)
    monkeypatch.setattr(audit_bootloader, "run_runtime_sweep", fake_run_runtime_sweep)
    monkeypatch.setattr(
        audit_bootloader,
        "_should_reuse_single_worker_audit_session",
        lambda *_a, **_kw: False,
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--output",
            str(out_path),
            "--max-cuts",
            "4",
            "--workers",
            "1",
            "--no-assert-verdict",
        ],
    )

    rc = audit_bootloader._main_single()
    captured = capsys.readouterr()

    assert rc == 0
    assert fcs_calls == 1, f"expected analyze_profile_first_cut_states once, saw {fcs_calls}"
    if strategy == "heuristic":
        assert heuristic_calls == 1
        assert captured.err.count("Heuristic:") == 1
    else:
        assert captured.err.count("Distinct states:") == 1

    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert isinstance(report["first_cut_states"], dict)
    assert report["first_cut_states"]["distinct_states"] > 0

    # Verify report's first_cut_states matches an explicit single requested build_fault_plan call.
    profile = profile_loader.load_profile(profile_path, repo_root=ROOT)
    baseline_plan = build_fault_plan(
        profile=profile,
        calibration=CalibrationInputs(
            max_writes=cal.total_writes,
            total_erases=cal.total_erases,
            trace_file=cal.trace_file,
            erase_trace_file=cal.erase_trace_file,
            backend_name=profile.flash_backend,
        ),
        max_cuts=4,
        repo_root=ROOT,
    )
    assert report["first_cut_states"]["distinct_states"] == baseline_plan.first_cut_states_summary["distinct_states"]
    assert report["first_cut_states"]["candidate_cuts"] == baseline_plan.first_cut_states_summary["candidate_cuts"]
    unbounded_profile = copy.deepcopy(profile)
    unbounded_profile.fault_sweep.points = None
    full_unbounded_plan = build_fault_plan(
        profile=unbounded_profile,
        calibration=CalibrationInputs(
            max_writes=cal.total_writes,
            total_erases=cal.total_erases,
            trace_file=cal.trace_file,
            erase_trace_file=cal.erase_trace_file,
            backend_name=profile.flash_backend,
        ),
        repo_root=ROOT,
    )
    expected_not_requested = audit_bootloader._expected_points_outside_requested_range(
        profile,
        None,
        None,
        planned_point_ids=audit_bootloader._fault_plan_exact_point_ids(full_unbounded_plan),
        requested_point_ids=audit_bootloader._fault_plan_exact_point_ids(baseline_plan),
        request_narrowed=True,
    )
    assert expected_not_requested, "test must exercise at least one out-of-sample expected point"
    assert report["execution"]["not_requested_expected_points"] == expected_not_requested
