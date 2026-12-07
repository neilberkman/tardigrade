"""Tests for Item 149: follow-up cycle timeouts fail closed by default with explicit opt-in."""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import compute_verdict, summarize_runtime_sweep  # noqa: E402
from fault_classification import result_is_timeout  # noqa: E402
from profile_loader import ProfileError, load_profile  # noqa: E402
from report_security_status import build_security_aggregate  # noqa: E402
from result_checks import annotate_result_checks  # noqa: E402


def _write_profile(tmp_path: Path, extra: Dict[str, Any]) -> Path:
    elf = tmp_path / "bl.elf"
    elf.write_bytes(b"\x7fELF")
    img = tmp_path / "app.bin"
    img.write_bytes(b"\x11" * 64)
    data: Dict[str, Any] = {
        "schema_version": 1,
        "name": "followup_timeout_policy_test",
        "platform": str(ROOT / "platforms/cortex_m0_nvm.repl"),
        "bootloader": {"elf": str(elf), "entry": 0x10000000},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20020000},
            "write_granularity": 4,
            "slots": {
                "exec": {"base": 0x10000000, "size": 0x4000},
                "staging": {"base": 0x10004000, "size": 0x4000},
            },
        },
        "images": {"staging": str(img)},
        "success_criteria": {"vtor_in_slot": "exec"},
        "fault_sweep": {"boot_cycles": 2},
        "expect": {"should_find_issues": False, "control_outcome": "success"},
    }
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(data.get(k), dict):
            merged = dict(data[k])
            merged.update(v)
            data[k] = merged
        else:
            data[k] = v
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _two_cycle_hang_results() -> List[Dict[str, Any]]:
    return [
        {
            "fault_at": -1,
            "is_control": True,
            "fault_injected": False,
            "boot_outcome": "success",
            "final_boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "success", "boot_slot": "exec"},
                {"cycle": 1, "boot_outcome": "success", "boot_slot": "exec"},
            ],
        },
        {
            "fault_at": 4,
            "fault_type": "w",
            "is_control": False,
            "fault_injected": True,
            "boot_outcome": "success",
            "initial_boot_outcome": "success",
            "final_boot_outcome": "timeout",
            "boot_slot": "exec",
            "timeout": True,
            "signals": {},
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "success", "boot_slot": "exec"},
                {
                    "cycle": 1,
                    "boot_outcome": "timeout",
                    "boot_slot": None,
                    "stop_reason": "wall_timeout(10s)",
                },
            ],
            "multi_boot_analysis": {
                "status": "timeout",
                "initial_outcome": "success",
                "final_outcome": "timeout",
            },
        },
    ]


def test_followup_hang_fails_verdict_by_default_and_marks_unverified(
    tmp_path: Path,
) -> None:
    """Acceptance test 2: cycle-1 hang after cycle-0 success fails closed by default."""
    prof = load_profile(_write_profile(tmp_path, {}))
    assert prof.allow_followup_timeout is False

    rows = _two_cycle_hang_results()
    annotate_result_checks(rows, prof, repo_root=ROOT)
    fault_row = rows[1]

    assert fault_row["followup_timeout"] is True
    assert fault_row["followup_timeout_cycles"] == [1]
    assert fault_row.get("followup_timeout_tolerated") is None
    assert fault_row["verified"] is False
    assert fault_row["status"] == "infrastructure_failure"
    assert fault_row["error_kind"] == "followup_timeout"
    assert fault_row["effective_outcome"] == "timeout"
    assert result_is_timeout(fault_row) is True

    summary = summarize_runtime_sweep(rows, total_writes=10, profile=prof)
    assert summary["timeout_points"] == 1
    assert summary["campaign_complete"] is False
    assert "tolerated_followup_timeouts" not in summary
    verdict = compute_verdict(summary, prof.expect)
    assert verdict != "PASS"
    assert verdict.startswith("FAIL")


def test_followup_dropped_reply_timeout_never_passes_silently(tmp_path: Path) -> None:
    """Acceptance test 1: dropped reply causing cycle-1 timeout fails instead of PASS."""
    prof = load_profile(
        _write_profile(tmp_path, {"stimulus": {"require_completion": True}})
    )
    rows = _two_cycle_hang_results()
    rows[1]["boot_cycles"][1]["stimulus_status"] = {
        "has_stimulus": True,
        "expected": 2,
        "delivered": 1,
        "completed": 0,
        "pending": 2,
        "rejected": 0,
        "cancelled": 0,
        "all_completed": False,
        "failed": True,
        "errors": [{"id": 1, "kind": "awaiting_response"}],
    }
    rows[1]["stimulus_status"] = dict(rows[1]["boot_cycles"][1]["stimulus_status"])
    annotate_result_checks(rows, prof, repo_root=ROOT)
    summary = summarize_runtime_sweep(rows, total_writes=10, profile=prof)
    verdict = compute_verdict(summary, prof.expect)
    assert verdict != "PASS"
    assert summary["timeout_points"] >= 1 or summary["issue_points"] >= 1
    assert rows[1]["invariant_violations"][0]["finding"] == "stimulus_incomplete"


@pytest.mark.parametrize(
    "opt_in_extra",
    [
        {"expect": {"allow_followup_timeout": True}},
        {"fault_sweep": {"allow_followup_timeout": True}},
    ],
)
def test_explicit_opt_in_tolerates_followup_timeout_and_names_it_in_report(
    tmp_path: Path, opt_in_extra: Dict[str, Any]
) -> None:
    """Acceptance test 3: explicit opt-in reports cut_and_judged, PASS, and names tolerated timeout."""
    prof = load_profile(_write_profile(tmp_path, opt_in_extra))
    assert prof.allow_followup_timeout is True

    rows = _two_cycle_hang_results()
    annotate_result_checks(rows, prof, repo_root=ROOT)
    fault_row = rows[1]

    assert fault_row["status"] == "cut_and_judged"
    assert fault_row["followup_timeout"] is True
    assert fault_row["followup_timeout_tolerated"] is True
    assert fault_row["followup_timeout_cycles"] == [1]
    assert fault_row["effective_outcome"] == "success"
    assert "error_kind" not in fault_row
    assert result_is_timeout(fault_row) is False

    summary = summarize_runtime_sweep(rows, total_writes=10, profile=prof)
    assert summary["timeout_points"] == 0
    assert summary["issue_points"] == 0
    assert summary["campaign_complete"] is True
    assert summary["tolerated_followup_timeouts"]["count"] == 1
    assert summary["tolerated_followup_timeouts"]["points"][0]["fault_at"] == 4
    assert summary["tolerated_followup_timeouts"]["points"][0][
        "followup_timeout_cycles"
    ] == [1]
    assert compute_verdict(summary, prof.expect) == "PASS"

    # Security aggregate must recognize tolerated_followup_timeouts as a known section.
    report = {
        "schema_version": 1,
        "verdict": "PASS",
        "expect": {"should_find_issues": False, "control_outcome": "success"},
        "summary": summary,
        "runtime_sweep_results": rows,
    }
    agg = build_security_aggregate(report)
    assert agg["status"] != "INCONCLUSIVE" or "tolerated_followup_timeouts" not in str(agg)


def test_allow_followup_timeout_rejects_non_boolean(tmp_path: Path) -> None:
    with pytest.raises(ProfileError, match="allow_followup_timeout"):
        load_profile(_write_profile(tmp_path, {"expect": {"allow_followup_timeout": "yes"}}))
    with pytest.raises(ProfileError, match="allow_followup_timeout"):
        load_profile(_write_profile(tmp_path, {"fault_sweep": {"allow_followup_timeout": "yes"}}))
