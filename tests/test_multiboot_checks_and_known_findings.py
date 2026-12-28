# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 66 items 226 and 227."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT, ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from audit_report import summarize_known_findings  # noqa: E402
from check_report_formats import validate_report_json  # noqa: E402
from fault_classification import result_issue_reasons  # noqa: E402
from profile_loader import _parse_known_findings, load_profile  # noqa: E402
from rejudge_report import rejudge_report  # noqa: E402
from result_checks import _finalize_result_status  # noqa: E402


# ---------------------------------------------------------------------------
# Item 226: Multi-boot memory checks scoped to effective boot cycle
# ---------------------------------------------------------------------------


def _memory_check_signals(
    *,
    run_flag_ok: bool,
    tick_count_ok: bool,
) -> dict:
    checks = [
        {
            "index": 0,
            "symbol": "run_flag",
            "op": "eq",
            "expected": 1,
            "actual": 1 if run_flag_ok else 0,
            "ok": run_flag_ok,
        },
        {
            "index": 1,
            "symbol": "tick_count",
            "op": "ge",
            "expected": 30,
            "actual": 42 if tick_count_ok else 0,
            "ok": tick_count_ok,
        },
    ]
    failed = [c for c in checks if not c["ok"]]
    return {
        "memory_checks_ok": len(failed) == 0,
        "failed_memory_checks": failed,
        "success_checks": {"memory_checks": checks},
    }


def test_two_boot_recovered_row_stays_success_with_cycle_0_detail() -> None:
    """Item 226 AT1: cycle-0 hard_fault failed memory checks do not make recovered row checks_failed."""
    cycle0_signals = _memory_check_signals(run_flag_ok=False, tick_count_ok=False)
    cycle1_signals = _memory_check_signals(run_flag_ok=True, tick_count_ok=True)
    row = {
        "fault_at": 12,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "hard_fault",
        "initial_boot_outcome": "hard_fault",
        "final_boot_outcome": "success",
        "boot_slot": None,
        "final_boot_slot": "exec",
        "fault_class": "recoverable",
        "signals": dict(cycle0_signals),
        "success_checks": dict(cycle0_signals["success_checks"]),
        "boot_cycles": [
            {
                "cycle": 0,
                "boot_outcome": "hard_fault",
                "boot_slot": None,
                "signals": dict(cycle0_signals),
            },
            {
                "cycle": 1,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": dict(cycle1_signals),
            },
        ],
        "multi_boot_analysis": {
            "status": "recovered_after_failure",
            "completed_cycles": 2,
            "final_outcome": "success",
            "final_slot": "exec",
        },
    }

    _finalize_result_status(row)

    assert row["effective_outcome"] == "success"
    assert "effective_failed_checks" not in row
    assert row["failed_checks_detail"] == [
        {"check": "run_flag", "finding_code": None, "kind": "memory_check", "cycle": 0},
        {"check": "tick_count", "finding_code": None, "kind": "memory_check", "cycle": 0},
    ]
    assert "memory_check" not in result_issue_reasons(row, expected_outcome="success")
    validate_report_json({"runtime_sweep_results": [row]})


def test_one_boot_success_with_failed_memory_check_is_checks_failed() -> None:
    """Item 226 AT2: single-boot row succeeding with an unmet memory check is checks_failed."""
    signals = _memory_check_signals(run_flag_ok=False, tick_count_ok=True)
    row = {
        "fault_at": 5,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "clean",
        "signals": dict(signals),
        "success_checks": dict(signals["success_checks"]),
    }

    _finalize_result_status(row)

    assert row["effective_outcome"] == "checks_failed"
    assert row["failure_category"] == "invariant_violation"
    assert row["effective_failed_checks"] == [
        {"kind": "memory_check", "name": "run_flag"}
    ]
    assert row["failed_checks_detail"] == [
        {"check": "run_flag", "finding_code": None, "kind": "memory_check"}
    ]
    validate_report_json({"runtime_sweep_results": [row]})


def test_two_boot_final_boot_success_with_failed_memory_check_is_checks_failed() -> None:
    """Item 226 AT3: two-boot row whose final boot succeeds with failed memory check is checks_failed."""
    cycle0_signals = _memory_check_signals(run_flag_ok=False, tick_count_ok=False)
    cycle1_signals = _memory_check_signals(run_flag_ok=True, tick_count_ok=False)
    row = {
        "fault_at": 15,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "hard_fault",
        "initial_boot_outcome": "hard_fault",
        "final_boot_outcome": "success",
        "boot_slot": None,
        "final_boot_slot": "exec",
        "fault_class": "recoverable",
        "signals": dict(cycle0_signals),
        "success_checks": dict(cycle0_signals["success_checks"]),
        "boot_cycles": [
            {
                "cycle": 0,
                "boot_outcome": "hard_fault",
                "boot_slot": None,
                "signals": dict(cycle0_signals),
            },
            {
                "cycle": 1,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": dict(cycle1_signals),
            },
        ],
        "multi_boot_analysis": {
            "status": "recovered_after_failure",
            "completed_cycles": 2,
            "final_outcome": "success",
            "final_slot": "exec",
        },
    }

    _finalize_result_status(row)

    assert row["effective_outcome"] == "checks_failed"
    assert row["effective_failed_checks"] == [
        {"kind": "memory_check", "name": "tick_count"}
    ]
    assert row["failed_checks_detail"] == [
        {"check": "run_flag", "finding_code": None, "kind": "memory_check", "cycle": 0},
        {"check": "tick_count", "finding_code": None, "kind": "memory_check", "cycle": 0},
        {"check": "tick_count", "finding_code": None, "kind": "memory_check", "cycle": 1},
    ]
    validate_report_json({"runtime_sweep_results": [row]})


# ---------------------------------------------------------------------------
# Item 227: known_findings exactly_failed_checks excludes memory_check;
# explicit exactly_failed_memory_checks / none_failed_memory_checks match them
# ---------------------------------------------------------------------------


def _fault_row_with_unmet_tick_count(point_id: str = "w[4]", state_id: str = "s1") -> dict:
    tick_fail = {
        "index": 0,
        "symbol": "tick_count",
        "op": "ge",
        "expected": 30,
        "actual": 0,
        "ok": False,
    }
    signals = {
        "memory_checks_ok": False,
        "failed_memory_checks": [dict(tick_fail)],
        "success_checks": {"memory_checks": [dict(tick_fail)]},
    }
    row = {
        "point_id": point_id,
        "state_identity": state_id,
        "fault_at": 4,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "hard_fault",
        "initial_boot_outcome": "hard_fault",
        "final_boot_outcome": "hard_fault",
        "fault_class": "unrecoverable",
        "finding_codes": ["read_of_cut_word"],
        "signals": dict(signals),
        "success_checks": dict(signals["success_checks"]),
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "hard_fault", "signals": dict(signals)},
            {"cycle": 1, "boot_outcome": "hard_fault", "signals": dict(signals)},
        ],
        "multi_boot_analysis": {
            "status": "persistent_failure",
            "completed_cycles": 2,
            "final_outcome": "hard_fault",
        },
    }
    _finalize_result_status(row)
    return row


def test_exactly_failed_checks_empty_matches_fault_row_with_unmet_memory_check() -> None:
    """Item 227 AT1: exactly_failed_checks: [] continues matching fault rows with unmet memory_checks."""
    row = _fault_row_with_unmet_tick_count()
    # Item 217 behavior preserved on the row itself:
    assert row["effective_failed_checks"] == [
        {"kind": "memory_check", "name": "tick_count"}
    ]

    classes = _parse_known_findings({
        "cut_word_fault": {
            "exactly_finding_codes": ["read_of_cut_word"],
            "exactly_failed_checks": [],
            "boot_outcomes": ["hard_fault", "hard_fault"],
        }
    })
    failures = [
        {
            "point_id": row["point_id"],
            "state_identity": row["state_identity"],
            "effective_outcome": row["effective_outcome"],
            "effective_failed_checks": row["effective_failed_checks"],
            "failed_checks_detail": row["failed_checks_detail"],
        }
    ]
    summary = summarize_known_findings([row], failures, classes)
    assert summary["counts"] == {"cut_word_fault": 1}
    assert summary["unclassified"] == 0

    # Explicit memory-check matchers match/reject tick_count as requested.
    classes_mem_match = _parse_known_findings({
        "cut_word_with_tick_unmet": {
            "exactly_finding_codes": ["read_of_cut_word"],
            "exactly_failed_checks": [],
            "exactly_failed_memory_checks": ["tick_count"],
        }
    })
    summary_mem = summarize_known_findings([row], failures, classes_mem_match)
    assert summary_mem["counts"] == {"cut_word_with_tick_unmet": 1}
    assert summary_mem["unclassified"] == 0

    classes_mem_reject = _parse_known_findings({
        "cut_word_no_mem_fail": {
            "exactly_finding_codes": ["read_of_cut_word"],
            "exactly_failed_memory_checks": [],
        }
    })
    summary_reject = summarize_known_findings([row], failures, classes_mem_reject)
    assert summary_reject["counts"] == {"cut_word_no_mem_fail": 0}
    assert summary_reject["unclassified"] == 1
    assert summary_reject["unclassified_states"][0]["failed_memory_checks"] == ["tick_count"]

    classes_mem_none = _parse_known_findings({
        "cut_word_forbid_tick": {
            "exactly_finding_codes": ["read_of_cut_word"],
            "none_failed_memory_checks": ["tick_count"],
        }
    })
    summary_none = summarize_known_findings([row], failures, classes_mem_none)
    assert summary_none["counts"] == {"cut_word_forbid_tick": 0}
    assert summary_none["unclassified"] == 1


def test_rejudge_preserves_known_findings_match_with_unmet_memory_check(
    tmp_path: Path,
) -> None:
    """Item 227 AT1 (rejudge path): rejudging a report matches the exactly_failed_checks: [] class."""
    profile_data = {
        "schema_version": 1,
        "name": "rejudge_memcheck_kf",
        "platform": "platforms/cortex_m4_flash_fast.repl",
                       "flash_backend": "faultFlash",
        "bootloader": {
            "elf": "examples/vulnerable_ota/firmware.elf",
            "entry": 0x10000000,
        },
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20020000},
            "write_granularity": 4,
            "slots": {
                "exec": {"base": 0x10000000, "size": 0x1000},
                "staging": {"base": 0x10001000, "size": 0x1000},
            },
        },
        "images": {"staging": "examples/vulnerable_ota/firmware.bin"},
        "success_criteria": {
            "memory_checks": [
                {
                    "address": 0x20000100,
                    "expected_value": 30,
                    "op": "ge",
                }
            ],
        },
        "fault_sweep": {
            "evaluation_mode": "execute",
            "boot_cycles": 2,
        },
        "known_findings": {
            "cut_word_fault": {
                "exactly_finding_codes": ["read_of_cut_word"],
                "exactly_failed_checks": [],
                "boot_outcomes": ["hard_fault", "hard_fault"],
            }
        },
        "expect": {
            "mode": "hunt",
            "should_find_issues": True,
        },
    }
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(yaml.safe_dump(profile_data), encoding="utf-8")
    profile = load_profile(profile_path, repo_root=ROOT)

    row = _fault_row_with_unmet_tick_count(point_id="w[4]", state_id="state-4")
    row["signals"]["success_checks"]["memory_checks"][0]["address"] = 0x20000100
    row["signals"]["failed_memory_checks"][0]["address"] = 0x20000100
    row["success_checks"]["memory_checks"][0]["address"] = 0x20000100
    for c in row["boot_cycles"]:
        c["signals"]["success_checks"]["memory_checks"][0]["address"] = 0x20000100
        c["signals"]["failed_memory_checks"][0]["address"] = 0x20000100
    # Simulate a pre-217 saved report row without effective_failed_checks populated.
    row.pop("effective_failed_checks", None)
    row.pop("failed_checks_detail", None)

    report = {
        "profile": {"name": profile.name, "evaluation_mode": "execute"},
        "calibrated_writes": 10,
        "summary": {
            "runtime_sweep": {
                "control": {
                    "boot_outcome": "success",
                    "signals": {
                        "memory_checks_ok": True,
                        "success_checks": {
                            "memory_checks": [
                                {
                                    "index": 0,
                                    "address": 0x20000100,
                                    "symbol": "tick_count",
                                    "op": "ge",
                                    "expected": 30,
                                    "actual": 45,
                                    "ok": True,
                                }
                            ]
                        },
                    },
                },
                "calibration": {"total_writes": 10},
            }
        },
        "runtime_sweep_results": [row],
    }

    rejudged = rejudge_report(report, profile, repo_root=ROOT)
    kf = rejudged["summary"]["runtime_sweep"]["known_findings"]
    assert kf["counts"] == {"cut_word_fault": 1}
    assert kf["unclassified"] == 0


def test_writing_profiles_documents_multiboot_effective_outcome_and_known_findings_rule() -> None:
    """Items 226 & 227 docs check: writing-profiles.md documents both rules accurately."""
    doc = (ROOT / "docs/writing-profiles.md").read_text(encoding="utf-8")
    assert "exactly_failed_memory_checks" in doc
    assert "none_failed_memory_checks" in doc
    assert "cycle?: int" in doc
    assert "effective boot outcome (the final boot on promoted multi-boot rows" in doc
