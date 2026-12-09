"""Acceptance tests for documented per-cut row fields and control failed_checks_detail (Item 217)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from audit_report import summarize_runtime_sweep
from check_report_formats import validate_report_json
from result_checks import _finalize_result_status


def _reproduction_rows() -> list[dict]:
    control = {
        "is_control": True,
        "fault_at": -1,
        "fault_type": "control",
        "fault_injected": False,
        "boot_outcome": "memory_checks_unmet",
        "boot_slot": "exec",
        "signals": {
            "memory_checks_ok": False,
            "failed_memory_checks": [
                {
                    "index": 0,
                    "symbol": "journal_magic",
                    "address": "0x20001000",
                    "op": "eq",
                    "expected": 0xCAFEBABE,
                    "actual": 0,
                    "summary": "memory_check[0] @ 0x20001000: actual 0x00000000 (0) does not satisfy eq 3405691582",
                }
            ],
        },
    }
    passing_cuts = [
        {
            "fault_at": idx,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
        }
        for idx in range(3)
    ]
    failing_cut_4 = {
        "fault_at": 4,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "invariant_violations": [
            {
                "name": "journal_entries_survive",
                "finding_code": "entry_lost",
                "details": {"finding_code": "entry_lost"},
            }
        ],
        "signals": {
            "fault_snapshot_closest_image": "exec",
            "fault_snapshot_differing_bytes": 16,
        },
    }
    rows = [control, *passing_cuts, failing_cut_4]
    for row in rows:
        _finalize_result_status(row)
    return rows


def test_check_report_formats_asserts_documented_fields_on_failing_cut_row(tmp_path: Path):
    """Acceptance test 1: scripts/check_report_formats.py asserts all five documented row fields."""
    rows = _reproduction_rows()
    sweep = summarize_runtime_sweep(rows, expected_fault_points=4, expected_control_points=1)
    report = {
        "report_schema_version": 1,
        "profile": "row_fields_test",
        "verdict": "FAIL — expected 0 issues, found 1",
        "runtime_sweep_results": rows,
        "summary": {"runtime_sweep": sweep},
    }

    # All five documented fields are present on the failing cut row (index 4).
    cut4 = rows[4]
    assert cut4["effective_outcome"] == "checks_failed"
    assert cut4["effective_failed_checks"] == [
        {"kind": "invariant", "name": "journal_entries_survive"}
    ]
    assert cut4["failed_checks_detail"] == [
        {
            "check": "journal_entries_survive",
            "finding_code": "entry_lost",
            "kind": "invariant",
        }
    ]
    assert cut4["closest_declared_image"] == "exec"
    assert cut4["differing_bytes"] == 16

    validate_report_json(report)

    # CLI `--report` mode validates a saved report JSON file offline.
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts/check_report_formats.py"), "--report", str(report_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout

    # Removing any of the five documented fields from the failing cut row must fail validation.
    for field in (
        "effective_outcome",
        "effective_failed_checks",
        "failed_checks_detail",
        "closest_declared_image",
        "differing_bytes",
    ):
        broken = copy.deepcopy(report)
        broken["runtime_sweep_results"][4].pop(field)
        with pytest.raises(AssertionError, match=field):
            validate_report_json(broken)

    # Stripping failed_checks_detail from a failing control summary must also fail validation.
    broken_ctrl = copy.deepcopy(report)
    broken_ctrl["summary"]["runtime_sweep"]["control"].pop("failed_checks_detail")
    with pytest.raises(AssertionError, match="failed_checks_detail"):
        validate_report_json(broken_ctrl)


def test_control_summary_includes_failed_checks_detail_for_failed_memory_check():
    """Acceptance test 2: reproduction populates control.failed_checks_detail naming the failed memory check."""
    rows = _reproduction_rows()
    assert rows[4]["failed_checks_detail"][0]["finding_code"] == "entry_lost"

    sweep = summarize_runtime_sweep(rows, expected_fault_points=4, expected_control_points=1)
    control_summary = sweep["control"]

    assert control_summary["effective_failed_checks"] == [
        {"kind": "memory_check", "name": "journal_magic"}
    ]
    assert control_summary["failed_checks_detail"] == [
        {
            "check": "journal_magic",
            "finding_code": None,
            "kind": "memory_check",
        }
    ]


def test_passing_control_omits_effective_failed_checks_and_failed_checks_detail():
    """Acceptance test 3: passing control has neither field."""
    passing_control = {
        "is_control": True,
        "fault_at": -1,
        "fault_type": "control",
        "fault_injected": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "signals": {"memory_checks_ok": True},
    }
    _finalize_result_status(passing_control)
    assert "effective_failed_checks" not in passing_control
    assert "failed_checks_detail" not in passing_control

    sweep = summarize_runtime_sweep(
        [passing_control], expected_fault_points=0, expected_control_points=1
    )
    control_summary = sweep["control"]
    assert "effective_failed_checks" not in control_summary
    assert "failed_checks_detail" not in control_summary


def test_writing_profiles_documents_all_five_row_fields():
    """docs/writing-profiles.md documents all five fields under Report JSON structure."""
    doc = (ROOT / "docs/writing-profiles.md").read_text(encoding="utf-8")
    section_start = doc.index("### Report JSON structure")
    section = doc[section_start : section_start + 5000]
    for field in (
        "effective_outcome",
        "effective_failed_checks",
        "failed_checks_detail",
        "closest_declared_image",
        "differing_bytes",
    ):
        assert field in section
