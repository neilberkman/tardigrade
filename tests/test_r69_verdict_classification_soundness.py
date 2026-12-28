# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 69 items 420, 421, 422, 428, and 429."""

from __future__ import annotations

import sys
import tempfile
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from audit_report import (
    compute_verdict,
    normalize_expect_fault_type,
    summarize_runtime_sweep,
)
from fault_classification import (
    classify_failure_class,
    is_resilient_rollback,
    result_has_issues,
    result_is_recovery,
    result_issue_reasons,
)
from profile_loader import ExpectConfig, load_profile
from report_security_status import build_security_aggregate
from result_checks import annotate_result_checks
from self_test import check_verdict


def _write_profile(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "profile.yaml"
    path.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
    return path


def _clean_control() -> dict:
    return {
        "is_control": True,
        "fault_injected": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "semantic_state": {},
    }


def _faulted_row(fault_at: int, *, semantic_state: dict | None = None, boot_outcome: str = "success") -> dict:
    return {
        "is_control": False,
        "fault_at": fault_at,
        "fault_requested": fault_at,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": boot_outcome,
        "boot_slot": "exec",
        "semantic_state": semantic_state if semantic_state is not None else {},
    }


# ---------------------------------------------------------------------------
# Item 420: Faulted semantic assertion with absent path is an issue point
# ---------------------------------------------------------------------------


def test_item420_absent_faulted_semantic_path_fails_verdict_and_counts_in_security_aggregate(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: r69_item420_absent
            description: absent semantic path test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            semantic_assertions:
              faulted:
                semantic_state.records.key1: 1
            expect:
              should_find_issues: false
            """,
        )
    )
    rows = [_clean_control()] + [_faulted_row(i, semantic_state={}) for i in range(8)]
    annotate_result_checks(rows, profile)
    summary = summarize_runtime_sweep(
        rows,
        total_writes=8,
        expected_fault_points=8,
        profile=profile,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    verdict = compute_verdict(summary, profile.expect)
    aggregate = build_security_aggregate(
        {
            "summary": {"runtime_sweep": summary},
            "verdict": verdict,
            "expect": {
                "should_find_issues": False,
                "control_outcome": "success",
            },
        }
    )

    assert summary["issue_points"] == 8
    assert summary["semantic_observation_points"] == 8
    assert summary["issue_reasons"]["semantic_observation"] == 8
    assert summary["issue_breakdown"]["semantic"] == 8
    assert verdict.startswith("FAIL")
    assert "8 issue points" in verdict
    assert aggregate["status"] == "FINDINGS"


def test_item420_list_index_out_of_range_affects_only_missing_row(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: r69_item420_list_index
            description: list index out of range test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            semantic_assertions:
              faulted:
                semantic_state.items[1]: ok
            expect:
              should_find_issues: false
            """,
        )
    )
    rows = [
        _clean_control(),
        _faulted_row(0, semantic_state={"items": ["a", "ok"]}),
        _faulted_row(1, semantic_state={"items": ["a"]}),
        _faulted_row(2, semantic_state={"items": ["a", "ok"]}),
    ]
    annotate_result_checks(rows, profile)
    summary = summarize_runtime_sweep(
        rows,
        total_writes=3,
        expected_fault_points=3,
        profile=profile,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    verdict = compute_verdict(summary, profile.expect)

    assert summary["issue_points"] == 1
    assert summary["semantic_observation_points"] == 1
    assert summary["issue_reasons"] == {"semantic_observation": 1}
    assert result_issue_reasons(rows[1], "success") == []
    assert result_issue_reasons(rows[2], "success") == ["semantic_observation"]
    assert result_issue_reasons(rows[3], "success") == []
    assert verdict.startswith("FAIL")


def test_item420_control_scope_absent_path_fails_control_checks_and_timeout_not_issue(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: r69_item420_control_and_timeout
            description: control scope and timeout test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            semantic_assertions:
              control:
                semantic_state.records.key1: 1
              faulted:
                semantic_state.records.key1: 1
            expect:
              should_find_issues: false
            """,
        )
    )
    ctrl = _clean_control()
    timed_out = _faulted_row(0, semantic_state={}, boot_outcome="timeout")
    timed_out["timeout"] = True
    rows = [ctrl, timed_out]
    annotate_result_checks(rows, profile)

    # An absent control path is a failed control check, like a control assertion mismatch.
    assert ctrl["effective_outcome"] == "checks_failed"
    assert len(ctrl.get("semantic_observation_failures", [])) == 1
    assert result_issue_reasons(ctrl, "success") == ["semantic_observation"]

    # Timed-out faulted row is not turned into a semantic_observation issue.
    assert result_issue_reasons(timed_out, "success") == []


_CONTROL_ASSERTION_PROFILE = """
    schema_version: 1
    name: control_assertion_scope
    description: control semantic assertion scope
    platform: platforms/cortex_m4_flash_fast.repl
    flash_backend: faultFlash
    bootloader:
      elf: examples/vulnerable_ota/firmware.elf
      entry: 0x10000000
    memory:
      sram: { start: 0x20000000, end: 0x20020000 }
      write_granularity: 4
      slots:
        exec: { base: 0x10000000, size: 0x1000 }
        staging: { base: 0x10001000, size: 0x1000 }
    images:
      staging: examples/vulnerable_ota/firmware.bin
    success_criteria:
      vtor_in_slot: exec
    semantic_assertions:
      control:
        semantic_state.records.key1: 1
    expect:
      should_find_issues: false
"""


@pytest.mark.parametrize(
    ("control_state", "failure_field"),
    [
        ({}, "semantic_observation_failures"),
        ({"records": {"key1": 2}}, "semantic_assertion_failures"),
    ],
)
def test_control_semantic_path_missing_or_mismatched_fails_the_report_verdict(
    tmp_path: Path, control_state: dict, failure_field: str
) -> None:
    """A control assertion that cannot be observed fails like one that mismatches."""
    profile = load_profile(_write_profile(tmp_path, _CONTROL_ASSERTION_PROFILE))
    control = _clean_control()
    control["semantic_state"] = control_state
    rows = [control] + [_faulted_row(i) for i in range(4)]
    annotate_result_checks(rows, profile)
    assert control[failure_field]

    summary = summarize_runtime_sweep(
        rows,
        total_writes=4,
        expected_fault_points=4,
        profile=profile,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    assert summary["issue_points"] == 0
    assert summary["control"]["effective_outcome"] == "checks_failed"
    assert summary["control"]["issue_count"] == 1
    assert summary["control"][failure_field]

    verdict = compute_verdict(summary, profile.expect)
    assert verdict == "FAIL \u2014 control checks failed"
    aggregate = build_security_aggregate(
        {
            "summary": {"runtime_sweep": summary},
            "verdict": verdict,
            "expect": {"should_find_issues": False, "control_outcome": "success"},
        }
    )
    assert aggregate["status"] != "CLEAN"


def test_control_semantic_path_present_and_matching_passes(tmp_path: Path) -> None:
    profile = load_profile(_write_profile(tmp_path, _CONTROL_ASSERTION_PROFILE))
    control = _clean_control()
    control["semantic_state"] = {"records": {"key1": 1}}
    rows = [control] + [_faulted_row(i) for i in range(4)]
    annotate_result_checks(rows, profile)
    summary = summarize_runtime_sweep(
        rows,
        total_writes=4,
        expected_fault_points=4,
        profile=profile,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    assert summary["control"]["issue_count"] == 0
    assert compute_verdict(summary, profile.expect) == "PASS"


# ---------------------------------------------------------------------------
# Item 421: allow_control_only_issues requires a control finding on success
# ---------------------------------------------------------------------------


def test_item421_clean_success_control_with_no_findings_fails(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: r69_item421_clean_control
            description: clean control cannot pass allow_control_only_issues
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            expect:
              should_find_issues: true
              control_outcome: success
              allow_control_only_issues: true
            """,
        )
    )
    rows = [_clean_control()] + [_faulted_row(i) for i in range(8)]
    annotate_result_checks(rows, profile)
    summary = summarize_runtime_sweep(
        rows,
        total_writes=8,
        expected_fault_points=8,
        profile=profile,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    verdict = compute_verdict(summary, profile.expect)
    assert verdict == "FAIL \u2014 expected to find issues but found none"

    st_passed, st_reason = check_verdict(
        Path("profiles/synthetic.yaml"),
        {
            "expect": {
                "should_find_issues": True,
                "control_outcome": "success",
                "allow_control_only_issues": True,
            }
        },
        {"verdict": verdict, "summary": {"runtime_sweep": summary}},
        1,
    )
    assert st_passed is False
    assert st_reason == "Expected issues but found none"


def test_item421_control_probe_stuck_state_passes_and_coverage_gate_runs_first(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: r69_item421_probe_control
            description: control probe finding passes when coverage holds
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            semantic_assertions:
              control:
                semantic_state.slots.exec.magic_state: good
            expect:
              should_find_issues: true
              control_outcome: success
              allow_control_only_issues: true
            """,
        )
    )
    ctrl = _clean_control()
    ctrl["semantic_state"] = {"slots": {"exec": {"magic_state": "good"}}}
    rows = [ctrl] + [_faulted_row(i) for i in range(4)]
    annotate_result_checks(rows, profile)

    summary_covered = summarize_runtime_sweep(
        rows,
        total_writes=4,
        expected_fault_points=4,
        profile=profile,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    assert summary_covered["control"]["control_semantic_assertions_passed"] is True
    assert (
        compute_verdict(summary_covered, profile.expect)
        == "PASS \u2014 control exhibits expected success"
    )

    # Coverage gate runs BEFORE control-only PASS when campaign is not intentionally control-only.
    summary_uncovered = summarize_runtime_sweep(
        rows,
        total_writes=4,
        expected_fault_points=4,
        profile=profile,
        calibration_coverage={
            "status": "no_nvm_activity",
            "reason": "Calibration produced no NVM writes or erases.",
        },
    )
    verdict_uncovered = compute_verdict(summary_uncovered, profile.expect)
    assert verdict_uncovered == "FAIL \u2014 Calibration produced no NVM writes or erases."


def test_item421_wrong_image_control_outcome_still_passes(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: r69_item421_wrong_image_control
            description: broken control outcome wrong_image passes
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            expect:
              should_find_issues: true
              control_outcome: wrong_image
              allow_control_only_issues: true
            """,
        )
    )
    ctrl = _clean_control()
    ctrl["boot_outcome"] = "wrong_image"
    summary = summarize_runtime_sweep(
        [ctrl],
        total_writes=0,
        expected_fault_points=0,
        profile=profile,
    )
    assert (
        compute_verdict(summary, profile.expect)
        == "PASS \u2014 control exhibits expected wrong_image"
    )


# ---------------------------------------------------------------------------
# Item 422: PASS verdicts never claim "0 bricks" when bricks > 0
# ---------------------------------------------------------------------------


def test_item422_pass_verdict_never_says_zero_bricks_and_reports_exploratory_findings() -> None:
    summary_with_rollbacks = {
        "total_fault_points": 20,
        "bricks": 12,
        "issue_points": 12,
        "semantic_issue_points": 0,
        "invariant_issue_points": 0,
        "recoveries": 8,
        "resilient_rollbacks": 8,
        "timeout_points": 0,
    }
    v_expected = compute_verdict(
        summary_with_rollbacks,
        ExpectConfig(should_find_issues=True, mode="regression"),
    )
    assert v_expected == "PASS \u2014 found 12 issue points (12 bricks, expected)"
    assert "0 bricks" not in v_expected

    v_expl_rb = compute_verdict(
        summary_with_rollbacks,
        ExpectConfig(should_find_issues=False, mode="exploratory"),
    )
    assert v_expl_rb == "PASS \u2014 exploratory: 12 issue points (12 bricks)"
    assert "0 bricks" not in v_expl_rb

    v_fail = compute_verdict(
        summary_with_rollbacks,
        ExpectConfig(should_find_issues=False, mode="regression"),
    )
    assert v_fail == "FAIL \u2014 found 12 issue points (12 boot mismatches, 0 semantic, 0 invariant)"

    summary_no_rollbacks = dict(summary_with_rollbacks, resilient_rollbacks=0)
    v_expl = compute_verdict(
        summary_no_rollbacks,
        ExpectConfig(should_find_issues=False, mode="exploratory"),
    )
    assert v_expl == "PASS \u2014 exploratory: 12 issue points (12 bricks)"

    summary_iskip_plus_bricks = {
        "total_fault_points": 10,
        "bricks": 2,
        "issue_points": 2,
        "instruction_skip_points": 5,
        "security_bypass_points": 0,
        "dos_crash_points": 5,
        "dos_recovery_points": 0,
        "resilient_rollbacks": 0,
        "timeout_points": 0,
    }
    v_iskip_expected = compute_verdict(
        summary_iskip_plus_bricks,
        ExpectConfig(should_find_issues=True, mode="regression"),
    )
    assert v_iskip_expected == "PASS \u2014 found 2 issue points (2 bricks, expected)"
    assert "0 security bypass" not in v_iskip_expected

    v_iskip_expl = compute_verdict(
        summary_iskip_plus_bricks,
        ExpectConfig(should_find_issues=False, mode="exploratory"),
    )
    assert v_iskip_expl == "PASS \u2014 exploratory: 2 issue points (2 bricks)"
    assert "0 security bypass" not in v_iskip_expl


# ---------------------------------------------------------------------------
# Item 428: required_issue_reasons and ignored_issue_fault_types in audit verdict
# ---------------------------------------------------------------------------


def test_item428_required_issue_reasons_enforced_in_compute_verdict(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: r69_item428_required_reason
            description: required issue reason test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            semantic_assertions:
              faulted:
                semantic_state.ok: true
            expect:
              should_find_issues: true
              required_issue_reasons: [boot_outcome]
            """,
        )
    )
    rows = [_clean_control()] + [_faulted_row(i, semantic_state={"ok": False}) for i in range(4)]
    annotate_result_checks(rows, profile)
    summary = summarize_runtime_sweep(
        rows,
        total_writes=4,
        expected_fault_points=4,
        profile=profile,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    verdict = compute_verdict(summary, profile.expect)
    assert verdict == "FAIL \u2014 required issue reason boot_outcome not found"

    # Exact key matching (substring 'semantic' does not match 'semantic_assertion').
    sub_expect = ExpectConfig(
        should_find_issues=True,
        required_issue_reasons=["semantic"],
    )
    assert (
        compute_verdict(summary, sub_expect)
        == "FAIL \u2014 required issue reason semantic not found"
    )

    exact_expect = ExpectConfig(
        should_find_issues=True,
        required_issue_reasons=["semantic_assertion"],
    )
    assert compute_verdict(summary, exact_expect).startswith("PASS \u2014 ")


def test_item428_ignored_issue_fault_types_enforced_in_summary_and_verdict(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: r69_item428_ignored_ft
            description: ignored fault type test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            expect:
              should_find_issues: false
              ignored_issue_fault_types: [power_loss]
            """,
        )
    )
    rows = [_clean_control()] + [_faulted_row(i, boot_outcome="no_boot") for i in range(8)]
    summary = summarize_runtime_sweep(
        rows,
        total_writes=8,
        expected_fault_points=8,
        profile=profile,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    verdict = compute_verdict(summary, profile.expect)
    assert summary["issue_points"] == 8
    assert summary["ignored_issue_points"] == 8
    assert summary["ignored_issue_fault_types"] == ["power_loss"]
    assert summary["ignored_issue_points_by_type"] == {"power_loss": 8}
    assert verdict == "PASS \u2014 0 non-ignored issue points (8 power_loss ignored)"

    # Non-ignored fault type issues still fail.
    erase_row = _faulted_row(8, boot_outcome="no_boot")
    erase_row["fault_type"] = "e"
    summary_mixed = summarize_runtime_sweep(
        rows + [erase_row],
        total_writes=9,
        expected_fault_points=9,
        profile=profile,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    verdict_mixed = compute_verdict(summary_mixed, profile.expect)
    assert verdict_mixed.startswith("FAIL \u2014 found 1 issue points")


_EXPECT_KEYS_PROFILE = """
    schema_version: 1
    name: expect_issue_keys
    description: ignored fault types and required issue reasons
    platform: platforms/cortex_m4_flash_fast.repl
    flash_backend: faultFlash
    bootloader:
      elf: examples/vulnerable_ota/firmware.elf
      entry: 0x10000000
    memory:
      sram: {{ start: 0x20000000, end: 0x20020000 }}
      write_granularity: 4
      slots:
        exec: {{ base: 0x10000000, size: 0x1000 }}
        staging: {{ base: 0x10001000, size: 0x1000 }}
    images:
      staging: examples/vulnerable_ota/firmware.bin
    success_criteria:
      vtor_in_slot: exec
    semantic_assertions:
      faulted:
        semantic_state.ok: true
    expect:
{expect}
"""


def _expect_keys_summary(tmp_path: Path, expect_yaml: str, rows: list) -> tuple:
    profile = load_profile(
        _write_profile(
            tmp_path,
            _EXPECT_KEYS_PROFILE.format(
                expect=textwrap.indent(textwrap.dedent(expect_yaml).strip(), " " * 6)
            ),
        )
    )
    annotate_result_checks(rows, profile)
    summary = summarize_runtime_sweep(
        rows,
        total_writes=len(rows) - 1,
        expected_fault_points=len(rows) - 1,
        profile=profile,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    return profile, summary


def _typed_row(fault_at: int, fault_type: str, **kwargs) -> dict:
    row = _faulted_row(fault_at, semantic_state={"ok": True}, **kwargs)
    row["fault_type"] = fault_type
    return row


def test_expect_fault_type_matching_uses_the_label_of_a_suffixed_code() -> None:
    assert normalize_expect_fault_type("i:0x8000") == "instruction_skip"
    assert normalize_expect_fault_type("i:0x8000:nop") == "instruction_skip"
    assert normalize_expect_fault_type("tb:0x10:0x20:3") == "timed_bit_corruption"
    assert normalize_expect_fault_type("instruction_skip") == "instruction_skip"
    assert normalize_expect_fault_type("w") == "power_loss"
    assert normalize_expect_fault_type("w:sp") == "swap_progress"
    assert normalize_expect_fault_type("m:w") == "metadata_power_loss"
    assert normalize_expect_fault_type("phase2_fault") == "phase2"


def test_ignored_instruction_skip_matches_address_suffixed_rows(tmp_path: Path) -> None:
    rows = (
        [_clean_control()]
        + [_typed_row(i, "i:0x8000", boot_outcome="wrong_image") for i in range(3)]
        + [_typed_row(i, "w") for i in range(3, 6)]
    )
    profile, summary = _expect_keys_summary(
        tmp_path,
        """
        should_find_issues: false
        ignored_issue_fault_types: [instruction_skip]
        """,
        rows,
    )
    assert summary["issue_points"] == 3
    assert summary["security_bypass_points"] == 3
    assert summary["ignored_issue_points"] == 3
    assert summary["ignored_issue_points_by_type"] == {"instruction_skip": 3}
    assert compute_verdict(summary, profile.expect) == (
        "PASS \u2014 0 non-ignored issue points (3 instruction_skip ignored)"
    )


def test_ignored_instruction_skip_bypasses_do_not_shape_a_failing_verdict(
    tmp_path: Path,
) -> None:
    rows = (
        [_clean_control()]
        + [_typed_row(i, "i:0x8000", boot_outcome="wrong_image") for i in range(3)]
        + [_typed_row(i, "w", boot_outcome="no_boot") for i in range(3, 5)]
        + [_typed_row(5, "w")]
    )
    profile, summary = _expect_keys_summary(
        tmp_path,
        """
        should_find_issues: false
        ignored_issue_fault_types: [instruction_skip]
        """,
        rows,
    )
    assert summary["issue_points"] == 5
    assert compute_verdict(summary, profile.expect) == (
        "FAIL \u2014 found 2 issue points (2 boot mismatches, 0 semantic, 0 invariant)"
    )


@pytest.mark.parametrize(
    ("expect_yaml", "verdict"),
    [
        (
            """
            should_find_issues: false
            ignored_issue_fault_types: [power_loss]
            """,
            "FAIL \u2014 found 3 issue points (2 boot mismatches, 1 semantic, 0 invariant)",
        ),
        (
            """
            should_find_issues: true
            ignored_issue_fault_types: [power_loss]
            """,
            "PASS \u2014 found 3 issue points (2 bricks, expected)",
        ),
        (
            """
            mode: exploratory
            ignored_issue_fault_types: [power_loss]
            """,
            "PASS \u2014 exploratory: 3 issue points (2 bricks)",
        ),
    ],
)
def test_every_count_in_a_verdict_excludes_ignored_points(
    tmp_path: Path, expect_yaml: str, verdict: str
) -> None:
    semantic_only = _typed_row(10, "b")
    semantic_only["semantic_state"] = {"ok": False}
    rows = (
        [_clean_control()]
        + [_typed_row(i, "w", boot_outcome="no_boot") for i in range(8)]
        + [_typed_row(i, "b", boot_outcome="no_boot") for i in range(8, 10)]
        + [semantic_only]
        + [_typed_row(i, "b") for i in range(11, 14)]
    )
    profile, summary = _expect_keys_summary(tmp_path, expect_yaml, rows)
    assert summary["issue_points"] == 11
    assert summary["bricks"] == 10
    assert summary["ignored_issue_points"] == 8
    assert compute_verdict(summary, profile.expect) == verdict
    assert summary["fault_type_issue_breakdown"] == {
        "power_loss": {"boot_mismatch": 8},
        "bit_corruption": {"boot_mismatch": 2, "semantic": 1},
    }


def test_required_issue_reason_is_not_satisfied_by_ignored_points(tmp_path: Path) -> None:
    semantic_only = _typed_row(5, "b")
    semantic_only["semantic_state"] = {"ok": False}
    rows = (
        [_clean_control()]
        + [_typed_row(i, "w", boot_outcome="no_boot") for i in range(3)]
        + [semantic_only]
        + [_typed_row(i, "b") for i in range(6, 9)]
    )
    expect_yaml = """
        should_find_issues: true
        ignored_issue_fault_types: [power_loss]
        required_issue_reasons: [boot_outcome]
        """
    profile, summary = _expect_keys_summary(tmp_path, expect_yaml, rows)
    assert summary["issue_reasons"] == {"boot_outcome": 3, "semantic_assertion": 1}
    verdict = compute_verdict(summary, profile.expect)
    assert verdict == "FAIL \u2014 required issue reason boot_outcome not found"
    assert summary["fault_type_issue_reasons"] == {
        "power_loss": {"boot_outcome": 3},
        "bit_corruption": {"semantic_assertion": 1},
    }

    # The self-test check enforces the same two keys over the same points.
    st_passed, st_reason = check_verdict(
        Path("profiles/synthetic.yaml"),
        {
            "expect": {
                "should_find_issues": True,
                "control_outcome": "success",
                "allow_semantic_only_issues": True,
                "ignored_issue_fault_types": ["power_loss"],
                "required_issue_reasons": ["boot_outcome"],
            }
        },
        {"verdict": verdict, "summary": {"runtime_sweep": summary}},
        1,
    )
    assert st_passed is False
    assert st_reason == "Missing expected issue reason(s): boot_outcome"

    # A reason carried by a non-ignored point still satisfies the requirement.
    satisfied = ExpectConfig(
        should_find_issues=True,
        ignored_issue_fault_types=["power_loss"],
        required_issue_reasons=["semantic_assertion"],
    )
    assert compute_verdict(summary, satisfied) == (
        "PASS \u2014 found 1 issue points (expected)"
    )


# ---------------------------------------------------------------------------
# Item 429: Resilient rollback requires verified, allowed previous_image
# ---------------------------------------------------------------------------


def _multiboot_cycle_row(
    outcomes: list[str],
    *,
    previous_image_evidence: str | None = "matched",
    previous_image_allowed: bool | None = None,
    image_policy_rejected: bool = False,
) -> dict:
    cycles = []
    for idx, outcome in enumerate(outcomes):
        sigs: dict = {}
        if idx > 0 and previous_image_evidence is not None:
            sigs["previous_image_evidence"] = previous_image_evidence
        if idx > 0 and image_policy_rejected:
            sigs["image_policy_rejected"] = True
        cycles.append(
            {
                "cycle": idx,
                "boot_outcome": outcome,
                "boot_slot": "exec",
                "signals": sigs,
            }
        )
    row = {
        "is_control": False,
        "fault_at": 5,
        "fault_requested": 5,
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": outcomes[0],
        "boot_slot": "exec",
        "initial_boot_outcome": outcomes[0],
        "initial_boot_slot": "exec",
        "final_boot_outcome": outcomes[-1],
        "final_boot_slot": "exec",
        "boot_cycles": cycles,
        "multi_boot_analysis": {
            "status": "converged",
            "initial_outcome": outcomes[0],
            "final_outcome": outcomes[-1],
            "final_slot": "exec",
        },
    }
    if previous_image_allowed is not None:
        row["previous_image_allowed"] = previous_image_allowed
    return row


def test_item429_wrong_image_convergence_is_issue_not_resilient_rollback() -> None:
    row = _multiboot_cycle_row(
        ["success", "wrong_image", "wrong_image"],
        previous_image_evidence="different",
        previous_image_allowed=True,
    )
    assert is_resilient_rollback(row) is False
    assert "boot_outcome" in result_issue_reasons(row, "success")
    assert result_has_issues(row, "success") is True
    assert result_is_recovery(row, "success") is False
    assert classify_failure_class(row) == "wrong_image"


def test_item429_previous_image_allowed_with_matched_digest_is_resilient_rollback(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: r69_item429_allowed
            description: previous image allowed
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              exec: examples/vulnerable_ota/firmware.bin
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
              image_hash: true
              allowed_images: [exec, staging]
            expect:
              should_find_issues: false
            """,
        )
    )
    row = _multiboot_cycle_row(
        ["success", "previous_image", "previous_image"],
        previous_image_evidence="matched",
    )
    summary = summarize_runtime_sweep(
        [_clean_control(), row],
        total_writes=1,
        expected_fault_points=1,
        profile=profile,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    assert is_resilient_rollback(row) is True
    assert result_has_issues(row, "success") is False
    assert classify_failure_class(row) == "resilient_rollback"
    assert summary["resilient_rollbacks"] == 1
    assert summary["issue_points"] == 0
    assert compute_verdict(summary, profile.expect) == "PASS \u2014 0 bricks, 1 resilient rollbacks"


def test_item429_previous_image_excluded_or_unmatched_is_issue_point(tmp_path: Path) -> None:
    profile_excluded = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: r69_item429_excluded
            description: previous image excluded
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              exec: examples/vulnerable_ota/firmware.bin
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
              image_hash: true
              expected_image: staging
            expect:
              should_find_issues: false
            """,
        )
    )
    row_excluded = _multiboot_cycle_row(
        ["success", "previous_image", "previous_image"],
        previous_image_evidence="matched",
    )
    summary = summarize_runtime_sweep(
        [_clean_control(), row_excluded],
        total_writes=1,
        expected_fault_points=1,
        profile=profile_excluded,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    assert is_resilient_rollback(row_excluded) is False
    assert "boot_outcome" in result_issue_reasons(row_excluded, "success")
    assert classify_failure_class(row_excluded) == "previous_image"
    assert summary["resilient_rollbacks"] == 0
    assert summary["issue_points"] == 1
    assert compute_verdict(summary, profile_excluded.expect).startswith("FAIL \u2014 ")

    # Unmatched digest also cannot be a resilient rollback even when previous image is allowed.
    row_unmatched = _multiboot_cycle_row(
        ["success", "previous_image", "previous_image"],
        previous_image_evidence="unavailable",
        previous_image_allowed=True,
    )
    assert is_resilient_rollback(row_unmatched) is False
    assert "boot_outcome" in result_issue_reasons(row_unmatched, "success")
