"""Tests for Item 137: append_once expected_delta, direct-leaf verify_only, and semantic_assertions allowed_keys_under."""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path
from typing import Any, Dict, List

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from fault_inject import FaultResult
from invariants import InvariantViolation, check_reference_state_atomicity
from profile_loader import ProfileError, load_profile
from result_checks import annotate_result_checks


def _write_profile(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "profile.yaml"
    path.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
    return path


def _fault_result(
    nvm_state: Dict[str, Any],
    *,
    is_control: bool = False,
    boot_outcome: str = "success",
    fault_at: int = 1,
) -> FaultResult:
    return FaultResult(
        fault_at=fault_at,
        boot_outcome=boot_outcome,
        boot_slot="exec",
        nvm_state=nvm_state,
        raw_log="",
        is_control=is_control,
    )


def _control_result_dict(
    before: Dict[str, Any],
    cycles: List[Dict[str, Any]],
) -> Dict[str, Any]:
    return {
        "is_control": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_injected": False,
        "boot_cycles": cycles,
        "nvm_state": cycles[-1]["semantic_state"],
        "update_sequence": {
            "phase_records": [
                {
                    "phase_name": "init",
                    "fault_injection": False,
                    "semantic_state": before,
                },
                {
                    "phase_name": "apply",
                    "fault_injection": True,
                    "semantic_state": cycles[-1]["semantic_state"],
                },
            ]
        },
    }


def _fault_result_dict(
    before: Dict[str, Any],
    cycles: List[Dict[str, Any]],
) -> Dict[str, Any]:
    return {
        "is_control": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_injected": True,
        "boot_cycles": cycles,
        "nvm_state": cycles[-1]["semantic_state"],
        "update_sequence": {
            "phase_records": [
                {
                    "phase_name": "init",
                    "fault_injection": False,
                    "semantic_state": before,
                },
                {
                    "phase_name": "apply",
                    "fault_injection": True,
                    "semantic_state": cycles[0]["semantic_state"],
                },
            ]
        },
    }


def test_append_once_expected_delta_rejects_wrong_control_item_and_accepts_right(
    tmp_path: Path,
) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: append_once_expected_delta
            description: test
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
            invariants:
              - reference_state_atomicity
            invariant_config:
              reference_state_atomicity:
                repeat:
                  queue.entries:
                    mode: append_once
                    expected_delta: ["item_b"]
            expect:
              should_find_issues: false
            """,
        )
    )
    cfg = profile.invariant_config
    before = {"queue": {"entries": ["item_a"]}}

    # Single-cycle control appending the wrong item fails closed instead of learning "item_a".
    wrong_single = [{"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a", "item_a"]}}}]
    with pytest.raises(ValueError, match="expected per-cycle delta"):
        check_reference_state_atomicity(
            _fault_result(wrong_single[-1]["semantic_state"], is_control=True),
            invariant_config=cfg,
            result_dict=_control_result_dict(before, wrong_single),
            control_state=wrong_single[-1]["semantic_state"],
        )

    # Single-cycle control appending ["item_b"] passes.
    good_single = [{"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a", "item_b"]}}}]
    check_reference_state_atomicity(
        _fault_result(good_single[-1]["semantic_state"], is_control=True),
        invariant_config=cfg,
        result_dict=_control_result_dict(before, good_single),
        control_state=good_single[-1]["semantic_state"],
    )

    # Multi-cycle control appending the wrong item twice also fails closed.
    wrong_multi = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a", "item_a"]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a", "item_a", "item_a"]}}},
    ]
    with pytest.raises(ValueError, match="expected per-cycle delta"):
        check_reference_state_atomicity(
            _fault_result(wrong_multi[-1]["semantic_state"], is_control=True),
            invariant_config=cfg,
            result_dict=_control_result_dict(before, wrong_multi),
            control_state=wrong_multi[-1]["semantic_state"],
        )

    # Multi-cycle control appending ["item_b"] each cycle passes.
    good_multi = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a", "item_b"]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a", "item_b", "item_b"]}}},
    ]
    check_reference_state_atomicity(
        _fault_result(good_multi[-1]["semantic_state"], is_control=True),
        invariant_config=cfg,
        result_dict=_control_result_dict(before, good_multi),
        control_state=good_multi[-1]["semantic_state"],
    )

    # Faulted run: valid rollback on cut + append on repeat passes; wrong repeat fails.
    good_fault_cycles = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a"]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a", "item_b"]}}},
    ]
    check_reference_state_atomicity(
        _fault_result(good_fault_cycles[-1]["semantic_state"]),
        invariant_config=cfg,
        result_dict=_fault_result_dict(before, good_fault_cycles),
        control_state=good_multi[-1]["semantic_state"],
        control_cycle_count=len(good_multi),
    )

    bad_fault_cycles = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a"]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a", "item_wrong"]}}},
    ]
    with pytest.raises(InvariantViolation) as exc:
        check_reference_state_atomicity(
            _fault_result(bad_fault_cycles[-1]["semantic_state"]),
            invariant_config=cfg,
            result_dict=_fault_result_dict(before, bad_fault_cycles),
            control_state=good_multi[-1]["semantic_state"],
            control_cycle_count=len(good_multi),
        )
    assert exc.value.details["violations"][0]["path"] == "queue.entries"


def test_append_once_expected_cycle_deltas_and_profile_validation(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: append_once_cycle_deltas
            description: test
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
            invariants:
              - reference_state_atomicity
            invariant_config:
              reference_state_atomicity:
                repeat:
                  queue.entries:
                    mode: append_once
                    expected_cycle_deltas:
                      0: ["item_b"]
                      1: ["item_c"]
            expect:
              should_find_issues: false
            """,
        )
    )
    cfg = profile.invariant_config
    before = {"queue": {"entries": ["item_a"]}}
    good_control = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a", "item_b"]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a", "item_b", "item_c"]}}},
    ]
    check_reference_state_atomicity(
        _fault_result(good_control[-1]["semantic_state"], is_control=True),
        invariant_config=cfg,
        result_dict=_control_result_dict(before, good_control),
        control_state=good_control[-1]["semantic_state"],
    )

    # Faulted cut committed cycle 0 ("item_b"), repeat appends cycle 1 ("item_c").
    check_reference_state_atomicity(
        _fault_result(good_control[-1]["semantic_state"]),
        invariant_config=cfg,
        result_dict=_fault_result_dict(before, good_control),
        control_state=good_control[-1]["semantic_state"],
        control_cycle_count=len(good_control),
    )
    # Faulted cut rolled back cycle 0, repeat appends cycle 1 ("item_c").
    rolled_back = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a"]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"entries": ["item_a", "item_c"]}}},
    ]
    check_reference_state_atomicity(
        _fault_result(rolled_back[-1]["semantic_state"]),
        invariant_config=cfg,
        result_dict=_fault_result_dict(before, rolled_back),
        control_state=good_control[-1]["semantic_state"],
        control_cycle_count=len(good_control),
    )

    # Rejects mutually exclusive expected_delta + expected_cycle_deltas in profile_loader.
    with pytest.raises(ProfileError, match="mutually exclusive"):
        load_profile(
            _write_profile(
                tmp_path,
                """
                schema_version: 1
                name: bad_repeat
                description: test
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
                invariants:
                  - reference_state_atomicity
                invariant_config:
                  reference_state_atomicity:
                    repeat:
                      queue.entries:
                        mode: append_once
                        expected_delta: ["x"]
                        expected_cycle_deltas:
                          0: ["x"]
                expect:
                  should_find_issues: false
                """,
            )
        )


def test_verify_only_direct_leaf_predicate_list_and_mapping(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: direct_verify_only
            description: test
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
            invariants:
              - reference_state_atomicity
            invariant_config:
              reference_state_atomicity:
                finding_codes:
                  rewritten: digest_corrupt
                  untouched: untouched_corrupt
                verify_only:
                  - path: records.alpha
                    valid_pattern: "^[0-9a-f]{8}$"
                    category: rewritten
            expect:
              should_find_issues: false
            """,
        )
    )
    cfg = profile.invariant_config
    before = {"records": {"alpha": "11111111"}, "meta": {"version": 1}}
    after = {"records": {"alpha": "22222222"}, "meta": {"version": 2}}

    # Third valid 8-hex digest passes without needing a separate boolean leaf,
    # even when meta.version is at before or after.
    valid_cut_cycles = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"records": {"alpha": "deadbeef"}, "meta": {"version": 1}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"records": {"alpha": "cafebabe"}, "meta": {"version": 2}}},
    ]
    check_reference_state_atomicity(
        _fault_result(valid_cut_cycles[-1]["semantic_state"]),
        invariant_config=cfg,
        result_dict=_fault_result_dict(before, valid_cut_cycles),
        control_state=after,
    )

    # Sentinel "<unread>" and empty string "" fail with configured finding code.
    for bad_value in ("<unread>", ""):
        bad_cycles = [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"records": {"alpha": bad_value}, "meta": {"version": 1}}},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": {"records": {"alpha": "22222222"}, "meta": {"version": 2}}},
        ]
        with pytest.raises(InvariantViolation) as raised:
            check_reference_state_atomicity(
                _fault_result(bad_cycles[-1]["semantic_state"]),
                invariant_config=cfg,
                result_dict=_fault_result_dict(before, bad_cycles),
                control_state=after,
            )
        assert raised.value.details["finding_code"] == "digest_corrupt"
        assert any(
            v["path"] == "records.alpha" and v["actual"] == bad_value
            for v in raised.value.details["violations"]
        )

    # Mapping form with invalid_values also works directly on leaf.
    mapping_cfg = {
        "reference_state_atomicity": {
            "finding_code": "bad_sentinel",
            "verify_only": {
                "records.alpha": {"invalid_values": ["<unread>", ""]},
            },
        }
    }
    check_reference_state_atomicity(
        _fault_result({"records": {"alpha": "anything_else"}}),
        invariant_config=mapping_cfg,
        result_dict=_fault_result_dict(
            {"records": {"alpha": "init"}},
            [{"cycle": 0, "boot_outcome": "success", "semantic_state": {"records": {"alpha": "anything_else"}}}],
        ),
        control_state={"records": {"alpha": "final"}},
    )
    with pytest.raises(InvariantViolation) as raised_inv:
        check_reference_state_atomicity(
            _fault_result({"records": {"alpha": "<unread>"}}),
            invariant_config=mapping_cfg,
            result_dict=_fault_result_dict(
                {"records": {"alpha": "init"}},
                [{"cycle": 0, "boot_outcome": "success", "semantic_state": {"records": {"alpha": "<unread>"}}}],
            ),
            control_state={"records": {"alpha": "final"}},
        )
    assert raised_inv.value.details["finding_code"] == "bad_sentinel"

    # Invalid regex rejected at profile load.
    with pytest.raises(ProfileError, match="invalid regex"):
        load_profile(
            _write_profile(
                tmp_path,
                """
                schema_version: 1
                name: bad_regex
                description: test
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
                invariants:
                  - reference_state_atomicity
                invariant_config:
                  reference_state_atomicity:
                    verify_only:
                      - path: records.alpha
                        valid_pattern: "[unterminated"
                expect:
                  should_find_issues: false
                """,
            )
        )


def test_verify_only_verified_and_tolerated_paths_excluded_from_cut_violations() -> None:
    """Item 155 AT1 & AT2: verified verify_only and tolerated paths stay out of cut violations."""
    cfg = {
        "reference_state_atomicity": {
            "finding_code": "non_atomic_cut",
            "verify_only": {
                "data.aux": {
                    "valid_pattern": "^[0-9a-f]{8}$",
                    "category": "rewritten",
                },
            },
            "tolerated": {
                "data.tol": ["mid"],
            },
        }
    }
    before = {"data": {"target": "old", "aux": "11111111", "tol": "start"}}
    after = {"data": {"target": "new", "aux": "22222222", "tol": "end"}}

    # AT1: data.target is unexpected while data.aux matches valid_pattern
    # (phase="verified") and data.tol is tolerated (phase="tolerated").
    # Only data.target may appear in cut violations, after_cut, and
    # written_path_values.after_cut.
    cut_state_verified = {
        "data": {"target": "broken", "aux": "33333333", "tol": "mid"}
    }
    with pytest.raises(InvariantViolation) as exc_verified:
        check_reference_state_atomicity(
            _fault_result(cut_state_verified),
            invariant_config=cfg,
            result_dict=_fault_result_dict(
                before,
                [{"cycle": 0, "boot_outcome": "success", "semantic_state": cut_state_verified}],
            ),
            control_state=after,
        )
    details = exc_verified.value.details
    cut_violation_paths = [v["path"] for v in details["violations"] if v["stage"] == "cut"]
    assert cut_violation_paths == ["data.target"]
    after_cut_paths = [item["path"] for item in details["after_cut"]]
    assert after_cut_paths == ["data.target"]
    assert details["written_path_values"]["after_cut"] == {"data.target": "broken"}
    assert "data.aux" not in details["written_path_values"]["after_cut"]
    assert "data.tol" not in details["written_path_values"]["after_cut"]

    # AT2: Direct-leaf verify_only failure (data.aux="corrupt") IS still reported.
    cut_state_corrupt = {
        "data": {"target": "broken", "aux": "corrupt", "tol": "mid"}
    }
    with pytest.raises(InvariantViolation) as exc_corrupt:
        check_reference_state_atomicity(
            _fault_result(cut_state_corrupt),
            invariant_config=cfg,
            result_dict=_fault_result_dict(
                before,
                [{"cycle": 0, "boot_outcome": "success", "semantic_state": cut_state_corrupt}],
            ),
            control_state=after,
        )
    corrupt_details = exc_corrupt.value.details
    corrupt_paths = [v["path"] for v in corrupt_details["violations"] if v["stage"] == "cut"]
    assert corrupt_paths == ["data.aux", "data.target"]
    assert corrupt_details["written_path_values"]["after_cut"] == {
        "data.aux": "corrupt",
        "data.target": "broken",
    }

    # Verify standalone verify_only failure when data.target is cleanly at before.
    cut_only_aux_corrupt = {
        "data": {"target": "old", "aux": "corrupt", "tol": "start"}
    }
    with pytest.raises(InvariantViolation) as exc_only_aux:
        check_reference_state_atomicity(
            _fault_result(cut_only_aux_corrupt),
            invariant_config=cfg,
            result_dict=_fault_result_dict(
                before,
                [{"cycle": 0, "boot_outcome": "success", "semantic_state": cut_only_aux_corrupt}],
            ),
            control_state=after,
        )
    assert any(
        v["path"] == "data.aux" and v["actual"] == "corrupt"
        for v in exc_only_aux.value.details["violations"]
    )


def test_semantic_assertions_allowed_keys_under_control_clean_and_faulted(
    tmp_path: Path,
) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: allowed_keys_reset
            description: test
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
              allowed_keys_under:
                "records.": ["header"]
              all_cycles:
                allowed_keys_under:
                  "records.": ["header"]
              phases:
                reset_clean:
                  forbidden_prefix_except:
                    "records.": ["header"]
            expect:
              should_find_issues: false
            """,
        )
    )

    # Passing state: only records.header (including nested subkeys) present.
    passing_rows = [
        {
            "is_control": True,
            "fault_at": 0,
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": {"records": {"header": {"v": 1}}, "other": 9}},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": {"records": {"header": {"v": 1}}, "other": 9}},
            ],
            "update_sequence": {
                "phase_records": [
                    {"phase_name": "populate", "fault_injection": False, "semantic_state": {"records": {"header": {"v": 1}, "stale": "ok_in_populate"}}},
                    {"phase_name": "reset_clean", "fault_injection": False, "semantic_state": {"records": {"header": {"v": 1}}}},
                ]
            },
        },
        {
            "is_control": False,
            "fault_at": 3,
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": {"records": {"header": {"v": 1}}}},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": {"records": {"header": {"v": 1}}}},
            ],
        },
    ]
    annotate_result_checks(passing_rows, profile)
    assert not passing_rows[0].get("semantic_assertion_failures")
    assert not passing_rows[1].get("semantic_assertion_failures")

    # Failing states: leftover records.stale on final state, on cycle 0, and on clean phase reset_clean.
    failing_rows = [
        {
            "is_control": False,
            "fault_at": 4,
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "semantic_state": {"records": {"header": "ok", "stale": "leftover"}},
        },
        {
            "is_control": False,
            "fault_at": 5,
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": {"records": {"header": "ok", "stale_cycle0": "bad"}}},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": {"records": {"header": "ok"}}},
            ],
        },
        {
            "is_control": True,
            "fault_at": 0,
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "semantic_state": {"records": {"header": "ok"}},
            "update_sequence": {
                "phase_records": [
                    {"phase_name": "reset_clean", "fault_injection": False, "semantic_state": {"records": {"header": "ok", "leftover": 1}}},
                ]
            },
        },
    ]
    annotate_result_checks(failing_rows, profile)

    f0 = failing_rows[0].get("semantic_assertion_failures") or []
    assert any(item["path"] == "records.stale" and item["rule"] == "allowed_keys_under" for item in f0)

    f1 = failing_rows[1].get("semantic_assertion_failures") or []
    assert any(item["path"] == "records.stale_cycle0" and item.get("cycle") == 0 for item in f1)

    f2 = failing_rows[2].get("semantic_assertion_failures") or []
    assert any(item["path"] == "records.leftover" and item.get("phase_name") == "reset_clean" for item in f2)


def test_semantic_assertions_all_cycles_requires_complete_distinct_boot_cycles(
    tmp_path: Path,
) -> None:
    """Item 172: all_cycles fails closed on missing, empty, truncated, or duplicate boot_cycles."""
    from audit_report import summarize_runtime_sweep

    profile_path = _write_profile(
        tmp_path,
        textwrap.dedent(
            """\
            schema_version: 1
            name: all_cycles_strict_test
            platform: platforms/stm32f4_fast.repl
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
            fault_sweep:
              boot_cycles: 2
            semantic_assertions:
              all_cycles:
                state: ready
            expect:
              should_find_issues: false
            """
        ),
    )
    profile = load_profile(profile_path)

    # AT1: Missing repeat cycle (only cycle 0 present) fails closed with observation failure for cycle 1.
    row_short = {
        "is_control": False,
        "fault_at": 1,
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"state": "ready"}},
        ],
    }
    annotate_result_checks([row_short], profile)
    obs_short = row_short.get("semantic_observation_failures") or []
    assert any(
        item.get("scope") == "all_cycles"
        and item.get("cycle") == 1
        and item.get("reason") == "missing_boot_cycle"
        for item in obs_short
    )
    assert row_short["effective_outcome"] == "checks_failed"
    assert any(
        fc.get("kind") == "semantic_observation" and fc.get("name") == "boot_cycles"
        for fc in (row_short.get("effective_failed_checks") or [])
    )
    assert (
        summarize_runtime_sweep([row_short], total_writes=5, profile=profile)[
            "semantic_observation_points"
        ]
        == 1
    )

    # AT2: Empty or absent boot_cycles fails closed instead of falling back to top-level state.
    row_empty = {
        "is_control": False,
        "fault_at": 2,
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "semantic_state": {"state": "ready"},
        "boot_cycles": [],
    }
    row_absent = {
        "is_control": False,
        "fault_at": 3,
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "semantic_state": {"state": "ready"},
    }
    annotate_result_checks([row_empty, row_absent], profile)
    for row_missing in (row_empty, row_absent):
        obs = row_missing.get("semantic_observation_failures") or []
        assert {item.get("cycle") for item in obs if item.get("scope") == "all_cycles"} == {0, 1}
        assert all(item.get("reason") == "missing_boot_cycles" for item in obs)
        assert row_missing["effective_outcome"] == "checks_failed"
        assert any(
            fc.get("kind") == "semantic_observation" and fc.get("name") == "boot_cycles"
            for fc in (row_missing.get("effective_failed_checks") or [])
        )
        assert (
            summarize_runtime_sweep([row_missing], total_writes=5, profile=profile)[
                "semantic_observation_points"
            ]
            == 1
        )

    # AT3: Duplicate cycle index [0, 0] (and extra duplicate [0, 1, 0]) fails.
    row_dup = {
        "is_control": False,
        "fault_at": 4,
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"state": "ready"}},
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"state": "ready"}},
        ],
    }
    row_extra_dup = {
        "is_control": False,
        "fault_at": 5,
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"state": "ready"}},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": {"state": "ready"}},
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"state": "ready"}},
        ],
    }
    annotate_result_checks([row_dup, row_extra_dup], profile)
    obs_dup = row_dup.get("semantic_observation_failures") or []
    assert any(item.get("reason") == "duplicate_boot_cycle" and item.get("cycle") == 0 for item in obs_dup)
    assert any(item.get("reason") == "missing_boot_cycle" and item.get("cycle") == 1 for item in obs_dup)
    assert row_dup["effective_outcome"] == "checks_failed"
    assert (
        summarize_runtime_sweep([row_dup], total_writes=5, profile=profile)[
            "semantic_observation_points"
        ]
        == 1
    )
    obs_extra = row_extra_dup.get("semantic_observation_failures") or []
    assert any(item.get("reason") == "duplicate_boot_cycle" and item.get("cycle") == 0 for item in obs_extra)
    assert row_extra_dup["effective_outcome"] == "checks_failed"
    assert (
        summarize_runtime_sweep([row_extra_dup], total_writes=5, profile=profile)[
            "semantic_observation_points"
        ]
        == 1
    )

    # AT4: Complete distinct cycles 0 and 1 pass with zero assertion or observation failures.
    row_ok = {
        "is_control": False,
        "fault_at": 6,
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"state": "ready"}},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": {"state": "ready"}},
        ],
    }
    annotate_result_checks([row_ok], profile)
    assert not row_ok.get("semantic_assertion_failures")
    assert not row_ok.get("semantic_observation_failures")
    assert not row_ok.get("effective_failed_checks")
    assert row_ok["effective_outcome"] == "success"
    assert (
        summarize_runtime_sweep([row_ok], total_writes=5, profile=profile)[
            "semantic_observation_points"
        ]
        == 0
    )

    # Explicit min_cycles on a single-cycle profile also enforces distinct cycles 0..min_cycles-1.
    min_dir = tmp_path / "min_cycles"
    min_dir.mkdir()
    min_cycles_path = _write_profile(
        min_dir,
        textwrap.dedent(
            """\
            schema_version: 1
            name: all_cycles_min_cycles_test
            platform: platforms/stm32f4_fast.repl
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
              all_cycles:
                min_cycles: 2
                state: ready
            expect:
              should_find_issues: false
            """
        ),
    )
    min_profile = load_profile(min_cycles_path)
    row_min_short = {
        "is_control": False,
        "fault_at": 7,
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"state": "ready"}},
        ],
    }
    annotate_result_checks([row_min_short], min_profile)
    assert any(
        item.get("cycle") == 1 and item.get("reason") == "missing_boot_cycle"
        for item in (row_min_short.get("semantic_observation_failures") or [])
    )
    assert row_min_short["effective_outcome"] == "checks_failed"
    assert (
        summarize_runtime_sweep([row_min_short], total_writes=5, profile=min_profile)[
            "semantic_observation_points"
        ]
        == 1
    )
