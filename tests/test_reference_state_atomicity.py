#!/usr/bin/env python3
"""Reference-derived atomicity checks for cut and repeat states."""

from __future__ import annotations

from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from fault_inject import FaultResult  # noqa: E402
from audit_report import summarize_known_findings  # noqa: E402
from chain_corpus import ChainCorpusError, result_signature  # noqa: E402
from invariants import (  # noqa: E402
    InvariantViolation,
    check_reference_state_atomicity,
    resolve_invariants,
    run_invariants,
)
from profile_loader import (  # noqa: E402
    ProfileError,
    _parse_invariant_config,
    _parse_known_findings,
)
from result_checks import (  # noqa: E402
    _evaluate_invariants,
    _invariant_finding_codes,
    annotate_result_checks,
)
from repro_bundle_checks import invariant_failures  # noqa: E402
from repro_bundle_export import _row_inputs  # noqa: E402


BEFORE = {
    "commit": {"a": 0, "b": 0, "c": 0},
    "untouched": {"value": 7},
    "diagnostic": {"counter": 10},
}
AFTER = {
    "commit": {"a": 1, "b": 1, "c": 1},
    "untouched": {"value": 7},
    "diagnostic": {"counter": 11},
}
CONFIG = {
    "reference_state_atomicity": {
        "must_change": ["commit.a", "commit.b", "commit.c"],
        "ignore": ["diagnostic"],
    }
}


def _fault_result(state, *, control=False):
    return FaultResult(
        fault_at=4,
        boot_outcome="success",
        boot_slot="exec",
        nvm_state=state,
        raw_log="",
        is_control=control,
    )


def _result_dict(cut_state, cycles=None):
    result = {
        "update_sequence": {
            "phase_records": [
                {
                    "phase_name": "initial",
                    "fault_injection": False,
                    "semantic_state": {
                        "commit": {"a": -1, "b": -1, "c": -1},
                        "untouched": {"value": 6},
                        "diagnostic": {"counter": 9},
                    },
                },
                {
                    "phase_name": "last_clean",
                    "fault_injection": False,
                    "semantic_state": BEFORE,
                },
                {
                    "phase_name": "faulted",
                    "fault_injection": True,
                    "semantic_state": cut_state,
                },
            ]
        }
    }
    if cycles is not None:
        result["boot_cycles"] = cycles
    return result


def _check(cut_state, *, config=CONFIG, cycles=None):
    check_reference_state_atomicity(
        _fault_result(cut_state),
        invariant_config=config,
        result_dict=_result_dict(cut_state, cycles),
        boot_cycles=cycles,
        control_state=AFTER,
    )


def test_is_registered() -> None:
    assert resolve_invariants(["reference_state_atomicity"]) == [
        check_reference_state_atomicity
    ]


def test_mixed_cut_lists_every_changed_path_and_uses_last_clean_phase() -> None:
    cut = {
        "commit": {"a": 1, "b": 0, "c": 0},
        "untouched": {"value": 7},
        "diagnostic": {"counter": 100},
    }

    with pytest.raises(InvariantViolation) as raised:
        _check(cut)

    details = raised.value.details
    assert details["before_phase"] == "last_clean"
    assert [item["path"] for item in details["violations"]] == [
        "commit.a", "commit.b", "commit.c"
    ]
    assert details["violations"][0] == {
        "path": "commit.a",
        "before": 0,
        "after": 1,
        "actual": 1,
        "stage": "cut",
        "phase": "after",
    }


def test_untouched_path_change_is_reported_with_reference_values() -> None:
    cut = {
        "commit": {"a": 0, "b": 0, "c": 0},
        "untouched": {"value": 8},
        "diagnostic": {"counter": 50},
    }

    with pytest.raises(InvariantViolation) as raised:
        _check(cut)

    assert raised.value.details["violations"] == [{
        "path": "untouched.value",
        "before": 7,
        "after": 7,
        "actual": 8,
        "stage": "cut",
        "phase": "unexpected",
    }]


def test_declared_coherent_mixture_and_per_path_tolerance_pass() -> None:
    config = {
        "reference_state_atomicity": {
            "must_change": ["commit.a", "commit.b", "commit.c"],
            "ignore": ["diagnostic"],
            "tolerated": {"untouched.value": [8]},
            "tolerated_states": [{
                "commit.a": "$after",
                "commit.b": "$before",
                "commit.c": "$before",
            }],
        }
    }
    cut = {
        "commit": {"a": 1, "b": 0, "c": 0},
        "untouched": {"value": 8},
        "diagnostic": {"counter": 500},
    }

    _check(cut, config=config)


def test_must_change_without_a_control_change_is_evaluation_error() -> None:
    unchanged_control = {
        **AFTER,
        "commit": {"a": 0, "b": 1, "c": 1},
    }
    violations = run_invariants(
        _fault_result(BEFORE),
        [check_reference_state_atomicity],
        invariant_config=CONFIG,
        result_dict=_result_dict(BEFORE),
        control_state=unchanged_control,
    )

    assert [item.invariant_name for item in violations] == [
        "invariant_evaluation_error"
    ]
    assert "commit.a" in violations[0].description


def test_repeat_requires_every_changed_path_to_reach_after() -> None:
    repeat = {
        "commit": {"a": 1, "b": 0, "c": 1},
        "untouched": {"value": 7},
        "diagnostic": {"counter": 12},
    }
    cycles = [
        {"cycle": 0, "semantic_state": BEFORE},
        {"cycle": 1, "semantic_state": repeat},
    ]

    with pytest.raises(InvariantViolation) as raised:
        _check(repeat, cycles=cycles)

    assert raised.value.details["violations"] == [{
        "path": "commit.b",
        "before": 0,
        "after": 1,
        "actual": 0,
        "stage": "repeat",
        "phase": "unexpected",
        "cycle": 1,
    }]


def test_finding_code_and_repeat_append_only_rules() -> None:
    before = {
        **BEFORE,
        "log": {"entries": ["a"]},
    }
    after = {
        **AFTER,
        "log": {"entries": ["a", "b"]},
    }
    config = {
        "reference_state_atomicity": {
            "finding_code": "RECORD_LOSS",
            "repeat": {"log": "append_only"},
        }
    }
    cut = before
    cycles = [
        {"semantic_state": cut},
        {"semantic_state": {**after, "log": {"entries": ["a", "b", "c"]}}},
    ]
    result_dict = _result_dict(cut, cycles)
    result_dict["update_sequence"]["phase_records"][-2]["semantic_state"] = before
    check_reference_state_atomicity(
        _fault_result(cut), invariant_config=config, result_dict=result_dict,
        boot_cycles=cycles, control_state=after,
    )

    for entries in (["a"], ["a", "x", "c"]):
        bad_cycles = [
            {"semantic_state": cut},
            {"semantic_state": {**after, "log": {"entries": entries}}},
        ]
        bad_result_dict = _result_dict(cut, bad_cycles)
        bad_result_dict["update_sequence"]["phase_records"][-2]["semantic_state"] = before
        with pytest.raises(InvariantViolation) as raised:
            check_reference_state_atomicity(
                _fault_result(cut), invariant_config=config,
                result_dict=bad_result_dict, boot_cycles=bad_cycles,
                control_state=after,
            )
        assert raised.value.details["finding_code"] == "RECORD_LOSS"
        assert raised.value.details["violations"][0]["path"] == "log.entries"

    row = {
        "point_id": "w[4]",
        "fault_at": 4,
        "fault_type": "w",
        "finding_codes": [raised.value.details["finding_code"]],
    }
    known = [{"name": "record_loss", "exactly_finding_codes": ["RECORD_LOSS"]}]
    classified = summarize_known_findings([row], [row], known)
    assert classified["counts"] == {"record_loss": 1}
    assert classified["unclassified"] == 0


def test_finding_codes_separate_rewritten_and_untouched_paths() -> None:
    config = {
        "reference_state_atomicity": {
            "ignore": ["diagnostic"],
            "finding_codes": {
                "rewritten": "REWRITTEN_RECORD_INVALID",
                "untouched": "UNTOUCHED_RECORD_LOST",
            },
        }
    }
    rewritten_cut = {
        **BEFORE,
        "commit": {"a": 99, "b": 0, "c": 0},
    }
    with pytest.raises(InvariantViolation) as rewritten:
        _check(rewritten_cut, config=config)
    rewritten_details = rewritten.value.details
    assert rewritten_details["finding_codes"] == ["REWRITTEN_RECORD_INVALID"]
    assert rewritten_details["finding_code"] == "REWRITTEN_RECORD_INVALID"
    assert {
        item["finding_code"] for item in rewritten_details["violations"]
    } == {"REWRITTEN_RECORD_INVALID"}

    untouched_cut = {
        **BEFORE,
        "untouched": {"value": 8},
    }
    with pytest.raises(InvariantViolation) as untouched:
        _check(untouched_cut, config=config)
    untouched_details = untouched.value.details
    assert untouched_details["finding_codes"] == ["UNTOUCHED_RECORD_LOST"]
    assert untouched_details["violations"][0]["finding_code"] == (
        "UNTOUCHED_RECORD_LOST"
    )

    row = {
        "point_id": "w[4]",
        "fault_at": 4,
        "fault_type": "w",
        "invariant_violations": [{"details": untouched_details}],
    }
    row["finding_codes"] = _invariant_finding_codes(row)
    known = [{
        "name": "untouched_loss",
        "exactly_finding_codes": ["UNTOUCHED_RECORD_LOST"],
    }]
    classified = summarize_known_findings([row], [row], known)
    assert classified["counts"] == {"untouched_loss": 1}
    assert classified["unclassified"] == 0

    combined_cut = {
        **rewritten_cut,
        "untouched": {"value": 8},
    }
    with pytest.raises(InvariantViolation) as combined:
        _check(combined_cut, config=config)
    combined_row = {
        "invariant_violations": [{"details": combined.value.details}],
    }
    assert set(_invariant_finding_codes(combined_row)) == {
        "REWRITTEN_RECORD_INVALID",
        "UNTOUCHED_RECORD_LOST",
    }


def test_accept_written_uses_the_faulted_phase_value() -> None:
    config = {
        "reference_state_atomicity": {
            "must_change": ["commit.a", "commit.b", "commit.c"],
            "ignore": ["diagnostic"],
            "accept": {"commit.a": "written"},
        }
    }
    written = {
        **AFTER,
        "commit": {"a": 42, "b": 1, "c": 1},
    }
    cycles = [{"semantic_state": written}]
    result_dict = _result_dict(written, cycles)
    check_reference_state_atomicity(
        _fault_result(written),
        invariant_config=config,
        result_dict=result_dict,
        boot_cycles=cycles,
        control_state=AFTER,
    )

    bad_cut = {
        **written,
        "commit": {"a": 41, "b": 1, "c": 1},
    }
    bad_cycles = [{"semantic_state": bad_cut}]
    bad_result_dict = _result_dict(written, bad_cycles)
    with pytest.raises(InvariantViolation) as raised:
        check_reference_state_atomicity(
            _fault_result(bad_cut),
            invariant_config=config,
            result_dict=bad_result_dict,
            boot_cycles=bad_cycles,
            control_state=AFTER,
        )
    commit_a = next(
        item for item in raised.value.details["violations"]
        if item["path"] == "commit.a"
    )
    assert commit_a == {
        "path": "commit.a",
        "before": 0,
        "after": 1,
        "actual": 41,
        "stage": "cut",
        "phase": "unexpected",
        "accept": "written",
        "written": 42,
    }


def test_repeat_any_does_not_disable_cut_judgment() -> None:
    config = {
        "reference_state_atomicity": {
            "repeat": {"untouched": "any"},
        }
    }
    cut = {**BEFORE, "untouched": {"value": 8}}
    repeat = {**AFTER, "untouched": {"value": 99}}
    cycles = [{"semantic_state": cut}, {"semantic_state": repeat}]
    with pytest.raises(InvariantViolation) as raised:
        _check(cut, config=config, cycles=cycles)
    violations = raised.value.details["violations"]
    assert any(item["stage"] == "cut" and item["path"] == "untouched.value" for item in violations)
    assert not any(item["stage"] == "repeat" and item["path"] == "untouched.value" for item in violations)


def test_repeat_rule_for_unknown_path_is_evaluation_error() -> None:
    violations = run_invariants(
        _fault_result(BEFORE), [check_reference_state_atomicity],
        invariant_config={"reference_state_atomicity": {"repeat": {"missing": "any"}}},
        result_dict=_result_dict(BEFORE), control_state=AFTER,
    )
    assert violations[0].invariant_name == "invariant_evaluation_error"
    assert "repeat path 'missing'" in violations[0].description


def _check_custom_reference(
    before,
    after,
    cycles,
    config,
    *,
    boot_outcome="success",
    final_boot_outcome="success",
    control_cycle_count=2,
):
    cut = cycles[0]["semantic_state"]
    result_dict = {
        "boot_outcome": boot_outcome,
        "final_boot_outcome": final_boot_outcome,
        "boot_cycles": cycles,
        "update_sequence": {
            "phase_records": [
                {
                    "phase_name": "prepare",
                    "fault_injection": False,
                    "semantic_state": before,
                },
                {
                    "phase_name": "campaign",
                    "fault_injection": True,
                    "semantic_state": cut,
                },
            ],
        },
    }
    result = _fault_result(cut)
    result.boot_outcome = boot_outcome
    return check_reference_state_atomicity(
        result,
        invariant_config={"reference_state_atomicity": config},
        result_dict=result_dict,
        boot_cycles=cycles,
        control_state=after,
        control_cycle_count=control_cycle_count,
    )


@pytest.mark.parametrize(
    ("cut_queue", "repeat_queue"),
    [
        (["p1"], ["p1", "p2"]),
        (["p1", "p2"], ["p1", "p2", "p2"]),
    ],
)
def test_append_once_accepts_cut_dependent_repeat(cut_queue, repeat_queue) -> None:
    before = {"queue": ["p1"]}
    after = {"queue": ["p1", "p2", "p2"]}
    cycles = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": cut_queue}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": repeat_queue}},
    ]

    _check_custom_reference(
        before, after, cycles, {"repeat": {"queue": "append_once"}}
    )


@pytest.mark.parametrize("repeat_queue", [["p1"], ["p1", "p3"]])
def test_append_once_rejects_missing_or_wrong_repeat_delta(repeat_queue) -> None:
    before = {"queue": ["p1"]}
    after = {"queue": ["p1", "p2", "p2"]}
    cycles = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": before},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": repeat_queue}},
    ]

    with pytest.raises(InvariantViolation) as raised:
        _check_custom_reference(
            before, after, cycles, {"repeat": {"queue": "append_once"}}
        )

    violation = raised.value.details["violations"][0]
    assert violation["path"] == "queue"
    assert violation["stage"] == "repeat"
    assert violation["expected"] == ["p1", "p2"]


def test_append_once_rejects_double_append_on_cut() -> None:
    before = {"queue": ["p1"]}
    after = {"queue": ["p1", "p2", "p2"]}
    cycles = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": after},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
    ]

    with pytest.raises(InvariantViolation):
        _check_custom_reference(
            before, after, cycles, {"repeat": {"queue": "append_once"}}
        )


@pytest.mark.parametrize(
    "after",
    [
        {"queue": ["p1", "p2"]},
        {"queue": ["p1", "p2", "p3"]},
        {"queue": "not-a-list"},
    ],
)
def test_append_once_fails_closed_on_invalid_control_delta(after) -> None:
    before = {"queue": ["p1"]}
    cycles = [
        {"semantic_state": before},
        {"semantic_state": before},
    ]

    with pytest.raises(ValueError, match="append_once"):
        _check_custom_reference(
            before, after, cycles, {"repeat": {"queue": "append_once"}}
        )


def _recovered_fault_config():
    return {
        "first_boot_fault": {
            "skip_untouched": True,
            "fault_record_paths": ["crash_log"],
        },
    }


def test_recovered_first_boot_fault_preserves_declared_record() -> None:
    before = {"crash_log": "", "counter": 7}
    fault_record = "fault at 0x1234"
    cycles = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "semantic_state": {"crash_log": fault_record},
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "semantic_state": {"crash_log": fault_record, "counter": 7},
        },
    ]

    _check_custom_reference(
        before,
        before,
        cycles,
        _recovered_fault_config(),
        boot_outcome="hard_fault",
    )


def test_recovered_first_boot_fault_still_checks_rewritten_verify_only_leaf() -> None:
    before = {
        "store": {"payload": "old", "payload_valid": True},
        "crash_log": "",
    }
    after = {
        "store": {"payload": "new", "payload_valid": True},
        "crash_log": "",
    }
    cycles = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "semantic_state": {
                "store": {"payload_valid": False},
                "crash_log": "fault: ECC",
            },
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "semantic_state": {
                "store": {"payload": "new", "payload_valid": True},
                "crash_log": "fault: ECC",
            },
        },
    ]
    config = {
        "verify_only": {"store.payload": {
            "check": "store.payload_valid",
            "category": "rewritten",
            "valid_values": [True],
        }},
        "finding_codes": {"rewritten": "REWRITTEN_LOSS"},
        "check_names": {"rewritten_cut": "updated_item_atomic"},
        "first_boot_fault": {
            "skip_untouched": True,
            "fault_record_paths": ["crash_log"],
            "fault_record_patterns": {"crash_log": "^fault:"},
        },
    }

    with pytest.raises(InvariantViolation) as raised:
        _check_custom_reference(
            before, after, cycles, config, boot_outcome="hard_fault"
        )

    assert raised.value.invariant_name == "updated_item_atomic"
    assert raised.value.details["finding_code"] == "REWRITTEN_LOSS"
    assert raised.value.details["violations"][0]["path"] == (
        "store.payload_valid"
    )


@pytest.mark.parametrize("record", ["assert: overflow", 17])
def test_recovered_first_boot_fault_record_must_match_declared_pattern(record) -> None:
    before = {"crash_log": "", "counter": 7}
    cycles = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "semantic_state": {"crash_log": record},
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "semantic_state": {"crash_log": record, "counter": 7},
        },
    ]
    config = {
        "first_boot_fault": {
            "skip_untouched": True,
            "fault_record_paths": ["crash_log"],
            "fault_record_patterns": {"crash_log": "^fault:"},
        },
    }

    with pytest.raises(InvariantViolation) as raised:
        _check_custom_reference(
            before, before, cycles, config, boot_outcome="hard_fault"
        )
    violations = raised.value.details["violations"]
    assert [(item["stage"], item["path"]) for item in violations] == [
        ("cut", "crash_log"),
        ("repeat", "crash_log"),
    ]


def test_recovered_first_boot_fault_pattern_accepts_matching_and_clean_records() -> None:
    before = {"crash_log": "", "counter": 7}
    config = {
        "first_boot_fault": {
            "skip_untouched": True,
            "fault_record_paths": ["crash_log"],
            "fault_record_patterns": {"crash_log": "^fault:"},
        },
    }
    for record in ("fault: ECC", ""):
        cycles = [
            {
                "cycle": 0,
                "boot_outcome": "hard_fault",
                "semantic_state": {"crash_log": record},
            },
            {
                "cycle": 1,
                "boot_outcome": "success",
                "semantic_state": {"crash_log": record, "counter": 7},
            },
        ]
        _check_custom_reference(
            before, before, cycles, config, boot_outcome="hard_fault"
        )

    # Staying clean on cycle 0 does not authorize mutating the path on cycle 1.
    late_write_cycles = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "semantic_state": {"crash_log": ""},
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "semantic_state": {"crash_log": "fault: ECC", "counter": 7},
        },
    ]
    with pytest.raises(InvariantViolation) as raised:
        _check_custom_reference(
            before, before, late_write_cycles, config, boot_outcome="hard_fault"
        )
    assert [(item["stage"], item["path"]) for item in raised.value.details["violations"]] == [
        ("repeat", "crash_log"),
    ]


def test_recovered_first_boot_fault_still_skips_untouched_verify_only_on_cycle0() -> None:
    before = {
        "store": {"payload": "old", "payload_valid": True},
        "crash_log": "",
    }
    cycles = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "semantic_state": {
                "store": {"payload_valid": False},
                "crash_log": "fault: ECC",
            },
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "semantic_state": {
                "store": {"payload": "old", "payload_valid": True},
                "crash_log": "fault: ECC",
            },
        },
    ]
    config = {
        "verify_only": {"store.payload": {
            "check": "store.payload_valid",
            "category": "untouched",
            "valid_values": [True],
        }},
        "first_boot_fault": {
            "skip_untouched": True,
            "fault_record_paths": ["crash_log"],
            "fault_record_patterns": {"crash_log": "^fault:"},
        },
    }

    _check_custom_reference(
        before, before, cycles, config, boot_outcome="hard_fault"
    )


@pytest.mark.parametrize(
    "repeat_state",
    [
        {"crash_log": "fault at 0x1234", "counter": 8},
        {"crash_log": "fault at 0x9999", "counter": 7},
    ],
)
def test_recovered_first_boot_fault_rejects_repeat_corruption(repeat_state) -> None:
    before = {"crash_log": "", "counter": 7}
    cycles = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "semantic_state": {"crash_log": "fault at 0x1234"},
        },
        {"cycle": 1, "boot_outcome": "success", "semantic_state": repeat_state},
    ]

    with pytest.raises(InvariantViolation) as raised:
        _check_custom_reference(
            before,
            before,
            cycles,
            _recovered_fault_config(),
            boot_outcome="hard_fault",
        )

    assert raised.value.details["violations"][0]["stage"] == "repeat"


def test_first_boot_fault_policy_does_not_weaken_successful_cut() -> None:
    before = {"crash_log": "", "counter": 7}
    cycles = [
        {
            "cycle": 0,
            "boot_outcome": "success",
            "semantic_state": {"crash_log": "unexpected", "counter": 7},
        },
        {"cycle": 1, "boot_outcome": "success", "semantic_state": before},
    ]

    with pytest.raises(InvariantViolation):
        _check_custom_reference(
            before, before, cycles, _recovered_fault_config()
        )


def test_first_boot_fault_policy_does_not_mask_infrastructure_cycle() -> None:
    before = {"crash_log": "", "counter": 7}
    cycles = [
        {
            "cycle": 0,
            "boot_outcome": "infra_error",
            "infrastructure_error": True,
            "semantic_state": {"crash_log": "runner failed"},
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "semantic_state": before,
        },
    ]

    with pytest.raises(ValueError, match="counter"):
        _check_custom_reference(
            before,
            before,
            cycles,
            _recovered_fault_config(),
            boot_outcome="infra_error",
        )


def test_first_boot_fault_policy_requires_repeat_record_and_unchanged_reference() -> None:
    before = {"crash_log": "", "counter": 7}
    cycles = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "semantic_state": {"crash_log": "fault at 0x1234"},
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "semantic_state": {"counter": 7},
        },
    ]
    with pytest.raises(ValueError, match="crash_log"):
        _check_custom_reference(
            before,
            before,
            cycles,
            _recovered_fault_config(),
            boot_outcome="hard_fault",
        )

    changed_control = {"crash_log": "clean-control-record", "counter": 7}
    with pytest.raises(ValueError, match="must be unchanged"):
        _check_custom_reference(
            before,
            changed_control,
            cycles,
            _recovered_fault_config(),
            boot_outcome="hard_fault",
        )


def _control_result(state):
    return FaultResult(
        fault_at=-1,
        boot_outcome="success",
        boot_slot="exec",
        nvm_state=state,
        raw_log="",
        is_control=True,
    )


def _control_config():
    return {
        "control": {
            "baseline": {
                "phase": "setup",
                "state": {"ready": True, "version": 1},
            },
            "clean_state": {"crash_log": ""},
            "fault_site": {
                "phase": "expected_fault",
                "outcomes": ["hard_fault"],
                "ranges": [{"start": 0x1200, "end": 0x12FF}],
            },
        },
    }


def _control_result_dict(
    *, baseline=None, clean=None, fault_outcome="hard_fault", fault_address="0x1234"
):
    baseline = baseline or {"ready": True, "version": 1, "crash_log": ""}
    clean = clean or {"crash_log": ""}
    return {
        "semantic_state": clean,
        "update_sequence": {
            "phase_records": [
                {
                    "phase_name": "setup",
                    "fault_injection": False,
                    "semantic_state": baseline,
                },
                {
                    "phase_name": "expected_fault",
                    "fault_injection": False,
                    "semantic_state": clean,
                    "boot_outcome": fault_outcome,
                    "fault_address": fault_address,
                },
            ],
        },
    }


def test_control_reference_checks_accept_complete_evidence() -> None:
    result_dict = _control_result_dict()
    check_reference_state_atomicity(
        _control_result(result_dict["semantic_state"]),
        invariant_config={"reference_state_atomicity": _control_config()},
        result_dict=result_dict,
    )


def test_control_run_enforces_must_change_reference_contract() -> None:
    unchanged = {"item": {"value": 1}}
    result_dict = {
        "semantic_state": unchanged,
        "update_sequence": {"phase_records": [
            {
                "phase_name": "prepare",
                "fault_injection": False,
                "semantic_state": unchanged,
            },
            {
                "phase_name": "operation",
                "fault_injection": True,
                "semantic_state": unchanged,
            },
        ]},
    }

    with pytest.raises(ValueError, match="did not change in the control"):
        check_reference_state_atomicity(
            _control_result(unchanged),
            invariant_config={"reference_state_atomicity": {
                "must_change": ["item.value"],
            }},
            result_dict=result_dict,
        )


def test_control_run_enforces_reference_contract_even_with_empty_config() -> None:
    result_dict = {
        "semantic_state": {"item": {"value": 2}},
        "update_sequence": {"phase_records": [{
            "phase_name": "prepare",
            "fault_injection": False,
            "semantic_state": {"item": {"value": 1, "extra": 9}},
        }]},
    }

    with pytest.raises(ValueError, match="missing from after reference"):
        check_reference_state_atomicity(
            _control_result(result_dict["semantic_state"]),
            invariant_config={"reference_state_atomicity": {}},
            result_dict=result_dict,
        )


@pytest.mark.parametrize("address", [0x08012000, 0x08012004, 0x0801200F])
def test_expected_fault_control_uses_declared_probe_fault_address(address) -> None:
    setup = {"crash": {"stacked_pc": 0}}
    faulted = {"crash": {"stacked_pc": address}}
    result_dict = {
        "semantic_state": faulted,
        "fault_address": "0xDEADBEEF",
        "boot_outcome": "hard_fault",
        "update_sequence": {"phase_records": [
            {
                "phase_name": "prepare",
                "fault_injection": False,
                "semantic_state": setup,
            },
            {
                "phase_name": "operation",
                "fault_injection": True,
                "semantic_state": faulted,
                "boot_outcome": "hard_fault",
                "fault_address": "0xDEADBEEF",
            },
        ]},
    }
    result = _control_result(faulted)
    result.boot_outcome = "hard_fault"
    check_reference_state_atomicity(
        result,
        invariant_config={"reference_state_atomicity": {"control": {
            "fault_site": {
                "phase": "operation",
                "outcomes": ["hard_fault"],
                "ranges": [{"start": 0x08012000, "end": 0x0801200F}],
                "address_path": "crash.stacked_pc",
            },
        }}},
        result_dict=result_dict,
    )


def test_expected_fault_control_supports_address_pattern_and_top_level_row() -> None:
    setup = {"crash": {"summary": ""}}
    faulted = {"crash": {"summary": "hardfault pc=0x08012004 lr=0x08010001"}}
    result_dict = {
        "semantic_state": faulted,
        "boot_outcome": "success",
        "fault_address": "0x08012004",
        "update_sequence": {"phase_records": [
            {
                "phase_name": "prepare",
                "fault_injection": False,
                "semantic_state": setup,
            },
            {
                "phase_name": "operation",
                "fault_injection": True,
                "semantic_state": faulted,
                "boot_outcome": "success",
                "fault_address": "0x08012004",
            },
        ]},
    }
    check_reference_state_atomicity(
        _control_result(faulted),
        invariant_config={"reference_state_atomicity": {"control": {
            "fault_site": {
                "outcomes": ["success"],
                "ranges": [{"start": 0x08012000, "end": 0x0801200F}],
                "address_path": "crash.summary",
                "address_pattern": r"pc=(0x[0-9a-fA-F]+)",
            },
        }}},
        result_dict=result_dict,
    )
    # Without address_path, top-level control fault_site validates runtime fault_address.
    check_reference_state_atomicity(
        _control_result(faulted),
        invariant_config={"reference_state_atomicity": {"control": {
            "fault_site": {
                "outcomes": ["success"],
                "ranges": [{"start": 0x08012000, "end": 0x0801200F}],
            },
        }}},
        result_dict=result_dict,
    )
    for bad_addr in ("0x08012010", "0x00000000"):
        bad_dict = dict(result_dict, fault_address=bad_addr)
        with pytest.raises(ValueError, match="outside the allowed ranges"):
            check_reference_state_atomicity(
                _control_result(faulted),
                invariant_config={"reference_state_atomicity": {"control": {
                    "fault_site": {
                        "outcomes": ["success"],
                        "ranges": [{"start": 0x08012000, "end": 0x0801200F}],
                    },
                }}},
                result_dict=bad_dict,
            )
    bad_summary = {"crash": {"summary": "hardfault without pc"}}
    bad_pattern_dict = {
        **result_dict,
        "semantic_state": bad_summary,
    }
    with pytest.raises(ValueError, match="did not match address_pattern"):
        check_reference_state_atomicity(
            _control_result(bad_summary),
            invariant_config={"reference_state_atomicity": {"control": {
                "fault_site": {
                    "outcomes": ["success"],
                    "ranges": [{"start": 0x08012000, "end": 0x0801200F}],
                    "address_path": "crash.summary",
                    "address_pattern": r"pc=(0x[0-9a-fA-F]+)",
                },
            }}},
            result_dict=bad_pattern_dict,
        )


@pytest.mark.parametrize("address", [0x08012010, 0])
def test_expected_fault_control_rejects_probe_fault_address_outside_range(address) -> None:
    state = {"crash": {"stacked_pc": address}}
    result_dict = {
        "semantic_state": state,
        "boot_outcome": "hard_fault",
        "update_sequence": {"phase_records": [
            {
                "phase_name": "prepare",
                "fault_injection": False,
                "semantic_state": state,
            },
            {
                "phase_name": "operation",
                "fault_injection": True,
                "semantic_state": state,
                "boot_outcome": "hard_fault",
                "fault_address": "0x08012004",
            },
        ]},
    }
    result = _control_result(state)
    result.boot_outcome = "hard_fault"
    with pytest.raises(ValueError, match="outside the allowed ranges"):
        check_reference_state_atomicity(
            result,
            invariant_config={"reference_state_atomicity": {"control": {
                "fault_site": {
                    "phase": "operation",
                    "outcomes": ["hard_fault"],
                    "ranges": [{"start": 0x08012000, "end": 0x0801200F}],
                    "address_path": "crash.stacked_pc",
                },
            }}},
            result_dict=result_dict,
        )


@pytest.mark.parametrize(
    "dirty_source",
    ["first_phase", "second_phase", "cycle0", "cycle1", "final"],
)
def test_control_clean_state_checks_each_setup_phase_and_boot_cycle(
    dirty_source,
) -> None:
    clean = {"crash_log": ""}
    dirty = {"crash_log": "trap"}
    final_state = dirty if dirty_source == "final" else clean
    result_dict = {
        "semantic_state": final_state,
        "boot_cycles": [
            {"cycle": 0, "semantic_state": dirty if dirty_source == "cycle0" else clean},
            {"cycle": 1, "semantic_state": dirty if dirty_source == "cycle1" else clean},
        ],
        "update_sequence": {"phase_records": [
            {
                "phase_name": "setup",
                "fault_injection": False,
                "semantic_state": dirty if dirty_source == "first_phase" else clean,
            },
            {
                "phase_name": "prepare",
                "fault_injection": False,
                "semantic_state": dirty if dirty_source == "second_phase" else clean,
            },
            {
                "phase_name": "operation",
                "fault_injection": True,
                "semantic_state": final_state,
            },
        ]},
    }

    with pytest.raises(ValueError, match="crash_log"):
        check_reference_state_atomicity(
            _control_result(final_state),
            invariant_config={"reference_state_atomicity": {"control": {
                "clean_state": clean,
            }}},
            result_dict=result_dict,
        )


def test_control_clean_state_skips_declared_fault_site_setup_phase() -> None:
    clean = {"crash_log": ""}
    fault_state = {"crash_log": "fault: ECC"}
    result_dict = {
        "semantic_state": clean,
        "update_sequence": {"phase_records": [
            {
                "phase_name": "setup",
                "fault_injection": False,
                "semantic_state": clean,
            },
            {
                "phase_name": "expected_fault",
                "fault_injection": False,
                "semantic_state": fault_state,
                "boot_outcome": "hard_fault",
                "fault_address": "0x00001234",
            },
            {
                "phase_name": "prepare",
                "fault_injection": False,
                "semantic_state": clean,
            },
            {
                "phase_name": "operation",
                "fault_injection": True,
                "semantic_state": clean,
            },
        ]},
    }

    check_reference_state_atomicity(
        _control_result(clean),
        invariant_config={"reference_state_atomicity": {"control": {
            "clean_state": clean,
            "fault_site": {
                "phase": "expected_fault",
                "outcomes": ["hard_fault"],
                "ranges": [{"start": 0x1200, "end": 0x12FF}],
            },
        }}},
        result_dict=result_dict,
    )


def test_control_multi_phase_baseline_checks_every_declared_phase() -> None:
    result_dict = {
        "semantic_state": {"ready": True, "armed": True, "done": True},
        "update_sequence": {"phase_records": [
            {
                "phase_name": "setup",
                "fault_injection": False,
                "semantic_state": {"ready": True, "armed": False, "done": False},
            },
            {
                "phase_name": "prepare",
                "fault_injection": False,
                "semantic_state": {"ready": True, "armed": True, "done": False},
            },
            {
                "phase_name": "operation",
                "fault_injection": True,
                "semantic_state": {"ready": True, "armed": True, "done": True},
            },
        ]},
    }
    config = {"control": {"baseline": [
        {"phase": "setup", "state": {"ready": True}},
        {"phase": "prepare", "state": {"armed": True}},
    ]}}
    check_reference_state_atomicity(
        _control_result(result_dict["semantic_state"]),
        invariant_config={"reference_state_atomicity": config},
        result_dict=result_dict,
    )

    result_dict["update_sequence"]["phase_records"][1]["semantic_state"]["armed"] = False
    with pytest.raises(ValueError, match=r"baseline\[1\] path 'armed'"):
        check_reference_state_atomicity(
            _control_result(result_dict["semantic_state"]),
            invariant_config={"reference_state_atomicity": config},
            result_dict=result_dict,
        )


@pytest.mark.parametrize(
    ("pattern", "leaf_value"),
    [
        ("config.*_error", "mismatch"),
        ("config.*_error", None),
        ("config.alpha_error", False),
    ],
)
def test_forbidden_reference_paths_reject_matching_leaves(
    pattern, leaf_value
) -> None:
    state = {"config": {"alpha": 1, "alpha_error": leaf_value}}
    result_dict = {
        "semantic_state": state,
        "update_sequence": {"phase_records": [{
            "phase_name": "prepare",
            "fault_injection": False,
            "semantic_state": state,
        }]},
    }

    with pytest.raises(ValueError, match="config.alpha_error"):
        check_reference_state_atomicity(
            _control_result(state),
            invariant_config={"reference_state_atomicity": {
                "forbidden_reference_paths": [pattern],
            }},
            result_dict=result_dict,
        )


def test_control_row_enforces_reference_contract_without_control_assertions() -> None:
    with pytest.raises(ValueError, match="phase_records"):
        check_reference_state_atomicity(
            _control_result({"anything": "goes"}),
            invariant_config={"reference_state_atomicity": {"must_change": ["missing"]}},
            result_dict={},
        )


def test_broken_control_setup_baseline_fails_closed() -> None:
    result_dict = _control_result_dict(
        baseline={"ready": False, "version": 1}
    )

    with pytest.raises(ValueError, match="baseline path 'ready'"):
        check_reference_state_atomicity(
            _control_result(result_dict["semantic_state"]),
            invariant_config={"reference_state_atomicity": _control_config()},
            result_dict=result_dict,
        )

    violations = run_invariants(
        _control_result(result_dict["semantic_state"]),
        [check_reference_state_atomicity],
        invariant_config={"reference_state_atomicity": _control_config()},
        result_dict=result_dict,
    )
    assert [item.invariant_name for item in violations] == [
        "invariant_evaluation_error"
    ]


@pytest.mark.parametrize(
    "config,result_dict,match",
    [
        (
            _control_config(),
            _control_result_dict(baseline={"ready": 1, "version": 1}),
            "baseline path 'ready'",
        ),
        (
            {"control": {"baseline": {
                "phase": "setup", "state": {"nested": {}},
            }}},
            _control_result_dict(baseline={"nested": {}}),
            "at least one state leaf",
        ),
        (
            {"control": {"clean_state": {"nested": {}}}},
            _control_result_dict(clean={"nested": {}}),
            "at least one state leaf",
        ),
        (
            {"control": {}},
            _control_result_dict(),
            "non-empty mapping",
        ),
    ],
)
def test_control_reference_checks_require_typed_scalar_leaves(
    config, result_dict, match
) -> None:
    with pytest.raises(ValueError, match=match):
        check_reference_state_atomicity(
            _control_result(result_dict["semantic_state"]),
            invariant_config={"reference_state_atomicity": config},
            result_dict=result_dict,
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"clean": {"crash_log": "stale"}},
        {"fault_outcome": "success"},
        {"fault_address": "0x2200"},
        {"fault_address": -1},
        {"fault_address": "0x100000000"},
        {"fault_address": 0x1234 + 0.5},
    ],
)
def test_control_reference_checks_reject_dirty_or_wrong_evidence(overrides) -> None:
    result_dict = _control_result_dict(**overrides)

    with pytest.raises(ValueError):
        check_reference_state_atomicity(
            _control_result(result_dict["semantic_state"]),
            invariant_config={"reference_state_atomicity": _control_config()},
            result_dict=result_dict,
        )


def test_non_successful_final_boot_skips_reference_judgment() -> None:
    result_dict = _result_dict(BEFORE)
    result_dict["final_boot_outcome"] = "hard_fault"
    result_dict["update_sequence"] = {}

    check_reference_state_atomicity(
        _fault_result(BEFORE),
        invariant_config=CONFIG,
        result_dict=result_dict,
        control_state=AFTER,
    )


def test_unexpected_probe_leaf_is_a_violation() -> None:
    cut = {**BEFORE, "orphan": {"value": 9}}

    with pytest.raises(InvariantViolation) as raised:
        _check(cut)

    orphan = next(
        item for item in raised.value.details["violations"]
        if item["path"] == "orphan.value"
    )
    assert orphan["stage"] == "cut"
    assert raised.value.details["after_cut"][0]["disposition"] == "changed"


def test_verify_only_allows_content_change_but_enforces_integrity_leaf() -> None:
    before = {
        "store": {"blob": {"digest": "old", "checksum_valid": True}},
    }
    after = {
        "store": {"blob": {"digest": "new", "checksum_valid": True}},
    }
    config = {
        "reference_state_atomicity": {
            "verify_only": {
                "store.blob": "store.blob.checksum_valid",
            },
        },
    }
    valid = {
        "store": {"blob": {"digest": "third", "checksum_valid": True}},
    }
    result_dict = _result_dict(valid)
    result_dict["update_sequence"]["phase_records"][-2]["semantic_state"] = before

    check_reference_state_atomicity(
        _fault_result(valid),
        invariant_config=config,
        result_dict=result_dict,
        control_state=after,
    )

    invalid = {
        "store": {"blob": {"digest": "third", "checksum_valid": False}},
    }
    invalid_result = _result_dict(invalid)
    invalid_result["update_sequence"]["phase_records"][-2]["semantic_state"] = before
    with pytest.raises(InvariantViolation) as raised:
        check_reference_state_atomicity(
            _fault_result(invalid),
            invariant_config=config,
            result_dict=invalid_result,
            control_state=after,
        )
    assert raised.value.details["violations"][0]["path"] == (
        "store.blob.checksum_valid"
    )


@pytest.mark.parametrize(
    "exception",
    [
        {"ignore": ["store"]},
        {"repeat": {"store.blob": "any"}},
    ],
)
def test_verify_only_rejects_rules_that_bypass_integrity_leaf(exception) -> None:
    atomicity = {
        "verify_only": {
            "store.blob": "store.blob.checksum_valid",
        },
        **exception,
    }

    with pytest.raises(ProfileError, match="verification path"):
        _parse_invariant_config({"reference_state_atomicity": atomicity})


def _reference_check(before, after, cut, config, cycles=None):
    cycles = cycles if cycles is not None else [{"semantic_state": cut}]
    result_dict = _result_dict(cut, cycles)
    result_dict["update_sequence"]["phase_records"][-2]["semantic_state"] = before
    return check_reference_state_atomicity(
        _fault_result(cut),
        invariant_config={"reference_state_atomicity": config},
        result_dict=result_dict,
        boot_cycles=cycles,
        control_state=after,
    )


def test_multi_code_invariant_details_survive_corpus_result_signature() -> None:
    row = {
        "boot_outcome": "success",
        "finding_codes": ["ROW_CODE"],
        "invariant_violations": [{
            "name": "reference_state_atomicity",
            "details": {
                "finding_codes": ["UNTOUCHED_LOSS", "REWRITTEN_LOSS"],
            },
        }],
    }

    signature = result_signature(row)

    assert signature["finding_codes"] == [
        "REWRITTEN_LOSS", "ROW_CODE", "UNTOUCHED_LOSS",
    ]


@pytest.mark.parametrize(
    "row",
    [
        {"finding_codes": "AB"},
        {"finding_codes": {"A": True}},
        {"invariant_violations": [{"name": "check", "finding_codes": "AB"}]},
        {"invariant_violations": [{
            "name": "check", "details": {"finding_codes": {"A": True}},
        }]},
    ],
)
def test_corpus_result_signature_rejects_malformed_finding_code_collections(
    row,
) -> None:
    with pytest.raises(ChainCorpusError, match="list of finding-code strings"):
        result_signature({"boot_outcome": "failure", **row})


def test_verify_only_valid_values_are_type_sensitive() -> None:
    boolean_before = {"store": {"payload": "old", "valid": True}}
    boolean_after = {"store": {"payload": "new", "valid": True}}
    integer_cut = {"store": {"payload": "torn", "valid": 1}}
    compact = {"verify_only": {"store.payload": "store.valid"}}

    with pytest.raises(InvariantViolation) as raised:
        _reference_check(boolean_before, boolean_after, integer_cut, compact)
    assert raised.value.details["violations"][0]["path"] == "store.valid"

    integer_before = {"store": {"payload": "old", "status": 1}}
    integer_after = {"store": {"payload": "new", "status": 1}}
    integer_status_cut = {"store": {"payload": "torn", "status": 1}}
    structured = {"verify_only": {"store.payload": {
        "check": "store.status", "valid_values": [1],
    }}}
    _reference_check(integer_before, integer_after, integer_status_cut, structured)
    with pytest.raises(InvariantViolation):
        _reference_check(
            integer_before,
            integer_after,
            {"store": {"payload": "torn", "status": True}},
            structured,
        )

    with pytest.raises(ValueError, match="valid_values"):
        _reference_check(
            {"store": {"payload": "old", "valid": 1}},
            {"store": {"payload": "new", "valid": 1}},
            integer_cut,
            compact,
        )


def test_verify_only_rewritten_failure_uses_written_evidence() -> None:
    before = {
        "store": {"payload": {"value": "old"}, "payload_valid": True},
    }
    after = {
        "store": {"payload": {"value": "new"}, "payload_valid": True},
    }
    cut = {
        "store": {"payload": {"value": "torn"}, "payload_valid": False},
    }
    config = {
        "verify_only": {
            "store.payload": {
                "check": "store.payload_valid",
                "category": "rewritten",
            },
        },
        "finding_codes": {
            "rewritten": "REWRITTEN_LOSS",
            "untouched": "UNTOUCHED_LOSS",
        },
    }

    with pytest.raises(InvariantViolation) as raised:
        _reference_check(before, after, cut, config)

    details = raised.value.details
    assert details["finding_codes"] == ["REWRITTEN_LOSS"]
    assert details["rewritten_paths"] == ["store.payload_valid"]
    assert details["written_path_values"] == {
        "after_cut": {"store.payload_valid": False},
    }
    row = {
        "point_id": "rewritten",
        "state_identity": "rewritten-state",
        "finding_codes": details["finding_codes"],
        "invariant_violations": [{
            "name": raised.value.invariant_name,
            "details": details,
        }],
    }
    known = _parse_known_findings({
        "rewritten": {
            "exactly_finding_codes": ["REWRITTEN_LOSS"],
            "paths_after_cut": {
                "unchanged": {}, "lost": {}, "changed": {},
            },
            "written_path_values": {
                "after_cut": {"store.payload_valid": False},
                "after_repeat": {},
            },
        },
    })
    summary = summarize_known_findings(
        [row], [{"point_id": "rewritten", "state_identity": "rewritten-state"}],
        known,
    )
    assert summary["counts"] == {"rewritten": 1}
    assert summary["unclassified"] == 0


def test_verify_only_tolerance_applies_to_cut_but_not_repeat() -> None:
    before = {"store": {"cache": {"value": "old"}, "cache_valid": True}}
    after = {"store": {"cache": {"value": "new"}, "cache_valid": True}}
    invalid = {"store": {"cache": {"value": "partial"}, "cache_valid": False}}
    config = {
        "verify_only": {
            "store.cache": {
                "check": "store.cache_valid",
                "category": "rewritten",
            },
        },
        "tolerated": {"store.cache_valid": [False]},
    }
    parsed = _parse_invariant_config({"reference_state_atomicity": config})
    assert parsed["reference_state_atomicity"] == config

    _reference_check(before, after, invalid, config)

    cycles = [
        {"cycle": 0, "semantic_state": invalid},
        {"cycle": 1, "semantic_state": invalid},
    ]
    with pytest.raises(InvariantViolation) as raised:
        _reference_check(before, after, invalid, config, cycles)
    assert raised.value.details["violations"][-1]["stage"] == "repeat"
    assert raised.value.details["violations"][-1]["path"] == "store.cache_valid"


def test_verify_only_accepts_declared_string_status_values() -> None:
    before = {"store": {"payload": "old", "status": "valid"}}
    after = {"store": {"payload": "new", "status": "valid"}}
    config = {
        "verify_only": {
            "store.payload": {
                "check": "store.status",
                "category": "rewritten",
                "valid_values": ["valid", "recreated"],
            },
        },
    }
    recreated = {"store": {"payload": "rebuilt", "status": "recreated"}}
    _reference_check(before, after, recreated, config)

    corrupt = {"store": {"payload": "rebuilt", "status": "corrupt"}}
    with pytest.raises(InvariantViolation) as raised:
        _reference_check(before, after, corrupt, config)
    assert raised.value.details["written_path_values"] == {
        "after_cut": {"store.status": "corrupt"},
    }


def test_category_check_names_preserve_legacy_failed_check_identities() -> None:
    before = {
        "store": {"payload": "old", "payload_valid": True},
        "preserved": 7,
    }
    after = {
        "store": {"payload": "new", "payload_valid": True},
        "preserved": 7,
    }
    cut = {
        "store": {"payload": "torn", "payload_valid": False},
        "preserved": 8,
    }
    config = {
        "verify_only": {
            "store.payload": {
                "check": "store.payload_valid",
                "category": "rewritten",
            },
        },
        "check_names": {
            "untouched": "preserved_items_intact",
            "rewritten_cut": "updated_item_atomic",
            "rewritten_repeat": "repeat_update_completes",
        },
    }
    result_dict = _result_dict(cut, [{"semantic_state": cut}])
    result_dict["update_sequence"]["phase_records"][-2]["semantic_state"] = before
    violations = run_invariants(
        _fault_result(cut),
        [check_reference_state_atomicity],
        invariant_config={"reference_state_atomicity": config},
        result_dict=result_dict,
        boot_cycles=[{"semantic_state": cut}],
        control_state=after,
    )

    assert [item.invariant_name for item in violations] == [
        "preserved_items_intact", "updated_item_atomic",
    ]
    signature = result_signature({
        "boot_outcome": "success",
        "invariant_violations": [
            {"name": item.invariant_name, "details": item.details}
            for item in violations
        ],
    })
    assert signature["failed_checks"] == [
        "preserved_items_intact", "updated_item_atomic",
    ]

    repeat_cycles = [
        {"semantic_state": before},
        {"semantic_state": {
            "store": {"payload": "torn", "payload_valid": False},
            "preserved": 7,
        }},
    ]
    repeat_result = _result_dict(before, repeat_cycles)
    repeat_result["update_sequence"]["phase_records"][-2]["semantic_state"] = before
    repeat_violations = run_invariants(
        _fault_result(before),
        [check_reference_state_atomicity],
        invariant_config={"reference_state_atomicity": config},
        result_dict=repeat_result,
        boot_cycles=repeat_cycles,
        control_state=after,
    )
    assert [item.invariant_name for item in repeat_violations] == [
        "repeat_update_completes",
    ]


def test_split_category_violations_carry_their_own_finding_codes() -> None:
    before = {
        "store": {"payload": "old", "payload_valid": True},
        "preserved": 7,
    }
    after = {
        "store": {"payload": "new", "payload_valid": True},
        "preserved": 7,
    }
    cut = {
        "store": {"payload": "torn", "payload_valid": False},
        "preserved": 8,
    }
    cycles = [{"cycle": 0, "boot_outcome": "success", "semantic_state": cut}]
    config = {
        "verify_only": {"store.payload": {
            "check": "store.payload_valid",
            "category": "rewritten",
        }},
        "finding_codes": {
            "untouched": "UNTOUCHED_LOSS",
            "rewritten": "REWRITTEN_LOSS",
        },
        "check_names": {
            "untouched": "preserved_items_intact",
            "rewritten_cut": "updated_item_atomic",
        },
    }
    result = {
        "fault_at": 3,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "semantic_state": cut,
        "boot_cycles": cycles,
        "update_sequence": {"phase_records": [
            {
                "phase_name": "prepare",
                "fault_injection": False,
                "semantic_state": before,
            },
            {
                "phase_name": "operation",
                "fault_injection": True,
                "semantic_state": cut,
            },
        ]},
    }
    profile = SimpleNamespace(
        invariants=["reference_state_atomicity"],
        invariant_config={"reference_state_atomicity": config},
        invariant_providers=[],
        resolve_path=lambda _root, path: path,
        success_criteria=SimpleNamespace(boot_register_values=None),
        memory=SimpleNamespace(slots={}, write_granularity=4),
        ownership_plan=None,
    )

    violations = _evaluate_invariants(
        result, profile, control_state=after
    )

    assert [(item["name"], item["finding"]) for item in violations] == [
        ("preserved_items_intact", "UNTOUCHED_LOSS"),
        ("updated_item_atomic", "REWRITTEN_LOSS"),
    ]
    assert all(
        item["details"]["finding_codes"]
        == ["UNTOUCHED_LOSS", "REWRITTEN_LOSS"]
        for item in violations
    )
    failures = invariant_failures(violations)
    assert [item["finding"] for item in failures] == [
        "UNTOUCHED_LOSS", "REWRITTEN_LOSS",
    ]
    signature = result_signature({
        "boot_outcome": "success",
        "invariant_violations": violations,
    })
    assert signature["finding_codes"] == [
        "REWRITTEN_LOSS", "UNTOUCHED_LOSS",
    ]


def test_same_check_name_does_not_choose_an_ambiguous_finding_code() -> None:
    before = {"rewritten": 0, "untouched": 1}
    after = {"rewritten": 2, "untouched": 1}
    cut = {"rewritten": 1, "untouched": 3}
    config = {
        "finding_codes": {
            "untouched": "UNTOUCHED_LOSS",
            "rewritten": "REWRITTEN_LOSS",
        },
        "check_names": {
            "untouched": "atomic_state",
            "rewritten_cut": "atomic_state",
        },
    }
    cycles = [{"semantic_state": cut}]
    result_dict = _result_dict(cut, cycles)
    result_dict["update_sequence"]["phase_records"][-2]["semantic_state"] = before
    violations = run_invariants(
        _fault_result(cut),
        [check_reference_state_atomicity],
        invariant_config={"reference_state_atomicity": config},
        result_dict=result_dict,
        boot_cycles=cycles,
        control_state=after,
    )

    assert len(violations) == 1
    assert violations[0].details["finding_codes"] == [
        "UNTOUCHED_LOSS", "REWRITTEN_LOSS",
    ]
    assert "finding_code" not in violations[0].details


@pytest.mark.parametrize("rule", ["config", "config.*_error"])
def test_extra_leaf_rule_can_attribute_written_group_evidence(rule) -> None:
    before = {"config": {"alpha": 1}}
    after = {"config": {"alpha": 2}}
    cut = {"config": {"alpha": 1, "alpha_index_error": "torn"}}
    config = {
        "extra_path_categories": {rule: "rewritten"},
        "finding_codes": {
            "rewritten": "REWRITTEN_LOSS",
            "untouched": "UNTOUCHED_LOSS",
        },
        "check_names": {"rewritten_cut": "updated_item_atomic"},
    }

    with pytest.raises(InvariantViolation) as raised:
        _reference_check(before, after, cut, config)

    assert raised.value.invariant_name == "updated_item_atomic"
    assert raised.value.details["finding_codes"] == ["REWRITTEN_LOSS"]
    assert raised.value.details["written_path_values"] == {
        "after_cut": {"config.alpha_index_error": "torn"},
    }


def test_conflicting_rewritten_values_across_repeat_cycles_do_not_match() -> None:
    before = {"config": {"alpha": 1}}
    after = {"config": {"alpha": 2}}
    cut = {"config": {"alpha": 1}}
    cycles = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": cut},
        {
            "cycle": 1,
            "boot_outcome": "success",
            "semantic_state": {"config": {"alpha": 3}},
        },
        {
            "cycle": 2,
            "boot_outcome": "success",
            "semantic_state": {"config": {"alpha": 4}},
        },
    ]
    result_dict = {
        "final_boot_outcome": "success",
        "boot_cycles": cycles,
        "update_sequence": {
            "phase_records": [
                {
                    "phase_name": "prepare",
                    "fault_injection": False,
                    "semantic_state": before,
                },
                {
                    "phase_name": "campaign",
                    "fault_injection": True,
                    "semantic_state": cut,
                },
            ],
        },
    }

    with pytest.raises(InvariantViolation) as raised:
        check_reference_state_atomicity(
            _fault_result(cut),
            invariant_config={"reference_state_atomicity": {}},
            result_dict=result_dict,
            boot_cycles=cycles,
            control_state=after,
        )

    values = raised.value.details["written_path_values"]["after_repeat"]
    assert values == [
        {"path": "config.alpha", "actual": 3, "cycle": 1},
        {"path": "config.alpha", "actual": 4, "cycle": 2},
    ]
    row = {
        "point_id": "atomic",
        "state_identity": "atomic-repeat-conflict",
        "finding_codes": ["REFERENCE_STATE_ATOMICITY_VIOLATION"],
        "invariant_violations": [{
            "name": "reference_state_atomicity",
            "details": raised.value.details,
        }],
    }
    known = _parse_known_findings({
        "atomic": {
            "written_path_values": {
                "after_cut": {},
                "after_repeat": {"config.alpha": 4},
            },
        },
    })

    summary = summarize_known_findings(
        [row],
        [{"point_id": "atomic", "state_identity": "atomic-repeat-conflict"}],
        known,
    )
    assert summary["counts"] == {"atomic": 0}
    assert summary["unclassified"] == 1


def test_known_matcher_separates_untouched_and_rewritten_violation_evidence() -> None:
    before = {"config": {"alpha": 1, "beta": "v1", "gamma": "v2"}}
    after = {"config": {"alpha": 2, "beta": "v1", "gamma": "v2"}}
    cut = {"config": {"alpha": "absent", "beta": "absent", "gamma": "v2"}}
    repeat = {"config": {"alpha": 2, "beta": "absent", "gamma": "v2"}}
    cycles = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": cut},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": repeat},
    ]
    result_dict = {
        "final_boot_outcome": "success",
        "boot_cycles": cycles,
        "update_sequence": {
            "phase_records": [
                {
                    "phase_name": "prepare",
                    "fault_injection": False,
                    "semantic_state": before,
                },
                {
                    "phase_name": "campaign",
                    "fault_injection": True,
                    "semantic_state": cut,
                },
            ],
        },
    }

    with pytest.raises(InvariantViolation) as raised:
        check_reference_state_atomicity(
            _fault_result(cut),
            invariant_config={"reference_state_atomicity": {}},
            result_dict=result_dict,
            boot_cycles=cycles,
            control_state=after,
        )

    details = raised.value.details
    assert details["written_path_values"] == {
        "after_cut": {"config.alpha": "absent"}
    }
    row = {
        "point_id": "atomic",
        "state_identity": "atomic-state",
        "finding_codes": ["REFERENCE_STATE_ATOMICITY_VIOLATION"],
        "invariant_violations": [{
            "name": "reference_state_atomicity", "details": details
        }],
    }
    known = _parse_known_findings({
        "atomic": {
            "exactly_finding_codes": ["REFERENCE_STATE_ATOMICITY_VIOLATION"],
            "paths_after_cut": {
                "unchanged": {},
                "lost": {},
                "changed": {"config.beta": "absent"},
            },
            "paths_after_repeat": {
                "unchanged": {},
                "lost": {},
                "changed": {"config.beta": "absent"},
            },
            "written_path_values": {
                "after_cut": {"config.alpha": "absent"},
                "after_repeat": {},
            },
        },
    })

    summary = summarize_known_findings(
        [row], [{"point_id": "atomic", "state_identity": "atomic-state"}], known
    )
    assert summary["counts"] == {"atomic": 1}
    assert summary["unclassified"] == 0


def test_absent_configuration_is_a_noop_and_config_is_validated() -> None:
    check_reference_state_atomicity(
        _fault_result({"anything": "goes"}), invariant_config={}, result_dict={}
    )
    assert _parse_invariant_config(CONFIG) == CONFIG
    extended = {
        "reference_state_atomicity": {
            "finding_codes": {
                "rewritten": "REWRITTEN",
                "untouched": "UNTOUCHED",
            },
            "accept": {"commit.a": "written"},
            "verify_only": {
                "commit": {
                    "check": "commit.status",
                    "category": "rewritten",
                    "valid_values": ["valid"],
                },
            },
            "check_names": {
                "untouched": "preserved_items_intact",
                "rewritten_cut": "updated_item_atomic",
                "rewritten_repeat": "repeat_update_completes",
            },
            "extra_path_categories": {"commit.*_error": "rewritten"},
            "forbidden_reference_paths": ["config.*_error"],
        }
    }
    assert _parse_invariant_config(extended) == extended
    with pytest.raises(ProfileError, match="unknown field"):
        _parse_invariant_config({
            "reference_state_atomicity": {"must_change": ["x"], "typo": True}
        })
    with pytest.raises(ProfileError, match=r"expected \$before"):
        _parse_invariant_config({
            "reference_state_atomicity": {
                "tolerated_states": [{"x": "$old"}]
            }
        })
    with pytest.raises(ProfileError, match="unknown category"):
        _parse_invariant_config({
            "reference_state_atomicity": {
                "finding_codes": {"other": "OTHER"},
            }
        })
    with pytest.raises(ProfileError, match="expected written"):
        _parse_invariant_config({
            "reference_state_atomicity": {
                "accept": {"commit.a": "after"},
            }
        })

    check_reference_state_atomicity(
        _fault_result({}),
        invariant_config=CONFIG,
        result_dict={"fault_injected": False},
        control_state=AFTER,
    )


def test_cycle_and_control_configuration_is_validated() -> None:
    config = {
        "reference_state_atomicity": {
            "repeat": {"queue": "append_once"},
            "first_boot_fault": {
                "skip_untouched": True,
                "fault_record_paths": ["crash_log"],
                "fault_record_patterns": {"crash_log": "^fault:"},
            },
            **_control_config(),
        },
    }
    assert _parse_invariant_config(config) == config
    multi_baseline = {
        "reference_state_atomicity": {
            "control": {
                "baseline": [
                    {"phase": "setup", "state": {"ready": True}},
                    {"phase": "prepare", "state": {"armed": True}},
                ],
            },
        },
    }
    assert _parse_invariant_config(multi_baseline) == multi_baseline

    bad_configs = [
        {"repeat": {"queue": "append_twice"}},
        {"first_boot_fault": {"skip_untouched": "yes"}},
        {"first_boot_fault": {"fault_record_paths": [""]}},
        {"first_boot_fault": {
            "fault_record_paths": ["crash_log"],
            "fault_record_patterns": {"other": "^fault:"},
        }},
        {"first_boot_fault": {
            "fault_record_paths": ["crash_log"],
            "fault_record_patterns": {"crash_log": "["},
        }},
        {"forbidden_reference_paths": [""]},
        {"control": {}},
        {"control": {"baseline": []}},
        {"control": {"baseline": {"phase": "setup"}}},
        {"control": {"baseline": {
            "phase": "setup", "state": {"nested": {}},
        }}},
        {"control": {"clean_state": {}}},
        {"control": {"clean_state": {"nested": {}}}},
        {"control": {"fault_site": {
            "outcomes": [], "ranges": [{"start": 0, "end": 1}],
        }}},
        {"control": {"fault_site": {
            "outcomes": ["hard_fault"],
            "ranges": [{"start": 2, "end": 1}],
        }}},
        {"control": {"fault_site": {
            "outcomes": ["hard_fault"],
            "ranges": [{"start": -1, "end": 1}],
        }}},
        {"control": {"fault_site": {
            "outcomes": ["hard_fault"],
            "ranges": [{"start": 0, "end": 0x100000000}],
        }}},
        {"control": {"fault_site": {
            "outcomes": ["hard_fault"],
            "ranges": [{"start": 0, "end": 1}],
            "address_path": "",
        }}},
        {"control": {"fault_site": {
            "outcomes": ["hard_fault"],
            "ranges": [{"start": 0, "end": 1}],
            "address_pattern": r"pc=(0x[0-9a-fA-F]+)",
        }}},
        {"control": {"fault_site": {
            "outcomes": ["hard_fault"],
            "ranges": [{"start": 0, "end": 1}],
            "address_path": "crash.summary",
            "address_pattern": "[",
        }}},
        {"control": {"fault_site": {
            "outcomes": ["hard_fault"],
            "ranges": [{"start": 0, "end": 1}],
            "address_path": "crash.summary",
            "address_pattern": r"(0x[0-9a-fA-F]+):(0x[0-9a-fA-F]+)",
        }}},
    ]
    for bad in bad_configs:
        with pytest.raises(ProfileError):
            _parse_invariant_config({"reference_state_atomicity": bad})


def test_result_annotation_supplies_the_control_final_probe_state() -> None:
    profile = SimpleNamespace(
        invariants=["reference_state_atomicity"],
        invariant_config=CONFIG,
        invariant_providers=[],
        resolve_path=lambda _root, path: path,
        success_criteria=SimpleNamespace(boot_register_values=None),
        memory=SimpleNamespace(slots={}, write_granularity=4),
        ownership_plan=None,
        expect=SimpleNamespace(control_outcome="success"),
        semantic_assertions={},
        state_probe=None,
        fault_sweep=None,
    )
    control = {
        "is_control": True,
        "fault_at": -1,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "semantic_state": AFTER,
        "update_sequence": _result_dict(BEFORE)["update_sequence"],
        "signals": {},
    }
    cut = {
        "fault_at": 4,
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "semantic_state": {
            "commit": {"a": 1, "b": 0, "c": 0},
            "untouched": {"value": 7},
            "diagnostic": {"counter": 12},
        },
        "update_sequence": _result_dict(BEFORE)["update_sequence"],
        "signals": {},
    }

    annotate_result_checks([control, cut], profile)

    assert "invariant_violations" not in control
    assert "invariant_evaluation_errors" not in control
    assert cut["pre_state"] == AFTER
    assert cut["invariant_violations"][0]["name"] == "reference_state_atomicity"


def test_bundle_inputs_take_control_state_from_runtime_results() -> None:
    control = {
        "is_control": True,
        "boot_outcome": "success",
        "semantic_state": AFTER,
    }
    row = {
        "fault_at": 4,
        "fault_type": "w",
        "pre_state": BEFORE,
    }

    inputs = _row_inputs(
        row,
        {"runtime_sweep_results": [control, row]},
        SimpleNamespace(),
    )

    assert inputs["control_state"] == AFTER


def test_fault_row_validates_control_baseline_and_clean_setup_phases() -> None:
    config = {
        "must_change": ["config.rate_limit"],
        "control": {
            "baseline": {
                "phase": "setup",
                "state": {"config.rate_limit": 500},
            },
            "clean_state": {"crash_log": ""},
        },
    }
    control_before = {"config": {"rate_limit": 500}, "untouched": 7, "crash_log": ""}
    control_after = {"config": {"rate_limit": 750}, "untouched": 7, "crash_log": ""}
    control_result_dict = {
        "semantic_state": control_after,
        "update_sequence": {"phase_records": [
            {
                "phase_name": "setup",
                "fault_injection": False,
                "semantic_state": control_before,
            },
            {
                "phase_name": "operation",
                "fault_injection": True,
                "semantic_state": control_after,
            },
        ]},
    }
    check_reference_state_atomicity(
        _control_result(control_after),
        invariant_config={"reference_state_atomicity": config},
        result_dict=control_result_dict,
    )

    def _fault_row(setup_state, cycles):
        cut = cycles[0]["semantic_state"]
        result_dict = {
            "boot_outcome": "success",
            "final_boot_outcome": "success",
            "boot_cycles": cycles,
            "update_sequence": {"phase_records": [
                {
                    "phase_name": "setup",
                    "fault_injection": False,
                    "semantic_state": setup_state,
                },
                {
                    "phase_name": "operation",
                    "fault_injection": True,
                    "semantic_state": cut,
                },
            ]},
        }
        return _fault_result(cut), result_dict

    # 1. Fault worker missing a declared baseline value fails closed.
    broken_setup = {"config": {"rate_limit": "absent"}, "untouched": 7, "crash_log": ""}
    broken_cycles = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": broken_setup},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": control_after},
    ]
    fault_res, fault_dict = _fault_row(broken_setup, broken_cycles)
    with pytest.raises(ValueError, match="baseline path 'config.rate_limit'"):
        check_reference_state_atomicity(
            fault_res,
            invariant_config={"reference_state_atomicity": config},
            result_dict=fault_dict,
            boot_cycles=broken_cycles,
            control_state=control_after,
        )
    violations = run_invariants(
        fault_res,
        [check_reference_state_atomicity],
        invariant_config={"reference_state_atomicity": config},
        result_dict=fault_dict,
        boot_cycles=broken_cycles,
        control_state=control_after,
    )
    assert [item.invariant_name for item in violations] == ["invariant_evaluation_error"]

    # 2. Fault worker with a dirty clean setup phase fails closed.
    dirty_setup = {"config": {"rate_limit": 500}, "untouched": 7, "crash_log": "trap"}
    dirty_cycles = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": dirty_setup},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": control_after},
    ]
    dirty_res, dirty_dict = _fault_row(dirty_setup, dirty_cycles)
    with pytest.raises(ValueError, match="clean_state phase 'setup' path 'crash_log'"):
        check_reference_state_atomicity(
            dirty_res,
            invariant_config={"reference_state_atomicity": config},
            result_dict=dirty_dict,
            boot_cycles=dirty_cycles,
            control_state=control_after,
        )

    # 3. Fault worker matching declared baseline and clean phases passes normally.
    good_cycles = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": control_before},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": control_after},
    ]
    good_res, good_dict = _fault_row(control_before, good_cycles)
    check_reference_state_atomicity(
        good_res,
        invariant_config={"reference_state_atomicity": config},
        result_dict=good_dict,
        boot_cycles=good_cycles,
        control_state=control_after,
    )


def test_fault_row_clean_state_skips_declared_fault_site_setup_phase() -> None:
    clean = {"value": 1, "crash_log": ""}
    after = {"value": 2, "crash_log": ""}
    fault_setup = {"value": 1, "crash_log": "fault: ECC"}
    cycles = [
        {"cycle": 0, "boot_outcome": "success", "semantic_state": clean},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
    ]
    result_dict = {
        "boot_outcome": "success",
        "final_boot_outcome": "success",
        "boot_cycles": cycles,
        "update_sequence": {"phase_records": [
            {
                "phase_name": "setup",
                "fault_injection": False,
                "semantic_state": clean,
            },
            {
                "phase_name": "expected_fault",
                "fault_injection": False,
                "semantic_state": fault_setup,
                "boot_outcome": "hard_fault",
                "fault_address": "0x00001234",
            },
            {
                "phase_name": "prepare",
                "fault_injection": False,
                "semantic_state": clean,
            },
            {
                "phase_name": "operation",
                "fault_injection": True,
                "semantic_state": clean,
            },
        ]},
    }
    config = {
        "must_change": ["value"],
        "control": {
            "baseline": {"phase": "prepare", "state": {"value": 1}},
            "clean_state": {"crash_log": ""},
            "fault_site": {
                "phase": "expected_fault",
                "outcomes": ["hard_fault"],
                "ranges": [{"start": 0x1200, "end": 0x12FF}],
            },
        },
    }
    check_reference_state_atomicity(
        _fault_result(clean),
        invariant_config={"reference_state_atomicity": config},
        result_dict=result_dict,
        boot_cycles=cycles,
        control_state=after,
    )


def test_recovered_first_boot_fault_skips_transient_untouched_extra_leaves() -> None:
    before = {"device": {"serial": "OLD-1"}, "config": {"retry_window": 10}}
    after = {"device": {"serial": "NEW-2"}, "config": {"retry_window": 10}}
    config = {
        "first_boot_fault": {"skip_untouched": True},
        "extra_path_categories": {"config.target_err": "rewritten"},
        "check_names": {
            "untouched": "preserved_items_intact",
            "rewritten_cut": "updated_item_atomic",
            "rewritten_repeat": "repeat_update_completes",
        },
        "finding_codes": {
            "untouched": "UNTOUCHED_LOSS",
            "rewritten": "REWRITTEN_LOSS",
        },
    }

    # 1. Transient untouched extra leaf on a recovered faulting boot is skipped.
    transient_cycles = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "semantic_state": {
                "device": {"serial": "OLD-1"},
                "config": {"retry_window": 10, "other_err": "temp"},
            },
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "semantic_state": after,
        },
    ]
    _check_custom_reference(
        before, after, transient_cycles, config, boot_outcome="hard_fault"
    )

    # 2. Untouched extra leaf persisting onto the repeat boot still fails.
    persisting_cycles = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "semantic_state": {
                "device": {"serial": "OLD-1"},
                "config": {"retry_window": 10, "other_err": "temp"},
            },
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "semantic_state": {
                "device": {"serial": "NEW-2"},
                "config": {"retry_window": 10, "other_err": "temp"},
            },
        },
    ]
    with pytest.raises(InvariantViolation) as persisting:
        _check_custom_reference(
            before, after, persisting_cycles, config, boot_outcome="hard_fault"
        )
    assert persisting.value.invariant_name == "preserved_items_intact"
    assert persisting.value.details["finding_code"] == "UNTOUCHED_LOSS"
    assert "after_cut" not in persisting.value.details
    assert [item["path"] for item in persisting.value.details["after_repeat"]] == [
        "config.other_err"
    ]
    assert any(
        item["path"] == "config.other_err" and item["phase"] == "skipped_fault_cycle"
        for item in persisting.value.details["cut_observations"]
    )

    # 3. Rewritten extra leaf on a recovered faulting boot still fails on cycle 0.
    rewritten_cycles = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "semantic_state": {
                "device": {"serial": "OLD-1"},
                "config": {"retry_window": 10, "target_err": "bad index"},
            },
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "semantic_state": after,
        },
    ]
    with pytest.raises(InvariantViolation) as rewritten:
        _check_custom_reference(
            before, after, rewritten_cycles, config, boot_outcome="hard_fault"
        )
    assert rewritten.value.invariant_name == "updated_item_atomic"
    assert rewritten.value.details["finding_code"] == "REWRITTEN_LOSS"
    assert [item["path"] for item in rewritten.value.details["after_cut"]] == [
        "config.target_err"
    ]
    assert "after_repeat" not in rewritten.value.details


def _check_control_cycles(before, cycles, config):
    after = cycles[-1]["semantic_state"]
    result_dict = {
        "semantic_state": after,
        "boot_cycles": cycles,
        "update_sequence": {"phase_records": [
            {
                "phase_name": "prepare",
                "fault_injection": False,
                "semantic_state": before,
            },
            {
                "phase_name": "operation",
                "fault_injection": True,
                "semantic_state": after,
            },
        ]},
    }
    check_reference_state_atomicity(
        _control_result(after),
        invariant_config={"reference_state_atomicity": config},
        result_dict=result_dict,
        boot_cycles=cycles,
    )


def test_multi_cycle_control_rejects_torn_or_unexpected_earlier_cycle() -> None:
    before = {"device": {"serial": "OLD-1", "token": "AAA"}, "untouched": 7}
    after = {"device": {"serial": "NEW-2", "token": "BBB"}, "untouched": 7}
    config = {"must_change": ["device.serial", "device.token"]}

    # Coherent all-before or all-after on cycle 0 passes.
    for cycle0 in (before, after):
        _check_control_cycles(
            before,
            [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": cycle0},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
            ],
            config,
        )

    # 1. Torn multi-field write on control cycle 0 fails closed.
    mixed = {"device": {"serial": "NEW-2", "token": "AAA"}, "untouched": 7}
    with pytest.raises(ValueError, match="control boot cycle 0 observed mixed changed paths"):
        _check_control_cycles(
            before,
            [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": mixed},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
            ],
            config,
        )

    # Unexpected intermediate value on a changed path also fails closed.
    bogus = {"device": {"serial": "CORRUPT", "token": "BBB"}, "untouched": 7}
    with pytest.raises(ValueError, match="control boot cycle 0 changed path 'device.serial'"):
        _check_control_cycles(
            before,
            [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": bogus},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
            ],
            config,
        )


def test_multi_cycle_control_enforces_per_cycle_append_once_progression() -> None:
    before = {"queue": {"items": ["hdr", "a"]}}
    cycle0_ok = {"queue": {"items": ["hdr", "a", "b"]}}
    after = {"queue": {"items": ["hdr", "a", "b", "b"]}}
    config = {"repeat": {"queue.items": "append_once"}}

    _check_control_cycles(
        before,
        [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": cycle0_ok},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
        ],
        config,
    )

    for bad_cycle0 in (
        {"queue": {"items": ["hdr", "a"]}},
        {"queue": {"items": "unreadable"}},
        {"queue": {"items": ["hdr", "a", "b", "b"]}},
    ):
        with pytest.raises(ValueError, match="control boot cycle 0 append_once path 'queue.items'"):
            _check_control_cycles(
                before,
                [
                    {"cycle": 0, "boot_outcome": "success", "semantic_state": bad_cycle0},
                    {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
                ],
                config,
            )


def test_multi_cycle_control_rejects_earlier_cycle_untouched_extra_forbidden_and_verify_only() -> None:
    before = {
        "device": {"serial": "OLD-1"},
        "untouched": {"value": 7},
        "store": {"payload": "old", "valid": True},
    }
    after = {
        "device": {"serial": "NEW-2"},
        "untouched": {"value": 7},
        "store": {"payload": "new", "valid": True},
    }
    config = {
        "must_change": ["device.serial"],
        "verify_only": {"store.payload": {"check": "store.valid", "valid_values": [True]}},
        "forbidden_reference_paths": ["diag.*_err"],
    }

    # Valid cycle 0 (even with different verify_only content while valid=True) passes.
    _check_control_cycles(
        before,
        [
            {
                "cycle": 0,
                "boot_outcome": "success",
                "semantic_state": {
                    "device": {"serial": "NEW-2"},
                    "untouched": {"value": 7},
                    "store": {"payload": "mid", "valid": True},
                },
            },
            {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
        ],
        config,
    )

    # Dropped untouched leaf on cycle 0 fails closed.
    dropped_untouched = {
        "device": {"serial": "NEW-2"},
        "untouched": {},
        "store": {"payload": "new", "valid": True},
    }
    with pytest.raises(ValueError, match="untouched.value"):
        _check_control_cycles(
            before,
            [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": dropped_untouched},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
            ],
            config,
        )

    # Mutated untouched leaf on cycle 0 fails closed.
    mutated_untouched = {
        "device": {"serial": "NEW-2"},
        "untouched": {"value": 99},
        "store": {"payload": "new", "valid": True},
    }
    with pytest.raises(ValueError, match="control boot cycle 0 untouched path 'untouched.value'"):
        _check_control_cycles(
            before,
            [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": mutated_untouched},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
            ],
            config,
        )

    # Unexpected extra leaf on cycle 0 fails closed.
    extra_leaf = {
        **after,
        "orphan": {"note": "bad"},
    }
    with pytest.raises(ValueError, match="control boot cycle 0 observed unexpected leaf 'orphan.note'"):
        _check_control_cycles(
            before,
            [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": extra_leaf},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
            ],
            config,
        )

    # Forbidden reference path on cycle 0 fails closed.
    forbidden_leaf = {
        **after,
        "diag": {"read_err": False},
    }
    with pytest.raises(ValueError, match="forbidden reference path"):
        _check_control_cycles(
            before,
            [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": forbidden_leaf},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
            ],
            config,
        )

    # Failed verify_only check on cycle 0 fails closed.
    bad_verify = {
        "device": {"serial": "NEW-2"},
        "untouched": {"value": 7},
        "store": {"payload": "torn", "valid": False},
    }
    with pytest.raises(ValueError, match="control boot cycle 0 verify_only check 'store.valid'"):
        _check_control_cycles(
            before,
            [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": bad_verify},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
            ],
            config,
        )


def test_append_once_unreadable_cut_with_valid_repeat_fails_only_cut() -> None:
    before = {"queue": {"items": ["hdr", "a"]}}
    after = {"queue": {"items": ["hdr", "a", "b", "b"]}}
    config = {
        "repeat": {"queue.items": "append_once"},
        "check_names": {
            "rewritten_cut": "write_atomic",
            "rewritten_repeat": "repeat_applied",
        },
    }

    def _run(cycles):
        cut = cycles[0]["semantic_state"]
        result_dict = {
            "boot_outcome": "success",
            "final_boot_outcome": "success",
            "boot_cycles": cycles,
            "update_sequence": {"phase_records": [
                {
                    "phase_name": "prepare",
                    "fault_injection": False,
                    "semantic_state": before,
                },
                {
                    "phase_name": "campaign",
                    "fault_injection": True,
                    "semantic_state": cut,
                },
            ]},
        }
        return run_invariants(
            _fault_result(cut),
            [check_reference_state_atomicity],
            invariant_config={"reference_state_atomicity": config},
            result_dict=result_dict,
            boot_cycles=cycles,
            control_state=after,
            control_cycle_count=2,
        )

    # 1. Unreadable cut followed by a valid repeat fails only rewritten_cut.
    for valid_repeat in (["hdr", "a", "b"], ["hdr", "a", "b", "b"]):
        violations = _run([
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": "unreadable: bad magic"}}},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": valid_repeat}}},
        ])
        assert [item.invariant_name for item in violations] == ["write_atomic"]
        assert "after_repeat" not in violations[0].details

    # Subsequent repeat cycles remain consistent with the inferred cut count.
    consistent_multi = _run([
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": "unreadable: bad magic"}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": ["hdr", "a", "b"]}}},
        {"cycle": 2, "boot_outcome": "success", "semantic_state": {"queue": {"items": ["hdr", "a", "b", "b"]}}},
    ])
    assert [item.invariant_name for item in consistent_multi] == ["write_atomic"]

    inconsistent_multi = _run([
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": "unreadable: bad magic"}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": ["hdr", "a", "b"]}}},
        {"cycle": 2, "boot_outcome": "success", "semantic_state": {"queue": {"items": ["hdr", "a", "b", "b", "b"]}}},
    ])
    assert [item.invariant_name for item in inconsistent_multi] == ["write_atomic", "repeat_applied"]
    assert inconsistent_multi[1].details["after_repeat"][0]["expected"] == ["hdr", "a", "b", "b"]

    # 2. Unreadable cut followed by a broken repeat still fails both.
    for broken_repeat in (["hdr", "b"], ["hdr", "a"], "unreadable: bad magic"):
        violations = _run([
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": "unreadable: bad magic"}}},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": broken_repeat}}},
        ])
        assert [item.invariant_name for item in violations] == ["write_atomic", "repeat_applied"]
        assert violations[1].details["after_repeat"][0]["expected"] == [
            ["hdr", "a", "b"],
            ["hdr", "a", "b", "b"],
        ]

    # 3. Known cut count remains exact.
    known_zero = _run([
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": ["hdr", "a"]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": ["hdr", "a", "b", "b"]}}},
    ])
    assert [item.invariant_name for item in known_zero] == ["repeat_applied"]
    assert known_zero[0].details["after_repeat"][0]["expected"] == ["hdr", "a", "b"]

    known_one = _run([
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": ["hdr", "a", "b"]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": ["hdr", "a", "b"]}}},
    ])
    assert [item.invariant_name for item in known_one] == ["repeat_applied"]
    assert known_one[0].details["after_repeat"][0]["expected"] == ["hdr", "a", "b", "b"]


def test_append_once_repeat_after_unexpected_cut_checks_cut_prefix() -> None:
    """Item 151 AT1-AT3: after an unexpected cut list, repeat must preserve the cut prefix."""
    item_a = "A"
    item_a_corrupt = "A'"
    item_b = "B"
    before = {"queue": {"items": [item_a]}}
    after = {"queue": {"items": [item_a, item_b, item_b]}}
    config = {
        "repeat": {"queue.items": "append_once"},
        "check_names": {
            "rewritten_cut": "write_atomic",
            "rewritten_repeat": "repeat_applied",
        },
    }

    def _run(cycles, cfg=config, ref_before=before, ref_after=after):
        cut = cycles[0]["semantic_state"]
        result_dict = {
            "boot_outcome": "success",
            "final_boot_outcome": "success",
            "boot_cycles": cycles,
            "update_sequence": {"phase_records": [
                {
                    "phase_name": "prepare",
                    "fault_injection": False,
                    "semantic_state": ref_before,
                },
                {
                    "phase_name": "campaign",
                    "fault_injection": True,
                    "semantic_state": cut,
                },
            ]},
        }
        return run_invariants(
            _fault_result(cut),
            [check_reference_state_atomicity],
            invariant_config={"reference_state_atomicity": cfg},
            result_dict=result_dict,
            boot_cycles=cycles,
            control_state=ref_after,
            control_cycle_count=2,
        )

    # AT1: Cut leaves [A', B] and repeat writes [A, B, B], rewriting position 0.
    at1 = _run([
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a_corrupt, item_b]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a, item_b, item_b]}}},
    ])
    assert [item.invariant_name for item in at1] == ["write_atomic", "repeat_applied"]
    assert "position 0" in at1[1].description
    rep_ev = at1[1].details["after_repeat"][0]
    assert rep_ev["stage"] == "repeat"
    assert rep_ev["path"] == "queue.items"
    assert rep_ev["phase"] == "rewritten_after_unexpected_cut"
    assert rep_ev["rewritten_positions"] == [0]
    assert rep_ev["rewritten_items"] == [{"position": 0, "cut": item_a_corrupt, "actual": item_a}]
    assert rep_ev["cut_actual"] == [item_a_corrupt, item_b]
    assert rep_ev["expected"] == [item_a_corrupt, item_b, item_b]

    # Truncating an item left at the cut also fails the repeat stage naming that position.
    truncated = _run([
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a_corrupt, item_b]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a_corrupt]}}},
    ])
    assert [item.invariant_name for item in truncated] == ["write_atomic", "repeat_applied"]
    assert truncated[1].details["after_repeat"][0]["phase"] == "rewritten_after_unexpected_cut"
    assert truncated[1].details["after_repeat"][0]["rewritten_positions"] == [1]
    assert truncated[1].details["after_repeat"][0]["rewritten_items"] == [
        {"position": 1, "cut": item_b, "actual": None}
    ]

    # Preserving the cut prefix but appending the wrong delta still fails the repeat stage.
    wrong_delta = _run([
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a_corrupt, item_b]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a_corrupt, item_b, "C"]}}},
    ])
    assert [item.invariant_name for item in wrong_delta] == ["write_atomic", "repeat_applied"]
    assert wrong_delta[1].details["after_repeat"][0]["phase"] == "unexpected"

    # AT2: Repeat preserves [A', B] and appends B -> only cut-stage violation.
    at2 = _run([
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a_corrupt, item_b]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a_corrupt, item_b, item_b]}}},
    ])
    assert [item.invariant_name for item in at2] == ["write_atomic"]
    assert "after_repeat" not in at2[0].details

    # Multi-cycle repeat after unexpected cut: preserving across cycles stays cut-only;
    # rewriting position 0 on cycle 2 reports repeat cycle 2 naming position 0.
    at2_multi_ok = _run([
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a_corrupt, item_b]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a_corrupt, item_b, item_b]}}},
        {"cycle": 2, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a_corrupt, item_b, item_b, item_b]}}},
    ])
    assert [item.invariant_name for item in at2_multi_ok] == ["write_atomic"]

    at2_multi_rewrite = _run([
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a_corrupt, item_b]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a_corrupt, item_b, item_b]}}},
        {"cycle": 2, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a, item_b, item_b, item_b]}}},
    ])
    assert [item.invariant_name for item in at2_multi_rewrite] == ["write_atomic", "repeat_applied"]
    assert at2_multi_rewrite[1].details["after_repeat"][0]["cycle"] == 2
    assert at2_multi_rewrite[1].details["after_repeat"][0]["rewritten_positions"] == [0]

    # AT3: Expected cut [A, B] and repeat [A, B, B] pass with zero violations.
    at3 = _run([
        {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a, item_b]}}},
        {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": [item_a, item_b, item_b]}}},
    ])
    assert at3 == []

    # Composition with ignore_fields (Item 148): cut prefix stays whole-element exact
    # (including raw), while newly appended repeat items compare selected fields.
    b0 = {"id": 10, "payload": "a", "raw": "11"}
    b0_corrupt = {"id": 10, "payload": "a", "raw": "99"}
    d_c0 = {"id": 20, "payload": "b", "raw": "22"}
    d_c1 = {"id": 20, "payload": "b", "raw": "33"}
    d_cut = {"id": 20, "payload": "b", "raw": "55"}
    d_rep = {"id": 20, "payload": "b", "raw": "44"}
    ign_cfg = {
        "repeat": {"queue.items": {"mode": "append_once", "delta_len": 1, "ignore_fields": ["raw"]}},
        "check_names": {
            "rewritten_cut": "write_atomic",
            "rewritten_repeat": "repeat_applied",
        },
    }
    ign_preserve = _run(
        [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": [b0_corrupt, d_cut]}}},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": [b0_corrupt, d_cut, d_rep]}}},
        ],
        cfg=ign_cfg,
        ref_before={"queue": {"items": [b0]}},
        ref_after={"queue": {"items": [b0, d_c0, d_c1]}},
    )
    assert [item.invariant_name for item in ign_preserve] == ["write_atomic"]

    ign_rewrite = _run(
        [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": [b0_corrupt, d_cut]}}},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": [b0, d_cut, d_rep]}}},
        ],
        cfg=ign_cfg,
        ref_before={"queue": {"items": [b0]}},
        ref_after={"queue": {"items": [b0, d_c0, d_c1]}},
    )
    assert [item.invariant_name for item in ign_rewrite] == ["write_atomic", "repeat_applied"]
    assert ign_rewrite[1].details["after_repeat"][0]["phase"] == "rewritten_after_unexpected_cut"
    assert ign_rewrite[1].details["after_repeat"][0]["rewritten_positions"] == [0]


def test_control_require_initial_cycle_change_and_cycle_states_reject_missed_cycle0() -> None:
    before = {"device": {"serial": "OLD-1", "token": "AAA"}, "untouched": 7}
    after = {"device": {"serial": "NEW-2", "token": "BBB"}, "untouched": 7}

    strict_cfg = {
        "must_change": ["device.serial", "device.token"],
        "control": {"require_initial_cycle_change": True},
    }
    _parse_invariant_config({"reference_state_atomicity": strict_cfg})

    # Cycle 0 matching before and cycle 1 matching after fails closed.
    with pytest.raises(ValueError, match="require_initial_cycle_change"):
        _check_control_cycles(
            before,
            [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": before},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
            ],
            strict_cfg,
        )

    # Cycle 0 already matching after passes.
    _check_control_cycles(
        before,
        [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": after},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
        ],
        strict_cfg,
    )

    # control.cycle_states asserts explicit expected values on specific control cycles.
    cycle_state_cfg = {
        "must_change": ["device.serial", "device.token"],
        "control": {
            "cycle_states": [
                {"cycle": 0, "state": {"device": {"serial": "NEW-2"}}},
            ],
        },
    }
    _parse_invariant_config({"reference_state_atomicity": cycle_state_cfg})
    with pytest.raises(ValueError, match=r"cycle_states\[0\] \(cycle 0\)"):
        _check_control_cycles(
            before,
            [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": before},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
            ],
            cycle_state_cfg,
        )
    _check_control_cycles(
        before,
        [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": after},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": after},
        ],
        cycle_state_cfg,
    )


def test_append_once_delta_len_rejects_doubled_control_delta() -> None:
    before = {"queue": {"items": ["hdr", "a"]}}
    cfg = {"repeat": {"queue.items": {"mode": "append_once", "delta_len": 1}}}
    _parse_invariant_config({"reference_state_atomicity": cfg})

    # Doubled per-cycle delta (2 elements per cycle) fails closed.
    with pytest.raises(ValueError, match="expected per-cycle delta length 1, observed 2"):
        _check_control_cycles(
            before,
            [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": ["hdr", "a", "b", "b"]}}},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": ["hdr", "a", "b", "b", "b", "b"]}}},
            ],
            cfg,
        )

    # Single element per cycle passes.
    _check_control_cycles(
        before,
        [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": {"queue": {"items": ["hdr", "a", "b"]}}},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": {"queue": {"items": ["hdr", "a", "b", "b"]}}},
        ],
        cfg,
    )

    # expected_delta_len alias and validation errors in profile_loader.
    _parse_invariant_config({
        "reference_state_atomicity": {
            "repeat": {"queue.items": {"mode": "append_once", "expected_delta_len": 1}},
        }
    })
    with pytest.raises(ProfileError, match="only valid for append_once"):
        _parse_invariant_config({
            "reference_state_atomicity": {
                "repeat": {"queue.items": {"mode": "append_only", "delta_len": 1}},
            }
        })
    with pytest.raises(ProfileError, match="expected positive integer"):
        _parse_invariant_config({
            "reference_state_atomicity": {
                "repeat": {"queue.items": {"mode": "append_once", "delta_len": 0}},
            }
        })
    with pytest.raises(ProfileError, match="expected boolean"):
        _parse_invariant_config({
            "reference_state_atomicity": {
                "control": {"require_initial_cycle_change": "yes"},
            }
        })


def test_non_success_fault_row_still_validates_worker_clean_phase_baseline_and_forbidden_paths() -> None:
    cfg = {
        "must_change": ["device.serial"],
        "forbidden_reference_paths": ["diag.*_error"],
        "control": {
            "baseline": {
                "phase": "init_store",
                "state": {"settings": {"threshold": 42}},
            },
            "clean_state": {"crash_log": ""},
        },
    }
    cycles = [
        {"cycle": 0, "boot_outcome": "hard_fault", "semantic_state": {"device": {"serial": "TORN"}}},
        {"cycle": 1, "boot_outcome": "hard_fault", "semantic_state": {"device": {"serial": "TORN"}}},
    ]

    def _row(init_state: dict) -> dict:
        return {
            "boot_outcome": "hard_fault",
            "final_boot_outcome": "hard_fault",
            "boot_cycles": cycles,
            "update_sequence": {
                "phase_records": [
                    {
                        "phase_name": "init_store",
                        "fault_injection": False,
                        "semantic_state": init_state,
                    },
                    {
                        "phase_name": "campaign",
                        "fault_injection": True,
                        "semantic_state": {"device": {"serial": "TORN"}},
                    },
                ]
            },
        }

    bad_fault = FaultResult(
        fault_at=1,
        boot_outcome="hard_fault",
        boot_slot=None,
        nvm_state={"device": {"serial": "TORN"}},
        raw_log="",
        is_control=False,
    )

    # 1. Corrupted worker baseline fails closed even when both recovery cycles hard-fault.
    with pytest.raises(ValueError, match="baseline path 'settings.threshold'"):
        check_reference_state_atomicity(
            bad_fault,
            invariant_config={"reference_state_atomicity": cfg},
            result_dict=_row({"settings": {"threshold": 99}, "crash_log": ""}),
            boot_cycles=cycles,
            control_state={"device": {"serial": "NEW"}},
        )

    # Dirty clean_state in worker setup phase also fails closed on two hard faults.
    with pytest.raises(ValueError, match="clean_state phase 'init_store' path 'crash_log'"):
        check_reference_state_atomicity(
            bad_fault,
            invariant_config={"reference_state_atomicity": cfg},
            result_dict=_row({"settings": {"threshold": 42}, "crash_log": "unexpected"}),
            boot_cycles=cycles,
            control_state={"device": {"serial": "NEW"}},
        )

    # Forbidden leaf in worker clean setup phase also fails closed on two hard faults.
    with pytest.raises(ValueError, match="forbidden reference path 'diag.\\*_error'"):
        check_reference_state_atomicity(
            bad_fault,
            invariant_config={"reference_state_atomicity": cfg},
            result_dict=_row({
                "settings": {"threshold": 42},
                "crash_log": "",
                "diag": {"boot_error": "corrupt"},
            }),
            boot_cycles=cycles,
            control_state={"device": {"serial": "NEW"}},
        )

    # 2. Valid worker baseline and clean phase records skip post-fault boot-cycle comparisons cleanly.
    check_reference_state_atomicity(
        bad_fault,
        invariant_config={"reference_state_atomicity": cfg},
        result_dict=_row({"settings": {"threshold": 42}, "crash_log": ""}),
        boot_cycles=cycles,
        control_state={"device": {"serial": "NEW"}},
    )




# ---------------------------------------------------------------------------
# append_once with a control that ran more than two boot cycles
# ---------------------------------------------------------------------------


def _runtime_functions(*names, **runtime_globals):
    """Compile the named functions from the runtime script with the given globals."""
    import ast

    runtime_path = ROOT / "scripts" / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"), filename=str(runtime_path))
    selected = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    assert {node.name for node in selected} == set(names)
    namespace = dict(runtime_globals)
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(runtime_path), "exec"),
        namespace,
        namespace,
    )
    return namespace


def _append_log_row(before_log, cycle_logs, *, control):
    """One sweep row, with cycle records and phase records written by the runtime."""
    probed = iter({"log": {"entries": list(entries)}} for entries in cycle_logs)
    runtime = _runtime_functions(
        "build_cycle_record",
        "_update_sequence_summary",
        "annotate_update_sequence_result",
        collect_semantic_state=lambda _context: next(probed),
        _current_boot_reset_kind="warm",
        update_sequence_enabled=True,
        update_sequence_fault_phase_index=1,
        update_sequence_fault_phase={"name": "append", "fault_injection": True},
        update_sequence_phases=[
            {"name": "seed", "fault_injection": False},
            {"name": "append", "fault_injection": True},
        ],
        # The clean phase record the runtime keeps for every fault point.
        _update_sequence_phase_results=[
            {
                "phase_name": "seed",
                "fault_injection": False,
                "semantic_state": {"log": {"entries": list(before_log)}},
            }
        ],
    )
    cycles = [
        runtime["build_cycle_record"](index, "success", "exec", {})
        for index in range(len(cycle_logs))
    ]
    row = {
        "fault_at": -1 if control else 2,
        "fault_type": "control" if control else "w",
        "fault_injected": not control,
        "is_control": control,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "signals": {},
        "semantic_state": cycles[0]["semantic_state"],
        "boot_cycles": cycles,
    }
    return runtime["annotate_update_sequence_result"](row)


def _append_once_profile():
    return SimpleNamespace(
        invariants=["reference_state_atomicity"],
        invariant_config={
            "reference_state_atomicity": {"repeat": {"log.entries": "append_once"}}
        },
        invariant_providers=[],
        resolve_path=lambda _root, path: path,
        success_criteria=SimpleNamespace(boot_register_values=None),
        memory=SimpleNamespace(slots={}, write_granularity=4),
        ownership_plan=None,
        expect=SimpleNamespace(control_outcome="success"),
        semantic_assertions={},
        state_probe=None,
        fault_sweep=None,
    )


@pytest.mark.parametrize("boot_cycles", [2, 3, 4])
def test_append_once_judges_faulted_rows_with_the_controls_cycle_count(boot_cycles) -> None:
    before = ["x"]
    # The firmware appends one entry on every boot.
    control = _append_log_row(
        before, [before + ["d"] * (index + 1) for index in range(boot_cycles)], control=True
    )
    applied_at_cut = _append_log_row(
        before, [before + ["d"] * (index + 1) for index in range(boot_cycles)], control=False
    )
    lost_at_cut = _append_log_row(
        before, [before + ["d"] * index for index in range(boot_cycles)], control=False
    )
    doubled_at_cut = _append_log_row(
        before, [before + ["d"] * (index + 2) for index in range(boot_cycles)], control=False
    )

    annotate_result_checks(
        [control, applied_at_cut, lost_at_cut, doubled_at_cut], _append_once_profile()
    )

    for row in (control, applied_at_cut, lost_at_cut):
        assert "invariant_violations" not in row
        assert "invariant_evaluation_errors" not in row
    assert "invariant_evaluation_errors" not in doubled_at_cut
    violation = doubled_at_cut["invariant_violations"][0]
    assert violation["name"] == "reference_state_atomicity"
    first = violation["details"]["violations"][0]
    assert (first["stage"], first["path"]) == ("cut", "log.entries")
    assert first["append_once_delta"] == ["d"]


def test_append_once_uses_the_controls_count_when_a_faulted_row_ran_fewer_cycles() -> None:
    before = ["x"]
    control = _append_log_row(
        before, [before + ["d"] * (index + 1) for index in range(4)], control=True
    )
    # The row stopped after two successful cycles; its cut boot appended twice.
    short_doubled = _append_log_row(
        before, [before + ["d", "d"], before + ["d", "d", "d"]], control=False
    )

    annotate_result_checks([control, short_doubled], _append_once_profile())

    violation = short_doubled["invariant_violations"][0]
    assert violation["name"] == "reference_state_atomicity"
    assert violation["details"]["violations"][0]["append_once_delta"] == ["d"]


def test_append_once_on_a_faulted_row_fails_closed_without_the_controls_cycle_count() -> None:
    before = ["x"]
    row = _append_log_row(before, [before + ["d"], before + ["d", "d"]], control=False)

    violations = run_invariants(
        _fault_result(row["semantic_state"]),
        [check_reference_state_atomicity],
        invariant_config=_append_once_profile().invariant_config,
        result_dict=row,
        boot_cycles=row["boot_cycles"],
        control_state={"log": {"entries": before + ["d", "d"]}},
    )

    assert [item.invariant_name for item in violations] == ["invariant_evaluation_error"]
    assert "control's boot cycle count" in violations[0].description


def test_bundle_inputs_carry_the_controls_cycle_count_to_the_bundle_checks() -> None:
    from repro_bundle_checks import bundle_observation, evaluate_checks

    before = ["x"]
    control = _append_log_row(
        before, [before + ["d"] * (index + 1) for index in range(3)], control=True
    )
    doubled_at_cut = _append_log_row(
        before, [before + ["d"] * (index + 2) for index in range(3)], control=False
    )
    profile = _append_once_profile()

    inputs = _row_inputs(
        doubled_at_cut, {"runtime_sweep_results": [control, doubled_at_cut]}, profile
    )
    assert inputs["control_cycle_count"] == 3

    evaluated = evaluate_checks(
        bundle_observation(doubled_at_cut, inputs),
        {
            "invariants": ["reference_state_atomicity"],
            "invariant_config": profile.invariant_config,
        },
        ROOT,
    )
    names = [item["name"] for item in evaluated["invariant_violations"]]
    assert names == ["reference_state_atomicity"]


# --- failed_boots.check_untouched -------------------------------------------

RUNTIME = ROOT / "scripts" / "run_runtime_fault_sweep.py"
FAILED_BOOT_CONFIG = {
    "reference_state_atomicity": {
        "must_change": ["commit.a", "commit.b", "commit.c"],
        "ignore": ["diagnostic"],
        "failed_boots": {"check_untouched": True},
    }
}


def _runtime_cycle_records(cycles):
    """Build boot-cycle records with the sweep runtime's own record builder.

    ``cycles`` is a list of ``(boot_outcome, semantic_state)`` or
    ``(boot_outcome, semantic_state, stop_status)``.
    """
    import ast

    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    body = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "build_cycle_record"
    ]
    probed = {}
    namespace = {
        "_current_boot_reset_kind": "warm",
        "collect_semantic_state": lambda context: probed[context["cycle"]],
    }
    exec(compile(ast.Module(body=body, type_ignores=[]), str(RUNTIME), "exec"), namespace)
    records = []
    for index, entry in enumerate(cycles):
        outcome, state = entry[0], entry[1]
        probed[index] = state
        records.append(
            namespace["build_cycle_record"](
                index,
                outcome,
                "exec" if outcome == "success" else None,
                {},
                stop_status=entry[2] if len(entry) > 2 else None,
                fault_injected=True,
            )
        )
    return records


def _failed_row_check(cycles, *, config=FAILED_BOOT_CONFIG, final_outcome=None):
    records = _runtime_cycle_records(cycles)
    final = final_outcome or records[-1]["boot_outcome"]
    cut_state = records[0].get("semantic_state")
    result_dict = _result_dict(cut_state, records)
    result_dict["boot_outcome"] = records[0]["boot_outcome"]
    result_dict["final_boot_outcome"] = final
    result = _fault_result(cut_state)
    result.boot_outcome = records[0]["boot_outcome"]
    return check_reference_state_atomicity(
        result,
        invariant_config=config,
        result_dict=result_dict,
        boot_cycles=records,
        control_state=AFTER,
    )


def _state(*, commit=None, untouched=7, **extra):
    state = {
        "commit": dict(commit or BEFORE["commit"]),
        "untouched": {"value": untouched},
        "diagnostic": {"counter": 99},
    }
    state.update(extra)
    return state


def test_failed_final_boot_reports_untouched_change_when_opted_in() -> None:
    cycles = [("hard_fault", _state(untouched=0))]

    # Without the option a row whose final boot failed is not judged.
    _failed_row_check(cycles, config=CONFIG)

    with pytest.raises(InvariantViolation) as raised:
        _failed_row_check(cycles)

    details = raised.value.details
    assert raised.value.invariant_name == "reference_state_atomicity"
    assert [
        (item["path"], item["stage"], item["cycle"], item["phase"], item["boot_outcome"])
        for item in details["violations"]
    ] == [("untouched.value", "cut", 0, "unexpected", "hard_fault")]
    assert details["after_cut"][0]["expected"] == 7
    assert details["after_cut"][0]["actual"] == 0
    assert details["after_cut"][0]["disposition"] == "changed"
    assert details["failed_boots"] == {
        "final_boot_outcome": "hard_fault",
        "judged_cycles": [0],
        "checked_paths": ["untouched.value"],
    }
    assert details["finding_code"] == "REFERENCE_STATE_ATOMICITY_VIOLATION"


def test_failed_final_boot_does_not_judge_rewritten_paths() -> None:
    mixed = {"a": 1, "b": 0, "c": 5}
    _failed_row_check(
        [("hard_fault", _state(commit=mixed)), ("no_boot", _state(commit=mixed))]
    )


def test_failed_final_boot_checks_every_boot_cycle() -> None:
    with pytest.raises(InvariantViolation) as raised:
        _failed_row_check(
            [
                ("hard_fault", _state()),
                ("success", _state()),
                ("hard_fault", _state(untouched=8)),
            ]
        )

    details = raised.value.details
    assert [
        (item["path"], item["stage"], item["cycle"], item["boot_outcome"])
        for item in details["violations"]
    ] == [("untouched.value", "repeat", 2, "hard_fault")]
    assert details["failed_boots"]["judged_cycles"] == [0, 1, 2]
    assert "after_cut" not in details
    assert details["after_repeat"][0]["disposition"] == "changed"


def test_failed_final_boot_reports_untouched_path_the_probe_lost() -> None:
    state = _state()
    del state["untouched"]

    with pytest.raises(InvariantViolation) as raised:
        _failed_row_check([("no_boot", state)])

    violation = raised.value.details["violations"][0]
    assert (violation["path"], violation["phase"]) == ("untouched.value", "missing")
    assert raised.value.details["after_cut"][0]["disposition"] == "lost"


def test_failed_boot_paths_restrict_the_check_to_named_untouched_leaves() -> None:
    before = {"commit": {"a": 0}, "records": {"one": 1, "two": 2}, "live": {"status": "ok"}}
    after = {"commit": {"a": 1}, "records": {"one": 1, "two": 2}, "live": {"status": "ok"}}
    config = {
        "failed_boots": {"check_untouched": True, "paths": ["records"]},
    }

    def run(state, paths=("records",)):
        scoped = dict(config, failed_boots={"check_untouched": True, "paths": list(paths)})
        records = _runtime_cycle_records([("hard_fault", state)])
        return _check_custom_reference(
            before, after, records, scoped,
            boot_outcome="hard_fault", final_boot_outcome="hard_fault",
        )

    # A leaf outside the named paths may be unreadable on a failed boot.
    run({"commit": {"a": 0}, "records": {"one": 1, "two": 2}})

    with pytest.raises(InvariantViolation) as raised:
        run({"commit": {"a": 0}, "records": {"one": 1, "two": 0}})
    assert [item["path"] for item in raised.value.details["violations"]] == ["records.two"]
    assert raised.value.details["failed_boots"]["checked_paths"] == [
        "records.one", "records.two",
    ]

    with pytest.raises(ValueError, match="matches no untouched reference leaf"):
        run({"commit": {"a": 0}, "records": {"one": 1, "two": 2}}, paths=("commit",))


def test_failed_boot_check_skips_infrastructure_cycles_and_rows() -> None:
    infra = {
        "reason": "runfor_infrastructure_error",
        "infrastructure_error": True,
        "error_kind": "runfor_infrastructure_error",
    }
    _failed_row_check(
        [("hard_fault", _state()), ("infra_error", _state(untouched=0), infra)]
    )

    records = _runtime_cycle_records([("hard_fault", _state(untouched=0))])
    result_dict = _result_dict(records[0]["semantic_state"], records)
    result_dict["final_boot_outcome"] = "hard_fault"
    result_dict["infrastructure_error"] = True
    check_reference_state_atomicity(
        _fault_result(records[0]["semantic_state"]),
        invariant_config=FAILED_BOOT_CONFIG,
        result_dict=result_dict,
        boot_cycles=records,
        control_state=AFTER,
    )


def test_failed_boot_check_uses_untouched_finding_code_and_check_name() -> None:
    config = {
        "reference_state_atomicity": {
            **FAILED_BOOT_CONFIG["reference_state_atomicity"],
            "finding_codes": {"untouched": "UNTOUCHED_RECORD_LOST"},
            "check_names": {"untouched": "preserved_items_intact"},
        }
    }
    with pytest.raises(InvariantViolation) as raised:
        _failed_row_check([("hard_fault", _state(untouched=0))], config=config)

    assert raised.value.invariant_name == "preserved_items_intact"
    assert raised.value.details["finding_code"] == "UNTOUCHED_RECORD_LOST"
    assert raised.value.details["finding_codes"] == ["UNTOUCHED_RECORD_LOST"]
    assert raised.value.details["violations"][0]["finding_code"] == "UNTOUCHED_RECORD_LOST"


def test_failed_boot_check_honors_fault_records_tolerances_and_extra_leaves() -> None:
    before = {"commit": 0, "crash_log": "", "mode": "idle"}
    after = {"commit": 1, "crash_log": "", "mode": "idle"}
    config = {
        "failed_boots": {"check_untouched": True},
        "tolerated": {"mode": ["recovering"]},
        "extra_path_categories": {"scratch": "rewritten"},
        "first_boot_fault": {
            "fault_record_paths": ["crash_log"],
            "fault_record_patterns": {"crash_log": "^fault:"},
        },
    }

    def run(*states):
        records = _runtime_cycle_records([("hard_fault", state) for state in states])
        return _check_custom_reference(
            before, after, records, config,
            boot_outcome="hard_fault", final_boot_outcome="hard_fault",
        )

    run(
        {"commit": 0, "crash_log": "fault: bus", "mode": "recovering", "scratch": {"n": 1}},
        {"commit": 0, "crash_log": "fault: bus again", "mode": "idle"},
    )

    with pytest.raises(InvariantViolation) as raised:
        run(
            {"commit": 0, "crash_log": "garbage", "mode": "idle", "orphan": 3},
            {"commit": 0, "crash_log": "", "mode": "recovering"},
        )
    assert [
        (item["cycle"], item["path"]) for item in raised.value.details["violations"]
    ] == [(0, "crash_log"), (0, "orphan"), (1, "mode")]


def test_failed_cut_boot_gets_no_repeat_allowance() -> None:
    config = {
        "reference_state_atomicity": dict(
            FAILED_BOOT_CONFIG["reference_state_atomicity"],
            repeat={"untouched.value": "any"},
        )
    }

    # The rule describes repeat boots, so it does not cover the cut boot.
    with pytest.raises(InvariantViolation) as raised:
        _failed_row_check([("hard_fault", _state(untouched=0))], config=config)
    assert [
        (item["cycle"], item["path"], item["phase"])
        for item in raised.value.details["violations"]
    ] == [(0, "untouched.value", "unexpected")]

    assert _failed_row_check(
        [("hard_fault", _state()), ("hard_fault", _state(untouched=0))], config=config
    ) is None


def test_failed_boot_fault_record_needs_a_boot_that_itself_failed() -> None:
    before = {"commit": 0, "crash_log": ""}
    after = {"commit": 1, "crash_log": ""}
    config = {
        "failed_boots": {"check_untouched": True},
        "first_boot_fault": {
            "fault_record_paths": ["crash_log"],
            "fault_record_patterns": {"crash_log": "^fault:"},
        },
    }

    def run(*cycles):
        records = _runtime_cycle_records(
            [
                (outcome, {"commit": 0, "crash_log": log})
                for outcome, log in cycles
            ]
        )
        return _check_custom_reference(
            before, after, records, config,
            boot_outcome=records[0]["boot_outcome"],
            final_boot_outcome=records[-1]["boot_outcome"],
        )

    def violations(*cycles):
        with pytest.raises(InvariantViolation) as raised:
            run(*cycles)
        return [
            (item["cycle"], item["path"]) for item in raised.value.details["violations"]
        ]

    # A boot that succeeded cannot have written a fault record, whatever a
    # later boot did; neither can a boot that timed out.
    assert violations(("success", "fault: bus"), ("hard_fault", "fault: bus")) == [
        (0, "crash_log")
    ]
    assert violations(("timeout", "fault: bus"), ("hard_fault", "")) == [(0, "crash_log")]

    # A record written by a failed boot may be kept by the boots after it,
    # and a later successful boot may not replace it.
    assert run(
        ("hard_fault", "fault: bus"), ("success", "fault: bus"), ("hard_fault", "fault: bus")
    ) is None
    assert violations(
        ("hard_fault", "fault: bus"), ("success", "fault: other"), ("hard_fault", "fault: other")
    ) == [(1, "crash_log")]


def _followup_cycles_with_exhausted_point_budget(records):
    """Run the runtime's follow-up loop with the point budget already spent."""
    import ast

    wanted = {
        "_start_point_budget",
        "_clear_point_budget",
        "_point_budget_remaining_s",
        "_point_budget_elapsed_s",
        "_point_budget_is_exceeded",
        "_point_budget_timeout_reason",
        "_continue_followup_boot_cycles",
    }
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    body = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in body} == wanted
    clock = SimpleNamespace(now=1000.0)
    started = []
    namespace = {
        "_time": SimpleNamespace(time=lambda: clock.now),
        "_point_budget_start": None,
        "_point_budget_deadline": None,
        "boot_cycles": 2,
        "phase2_wall_timeout_s": 30.0,
        "backend": {
            "kind": "fast",
            "data": SimpleNamespace(
                FlashSize=4096,
                Flash=SimpleNamespace(ReadBytes=lambda _o, _n: b"\xff" * 4096),
            ),
        },
        "monitor": SimpleNamespace(Machine={"sysbus.cpu": SimpleNamespace()}),
        "run_boot_cycle_hook": lambda *_a, **_kw: None,
        "restore_flash_and_boot": lambda *_a, **_kw: None,
        "_hash_bypass_active": False,
        "_mram_uncorrectable_target": lambda: None,
        "_boot_followup_cycle": lambda *_a, **_kw: started.append(1),
        "analyze_boot_cycles": lambda recs: {"status": "timeout"},
        "point_budget_s": 0.2,
    }
    exec(compile(ast.Module(body=body, type_ignores=[]), str(RUNTIME), "exec"), namespace)
    namespace["_start_point_budget"]()
    clock.now += 1.0
    try:
        cycle_records, _analysis, _ms = namespace["_continue_followup_boot_cycles"](
            list(records), start_cycle_index=len(records), fault_injected=True, label="fu"
        )
    finally:
        namespace["_clear_point_budget"]()
    assert started == []
    return cycle_records


def _check_failed_row_records(records, *, config=FAILED_BOOT_CONFIG):
    cut_state = records[0].get("semantic_state")
    result_dict = _result_dict(cut_state, records)
    result_dict["boot_outcome"] = records[0]["boot_outcome"]
    result_dict["final_boot_outcome"] = records[-1]["boot_outcome"]
    result = _fault_result(cut_state)
    result.boot_outcome = records[0]["boot_outcome"]
    return check_reference_state_atomicity(
        result,
        invariant_config=config,
        result_dict=result_dict,
        boot_cycles=records,
        control_state=AFTER,
    )


def test_follow_up_boot_that_never_started_keeps_the_cut_boot_finding() -> None:
    corrupted = _followup_cycles_with_exhausted_point_budget(
        _runtime_cycle_records([("hard_fault", _state(untouched=0))])
    )
    assert corrupted[1]["skipped_due_to_point_budget"] is True
    assert "semantic_state" not in corrupted[1]

    with pytest.raises(InvariantViolation) as raised:
        _check_failed_row_records(corrupted)
    details = raised.value.details
    assert [(item["cycle"], item["path"]) for item in details["violations"]] == [
        (0, "untouched.value")
    ]
    assert details["failed_boots"]["judged_cycles"] == [0]
    assert "unobserved_cycles" not in details["failed_boots"]

    intact = _followup_cycles_with_exhausted_point_budget(
        _runtime_cycle_records([("hard_fault", _state())])
    )
    assert _check_failed_row_records(intact) is None


def test_boot_without_probe_state_does_not_hide_an_observed_finding() -> None:
    def records(cut_untouched, *later):
        built = _runtime_cycle_records(
            [("hard_fault", _state(untouched=cut_untouched))]
            + [(outcome, _state(untouched=value)) for outcome, value in later]
        )
        return built

    # Cycle 1 ran and timed out without returning probe state.
    unread = records(0, ("timeout", 7))
    del unread[1]["semantic_state"]
    with pytest.raises(InvariantViolation) as raised:
        _check_failed_row_records(unread)
    assert raised.value.details["failed_boots"]["judged_cycles"] == [0]
    assert raised.value.details["failed_boots"]["unobserved_cycles"] == [1]

    # With nothing observed against the reference the row cannot be judged.
    unread_intact = records(7, ("timeout", 7))
    del unread_intact[1]["semantic_state"]
    with pytest.raises(ValueError, match="cycle 1 record is missing semantic_state"):
        _check_failed_row_records(unread_intact)

    # A timeout that did return state is still judged.
    with pytest.raises(InvariantViolation) as raised:
        _check_failed_row_records(records(7, ("timeout", 0)))
    assert [
        (item["cycle"], item["path"]) for item in raised.value.details["violations"]
    ] == [(1, "untouched.value")]


def test_failed_boot_option_leaves_successful_rows_judged_as_before() -> None:
    cut = _state(commit={"a": 1, "b": 0, "c": 0})
    with pytest.raises(InvariantViolation) as with_option:
        _check(cut, config=FAILED_BOOT_CONFIG)
    with pytest.raises(InvariantViolation) as without_option:
        _check(cut, config=CONFIG)

    assert with_option.value.details == without_option.value.details
    assert sorted(
        item["path"] for item in with_option.value.details["violations"]
    ) == ["commit.a", "commit.b", "commit.c"]


@pytest.mark.parametrize(
    ("failed_boots", "message"),
    [
        (True, "expected mapping"),
        ({"check_untouched": "yes"}, "check_untouched"),
        ({"check_untouched": True, "regions": []}, "unknown field"),
        ({"paths": ["untouched"]}, "requires check_untouched"),
        ({"check_untouched": True, "paths": "untouched"}, "expected list"),
        ({"check_untouched": True, "paths": ["diagnostic.counter"]}, "also ignored"),
    ],
)
def test_profile_loader_rejects_malformed_failed_boots(failed_boots, message) -> None:
    with pytest.raises(ProfileError, match=message):
        _parse_invariant_config(
            {
                "reference_state_atomicity": {
                    "ignore": ["diagnostic"],
                    "failed_boots": failed_boots,
                }
            }
        )


def test_profile_loader_accepts_failed_boots() -> None:
    parsed = _parse_invariant_config(
        {
            "reference_state_atomicity": {
                "failed_boots": {"check_untouched": True, "paths": ["untouched"]},
            }
        }
    )
    assert parsed["reference_state_atomicity"]["failed_boots"] == {
        "check_untouched": True,
        "paths": ["untouched"],
    }
