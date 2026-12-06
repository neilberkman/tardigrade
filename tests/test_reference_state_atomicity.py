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
    _invariant_finding_codes,
    annotate_result_checks,
)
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
        {"tolerated": {"store.blob.checksum_valid": [False]}},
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
            "verify_only": {"commit": "commit.checksum_valid"},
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
