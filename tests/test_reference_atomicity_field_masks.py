"""Tests for Item 127: field-masked / partial-mapping & predicate control matching."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from invariants import InvariantViolation, check_reference_state_atomicity
from profile_loader import ProfileError, _parse_invariant_config, load_profile, load_profile_raw
from test_reference_state_atomicity import _control_result, _fault_result


def _control_dict_with_queue(
    *,
    baseline_items: list[dict],
    cycle0_items: list[dict],
    cycle1_items: list[dict],
    clean_extra: dict | None = None,
) -> dict:
    extra = dict(clean_extra or {})
    before_state = {"queue_items": baseline_items, "untouched": 7, **extra}
    c0_state = {"queue_items": cycle0_items, "untouched": 7, **extra}
    c1_state = {"queue_items": cycle1_items, "untouched": 7, **extra}
    return {
        "fault_injected": False,
        "boot_outcome": "success",
        "final_boot_outcome": "success",
        "semantic_state": c1_state,
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": c0_state},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": c1_state},
        ],
        "update_sequence": {
            "phase_records": [
                {
                    "phase_name": "setup",
                    "fault_injection": False,
                    "semantic_state": before_state,
                },
            ],
        },
    }


def test_item127_at1_subset_and_wildcard_and_ignore_fields_ignore_raw() -> None:
    """AT1: control.baseline and control.cycle_states ignore unasserted or masked raw field."""
    base_item = {
        "id": 42,
        "flag_a": 0,
        "flag_b": 0,
        "payload": "18:a1b2c3d4",
        "raw": "28:deadbeef",
    }
    appended_item = {
        "id": 43,
        "flag_a": 1,
        "flag_b": 0,
        "payload": "18:55667788",
        "raw": "28:cafebabe",
    }
    control_dict = _control_dict_with_queue(
        baseline_items=[base_item],
        cycle0_items=[base_item, appended_item],
        cycle1_items=[base_item, appended_item, appended_item],
    )

    # Style 1: Omitting unasserted "raw" key in list-of-mapping elements
    cfg_subset = {
        "must_change": ["queue_items"],
        "repeat": {"queue_items": {"mode": "append_once", "delta_len": 1}},
        "control": {
            "baseline": {
                "phase": "setup",
                "state": {
                    "queue_items": [
                        {
                            "id": 42,
                            "flag_a": 0,
                            "flag_b": 0,
                            "payload": "18:a1b2c3d4",
                        }
                    ]
                },
            },
            "cycle_states": [
                {
                    "cycle": 0,
                    "state": {
                        "queue_items": [
                            {
                                "id": 42,
                                "flag_a": 0,
                                "flag_b": 0,
                                "payload": "18:a1b2c3d4",
                            },
                            {
                                "id": 43,
                                "flag_a": 1,
                                "flag_b": 0,
                                "payload": "18:55667788",
                            },
                        ]
                    },
                }
            ],
        },
    }
    _parse_invariant_config({"reference_state_atomicity": cfg_subset})
    check_reference_state_atomicity(
        _control_result(control_dict["semantic_state"]),
        invariant_config={"reference_state_atomicity": cfg_subset},
        result_dict=control_dict,
    )

    # Style 2: Explicit per-field predicates ($any, $pattern, $in, $not_in, $ignore)
    cfg_predicates = {
        "must_change": ["queue_items"],
        "repeat": {"queue_items": {"mode": "append_once", "delta_len": 1}},
        "control": {
            "baseline": {
                "phase": "setup",
                "state": {
                    "queue_items": [
                        {
                            "id": {"$in": [42, 43]},
                            "flag_a": 0,
                            "flag_b": {"$not_in": [1, 2]},
                            "payload": {"$pattern": r"^18:[0-9a-f]{8}$"},
                            "raw": {"$any": True},
                            "optional_unused": {"$ignore": True},
                        }
                    ]
                },
            },
            "cycle_states": [
                {
                    "cycle": 0,
                    "state": {
                        "queue_items": [
                            {
                                "id": 42,
                                "flag_a": 0,
                                "flag_b": 0,
                                "payload": "18:a1b2c3d4",
                                "raw": {"$pattern": r"^28:[0-9a-f]{8}$"},
                            },
                            {
                                "id": 43,
                                "flag_a": 1,
                                "flag_b": 0,
                                "payload": "18:55667788",
                                "raw": {"$any": True},
                            },
                        ]
                    },
                }
            ],
        },
    }
    _parse_invariant_config({"reference_state_atomicity": cfg_predicates})
    check_reference_state_atomicity(
        _control_result(control_dict["semantic_state"]),
        invariant_config={"reference_state_atomicity": cfg_predicates},
        result_dict=control_dict,
    )

    # Style 3: Explicit ignore_fields masking a raw field even if present in expected template
    cfg_ignore = {
        "must_change": ["queue_items"],
        "repeat": {"queue_items": {"mode": "append_once", "delta_len": 1}},
        "control": {
            "ignore_fields": {"queue_items": ["raw"]},
            "baseline": {
                "phase": "setup",
                "state": {
                    "queue_items": [
                        {
                            "id": 42,
                            "flag_a": 0,
                            "flag_b": 0,
                            "payload": "18:a1b2c3d4",
                            "raw": "28:00000000",
                        }
                    ]
                },
            },
            "cycle_states": [
                {
                    "cycle": 0,
                    "ignore_fields": {"queue_items": ["raw"]},
                    "state": {
                        "queue_items": [
                            {
                                "id": 42,
                                "flag_a": 0,
                                "flag_b": 0,
                                "payload": "18:a1b2c3d4",
                                "raw": "28:00000000",
                            },
                            {
                                "id": 43,
                                "flag_a": 1,
                                "flag_b": 0,
                                "payload": "18:55667788",
                                "raw": "28:00000000",
                            },
                        ]
                    },
                }
            ],
        },
    }
    _parse_invariant_config({"reference_state_atomicity": cfg_ignore})
    check_reference_state_atomicity(
        _control_result(control_dict["semantic_state"]),
        invariant_config={"reference_state_atomicity": cfg_ignore},
        result_dict=control_dict,
    )


@pytest.mark.parametrize(
    ("mutated_field", "mutated_value"),
    [
        ("id", 43),
        ("flag_a", 1),
        ("flag_b", 1),
        ("payload", "18:ffffffff"),
    ],
)
def test_item127_at2_mismatch_on_asserted_field_fails_naming_path_and_field(
    mutated_field: str, mutated_value
) -> None:
    """AT2: changing any asserted field fails closed naming path and field."""
    good_item = {
        "id": 42,
        "flag_a": 0,
        "flag_b": 0,
        "payload": "18:a1b2c3d4",
        "raw": "28:deadbeef",
    }
    bad_item = dict(good_item, **{mutated_field: mutated_value})
    appended = {
        "id": 99,
        "flag_a": 0,
        "flag_b": 0,
        "payload": "18:01020304",
        "raw": "28:11223344",
    }

    # Fails on control.baseline
    baseline_cfg = {
        "must_change": ["queue_items"],
        "repeat": {"queue_items": {"mode": "append_once", "delta_len": 1}},
        "control": {
            "baseline": {
                "phase": "setup",
                "state": {
                    "queue_items": [
                        {
                            "id": 42,
                            "flag_a": 0,
                            "flag_b": 0,
                            "payload": "18:a1b2c3d4",
                        }
                    ]
                },
            }
        },
    }
    ctrl_bad_base = _control_dict_with_queue(
        baseline_items=[bad_item],
        cycle0_items=[bad_item, appended],
        cycle1_items=[bad_item, appended, appended],
    )
    with pytest.raises(
        ValueError,
        match=r"baseline path 'queue_items\[0\]\.{}'".format(mutated_field),
    ):
        check_reference_state_atomicity(
            _control_result(ctrl_bad_base["semantic_state"]),
            invariant_config={"reference_state_atomicity": baseline_cfg},
            result_dict=ctrl_bad_base,
        )

    # Fails on control.cycle_states
    cycle_cfg = {
        "must_change": ["queue_items"],
        "repeat": {"queue_items": {"mode": "append_once", "delta_len": 1}},
        "control": {
            "cycle_states": [
                {
                    "cycle": 0,
                    "state": {
                        "queue_items": [
                            {
                                "id": 42,
                                "flag_a": 0,
                                "flag_b": 0,
                                "payload": "18:a1b2c3d4",
                            },
                            {
                                "id": 99,
                                "flag_a": 0,
                                "flag_b": 0,
                                "payload": "18:01020304",
                            },
                        ]
                    },
                }
            ]
        },
    }
    bad_appended = dict(appended, **{mutated_field: mutated_value})
    ctrl_bad_c0 = _control_dict_with_queue(
        baseline_items=[good_item],
        cycle0_items=[good_item, bad_appended],
        cycle1_items=[good_item, bad_appended, bad_appended],
    )
    with pytest.raises(
        ValueError,
        match=r"cycle_states\[0\] \(cycle 0\) path 'queue_items\[1\]\.{}'".format(
            mutated_field
        ),
    ):
        check_reference_state_atomicity(
            _control_result(ctrl_bad_c0["semantic_state"]),
            invariant_config={"reference_state_atomicity": cycle_cfg},
            result_dict=ctrl_bad_c0,
        )


def test_item127_at3_cross_cut_comparison_still_catches_raw_mutation() -> None:
    """AT3: even when control.baseline omits raw, cross-cut comparison catches raw mutation."""
    base_item = {
        "id": 42,
        "flag_a": 0,
        "flag_b": 0,
        "payload": "18:a1b2c3d4",
        "raw": "28:deadbeef",
    }
    appended_item = {
        "id": 43,
        "flag_a": 0,
        "flag_b": 0,
        "payload": "18:55667788",
        "raw": "28:cafebabe",
    }
    corrupted_raw_item = dict(base_item, raw="28:99999999")

    before_state = {"queue_items": [base_item], "untouched": 7}
    after_state = {"queue_items": [base_item, appended_item, appended_item], "untouched": 7}
    cut_state = {"queue_items": [corrupted_raw_item], "untouched": 7}
    repeat_state = {"queue_items": [corrupted_raw_item, appended_item], "untouched": 7}

    cfg = {
        "must_change": ["queue_items"],
        "repeat": {"queue_items": {"mode": "append_once", "delta_len": 1}},
        "control": {
            "baseline": {
                "phase": "setup",
                "state": {
                    "queue_items": [
                        {
                            "id": 42,
                            "flag_a": 0,
                            "flag_b": 0,
                            "payload": "18:a1b2c3d4",
                        }
                    ]
                },
            }
        },
    }
    fault_dict = {
        "fault_injected": True,
        "boot_outcome": "success",
        "final_boot_outcome": "success",
        "semantic_state": repeat_state,
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": cut_state},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": repeat_state},
        ],
        "update_sequence": {
            "phase_records": [
                {
                    "phase_name": "setup",
                    "fault_injection": False,
                    "semantic_state": before_state,
                },
            ],
        },
    }
    with pytest.raises(InvariantViolation) as exc_info:
        check_reference_state_atomicity(
            _fault_result(repeat_state),
            invariant_config={"reference_state_atomicity": cfg},
            result_dict=fault_dict,
            control_state=after_state,
            control_cycle_count=2,
        )
    assert "queue_items" in exc_info.value.details.get("rewritten_paths", [])


@pytest.mark.parametrize(
    "predicate,profile_error,invariant_error",
    [
        pytest.param({"$pattern": "^ok", "$in": ["ok"]}, None, None, id="valid"),
        pytest.param(
            {"$any": True, "id": 1},
            ": cannot mix predicate keys with field(s): id",
            "cannot mix predicate keys with field(s): id",
            id="mixed-fields",
        ),
        pytest.param(
            {"$pattern": "["},
            ".$pattern: invalid regex: unterminated character set at position 0",
            "predicate '$pattern' is invalid: unterminated character set at position 0",
            id="invalid-regex",
        ),
        pytest.param(
            {"$in": []}, ".$in: expected non-empty list",
            "predicate '$in' must be a non-empty list", id="empty-membership",
        ),
    ],
)
def test_nested_predicates_in_profile_and_control(
    tmp_path, predicate, profile_error, invariant_error
) -> None:
    raw = load_profile_raw(ROOT / "profiles/naive_bare_copy.yaml")
    raw["invariants"] = ["reference_state_atomicity"]
    raw["invariant_config"] = {
        "reference_state_atomicity": {
            "repeat": {"queue_items": "append_once"},
            "control": {"cycle_states": [{
                "cycle": 0,
                "state": {"queue_items": [{"id": 1, "payload": predicate}]},
            }]},
        },
    }
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    item = {"id": 1, "payload": "ok"}
    row = _control_dict_with_queue(
        baseline_items=[], cycle0_items=[item], cycle1_items=[item, item],
    )
    result = _control_result(row["semantic_state"])
    if profile_error is None:
        profile = load_profile(path, repo_root=ROOT)
        check_reference_state_atomicity(
            result, invariant_config=profile.invariant_config, result_dict=row,
        )
        return

    with pytest.raises(ProfileError) as loaded:
        load_profile(path, repo_root=ROOT)
    assert str(loaded.value) == (
        "invariant_config.reference_state_atomicity.control.cycle_states[0].state"
        ".queue_items[0].payload" + profile_error
    )
    with pytest.raises(ValueError) as checked:
        check_reference_state_atomicity(
            result, invariant_config=raw["invariant_config"], result_dict=row,
        )
    assert str(checked.value) == (
        "reference_state_atomicity control cycle_states[0] path 'queue_items'[0].payload "
        + invariant_error
    )


def test_item127_predicate_and_ignore_fields_validation() -> None:
    """Negative validation for control predicates and ignore_fields in profile_loader & invariants."""
    bad_configs = [
        {"control": {"ignore_fields": ["raw"]}},
        {"control": {"ignore_fields": {"": ["raw"]}}},
        {"control": {"ignore_fields": {"queue_items": []}}},
        {"control": {"ignore_fields": {"queue_items": ["raw", "raw"]}}},
        {"control": {"baseline": {"phase": "setup", "state": {"$any": True}}}},
        {"control": {"baseline": {"phase": "setup", "state": {"a": {"$bogus": 1}}}}},
        {"control": {"baseline": {"phase": "setup", "state": {"a": {"$any": False}}}}},
        {"control": {"baseline": {"phase": "setup", "state": {"a": {"$any": True, "id": 1}}}}},
        {"control": {"baseline": {"phase": "setup", "state": {"a": {"$pattern": "["}}}}},
        {"control": {"baseline": {"phase": "setup", "state": {"a": {"$in": []}}}}},
        {"control": {"baseline": {"phase": "setup", "state": {"a": {"$not_in": "x"}}}}},
        {
            "control": {
                "cycle_states": [
                    {"cycle": 0, "state": {"q": [{"id": 1}]}, "ignore_fields": {"q": []}}
                ]
            }
        },
    ]
    for bad in bad_configs:
        with pytest.raises(ProfileError):
            _parse_invariant_config({"reference_state_atomicity": bad})

    # $any requires field presence; $ignore tolerates missing field
    item_no_raw = {"id": 42}
    ctrl = _control_dict_with_queue(
        baseline_items=[item_no_raw],
        cycle0_items=[item_no_raw, {"id": 43}],
        cycle1_items=[item_no_raw, {"id": 43}, {"id": 43}],
    )
    with pytest.raises(ValueError, match=r"queue_items\[0\]\.raw.*is missing"):
        check_reference_state_atomicity(
            _control_result(ctrl["semantic_state"]),
            invariant_config={
                "reference_state_atomicity": {
                    "control": {
                        "baseline": {
                            "phase": "setup",
                            "state": {"queue_items": [{"id": 42, "raw": {"$any": True}}]},
                        }
                    }
                }
            },
            result_dict=ctrl,
        )
    check_reference_state_atomicity(
        _control_result(ctrl["semantic_state"]),
        invariant_config={
            "reference_state_atomicity": {
                "repeat": {"queue_items": "append_once"},
                "control": {
                    "baseline": {
                        "phase": "setup",
                        "state": {"queue_items": [{"id": 42, "raw": {"$ignore": True}}]},
                    }
                },
            }
        },
        result_dict=ctrl,
    )


# ---------------------------------------------------------------------------
# Item 148: repeat: append_once compare_fields / ignore_fields
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "field_selector",
    [
        {"ignore_fields": ["raw"]},
        {"compare_fields": ["id", "flag_a", "payload"]},
    ],
)
def test_item148_at1_independent_appends_with_distinct_raw_pass(
    field_selector: dict,
) -> None:
    """AT1: distinct raw bytes on newly appended items pass across control, cut, and repeat."""
    before_item = {
        "id": 10,
        "flag_a": 0,
        "payload": "4:aaaaaaaa",
        "raw": "12:11111111",
    }
    ctrl_c0_item = {
        "id": 20,
        "flag_a": 0,
        "payload": "4:bbbbbbbb",
        "raw": "12:22222222",
    }
    ctrl_c1_item = {
        "id": 20,
        "flag_a": 0,
        "payload": "4:bbbbbbbb",
        "raw": "12:33333333",
    }
    repeat_new_item = {
        "id": 20,
        "flag_a": 0,
        "payload": "4:bbbbbbbb",
        "raw": "12:44444444",
    }
    cut_new_item = {
        "id": 20,
        "flag_a": 0,
        "payload": "4:bbbbbbbb",
        "raw": "12:55555555",
    }

    cfg = {
        "must_change": ["queue_items"],
        "repeat": {
            "queue_items": {
                "mode": "append_once",
                "delta_len": 1,
                **field_selector,
            }
        },
    }
    _parse_invariant_config({"reference_state_atomicity": cfg})

    # Control run: cycle 0 appends raw=22222222, cycle 1 preserves 22222222 and appends 33333333
    control_dict = _control_dict_with_queue(
        baseline_items=[before_item],
        cycle0_items=[before_item, ctrl_c0_item],
        cycle1_items=[before_item, ctrl_c0_item, ctrl_c1_item],
    )
    check_reference_state_atomicity(
        _control_result(control_dict["semantic_state"]),
        invariant_config={"reference_state_atomicity": cfg},
        result_dict=control_dict,
    )

    before_state = {"queue_items": [before_item], "untouched": 7}
    after_state = {"queue_items": [before_item, ctrl_c0_item, ctrl_c1_item], "untouched": 7}

    # Faulted run A: cut drops append; repeat appends with distinct raw=44444444
    cut_dropped = {"queue_items": [before_item], "untouched": 7}
    repeat_after_drop = {"queue_items": [before_item, repeat_new_item], "untouched": 7}
    fault_drop = {
        "fault_injected": True,
        "boot_outcome": "success",
        "final_boot_outcome": "success",
        "semantic_state": repeat_after_drop,
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": cut_dropped},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": repeat_after_drop},
        ],
        "update_sequence": {
            "phase_records": [
                {
                    "phase_name": "setup",
                    "fault_injection": False,
                    "semantic_state": before_state,
                },
            ],
        },
    }
    check_reference_state_atomicity(
        _fault_result(repeat_after_drop),
        invariant_config={"reference_state_atomicity": cfg},
        result_dict=fault_drop,
        control_state=after_state,
        control_cycle_count=2,
    )

    # Faulted run B: cut commits append with distinct raw=55555555; repeat preserves
    # both before_item (raw=11111111) and cut_new_item (raw=55555555), appending raw=44444444
    cut_committed = {"queue_items": [before_item, cut_new_item], "untouched": 7}
    repeat_after_commit = {
        "queue_items": [before_item, cut_new_item, repeat_new_item],
        "untouched": 7,
    }
    fault_commit = {
        "fault_injected": True,
        "boot_outcome": "success",
        "final_boot_outcome": "success",
        "semantic_state": repeat_after_commit,
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success", "semantic_state": cut_committed},
            {"cycle": 1, "boot_outcome": "success", "semantic_state": repeat_after_commit},
        ],
        "update_sequence": {
            "phase_records": [
                {
                    "phase_name": "setup",
                    "fault_injection": False,
                    "semantic_state": before_state,
                },
            ],
        },
    }
    check_reference_state_atomicity(
        _fault_result(repeat_after_commit),
        invariant_config={"reference_state_atomicity": cfg},
        result_dict=fault_commit,
        control_state=after_state,
        control_cycle_count=2,
    )


def test_item148_at2_persisted_item_raw_mutation_across_cut_or_repeat_fails() -> None:
    """AT2: mutating raw of any already-persisted item across cut or repeat raises rewritten violation."""
    before_item = {
        "id": 10,
        "flag_a": 0,
        "payload": "4:aaaaaaaa",
        "raw": "12:11111111",
    }
    corrupted_before = dict(before_item, raw="12:99999999")
    ctrl_c0 = {"id": 20, "flag_a": 0, "payload": "4:bbbbbbbb", "raw": "12:22222222"}
    ctrl_c1 = {"id": 20, "flag_a": 0, "payload": "4:bbbbbbbb", "raw": "12:33333333"}
    cut_new = {"id": 20, "flag_a": 0, "payload": "4:bbbbbbbb", "raw": "12:55555555"}
    corrupted_cut_new = dict(cut_new, raw="12:99999999")
    rep_new = {"id": 20, "flag_a": 0, "payload": "4:bbbbbbbb", "raw": "12:44444444"}

    cfg = {
        "must_change": ["queue_items"],
        "repeat": {
            "queue_items": {
                "mode": "append_once",
                "delta_len": 1,
                "ignore_fields": ["raw"],
            }
        },
    }
    before_state = {"queue_items": [before_item], "untouched": 7}
    after_state = {"queue_items": [before_item, ctrl_c0, ctrl_c1], "untouched": 7}

    # 2a: cut_state changes item 0's raw from 12:11111111 to 12:99999999 (drop case)
    cut_bad_drop = {"queue_items": [corrupted_before], "untouched": 7}
    rep_after_bad_drop = {"queue_items": [corrupted_before, rep_new], "untouched": 7}
    with pytest.raises(InvariantViolation) as exc_drop:
        check_reference_state_atomicity(
            _fault_result(rep_after_bad_drop),
            invariant_config={"reference_state_atomicity": cfg},
            result_dict={
                "fault_injected": True,
                "boot_outcome": "success",
                "final_boot_outcome": "success",
                "semantic_state": rep_after_bad_drop,
                "boot_cycles": [
                    {"cycle": 0, "boot_outcome": "success", "semantic_state": cut_bad_drop},
                    {"cycle": 1, "boot_outcome": "success", "semantic_state": rep_after_bad_drop},
                ],
                "update_sequence": {
                    "phase_records": [
                        {"phase_name": "setup", "fault_injection": False, "semantic_state": before_state},
                    ]
                },
            },
            control_state=after_state,
            control_cycle_count=2,
        )
    assert "queue_items" in exc_drop.value.details.get("rewritten_paths", [])

    # 2b: cut_state commits cleanly, then repeat_state mutates raw of already-persisted cut item
    cut_ok = {"queue_items": [before_item, cut_new], "untouched": 7}
    rep_mutated_persisted = {
        "queue_items": [before_item, corrupted_cut_new, rep_new],
        "untouched": 7,
    }
    with pytest.raises(InvariantViolation) as exc_rep:
        check_reference_state_atomicity(
            _fault_result(rep_mutated_persisted),
            invariant_config={"reference_state_atomicity": cfg},
            result_dict={
                "fault_injected": True,
                "boot_outcome": "success",
                "final_boot_outcome": "success",
                "semantic_state": rep_mutated_persisted,
                "boot_cycles": [
                    {"cycle": 0, "boot_outcome": "success", "semantic_state": cut_ok},
                    {"cycle": 1, "boot_outcome": "success", "semantic_state": rep_mutated_persisted},
                ],
                "update_sequence": {
                    "phase_records": [
                        {"phase_name": "setup", "fault_injection": False, "semantic_state": before_state},
                    ]
                },
            },
            control_state=after_state,
            control_cycle_count=2,
        )
    assert "queue_items" in exc_rep.value.details.get("rewritten_paths", [])
    assert any(
        item.get("stage") == "repeat" and item.get("path") == "queue_items"
        for item in exc_rep.value.details.get("violations", [])
    )

    # 2c: control cycle 1 mutating cycle 0's persisted raw also fails closed
    ctrl_bad_persist = _control_dict_with_queue(
        baseline_items=[before_item],
        cycle0_items=[before_item, ctrl_c0],
        cycle1_items=[before_item, dict(ctrl_c0, raw="12:99999999"), ctrl_c1],
    )
    with pytest.raises(ValueError, match="control boot cycle 0 append_once path 'queue_items'"):
        check_reference_state_atomicity(
            _control_result(ctrl_bad_persist["semantic_state"]),
            invariant_config={"reference_state_atomicity": cfg},
            result_dict=ctrl_bad_persist,
        )


def test_item148_at3_mismatch_on_selected_field_fails_control_and_repeat() -> None:
    """AT3: mismatch on a selected field (id=21 vs 20) fails closed in control and repeat."""
    before_item = {"id": 10, "flag_a": 0, "payload": "4:aaaaaaaa", "raw": "12:11111111"}
    ctrl_c0 = {"id": 20, "flag_a": 0, "payload": "4:bbbbbbbb", "raw": "12:22222222"}
    ctrl_c1 = {"id": 20, "flag_a": 0, "payload": "4:bbbbbbbb", "raw": "12:33333333"}
    bad_id = {"id": 21, "flag_a": 0, "payload": "4:bbbbbbbb", "raw": "12:22222222"}

    cfg = {
        "must_change": ["queue_items"],
        "repeat": {
            "queue_items": {
                "mode": "append_once",
                "delta_len": 1,
                "ignore_fields": ["raw"],
            }
        },
    }

    # Control cycle 1 appends wrong selected field id=21 -> fails closed
    ctrl_bad = _control_dict_with_queue(
        baseline_items=[before_item],
        cycle0_items=[before_item, ctrl_c0],
        cycle1_items=[before_item, ctrl_c0, bad_id],
    )
    with pytest.raises(ValueError, match="must append the same delta"):
        check_reference_state_atomicity(
            _control_result(ctrl_bad["semantic_state"]),
            invariant_config={"reference_state_atomicity": cfg},
            result_dict=ctrl_bad,
        )

    # Repeat cycle appends wrong selected field id=21 -> fails closed with rewritten violation
    before_state = {"queue_items": [before_item], "untouched": 7}
    after_state = {"queue_items": [before_item, ctrl_c0, ctrl_c1], "untouched": 7}
    cut_state = {"queue_items": [before_item], "untouched": 7}
    repeat_bad = {"queue_items": [before_item, bad_id], "untouched": 7}
    with pytest.raises(InvariantViolation) as exc_info:
        check_reference_state_atomicity(
            _fault_result(repeat_bad),
            invariant_config={"reference_state_atomicity": cfg},
            result_dict={
                "fault_injected": True,
                "boot_outcome": "success",
                "final_boot_outcome": "success",
                "semantic_state": repeat_bad,
                "boot_cycles": [
                    {"cycle": 0, "boot_outcome": "success", "semantic_state": cut_state},
                    {"cycle": 1, "boot_outcome": "success", "semantic_state": repeat_bad},
                ],
                "update_sequence": {
                    "phase_records": [
                        {"phase_name": "setup", "fault_injection": False, "semantic_state": before_state},
                    ]
                },
            },
            control_state=after_state,
            control_cycle_count=2,
        )
    assert "queue_items" in exc_info.value.details.get("rewritten_paths", [])


def test_item148_expected_cycle_deltas_and_validation() -> None:
    """compare_fields/ignore_fields compose with expected_cycle_deltas and reject invalid configs."""
    bad_configs = [
        {"repeat": {"q": {"mode": "exact", "ignore_fields": ["raw"]}}},
        {"repeat": {"q": {"mode": "append_only", "compare_fields": ["id"]}}},
        {"repeat": {"q": {"mode": "append_once", "compare_fields": ["id"], "ignore_fields": ["raw"]}}},
        {"repeat": {"q": {"mode": "append_once", "ignore_fields": []}}},
        {"repeat": {"q": {"mode": "append_once", "compare_fields": [""]}}},
        {"repeat": {"q": {"mode": "append_once", "ignore_fields": ["raw", "raw"]}}},
    ]
    for bad in bad_configs:
        with pytest.raises(ProfileError):
            _parse_invariant_config({"reference_state_atomicity": bad})

    # Composes cleanly with expected_cycle_deltas
    b0 = {"id": 1, "payload": "a", "raw": "11"}
    c0 = {"id": 2, "payload": "b", "raw": "22"}
    c1 = {"id": 3, "payload": "c", "raw": "33"}
    cfg = {
        "must_change": ["queue_items"],
        "repeat": {
            "queue_items": {
                "mode": "append_once",
                "compare_fields": ["id", "payload"],
                "expected_cycle_deltas": {
                    0: [{"id": 2, "payload": "b"}],
                    1: [{"id": 3, "payload": "c"}],
                },
            }
        },
    }
    _parse_invariant_config({"reference_state_atomicity": cfg})
    ctrl = _control_dict_with_queue(
        baseline_items=[b0],
        cycle0_items=[b0, c0],
        cycle1_items=[b0, c0, c1],
    )
    check_reference_state_atomicity(
        _control_result(ctrl["semantic_state"]),
        invariant_config={"reference_state_atomicity": cfg},
        result_dict=ctrl,
    )
    # Faulted cut commits c0 with distinct raw="88", repeat appends c1 with distinct raw="99"
    c0_cut = {"id": 2, "payload": "b", "raw": "88"}
    c1_rep = {"id": 3, "payload": "c", "raw": "99"}
    before_state = {"queue_items": [b0], "untouched": 7}
    after_state = {"queue_items": [b0, c0, c1], "untouched": 7}
    cut_state = {"queue_items": [b0, c0_cut], "untouched": 7}
    rep_state = {"queue_items": [b0, c0_cut, c1_rep], "untouched": 7}
    check_reference_state_atomicity(
        _fault_result(rep_state),
        invariant_config={"reference_state_atomicity": cfg},
        result_dict={
            "fault_injected": True,
            "boot_outcome": "success",
            "final_boot_outcome": "success",
            "semantic_state": rep_state,
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": cut_state},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": rep_state},
            ],
            "update_sequence": {
                "phase_records": [
                    {"phase_name": "setup", "fault_injection": False, "semantic_state": before_state},
                ]
            },
        },
        control_state=after_state,
        control_cycle_count=2,
    )


def test_item127_and_148_combined_with_multi_repeat_prefix_preservation() -> None:
    """Combined 127+148 workflow: masked control + append_once ignore_fields + 2-cycle repeat."""
    b0 = {"id": 10, "flag_a": 0, "payload": "4:aaaa", "raw": "12:1111"}
    c0 = {"id": 20, "flag_a": 0, "payload": "4:bbbb", "raw": "12:2222"}
    c1 = {"id": 20, "flag_a": 0, "payload": "4:bbbb", "raw": "12:3333"}
    cfg = {
        "must_change": ["queue_items"],
        "repeat": {
            "queue_items": {
                "mode": "append_once",
                "delta_len": 1,
                "ignore_fields": ["raw"],
            }
        },
        "control": {
            "baseline": {
                "phase": "setup",
                "state": {"queue_items": [{"id": 10, "flag_a": 0, "payload": "4:aaaa"}]},
            },
            "cycle_states": [
                {
                    "cycle": 0,
                    "state": {
                        "queue_items": [
                            {"id": 10, "flag_a": 0, "payload": "4:aaaa"},
                            {"id": 20, "flag_a": 0, "payload": "4:bbbb"},
                        ]
                    },
                }
            ],
        },
    }
    _parse_invariant_config({"reference_state_atomicity": cfg})
    ctrl = _control_dict_with_queue(
        baseline_items=[b0],
        cycle0_items=[b0, c0],
        cycle1_items=[b0, c0, c1],
    )
    check_reference_state_atomicity(
        _control_result(ctrl["semantic_state"]),
        invariant_config={"reference_state_atomicity": cfg},
        result_dict=ctrl,
    )

    before_state = {"queue_items": [b0], "untouched": 7}
    after_state = {"queue_items": [b0, c0, c1], "untouched": 7}
    r1 = {"id": 20, "flag_a": 0, "payload": "4:bbbb", "raw": "12:4444"}
    r2 = {"id": 20, "flag_a": 0, "payload": "4:bbbb", "raw": "12:5555"}

    # Clean 2-cycle repeat passes
    rep1_ok = {"queue_items": [b0, r1], "untouched": 7}
    rep2_ok = {"queue_items": [b0, r1, r2], "untouched": 7}
    check_reference_state_atomicity(
        _fault_result(rep2_ok),
        invariant_config={"reference_state_atomicity": cfg},
        result_dict={
            "fault_injected": True,
            "boot_outcome": "success",
            "final_boot_outcome": "success",
            "semantic_state": rep2_ok,
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "success", "semantic_state": before_state},
                {"cycle": 1, "boot_outcome": "success", "semantic_state": rep1_ok},
                {"cycle": 2, "boot_outcome": "success", "semantic_state": rep2_ok},
            ],
            "update_sequence": {
                "phase_records": [
                    {"phase_name": "setup", "fault_injection": False, "semantic_state": before_state},
                ]
            },
        },
        control_state=after_state,
        control_cycle_count=2,
    )

    # Repeat cycle 2 mutating repeat cycle 1's already-persisted raw fails with rewritten violation
    rep2_mutated_r1 = {
        "queue_items": [b0, dict(r1, raw="12:9999"), r2],
        "untouched": 7,
    }
    with pytest.raises(InvariantViolation) as exc_info:
        check_reference_state_atomicity(
            _fault_result(rep2_mutated_r1),
            invariant_config={"reference_state_atomicity": cfg},
            result_dict={
                "fault_injected": True,
                "boot_outcome": "success",
                "final_boot_outcome": "success",
                "semantic_state": rep2_mutated_r1,
                "boot_cycles": [
                    {"cycle": 0, "boot_outcome": "success", "semantic_state": before_state},
                    {"cycle": 1, "boot_outcome": "success", "semantic_state": rep1_ok},
                    {"cycle": 2, "boot_outcome": "success", "semantic_state": rep2_mutated_r1},
                ],
                "update_sequence": {
                    "phase_records": [
                        {"phase_name": "setup", "fault_injection": False, "semantic_state": before_state},
                    ]
                },
            },
            control_state=after_state,
            control_cycle_count=2,
        )
    assert "queue_items" in exc_info.value.details.get("rewritten_paths", [])
