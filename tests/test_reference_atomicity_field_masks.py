"""Tests for Item 127: field-masked / partial-mapping & predicate control matching."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from invariants import InvariantViolation, check_reference_state_atomicity
from profile_loader import ProfileError, _parse_invariant_config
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
        )
    assert "queue_items" in exc_info.value.details.get("rewritten_paths", [])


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
