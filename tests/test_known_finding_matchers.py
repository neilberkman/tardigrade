# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import summarize_known_findings  # noqa: E402
from profile_loader import ProfileError, _parse_known_findings  # noqa: E402


def _failure(point_id: str, state: str) -> dict:
    return {"point_id": point_id, "state_identity": state}


def _chain_row(
    point_id: str,
    state: str,
    second_cut: int,
    *,
    entry_id: str | None = None,
) -> dict:
    row = {
        "point_id": point_id,
        "state_identity": state,
        "fault_at": 3,
        "operation_kind": "program",
        "finding_codes": ["RECORD_LOSS"],
        "fault_class": "unrecoverable",
        "effective_failed_checks": [{"name": "records_survive"}],
        "recovery_state_search": {
            "chain": {
                "cuts": [
                    {"operation": "write", "operation_index": 3},
                    {"operation": "erase", "operation_index": second_cut},
                ]
            }
        },
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "hard_fault"},
            {"cycle": 1, "boot_outcome": "success"},
        ],
    }
    if entry_id is not None:
        row["corpus_replay"] = {"entry_id": entry_id}
    return row


def test_parser_accepts_positional_disjoint_cut_ranges_and_stable_ids() -> None:
    parsed = _parse_known_findings(
        {
            "two_cut": {
                "exactly_finding_codes": ["RECORD_LOSS"],
                "none_finding_codes": ["HEADER_LOSS"],
                "fault_class": ["unrecoverable"],
                "cut_chain": {
                    "length": [1, 2],
                    "positions": {
                        0: {"program": [[2, 4], [8, 9]]},
                        1: {
                            "operation_kind": "erase",
                            "ranges": [7, [12, 14]],
                        },
                    },
                    "stable_chain_ids": ["chain-stable"],
                },
            }
        }
    )[0]

    assert parsed["exactly_finding_codes"] == ["RECORD_LOSS"]
    assert parsed["none_finding_codes"] == ["HEADER_LOSS"]
    assert parsed["fault_classes"] == ["unrecoverable"]
    assert parsed["cut_chain"] == {
        "lengths": [1, 2],
        "positions": {
            "0": {
                "operation_kind": "program",
                "ranges": [{"start": 2, "end": 4}, {"start": 8, "end": 9}],
            },
            "1": {
                "operation_kind": "erase",
                "ranges": [{"start": 7, "end": 7}, {"start": 12, "end": 14}],
            },
        },
        "stable_chain_ids": ["chain-stable"],
    }


@pytest.mark.parametrize(
    "matcher",
    [
        {"cut_chain": {"positions": {0: {"operation_kind": "read", "ranges": [1]}}}},
        {"cut_chain": {"length": 0}},
        {"cut_chain": {"positions": {-1: {"program": [1, 2]}}}},
        {"written_path_values": {"after_cut": [17]}},
        {
            "finding_codes": {"exact": ["A"]},
            "exactly_finding_codes": ["A"],
        },
    ],
)
def test_parser_rejects_ambiguous_or_invalid_precise_matchers(matcher: dict) -> None:
    with pytest.raises(ProfileError):
        _parse_known_findings({"invalid": matcher})


def test_parser_combines_positional_cut_ranges_with_chain_metadata() -> None:
    parsed = _parse_known_findings(
        {
            "combined": {
                "cut_index_ranges": {
                    0: {"program": [2, 4]},
                    1: {"erase": [[7, 8], [12, 14]]},
                },
                "chain_length": 2,
                "corpus_entry_ids": ["chain-stable"],
            }
        }
    )[0]

    assert parsed["cut_chain"]["lengths"] == [2]
    assert parsed["cut_chain"]["stable_chain_ids"] == ["chain-stable"]
    assert set(parsed["cut_chain"]["positions"]) == {"0", "1"}


def test_positional_cut_chain_distinguishes_same_first_cut_and_supports_stable_id() -> None:
    rows = [
        _chain_row("rs-a", "state-a", 7),
        _chain_row("rs-b", "state-b", 13, entry_id="chain-late"),
    ]
    classes = _parse_known_findings(
        {
            "early_second_cut": {
                "finding_codes": ["RECORD_LOSS"],
                "cut_chain": [
                    {"program": [2, 5]},
                    {"erase": [6, 8]},
                ],
            },
            "stable_late_chain": {
                "finding_codes": ["RECORD_LOSS"],
                "cut_chain": {"stable_chain_ids": ["chain-late"]},
            },
        }
    )

    summary = summarize_known_findings(
        rows,
        [_failure("rs-a", "state-a"), _failure("rs-b", "state-b")],
        classes,
    )

    assert summary["counts"] == {"early_second_cut": 1, "stable_late_chain": 1}
    assert summary["unclassified"] == 0


def test_accepted_short_chain_ignores_positions_it_does_not_have() -> None:
    one_cut = _chain_row("rs-one", "state-one", 7)
    one_cut["recovery_state_search"]["chain"]["cuts"] = one_cut[
        "recovery_state_search"
    ]["chain"]["cuts"][:1]
    two_cut = _chain_row("rs-two", "state-two", 7)
    classes = _parse_known_findings(
        {
            "one_or_two": {
                "finding_codes": ["RECORD_LOSS"],
                "cut_chain": {
                    "length": [1, 2],
                    "positions": [
                        {"program": [2, 5]},
                        {"erase": [6, 8]},
                    ],
                },
            }
        }
    )

    summary = summarize_known_findings(
        [one_cut, two_cut],
        [
            _failure("rs-one", "state-one"),
            _failure("rs-two", "state-two"),
        ],
        classes,
    )

    assert summary["counts"] == {"one_or_two": 2}
    assert summary["unclassified"] == 0


def test_invariant_details_supply_exact_path_and_stage_written_values() -> None:
    row = {
        "point_id": "rs-a",
        "state_identity": "state-a",
        "finding_codes": ["RECORD_LOSS"],
        "fault_class": "unrecoverable",
        "write_log": [{"value": 999}],
        "invariant_violations": [
            {
                "name": "records_survive",
                "details": {
                    "finding_code": "RECORD_LOSS",
                    "path_diffs": {
                        "after_cut": [
                            {"path": "head", "actual": 4, "expected": 4},
                            {"path": "record[0]", "actual": None, "expected": 17},
                            {"path": "record[1]", "actual": 5, "expected": 18},
                        ],
                        "after_repeat": [
                            {"path": "head", "actual": 4, "expected": 4},
                            {"path": "record[0]", "actual": 0, "expected": 17},
                        ],
                    },
                    "written_path_values": {
                        "after_cut": {"record[0]": 17},
                        "after_repeat": {"record[0]": 0},
                    },
                },
            }
        ],
    }
    classes = _parse_known_findings(
        {
            "lost_then_cleared": {
                "exactly_finding_codes": ["RECORD_LOSS"],
                "fault_class": "unrecoverable",
                "paths_after_cut": {
                    "unchanged": {"head": 4},
                    "lost": {"record[0]": None},
                    "changed": {"record[1]": 5},
                },
                "paths_after_repeat": {
                    "unchanged": {"head": 4},
                    "changed": {"record[0]": 0},
                },
                "written_path_values": {
                    "after_cut": {"record[0]": 17},
                    "after_repeat": {"record[0]": 0},
                },
            }
        }
    )

    summary = summarize_known_findings(
        [row], [_failure("rs-a", "state-a")], classes
    )

    assert summary["counts"] == {"lost_then_cleared": 1}
    assert summary["unclassified"] == 0


def test_exact_codes_none_codes_and_fault_class_are_all_enforced() -> None:
    row = {
        "point_id": "rs-a",
        "state_identity": "state-a",
        "finding_codes": ["RECORD_LOSS", "HEADER_LOSS"],
        "fault_class": "recoverable",
    }
    classes = _parse_known_findings(
        {
            "exact": {
                "exactly_finding_codes": ["RECORD_LOSS"],
                "fault_class": "recoverable",
            },
            "forbidden": {
                "finding_codes": ["RECORD_LOSS"],
                "none_finding_codes": ["HEADER_LOSS"],
            },
            "wrong_fault_class": {
                "finding_codes": ["RECORD_LOSS"],
                "fault_class": "unrecoverable",
            },
        }
    )

    summary = summarize_known_findings(
        [row], [_failure("rs-a", "state-a")], classes
    )

    assert summary["counts"] == {
        "exact": 0,
        "forbidden": 0,
        "wrong_fault_class": 0,
    }
    assert summary["unclassified_states"][0]["reason"] == "no_matching_class"


def test_every_row_for_state_must_agree_on_cut_chain_and_outcomes() -> None:
    matching = _chain_row("rs-a", "same-state", 7)
    conflicting_cut = _chain_row("rs-b", "same-state", 20)
    conflicting_outcome = _chain_row("rs-c", "same-state", 7)
    conflicting_outcome["boot_cycles"][-1]["boot_outcome"] = "hard_fault"
    classes = _parse_known_findings(
        {
            "expected": {
                "finding_codes": ["RECORD_LOSS"],
                "cut_chain": [
                    {"program": [2, 5]},
                    {"erase": [6, 8]},
                ],
                "boot_outcomes": ["hard_fault", "success"],
            }
        }
    )

    for rows in ([matching, conflicting_cut], [matching, conflicting_outcome]):
        summary = summarize_known_findings(
            rows,
            [_failure(row["point_id"], "same-state") for row in rows],
            classes,
        )
        assert summary["counts"] == {"expected": 0}
        assert summary["unclassified_states"][0]["reason"] == "no_matching_class"
