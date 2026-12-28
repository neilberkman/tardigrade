# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import (  # noqa: E402
    apply_unclassified_finding_policy,
    compute_verdict,
    summarize_known_findings,
    summarize_runtime_sweep,
)
from boot_cycle_analysis import analyze_boot_cycles  # noqa: E402
from chain_keys import digest, entry_id  # noqa: E402
from finding_validator import (  # noqa: E402
    _apply_validation,
    _validate_instruction_skip,
)
from profile_loader import (  # noqa: E402
    ProfileError,
    _known_finding_string_list,
    _parse_known_findings,
    load_profile,
)
from result_checks import annotate_result_checks  # noqa: E402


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
        {"cut_chain": {"positions": {0: {"address": 1.5}}}},
        {"cut_chain": {"positions": {0: {"target": {"address": 1.5}}}}},
        {"cut_chain": {"positions": {0: {
            "target": {"range": "storage", "offset": "1"},
        }}}},
        {"cut_chain": {"positions": {0: {"ranges": [1]}}}},
        {"cut_chain": {"positions": {0: {"any_of": []}}}},
        {"cut_chain": {"positions": {0: {"call_chains": []}}}},
        {"cut_chain": {"positions": {0: {
            "call_chain": ["a"], "call_chains": [["a"]],
        }}}},
        {"cut_chain": {"positions": {0: {
            "target_range": {"start": 1, "end": 2},
            "target_ranges": [{"start": 1, "end": 2}],
        }}}},
        {"cut_chain": {"positions": {0: {"occurrence": 0}}}},
        {"cut_chain": {"positions": {0: {"occurrence": "1"}}}},
        {"cut_chain": {"positions": {0: {"occurrence": True}}}},
        {"cut_chain": {"positions": {0: {
            "occurrence": 1, "occurrence_range": {"min": 1},
        }}}},
        {"cut_chain": {"positions": {0: {
            "occurrence_range": {"min": 2, "max": 1},
        }}}},
        {"cut_chain": {"positions": {0: {
            "target_range": {"range": "storage", "min_offset": "0", "max_offset": 1},
        }}}},
        {"cut_chain": {"positions": {0: {
            "target_range": {"range": "storage", "min_offset": 2, "max_offset": 1},
        }}}},
        {"cut_chain": {"positions": {0: {
            "target_range": {"start": "0x2000", "end": 0x2100},
        }}}},
        {"cut_chain": {"positions": {0: {
            "target_range": {"start": True, "end": 0x2100},
        }}}},
        {"cut_chain": {"positions": {0: {
            "target_range": {
                "range": "storage", "start_offset": 0, "end_offset": 1,
                "start": 0, "end": 1,
            },
        }}}},
        {"cut_chain": {"positions": {0: {
            "operation_kind": "program",
            "any_of": [{"operation_kind": "erase", "ranges": [1]}],
        }}}},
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


@pytest.mark.parametrize(
    ("key", "alias", "canonical"),
    [
        ("exact", "failed_memory_checks_exact", "exactly_failed_memory_checks"),
        ("exactly", "exact_failed_memory_checks", "exactly_failed_memory_checks"),
        ("none", "excluded_failed_memory_checks", "none_failed_memory_checks"),
    ],
)
def test_failed_memory_matchers_normalize_once_and_reject_duplicate_forms(
    key, alias, canonical,
):
    labels = [" header ", "header"]
    structured = {"failed_memory_checks": {"any": "counter", key: labels}}
    flat = {"failed_memory_checks": "counter", alias: labels}
    with pytest.raises(ProfileError) as exc:
        _parse_known_findings({"record_loss": {**structured, alias: labels}})
    assert str(exc.value) == f"known_findings[0]: duplicate {canonical} matcher"

    # Observe the real normalizer without replacing it or the parser.
    calls = []

    def observe(frame, event, arg):
        if event == "call" and frame.f_code is _known_finding_string_list.__code__:
            calls.append(frame.f_locals["context"])

    previous = sys.getprofile()
    try:
        sys.setprofile(observe)
        parsed = _parse_known_findings({"structured": structured, "flat": flat})
    finally:
        sys.setprofile(previous)

    for index, finding in enumerate(parsed):
        assert finding["failed_memory_checks"] == ["counter"]
        assert finding[canonical] == ["header"]
        for field in ("failed_memory_checks", canonical):
            assert calls.count(f"known_findings[{index}].{field}") == 1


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


def test_parser_accepts_only_recorded_replay_positions_with_positions() -> None:
    parsed = _parse_known_findings({
        "recorded": {"cut_chain": {
            "positions": [{"program": [1, 2]}],
            "replay_positions": "recorded",
        }}
    })[0]
    assert parsed["cut_chain"]["replay_positions"] == "recorded"

    for cut_chain in (
        {"positions": [{"program": [1, 2]}], "replay_positions": "current"},
        {"length": 1, "replay_positions": "recorded"},
    ):
        with pytest.raises(ProfileError):
            _parse_known_findings({"invalid": {"cut_chain": cut_chain}})


def test_any_of_inherits_mapping_form_operation_without_cross_kind_fallback() -> None:
    parsed = _parse_known_findings({
        "mapped": {
            "cut_chain": {"positions": {0: {
                "ranges": {"program": [0, 9]},
                "any_of": [{"ranges": [1, 2], "function": "flash_write"}],
            }}},
        }
    })[0]["cut_chain"]["positions"]["0"]
    assert parsed["operation_kind"] == "program"
    assert parsed["any_of"][0]["ranges"] == [{"start": 1, "end": 2}]
    assert "operation_kind" not in parsed["any_of"][0]

    for matcher in (
        {
            "ranges": {"program": [0, 9]},
            "any_of": [{"erase": [1, 2]}],
        },
        {"ranges": {"program": [0, 9], "erase": [0, 1]}},
    ):
        with pytest.raises(ProfileError):
            _parse_known_findings({
                "invalid": {"cut_chain": {"positions": {0: matcher}}}
            })


def test_parser_and_matcher_require_exact_observed_cut_call_chain_evidence() -> None:
    classes = _parse_known_findings(
        {
            "header_init_followup": {
                "exactly_finding_codes": ["RECORD_LOSS"],
                "cut_chain": {
                    "length": 2,
                    "positions": {
                        1: {
                            "program": [1, 1],
                            "function": "flash_write",
                            "call_chain_contains": [
                                "fcb_sector_hdr_init",
                                "fcb_append_to_scratch",
                            ],
                        }
                    },
                },
            }
        }
    )
    position = classes[0]["cut_chain"]["positions"]["1"]
    assert position["function"] == "flash_write"
    assert position["call_chain_contains"] == [
        "fcb_append_to_scratch",
        "fcb_sector_hdr_init",
    ]

    def row(point: str, state: str, key) -> dict:
        value = _chain_row(point, state, 1)
        value["recovery_state_search"]["chain"]["cuts"][0]["corpus_key"] = {
            "kind": "write",
            "function": "flash_write",
            "call_chain": ["fcb_append"],
            "target": {"address": 4096},
            "occurrence": 1,
            "index_hint": 3,
        }
        value["recovery_state_search"]["chain"]["cuts"][1].update(
            operation="write",
            corpus_key=key,
        )
        return value

    exact_key = {
        "kind": "write",
        "function": "flash_write",
        "call_chain": [
            "spi_nor_write",
            "fcb_sector_hdr_init",
            "fcb_append_to_scratch",
        ],
        "target": {"address": 8192},
        "occurrence": 1,
        "index_hint": 1,
    }
    rows = [
        row("exact", "state-exact", exact_key),
        row("missing", "state-missing", None),
        row(
            "wrong-function",
            "state-wrong-function",
            {**exact_key, "function": "other_write"},
        ),
        row(
            "wrong-chain",
            "state-wrong-chain",
            {**exact_key, "call_chain": ["fcb_append"]},
        ),
        row(
            "malformed",
            "state-malformed",
            {**exact_key, "call_chain": ["fcb_sector_hdr_init", 3]},
        ),
    ]
    summary = summarize_known_findings(
        rows,
        [_failure(item["point_id"], item["state_identity"]) for item in rows],
        classes,
    )
    assert summary["counts"] == {"header_init_followup": 1}
    assert summary["unclassified"] == 4


def test_position_matcher_accepts_key_identity_and_site_without_ordinals() -> None:
    key = {
        "kind": "write",
        "function": "flash_write",
        "call_chain": ["journal_append", "save_record"],
        "target": {"range": "journal", "offset": 16},
        "occurrence": 2,
        "index_hint": 7,
    }
    cut_id = entry_id([key])
    classes = _parse_known_findings({
        "journal_write": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {"positions": {0: {
                "keys": [cut_id],
                "function": "flash_write",
                "call_chain": ["journal_append", "save_record"],
                "call_chain_contains": ["save_record"],
                "target": {"range": "journal", "offset": 16},
            }}},
        }
    })
    assert classes[0]["cut_chain"]["positions"]["0"] == {
        "cut_ids": [cut_id],
        "function": "flash_write",
        "call_chain": ["journal_append", "save_record"],
        "call_chain_contains": ["save_record"],
        "target": {"range": "journal", "offset": 16},
    }

    def keyed_row(point: str, state: str, observed_key) -> dict:
        row = _chain_row(point, state, 7)
        row["recovery_state_search"]["chain"]["cuts"] = [{
            "operation": "write",
            "operation_index": 7,
            "address": 0x2010,
            **({"corpus_key": observed_key} if observed_key is not None else {}),
        }]
        return row

    rows = [
        keyed_row("shifted", "state-shifted", key),
        keyed_row(
            "wrong-site", "state-wrong-site",
            {**key, "function": "unrelated_write"},
        ),
        keyed_row("unkeyed", "state-unkeyed", None),
    ]
    summary = summarize_known_findings(
        rows,
        [_failure(row["point_id"], row["state_identity"]) for row in rows],
        classes,
        named_ranges={"journal": 0x2000},
    )
    assert summary["counts"] == {"journal_write": 1}
    assert summary["unclassified"] == 2


def test_position_any_of_binds_each_ordinal_band_to_its_own_site() -> None:
    first_key = {
        "kind": "write", "function": "flash_write", "call_chain": ["seed"],
        "target": {"range": "storage", "offset": 16},
        "occurrence": 1, "index_hint": 3,
    }
    first_id = entry_id([first_key])
    classes = _parse_known_findings({
        "multi_band": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "length": 2,
                "positions": {
                    0: {"operation_kind": "program", "cut_ids": [first_id]},
                    1: {
                        "operation_kind": "program",
                        "function": "flash_write",
                        "any_of": [
                            {
                                "ranges": [[0, 9]],
                                "call_chains": [
                                    ["write_page", "delete_entry"],
                                    ["write_page", "delete_index"],
                                ],
                                "target_range": {
                                    "range": "storage", "min_offset": 512,
                                    "max_offset": 1024,
                                },
                                "occurrence": 1,
                            },
                            {
                                "ranges": [[11, 25]],
                                "call_chains": [["rebuild_store"]],
                                "target_range": {"start": 0x2000, "end": 0x2200},
                                "occurrence_range": {"min": 1, "max": 1},
                            },
                            {
                                "ranges": [[41, 80]],
                                "call_chains": [["rebuild_store"]],
                                "any_of": [{
                                    "target_ranges": [{
                                        "range": "storage", "start_offset": 0,
                                        "end_offset": 64,
                                    }, {"start": 0x2080, "end": 0x2100}],
                                    "occurrence_range": {"min": 4},
                                }],
                            },
                        ],
                    },
                },
            },
        }
    })
    second = classes[0]["cut_chain"]["positions"]["1"]
    assert second["operation_kind"] == "program"
    assert "operation_kind" not in second["any_of"][0]
    assert second["any_of"][0]["target_ranges"] == [{
        "range": "storage", "start_offset": 512, "end_offset": 1024,
    }]
    assert second["any_of"][2]["any_of"][0]["occurrence_range"] == {
        "min": 4, "max": None,
    }

    def row(point: str, state: str, index: int, chain, target, occurrence) -> dict:
        value = _chain_row(point, state, index)
        second_key = {
            "kind": "write", "function": "flash_write", "call_chain": chain,
            "target": target, "occurrence": occurrence, "index_hint": index,
        }
        target_address = (
            int(target["address"], 0)
            if "address" in target and isinstance(target["address"], str)
            else target["address"] if "address" in target
            else 0x2000 + target["offset"]
        )
        value["recovery_state_search"]["chain"]["cuts"] = [
            {
                "operation": "write", "operation_index": 3,
                "address": 0x2010, "corpus_key": first_key,
            },
            {
                "operation": "write", "operation_index": index,
                "address": target_address, "corpus_key": second_key,
            },
        ]
        return value

    rows = [
        row("a", "state-a", 5, ["write_page", "delete_entry"], {"range": "storage", "offset": 600}, 1),
        row("b", "state-b", 7, ["write_page", "delete_index"], {"address": "0x2200"}, 1),
        row("c", "state-c", 12, ["rebuild_store"], {"range": "storage", "offset": 256}, 1),
        row("d", "state-d", 50, ["rebuild_store"], {"address": 0x2080}, 4),
        # These mix evidence from separate branches or violate one branch's bound.
        row("cross-band", "state-cross", 5, ["rebuild_store"], {"range": "storage", "offset": 100}, 1),
        row("bad-occurrence", "state-occ", 50, ["rebuild_store"], {"range": "storage", "offset": 100}, 3),
        row("bad-target", "state-target", 12, ["rebuild_store"], {"range": "storage", "offset": 800}, 1),
        row("wrong-chain", "state-chain", 5, ["unrelated"], {"range": "storage", "offset": 600}, 1),
        row("reversed-chain", "state-reversed", 5, ["delete_entry", "write_page"], {"range": "storage", "offset": 600}, 1),
    ]
    unkeyed = row(
        "unkeyed", "state-unkeyed", 5, ["write_page", "delete_entry"],
        {"range": "storage", "offset": 600}, 1,
    )
    unkeyed["recovery_state_search"]["chain"]["cuts"][1].pop("corpus_key")
    rows.append(unkeyed)
    summary = summarize_known_findings(
        rows,
        [_failure(item["point_id"], item["state_identity"]) for item in rows],
        classes,
        named_ranges={"storage": 0x2000},
    )
    assert summary["counts"] == {"multi_band": 4}
    assert summary["unclassified"] == 6


@pytest.mark.parametrize(
    "key_update",
    [
        {"remove": "call_chain"},
        {"index_hint": 8},
        {"target": {"range": "journal"}},
        {"target": {"address": 1.5}},
        {"unexpected": True},
    ],
)
def test_observed_chain_keys_fail_closed_on_schema_or_index_errors(
    key_update: dict,
) -> None:
    key = {
        "kind": "write", "function": "flash_write",
        "call_chain": ["journal_append"], "target": {"address": 0x2010},
        "occurrence": 1, "index_hint": 7,
    }
    if "remove" in key_update:
        key.pop(key_update["remove"])
    else:
        key.update(key_update)
    row = _chain_row("malformed", "state-malformed", 7)
    row["recovery_state_search"]["chain"]["cuts"] = [{
        "operation": "write", "operation_index": 7, "corpus_key": key,
    }]
    classes = _parse_known_findings({
        "ordinal": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {"positions": [{"program": [7, 7]}]},
        }
    })
    summary = summarize_known_findings(
        [row], [_failure("malformed", "state-malformed")], classes
    )
    assert summary["counts"] == {"ordinal": 0}
    assert summary["unclassified"] == 1


def test_replay_finality_and_ids_are_validated_against_observed_chain() -> None:
    key = {
        "kind": "write", "function": "flash_write",
        "call_chain": ["journal_append"], "target": {"address": 0x2010},
        "occurrence": 1, "index_hint": 7,
    }
    chain_id = entry_id([key])
    base = _chain_row("replay", "state-replay", 7)
    base["recovery_state_search"]["chain"]["cuts"] = [{
        "operation": "write", "operation_index": 7, "address": 0x2010,
        "corpus_key": key,
    }]
    resolution = [{"status": "exact", "observed_key": key}]
    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {"stable_chain_ids": [chain_id]},
        }
    })

    def replay_row(point: str, replay, *, step: bool = True) -> dict:
        row = copy.deepcopy(base)
        row["point_id"] = point
        row["state_identity"] = "state-" + point
        if step:
            row["corpus_replay_step"] = True
        row["corpus_replay"] = replay
        return row

    rows = [
        replay_row("final", {
            "entry_id": chain_id, "prefix_entry_id": chain_id, "final": True,
            "resolutions": resolution,
        }),
        replay_row("seed-final", {
            "entry_id": "seed-0123456789abcdef01234567",
            "prefix_entry_id": chain_id,
            "final": True,
            "resolutions": resolution,
        }),
        replay_row("prefix", {
            "entry_id": "chain-full-parent", "prefix_entry_id": chain_id,
            "final": False, "resolutions": resolution,
        }),
        replay_row("non-mapping", "invalid"),
        replay_row("non-boolean-final", {
            "entry_id": chain_id, "final": "false", "resolutions": resolution,
        }),
        replay_row("wrong-final-id", {
            "entry_id": "chain-wrong", "prefix_entry_id": chain_id,
            "final": True, "resolutions": resolution,
        }),
        replay_row("false-full-length", {
            "entry_id": chain_id, "prefix_entry_id": chain_id,
            "final": False, "resolutions": resolution,
        }),
        replay_row("false-without-step", {
            "entry_id": "chain-parent", "prefix_entry_id": chain_id,
            "final": False, "resolutions": resolution,
        }, step=False),
        replay_row("missing-entry", {
            "prefix_entry_id": chain_id, "final": True, "resolutions": resolution,
        }),
        replay_row("empty-entry", {
            "entry_id": "", "final": True, "resolutions": resolution,
        }),
        replay_row("non-string-entry", {
            "entry_id": 7, "final": True, "resolutions": resolution,
        }),
        replay_row("arbitrary-entry", {
            "entry_id": "bogus", "final": True, "resolutions": resolution,
        }),
        replay_row("empty-chain-suffix", {
            "entry_id": "chain-", "final": True, "resolutions": resolution,
        }),
        replay_row("empty-seed-suffix", {
            "entry_id": "seed-", "final": True, "resolutions": resolution,
        }),
        replay_row("bad-prefix-source", {
            "entry_id": "bogus", "prefix_entry_id": chain_id,
            "final": False, "resolutions": resolution,
        }),
    ]
    summary = summarize_known_findings(
        rows,
        [_failure(row["point_id"], row["state_identity"]) for row in rows],
        classes,
    )
    assert summary["counts"] == {"known": 3}
    assert summary["unclassified"] == 12


def test_positional_cut_chain_distinguishes_same_first_cut_and_supports_stable_id() -> None:
    late_keys = [
        {
            "kind": "write", "function": "copy", "call_chain": ["boot"],
            "target": {"address": 0x1003}, "occurrence": 1, "index_hint": 3,
        },
        {
            "kind": "erase", "function": "cleanup", "call_chain": ["boot"],
            "target": {"address": 0x2000}, "occurrence": 1, "index_hint": 13,
        },
    ]
    late_id = entry_id(late_keys)
    rows = [
        _chain_row("rs-a", "state-a", 7),
        _chain_row("rs-b", "state-b", 13, entry_id=late_id),
    ]
    rows[1]["recovery_state_search"]["chain"]["cuts"][0].update(
        corpus_key=late_keys[0], address="0x1003"
    )
    rows[1]["recovery_state_search"]["chain"]["cuts"][1].update(
        corpus_key=late_keys[1], address="0x2000"
    )
    rows[1]["corpus_replay"]["resolutions"] = [
        {"status": "exact", "observed_key": key} for key in late_keys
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
                "cut_chain": {"stable_chain_ids": [late_id]},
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


def test_observed_chain_identity_rejects_approximate_replays_and_prefixes() -> None:
    keys = [
        {
            "kind": "write", "function": "copy", "call_chain": ["boot"],
            "target": {"address": 0x1010}, "occurrence": 1, "index_hint": 3,
        },
        {
            "kind": "erase", "function": "cleanup", "call_chain": ["boot"],
            "target": {"address": 0x2000}, "occurrence": 1, "index_hint": 13,
        },
    ]
    chain_id = entry_id(keys)

    def observed_row(point: str, state: str, *, approximate=False, prefix=False):
        row = _chain_row(point, state, 13, entry_id=chain_id)
        observed = [dict(key, index_hint=key["index_hint"] + 30) for key in keys]
        cuts = row["recovery_state_search"]["chain"]["cuts"]
        for cut, key in zip(cuts, observed):
            cut["operation_index"] = key["index_hint"]
            cut["corpus_key"] = key
            cut["address"] = hex(key["target"]["address"])
        row["corpus_replay"]["resolutions"] = [
            {
                "status": "approximate" if approximate and index == 0 else "exact",
                "observed_key": key,
            }
            for index, key in enumerate(observed)
        ]
        if prefix:
            row["recovery_state_search"]["chain"]["cuts"] = cuts[:1]
            row.pop("corpus_replay")
        return row

    exact = observed_row("exact", "state-exact")
    approximate = observed_row("approx", "state-approx", approximate=True)
    prefix = observed_row("prefix", "state-prefix", prefix=True)
    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "length": 2,
                "stable_chain_ids": [chain_id],
                "positions": [
                    {"program": [2, 5]},
                    {"erase": [12, 14]},
                ],
            },
        }
    })

    summary = summarize_known_findings(
        [exact, approximate, prefix],
        [
            _failure("exact", "state-exact"),
            _failure("approx", "state-approx"),
            _failure("prefix", "state-prefix"),
        ],
        classes,
    )

    assert summary["counts"] == {"known": 1}
    assert summary["unclassified"] == 2


def test_explored_keyed_chain_can_fall_back_to_declared_positions() -> None:
    keys = [{
        "kind": "write",
        "function": "copy",
        "call_chain": ["boot"],
        "target": {"address": 0x1010},
        "occurrence": 1,
        "index_hint": 3,
    }]
    row = _chain_row("explored", "state-explored", 7)
    row["recovery_state_search"]["chain"]["cuts"] = [{
        "operation": "write",
        "operation_index": 3,
        "address": "0x1010",
        "corpus_key": keys[0],
    }]
    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "stable_chain_ids": ["chain-not-this-exploration"],
                "positions": [{"program": [2, 5]}],
            },
        }
    })

    summary = summarize_known_findings(
        [row], [_failure("explored", "state-explored")], classes
    )

    assert summary["counts"] == {"known": 1}
    assert summary["unclassified"] == 0


def test_intermediate_replay_row_cannot_use_exploration_positional_fallback() -> None:
    key = {
        "kind": "write",
        "function": "copy",
        "call_chain": ["boot"],
        "target": {"address": 0x1010},
        "occurrence": 1,
        "index_hint": 3,
    }
    row = _chain_row("prefix", "state-prefix", 7)
    row["recovery_state_search"]["chain"]["cuts"] = [{
        "operation": "write",
        "operation_index": 3,
        "address": "0x1010",
        "corpus_key": key,
    }]
    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "stable_chain_ids": ["chain-not-this-prefix"],
                "positions": [{"program": [2, 5]}],
            },
        }
    })

    exploration = summarize_known_findings(
        [row], [_failure("prefix", "state-prefix")], classes
    )
    replay = dict(row, corpus_replay_step=True)
    replay_summary = summarize_known_findings(
        [replay], [_failure("prefix", "state-prefix")], classes
    )

    assert exploration["counts"] == {"known": 1}
    assert exploration["unclassified"] == 0
    assert replay_summary["counts"] == {"known": 0}
    assert replay_summary["unclassified"] == 1

    configured_id = entry_id([key])
    approximate_key = dict(key, call_chain=["different_caller"])
    approximate = dict(row, corpus_replay_step=True)
    approximate["recovery_state_search"] = {
        "chain": {"cuts": [dict(
            row["recovery_state_search"]["chain"]["cuts"][0],
            corpus_key=approximate_key,
        )]}
    }
    approximate["corpus_replay"] = {
        "entry_id": "chain-full-source",
        "prefix_entry_id": configured_id,
        "resolutions": [{
            "status": "approximate",
            "observed_key": approximate_key,
        }],
    }
    configured_classes = _parse_known_findings({
        "configured": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "stable_chain_ids": [configured_id],
                "positions": [{"program": [2, 5]}],
            },
        }
    })

    approximate_summary = summarize_known_findings(
        [approximate], [_failure("prefix", "state-prefix")], configured_classes
    )

    assert approximate_summary["counts"] == {"configured": 0}
    assert approximate_summary["unclassified"] == 1


def test_unkeyed_replay_step_cannot_use_stable_id_positional_fallback() -> None:
    row = _chain_row("unkeyed", "state-unkeyed", 7)
    row["recovery_state_search"]["chain"]["cuts"] = [{
        "operation": "write",
        "operation_index": 3,
    }]
    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "stable_chain_ids": ["chain-configured"],
                "positions": [{"program": [2, 5]}],
            },
        }
    })

    exploration = summarize_known_findings(
        [row], [_failure("unkeyed", "state-unkeyed")], classes
    )
    replay = summarize_known_findings(
        [dict(row, corpus_replay_step=True)],
        [_failure("unkeyed", "state-unkeyed")],
        classes,
    )

    assert exploration["counts"] == {"known": 1}
    assert exploration["unclassified"] == 0
    assert replay["counts"] == {"known": 0}
    assert replay["unclassified"] == 1


@pytest.mark.parametrize(
    ("target", "cut_address", "fault_address", "named_ranges"),
    [
        ({"range": "exec", "offset": 0x10}, "0x1011", "0x1010", {"exec": 0x1000}),
        ({"range": "exec", "offset": 0x10}, "0x1010", "0x1011", {"exec": 0x1000}),
        ({"address": 0x1010}, None, "0x1011", None),
    ],
)
def test_observed_chain_identity_validates_cut_and_final_row_addresses(
    target, cut_address, fault_address, named_ranges
) -> None:
    key = {
        "kind": "write",
        "function": "copy",
        "call_chain": ["boot"],
        "target": target,
        "occurrence": 1,
        "index_hint": 3,
    }
    chain_id = entry_id([key])
    cut = {
        "operation": "write",
        "operation_index": 3,
        "corpus_key": key,
    }
    if cut_address is not None:
        cut["address"] = cut_address
    row = _chain_row("bad-address", "state-bad-address", 7, entry_id=chain_id)
    row["fault_address"] = fault_address
    row["recovery_state_search"]["chain"]["cuts"] = [cut]
    row["corpus_replay"]["resolutions"] = [
        {"status": "exact", "observed_key": key}
    ]
    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {"stable_chain_ids": [chain_id]},
        }
    })

    summary = summarize_known_findings(
        [row],
        [_failure("bad-address", "state-bad-address")],
        classes,
        named_ranges=named_ranges,
    )

    assert summary["counts"] == {"known": 0}
    assert summary["unclassified"] == 1


def test_replay_identity_requires_resolution_records_even_with_cut_keys() -> None:
    key = {
        "kind": "write",
        "function": "copy",
        "call_chain": ["boot"],
        "target": {"address": 0x1010},
        "occurrence": 1,
        "index_hint": 3,
    }
    chain_id = entry_id([key])
    row = _chain_row("missing-resolution", "state-missing", 7, entry_id=chain_id)
    row["recovery_state_search"]["chain"]["cuts"] = [{
        "operation": "write",
        "operation_index": 3,
        "address": "0x1010",
        "corpus_key": key,
    }]
    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {"stable_chain_ids": [chain_id]},
        }
    })

    summary = summarize_known_findings(
        [row], [_failure("missing-resolution", "state-missing")], classes
    )

    assert summary["counts"] == {"known": 0}
    assert summary["unclassified"] == 1


def test_recorded_replay_positions_survive_live_ordinal_drift_and_match_prefixes() -> None:
    recorded = [
        {
            "kind": "write", "function": "append_record",
            "call_chain": ["journal"],
            "target": {"range": "store", "offset": 256},
            "occurrence": 1, "index_hint": 3,
        },
        {
            "kind": "write", "function": "flash_write",
            "call_chain": ["write_page", "rebuild_store"],
            "target": {"range": "store", "offset": 64},
            "occurrence": 1, "index_hint": 15,
        },
    ]
    full_id = entry_id(recorded)
    first_id = entry_id(recorded[:1])

    def make_row(point: str, live_indices, *, prefix=False, replay=True) -> dict:
        live = [
            dict(key, index_hint=index)
            for key, index in zip(recorded, live_indices)
        ]
        selected = live[:1] if prefix else live
        row = _chain_row(point, "state-" + point, selected[-1]["index_hint"])
        row["recovery_state_search"]["chain"]["cuts"] = [
            {
                "operation": "write",
                "operation_index": key["index_hint"],
                "corpus_key": key,
                "address": hex(0x1000 + key["target"]["offset"]),
            }
            for key in selected
        ]
        if replay:
            row["corpus_replay_step"] = True
            row["corpus_replay"] = {
                "entry_id": full_id,
                "prefix_entry_id": first_id if prefix else full_id,
                "final": not prefix,
                "resolutions": [
                    {"status": "exact", "observed_key": key}
                    for key in selected
                ],
                "recorded_keys": copy.deepcopy(
                    recorded[:1] if prefix else recorded
                ),
            }
        return row

    classes = _parse_known_findings({
        "rebuild_lost": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "length": [1, 2],
                "positions": {
                    0: {"program": [3], "cut_ids": [first_id]},
                    1: {
                        "operation_kind": "program",
                        "function": "flash_write",
                        "any_of": [{
                            "ranges": [[10, 20]],
                            "call_chains": [["write_page", "rebuild_store"]],
                            "target_range": {
                                "range": "store", "min_offset": 0,
                                "max_offset": 128,
                            },
                        }],
                    },
                },
                "replay_positions": "recorded",
            },
        }
    })
    rows = [
        make_row("explored", [3, 15], replay=False),
        make_row("replay-original", [3, 15]),
        make_row("replay-drifted", [9, 40]),
        make_row("replay-prefix", [9], prefix=True),
    ]
    summary = summarize_known_findings(
        rows,
        [_failure(row["point_id"], row["state_identity"]) for row in rows],
        classes,
        named_ranges={"store": 0x1000},
    )
    assert summary["counts"] == {"rebuild_lost": 4}
    assert summary["unclassified"] == 0

    without_opt_in = copy.deepcopy(classes)
    without_opt_in[0]["cut_chain"].pop("replay_positions")
    current = summarize_known_findings(
        [rows[2]], [_failure("replay-drifted", "state-replay-drifted")],
        without_opt_in, named_ranges={"store": 0x1000},
    )
    assert current["counts"] == {"rebuild_lost": 0}
    assert current["unclassified"] == 1


def test_recorded_replay_positions_reject_bad_recorded_or_current_evidence() -> None:
    recorded = [
        {
            "kind": "write", "function": function, "call_chain": [function],
            "target": {"address": 0x1000 + offset},
            "occurrence": 1, "index_hint": index,
        }
        for function, offset, index in (
            ("first", 0, 3), ("second", 4, 15)
        )
    ]
    chain_id = entry_id(recorded)
    live = [dict(key, index_hint=index) for key, index in zip(recorded, (9, 40))]

    def replay_row(point: str) -> dict:
        row = _chain_row(point, "state-" + point, 40)
        row["recovery_state_search"]["chain"]["cuts"] = [
            {
                "operation": "write", "operation_index": key["index_hint"],
                "corpus_key": key, "address": key["target"]["address"],
            }
            for key in live
        ]
        row["corpus_replay_step"] = True
        row["corpus_replay"] = {
            "entry_id": chain_id, "prefix_entry_id": chain_id, "final": True,
            "resolutions": [
                {"status": "exact", "observed_key": key} for key in live
            ],
            "recorded_keys": copy.deepcopy(recorded),
        }
        return row

    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "positions": {
                    0: {"program": [3], "cut_ids": [entry_id(recorded[:1])]},
                    1: {"program": [[10, 20]], "function": "second"},
                },
                "replay_positions": "recorded",
            },
        }
    })
    invalid_rows = []
    wrong_ordinal = replay_row("wrong-recorded-ordinal")
    wrong_ordinal["corpus_replay"]["recorded_keys"][1]["index_hint"] = 5
    invalid_rows.append(wrong_ordinal)
    wrong_first = replay_row("wrong-first-key")
    wrong_first["corpus_replay"]["recorded_keys"][0]["function"] = "other"
    invalid_rows.append(wrong_first)
    unlisted_first = replay_row("unlisted-first-key")
    alternate_recorded = copy.deepcopy(recorded)
    alternate_recorded[0]["function"] = "other"
    alternate_live = copy.deepcopy(live)
    alternate_live[0]["function"] = "other"
    alternate_id = entry_id(alternate_recorded)
    unlisted_first["recovery_state_search"]["chain"]["cuts"][0][
        "corpus_key"
    ] = alternate_live[0]
    unlisted_first["corpus_replay"].update(
        entry_id=alternate_id,
        prefix_entry_id=alternate_id,
        recorded_keys=alternate_recorded,
        resolutions=[
            {"status": "exact", "observed_key": key} for key in alternate_live
        ],
    )
    invalid_rows.append(unlisted_first)
    approximate = replay_row("approximate")
    approximate["corpus_replay"]["resolutions"][0]["status"] = "approximate"
    invalid_rows.append(approximate)
    missing = replay_row("missing-resolutions")
    missing["corpus_replay"].pop("resolutions")
    invalid_rows.append(missing)
    wrong_id = replay_row("wrong-id")
    wrong_id["corpus_replay"]["entry_id"] = "chain-wrong"
    invalid_rows.append(wrong_id)

    summary = summarize_known_findings(
        invalid_rows,
        [_failure(row["point_id"], row["state_identity"]) for row in invalid_rows],
        classes,
    )
    assert summary["counts"] == {"known": 0}
    assert summary["unclassified"] == len(invalid_rows)


def test_recorded_replay_positions_fall_back_after_unlisted_stable_id() -> None:
    key = {
        "kind": "write", "function": "save", "call_chain": ["owner"],
        "target": {"address": 0x1000}, "occurrence": 1, "index_hint": 3,
    }
    current = dict(key, index_hint=30)
    chain_id = entry_id([key])
    row = _chain_row("fallback", "state-fallback", 30)
    row["recovery_state_search"]["chain"]["cuts"] = [{
        "operation": "write", "operation_index": 30,
        "corpus_key": current, "address": 0x1000,
    }]
    row["corpus_replay_step"] = True
    row["corpus_replay"] = {
        "entry_id": chain_id, "prefix_entry_id": chain_id, "final": True,
        "resolutions": [{"status": "exact", "observed_key": current}],
        "recorded_keys": [key],
    }
    classes = _parse_known_findings({
        "first": {"finding_codes": ["RECORD_LOSS"], "cut_chain": {
            "positions": [{"program": [3]}],
            "stable_chain_ids": ["chain-reviewed"],
            "replay_positions": "recorded",
        }},
        "second": {"finding_codes": ["RECORD_LOSS"], "cut_chain": {
            "positions": [{"program": [3]}],
            "replay_positions": "recorded",
        }},
    })

    summary = summarize_known_findings(
        [row], [_failure("fallback", "state-fallback")], classes
    )
    assert summary["counts"] == {"first": 0, "second": 0}
    assert summary["unclassified"] == 1
    assert summary["unclassified_states"][0]["reason"] == "multiple_matching_classes"


def _seed_id(point_ids: list[str]) -> str:
    points = [
        {
            "kind": "write" if point[0] == "w" else "erase",
            "index": int(point[2:-1]),
        }
        for point in point_ids
    ]
    return "seed-" + digest(points)[:24]


def _seed_replay_row(
    point: str,
    state: str,
    point_ids: list[str],
    live_indices: list[int],
    *,
    prefix: int | None = None,
) -> dict:
    count = len(point_ids) if prefix is None else prefix
    observed = []
    cuts = []
    for ordinal, (point_id, live_index) in enumerate(
        zip(point_ids[:count], live_indices[:count])
    ):
        kind = "write" if point_id[0] == "w" else "erase"
        key = {
            "kind": kind,
            "function": "site_{}".format(ordinal),
            "call_chain": ["caller_{}".format(ordinal)],
            "target": {"address": 0x1000 + ordinal * 4},
            "occurrence": 1,
            "index_hint": live_index,
        }
        observed.append(key)
        cuts.append({
            "operation": kind,
            "operation_index": live_index,
            "address": key["target"]["address"],
            "corpus_key": key,
        })
    row = _chain_row(point, state, live_indices[count - 1])
    row["recovery_state_search"]["chain"]["cuts"] = cuts
    row["corpus_replay_step"] = True
    row["corpus_replay"] = {
        "entry_id": _seed_id(point_ids),
        "prefix_entry_id": entry_id(observed),
        "final": count == len(point_ids),
        "recorded_point_ids": copy.deepcopy(point_ids),
        "resolutions": [
            {
                "status": "exact",
                "observed_key": key,
                "imported_from": point_id,
            }
            for key, point_id in zip(observed, point_ids)
        ],
    }
    return row


def test_point_seed_first_exact_replay_uses_imported_recorded_position() -> None:
    row = _seed_replay_row("seed", "state-seed", ["w[0]"], [12])
    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "positions": {0: {"program": [0]}},
                "replay_positions": "recorded",
            },
        }
    })

    summary = summarize_known_findings(
        [row], [_failure("seed", "state-seed")], classes
    )

    assert summary["counts"] == {"known": 1}
    assert summary["unclassified"] == 0


def test_point_seed_prefixes_use_each_exact_imported_position() -> None:
    points = ["w[7]", "w[196]"]
    prefix = _seed_replay_row("prefix", "state-prefix", points, [8, 197], prefix=1)
    final = _seed_replay_row("final", "state-final", points, [8, 197])
    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "length": [1, 2],
                "positions": {
                    0: {"program": [7]},
                    1: {"program": [196]},
                },
                "replay_positions": "recorded",
            },
        }
    })

    summary = summarize_known_findings(
        [prefix, final],
        [
            _failure("prefix", "state-prefix"),
            _failure("final", "state-final"),
        ],
        classes,
    )

    assert summary["counts"] == {"known": 2}
    assert summary["unclassified"] == 0


@pytest.mark.parametrize(
    "mutate",
    [
        lambda row: row["corpus_replay"]["resolutions"][0].update(
            imported_from="w[1]"
        ),
        lambda row: row["corpus_replay"]["resolutions"][0].update(
            imported_from="e[0]"
        ),
        lambda row: row["corpus_replay"]["resolutions"][0].pop("observed_key"),
        lambda row: row["corpus_replay"]["resolutions"][0].update(
            status="approximate"
        ),
        lambda row: row["corpus_replay"].pop("recorded_point_ids"),
        lambda row: row["corpus_replay"].update(recorded_point_ids=["w[00]"]),
        lambda row: row["corpus_replay"]["resolutions"][0][
            "observed_key"
        ].update(kind="erase"),
    ],
    ids=(
        "seed-disagreement", "wrong-kind", "missing-key", "approximate",
        "missing-point-chain", "noncanonical-point", "observed-kind-conflict",
    ),
)
def test_point_seed_recorded_positions_reject_unverified_evidence(mutate) -> None:
    row = _seed_replay_row("bad", "state-bad", ["w[0]"], [12])
    mutate(row)
    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "positions": {0: {"program": [0]}},
                "replay_positions": "recorded",
            },
        }
    })

    summary = summarize_known_findings(
        [row], [_failure("bad", "state-bad")], classes
    )

    assert summary["counts"] == {"known": 0}
    assert summary["unclassified"] == 1


def test_point_seed_imported_position_outside_class_is_unclassified() -> None:
    row = _seed_replay_row("outside", "state-outside", ["w[1]"], [12])
    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "positions": {0: {"program": [0]}},
                "replay_positions": "recorded",
            },
        }
    })

    summary = summarize_known_findings(
        [row], [_failure("outside", "state-outside")], classes
    )

    assert summary["counts"] == {"known": 0}
    assert summary["unclassified"] == 1


def _same_state_recorded_and_explored_rows() -> tuple[dict, dict, list[dict]]:
    recorded = [
        {
            "kind": "write",
            "function": function,
            "call_chain": ["owner"],
            "target": {"address": address},
            "occurrence": 1,
            "index_hint": index,
        }
        for function, address, index in (
            ("first", 0x1000, 7),
            ("second", 0x1004, 196),
        )
    ]
    live = [dict(key, index_hint=index) for key, index in zip(recorded, (7, 197))]

    def row(point: str) -> dict:
        value = _chain_row(point, "shared-state", 197)
        value["recovery_state_search"]["chain"]["cuts"] = [
            {
                "operation": "write",
                "operation_index": key["index_hint"],
                "address": key["target"]["address"],
                "corpus_key": key,
            }
            for key in live
        ]
        value["signals"] = {
            "semantic_state": {
                "after_cut": {"changed": {"records": ["a"]}},
            }
        }
        return value

    replay = row("replay")
    chain_id = entry_id(recorded)
    replay["corpus_replay_step"] = True
    replay["corpus_replay"] = {
        "entry_id": chain_id,
        "prefix_entry_id": chain_id,
        "final": True,
        "resolutions": [
            {"status": "exact", "observed_key": key} for key in live
        ],
        "recorded_keys": copy.deepcopy(recorded),
    }
    return replay, row("explored"), recorded


def _same_state_recorded_class() -> list[dict]:
    return _parse_known_findings({
        "known": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "positions": {
                    0: {"program": [7]},
                    1: {"program": [196]},
                },
                "replay_positions": "recorded",
            },
        }
    })


def test_exact_replay_authorizes_same_state_exploration_recorded_positions() -> None:
    replay, explored, _recorded = _same_state_recorded_and_explored_rows()

    summary = summarize_known_findings(
        [replay, explored],
        [_failure("replay", "shared-state")],
        _same_state_recorded_class(),
    )

    assert summary["counts"] == {"known": 1}
    assert summary["unclassified"] == 0


@pytest.mark.parametrize("difference", ["outcome", "code", "check", "path"])
def test_same_state_recorded_authorization_requires_equal_non_position_evidence(
    difference: str,
) -> None:
    replay, explored, _recorded = _same_state_recorded_and_explored_rows()
    if difference == "outcome":
        explored["boot_cycles"][-1]["boot_outcome"] = "hard_fault"
    elif difference == "code":
        explored["finding_codes"] = ["HEADER_LOSS"]
    elif difference == "check":
        explored["effective_failed_checks"] = [{"name": "header_survives"}]
    else:
        explored["signals"]["semantic_state"]["after_cut"]["changed"][
            "records"
        ] = ["b"]

    summary = summarize_known_findings(
        [replay, explored],
        [_failure("replay", "shared-state")],
        _same_state_recorded_class(),
    )

    assert summary["counts"] == {"known": 0}
    assert summary["unclassified"] == 1


def test_recorded_authorization_does_not_cross_state_identities() -> None:
    replay, explored, _recorded = _same_state_recorded_and_explored_rows()
    explored["state_identity"] = "other-state"

    summary = summarize_known_findings(
        [replay, explored],
        [
            _failure("replay", "shared-state"),
            _failure("explored", "other-state"),
        ],
        _same_state_recorded_class(),
    )

    assert summary["counts"] == {"known": 1}
    assert summary["unclassified"] == 1


@pytest.mark.parametrize("incomplete", ["approximate", "prefix"])
def test_inexact_or_incomplete_replay_does_not_authorize_exploration(
    incomplete: str,
) -> None:
    replay, explored, _recorded = _same_state_recorded_and_explored_rows()
    if incomplete == "approximate":
        replay["corpus_replay"]["resolutions"][0]["status"] = "approximate"
    else:
        replay["corpus_replay"]["final"] = False

    summary = summarize_known_findings(
        [replay, explored],
        [_failure("replay", "shared-state")],
        _same_state_recorded_class(),
    )

    assert summary["counts"] == {"known": 0}
    assert summary["unclassified"] == 1


def test_exploration_only_state_keeps_current_position_matching() -> None:
    _replay, explored, _recorded = _same_state_recorded_and_explored_rows()

    summary = summarize_known_findings(
        [explored],
        [_failure("explored", "shared-state")],
        _same_state_recorded_class(),
    )

    assert summary["counts"] == {"known": 0}
    assert summary["unclassified"] == 1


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


def test_reference_atomicity_observations_supply_path_matcher_evidence() -> None:
    cut = [
        {"stage": "cut", "path": "head", "before": 4, "after": 5,
         "actual": 4, "phase": "before"},
        {"stage": "cut", "path": "record[0]", "before": 17, "after": 18,
         "actual": None, "phase": "unexpected"},
        {"stage": "cut", "path": "record[1]", "before": 18, "after": 20,
         "actual": 19, "phase": "written", "accept": "written", "written": 19},
    ]
    repeat = [
        {"stage": "repeat", "cycle": 1, "path": "head", "before": 4,
         "after": 5, "actual": 5, "phase": "after"},
        {"stage": "repeat", "cycle": 1, "path": "record[1]", "before": 18,
         "after": 20, "actual": 19, "phase": "written",
         "accept": "written", "written": 19},
    ]
    row = {
        "point_id": "atomic", "state_identity": "atomic-state",
        "finding_codes": ["ATOMIC"],
        "invariant_violations": [{
            "name": "reference_state_atomicity",
            "details": {
                "finding_code": "ATOMIC",
                "violations": [cut[1], cut[2], repeat[1]],
                "cut_observations": cut,
                "repeat_observations": repeat,
                "changed_paths": ["head", "record[1]"],
            },
        }],
    }
    classes = _parse_known_findings({
        "atomic": {
            "finding_codes": ["ATOMIC"],
            "paths_after_cut": {
                "lost": {"record[0]": None},
            },
            "paths_after_repeat": {},
            "written_path_values": {
                "after_cut": {"record[1]": 19},
                "after_repeat": {"record[1]": 19},
            },
        },
    })

    summary = summarize_known_findings(
        [row], [_failure("atomic", "atomic-state")], classes
    )

    assert summary["counts"] == {"atomic": 1}
    assert summary["unclassified"] == 0


@pytest.mark.parametrize("reverse", [False, True])
def test_exact_path_evidence_rejects_conflicting_duplicate_values(reverse: bool) -> None:
    path_diffs = [
        {"path": "record[0]", "actual": 1, "expected": 0},
        {"path": "record[0]", "actual": 2, "expected": 0},
    ]
    written = [
        {"stage": "after_cut", "path": "record[0]", "actual": 1},
        {"stage": "after_cut", "path": "record[0]", "actual": 2},
    ]
    if reverse:
        path_diffs.reverse()
        written.reverse()
    row = {
        "point_id": "rs-a",
        "state_identity": "state-a",
        "finding_codes": ["RECORD_LOSS"],
        "invariant_violations": [{
            "name": "records_survive",
            "details": {
                "path_diffs": {"after_cut": path_diffs},
                "written_path_values": written,
            },
        }],
    }
    classes = _parse_known_findings({
        "ambiguous": {
            "finding_codes": ["RECORD_LOSS"],
            "paths_after_cut": {"changed": {"record[0]": 2}},
            "written_path_values": {"after_cut": {"record[0]": 2}},
        }
    })

    summary = summarize_known_findings(
        [row], [_failure("rs-a", "state-a")], classes
    )

    assert summary["counts"] == {"ambiguous": 0}
    assert summary["unclassified"] == 1


@pytest.mark.parametrize("reverse", [False, True])
def test_exact_path_evidence_rejects_cross_disposition_conflicts(reverse: bool) -> None:
    path_diffs = [
        {"path": "record[0]", "actual": None, "expected": 0},
        {"path": "record[0]", "actual": 2, "expected": 0},
    ]
    if reverse:
        path_diffs.reverse()
    row = {
        "point_id": "rs-a",
        "state_identity": "state-a",
        "finding_codes": ["RECORD_LOSS"],
        "invariant_violations": [{
            "name": "records_survive",
            "details": {"path_diffs": {"after_cut": path_diffs}},
        }],
    }
    classes = _parse_known_findings({
        "ambiguous": {
            "finding_codes": ["RECORD_LOSS"],
            "paths_after_cut": {"changed": {"record[0]": 2}},
        }
    })

    summary = summarize_known_findings(
        [row], [_failure("rs-a", "state-a")], classes
    )

    assert summary["counts"] == {"ambiguous": 0}
    assert summary["unclassified"] == 1


def test_written_path_evidence_distinguishes_missing_actual_from_null() -> None:
    classes = _parse_known_findings({
        "empty": {
            "finding_codes": ["RECORD_LOSS"],
            "written_path_values": {"after_cut": {}},
        },
        "explicit_null": {
            "finding_codes": ["NULL_WRITE"],
            "written_path_values": {"after_cut": {"record[0]": None}},
        },
    })
    missing = {
        "point_id": "missing", "state_identity": "missing",
        "finding_codes": ["RECORD_LOSS"],
        "invariant_violations": [{
            "name": "records_survive",
            "details": {"written_path_values": [
                {"stage": "after_cut", "path": "record[0]"}
            ]},
        }],
    }
    explicit_null = {
        "point_id": "null", "state_identity": "null",
        "finding_codes": ["NULL_WRITE"],
        "invariant_violations": [{
            "name": "records_survive",
            "details": {"written_path_values": [
                {"stage": "after_cut", "path": "record[0]", "actual": None}
            ]},
        }],
    }

    summary = summarize_known_findings(
        [missing, explicit_null],
        [_failure("missing", "missing"), _failure("null", "null")],
        classes,
    )

    assert summary["counts"] == {"empty": 0, "explicit_null": 1}
    assert summary["unclassified"] == 1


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


def test_colliding_point_ids_make_every_involved_state_ambiguous() -> None:
    rows = [
        {
            "point_id": "same-point", "state_identity": state,
            "finding_codes": ["RECORD_LOSS"],
        }
        for state in ("state-a", "state-b")
    ]
    classes = _parse_known_findings({
        "known": {"finding_codes": ["RECORD_LOSS"]}
    })
    summary = summarize_known_findings(
        rows,
        [{"point_id": "same-point"}],
        classes,
    )
    assert summary["counts"] == {"known": 0}
    assert summary["unclassified"] == 2
    assert {
        item["reason"] for item in summary["unclassified_states"]
    } == {"ambiguous_point_state"}


def test_uncorrectable_cut_word_class_requires_complete_cycle_address_evidence() -> None:
    address = 0x2010
    good = {
        "point_id": "good",
        "state_identity": "state-good",
        "fault_address": address,
        "finding_address": address,
        "finding_class": "uncorrectable_read_of_cut_word",
        "finding_codes": ["uncorrectable_read_of_cut_word"],
        "uncorrectable_cut_word_cycles": [0, 1],
        "recovery_state_search": {"chain": {"cuts": [
            {"operation": "write", "operation_index": 7, "address": address}
        ]}},
        "boot_cycles": [
            {
                "cycle": cycle,
                "boot_outcome": "hard_fault",
                "finding_class": "uncorrectable_read_of_cut_word",
                "finding_address": address,
            }
            for cycle in (0, 1)
        ],
    }
    def replace_cut_address_with_alias(row: dict) -> None:
        cut = row["recovery_state_search"]["chain"]["cuts"][-1]
        cut["fault_address"] = cut.pop("address")

    def remove_cut_address(row: dict) -> None:
        row["recovery_state_search"]["chain"]["cuts"][-1].pop("address")

    alias = copy.deepcopy(good)
    alias["point_id"] = "alias"
    alias["state_identity"] = "state-alias"
    replace_cut_address_with_alias(alias)
    rows = [good, alias]

    mutations = [
        lambda row: row.update(finding_address=address + 1),
        lambda row: row["boot_cycles"][1].update(finding_address=address + 1),
        lambda row: row["boot_cycles"][1].update(finding_class="other"),
        lambda row: row.update(uncorrectable_cut_word_cycles=[0]),
        lambda row: row.update(uncorrectable_cut_word_cycles=[0, 0, 1]),
        lambda row: row["recovery_state_search"]["chain"]["cuts"][-1].update(
            address=address + 1
        ),
        lambda row: row["recovery_state_search"]["chain"]["cuts"][-1].update(
            fault_address=address + 1
        ),
        remove_cut_address,
        lambda row: row.update(recovery_state_search="invalid"),
        lambda row: row["recovery_state_search"].update(chain="invalid"),
        lambda row: row["recovery_state_search"]["chain"].update(cuts="invalid"),
        lambda row: row["recovery_state_search"]["chain"].update(cuts=[]),
        lambda row: row["recovery_state_search"]["chain"].update(cuts=["invalid"]),
        lambda row: row["boot_cycles"][1].update(boot_outcome="success"),
        lambda row: row["boot_cycles"][1].update(cycle="1"),
    ]
    for index, mutate in enumerate(mutations):
        row = copy.deepcopy(good)
        row["point_id"] = "bad-{}".format(index)
        row["state_identity"] = "state-bad-{}".format(index)
        mutate(row)
        rows.append(row)
    classes = _parse_known_findings({
        "known": {"finding_codes": ["uncorrectable_read_of_cut_word"]}
    })
    summary = summarize_known_findings(
        rows,
        [_failure(row["point_id"], row["state_identity"]) for row in rows],
        classes,
    )
    assert summary["counts"] == {"known": 2}
    assert summary["unclassified"] == len(mutations)


def test_uncorrectable_cut_word_class_accepts_ordinary_single_cut_sweep() -> None:
    address = 0x2010
    row = {
        "point_id": "w[7]",
        "fault_at": 7,
        "operation_kind": "program",
        "fault_address": address,
        "finding_address": address,
        "finding_class": "uncorrectable_read_of_cut_word",
        "finding_codes": ["uncorrectable_read_of_cut_word"],
        "uncorrectable_cut_word_cycles": [0, 1],
        "boot_cycles": [
            {
                "cycle": cycle,
                "boot_outcome": "hard_fault",
                "finding_class": "uncorrectable_read_of_cut_word",
                "finding_address": address,
            }
            for cycle in (0, 1)
        ],
    }
    classes = _parse_known_findings({
        "known": {"finding_codes": ["uncorrectable_read_of_cut_word"]}
    })
    summary = summarize_known_findings(
        [row], [{"point_id": "w[7]"}], classes
    )
    assert summary["counts"] == {"known": 1}
    assert summary["unclassified"] == 0


def test_legacy_alternative_code_does_not_require_cut_word_evidence() -> None:
    row = {
        "point_id": "other",
        "state_identity": "state-other",
        "finding_codes": ["OTHER"],
    }
    classes = _parse_known_findings({
        "known": {
            "finding_codes": ["uncorrectable_read_of_cut_word", "OTHER"],
        }
    })
    summary = summarize_known_findings(
        [row], [_failure("other", "state-other")], classes
    )
    assert summary["counts"] == {"known": 1}
    assert summary["unclassified"] == 0


def test_validator_dismissed_row_with_finding_evidence_is_not_unclassified(
    tmp_path: Path,
) -> None:
    """A dismissed instruction-skip row keeps its invariant violation without
    becoming a ``finding_without_failure`` state."""
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "name": "dismissed_candidate",
                "platform": "platforms/cortex_m0_mram_tracked.repl",
                "flash_backend": "mramTracker",
                "bootloader": {
                    "elf": "examples/phase2_mram_parity/firmware.elf",
                    "entry": 0x10000000,
                },
                "memory": {
                    "sram": {"start": 0x20000000, "end": 0x20002000},
                    "write_granularity": 8,
                    "page_size": 0x1000,
                    "slots": {
                        "exec": {"base": 0x10100000, "size": 0x2000},
                        "staging": {"base": 0x10102000, "size": 0x2000},
                    },
                },
                "images": {"exec": "examples/phase2_mram_parity/slot.bin"},
                "success_criteria": {"vtor_in_slot": "exec"},
                "invariants": ["multi_boot_converges"],
                "known_findings": {
                    "known_loss": {"finding_codes": ["RECORD_LOSS"]},
                },
                "fault_sweep": {
                    "mode": "runtime",
                    "evaluation_mode": "execute",
                    "fault_types": ["instruction_skip"],
                    "instruction_skip_config": {
                        "target_addresses": [
                            {"start": 0x10000100, "end": 0x10000104}
                        ],
                        "skip_count": 1,
                    },
                    "max_writes": 4,
                },
                "expect": {"should_find_issues": False},
                "skip_self_test": True,
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    profile = load_profile(profile_path, repo_root=ROOT)

    def _signals() -> dict:
        return {
            "vtor": "0x10100000",
            "vtor_ok": True,
            "expectations_met": True,
            "execution_observed": True,
        }

    control = {
        "is_control": True,
        "fault_at": -1,
        "fault_requested": -1,
        "fault_type": "control",
        "fault_injected": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "signals": _signals(),
    }
    cycles = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "boot_slot": None,
            "signals": {"execution_observed": True},
        },
        {
            "cycle": 1,
            "boot_outcome": "hard_fault",
            "boot_slot": None,
            "signals": {"execution_observed": True},
        },
        {
            "cycle": 2,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": _signals(),
        },
    ]
    skipped = {
        "is_control": False,
        "fault_at": 0x10000100,
        "fault_requested": 0x10000100,
        "fault_type": "i:0x10000100",
        "fault_injected": True,
        "boot_outcome": "hard_fault",
        "boot_slot": None,
        "signals": {"execution_observed": True},
        "boot_cycles": cycles,
        "initial_boot_outcome": "hard_fault",
        "final_boot_outcome": "success",
        "final_boot_slot": "exec",
        "multi_boot_analysis": analyze_boot_cycles(cycles, len(cycles)),
    }
    rows = [control, skipped]
    annotate_result_checks(rows, profile, repo_root=ROOT)
    assert [item["name"] for item in skipped["invariant_violations"]] == [
        "multi_boot_converges"
    ]

    def _no_rerun(*_args, **_kwargs):
        raise AssertionError("a denial-of-service skip is dismissed without a rerun")

    _apply_validation(
        skipped,
        _validate_instruction_skip(
            skipped,
            expected_outcome="success",
            rerun_point=_no_rerun,
            annotate_checks=_no_rerun,
        ),
    )
    assert skipped["finding_stage"] == "dismissed"

    sweep = summarize_runtime_sweep(
        rows,
        total_writes=4,
        profile=profile,
        expected_fault_points=1,
        expected_control_points=1,
        planned_fault_types=["i:0x10000100"],
        repo_root=ROOT,
    )
    assert sweep["issue_points"] == 0
    assert sweep["known_findings"]["unclassified_states"] == []
    assert sweep["unclassified_findings"] == 0
    verdict = apply_unclassified_finding_policy(
        compute_verdict(sweep, profile.expect), sweep["unclassified_findings"]
    )
    assert verdict.startswith("PASS")


@pytest.mark.parametrize(
    ("matcher", "empty_key"),
    [
        ({"fault_classes": []}, "fault_classes"),
        ({"fault_classes": None}, "fault_classes"),
        ({"fault_class": []}, "fault_class"),
        ({"boot_outcomes": {}}, "boot_outcomes"),
        ({"boot_outcomes": []}, "boot_outcomes"),
        ({"cycle_outcomes": {}}, "cycle_outcomes"),
        ({"cut_index_ranges": {}}, "cut_index_ranges"),
        ({"cut_index_ranges": None}, "cut_index_ranges"),
        ({"cut_ranges": {}}, "cut_ranges"),
        ({"none_failed_checks": []}, "none_failed_checks"),
        ({"none_finding_codes": []}, "none_finding_codes"),
        ({"none_failed_memory_checks": []}, "none_failed_memory_checks"),
        ({"failed_memory_checks": {"none": []}}, "none_failed_memory_checks"),
        ({"failed_checks": {"none": []}}, "none_failed_checks"),
        ({"finding_codes": {"none": []}}, "none_finding_codes"),
    ],
)
def test_class_whose_only_matcher_is_empty_is_refused(
    matcher: dict, empty_key: str
) -> None:
    with pytest.raises(ProfileError) as excinfo:
        _parse_known_findings({"catch_all": matcher})
    message = str(excinfo.value)
    assert "'catch_all'" in message
    assert empty_key in message


@pytest.mark.parametrize(
    "matcher",
    [
        {"fault_classes": []},
        {"boot_outcomes": {}},
        {"cut_index_ranges": {}},
    ],
)
def test_empty_positive_matcher_is_refused_beside_other_matchers(
    matcher: dict,
) -> None:
    with pytest.raises(ProfileError, match="'record_loss' has an empty matcher"):
        _parse_known_findings(
            {"record_loss": {"finding_codes": ["RECORD_LOSS"], **matcher}}
        )


def test_empty_exclusion_list_is_ignored_beside_a_real_matcher() -> None:
    parsed = _parse_known_findings(
        {
            "record_loss": {
                "finding_codes": ["RECORD_LOSS"],
                "none_failed_checks": [],
            }
        }
    )[0]
    row = {
        "point_id": "w[1]",
        "state_identity": "state-1",
        "finding_codes": ["RECORD_LOSS"],
    }
    other = {
        "point_id": "w[2]",
        "state_identity": "state-2",
        "finding_codes": ["HEADER_LOSS"],
    }
    summary = summarize_known_findings(
        [row, other],
        [_failure("w[1]", "state-1"), _failure("w[2]", "state-2")],
        [parsed],
    )
    assert summary["counts"] == {"record_loss": 1}
    assert summary["unclassified"] == 1


def test_exact_empty_list_and_nonempty_exclusion_remain_matchers() -> None:
    exact = _parse_known_findings({"no_checks": {"exactly_failed_checks": []}})[0]
    assert exact["exactly_failed_checks"] == []
    excluded = _parse_known_findings(
        {"not_header": {"none_finding_codes": ["HEADER_LOSS"]}}
    )[0]
    assert excluded["none_finding_codes"] == ["HEADER_LOSS"]


def test_profile_with_empty_only_known_finding_matcher_does_not_load(
    tmp_path: Path,
) -> None:
    """The loader refuses the class instead of letting it claim every failing state."""
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "name": "empty_matcher",
                "platform": "platforms/cortex_m0_mram_tracked.repl",
                "flash_backend": "mramTracker",
                "bootloader": {
                    "elf": "examples/phase2_mram_parity/firmware.elf",
                    "entry": 0x10000000,
                },
                "memory": {
                    "sram": {"start": 0x20000000, "end": 0x20002000},
                    "write_granularity": 8,
                    "page_size": 0x1000,
                    "slots": {
                        "exec": {"base": 0x10100000, "size": 0x2000},
                        "staging": {"base": 0x10102000, "size": 0x2000},
                    },
                },
                "images": {"exec": "examples/phase2_mram_parity/slot.bin"},
                "success_criteria": {"vtor_in_slot": "exec"},
                "known_findings": {"anything": {"fault_classes": []}},
                "expect": {"should_find_issues": True},
                "skip_self_test": True,
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ProfileError) as excinfo:
        load_profile(profile_path, repo_root=ROOT)
    assert "'anything'" in str(excinfo.value)
    assert "fault_classes" in str(excinfo.value)
