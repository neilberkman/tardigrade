"""Acceptance tests for per-entry replay record verification (Item 213)."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from audit_report import complete_state_search_policy_reason
from chain_corpus import corpus_policy_refusals


def _passing_sweep_summary(
    *,
    entries_available: int = 2,
    entries_replayed: int = 2,
    entry_cut_counts: dict | None = None,
    records: list | None = None,
    replayed_here: bool | None = True,
) -> dict:
    corpus: dict = {
        "configured": True,
        "entries_available": entries_available,
        "entries_replayed": entries_replayed,
        "entries_not_found": 0,
        "entries_deferred": 0,
        "entries_approximate": 0,
        "replay_boots": entries_replayed,
        "replay_boots_counted_in_states_booted": False,
    }
    if entry_cut_counts is not None:
        corpus["entry_cut_counts"] = dict(entry_cut_counts)
    if records is not None:
        corpus["records"] = list(records)
    if replayed_here is not None:
        corpus["replayed_here"] = replayed_here
    return {
        "campaign_integrity": {"complete": True},
        "unclassified_findings": 0,
        "recovery_state_search": {
            "stopped_reason": "complete",
            "first_cut_states_computed": 1,
            "first_cuts_selected": 1,
            "states_computed": 1,
            "states_booted": 1,
            "states_reused": 0,
            "first_cuts_out_of_range": 0,
            "first_cut_programs_out_of_range": 0,
            "first_cut_erases_out_of_range": 0,
            "cross_checks_run": 0,
            "cross_checks_passed": 0,
            "corpus": corpus,
        },
    }


def _empty_corpus_summary() -> dict:
    return {"classifications": {}}


def test_reproduction_missing_entry_and_duplicate_entry_refused():
    """Acceptance test 1: reproduction is refused and names chain-bbb (and chain-aaa)."""
    counts = {"chain-aaa": 2, "chain-bbb": 2}
    records = [
        {"entry_id": "chain-aaa", "status": "replayed"},
        {"entry_id": "chain-aaa", "status": "replayed"},
    ]
    sweep = _passing_sweep_summary(
        entries_available=2,
        entries_replayed=2,
        entry_cut_counts=counts,
        records=records,
    )
    reason = complete_state_search_policy_reason(sweep)
    assert reason is not None
    assert "entry chain-bbb has no replay record" in reason
    assert "entry chain-aaa has 2 replay records" in reason

    for policy in ({"error_on_deferred": True}, {"error_on_not_found": True}):
        refusals = corpus_policy_refusals(
            _empty_corpus_summary(),
            policy,
            records=records,
            entry_cut_counts=counts,
        )
        reasons = [item["reason"] for item in refusals]
        assert "entry chain-bbb has no replay record" in reasons
        assert "entry chain-aaa has 2 replay records" in reasons


def test_duplicate_record_with_extra_entries_replayed_names_duplicate():
    """Acceptance test 2: two records for chain-aaa and one for chain-bbb, entries_replayed=3."""
    counts = {"chain-aaa": 2, "chain-bbb": 2}
    records = [
        {"entry_id": "chain-aaa", "status": "replayed"},
        {"entry_id": "chain-aaa", "status": "replayed"},
        {"entry_id": "chain-bbb", "status": "replayed"},
    ]
    sweep = _passing_sweep_summary(
        entries_available=2,
        entries_replayed=3,
        entry_cut_counts=counts,
        records=records,
    )
    reason = complete_state_search_policy_reason(sweep)
    assert reason is not None
    assert "entry chain-aaa has 2 replay records" in reason

    for policy in ({"error_on_deferred": True}, {"error_on_not_found": True}):
        refusals = corpus_policy_refusals(
            _empty_corpus_summary(),
            policy,
            records=records,
            entry_cut_counts=counts,
        )
        reasons = [item["reason"] for item in refusals]
        assert reasons == ["entry chain-aaa has 2 replay records"]


def test_one_record_per_active_entry_passes():
    """Acceptance test 3: one record each passes both policy checks."""
    counts = {"chain-aaa": 2, "chain-bbb": 2}
    records = [
        {"entry_id": "chain-aaa", "status": "replayed"},
        {"entry_id": "chain-bbb", "status": "replayed"},
    ]
    sweep = _passing_sweep_summary(
        entries_available=2,
        entries_replayed=2,
        entry_cut_counts=counts,
        records=records,
    )
    assert complete_state_search_policy_reason(sweep) is None

    for policy in (
        {"error_on_deferred": True},
        {"error_on_not_found": True},
        {"error_on_deferred": True, "error_on_not_found": True},
    ):
        assert (
            corpus_policy_refusals(
                _empty_corpus_summary(),
                policy,
                records=records,
                entry_cut_counts=counts,
            )
            == []
        )


def test_non_replaying_shard_is_not_checked():
    """Acceptance test 4: replayed_here=False is not checked for missing/duplicate records."""
    counts = {"chain-aaa": 2, "chain-bbb": 2}
    sweep = _passing_sweep_summary(
        entries_available=2,
        entries_replayed=0,
        entry_cut_counts=counts,
        records=[],
        replayed_here=False,
    )
    assert complete_state_search_policy_reason(sweep) is None

    for policy in ({"error_on_deferred": True}, {"error_on_not_found": True}):
        assert (
            corpus_policy_refusals(
                _empty_corpus_summary(),
                policy,
                records=[],
                entry_cut_counts=counts,
                replayed_here=False,
            )
            == []
        )
        assert (
            corpus_policy_refusals(
                _empty_corpus_summary(),
                policy,
                records=[
                    {"entry_id": "chain-aaa", "status": "deferred", "replayed_here": False},
                    {"entry_id": "chain-aaa", "status": "deferred", "replayed_here": False},
                ],
                entry_cut_counts=counts,
            )
            == []
        )


def test_corpus_policy_refusals_only_checks_when_deferred_or_not_found_enabled():
    """corpus_policy_refusals does not enforce record completeness without those flags."""
    counts = {"chain-aaa": 2, "chain-bbb": 2}
    records = [{"entry_id": "chain-aaa", "status": "replayed"}]
    assert (
        corpus_policy_refusals(
            _empty_corpus_summary(),
            {"error_on_deferred": False, "error_on_not_found": False},
            records=records,
            entry_cut_counts=counts,
        )
        == []
    )
