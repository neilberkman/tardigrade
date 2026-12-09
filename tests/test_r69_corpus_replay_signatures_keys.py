# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 69 items 430, 431, 470, and 471."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import chain_corpus  # noqa: E402
from chain_corpus import (  # noqa: E402
    corpus_history_refusals,
    corpus_policy_failure,
    empty_corpus,
    replay_classification,
    result_signature,
    update_corpus,
)
from chain_keys import TraceKeys, cut_keys, entry_id  # noqa: E402


def _same_target_trace(callers: list[str]) -> list[dict]:
    ops = [
        {
            "kind": "write",
            "write_index": idx + 1,
            "operation_index": idx,
            "sequence": idx,
            "offset": 0x100,
            "width": 4,
            "value": idx + 1,
        }
        for idx in range(len(callers))
    ]
    return cut_keys(
        ops,
        [("put_word", caller) for caller in callers],
        0x1000,
        (("store", 0x1000, 0x3000),),
    )


def _replay_row(keys: list[dict], *, outcome: str, entry: str, timeout: bool = False) -> dict:
    cuts = [
        {
            "operation": key["kind"],
            "operation_index": key["index_hint"],
            "trace_sequence": key["index_hint"],
            "corpus_key": copy.deepcopy(key),
        }
        for key in keys
    ]
    row = {
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": outcome,
        "boot_slot": "exec",
        "recovery_state_search": {
            "chain": {"cuts": cuts},
            "state_identity": "state-1",
        },
        "corpus_replay": {"entry_id": entry, "final": True},
    }
    if timeout:
        row["timeout"] = True
    return row


# ---------------------------------------------------------------------------
# Item 430: Approximate replay of passed entry grades & fires error_on_regression,
#           and refreshes group_size_hint on group_size-only differences
# ---------------------------------------------------------------------------


def test_item430_group_size_approximate_regression_fires_policy_and_refreshes_hint() -> None:
    recorded_trace = _same_target_trace(["stable"] * 2)
    current_trace = _same_target_trace(["stable"] * 3)
    recorded_key = recorded_trace[0]
    eid = entry_id([recorded_key])

    passed_entry = {
        "id": eid,
        "keys": [copy.deepcopy(recorded_key)],
        "purposes": ["failure"],
        "last_outcome": "pass",
        "last_classification": "now_passes",
        "ever_passed": True,
        "pass_streak": 1,
        "failure_streak": 0,
        "not_found_runs": 0,
        "signature": {"outcome": "success", "issue_reasons": []},
    }
    base = dict(empty_corpus(), entries=[passed_entry])

    resolution = TraceKeys(current_trace).resolve(recorded_key)
    assert resolution["status"] == "approximate"
    assert resolution["differences"] == ["group_size"]

    failing_replay = _replay_row([current_trace[0]], outcome="hard_fault", entry=eid)
    record = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "pass",
        "resolved_keys": [current_trace[0]],
        "resolutions": [dict(resolution, observed_key=current_trace[0])],
    }

    updated, summary = update_corpus(base, [failing_replay], [record])
    assert summary["classifications"] == {"fails_again_after_passing": 1}
    assert summary["regressed"] == 1
    assert summary["entries"][0]["approximate"] is True
    assert summary["entries"][0]["classification"] == "fails_again_after_passing"

    policy_err = corpus_policy_failure(
        summary, {"error_on_regression": True}, [record]
    )
    assert policy_err == "fails again after passing"
    refusals = chain_corpus.corpus_policy_refusals(
        summary, {"error_on_regression": True}, [record]
    )
    assert refusals and eid in refusals[0]["entry_ids"]

    # group_size_hint refreshed and permitted by corpus_history_refusals.
    assert updated["entries"][0]["keys"][0]["group_size_hint"] == 3
    assert updated["entries"][0]["ever_passed"] is True
    assert corpus_history_refusals(base, updated, [record]) == []

    # Exact replay remains unchanged.
    exact_trace = _same_target_trace(["stable"] * 3)
    exact_res = TraceKeys(exact_trace).resolve(updated["entries"][0]["keys"][0])
    assert exact_res["status"] == "exact"


# ---------------------------------------------------------------------------
# Item 431: Timed-out or invalidated corpus replay grades incomplete, not pass
# ---------------------------------------------------------------------------


def test_item431_timed_out_and_invalidated_replay_does_not_mark_ever_passed() -> None:
    trace = _same_target_trace(["stable"])
    key = trace[0]
    eid = entry_id([key])
    failing_entry = {
        "id": eid,
        "keys": [copy.deepcopy(key)],
        "purposes": ["failure"],
        "last_outcome": "fail",
        "last_classification": "fails_the_same_way",
        "ever_passed": False,
        "pass_streak": 0,
        "failure_streak": 2,
        "not_found_runs": 0,
        "signature": {"outcome": "hard_fault", "issue_reasons": ["boot_outcome"]},
    }
    base = dict(empty_corpus(), entries=[failing_entry])
    record = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "fail",
        "resolved_keys": [key],
        "resolutions": [{"status": "exact", "observed_key": key}],
    }

    # Timed-out replay row.
    timed_out_row = _replay_row([key], outcome="timeout", entry=eid, timeout=True)
    updated_to, summary_to = update_corpus(base, [timed_out_row], [record])
    assert summary_to["classifications"] == {"incomplete_replay": 1}
    assert summary_to["fixed"] == 0
    assert summary_to["incomplete"] == 1
    assert updated_to["entries"][0]["ever_passed"] is False
    assert updated_to["entries"][0]["last_outcome"] == "fail"
    assert updated_to["entries"][0]["failure_streak"] == 2
    assert updated_to["entries"][0]["signature"] == failing_entry["signature"]

    # Invalidated finding replay row (e.g. dismissed by validator).
    invalidated_row = _replay_row([key], outcome="wrong_image", entry=eid)
    invalidated_row["finding_validation"] = {
        "stage": "dismissed",
        "disposition": "defense_in_depth",
    }
    updated_inv, summary_inv = update_corpus(base, [invalidated_row], [record])
    assert summary_inv["classifications"] == {"incomplete_replay": 1}
    assert summary_inv["fixed"] == 0
    assert summary_inv["incomplete"] == 1
    assert updated_inv["entries"][0]["ever_passed"] is False
    assert updated_inv["entries"][0]["last_outcome"] == "fail"


# ---------------------------------------------------------------------------
# Item 471: Legacy corpus signature compatibility via signature_version
# ---------------------------------------------------------------------------


def test_item471_legacy_unversioned_signature_compat_and_version_upgrade() -> None:
    trace = _same_target_trace(["stable"])
    key = trace[0]
    eid = entry_id([key])

    legacy_entry = {
        "id": eid,
        "keys": [copy.deepcopy(key)],
        "purposes": ["failure"],
        "last_outcome": "fail",
        "last_classification": "fails_the_same_way",
        "ever_passed": False,
        "pass_streak": 0,
        "failure_streak": 1,
        "not_found_runs": 0,
        "signature": {
            "fault_class": "unrecoverable",
            "issue_reasons": ["boot_outcome"],
            "outcome": "hard_fault",
        },
    }
    row_with_finding_code = _replay_row([key], outcome="hard_fault", entry=eid)
    row_with_finding_code["fault_class"] = "unrecoverable"
    row_with_finding_code["finding_codes"] = ["torn_word_read"]

    sig = result_signature(row_with_finding_code)
    assert sig["finding_codes"] == ["torn_word_read"]

    # Test 1: Unversioned legacy entry -> fails_the_same_way, and update_corpus
    # upgrades the written entry with finding_codes + current signature_version.
    assert replay_classification(legacy_entry, "fail", sig) == "fails_the_same_way"
    base = dict(empty_corpus(), entries=[legacy_entry])
    record = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "fail",
        "resolved_keys": [key],
        "resolutions": [{"status": "exact", "observed_key": key}],
    }
    updated, summary = update_corpus(base, [row_with_finding_code], [record])
    assert summary["classifications"] == {"fails_the_same_way": 1}
    stored = updated["entries"][0]
    assert stored["signature"]["finding_codes"] == ["torn_word_read"]
    assert stored["signature_version"] == chain_corpus.SIGNATURE_VERSION

    # Test 2: Same entry stored with current signature_version and no finding_codes -> fails_differently.
    versioned_entry = copy.deepcopy(legacy_entry)
    versioned_entry["signature_version"] = chain_corpus.SIGNATURE_VERSION
    assert replay_classification(versioned_entry, "fail", sig) == "fails_differently"

    # Test 3: Unversioned entry whose stored signature already has different finding_codes -> fails_differently.
    legacy_with_other_code = copy.deepcopy(legacy_entry)
    legacy_with_other_code["signature"]["finding_codes"] = ["other_code"]
    assert replay_classification(legacy_with_other_code, "fail", sig) == "fails_differently"
