"""Tests for Item 138: affected_paths in chain_corpus.result_signature()."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from chain_corpus import (
    corpus_policy_refusals,
    entry_id,
    replay_classification,
    result_signature,
    update_corpus,
)


def _key_chain() -> List[Dict[str, Any]]:
    return [
        {
            "kind": "write",
            "function": "store_commit",
            "call_chain": ["apply_update"],
            "target": {"range": "exec", "offset": 0x40},
            "occurrence": 1,
            "index_hint": 2,
        }
    ]


def _atomicity_failure_row(
    keys: List[Dict[str, Any]],
    lost_paths: List[str],
    *,
    entry_id_value: str,
    actual_values: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    actual_values = actual_values or {}
    violations = [
        {
            "path": path,
            "stage": "cut",
            "phase": "unexpected",
            "before": "ok",
            "after": "ok",
            "actual": actual_values.get(path, "<corrupt>"),
            "finding_code": "untouched_changed",
        }
        for path in lost_paths
    ]
    return {
        "fault_at": 2,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": "success",
        "invariant_violations": [
            {
                "name": "reference_state_atomicity",
                "details": {
                    "finding_code": "untouched_changed",
                    "finding_codes": ["untouched_changed"],
                    "violations": violations,
                },
            }
        ],
        "corpus_replay": {
            "entry_id": entry_id_value,
            "final": True,
            "resolutions": [{"status": "exact"}],
        },
        "recovery_state_search": {
            "state_identity": "state-1",
            "chain": {
                "cuts": [
                    {
                        "operation": "write",
                        "trace_sequence": 2,
                        "corpus_key": keys[0],
                    }
                ]
            },
        },
    }


def test_expanded_lost_path_set_classifies_as_fails_differently_and_triggers_policy() -> None:
    keys = _key_chain()
    eid = entry_id(keys)
    initial_row = _atomicity_failure_row(keys, ["records.alpha"], entry_id_value=eid)
    initial_sig = result_signature(initial_row)
    assert initial_sig["affected_paths"] == ["records.alpha"]

    corpus = {
        "schema_version": 1,
        "entries": [
            {
                "id": eid,
                "keys": keys,
                "purposes": ["failure"],
                "last_outcome": "fail",
                "signature": initial_sig,
            }
        ],
        "retired": [],
    }

    regressed_row = _atomicity_failure_row(
        keys,
        ["records.gamma", "records.alpha", "records.beta"],
        entry_id_value=eid,
    )
    regressed_sig = result_signature(regressed_row)
    assert regressed_sig["affected_paths"] == [
        "records.alpha",
        "records.beta",
        "records.gamma",
    ]
    assert (
        replay_classification(corpus["entries"][0], "fail", regressed_sig)
        == "fails_differently"
    )

    replay_records = [
        {
            "entry_id": eid,
            "status": "replayed",
            "previous_outcome": "fail",
            "resolutions": [{"status": "exact"}],
            "resolved_keys": keys,
        }
    ]
    updated, summary = update_corpus(corpus, [regressed_row], replay_records)
    assert summary["classifications"] == {"fails_differently": 1}
    assert updated["entries"][0]["last_classification"] == "fails_differently"

    refusals = corpus_policy_refusals(
        summary,
        {"error_on_different_failure": True},
    )
    assert any(item["rule"] == "error_on_different_failure" for item in refusals)


def test_identical_lost_path_set_stays_fails_the_same_way_regardless_of_volatile_values() -> None:
    keys = _key_chain()
    eid = entry_id(keys)
    row_a = _atomicity_failure_row(
        keys,
        ["records.alpha"],
        entry_id_value=eid,
        actual_values={"records.alpha": "ts-1000-0xdeadbeef"},
    )
    row_b = _atomicity_failure_row(
        keys,
        ["records.alpha"],
        entry_id_value=eid,
        actual_values={"records.alpha": "ts-2000-0xcafebabe"},
    )
    sig_a = result_signature(row_a)
    sig_b = result_signature(row_b)
    assert sig_a == sig_b
    assert sig_a["affected_paths"] == ["records.alpha"]

    corpus = {
        "schema_version": 1,
        "entries": [
            {
                "id": eid,
                "keys": keys,
                "purposes": ["failure"],
                "last_outcome": "fail",
                "signature": sig_a,
            }
        ],
        "retired": [],
    }
    replay_records = [
        {
            "entry_id": eid,
            "status": "replayed",
            "previous_outcome": "fail",
            "resolutions": [{"status": "exact"}],
            "resolved_keys": keys,
        }
    ]
    updated, summary = update_corpus(corpus, [row_b], replay_records)
    assert summary["classifications"] == {"fails_the_same_way": 1}
    assert updated["entries"][0]["last_classification"] == "fails_the_same_way"
    assert corpus_policy_refusals(summary, {"error_on_different_failure": True}) == []


def test_semantic_assertion_paths_and_v1_upgrade_compatibility() -> None:
    # Semantic assertion failures populate affected_paths (omitted when empty).
    sig_clean = result_signature({"boot_outcome": "no_boot"})
    assert "affected_paths" not in sig_clean

    sig_one = result_signature(
        {
            "boot_outcome": "success",
            "semantic_assertion_failures": [
                {"scope": "always", "path": "records.stale", "actual": "v1"}
            ],
        }
    )
    sig_two = result_signature(
        {
            "boot_outcome": "success",
            "semantic_assertion_failures": [
                {"scope": "always", "path": "records.stale", "actual": "v1"},
                {"scope": "always", "path": "records.extra", "actual": "v2"},
            ],
        }
    )
    assert sig_one["affected_paths"] == ["records.stale"]
    assert sig_two["affected_paths"] == ["records.extra", "records.stale"]
    assert (
        replay_classification({"last_outcome": "fail", "signature": sig_one}, "fail", sig_two)
        == "fails_differently"
    )

    # Legacy v1 corpus entry lacking affected_paths remains compatible on first replay.
    legacy_prior = {
        "last_outcome": "fail",
        "signature": {
            "outcome": "success",
            "issue_reasons": list(sig_one["issue_reasons"]),
        },
    }
    assert replay_classification(legacy_prior, "fail", sig_one) == "fails_the_same_way"
