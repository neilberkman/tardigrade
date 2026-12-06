# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import copy
import json
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from chain_corpus import (  # noqa: E402
    ChainCorpusError,
    CorpusPublishRefused,
    delta_payload_sha256,
    delta_provenance_refusals,
    empty_corpus,
    load_corpus,
    load_corpus_snapshot,
    load_delta,
    make_delta,
    seed_entry,
    write_corpus_atomic,
    write_corpus_atomic_if_unchanged,
    write_delta_atomic,
    write_delta_atomic_if_unchanged,
)


def _completed_delta(base, *, shard_index=0, shard_count=2):
    delta = make_delta(
        base,
        [],
        [],
        provenance={
            "firmware_sha256": "a" * 64,
            "campaign_sha256": "b" * 64,
            "producer_run_id": "c" * 32,
            "shard_index": shard_index,
            "shard_count": shard_count,
            "audit": {"status": "pending"},
        },
    )
    delta["provenance"]["audit"] = {
        "status": "passed",
        "report_sha256": "d" * 64,
        "delta_sha256": delta_payload_sha256(delta),
    }
    return delta


def test_passed_delta_payload_digest_refuses_post_audit_edit():
    delta = _completed_delta(empty_corpus())
    assert delta_provenance_refusals([delta], required=True) == []

    changed = copy.deepcopy(delta)
    changed["expected_outcome"] = "wrong_image"
    refusals = delta_provenance_refusals([changed], required=True)

    assert {item["rule"] for item in refusals} == {
        "delta_payload_mismatch"
    }


def test_working_corpus_compare_and_swap_preserves_concurrent_update(tmp_path):
    path = tmp_path / "working.yaml"
    write_corpus_atomic(path, empty_corpus())
    _, snapshot = load_corpus_snapshot(path)
    concurrent = dict(empty_corpus(), entries=[seed_entry("w[1]")])
    write_corpus_atomic(path, concurrent)
    concurrent_bytes = path.read_bytes()

    with pytest.raises(CorpusPublishRefused) as caught:
        write_corpus_atomic_if_unchanged(path, empty_corpus(), snapshot)

    assert caught.value.report["refused"][0]["rule"] == "working_corpus_changed"
    assert path.read_bytes() == concurrent_bytes


def test_owned_delta_replace_does_not_revive_superseded_run(tmp_path):
    path = tmp_path / "working.yaml.shard-0.delta.yaml"
    first = make_delta(
        empty_corpus(), [], [],
        provenance={
            "firmware_sha256": "0" * 64,
            "campaign_sha256": "0" * 64,
            "producer_run_id": "1" * 32,
            "shard_index": 0,
            "shard_count": 2,
            "audit": {"status": "pending"},
        },
    )
    write_delta_atomic(path, first)
    successor = copy.deepcopy(first)
    successor["provenance"]["producer_run_id"] = "2" * 32
    write_delta_atomic(path, successor)

    stale_completion = copy.deepcopy(first)
    stale_completion["provenance"]["firmware_sha256"] = "a" * 64
    with pytest.raises(ChainCorpusError, match="superseded"):
        write_delta_atomic_if_unchanged(path, stale_completion, first)

    assert load_delta(path) == successor


def test_cli_cas_refuses_to_overwrite_concurrent_working_corpus(
    tmp_path, monkeypatch
):
    from tardigrade import cli
    import chain_corpus

    working = tmp_path / "working.yaml"
    delta_path = tmp_path / "working.yaml.shard-0.delta.yaml"
    summary_path = tmp_path / "summary.json"
    write_corpus_atomic(working, empty_corpus())
    write_delta_atomic(delta_path, _completed_delta(empty_corpus()))
    concurrent = dict(empty_corpus(), entries=[seed_entry("w[3]")])
    guarded_write = chain_corpus.write_corpus_atomic_if_unchanged

    def interleaved_write(path, corpus, expected_snapshot):
        write_corpus_atomic(path, concurrent)
        return guarded_write(path, corpus, expected_snapshot)

    monkeypatch.setattr(
        chain_corpus, "write_corpus_atomic_if_unchanged", interleaved_write
    )

    assert cli.main([
        "corpus", "merge", str(delta_path),
        "--working", str(working),
        "--output", str(working),
        "--summary", str(summary_path),
    ]) == 1

    report = json.loads(summary_path.read_text(encoding="utf-8"))
    assert {item["rule"] for item in report["refused"]} == {
        "working_corpus_changed"
    }
    assert {
        entry["id"] for entry in load_corpus(working)["entries"]
    } == {concurrent["entries"][0]["id"]}
