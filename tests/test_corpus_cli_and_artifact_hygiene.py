# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for chain corpus DWARF warnings, CLI ergonomics, and artifact hygiene."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_bootloader  # noqa: E402
from chain_corpus import (  # noqa: E402
    delta_payload_sha256,
    discovery_candidates,
    discovery_candidates_with_stats,
    empty_corpus,
    load_corpus,
    make_delta,
    write_corpus_atomic,
    write_delta_atomic,
)
from profile_loader import load_profile  # noqa: E402
from recovery_checkpoint import checkpoint_journal_path  # noqa: E402
from tardigrade import cli  # noqa: E402


def _key(function: str = "kv_commit", index: int = 0) -> dict:
    return {
        "kind": "write",
        "function": function,
        "call_chain": [function],
        "target": {"range": "log_kv", "offset": 0x10 + index * 4},
        "occurrence": index + 1,
        "index_hint": index,
    }


def _search_row(
    *,
    seq: int,
    with_key: bool,
    outcome: str = "success",
    state_id: str | None = None,
) -> dict:
    cut = {
        "operation": "write",
        "trace_sequence": seq,
        "operation_index": seq,
    }
    if with_key:
        cut["corpus_key"] = _key(index=seq)
    return {
        "fault_at": seq + 1,
        "fault_requested": seq + 1,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": outcome,
        "recovery_state_search": {
            "state_identity": state_id or f"state-{seq}",
            "chain": {"cuts": [cut]},
        },
    }


def _shard_provenance(
    shard_index: int,
    *,
    shard_count: int = 2,
    campaign_sha256: str = "a" * 64,
    firmware_sha256: str = "b" * 64,
) -> dict:
    return {
        "firmware_sha256": firmware_sha256,
        "campaign_sha256": campaign_sha256,
        "producer_run_id": "{:032x}".format(shard_index + 1),
        "shard_index": shard_index,
        "shard_count": shard_count,
        "audit": {
            "status": "passed",
            "report_sha256": chr(ord("c") + shard_index) * 64,
        },
    }


def _make_passed_delta(
    base: dict, rows: list[dict], shard_index: int, *, shard_count: int = 2
) -> dict:
    delta = make_delta(
        base,
        rows,
        [],
        provenance=_shard_provenance(shard_index, shard_count=shard_count),
    )
    delta["provenance"]["audit"]["delta_sha256"] = delta_payload_sha256(delta)
    return delta


# ---------------------------------------------------------------------------
# Item 254: DWARF-missing corpus candidate count and warning
# ---------------------------------------------------------------------------


def test_discovery_candidates_with_stats_counts_keyless_candidates() -> None:
    rows = [
        _search_row(seq=0, with_key=True, outcome="success"),
        _search_row(seq=1, with_key=False, outcome="hard_fault", state_id="fail-no-dwarf"),
        _search_row(seq=2, with_key=False, outcome="success"),
    ]
    candidates, dropped = discovery_candidates_with_stats(rows, expected_outcome="success")
    assert len(candidates) == 1
    assert dropped == 2
    assert discovery_candidates(rows, expected_outcome="success") == candidates


def test_finish_chain_corpus_records_and_warns_candidates_without_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    corpus_path = tmp_path / "corpus.yaml"
    args = SimpleNamespace(corpus=corpus_path)
    variables: list[str] = []
    context = audit_bootloader._chain_corpus_context(args, profile, ROOT, variables)
    rows = [
        _search_row(seq=0, with_key=False, outcome="success"),
        _search_row(seq=1, with_key=False, outcome="hard_fault", state_id="stripped-fail"),
    ]
    rows[0]["recovery_state_search_summary"] = {"corpus": {"records": []}}
    try:
        report, error = audit_bootloader._finish_chain_corpus(context, profile, rows)
    finally:
        for item in variables:
            if item.startswith("CHAIN_CORPUS_FILE:"):
                Path(item.split(":", 1)[1]).unlink(missing_ok=True)
    assert error is None
    assert report["candidates_without_keys"] == 2
    err = capsys.readouterr().err
    assert "2 corpus candidates had no call-context keys" in err
    assert "-g" in err


def test_chain_corpus_docs_document_dwarf_requirement() -> None:
    doc = (ROOT / "docs/chain-corpus.md").read_text(encoding="utf-8")
    assert "DWARF" in doc and "-g" in doc
    assert "candidates_without_keys" in doc


# ---------------------------------------------------------------------------
# Item 258: Corpus CLI ergonomics, base-profile inference, and summaries
# ---------------------------------------------------------------------------


def test_corpus_ids_missing_file_fails_with_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "does-not-exist.yaml"
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["corpus", "ids", "--corpus", str(missing), "--json"])
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "corpus file not found" in err
    assert str(missing) in err


def test_corpus_merge_defaults_output_to_working_without_profile(
    tmp_path: Path,
) -> None:
    base = empty_corpus()
    working = tmp_path / "working.yaml"
    write_corpus_atomic(working, base)

    row0 = _search_row(seq=0, with_key=True, outcome="success")
    row1 = _search_row(seq=1, with_key=True, outcome="hard_fault")
    d0 = tmp_path / "working.yaml.shard-0.delta.yaml"
    d1 = tmp_path / "working.yaml.shard-1.delta.yaml"
    write_delta_atomic(d0, _make_passed_delta(base, [row0], 0, shard_count=2))
    write_delta_atomic(d1, _make_passed_delta(base, [row1], 1, shard_count=2))

    rc = cli.main(["corpus", "merge", str(d0), str(d1), "--working", str(working)])
    assert rc == 0
    merged = load_corpus(working)
    assert len(merged["entries"]) == 2


def test_corpus_merge_and_publish_shard_accept_base_profile(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base_corpus = empty_corpus()
    corpus_path = tmp_path / "chains.yaml"
    write_corpus_atomic(corpus_path, base_corpus)

    # Create a base profile (shard_count defaults to 1, replay_shard: all)
    strict_src = yaml.safe_load(
        (ROOT / "tests/fixtures/chain_corpus/profile_strict.yaml").read_text(encoding="utf-8")
    )
    strict_src["base_profile"] = str(ROOT / "tests/fixtures/chain_corpus/profile_host.yaml")
    strict_src["fault_sweep"]["phase2_fault"]["state_search"]["corpus"]["path"] = str(corpus_path)
    strict_src["fault_sweep"]["phase2_fault"]["state_search"]["corpus"]["replay_shard"] = "all"
    base_profile_path = tmp_path / "base_profile.yaml"
    base_profile_path.write_text(yaml.safe_dump(strict_src), encoding="utf-8")

    # Create a mismatched shard overlay (shard_count: 3)
    overlay_src = dict(strict_src)
    overlay_src["fault_sweep"] = json.loads(json.dumps(strict_src["fault_sweep"]))
    overlay_src["fault_sweep"]["phase2_fault"]["state_search"]["shard_count"] = 3
    overlay_src["fault_sweep"]["phase2_fault"]["state_search"]["shard_index"] = 0
    overlay_profile_path = tmp_path / "overlay_3shards.yaml"
    overlay_profile_path.write_text(yaml.safe_dump(overlay_src), encoding="utf-8")

    row0 = _search_row(seq=0, with_key=True, outcome="success")
    row1 = _search_row(seq=1, with_key=True, outcome="hard_fault")
    d0 = tmp_path / "chains.yaml.shard-0.delta.yaml"
    d1 = tmp_path / "chains.yaml.shard-1.delta.yaml"
    write_delta_atomic(d0, _make_passed_delta(base_corpus, [row0], 0, shard_count=2))
    write_delta_atomic(d1, _make_passed_delta(base_corpus, [row1], 1, shard_count=2))

    # 1. Missing shard 1 under base profile with replay_shard: all is still refused.
    rc_missing = cli.main([
        "corpus", "merge", str(d0), "--profile", str(base_profile_path), "--repo-root", str(ROOT)
    ])
    assert rc_missing == 1
    assert "missing_replay_shard" in capsys.readouterr().err

    # 2. Both deltas under base profile succeed (shard_count inferred from provenance).
    staged_merge = tmp_path / "staged_merge.yaml"
    rc_ok = cli.main([
        "corpus", "merge", str(d0), str(d1),
        "--profile", str(base_profile_path),
        "--repo-root", str(ROOT),
        "--output", str(staged_merge),
    ])
    assert rc_ok == 0
    assert len(load_corpus(staged_merge)["entries"]) == 2

    # 3. publish-shard --siblings with base profile also succeeds and prints summary line.
    capsys.readouterr()
    staged_pub = tmp_path / "staged_pub.yaml"
    rc_pub = cli.main([
        "corpus", "publish-shard", str(d0), "--siblings",
        "--profile", str(base_profile_path),
        "--repo-root", str(ROOT),
        "--output", str(staged_pub),
    ])
    assert rc_pub == 0
    pub_out = capsys.readouterr().out.strip()
    assert str(staged_pub) in pub_out
    assert "added 2" in pub_out
    assert "kept " in pub_out
    assert "retired 0" in pub_out

    # 4. Shard overlay with wrong shard_count (3 vs 2) is still strictly refused.
    rc_bad = cli.main([
        "corpus", "merge", str(d0), str(d1),
        "--profile", str(overlay_profile_path),
        "--repo-root", str(ROOT),
    ])
    assert rc_bad == 1
    assert "shard_count_mismatch" in capsys.readouterr().err


def test_merge_state_search_prints_summary_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import merge_state_search

    out_path = tmp_path / "merged.json"
    s0 = tmp_path / "s0.json"
    s1 = tmp_path / "s1.json"
    s0.write_text("{}", encoding="utf-8")
    s1.write_text("{}", encoding="utf-8")

    def fake_merge(shards, output):
        Path(output).write_text('{"verdict": "PASS"}\n', encoding="utf-8")
        return {"verdict": "PASS", "summary": {}}

    monkeypatch.setattr(merge_state_search, "merge_files", fake_merge)
    rc = cli.main(["merge-state-search", "--output", str(out_path), str(s0), str(s1)])
    assert rc == 0
    out = capsys.readouterr().out.strip()
    assert "merged 2 shard report(s)" in out
    assert str(out_path) in out
    assert "PASS" in out


def test_chain_corpus_docs_quote_actual_refusal_format_and_flags() -> None:
    doc = (ROOT / "docs/chain-corpus.md").read_text(encoding="utf-8")
    assert "refused protected_entries_exceed_max_entries: merge refused:" in doc
    assert "tardigrade corpus: merge refused:" not in doc
    assert "Pass either\n`--profile` or `--working`" in doc or "--profile` or `--working`" in doc
    assert "base campaign profile or a" in doc


# ---------------------------------------------------------------------------
# Item 267: Sidecar cleanup and umask-respecting file modes
# ---------------------------------------------------------------------------


def test_corpus_delta_and_cli_json_writes_respect_umask(tmp_path: Path) -> None:
    old_umask = os.umask(0o022)
    try:
        corpus_path = tmp_path / "corpus.yaml"
        delta_path = tmp_path / "corpus.yaml.shard-0.delta.yaml"
        json_path = tmp_path / "summary.json"

        base = empty_corpus()
        write_corpus_atomic(corpus_path, base)
        write_delta_atomic(
            delta_path,
            make_delta(base, [], [], provenance=_shard_provenance(0, shard_count=2)),
        )
        cli._write_json_atomic(json_path, {"status": "ok"})

        for written in (corpus_path, delta_path, json_path):
            mode = stat.S_IMODE(written.stat().st_mode)
            assert mode == 0o644, f"{written.name} had mode {oct(mode)}, expected 0o644"
    finally:
        os.umask(old_umask)


def test_cleanup_state_search_sidecars_complete_vs_incomplete(tmp_path: Path) -> None:
    report_path = tmp_path / "run1.json"
    partial_path = tmp_path / "run1.partial.json"
    checkpoint_path = tmp_path / "run1.checkpoint.json"
    journal_path = Path(checkpoint_journal_path(checkpoint_path))

    # 1. Complete search: removes both .partial.json and .checkpoint.json (+ journal).
    report_path.write_text('{"verdict": "PASS"}\n', encoding="utf-8")
    partial_path.write_text('{"partial": true}\n', encoding="utf-8")
    checkpoint_path.write_text('{"version": 1}\n', encoding="utf-8")
    journal_path.write_text('{"record_type": "base"}\n', encoding="utf-8")

    audit_bootloader._cleanup_state_search_sidecars(
        SimpleNamespace(output=str(report_path), keep_run_artifacts=False),
        {"recovery_state_search": {"complete": True, "stopped_reason": "complete"}},
    )
    assert report_path.is_file()
    assert not partial_path.exists()
    assert not checkpoint_path.exists()
    assert not journal_path.exists()

    # 2. Incomplete search (stopped early): removes .partial.json, keeps .checkpoint.json.
    partial_path.write_text('{"partial": true}\n', encoding="utf-8")
    checkpoint_path.write_text('{"version": 1}\n', encoding="utf-8")
    audit_bootloader._cleanup_state_search_sidecars(
        SimpleNamespace(output=str(report_path), keep_run_artifacts=False),
        {"recovery_state_search": {"complete": False, "stopped_reason": "max_new_states"}},
    )
    assert not partial_path.exists()
    assert checkpoint_path.is_file()

    # 3. Complete search with --keep-run-artifacts: removes .partial.json, keeps .checkpoint.json.
    partial_path.write_text('{"partial": true}\n', encoding="utf-8")
    audit_bootloader._cleanup_state_search_sidecars(
        SimpleNamespace(output=str(report_path), keep_run_artifacts=True),
        {"recovery_state_search": {"complete": True, "stopped_reason": "complete"}},
    )
    assert not partial_path.exists()
    assert checkpoint_path.is_file()
