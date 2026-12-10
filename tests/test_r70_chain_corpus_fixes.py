# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for round 70 items 450, 451, 452, 453, and 454."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_bootloader  # noqa: E402
import audit_report  # noqa: E402
import chain_corpus  # noqa: E402
import profile_loader  # noqa: E402
import profile_schema  # noqa: E402
from tests.test_chain_corpus import (  # noqa: E402
    corpus_entry,
    key_chain,
    row,
)


# ---------------------------------------------------------------------------
# Item 450: Replay rotation across runs + complete-search zero-deferred gate
# ---------------------------------------------------------------------------


def test_item_450_150_entry_corpus_rotates_replay_window_across_runs() -> None:
    entries = []
    for idx in range(150):
        keys = key_chain(function=f"fn_{idx:03d}", indices=(idx + 1,))
        entry = corpus_entry(
            keys,
            outcome="pass" if idx < 120 else "fail",
            ever_passed=(idx < 120),
            purposes=["boundary"] if idx < 120 else ["failure"],
        )
        entry["state_identity"] = f"{idx + 1:064x}"
        entries.append(entry)
    corpus = chain_corpus.normalize_corpus(
        {"schema_version": 1, "entries": entries, "retired": []}
    )

    # Run 1: default cap = 100 replays the first 100 and defers the remaining 50.
    order1 = chain_corpus.replay_schedule_order(corpus["entries"])
    replayed1 = order1[:100]
    deferred1 = order1[100:]
    rows1 = []
    records1 = []
    for entry in replayed1:
        r = row(entry["keys"], entry=entry["id"], outcome="success")
        r["corpus_replay_step"] = True
        r["corpus_replay"]["final"] = True
        r["corpus_replay"]["resolutions"] = [{"status": "exact", "observed_key": entry["keys"][0]}]
        rows1.append(r)
        records1.append({
            "entry_id": entry["id"],
            "status": "replayed",
            "resolved_keys": entry["keys"],
            "resolutions": [{"status": "exact", "observed_key": entry["keys"][0]}],
        })
    for entry in deferred1:
        records1.append({
            "entry_id": entry["id"],
            "status": "deferred",
            "reason": "replay_entry_limit",
        })

    corpus2, _ = chain_corpus.update_corpus(corpus, rows1, records1)
    assert corpus2["replay_generation"] == 1
    deferred1_ids = {e["id"] for e in deferred1}
    replayed1_ids = {e["id"] for e in replayed1}
    # Deferred entries remain untouched (no last_replayed_generation stamped).
    for e in corpus2["entries"]:
        if e["id"] in deferred1_ids:
            assert "last_replayed_generation" not in e
        else:
            assert e["last_replayed_generation"] == 1

    # Run 2: previously deferred 50 entries (including all 30 failing entries) run FIRST.
    order2 = chain_corpus.replay_schedule_order(corpus2["entries"])
    replayed2_ids = {e["id"] for e in order2[:100]}
    assert deferred1_ids <= replayed2_ids
    assert replayed2_ids != replayed1_ids


def test_item_450_complete_state_search_fails_on_deferred_unless_opted_out() -> None:
    sweep_summary = {
        "campaign_integrity": {"complete": True},
        "unclassified_findings": 0,
        "recovery_state_search": {
            "complete": True,
            "stopped_reason": "complete",
            "first_cut_mode": "all",
            "first_cuts_selected": 4,
            "first_cut_states_computed": 4,
            "states_computed": 4,
            "states_booted": 4,
            "states_reused": 0,
            "deeper_cut_states_booted": 0,
            "cross_checks_run": 0,
            "cross_checks_passed": 0,
            "first_cuts_out_of_range": 0,
            "first_cut_programs_out_of_range": 0,
            "first_cut_erases_out_of_range": 0,
            "corpus": {
                "configured": True,
                "entries_available": 150,
                "entries_replayed": 100,
                "entries_not_found": 0,
                "entries_approximate": 0,
                "entries_deferred": 50,
                "replay_boots": 100,
                "replay_boots_counted_in_states_booted": False,
                "replayed_here": True,
            },
        },
    }
    reason = audit_report.complete_state_search_policy_reason(sweep_summary)
    assert reason is not None
    assert "entries_deferred must be zero" in reason

    # Opt-out flag allows deferred entries under the complete-search gate.
    assert (
        audit_report.complete_state_search_policy_reason(
            sweep_summary, allow_deferred_corpus_replay=True
        )
        is None
    )


# ---------------------------------------------------------------------------
# Item 451: Protected not_found stays active & retired revival preserves history
# ---------------------------------------------------------------------------


def test_item_451_boundary_not_found_past_limit_passes_audit_and_reports_protected(
    tmp_path: Path,
) -> None:
    profile = profile_loader.load_profile(
        ROOT / "tests/fixtures/chain_corpus/profile_strict.yaml"
    )
    search = profile.fault_sweep.phase2_fault.state_search
    search.corpus.retain_not_found_runs = 0
    search.corpus.error_on_not_found = False

    boundary = corpus_entry(
        key_chain(function="missing_boundary", indices=(5,)),
        purposes=["boundary"],
    )
    base = dict(chain_corpus.empty_corpus(), entries=[boundary])
    path = tmp_path / "corpus.yaml"
    chain_corpus.write_corpus_atomic(path, base)
    records = [{"entry_id": boundary["id"], "status": "not_found"}]
    rows = [{"recovery_state_search_summary": {"corpus": {"records": records}}}]
    context = {
        "path": path,
        "base": base,
        "config": search.corpus,
        "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }

    report, error = audit_bootloader._finish_chain_corpus(context, profile, rows)
    assert error is None
    assert report.get("refused") in (None, [])
    updated = chain_corpus.load_corpus(path)
    assert len(updated["entries"]) == 1
    assert updated["entries"][0]["id"] == boundary["id"]
    assert updated["entries"][0]["not_found_runs"] == 1
    assert updated["retired"] == []
    detail = report["summary"]["entries"][0]
    assert detail["classification"] == "not_found"
    assert detail["protected"] is True


def test_item_451_retired_ever_passed_rediscovered_failing_reports_regression() -> None:
    keys = key_chain(function="regressed_retired", indices=(7,))
    retired = corpus_entry(keys, outcome="pass", ever_passed=True)
    retired["retired_reason"] = "corpus_size_limit"
    base = dict(chain_corpus.empty_corpus(), retired=[retired])
    failing_row = row(keys, outcome="wrong_image", state="b" * 64)

    updated, summary = chain_corpus.update_corpus(base, [failing_row], [])
    assert updated["retired"] == []
    assert len(updated["entries"]) == 1
    revived = updated["entries"][0]
    assert revived["id"] == retired["id"]
    assert revived["ever_passed"] is True
    assert revived["last_outcome"] == "fail"
    assert revived["last_classification"] == "fails_again_after_passing"
    assert summary["regressed"] == 1
    assert summary["classifications"]["fails_again_after_passing"] == 1


# ---------------------------------------------------------------------------
# Item 452: Protected breakdown buckets match docs
# ---------------------------------------------------------------------------


def test_item_452_protected_breakdown_keys_match_docs() -> None:
    doc = (ROOT / "docs" / "chain-corpus.md").read_text(encoding="utf-8")
    for bucket in chain_corpus.CORPUS_PROTECTED_BREAKDOWN_KEYS:
        assert f"`{bucket}`" in doc
    assert "ever_passed: true" in doc
    assert "new discoveries from the current run" in doc


# ---------------------------------------------------------------------------
# Item 453: Findings-failed shard publishes discoveries (not replay updates)
# ---------------------------------------------------------------------------


def _signed_shard_delta(
    base: dict,
    rows: list,
    records: list,
    *,
    shard_index: int,
    shard_count: int,
    status: str,
) -> dict:
    prov = {
        "firmware_sha256": "1" * 64,
        "campaign_sha256": "2" * 64,
        "shard_index": shard_index,
        "shard_count": shard_count,
        "audit": {
            "status": status,
            "report_sha256": "3" * 64,
        },
    }
    delta = chain_corpus.make_delta(base, rows, records, provenance=prov)
    if status in ("passed", "failed_findings"):
        delta["provenance"]["audit"]["delta_sha256"] = chain_corpus.delta_payload_sha256(
            delta
        )
    return delta


def test_item_453_findings_failed_shard_publishes_discoveries_only(tmp_path: Path) -> None:
    existing_keys = key_chain(function="existing_fn", indices=(1,))
    existing_entry = corpus_entry(existing_keys, outcome="pass", ever_passed=True)
    base = chain_corpus.normalize_corpus(
        {"schema_version": 1, "entries": [existing_entry], "retired": []}
    )

    # Shard 0 passed (replay shard).
    replay_row0 = row(existing_keys, entry=existing_entry["id"], outcome="success")
    replay_row0["corpus_replay_step"] = True
    replay_row0["corpus_replay"]["final"] = True
    replay_row0["corpus_replay"]["resolutions"] = [
        {"status": "exact", "observed_key": existing_keys[0]}
    ]
    rec0 = {
        "entry_id": existing_entry["id"],
        "status": "replayed",
        "resolved_keys": existing_keys,
        "resolutions": [{"status": "exact", "observed_key": existing_keys[0]}],
    }
    delta0 = _signed_shard_delta(
        base, [replay_row0], [rec0], shard_index=0, shard_count=2, status="passed"
    )

    # Shard 1 failed strictly on a new exploration finding (marked failed_findings).
    finding_keys = key_chain(function="new_bug_fn", indices=(9,))
    finding_row1 = row(finding_keys, outcome="wrong_image", state="c" * 64)
    # Include a bogus not_found replay record on shard 1 to prove replay updates from
    # failed_findings shards are ignored while discoveries ARE kept.
    bogus_replay_rec = {"entry_id": existing_entry["id"], "status": "not_found"}
    delta1 = _signed_shard_delta(
        base,
        [finding_row1],
        [bogus_replay_rec],
        shard_index=1,
        shard_count=2,
        status="failed_findings",
    )

    merged, summary = chain_corpus.publish_deltas(
        base,
        [delta0, delta1],
        require_provenance=True,
        expected_shard_count=2,
        expected_replay_shard=0,
    )
    assert summary["refused"] == []
    by_id = {e["id"]: e for e in merged["entries"]}
    finding_id = chain_corpus.entry_id(finding_keys)
    assert finding_id in by_id
    assert "failure" in by_id[finding_id]["purposes"]
    # Existing entry kept shard 0's passing replay (not shard 1's ignored not_found).
    assert by_id[existing_entry["id"]]["not_found_runs"] == 0

    # Also verify _is_findings_only_verdict_failure classifies findings-only vs infra/policy failures.
    finding_payload = {
        "verdict": "FAIL — 1 fault point failed",
        "summary": {"verdict_status": "fail"},
        "runtime_sweep_results": [finding_row1],
    }
    assert (
        audit_bootloader._is_findings_only_verdict_failure(
            finding_payload,
            {"issue_points": 1, "infrastructure_error_points": 0, "timeout_points": 0},
            finding_payload["verdict"],
        )
        is True
    )
    assert (
        audit_bootloader._is_findings_only_verdict_failure(
            finding_payload,
            {"issue_points": 1, "infrastructure_error_points": 1, "timeout_points": 0},
            "FAIL — 1 infrastructure error",
        )
        is False
    )
    assert (
        audit_bootloader._is_findings_only_verdict_failure(
            {"verdict": "FAIL — chain corpus regression", "summary": {"chain_corpus": {"policy_failure": "regression"}}},
            {"issue_points": 1, "infrastructure_error_points": 0, "timeout_points": 0},
            "FAIL — chain corpus regression",
        )
        is False
    )

    # Verify publish-shard --siblings gathers failed_findings siblings cleanly.
    p0 = tmp_path / "chains.yaml.shard-0.delta.yaml"
    p1 = tmp_path / "chains.yaml.shard-1.delta.yaml"
    chain_corpus.write_delta_atomic(p0, delta0)
    chain_corpus.write_delta_atomic(p1, delta1)
    paths, deltas, skipped = chain_corpus.gather_compatible_sibling_deltas(p0, delta0)
    assert skipped == []
    assert len(paths) == 2 and len(deltas) == 2


# ---------------------------------------------------------------------------
# Item 454: state_search.corpus schema reference matches loader types & defaults
# ---------------------------------------------------------------------------


def test_item_454_corpus_schema_reference_matches_loader() -> None:
    defaults = profile_loader.ChainCorpusConfig()
    section = next(
        s
        for s in profile_schema.PROFILE_SECTIONS
        if s.section_id == "fault_sweep.phase2_fault.state_search.corpus"
    )
    fields = {f.name: f for f in section.fields}

    assert fields["replay_max_entries"].type == "int (>= 0)"
    assert fields["replay_max_entries"].default == f"`{defaults.replay_max_entries}`"

    assert fields["max_entries"].type == "int (> 0)"
    assert fields["max_entries"].default == f"`{defaults.max_entries}`"

    assert fields["retain_not_found_runs"].type == "int (>= 0)"
    assert fields["retain_not_found_runs"].default == f"`{defaults.retain_not_found_runs}`"

    assert fields["replay_shard"].type == "int (>= 0) | `all`"
    assert fields["replay_shard"].default == f"`{defaults.replay_shard}`"

    assert fields["error_on_deferred"].type == "bool"
    assert "`false`" in fields["error_on_deferred"].default
    assert "`replay_only`" in fields["error_on_deferred"].default

    assert fields["seed_chains"].type == "list<string>"
    assert fields["seed_chains"].default == "`[]`"

    # Confirm loader itself accepts replay_max_entries=0 and replay_shard="all" and int.
    assert profile_loader.ChainCorpusConfig(replay_max_entries=0).replay_max_entries == 0
    assert profile_loader.ChainCorpusConfig(replay_shard="all").replay_shard == "all"
    assert profile_loader.ChainCorpusConfig(replay_shard=2).replay_shard == 2
