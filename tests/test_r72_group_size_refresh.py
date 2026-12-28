# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 72 item 490: group_size-only corpus hint refresh."""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import audit_bootloader  # noqa: E402
from chain_corpus import (  # noqa: E402
    CorpusPublishRefused,
    corpus_history_refusals,
    corpus_policy_failure,
    corpus_policy_refusals,
    empty_corpus,
    load_corpus,
    make_delta,
    publish_deltas,
    supersede_corpus_entry,
    update_corpus,
    write_corpus_atomic,
)
from chain_keys import TraceKeys, cut_keys, entry_id  # noqa: E402
from merge_state_search import merge_corpus_reports  # noqa: E402
from profile_loader import (  # noqa: E402
    ChainCorpusConfig,
    ExpectConfig,
    RecoveryStateSearchConfig,
    load_profile,
)


def _trace_keys_for_target(
    callers: list[str],
    *,
    offset: int = 0x100,
    start_index: int = 0,
    prefix_frame: str = "writer",
) -> list[dict]:
    ops = [
        {
            "kind": "write",
            "write_index": start_index + idx + 1,
            "operation_index": start_index + idx,
            "sequence": start_index + idx,
            "offset": offset,
            "width": 4,
            "value": idx + 1,
        }
        for idx in range(len(callers))
    ]
    return cut_keys(
        ops,
        [(prefix_frame, caller) for caller in callers],
        0x1000,
        (("store", 0x1000, 0x3000),),
    )


def _strip_stability_hints(key: dict) -> dict:
    return {
        field: copy.deepcopy(value)
        for field, value in key.items()
        if field not in {"group_size_hint", "call_chain_occurrence_hint"}
    }


def _replay_row(
    keys: list[dict],
    *,
    outcome: str = "wrong_image",
    entry: str,
    state: str = "a" * 64,
) -> dict:
    cuts = [
        {
            "operation": key["kind"],
            "operation_index": key["index_hint"],
            "trace_sequence": key["index_hint"],
            "corpus_key": copy.deepcopy(key),
        }
        for key in keys
    ]
    return {
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": outcome,
        "boot_slot": "exec",
        "recovery_state_search": {
            "chain": {"cuts": cuts},
            "state_identity": state,
        },
        "corpus_replay_step": True,
        "corpus_replay": {"entry_id": entry, "final": True},
    }


def _resolve_chain(
    recorded_keys: list[dict],
    traces: list[list[dict]],
) -> tuple[list[dict], list[dict]]:
    resolutions = []
    observed_keys = []
    for key, trace in zip(recorded_keys, traces):
        res = TraceKeys(trace).resolve(key)
        assert res["status"] in {"exact", "approximate"}, res
        observed = copy.deepcopy(res["observed"])
        observed_keys.append(observed)
        entry_res = {"status": res["status"], "observed_key": observed}
        if "differences" in res:
            entry_res["differences"] = list(res["differences"])
        resolutions.append(entry_res)
    return resolutions, observed_keys


def _base_entry(
    keys: list[dict],
    *,
    purposes: list[str] | None = None,
    outcome: str = "fail",
    ever_passed: bool = False,
) -> dict:
    sig = (
        {"outcome": "success", "issue_reasons": []}
        if outcome == "pass"
        else {"outcome": "wrong_image", "issue_reasons": ["boot_outcome"]}
    )
    return {
        "id": entry_id(keys),
        "keys": copy.deepcopy(keys),
        "purposes": list(purposes or ["boundary"]),
        "last_outcome": outcome,
        "last_classification": "still_passes" if outcome == "pass" else "fails_the_same_way",
        "ever_passed": ever_passed,
        "pass_streak": 1 if outcome == "pass" else 0,
        "failure_streak": 0 if outcome == "pass" else 1,
        "not_found_runs": 0,
        "signature": sig,
        "signature_version": 2,
    }


# ---------------------------------------------------------------------------
# Proof Test 1: Minimal reproduction (group shrinks 3 -> 2 on two-cut chain)
# ---------------------------------------------------------------------------


def test_item490_minimal_repro_group_shrink_refreshes_hint_and_next_replay_is_exact() -> None:
    """Two-cut chain refreshed via replay_only on FW A refreshes cleanly when FW B drops fill_b."""
    cut0_trace = _trace_keys_for_target(["header_write"], offset=0x80, start_index=0)
    fw_a_cut1_trace = _trace_keys_for_target(
        ["fill_a", "fill_b", "commit"], offset=0x100, start_index=1
    )
    fw_b_cut1_trace = _trace_keys_for_target(
        ["fill_a", "commit"], offset=0x100, start_index=1
    )

    # Step 1: Legacy unhinted two-cut entry whose second cut is fill_a (occurrence 1 of T).
    legacy_keys = [
        _strip_stability_hints(cut0_trace[0]),
        _strip_stability_hints(fw_a_cut1_trace[0]),
    ]
    entry = _base_entry(legacy_keys, purposes=["boundary"], outcome="pass", ever_passed=True)
    eid = entry["id"]
    base = dict(empty_corpus(), entries=[entry])

    # Step 2: replay_only: true on FW A adds group_size_hint=3 and call_chain_occurrence_hint=1.
    res_a, obs_a = _resolve_chain(entry["keys"], [cut0_trace, fw_a_cut1_trace])
    assert [r["status"] for r in res_a] == ["exact", "exact"]
    rec_a = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "pass",
        "resolved_keys": obs_a,
        "resolutions": res_a,
    }
    after_a, summary_a = update_corpus(
        base,
        [_replay_row(obs_a, outcome="success", entry=eid)],
        [rec_a],
        exact_replay_keys_only=True,
    )
    assert after_a["entries"][0]["id"] == eid
    assert after_a["entries"][0]["keys"][1]["group_size_hint"] == 3
    assert after_a["entries"][0]["keys"][1]["call_chain_occurrence_hint"] == 1
    assert summary_a["group_size_refreshed"] == []
    assert corpus_history_refusals(base, after_a, [rec_a], exact_replay_keys_only=True) == []

    # Step 3: FW B drops fill_b -> fill_a is still occurrence 1, group_size shrinks 3 -> 2.
    res_b, obs_b = _resolve_chain(after_a["entries"][0]["keys"], [cut0_trace, fw_b_cut1_trace])
    assert res_b[0]["status"] == "exact"
    assert res_b[1]["status"] == "approximate"
    assert res_b[1]["differences"] == ["group_size"]
    rec_b = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "pass",
        "resolved_keys": obs_b,
        "resolutions": res_b,
    }
    after_b, summary_b = update_corpus(
        after_a,
        [_replay_row(obs_b, outcome="success", entry=eid)],
        [rec_b],
        exact_replay_keys_only=True,
    )

    stored_b = after_b["entries"][0]
    assert stored_b["id"] == eid
    assert stored_b["keys"][0]["group_size_hint"] == 1
    assert stored_b["keys"][1]["group_size_hint"] == 2
    assert stored_b["keys"][1]["index_hint"] == legacy_keys[1]["index_hint"]
    assert stored_b["ever_passed"] is True
    assert stored_b["last_outcome"] == "pass"
    assert stored_b["last_classification"] == "still_passes"
    assert stored_b["pass_streak"] == 3
    assert summary_b["classifications"] == {"still_passes": 1}
    assert "approximate" not in summary_b["entries"][0]
    assert summary_b["group_size_refreshed"] == [{
        "entry_id": eid,
        "cuts": [{"cut_index": 1, "old_group_size": 3, "new_group_size": 2}],
    }]
    assert corpus_history_refusals(after_a, after_b, [rec_b], exact_replay_keys_only=True) == []

    # Step 4: Next replay against FW B resolves 100% exact.
    res_next, obs_next = _resolve_chain(stored_b["keys"], [cut0_trace, fw_b_cut1_trace])
    assert [r["status"] for r in res_next] == ["exact", "exact"]
    rec_next = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "pass",
        "resolved_keys": obs_next,
        "resolutions": res_next,
    }
    after_next, summary_next = update_corpus(
        after_b,
        [_replay_row(obs_next, outcome="success", entry=eid)],
        [rec_next],
        exact_replay_keys_only=True,
    )
    assert summary_next["group_size_refreshed"] == []
    assert corpus_policy_failure(
        summary_next,
        {"error_on_approximate": True},
        [rec_next],
        entries=after_b["entries"],
    ) is None
    assert after_next["entries"][0]["keys"][1]["group_size_hint"] == 2


# ---------------------------------------------------------------------------
# Proof Test 2: Group growing by one (2 -> 3)
# ---------------------------------------------------------------------------


def test_item490_group_growth_refreshes_hint_and_next_replay_is_exact() -> None:
    """A hinted key whose target group grows by one refreshes group_size_hint and resolves exact next run."""
    fw_a_trace = _trace_keys_for_target(["fill_a", "commit"], offset=0x100)
    fw_b_trace = _trace_keys_for_target(["fill_a", "fill_b", "commit"], offset=0x100)

    entry = _base_entry([fw_a_trace[0]], purposes=["failure"], outcome="fail", ever_passed=False)
    eid = entry["id"]
    base = dict(empty_corpus(), entries=[entry])

    res_b, obs_b = _resolve_chain(entry["keys"], [fw_b_trace])
    assert res_b[0]["status"] == "approximate"
    assert res_b[0]["differences"] == ["group_size"]
    rec_b = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "fail",
        "resolved_keys": obs_b,
        "resolutions": res_b,
    }
    updated, summary = update_corpus(
        base, [_replay_row(obs_b, outcome="wrong_image", entry=eid)], [rec_b]
    )

    stored = updated["entries"][0]
    assert stored["id"] == eid
    assert stored["keys"][0]["group_size_hint"] == 3
    assert stored["ever_passed"] is False
    assert stored["last_outcome"] == "fail"
    assert stored["last_classification"] == "fails_the_same_way"
    assert summary["group_size_refreshed"] == [{
        "entry_id": eid,
        "cuts": [{"cut_index": 0, "old_group_size": 2, "new_group_size": 3}],
    }]
    assert corpus_history_refusals(base, updated, [rec_b]) == []

    # Next replay resolves exact.
    res_next, _ = _resolve_chain(stored["keys"], [fw_b_trace])
    assert res_next[0]["status"] == "exact"


# ---------------------------------------------------------------------------
# Proof Test 3: group_size + occurrence -> keys unchanged, supersede eligible
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("purposes", [["seed", "boundary"], ["failure"]])
def test_item490_group_size_plus_occurrence_keeps_keys_and_allows_supersede(
    purposes: list[str],
) -> None:
    """Combined group_size + occurrence differences keep committed keys and stay supersede-eligible."""
    fw_a_cut0 = _trace_keys_for_target(["fill_a", "fill_b", "commit"], offset=0x100, start_index=0)
    fw_b_cut0 = _trace_keys_for_target(["fill_a", "commit"], offset=0x100, start_index=0)

    # Cut 0 is fill_a (group_size 3 -> 2 only); cut 1 is commit (group shrinks AND occurrence 3 -> 2).
    committed_keys = [fw_a_cut0[0], fw_a_cut0[2]]
    entry = _base_entry(committed_keys, purposes=purposes, outcome="fail", ever_passed=False)
    eid = entry["id"]
    base = dict(empty_corpus(), entries=[entry])

    res_b, obs_b = _resolve_chain(committed_keys, [fw_b_cut0, fw_b_cut0])
    assert res_b[0]["differences"] == ["group_size"]
    assert "occurrence" in res_b[1]["differences"]
    # Also verify explicit combined differences=["group_size", "occurrence"] on cut 1.
    res_b[1]["differences"] = ["group_size", "occurrence"]
    rec_b = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "fail",
        "resolved_keys": obs_b,
        "resolutions": res_b,
    }
    updated, summary = update_corpus(
        base, [_replay_row(obs_b, outcome="success", entry=eid)], [rec_b]
    )

    stored = updated["entries"][0]
    assert stored["id"] == eid
    # Neither cut's keys are changed (cut 0's group_size_hint stays 3 too).
    assert stored["keys"] == committed_keys
    assert stored["last_outcome"] == "fail"
    assert stored["ever_passed"] is False
    assert summary["group_size_refreshed"] == []
    assert summary["entries"][0]["approximate"] is True
    # accept_group_size_change must NOT accept combined group_size + occurrence.
    assert "approximate resolution" in (
        corpus_policy_failure(
            summary,
            {"error_on_approximate": True, "accept_group_size_change": True},
            [rec_b],
            entries=base["entries"],
        )
        or ""
    )

    if "seed" in purposes or "boundary" in purposes:
        superseded, sup_summary = supersede_corpus_entry(
            updated,
            eid,
            obs_b,
            reason="fill_b removed so commit moved from occurrence 3 to 2",
            force=False,
        )
        assert sup_summary["superseded"][0]["entry_id"] == eid
        assert sup_summary["superseded"][0]["forced"] is False
        assert superseded["entries"][0]["id"] == entry_id(obs_b)


# ---------------------------------------------------------------------------
# Proof Test 4: group_size + call_chain -> keys unchanged, stays approximate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("purposes", [["boundary"], ["failure"]])
def test_item490_group_size_plus_call_chain_keeps_keys_and_stays_approximate(
    purposes: list[str],
) -> None:
    """Combined group_size + call_chain differences keep keys unchanged and remain approximate."""
    fw_a_cut0 = _trace_keys_for_target(["fill_a", "fill_b", "commit"], offset=0x100, start_index=0)
    fw_b_cut0 = _trace_keys_for_target(["fill_a", "commit"], offset=0x100, start_index=0)
    fw_a_cut1 = _trace_keys_for_target(["old_helper"], offset=0x200, start_index=5)
    fw_b_cut1 = _trace_keys_for_target(["new_helper"], offset=0x200, start_index=5)

    committed_keys = [fw_a_cut0[0], fw_a_cut1[0]]
    entry = _base_entry(committed_keys, purposes=purposes, outcome="fail", ever_passed=False)
    eid = entry["id"]
    base = dict(empty_corpus(), entries=[entry])

    res_b, obs_b = _resolve_chain(committed_keys, [fw_b_cut0, fw_b_cut1])
    assert res_b[0]["differences"] == ["group_size"]
    assert res_b[1]["differences"] == ["call_chain"]
    rec_b = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "fail",
        "resolved_keys": obs_b,
        "resolutions": res_b,
    }
    updated, summary = update_corpus(
        base, [_replay_row(obs_b, outcome="success", entry=eid)], [rec_b]
    )

    stored = updated["entries"][0]
    assert stored["id"] == eid
    assert stored["keys"] == committed_keys
    assert stored["last_outcome"] == "fail"
    assert stored["ever_passed"] is False
    assert summary["group_size_refreshed"] == []
    assert summary["entries"][0]["approximate"] is True
    assert "approximate resolution" in (
        corpus_policy_failure(
            summary,
            {"error_on_approximate": True, "accept_group_size_change": True},
            [rec_b],
            entries=base["entries"],
        )
        or ""
    )


# ---------------------------------------------------------------------------
# Proof Test 5: error_on_approximate gating + accept_group_size_change opt-in
#               across unsharded audit, publish_deltas, merge_state_search, profile
# ---------------------------------------------------------------------------


def test_item490_error_on_approximate_and_accept_group_size_change_opt_in(
    tmp_path: Path,
) -> None:
    """With error_on_approximate: true, refresh fails without opt-in and publishes with opt-in."""
    fw_a_trace = _trace_keys_for_target(["fill_a", "fill_b", "commit"], offset=0x100)
    fw_b_trace = _trace_keys_for_target(["fill_a", "commit"], offset=0x100)

    entry = _base_entry([fw_a_trace[0]], purposes=["boundary"], outcome="pass", ever_passed=True)
    eid = entry["id"]
    base = dict(empty_corpus(), entries=[entry])

    corpus_path = tmp_path / "chains.yaml"
    write_corpus_atomic(corpus_path, base)

    res_b, obs_b = _resolve_chain(entry["keys"], [fw_b_trace])
    assert res_b[0]["differences"] == ["group_size"]
    rec_b = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "pass",
        "resolved_keys": obs_b,
        "resolutions": res_b,
    }
    row_b = _replay_row(obs_b, outcome="success", entry=eid)
    row_b["recovery_state_search_summary"] = {
        "corpus": {
            "entries_available": 1,
            "entries_replayed": 1,
            "entries_not_found": 0,
            "entries_deferred": 0,
            "records": [rec_b],
        }
    }

    def _run_finish(
        *,
        accept_group_size_change: bool,
        replay_only: bool = True,
        replay_row: dict = row_b,
    ):
        corpus_cfg = ChainCorpusConfig(
            path=str(corpus_path),
            error_on_approximate=True,
            accept_group_size_change=accept_group_size_change,
        )
        search_cfg = RecoveryStateSearchConfig(
            enabled=True,
            replay_only=replay_only,
            corpus=corpus_cfg,
        )
        profile = SimpleNamespace(
            fault_sweep=SimpleNamespace(
                phase2_fault=SimpleNamespace(state_search=search_cfg)
            ),
            expect=ExpectConfig(),
        )
        file_sha = audit_bootloader._chain_corpus_file_sha256(corpus_path)
        ctx = {
            "path": corpus_path,
            "output_path": corpus_path,
            "base": load_corpus(corpus_path),
            "config": corpus_cfg,
            "search": search_cfg,
            "file_sha256": file_sha,
            "input_sha256": file_sha,
            "checkpoint_path": None,
        }
        return audit_bootloader._finish_chain_corpus(
            ctx, profile, [copy.deepcopy(replay_row)]
        )

    # 1. Without opt-in: error_on_approximate fails, target corpus stays at group_size_hint=3,
    #    and .rejected.yaml carries the candidate with refreshed group_size_hint=2.
    report_fail, err_fail = _run_finish(accept_group_size_change=False)
    assert err_fail is not None and "approximate resolution" in err_fail
    assert report_fail["policy"]["error_on_approximate"] is True
    assert report_fail["policy"]["accept_group_size_change"] is False
    assert report_fail["policy_failure"] == err_fail
    assert report_fail["summary"]["group_size_refreshed"] == [{
        "entry_id": eid,
        "cuts": [{"cut_index": 0, "old_group_size": 3, "new_group_size": 2}],
    }]
    assert load_corpus(corpus_path)["entries"][0]["keys"][0]["group_size_hint"] == 3
    rejected = corpus_path.with_name("chains.rejected.yaml")
    assert rejected.is_file()
    assert load_corpus(rejected)["entries"][0]["keys"][0]["group_size_hint"] == 2

    # 2. With corpus.accept_group_size_change: true: passes and publishes group_size_hint=2.
    report_ok, err_ok = _run_finish(accept_group_size_change=True)
    assert err_ok is None
    assert report_ok["policy"]["accept_group_size_change"] is True
    assert "policy_failure" not in report_ok
    assert report_ok["summary"]["group_size_refreshed"] == [{
        "entry_id": eid,
        "cuts": [{"cut_index": 0, "old_group_size": 3, "new_group_size": 2}],
    }]
    published_on_disk = load_corpus(corpus_path)
    assert published_on_disk["entries"][0]["keys"][0]["group_size_hint"] == 2

    # 2b. Next run against FW B with opt-in removed resolves exact and passes error_on_approximate.
    res_next, obs_next = _resolve_chain(
        published_on_disk["entries"][0]["keys"], [fw_b_trace]
    )
    assert res_next[0]["status"] == "exact"
    rec_next = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "pass",
        "resolved_keys": obs_next,
        "resolutions": res_next,
    }
    row_next = _replay_row(obs_next, outcome="success", entry=eid)
    row_next["recovery_state_search_summary"] = {
        "corpus": {
            "entries_available": 1,
            "entries_replayed": 1,
            "entries_not_found": 0,
            "entries_deferred": 0,
            "records": [rec_next],
        }
    }
    report_next, err_next = _run_finish(
        accept_group_size_change=False, replay_row=row_next
    )
    assert err_next is None
    assert report_next["entries_approximate"] == 0
    assert report_next["summary"]["group_size_refreshed"] == []

    # 3. Sharded publish_deltas + merge_corpus_reports also respect accept_group_size_change.
    delta = make_delta(base, [row_b], [rec_b])
    with pytest.raises(CorpusPublishRefused) as exc_info:
        publish_deltas(base, [delta], policy={"error_on_approximate": True})
    assert exc_info.value.report["refused"][0]["rule"] == "error_on_approximate"

    published, pub_report = publish_deltas(
        base,
        [delta],
        policy={"error_on_approximate": True, "accept_group_size_change": True},
    )
    assert pub_report["status"] == "published"
    assert published["entries"][0]["keys"][0]["group_size_hint"] == 2
    assert pub_report["group_size_refreshed"] == [{
        "entry_id": eid,
        "cuts": [{"cut_index": 0, "old_group_size": 3, "new_group_size": 2}],
    }]

    shard_report = {
        "summary": {
            "chain_corpus": {
                "base_sha256": "abc",
                "replay_shard": 0,
                "replayed_here": True,
                "policy": {
                    "error_on_regression": False,
                    "error_on_different_failure": False,
                    "error_on_not_found": False,
                    "error_on_deferred": False,
                    "error_on_approximate": True,
                    "accept_group_size_change": True,
                },
                "entry_cut_counts": {eid: 1},
                "records": [rec_b],
                "summary": pub_report["merge_summary"],
            }
        }
    }
    merged_corpus, merge_err = merge_corpus_reports([shard_report], exploration_boots=0)
    assert merge_err is None
    assert "policy_failure" not in merged_corpus

    # 4. Incomplete resolutions STILL fail error_on_approximate even with accept_group_size_change.
    bad_record = {
        "entry_id": eid,
        "status": "replayed",
        "resolved_keys": [],
        "resolutions": [],
    }
    bad_refusals = corpus_policy_refusals(
        pub_report["merge_summary"],
        {"error_on_approximate": True, "accept_group_size_change": True},
        [bad_record],
        entries=base["entries"],
    )
    assert bad_refusals and bad_refusals[0]["rule"] == "error_on_approximate"


def test_item490_profile_loader_parses_accept_group_size_change(tmp_path: Path) -> None:
    """Profile YAML parses state_search.corpus.accept_group_size_change and rejects non-bools."""
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        """\
schema_version: 1
name: group_size_opt_in
description: test
platform: platforms/stm32f4_fast.repl
flash_backend: faultFlash
bootloader:
  elf: examples/vulnerable_ota/firmware.elf
  entry: 0x08000000
memory:
  sram: { start: 0x20000000, end: 0x20020000 }
  slots:
    exec: { base: 0x08020000, size: 0x20000 }
    staging: { base: 0x08040000, size: 0x20000 }
fault_sweep:
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      corpus:
        path: chains.yaml
        error_on_approximate: true
        accept_group_size_change: true
""",
        encoding="utf-8",
    )
    loaded = load_profile(profile_path, repo_root=ROOT)
    corpus = loaded.fault_sweep.phase2_fault.state_search.corpus
    assert corpus.error_on_approximate is True
    assert corpus.accept_group_size_change is True
    assert corpus.to_runtime_dict()["accept_group_size_change"] is True
