# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 69 items 430, 431, 470, and 471."""

from __future__ import annotations

import ast
import base64
import copy
import json
import sys
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import audit_bootloader  # noqa: E402
import chain_corpus  # noqa: E402
import report_enums  # noqa: E402
from audit_report import compute_verdict, summarize_runtime_sweep  # noqa: E402
from chain_corpus import (  # noqa: E402
    corpus_history_refusals,
    corpus_policy_failure,
    empty_corpus,
    replay_classification,
    result_signature,
    update_corpus,
    write_corpus_atomic,
)
from chain_keys import TraceKeys, cut_keys, entry_id  # noqa: E402
from concurrent_state_search import run_concurrent_state_search  # noqa: E402
from profile_loader import (  # noqa: E402
    ChainCorpusConfig,
    ExpectConfig,
    RecoveryStateSearchConfig,
)
from recovery_search import (  # noqa: E402
    RecoverySearchError,
    build_first_cut_selection_error_result,
    select_first_cut_operations,
)
from recovery_state import PersistentState  # noqa: E402
from tests.test_parallel_corpus_replay import _ParallelReplayWorker  # noqa: E402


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
    assert summary["entries"][0]["classification"] == "fails_again_after_passing"
    assert summary["group_size_refreshed"] == [{
        "entry_id": eid,
        "cuts": [{"cut_index": 0, "old_group_size": 2, "new_group_size": 3}],
    }]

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
    assert updated["entries"][0]["last_outcome"] == "fail"
    assert corpus_history_refusals(base, updated, [record]) == []

    # Non-group_size approximate replay (call_chain) still grades against committed
    # history with approximate=True while leaving committed keys/history untouched.
    alt_trace = _same_target_trace(["other_caller"] * 2)
    alt_res = TraceKeys(alt_trace).resolve(recorded_key)
    assert alt_res["status"] == "approximate"
    assert alt_res["differences"] == ["call_chain"]
    alt_fail = _replay_row([alt_trace[0]], outcome="hard_fault", entry=eid)
    alt_rec = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "pass",
        "resolved_keys": [alt_trace[0]],
        "resolutions": [dict(alt_res, observed_key=alt_trace[0])],
    }
    alt_updated, alt_summary = update_corpus(base, [alt_fail], [alt_rec])
    assert alt_summary["classifications"] == {"fails_again_after_passing": 1}
    assert alt_summary["regressed"] == 1
    assert alt_summary["entries"][0]["approximate"] is True
    assert alt_summary["group_size_refreshed"] == []
    assert alt_updated["entries"][0]["keys"] == [recorded_key]
    assert alt_updated["entries"][0]["last_outcome"] == "pass"
    assert corpus_policy_failure(
        alt_summary, {"error_on_regression": True}, [alt_rec]
    ) == "fails again after passing"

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


def test_unversioned_signature_recorded_with_row_level_codes_replays_as_same_failure() -> None:
    trace = _same_target_trace(["stable"])
    key = trace[0]
    eid = entry_id([key])
    replay_row = _replay_row([key], outcome="hard_fault", entry=eid)
    replay_row["corpus_replay_step"] = True
    replay_row["fault_class"] = "unrecoverable"
    replay_row["finding_codes"] = ["torn_word_read"]

    # Record the failure as a discovery, then drop signature_version: entries
    # written after row-level finding_codes joined the signature and before
    # signature_version existed hold this signature with no version.
    discovery_row = copy.deepcopy(replay_row)
    del discovery_row["corpus_replay_step"]
    del discovery_row["corpus_replay"]
    recorded, _ = update_corpus(empty_corpus(), [discovery_row], [])
    (entry,) = recorded["entries"]
    assert entry["id"] == eid
    assert entry["signature"]["finding_codes"] == ["torn_word_read"]
    assert entry.pop("signature_version") == chain_corpus.SIGNATURE_VERSION
    base = dict(empty_corpus(), entries=[entry])
    record = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "fail",
        "resolved_keys": [key],
        "resolutions": [{"status": "exact", "observed_key": key}],
    }
    policy = {"error_on_different_failure": True}

    # Unsharded update: the same failure, and the entry gains the version.
    updated, summary = update_corpus(base, [replay_row], [record])
    assert summary["classifications"] == {"fails_the_same_way": 1}
    assert corpus_policy_failure(
        summary, policy, [record], entries=base["entries"]
    ) is None
    (stored,) = updated["entries"]
    assert stored["signature"] == entry["signature"]
    assert stored["signature_version"] == chain_corpus.SIGNATURE_VERSION

    # Shard delta publication applies the same comparison.
    delta = chain_corpus.make_delta(base, [replay_row], [record])
    published, publication = chain_corpus.publish_deltas(
        base, [delta], policy=policy
    )
    assert publication["status"] == "published"
    assert published["entries"] == updated["entries"]

    # A changed or missing row-level code is still a different failure.
    for codes in (["ecc_uncorrectable"], None):
        changed_row = copy.deepcopy(replay_row)
        if codes is None:
            del changed_row["finding_codes"]
        else:
            changed_row["finding_codes"] = codes
        _, changed_summary = update_corpus(base, [changed_row], [record])
        assert changed_summary["classifications"] == {"fails_differently": 1}
        assert corpus_policy_failure(
            changed_summary, policy, [record], entries=base["entries"]
        ) == "fails differently"


# ---------------------------------------------------------------------------
# Item 470: First-cut key selection failure before corpus replay
# ---------------------------------------------------------------------------


def _item470_fixture():
    flash_base = 0x10100000
    initial = PersistentState.from_bytes(
        bytearray([0x00] * 512), name="nvm", base_address=flash_base
    )
    # Three writes in the same group (group_size_hint=3) plus a fourth write at offset 128.
    cal_ops = [
        {
            "kind": "write",
            "operation": "write",
            "write_index": 1,
            "operation_index": 0,
            "trace_sequence": 0,
            "region": "nvm",
            "offset": 64,
            "width": 4,
            "value": 0x11111111,
            "completed_value": 0x11111111,
            "pc": "0x10000010",
            "call_context": "0x10000010@0x10000000",
            "corpus_key": {
                "kind": "write",
                "function": "put_word",
                "call_chain": ["put_range", "table_insert"],
                "target": {"range": "store", "offset": 64},
                "occurrence": 1,
                "call_chain_occurrence_hint": 1,
                "group_size_hint": 3,
                "index_hint": 0,
            },
        },
        {
            "kind": "write",
            "operation": "write",
            "write_index": 2,
            "operation_index": 1,
            "trace_sequence": 1,
            "region": "nvm",
            "offset": 64,
            "width": 4,
            "value": 0x22222222,
            "completed_value": 0x22222222,
            "pc": "0x10000010",
            "call_context": "0x10000010@0x10000000",
            "corpus_key": {
                "kind": "write",
                "function": "put_word",
                "call_chain": ["put_range", "table_insert"],
                "target": {"range": "store", "offset": 64},
                "occurrence": 2,
                "call_chain_occurrence_hint": 2,
                "group_size_hint": 3,
                "index_hint": 1,
            },
        },
        {
            "kind": "write",
            "operation": "write",
            "write_index": 3,
            "operation_index": 2,
            "trace_sequence": 2,
            "region": "nvm",
            "offset": 64,
            "width": 4,
            "value": 0x33333333,
            "completed_value": 0x33333333,
            "pc": "0x10000010",
            "call_context": "0x10000010@0x10000000",
            "corpus_key": {
                "kind": "write",
                "function": "put_word",
                "call_chain": ["put_range", "table_insert"],
                "target": {"range": "store", "offset": 64},
                "occurrence": 3,
                "call_chain_occurrence_hint": 3,
                "group_size_hint": 3,
                "index_hint": 2,
            },
        },
        {
            "kind": "write",
            "operation": "write",
            "write_index": 4,
            "operation_index": 3,
            "trace_sequence": 3,
            "region": "nvm",
            "offset": 128,
            "width": 4,
            "value": 0x44444444,
            "completed_value": 0x44444444,
            "pc": "0x10000020",
            "call_context": "0x10000020@0x10000000",
            "corpus_key": {
                "kind": "write",
                "function": "put_word",
                "call_chain": ["put_range", "table_commit"],
                "target": {"range": "store", "offset": 128},
                "occurrence": 1,
                "call_chain_occurrence_hint": 1,
                "group_size_hint": 1,
                "index_hint": 3,
            },
        },
    ]
    key_a = copy.deepcopy(cal_ops[0]["corpus_key"])
    key_b = copy.deepcopy(cal_ops[3]["corpus_key"])
    entries = [
        {
            "id": entry_id([key_a]),
            "keys": [key_a],
            "purposes": ["boundary"],
            "last_outcome": "pass",
            "ever_passed": True,
            "signature_version": 2,
            "signature": {"outcome": "success", "issue_reasons": []},
        },
        {
            "id": entry_id([key_b]),
            "keys": [key_b],
            "purposes": ["boundary"],
            "last_outcome": "pass",
            "ever_passed": True,
            "signature_version": 2,
            "signature": {"outcome": "success", "issue_reasons": []},
        },
    ]
    return flash_base, initial, cal_ops, entries


def _run_item470_concurrent(num_workers: int, group_size_hint: int):
    flash_base, initial, cal_ops, entries = _item470_fixture()
    events: list[dict] = []
    events_lock = threading.Lock()
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        init_bin = td_path / "initial_state.bin"
        init_bin.write_bytes(bytes(initial.materialize()["nvm"]))
        cal_json = td_path / "calibration_operations.json"
        cal_json.write_text(json.dumps({"operations": cal_ops}), encoding="utf-8")
        corpus_path = td_path / "chains.yaml"
        base_corpus = dict(empty_corpus(), entries=entries)
        write_corpus_atomic(corpus_path, base_corpus)
        corpus_file = td_path / "corpus_envelope.json"
        corpus_file.write_text(
            json.dumps(
                {
                    "entries": entries,
                    "config": {"replay_max_entries": 50, "replay_max_wall_time_s": None},
                }
            ),
            encoding="utf-8",
        )
        ss_cfg = {
            "enabled": True,
            "first_cuts": {
                "mode": "keys",
                "fault_types": ["power_loss"],
                "keys": [
                    {
                        "kind": "write",
                        "function": "put_word",
                        "call_chain": ["put_range", "table_insert"],
                        "target": {"range": "store", "offset": 64},
                        "occurrence": 1,
                        "index_hint": 0,
                        "call_chain_occurrence_hint": 1,
                        "group_size_hint": group_size_hint,
                    }
                ],
            },
            "max_cuts": 1,
            "max_new_states": 4,
            "max_wall_time_s": 60.0,
            "cross_check_every": 0,
            "determinism_preflight": 0,
            "workers": num_workers,
        }
        ss_b64 = base64.b64encode(json.dumps(ss_cfg).encode("utf-8")).decode("ascii")
        fake_profile = SimpleNamespace(
            name="item470_test",
            expect=ExpectConfig(control_outcome="success", should_find_issues=False),
            fault_sweep=SimpleNamespace(
                phase2_fault=SimpleNamespace(
                    state_search=RecoveryStateSearchConfig(
                        enabled=True,
                        workers=num_workers,
                        corpus=ChainCorpusConfig(
                            path=str(corpus_path),
                            error_on_regression=True,
                            error_on_different_failure=True,
                            error_on_not_found=True,
                            error_on_approximate=True,
                        ),
                    )
                ),
                trace_replay_cross_check=None,
                trace_replay_cross_check_every=0,
                instruction_skip_config=None,
                rc_injection_config=None,
                fault_types=["power_loss"],
                evaluation_mode="execute",
            ),
            success_checks=None,
            known_findings=None,
        )

        class _CleanReplayWorker(_ParallelReplayWorker):
            def submit_boot(self, *, state, chain, generation, corpus_replay=False, **_kw) -> int:
                self._seq += 1
                seq = self._seq
                self._busy = True
                cut_idx = int(chain[-1].get("operation_index", 0)) if chain else 0
                res = {
                    "boot_outcome": "success",
                    "fault_class": "clean",
                    "fault_injected": True,
                    "fault_at": cut_idx,
                    "fault_type": "rs",
                    "signals": {},
                }
                with self._lock:
                    self._pending_result = (seq, res, [], state, 0.001)
                    self._busy = False
                return seq

        def _factory(**kw):
            return _CleanReplayWorker(
                worker_id=int(kw["worker_id"]),
                td_path=td_path,
                init_bin=init_bin,
                cal_json=cal_json,
                initial_identity=initial.identity_hex(),
                cal_ops=cal_ops,
                delay_fn=lambda _w, _c, _g, _r: 0.0,
                events=events,
                events_lock=events_lock,
            )

        with mock.patch(
            "concurrent_state_search.RenodeStateSearchWorker",
            side_effect=_factory,
        ):
            rows = run_concurrent_state_search(
                repo_root=td_path,
                renode_test="renode-test",
                robot_suite="tests/ota_fault_point.robot",
                profile=fake_profile,
                robot_vars=[
                    "PHASE2_STATE_SEARCH_B64:" + ss_b64,
                    "CHAIN_CORPUS_FILE:" + str(corpus_file),
                ],
                work_dir=td_path,
                renode_remote_server_dir="",
                num_workers=num_workers,
            )
        corpus_ctx = {
            "path": corpus_path,
            "output_path": corpus_path,
            "base": base_corpus,
            "file_sha256": audit_bootloader._chain_corpus_file_sha256(corpus_path),
            "config": fake_profile.fault_sweep.phase2_fault.state_search.corpus,
        }
        before_bytes = corpus_path.read_bytes()
        corpus_report, corpus_error = audit_bootloader._finish_chain_corpus(
            corpus_ctx, fake_profile, rows
        )
        after_bytes = corpus_path.read_bytes()

    control_row = {
        "is_control": True,
        "fault_at": 0,
        "fault_requested": 0,
        "fault_type": "none",
        "fault_injected": False,
        "boot_outcome": "success",
        "fault_class": "clean",
        "signals": {},
    }
    sweep_summary = summarize_runtime_sweep(
        [control_row] + list(rows),
        profile=fake_profile,
        expected_fault_points=1,
        planned_fault_types=["rs"],
    )
    verdict = compute_verdict(sweep_summary, fake_profile.expect)
    if corpus_error:
        verdict = "FAIL \u2014 chain corpus " + corpus_error
    return rows, sweep_summary, verdict, corpus_report, corpus_error, before_bytes, after_bytes


def test_item470_first_cut_key_approximate_workers_2_fails_with_config_error() -> None:
    """Item 470 case 1: workers=2 approximate key fails with config error and no missing_replay_record."""
    rows, sweep_summary, verdict, corpus_report, corpus_error, before_b, after_b = (
        _run_item470_concurrent(num_workers=2, group_size_hint=2)
    )
    assert len(rows) == 1
    assert rows[0]["error_kind"] == "first_cut_selection_error"
    assert rows[0]["error_kind"] in report_enums.ROW_ERROR_KINDS
    assert rows[0]["error_kind"] != "runner_error"
    assert "first-cut key 0 resolved as approximate" in verdict
    assert "missing_replay_record" not in verdict
    assert "has no replay record" not in verdict
    assert corpus_error is None
    assert corpus_report["skipped_reason"] == "first_cut_selection_error"
    assert before_b == after_b
    rss = sweep_summary.get("recovery_state_search")
    assert isinstance(rss, dict)
    assert rss["stopped_reason"] == "first_cut_selection_error"
    assert "first-cut key 0 resolved as approximate" in rss["error"]


def test_item470_first_cut_key_approximate_workers_1_single_worker_path() -> None:
    """Item 470 case 2: workers=1 single-worker run_recovery_state_search returns the same error & verdict."""
    flash_base, _initial, cal_ops, entries = _item470_fixture()
    runtime_path = ROOT / "scripts" / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"), filename=str(runtime_path))
    fn_node = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "run_recovery_state_search"
    )
    namespace = {
        "_state_search_preflight": lambda: None,
        "_state_search_load_calibration_operations": lambda: (cal_ops, len(cal_ops), 0),
        "reload_images_cached": lambda: None,
        "_hash_bypass_active": False,
        "apply_hash_bypass": lambda: None,
        "_clear_mram_uncorrectable_words": lambda: None,
        "_replay_storage_geometry": lambda: (flash_base, 512, 4, 0xFF),
        "select_first_cut_operations": select_first_cut_operations,
        "RecoverySearchError": RecoverySearchError,
        "build_first_cut_selection_error_result": build_first_cut_selection_error_result,
        "chain_corpus": {"entries": entries},
        "phase2_state_search": {
            "order": "breadth_first",
            "replay_only": False,
            "first_cuts": {
                "mode": "keys",
                "fault_types": ["power_loss"],
                "keys": [
                    {
                        "kind": "write",
                        "function": "put_word",
                        "call_chain": ["put_range", "table_insert"],
                        "target": {"range": "store", "offset": 64},
                        "occurrence": 1,
                        "index_hint": 0,
                        "call_chain_occurrence_hint": 1,
                        "group_size_hint": 2,
                    }
                ],
            },
        },
    }
    exec(
        compile(ast.Module(body=[fn_node], type_ignores=[]), str(runtime_path), "exec"),
        namespace,
        namespace,
    )
    rows = namespace["run_recovery_state_search"]()
    assert len(rows) == 1
    assert rows[0]["error_kind"] == "first_cut_selection_error"
    assert rows[0]["error_kind"] != "runner_error"
    assert rows[0]["recovery_state_search_summary"]["stopped_reason"] == "first_cut_selection_error"

    fake_profile = SimpleNamespace(
        name="item470_test_single",
        expect=ExpectConfig(control_outcome="success", should_find_issues=False),
        fault_sweep=SimpleNamespace(
            phase2_fault=SimpleNamespace(
                state_search=RecoveryStateSearchConfig(
                    enabled=True, workers=1, corpus=ChainCorpusConfig(path="chains.yaml")
                )
            ),
            trace_replay_cross_check=None,
            trace_replay_cross_check_every=0,
            instruction_skip_config=None,
            rc_injection_config=None,
            fault_types=["power_loss"],
            evaluation_mode="execute",
        ),
        success_checks=None,
        known_findings=None,
    )
    corpus_report, corpus_error = audit_bootloader._finish_chain_corpus(
        {
            "path": Path("chains.yaml"),
            "base": dict(empty_corpus(), entries=entries),
            "config": fake_profile.fault_sweep.phase2_fault.state_search.corpus,
        },
        fake_profile,
        rows,
    )
    assert corpus_error is None
    assert corpus_report["skipped_reason"] == "first_cut_selection_error"

    control_row = {
        "is_control": True,
        "fault_at": 0,
        "fault_requested": 0,
        "fault_type": "none",
        "fault_injected": False,
        "boot_outcome": "success",
        "fault_class": "clean",
        "signals": {},
    }
    sweep_summary = summarize_runtime_sweep(
        [control_row] + rows,
        profile=fake_profile,
        expected_fault_points=1,
        planned_fault_types=["rs"],
    )
    verdict = compute_verdict(sweep_summary, fake_profile.expect)
    assert "first-cut key 0 resolved as approximate" in verdict
    assert sweep_summary["recovery_state_search"]["stopped_reason"] == "first_cut_selection_error"


def test_item470_first_cut_key_matching_group_size_replays_corpus_and_passes() -> None:
    """Item 470 case 3: with matching group_size_hint=3, both corpus entries replay and verdict passes."""
    rows, sweep_summary, verdict, corpus_report, corpus_error, _before, _after = (
        _run_item470_concurrent(num_workers=2, group_size_hint=3)
    )
    assert not any(r.get("infrastructure_error") for r in rows)
    assert corpus_error is None
    rss = sweep_summary["recovery_state_search"]
    assert rss["stopped_reason"] == "complete"
    assert rss["corpus"]["entries_replayed"] == 2
    assert rss["corpus"]["entries_approximate"] == 0
    assert verdict.startswith("PASS")
