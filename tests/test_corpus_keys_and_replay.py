# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 66 items 223, 231, and 234."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
from unittest import mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT, ROOT / "scripts", ROOT / "tests"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import audit_bootloader  # noqa: E402
from audit_report import complete_state_search_policy_reason  # noqa: E402
from chain_corpus import corpus_policy_failure, empty_corpus, update_corpus  # noqa: E402
from chain_keys import TraceKeys, cut_keys, entry_id  # noqa: E402
from concurrent_state_search import run_concurrent_state_search  # noqa: E402
from profile_loader import RecoveryStateSearchConfig  # noqa: E402
from recovery_search import RecoveryStateExplorer  # noqa: E402
from recovery_state import PersistentState  # noqa: E402
from test_parallel_corpus_replay import _ParallelReplayWorker  # noqa: E402


# ---------------------------------------------------------------------------
# Item 223: replay_only refuses an empty configured corpus without
# --require-complete-state-search, unless --allow-empty-corpus is passed
# ---------------------------------------------------------------------------


class _CalibrationReached(RuntimeError):
    """Sentinel raised by stubbed run_calibration when preflight passes."""


def _write_replay_profile(
    tmp_path: Path,
    corpus_path: Path,
    *,
    replay_only: bool = True,
    seed_chains: list[str] | None = None,
) -> Path:
    base = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    corpus_block: dict = {"path": str(corpus_path)}
    if seed_chains is not None:
        corpus_block["seed_chains"] = list(seed_chains)
    profile_data = {
        "base_profile": str(base),
        "fault_sweep": {
            "phase2_fault": {
                "state_search": {
                    "enabled": True,
                    "replay_only": replay_only,
                    "max_wall_time_s": 3600,
                    "corpus": corpus_block,
                }
            }
        },
    }
    profile_path = tmp_path / "p.yaml"
    profile_path.write_text(yaml.safe_dump(profile_data), encoding="utf-8")
    return profile_path


def _write_retired_only_ledger(path: Path) -> Path:
    path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "entries": [],
                "retired": [
                    {
                        "id": "ret-1",
                        "point_ids": ["w[0]", "w[5]"],
                        "retired_reason": "corpus_size_limit",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_replay_only_refuses_empty_corpus_before_calibration_without_complete_flag(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """Item 223 AT1: replay_only with zero active entries exits non-zero before calibration."""
    ledger = _write_retired_only_ledger(tmp_path / "ledger.yaml")
    profile = _write_replay_profile(tmp_path, ledger, replay_only=True)
    output = tmp_path / "report.json"

    monkeypatch.setattr(
        audit_bootloader,
        "run_calibration",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("calibration must not run for empty replay_only corpus")
        ),
    )
    monkeypatch.setattr(
        audit_bootloader,
        "ensure_tool",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("ensure_tool must not run before empty-corpus preflight")
        ),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile),
            "--repo-root",
            str(ROOT),
            "--output",
            str(output),
        ],
    )
    rc = audit_bootloader.main()
    err = capsys.readouterr().err
    assert rc != 0
    assert str(ledger.resolve()) in err
    assert "entries_available must be nonzero" in err


def test_replay_only_empty_corpus_with_allow_empty_corpus_proceeds(
    tmp_path: Path, monkeypatch
) -> None:
    """Item 223 AT2: --allow-empty-corpus lets empty replay_only reach calibration."""
    ledger = _write_retired_only_ledger(tmp_path / "ledger.yaml")
    profile = _write_replay_profile(tmp_path, ledger, replay_only=True)
    output = tmp_path / "report.json"
    calls: list[bool] = []

    def fake_cal(*_a, **_kw):
        calls.append(True)
        raise _CalibrationReached("reached")

    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda name: name)
    monkeypatch.setattr(audit_bootloader, "run_calibration", fake_cal)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile),
            "--repo-root",
            str(ROOT),
            "--output",
            str(output),
            "--allow-empty-corpus",
        ],
    )
    rc = audit_bootloader.main()
    assert rc == audit_bootloader.EXIT_INFRA_FAILURE
    assert calls == [True]


def test_replay_only_empty_corpus_with_seed_chain_proceeds(
    tmp_path: Path, monkeypatch
) -> None:
    """Item 223 AT3: replay_only with empty file + configured seed_chain runs."""
    ledger = _write_retired_only_ledger(tmp_path / "ledger.yaml")
    profile = _write_replay_profile(
        tmp_path, ledger, replay_only=True, seed_chains=["w[1] -> w[6]"]
    )
    output = tmp_path / "report.json"
    calls: list[bool] = []

    def fake_cal(*_a, **_kw):
        calls.append(True)
        raise _CalibrationReached("reached")

    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda name: name)
    monkeypatch.setattr(audit_bootloader, "run_calibration", fake_cal)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile),
            "--repo-root",
            str(ROOT),
            "--output",
            str(output),
        ],
    )
    rc = audit_bootloader.main()
    assert rc == audit_bootloader.EXIT_INFRA_FAILURE
    assert calls == [True]


def test_exploring_search_with_empty_corpus_and_no_complete_flag_proceeds(
    tmp_path: Path, monkeypatch
) -> None:
    """Item 223 AT4: exploring search without --require-complete-state-search still runs."""
    ledger = _write_retired_only_ledger(tmp_path / "ledger.yaml")
    profile = _write_replay_profile(tmp_path, ledger, replay_only=False)
    output = tmp_path / "report.json"
    calls: list[bool] = []

    def fake_cal(*_a, **_kw):
        calls.append(True)
        raise _CalibrationReached("reached")

    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda name: name)
    monkeypatch.setattr(audit_bootloader, "run_calibration", fake_cal)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile),
            "--repo-root",
            str(ROOT),
            "--output",
            str(output),
        ],
    )
    rc = audit_bootloader.main()
    assert rc == audit_bootloader.EXIT_INFRA_FAILURE
    assert calls == [True]


# ---------------------------------------------------------------------------
# Item 231: approximate chain resolution during corpus replay must not raise
# KeyError: 'entries_approximate' (both serial workers=1 and concurrent workers=2)
# ---------------------------------------------------------------------------


def _approx_replay_fixture():
    flash_base = 0x10100000
    initial = PersistentState.from_bytes(
        bytearray([0x00] * 512), name="nvm", base_address=flash_base
    )
    recorded_key = {
        "kind": "write",
        "function": "write_block",
        "call_chain": ["write_block", "store_put", "app_save"],
        "target": {"range": "data", "offset": 64},
        "occurrence": 1,
        "call_chain_occurrence_hint": 1,
        "group_size_hint": 1,
        "index_hint": 0,
    }
    observed_key = {
        "kind": "write",
        "function": "write_block",
        "call_chain": ["write_block", "store_put", "app_commit"],
        "target": {"range": "data", "offset": 64},
        "occurrence": 1,
        "call_chain_occurrence_hint": 1,
        "group_size_hint": 1,
        "index_hint": 0,
    }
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
            "value": 0x11223344,
            "completed_value": 0x11223344,
            "pc": "0x10000010",
            "call_context": "0x10000010@0x10000000",
            "corpus_key": observed_key,
        }
    ]
    entry = {
        "id": entry_id([recorded_key]),
        "keys": [recorded_key],
        "purposes": ["failure"],
        "last_outcome": "fail",
        "signature": {"outcome": "no_boot", "issue_reasons": ["boot_outcome"]},
    }
    return flash_base, initial, cal_ops, entry


def _run_approximate_replay(num_workers: int):
    flash_base, initial, cal_ops, entry = _approx_replay_fixture()
    if num_workers == 1:
        def _boot(state, chain, generation):
            return (
                {
                    "boot_outcome": "success",
                    "fault_class": "clean",
                    "fault_injected": True,
                    "fault_at": 0,
                    "fault_type": "rs",
                    "signals": {},
                },
                [],
                state,
            )

        explorer = RecoveryStateExplorer(
            initial,
            cal_ops,
            first_cuts=[("write", 0)],
            max_cuts=2,
            max_new_states=4,
            max_wall_time_s=60.0,
            boot_state=_boot,
            flash_base=flash_base,
            corpus_entries=[entry],
            corpus_configured=True,
            corpus_replay_max_entries=50,
            cross_check_every=0,
            determinism_verified=False,
            clock=time.monotonic,
        )
        rows, summary = explorer.run()
        return rows, summary, entry

    events: list[dict] = []
    events_lock = threading.Lock()
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        init_bin = td_path / "initial_state.bin"
        init_bin.write_bytes(bytes(initial.materialize()["nvm"]))
        cal_json = td_path / "calibration_operations.json"
        cal_json.write_text(json.dumps({"operations": cal_ops}), encoding="utf-8")
        corpus_file = td_path / "corpus_envelope.json"
        corpus_file.write_text(
            json.dumps(
                {
                    "entries": [entry],
                    "config": {"replay_max_entries": 50, "replay_max_wall_time_s": None},
                }
            ),
            encoding="utf-8",
        )
        ss_cfg = {
            "enabled": True,
            "first_cuts": {"mode": "all"},
            "max_cuts": 2,
            "max_new_states": 4,
            "max_wall_time_s": 60.0,
            "cross_check_every": 0,
            "determinism_preflight": 0,
            "workers": num_workers,
        }
        ss_b64 = base64.b64encode(json.dumps(ss_cfg).encode("utf-8")).decode("ascii")
        fake_profile = mock.MagicMock()
        fake_profile.name = "approx_replay_test"
        fake_profile.fault_sweep.phase2_fault.state_search = RecoveryStateSearchConfig(
            enabled=True, workers=num_workers
        )

        def _factory(**kw):
            return _ParallelReplayWorker(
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
    assert rows and isinstance(rows[0], dict)
    summary = rows[0].get("recovery_state_search_summary")
    assert summary is not None, f"Unexpected infrastructure error row: {rows[0]}"
    return rows, summary, entry


@pytest.mark.parametrize("num_workers", [1, 2])
def test_approximate_corpus_replay_counts_and_policy_checks(num_workers: int) -> None:
    """Item 231: serial (1 worker) and concurrent (2 workers) approximate replay never KeyErrors."""
    rows, summary, entry = _run_approximate_replay(num_workers)
    assert not any(r.get("infrastructure_error") for r in rows)

    corpus_summary = summary["corpus"]
    assert corpus_summary["entries_replayed"] == 1
    assert corpus_summary["entries_approximate"] == 1
    records = corpus_summary["records"]
    assert len(records) == 1
    assert records[0]["resolutions"][0]["status"] == "approximate"
    assert records[0]["resolutions"][0]["differences"] == ["call_chain"]

    # With error_on_approximate: true, policy failure names the entry (not an infra error).
    base = dict(empty_corpus(), entries=[entry])
    _updated, update_summary = update_corpus(base, rows, records)
    policy_msg = corpus_policy_failure(
        update_summary, {"error_on_approximate": True}, records
    )
    assert policy_msg is not None
    assert entry["id"] in policy_msg
    assert "approximate" in policy_msg

    # With --require-complete-state-search, complete_state_search_policy_reason reports count.
    rss_summary = dict(summary)
    for field in (
        "first_cuts_out_of_range",
        "first_cut_programs_out_of_range",
        "first_cut_erases_out_of_range",
    ):
        rss_summary.setdefault(field, 0)
    sweep_summary = {
        "campaign_integrity": {"complete": True},
        "unclassified_findings": 0,
        "recovery_state_search": rss_summary,
    }
    complete_reason = complete_state_search_policy_reason(sweep_summary)
    assert complete_reason == (
        "recovery_state_search.corpus.entries_approximate must be zero, got 1"
    )


# ---------------------------------------------------------------------------
# Item 234: TraceKeys.resolve computes differences from actual field deltas
# ---------------------------------------------------------------------------


def _same_target_trace(callers: list[str], *, offset: int = 0x40):
    ops = [
        {"kind": "write", "operation_index": i, "offset": offset}
        for i in range(len(callers))
    ]
    stacks = [("write_block", caller) for caller in callers]
    return cut_keys(ops, stacks, 0x0, (("data", 0x0, 0x1000),))


def test_trace_keys_resolve_group_growth_reports_group_size_not_occurrence() -> None:
    """Item 234 AT1: [A] -> [A, A] reports group_size, never occurrence."""
    recorded = _same_target_trace(["app_save"])[0]
    current = _same_target_trace(["app_save", "app_save"])

    res = TraceKeys(current).resolve(recorded)
    assert res["status"] == "approximate"
    assert res["observed"] == current[0]
    assert res["differences"] == ["group_size"]
    assert "occurrence" not in res["differences"]


def test_trace_keys_resolve_global_occurrence_shift_reports_occurrence() -> None:
    """Item 234 AT2: [A] -> [B, A] reports occurrence."""
    recorded = _same_target_trace(["app_save"])[0]
    current = _same_target_trace(["other_caller", "app_save"])

    res = TraceKeys(current).resolve(recorded)
    assert res["status"] == "approximate"
    assert res["observed"] == current[1]
    assert res["differences"] == ["occurrence"]


def test_trace_keys_resolve_per_chain_occurrence_shift_reports_call_chain_occurrence() -> None:
    """Item 234 AT3: [A, A] -> [B, A] (cut on second A) reports call_chain_occurrence, not call_chain."""
    recorded = _same_target_trace(["app_save", "app_save"])[1]
    current = _same_target_trace(["other_caller", "app_save"])

    res = TraceKeys(current).resolve(recorded)
    assert res["status"] == "approximate"
    assert res["observed"] == current[1]
    assert res["differences"] == ["call_chain_occurrence"]
    assert "call_chain" not in res["differences"]


def test_trace_keys_resolve_call_chain_change_reports_call_chain() -> None:
    """Item 234: [A, B] -> [A, C] (cut on B) still reports call_chain."""
    recorded = _same_target_trace(["caller_a", "caller_b"])[1]
    current = _same_target_trace(["caller_a", "caller_c"])

    res = TraceKeys(current).resolve(recorded)
    assert res["status"] == "approximate"
    assert res["observed"] == current[1]
    assert res["differences"] == ["call_chain"]


def test_chain_corpus_docs_table_lists_all_resolution_difference_pairs() -> None:
    """Item 234 AT4: docs/chain-corpus.md documents every (status, differences) pair."""
    doc = (ROOT / "docs/chain-corpus.md").read_text(encoding="utf-8")
    for token in (
        "`exact`",
        "`approximate`",
        "`[occurrence]`",
        "`[group_size]`",
        "`[call_chain]`",
        "`[call_chain_occurrence]`",
        "`not_found`",
    ):
        assert token in doc, f"docs/chain-corpus.md missing resolution token {token}"
