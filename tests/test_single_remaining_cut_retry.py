"""Acceptance tests for retrying a single remaining cut after partial batch timeout recovery (item 199)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
for _p in (str(ROOT), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import audit_session as audit_session_mod
import renode_runner
import sweep as sweep_mod
from audit_session import PersistentAuditSession
from renode_runner import RenodeTimeoutError


def _dummy_profile():
    return SimpleNamespace(
        name="r62-item199-test",
        expect=SimpleNamespace(
            control_outcome="success",
            control_slot=None,
            control_image=None,
        ),
        fault_sweep=SimpleNamespace(
            max_writes_cap=100000,
            calibration_stop=SimpleNamespace(address=None, success_criteria=False),
            sweep_hash_bypass_symbols=[],
            run_duration="1.0",
            boot_cycles=1,
            phase2_fault=SimpleNamespace(
                enabled=False,
                state_search=SimpleNamespace(
                    enabled=False,
                    plan_only=False,
                    replay_only=False,
                    shard_count=1,
                    workers=1,
                ),
            ),
        ),
        success_criteria=SimpleNamespace(
            vtor_in_slot=None,
            image_hash=False,
            marker=None,
            otadata_expect=None,
            allowed_images=(),
            approved_image_running=None,
        ),
        has_update_sequence=False,
    )


def _row(fp: int, ft: str = "w", *, brick: bool = False) -> Dict[str, Any]:
    return {
        "fault_at": int(fp),
        "fault_requested": int(fp),
        "fault_type": str(ft),
        "fault_injected": True,
        "boot_outcome": "no_boot" if brick else "success",
        "boot_slot": None if brick else "exec",
        "fault_class": "brick" if brick else "recovered",
        "signals": {},
    }


def _make_stub_session(tmp_path: Path, profile, send_and_wait_fn):
    work_dir = tmp_path / "session_work"
    work_dir.mkdir(exist_ok=True)
    session = PersistentAuditSession(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=profile,
        robot_vars=[],
        work_dir=work_dir,
    )
    session._proc = SimpleNamespace(poll=lambda: None)  # type: ignore[assignment]
    session._send_and_wait = send_and_wait_fn  # type: ignore[assignment]
    return session, work_dir


def test_session_path_retries_single_remaining_cut_and_keeps_verdict(
    tmp_path: Path, monkeypatch
):
    """Item 199 AT1: 4-cut session batch times out with cuts 0-2 checkpointed -> cut 3 runs alone and gets its real verdict."""
    profile = _dummy_profile()

    def fake_send_and_wait(req, *, timeout_s, progress_file=None):
        ck_path = renode_runner.batch_checkpoint_path(Path(req["result_file"]))
        ck_path.write_text(
            "\n".join(json.dumps(_row(fp)) for fp in (0, 1, 2)) + "\n",
            encoding="utf-8",
        )
        raise RenodeTimeoutError("audit session timed out during batch after 1200.0s")

    session, work_dir = _make_stub_session(tmp_path, profile, fake_send_and_wait)
    fallback_calls: List[List[int]] = []

    def fake_run_batch(**kwargs):
        pts = list(kwargs["fault_points"])
        fallback_calls.append(pts)
        return [_row(fp, brick=(fp == 3)) for fp in pts]

    monkeypatch.setattr(renode_runner, "run_batch", fake_run_batch)

    results = sweep_mod._run_batches_in_audit_session(
        audit_session=session,
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=profile,
        fault_points=[0, 1, 2, 3],
        robot_vars=[],
        work_dir=work_dir,
        renode_remote_server_dir="",
        fault_types_list=["w", "w", "w", "w"],
        max_batch_points=4,
    )

    assert fallback_calls == [[3]]
    assert [r["fault_at"] for r in results] == [0, 1, 2, 3]
    assert all(r["fault_injected"] is True for r in results)
    assert results[3]["boot_outcome"] == "no_boot"
    assert results[3]["fault_class"] == "brick"
    assert results[3].get("error_kind") != "wall_timeout"


def test_isolated_path_retries_single_remaining_cut_and_reports_verified_timeout(
    tmp_path: Path, monkeypatch
):
    """Item 199 AT2 & AT3: isolated 4-cut timeout with 3 recovered rows makes one [3] call; if [3] times out alone, reports wall_timeout."""
    profile = _dummy_profile()
    work_dir = tmp_path / "iso_work"
    work_dir.mkdir()

    # AT2: [3] completes when retried alone.
    calls_ok: List[List[int]] = []

    def fake_run_batch_ok(**kwargs):
        pts = list(kwargs["fault_points"])
        calls_ok.append(pts)
        if len(pts) == 4:
            raise RenodeTimeoutError(
                "batch timed out after 1200s",
                partial_results=[_row(0), _row(1), _row(2)],
            )
        return [_row(fp, brick=(fp == 3)) for fp in pts]

    monkeypatch.setattr(renode_runner, "run_batch", fake_run_batch_ok)
    rows_ok = renode_runner._run_batch_with_fallback(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=profile,
        fault_points=[0, 1, 2, 3],
        robot_vars=[],
        work_dir=work_dir,
        renode_remote_server_dir="",
        fault_types_list=["w", "w", "w", "w"],
    )
    assert calls_ok == [[0, 1, 2, 3], [3]]
    assert [r["fault_at"] for r in rows_ok] == [0, 1, 2, 3]
    assert rows_ok[3]["fault_injected"] is True
    assert rows_ok[3]["boot_outcome"] == "no_boot"

    # AT3: single-cut retry [3] ALSO times out -> reported as verified wall_timeout.
    calls_timeout: List[List[int]] = []

    def fake_run_batch_still_timeout(**kwargs):
        pts = list(kwargs["fault_points"])
        calls_timeout.append(pts)
        if len(pts) == 4:
            raise RenodeTimeoutError(
                "batch timed out after 1200s",
                partial_results=[_row(0), _row(1), _row(2)],
            )
        raise RenodeTimeoutError("single cut [3] timed out after 300s")

    monkeypatch.setattr(renode_runner, "run_batch", fake_run_batch_still_timeout)
    rows_to = renode_runner._run_batch_with_fallback(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=profile,
        fault_points=[0, 1, 2, 3],
        robot_vars=[],
        work_dir=work_dir,
        renode_remote_server_dir="",
        fault_types_list=["w", "w", "w", "w"],
    )
    assert calls_timeout == [[0, 1, 2, 3], [3]]
    assert [r["fault_at"] for r in rows_to] == [0, 1, 2, 3]
    assert all(rows_to[i]["fault_injected"] is True for i in range(3))
    assert rows_to[3]["fault_injected"] is False
    assert rows_to[3]["boot_outcome"] == "timeout"
    assert rows_to[3]["error_kind"] == "wall_timeout"


def test_exhausted_deadline_skips_single_remaining_cut_without_retry(
    tmp_path: Path, monkeypatch
):
    """Item 199 AT4: when shared deadline is exhausted, single remaining cut is sweep_deadline_exceeded with no retry."""
    profile = _dummy_profile()
    clock = [1000.0]
    monkeypatch.setattr(renode_runner.time, "monotonic", lambda: clock[0])

    # Isolated path with exhausted deadline.
    iso_calls: List[List[int]] = []

    def fake_iso_timeout(**kwargs):
        pts = list(kwargs["fault_points"])
        iso_calls.append(pts)
        clock[0] += 50.0  # exhaust deadline
        raise RenodeTimeoutError(
            "batch timed out at deadline",
            partial_results=[_row(0), _row(1), _row(2)],
        )

    monkeypatch.setattr(renode_runner, "run_batch", fake_iso_timeout)
    iso_rows = renode_runner._run_batch_with_fallback(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=profile,
        fault_points=[0, 1, 2, 3],
        robot_vars=[],
        work_dir=tmp_path / "iso_dl",
        renode_remote_server_dir="",
        fault_types_list=["w", "w", "w", "w"],
        deadline_monotonic=1050.0,
        deadline_reserve_s=0.0,
    )
    assert iso_calls == [[0, 1, 2, 3]]
    assert [r["fault_at"] for r in iso_rows] == [0, 1, 2, 3]
    assert all(iso_rows[i]["fault_injected"] is True for i in range(3))
    assert iso_rows[3]["fault_injected"] is False
    assert iso_rows[3]["error_kind"] == "sweep_deadline_exceeded"

    # Session path with exhausted deadline.
    clock[0] = 2000.0
    sess_fallback_calls: List[List[int]] = []
    monkeypatch.setattr(
        renode_runner,
        "run_batch",
        lambda **kwargs: sess_fallback_calls.append(list(kwargs["fault_points"])) or [],
    )

    def fake_session_timeout(req, *, timeout_s, progress_file=None):
        ck_path = renode_runner.batch_checkpoint_path(Path(req["result_file"]))
        ck_path.write_text(
            "\n".join(json.dumps(_row(fp)) for fp in (0, 1, 2)) + "\n",
            encoding="utf-8",
        )
        clock[0] += 50.0
        raise RenodeTimeoutError("session timed out at deadline")

    session, work_dir = _make_stub_session(tmp_path, profile, fake_session_timeout)
    sess_rows = sweep_mod._run_batches_in_audit_session(
        audit_session=session,
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=profile,
        fault_points=[0, 1, 2, 3],
        robot_vars=[],
        work_dir=work_dir,
        renode_remote_server_dir="",
        fault_types_list=["w", "w", "w", "w"],
        max_batch_points=4,
        deadline_monotonic=2050.0,
        deadline_reserve_s=0.0,
    )
    assert sess_fallback_calls == []
    assert [r["fault_at"] for r in sess_rows] == [0, 1, 2, 3]
    assert all(sess_rows[i]["fault_injected"] is True for i in range(3))
    assert sess_rows[3]["fault_injected"] is False
    assert sess_rows[3]["error_kind"] == "sweep_deadline_exceeded"
