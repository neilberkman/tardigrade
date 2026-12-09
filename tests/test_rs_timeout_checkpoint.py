"""Acceptance tests for refusing partial checkpoints as complete 'rs' state-search results on timeout (item 200)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
for _p in (str(ROOT), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import renode_runner


def _dummy_rs_profile():
    return SimpleNamespace(
        name="r62-item200-test",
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
                enabled=True,
                state_search=SimpleNamespace(
                    enabled=True,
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


def _three_rs_rows() -> List[Dict[str, Any]]:
    summary = {
        "complete": True,
        "stopped_reason": "complete",
        "states_booted": 3,
        "states_computed": 3,
    }
    return [
        {
            "fault_at": 0,
            "fault_requested": 0,
            "fault_type": "rs",
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recovered",
            "recovery_state_search_summary": dict(summary),
            "signals": {},
        },
        {
            "fault_at": 1,
            "fault_requested": 0,
            "fault_type": "rs",
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recovered",
            "signals": {},
        },
        {
            "fault_at": 2,
            "fault_requested": 0,
            "fault_type": "rs",
            "fault_injected": True,
            "boot_outcome": "no_boot",
            "boot_slot": None,
            "fault_class": "brick",
            "signals": {},
        },
    ]


def _extract_result_path(cmd: List[str]) -> Path:
    return next(
        Path(cmd[i + 1].split(":", 1)[1])
        for i, arg in enumerate(cmd[:-1])
        if arg == "--variable" and cmd[i + 1].startswith("RESULT_FILE:")
    )


def test_interrupted_rs_checkpoint_timeout_is_never_accepted_as_complete(
    tmp_path: Path, monkeypatch
):
    """Item 200 AT1: rs request timing out with 3 checkpointed rows returns a wall_timeout row and never a complete:true summary."""
    monkeypatch.setattr(
        renode_runner, "prepare_renode_command", lambda _rt, cmd, _rr, _env: cmd
    )

    def fake_interrupted_rs(cmd, **_kw):
        result_path = _extract_result_path(cmd)
        ck_path = renode_runner.batch_checkpoint_path(result_path)
        ck_path.write_text(
            "\n".join(json.dumps(r) for r in _three_rs_rows()) + "\n",
            encoding="utf-8",
        )
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=180.0, output="", stderr="")

    monkeypatch.setattr(renode_runner, "run_renode_subprocess", fake_interrupted_rs)
    work_dir = tmp_path / "rs_interrupted"
    work_dir.mkdir()

    results = renode_runner._run_batch_with_fallback(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_rs_profile(),
        fault_points=[0],
        robot_vars=[],
        work_dir=work_dir,
        renode_remote_server_dir="",
        fault_types_list=["rs"],
    )

    assert len(results) == 1
    row = results[0]
    assert row["error_kind"] == "wall_timeout"
    assert row["boot_outcome"] == "timeout"
    assert row["fault_injected"] is False
    summary = row.get("recovery_state_search_summary")
    assert not (isinstance(summary, dict) and summary.get("complete") is True)


def test_finished_rs_complete_result_file_at_timeout_returns_all_rows_unchanged(
    tmp_path: Path, monkeypatch
):
    """Item 200 AT2: when the complete rs result file is on disk at timeout, all 3 rows and summary come back unchanged."""
    monkeypatch.setattr(
        renode_runner, "prepare_renode_command", lambda _rt, cmd, _rr, _env: cmd
    )
    expected_rows = _three_rs_rows()

    def fake_finished_rs_timeout(cmd, **_kw):
        result_path = _extract_result_path(cmd)
        result_path.write_text(json.dumps(expected_rows), encoding="utf-8")
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=180.0, output="", stderr="")

    monkeypatch.setattr(renode_runner, "run_renode_subprocess", fake_finished_rs_timeout)
    work_dir = tmp_path / "rs_finished_timeout"
    work_dir.mkdir()

    results = renode_runner._run_batch_with_fallback(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_rs_profile(),
        fault_points=[0],
        robot_vars=[],
        work_dir=work_dir,
        renode_remote_server_dir="",
        fault_types_list=["rs"],
    )

    assert len(results) == 3
    assert results[0]["recovery_state_search_summary"] == expected_rows[0]["recovery_state_search_summary"]
    assert results[2]["boot_outcome"] == "no_boot"
    assert results[2]["fault_class"] == "brick"


def test_normal_rs_return_is_unchanged(tmp_path: Path, monkeypatch):
    """Item 200 AT3: a state search that returns normally is unchanged."""
    monkeypatch.setattr(
        renode_runner, "prepare_renode_command", lambda _rt, cmd, _rr, _env: cmd
    )
    expected_rows = _three_rs_rows()

    def fake_normal_rs(cmd, **_kw):
        result_path = _extract_result_path(cmd)
        result_path.write_text(json.dumps(expected_rows), encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(renode_runner, "run_renode_subprocess", fake_normal_rs)
    work_dir = tmp_path / "rs_normal"
    work_dir.mkdir()

    results = renode_runner._run_batch_with_fallback(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_rs_profile(),
        fault_points=[0],
        robot_vars=[],
        work_dir=work_dir,
        renode_remote_server_dir="",
        fault_types_list=["rs"],
    )

    assert len(results) == 3
    assert results[0]["recovery_state_search_summary"]["complete"] is True
    assert results[2]["boot_outcome"] == "no_boot"
    assert results[2]["fault_class"] == "brick"
