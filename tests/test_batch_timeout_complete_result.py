"""Acceptance tests for recovering a complete result file on batch timeout (item 198)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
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
from test_batch_checkpoint_read_faults import _ClockHeldUntilWorkerStalls


def _dummy_profile():
    return SimpleNamespace(
        name="r62-item198-test",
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


def _sample_row(fp: int, ft: str = "w") -> Dict[str, Any]:
    return {
        "fault_at": int(fp),
        "fault_requested": int(fp),
        "fault_type": str(ft),
        "fault_injected": True,
        "boot_outcome": "no_boot" if fp == 2 else "success",
        "boot_slot": None if fp == 2 else "exec",
        "fault_class": "brick" if fp == 2 else "recovered",
        "signals": {},
    }


def test_session_timeout_after_complete_result_write_recovers_all_rows(
    tmp_path: Path, monkeypatch
):
    """Item 198 AT1: session worker writes result array, deletes checkpoint, then hangs before ack -> returns all 4 real rows."""
    worker = tmp_path / "mock_hang_after_write_worker.py"
    worker.write_text(
        """
import json, os, sys, time
from pathlib import Path

def publish(path, text):
    # The host parses this file as soon as it is visible: write a temp file, then rename.
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)

session_dir = Path(sys.argv[1])
stalled_marker = Path(sys.argv[2])
publish(session_dir / "ready.json", json.dumps({"ok": True, "startup_s": 0.02}))

seq = 0
while True:
    seq += 1
    req_path = session_dir / f"req_{seq}.json"
    resp_path = session_dir / f"resp_{seq}.json"
    while not req_path.is_file():
        time.sleep(0.01)
    req = json.loads(req_path.read_text(encoding="utf-8"))
    cmd = req["cmd"]
    req_path.unlink()
    if cmd == "shutdown":
        publish(resp_path, json.dumps({"ok": True, "seq": seq}))
        break
    if cmd == "batch":
        res_path = Path(req["result_file"])
        ck_path = Path(str(res_path) + ".partial.jsonl")
        sidecar_path = Path(str(res_path) + ".read_fault_summary.json")
        rows = []
        for fp, ft in zip(req["fault_points"], req["fault_types"]):
            row = {
                "fault_at": int(fp),
                "fault_requested": int(fp),
                "fault_type": str(ft),
                "fault_injected": True,
                "boot_outcome": "no_boot" if int(fp) == 2 else "success",
                "boot_slot": None if int(fp) == 2 else "exec",
                "fault_class": "brick" if int(fp) == 2 else "recovered",
                "signals": {},
            }
            rows.append(row)
            with ck_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, sort_keys=True) + "\\n")
                fh.flush()
                os.fsync(fh.fileno())
        publish(
            sidecar_path,
            json.dumps(
                {
                    "requested": False,
                    "stats": {
                        "planned": 0,
                        "armed": 0,
                        "fired": 0,
                        "skipped": 0,
                        "cpu_path_validated": 0,
                        "cpu_path_unsupported": 0,
                        "skip_reasons": {},
                    },
                }
            ),
        )
        publish(res_path, json.dumps(rows))
        ck_path.unlink()
        # Hang in post-command cleanup before writing resp_<n>.json until deadline expires.
        # The marker tells the host that the result file is complete.
        publish(stalled_marker, "result written")
        time.sleep(30.0)
        publish(resp_path, json.dumps({"ok": True, "seq": seq}))
""".lstrip(),
        encoding="utf-8",
    )

    def fake_prepare(_renode_test, base_cmd, _cwd, _env):
        session_dir = next(
            arg.split(":", 1)[1]
            for arg in base_cmd
            if arg.startswith("AUDIT_SESSION_DIR:")
        )
        return [sys.executable, str(worker), session_dir, str(stalled_marker)]

    monkeypatch.setattr(audit_session_mod, "prepare_renode_command", fake_prepare)
    profile = _dummy_profile()
    work_dir = tmp_path / "work_session"
    work_dir.mkdir()
    points = [0, 1, 2, 3]
    ftypes = ["w", "w", "w", "w"]

    # The deadline passes when the worker has written its result file and
    # stopped, not after a fixed time from the start of the batch.
    stalled_marker = tmp_path / "stalled_after_result_write"
    monkeypatch.setattr(time, "monotonic", _ClockHeldUntilWorkerStalls(stalled_marker, 1.0))
    with PersistentAuditSession(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=profile,
        robot_vars=[],
        work_dir=work_dir,
    ) as session:
        deadline = time.monotonic() + 1.0
        results = sweep_mod._run_batches_in_audit_session(
            audit_session=session,
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            fault_points=points,
            robot_vars=[],
            work_dir=work_dir,
            renode_remote_server_dir="",
            fault_types_list=ftypes,
            max_batch_points=4,
            deadline_monotonic=deadline,
            deadline_reserve_s=0.0,
        )

    assert [r["fault_at"] for r in results] == points
    assert all(r.get("error_kind") != "sweep_deadline_exceeded" for r in results)
    assert all(r["fault_injected"] is True for r in results)
    assert results[2]["boot_outcome"] == "no_boot"
    assert results[2]["fault_class"] == "brick"
    assert results[0]["read_fault_summary"]["requested"] is False


def test_isolated_process_timeout_after_complete_result_write_recovers_all_rows(
    tmp_path: Path, monkeypatch
):
    """Item 198 AT2: isolated process writes complete result file, deletes checkpoint, then times out before exit -> returns all 4 rows."""
    clock = [1000.0]
    monkeypatch.setattr(renode_runner.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        renode_runner, "prepare_renode_command", lambda _rt, cmd, _rr, _env: cmd
    )

    def fake_timeout_after_write(cmd, **_kw):
        result_path = next(
            Path(cmd[i + 1].split(":", 1)[1])
            for i, arg in enumerate(cmd[:-1])
            if arg == "--variable" and cmd[i + 1].startswith("RESULT_FILE:")
        )
        rows = [_sample_row(fp) for fp in (0, 1, 2, 3)]
        ck_path = renode_runner.batch_checkpoint_path(result_path)
        ck_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        Path(str(result_path) + ".read_fault_summary.json").write_text(
            json.dumps({"requested": False, "stats": {"planned": 0, "armed": 0, "fired": 0, "skipped": 0}}),
            encoding="utf-8",
        )
        result_path.write_text(json.dumps(rows), encoding="utf-8")
        ck_path.unlink()
        clock[0] += 50.0  # exhaust shared deadline
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=50.0, output="", stderr="")

    monkeypatch.setattr(renode_runner, "run_renode_subprocess", fake_timeout_after_write)
    work_dir = tmp_path / "work_isolated"
    work_dir.mkdir()

    results = renode_runner._run_batch_with_fallback(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_profile(),
        fault_points=[0, 1, 2, 3],
        robot_vars=[],
        work_dir=work_dir,
        renode_remote_server_dir="",
        fault_types_list=["w", "w", "w", "w"],
        deadline_monotonic=1050.0,
        deadline_reserve_s=0.0,
    )

    assert [r["fault_at"] for r in results] == [0, 1, 2, 3]
    assert all(r.get("error_kind") != "sweep_deadline_exceeded" for r in results)
    assert all(r["fault_injected"] is True for r in results)
    assert results[2]["boot_outcome"] == "no_boot"
    assert results[0]["read_fault_summary"]["requested"] is False


def test_truncated_result_file_ignored_and_falls_back_to_checkpoint_prefix(
    tmp_path: Path, monkeypatch
):
    """Item 198 AT3: truncated or incomplete result file is ignored and the checkpoint prefix is used."""
    clock = [2000.0]
    monkeypatch.setattr(renode_runner.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        renode_runner, "prepare_renode_command", lambda _rt, cmd, _rr, _env: cmd
    )

    def fake_timeout_truncated_result(cmd, **_kw):
        result_path = next(
            Path(cmd[i + 1].split(":", 1)[1])
            for i, arg in enumerate(cmd[:-1])
            if arg == "--variable" and cmd[i + 1].startswith("RESULT_FILE:")
        )
        ck_path = renode_runner.batch_checkpoint_path(result_path)
        prefix_rows = [_sample_row(0), _sample_row(1)]
        ck_path.write_text(
            "\n".join(json.dumps(r) for r in prefix_rows) + "\n", encoding="utf-8"
        )
        # Truncated JSON in the final result file must be ignored in favor of the checkpoint.
        result_path.write_text('[{"fault_at": 0, "boot_outcome": ', encoding="utf-8")
        clock[0] += 50.0
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=50.0, output="", stderr="")

    monkeypatch.setattr(
        renode_runner, "run_renode_subprocess", fake_timeout_truncated_result
    )
    work_dir = tmp_path / "work_truncated"
    work_dir.mkdir()

    results = renode_runner._run_batch_with_fallback(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_profile(),
        fault_points=[0, 1, 2, 3],
        robot_vars=[],
        work_dir=work_dir,
        renode_remote_server_dir="",
        fault_types_list=["w", "w", "w", "w"],
        deadline_monotonic=2050.0,
        deadline_reserve_s=0.0,
    )

    assert [r["fault_at"] for r in results] == [0, 1, 2, 3]
    assert results[0]["fault_injected"] is True
    assert results[1]["fault_injected"] is True
    assert results[2]["error_kind"] == "sweep_deadline_exceeded"
    assert results[3]["error_kind"] == "sweep_deadline_exceeded"

    # Also verify a valid-JSON but incomplete result array (only 2 of 4 rows) is rejected by
    # load_complete_batch_result_file so checkpoint recovery handles partial prefixes.
    short_file = tmp_path / "short_result.json"
    short_file.write_text(json.dumps([_sample_row(0), _sample_row(1)]), encoding="utf-8")
    assert (
        renode_runner.load_complete_batch_result_file(
            short_file, [0, 1, 2, 3], expected_fault_types=["w", "w", "w", "w"]
        )
        is None
    )
