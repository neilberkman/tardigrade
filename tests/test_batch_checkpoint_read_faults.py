"""Acceptance tests for preserving read_fault_summary on timed-out batch recovery (item 196)."""

from __future__ import annotations

import ast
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

import audit_report
import audit_session as audit_session_mod
import renode_runner
import sweep as sweep_mod
from audit_session import PersistentAuditSession
from read_fault_translation import ReadFaultStats


def _dummy_profile():
    return SimpleNamespace(
        name="r61-item196-test",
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


def _load_runtime_checkpoint_helpers() -> Dict[str, Any]:
    """Load the actual IronPython-safe checkpoint/sidecar helpers from run_runtime_fault_sweep.py."""
    runtime_path = SCRIPTS_DIR / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"), filename=str(runtime_path))
    wanted = {
        "_json_safe",
        "_json_dump_text",
        "_batch_checkpoint_path",
        "_read_fault_sidecar_path",
        "_write_read_fault_sidecar",
        "_append_batch_checkpoint",
    }
    ns: Dict[str, Any] = {
        "json": json,
        "os": os,
        "string_types": (str,),
        "integer_types": (int,),
    }
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            exec(
                compile(ast.Module(body=[node], type_ignores=[]), str(runtime_path), "exec"),
                ns,
            )
    assert wanted.issubset(ns.keys())
    return ns


_TIMING_SIGNAL_KEYS = {
    "total_ms",
    "reload_ms",
    "replay_ms",
    "reset_ms",
    "setup_ms",
    "emulation_ms",
    "followup_ms",
    "phase1_ms",
    "phase2_ms",
}


def _strip_timing_fields(row: Dict[str, Any]) -> Dict[str, Any]:
    cleaned = json.loads(json.dumps(row))
    cleaned.pop("boot_time_breakdown", None)
    signals = cleaned.get("signals")
    if isinstance(signals, dict):
        for key in _TIMING_SIGNAL_KEYS:
            signals.pop(key, None)
    return cleaned


_MOCK_WORKER_SCRIPT = """
import ast, json, os, sys, time
from pathlib import Path

session_dir = Path(sys.argv[1])
scripts_dir = Path(sys.argv[2])
mode = sys.argv[3]
timeout_at_idx = int(sys.argv[4])
stalled_marker = Path(sys.argv[5])


def publish(path, text):
    # The host parses this file as soon as it is visible: write a temp file, then rename.
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


sys.path.insert(0, str(scripts_dir))
from read_fault_translation import ReadFaultStats

runtime_path = scripts_dir / "run_runtime_fault_sweep.py"
tree = ast.parse(runtime_path.read_text(encoding="utf-8"), filename=str(runtime_path))
wanted = {
    "_json_safe",
    "_json_dump_text",
    "_batch_checkpoint_path",
    "_read_fault_sidecar_path",
    "_write_read_fault_sidecar",
    "_append_batch_checkpoint",
}
rt = {
    "json": json,
    "os": os,
    "string_types": (str,),
    "integer_types": (int,),
}
for node in tree.body:
    if isinstance(node, ast.FunctionDef) and node.name in wanted:
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(runtime_path), "exec"), rt)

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
        res_file = str(req["result_file"])
        ck_path = rt["_batch_checkpoint_path"](res_file)
        fault_points = [int(x) for x in req["fault_points"]]
        fault_types = [str(x) for x in req["fault_types"]]
        rf_stats = ReadFaultStats()
        rf_requested = "f" in fault_types
        results = []

        def current_rf_payload():
            return {
                "stats": rf_stats.as_dict(),
                "requested": bool(rf_requested),
            }

        for idx, (fp, ft) in enumerate(zip(fault_points, fault_types)):
            fired = False
            if ft == "f":
                rf_stats.record_planned()
                rf_stats.record_armed()
            if timeout_at_idx >= 0 and idx == timeout_at_idx:
                # Cut hangs mid-execution AFTER arming its read fault (if ft == "f")
                # and before writing its checkpoint row or updating the sidecar.
                # The marker tells the host that the rows of all earlier cuts
                # are on disk and that no further row will be written.
                publish(stalled_marker, str(idx))
                time.sleep(30.0)
            if ft == "f":
                fired = (idx % 2 == 0)
                if fired:
                    rf_stats.record_fired()
                rf_stats.record_cpu_path_validated()
            row = {
                "fault_at": fp,
                "fault_requested": fp,
                "fault_type": ft,
                "fault_injected": fired if ft == "f" else True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_class": "recovered",
                "signals": {
                    "total_ms": 100 + idx * 10 + (17 if timeout_at_idx >= 0 else 3),
                    "emulation_ms": 50 + idx * 5,
                    "read_fault_fired": fired,
                },
            }
            if not results:
                row["image_loads"] = [{"path": "fw.bin", "address": "0x0"}]
            results.append(row)
            rf_payload = current_rf_payload()
            rt["_append_batch_checkpoint"](ck_path, row, read_fault_summary=rf_payload)
            rt["_write_read_fault_sidecar"](res_file, rf_payload)

        rt["_write_read_fault_sidecar"](res_file, current_rf_payload())
        Path(res_file).write_text(rt["_json_dump_text"](results), encoding="utf-8")
        if ck_path and os.path.exists(ck_path):
            os.remove(ck_path)
        publish(resp_path, json.dumps({"ok": True, "seq": seq}))
""".lstrip()


class _ClockHeldUntilWorkerStalls:
    """Host monotonic clock that stands still until the mock worker has stopped.

    The batch deadline is computed from this clock and is already past when
    the clock is released, so the batch times out once the worker has written
    the rows of its completed cuts and published its marker, however long
    those cuts took. The deadline does not decide how many rows exist.
    """

    def __init__(self, stalled_marker: Path, deadline_s: float) -> None:
        self._real = time.monotonic
        self._stalled_marker = stalled_marker
        self._held_at = self._real()
        self._deadline_s = float(deadline_s)
        self._released_at: float | None = None

    def __call__(self) -> float:
        if self._released_at is None:
            if not self._stalled_marker.exists():
                return self._held_at
            self._released_at = self._real()
        return self._held_at + self._deadline_s + (self._real() - self._released_at)


def _run_session_batch(
    tmp_path: Path,
    monkeypatch,
    *,
    label: str,
    fault_points: List[int],
    fault_types: List[str],
    timeout_at_idx: int,
    deadline_s: float | None,
) -> List[Dict[str, Any]]:
    worker = tmp_path / f"worker_{label}.py"
    worker.write_text(_MOCK_WORKER_SCRIPT, encoding="utf-8")
    stalled_marker = tmp_path / f"stalled_{label}"

    def fake_prepare(_renode_test, base_cmd, _cwd, _env):
        session_dir = next(
            arg.split(":", 1)[1]
            for arg in base_cmd
            if arg.startswith("AUDIT_SESSION_DIR:")
        )
        return [
            sys.executable,
            str(worker),
            session_dir,
            str(SCRIPTS_DIR),
            label,
            str(timeout_at_idx),
            str(stalled_marker),
        ]

    monkeypatch.setattr(audit_session_mod, "prepare_renode_command", fake_prepare)
    profile = _dummy_profile()
    work_dir = tmp_path / f"work_{label}"
    work_dir.mkdir()
    with monkeypatch.context() as clock_patch:
        if deadline_s is not None:
            clock_patch.setattr(
                time, "monotonic", _ClockHeldUntilWorkerStalls(stalled_marker, deadline_s)
            )
        with PersistentAuditSession(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            robot_vars=[],
            work_dir=work_dir,
        ) as session:
            deadline = (time.monotonic() + deadline_s) if deadline_s is not None else None
            return sweep_mod._run_batches_in_audit_session(
                audit_session=session,
                repo_root=ROOT,
                renode_test="renode-test",
                robot_suite="tests/ota_fault_point.robot",
                profile=profile,
                fault_points=fault_points,
                robot_vars=[],
                work_dir=work_dir,
                renode_remote_server_dir="",
                fault_types_list=fault_types,
                max_batch_points=len(fault_points),
                deadline_monotonic=deadline,
                deadline_reserve_s=0.0,
            )


def test_timeout_recovery_preserves_exact_read_fault_counts_for_completed_cuts(
    tmp_path, monkeypatch
):
    """Item 196 AT1: 6-cut read-fault batch timing out during cut 3 reports counts for cuts 0-2 only."""
    points = [0, 1, 2, 3, 4, 5]
    ftypes = ["f"] * 6
    results = _run_session_batch(
        tmp_path,
        monkeypatch,
        label="at1_read_faults_timeout",
        fault_points=points,
        fault_types=ftypes,
        timeout_at_idx=3,
        deadline_s=1.0,
    )

    assert [r["fault_at"] for r in results] == points
    # Cuts 0-2 completed; cuts 3-5 are synthetic deadline-exceeded rows.
    for idx in range(3):
        assert results[idx].get("infrastructure_error") is not True
        assert results[idx].get("error_kind") != "sweep_deadline_exceeded"
        assert "_checkpoint_read_fault_summary" not in results[idx]
    for idx in range(3, 6):
        assert results[idx]["infrastructure_error"] is True
        assert results[idx]["error_kind"] == "sweep_deadline_exceeded"
        assert results[idx]["fault_injected"] is False

    # Recovered row 0 carries read_fault_summary for cuts 0-2 ONLY (not hung cut 3).
    rf0 = results[0].get("read_fault_summary")
    assert isinstance(rf0, dict), "recovered row 0 must carry read_fault_summary"
    assert rf0["requested"] is True
    stats = rf0["stats"]
    assert stats["planned"] == 3
    assert stats["armed"] == 3
    assert stats["fired"] == 2  # idx 0 and idx 2 fired; idx 1 did not fire
    assert stats["skipped"] == 0
    assert stats["cpu_path_validated"] == 3
    assert stats["cpu_path_unsupported"] == 0

    # Only row 0 carries the per-batch summary, matching completed batches.
    for idx in range(1, 6):
        assert "read_fault_summary" not in results[idx]

    # Downstream report aggregation sees the recovered counts cleanly.
    agg = audit_report._aggregate_read_fault_summaries(results)
    assert agg is not None
    assert agg["requested"] is True
    assert agg["planned"] == 3
    assert agg["armed"] == 3
    assert agg["fired"] == 2
    assert agg["skipped"] == 0
    assert agg["coverage_validated"] is True


def test_recovered_rows_match_uninterrupted_run_excluding_timing(tmp_path, monkeypatch):
    """Item 196 AT2: each recovered row equals the corresponding uninterrupted row, timing excepted."""
    # Reproduction case: 12-cut batch with no read faults configured, timed out after 8 cuts.
    points_12 = list(range(12))
    ftypes_12 = ["w"] * 12

    complete_12 = _run_session_batch(
        tmp_path,
        monkeypatch,
        label="at2_complete_12",
        fault_points=points_12,
        fault_types=ftypes_12,
        timeout_at_idx=-1,
        deadline_s=None,
    )
    timed_out_12 = _run_session_batch(
        tmp_path,
        monkeypatch,
        label="at2_timeout_after_8",
        fault_points=points_12,
        fault_types=ftypes_12,
        timeout_at_idx=8,
        deadline_s=1.0,
    )

    assert len(complete_12) == 12
    assert len(timed_out_12) == 12
    assert complete_12[0]["read_fault_summary"]["requested"] is False
    assert timed_out_12[0]["read_fault_summary"] == complete_12[0]["read_fault_summary"]

    for idx in range(8):
        assert _strip_timing_fields(timed_out_12[idx]) == _strip_timing_fields(
            complete_12[idx]
        )
    for idx in range(8, 12):
        assert timed_out_12[idx]["error_kind"] == "sweep_deadline_exceeded"

    # Also verify exact row parity for read-fault cuts 0-2 against an uninterrupted 3-cut run.
    complete_rf3 = _run_session_batch(
        tmp_path,
        monkeypatch,
        label="at2_complete_rf3",
        fault_points=[0, 1, 2],
        fault_types=["f", "f", "f"],
        timeout_at_idx=-1,
        deadline_s=None,
    )
    timed_out_rf6 = _run_session_batch(
        tmp_path,
        monkeypatch,
        label="at2_timeout_rf6",
        fault_points=[0, 1, 2, 3, 4, 5],
        fault_types=["f"] * 6,
        timeout_at_idx=3,
        deadline_s=1.0,
    )
    for idx in range(3):
        assert _strip_timing_fields(timed_out_rf6[idx]) == _strip_timing_fields(
            complete_rf3[idx]
        )


def test_checkpoint_read_fault_sidecar_fallback_prefix_trim_and_non_session(
    tmp_path, monkeypatch
):
    """Verify prefix-trim alignment, sidecar fallback, non-mutation, and standalone fallback recovery."""
    rt = _load_runtime_checkpoint_helpers()

    # 1. Prefix-trim consistency: 3 checkpointed rows where row 2 fails identity validation
    #    must attach the cumulative summary from row 1 (cuts 0-1), not row 2.
    res_trim = tmp_path / "trim_batch.json"
    ck_trim = rt["_batch_checkpoint_path"](str(res_trim))
    stats = ReadFaultStats()
    for idx, fp in enumerate((0, 1, 999)):
        stats.record_planned()
        stats.record_armed()
        if idx == 0:
            stats.record_fired()
        row = {
            "fault_at": fp,
            "fault_requested": fp,
            "fault_type": "f",
            "fault_injected": idx == 0,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recovered",
            "signals": {},
        }
        payload = {"stats": stats.as_dict(), "requested": True}
        row_before = dict(row)
        rt["_append_batch_checkpoint"](ck_trim, row, read_fault_summary=payload)
        # Caller row dict must not be mutated with private checkpoint fields.
        assert row == row_before
        rt["_write_read_fault_sidecar"](str(res_trim), payload)

    recovered_trim = renode_runner.load_partial_batch_checkpoint(
        res_trim, [0, 1, 2], expected_fault_types=["f", "f", "f"]
    )
    assert [r["fault_at"] for r in recovered_trim] == [0, 1]
    assert recovered_trim[0]["read_fault_summary"]["stats"]["planned"] == 2
    assert recovered_trim[0]["read_fault_summary"]["stats"]["armed"] == 2
    assert recovered_trim[0]["read_fault_summary"]["stats"]["fired"] == 1
    assert "_checkpoint_read_fault_summary" not in recovered_trim[0]
    assert "read_fault_summary" not in recovered_trim[1]

    # 2. Sidecar-only fallback: checkpoint lines without embedded summary fall back to
    #    the incrementally written <result>.read_fault_summary.json file.
    res_sidecar = tmp_path / "sidecar_only_batch.json"
    ck_sidecar = rt["_batch_checkpoint_path"](str(res_sidecar))
    for fp in (0, 1):
        rt["_append_batch_checkpoint"](
            ck_sidecar,
            {
                "fault_at": fp,
                "fault_requested": fp,
                "fault_type": "w",
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_class": "recovered",
                "signals": {},
            },
        )
    zero_payload = {"stats": ReadFaultStats().as_dict(), "requested": False}
    rt["_write_read_fault_sidecar"](str(res_sidecar), zero_payload)
    recovered_sidecar = renode_runner.load_partial_batch_checkpoint(
        res_sidecar, [0, 1, 2], expected_fault_types=["w", "w", "w"]
    )
    assert len(recovered_sidecar) == 2
    assert recovered_sidecar[0]["read_fault_summary"] == zero_payload
    assert "read_fault_summary" not in recovered_sidecar[1]

    # 3. Non-session _run_batch_with_fallback timeout also recovers read_fault_summary.
    fb_work = tmp_path / "fb_work"
    fb_work.mkdir()
    clock = [1000.0]
    monkeypatch.setattr(renode_runner.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        renode_runner, "prepare_renode_command", lambda _rt, cmd, _rr, _env: cmd
    )

    def fake_timeout_subproc(cmd, **_kw):
        result_path = next(
            Path(cmd[i + 1].split(":", 1)[1])
            for i, arg in enumerate(cmd[:-1])
            if arg == "--variable" and cmd[i + 1].startswith("RESULT_FILE:")
        )
        ck = rt["_batch_checkpoint_path"](str(result_path))
        st = ReadFaultStats()
        for fp in (0, 1):
            st.record_planned()
            st.record_armed()
            st.record_fired()
            rf_payload = {"stats": st.as_dict(), "requested": True}
            rt["_append_batch_checkpoint"](
                ck,
                {
                    "fault_at": fp,
                    "fault_requested": fp,
                    "fault_type": "f",
                    "fault_injected": True,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "fault_class": "recovered",
                    "signals": {},
                },
                read_fault_summary=rf_payload,
            )
            rt["_write_read_fault_sidecar"](str(result_path), rf_payload)
        clock[0] += 50.0
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=50.0, output="", stderr="")

    monkeypatch.setattr(renode_runner, "run_renode_subprocess", fake_timeout_subproc)
    fb_rows = renode_runner._run_batch_with_fallback(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_profile(),
        fault_points=[0, 1, 2],
        robot_vars=[],
        work_dir=fb_work,
        renode_remote_server_dir="",
        fault_types_list=["f", "f", "f"],
        deadline_monotonic=1050.0,
        deadline_reserve_s=0.0,
    )
    assert [r["fault_at"] for r in fb_rows] == [0, 1, 2]
    assert fb_rows[0]["read_fault_summary"]["requested"] is True
    assert fb_rows[0]["read_fault_summary"]["stats"]["planned"] == 2
    assert fb_rows[0]["read_fault_summary"]["stats"]["armed"] == 2
    assert fb_rows[0]["read_fault_summary"]["stats"]["fired"] == 2
    assert fb_rows[2]["error_kind"] == "sweep_deadline_exceeded"

    # 4. Guard that run_runtime_fault_sweep.py itself wires incremental checkpoint + sidecar writes.
    runtime_src = (SCRIPTS_DIR / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    assert "read_fault_summary=_rf_ck_payload" in runtime_src
    assert "_write_read_fault_sidecar(result_file, _rf_ck_payload)" in runtime_src
