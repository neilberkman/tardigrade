# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Tests for Item 170 Part 3: cgroup OOM-kill classification as infrastructure failures."""

from __future__ import annotations

import json
import os
import signal
import stat
import sys
import time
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
import audit_session as audit_session_mod  # noqa: E402
import concurrent_state_search  # noqa: E402
import memory_telemetry  # noqa: E402
import renode_runner  # noqa: E402
from audit_session import PersistentAuditSession  # noqa: E402
from concurrent_state_search import (  # noqa: E402
    RenodeStateSearchWorker,
    WorkerInfrastructureError,
)
from renode_runner import RenodeOomKillError  # noqa: E402


def _write_events(cg_dir: Path, oom_kill: int, *, max_hits: int = 0) -> None:
    (cg_dir / "memory.events").write_text(
        f"low 0\nhigh 0\nmax {max_hits}\noom {oom_kill}\noom_kill {oom_kill}\noom_group_kill 0\n",
        encoding="utf-8",
    )


def _write_killable_fake_renode(
    script_path: Path,
    *,
    cgroup_dir: Path,
    increment_oom_kill: bool,
) -> Path:
    """Create a fake renode-test where worker 1 (or batch child) dies via real SIGKILL."""
    inc_flag = "True" if increment_oom_kill else "False"
    code = f"""#!{sys.executable}
import fcntl
import hashlib
import json
import os
import signal
import sys
import time
from pathlib import Path

CGROUP_DIR = Path({str(cgroup_dir)!r})
INCREMENT_OOM = {inc_flag}


def parse_robot_vars(argv):
    variables = {{}}
    i = 1
    while i < len(argv):
        if argv[i] == "--variable" and i + 1 < len(argv):
            raw = argv[i + 1]
            if ":" in raw:
                k, v = raw.split(":", 1)
                variables[k] = v
            i += 2
        else:
            i += 1
    return variables


def publish(path: Path, text: str) -> None:
    # Polled IPC files are parsed immediately once visible, so publish them
    # atomically via a same-directory temp file and rename.
    tmp = path.with_name(f".{{path.name}}.{{os.getpid()}}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def simulate_sigkill():
    if INCREMENT_OOM:
        ev = CGROUP_DIR / "memory.events"
        lock = CGROUP_DIR / "memory.events.lock"
        # Serialize read-modify-write when multiple workers die concurrently.
        with open(lock, "a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            current = 0
            if ev.is_file():
                for line in ev.read_text(encoding="utf-8").splitlines():
                    parts = line.strip().split()
                    if len(parts) == 2 and parts[0] == "oom_kill":
                        current = int(parts[1])
            publish(
                ev,
                f"low 0\\nhigh 0\\nmax 5\\noom {{current + 1}}\\noom_kill {{current + 1}}\\n",
            )
    os.kill(os.getpid(), signal.SIGKILL)


def write_calibration(result_file: Path):
    trace_file = result_file.parent / "write_trace.csv"
    trace_file.write_text(
        "write_index,flash_offset,value,width,pc\\n"
        "0,0x00000100,0x11223344,4,0x10000100\\n"
        "1,0x00000108,0x55667788,4,0x10000108\\n"
        "2,0x00000110,0x99AABBCC,4,0x10000110\\n",
        encoding="utf-8",
    )
    result_file.write_text(
        json.dumps({{
            "calibration": True,
            "total_writes": 3,
            "total_erases": 0,
            "trace_file": str(trace_file),
            "calibration_stop_reason": "vtor_captured",
            "calibration_elapsed_s": 0.05,
            "calibration_emulated_s": 0.02,
            "calibration_boot_outcome": "success",
        }}),
        encoding="utf-8",
    )


def run_rs_worker_loop(ipc_dir: Path, *, die_on_boot: bool):
    ipc_dir.mkdir(parents=True, exist_ok=True)
    init_file = ipc_dir / "initial_state.bin"
    init_bytes = bytes([0xFF]) * 0x4000
    init_file.write_bytes(init_bytes)
    ident = hashlib.sha256(init_bytes).hexdigest()
    cal_ops_file = ipc_dir / "calibration_operations.json"
    cal_ops_file.write_text(
        json.dumps({{
            "operations": [
                {{"kind": "write", "write_index": 1, "operation_index": 0, "sequence": 0, "offset": 0x100, "width": 8, "value": 0x11223344}},
                {{"kind": "write", "write_index": 2, "operation_index": 1, "sequence": 1, "offset": 0x108, "width": 8, "value": 0x55667788}},
                {{"kind": "write", "write_index": 3, "operation_index": 2, "sequence": 2, "offset": 0x110, "width": 8, "value": 0x99AABBCC}},
            ]
        }}),
        encoding="utf-8",
    )
    publish(
        ipc_dir / "ready.json",
        json.dumps({{
            "ok": True,
            "startup_s": 0.05,
            "initial_state_identity": ident,
            "initial_state_file": str(init_file),
            "initial_state_uncorrectable_words": [],
            "calibration_operations_file": str(cal_ops_file),
            "flash_base": 0x10100000,
            "page_size": 0x1000,
            "erase_fill": 0xFF,
            "effective_backend_kind": "mram",
            "effective_program_unit": 8,
            "total_writes": 3,
            "total_erases": 0,
            "torn_word_mode": "uncorrectable",
            "torn_word_choices": [],
            "torn_word_seed": 0,
            "torn_word_point_modes": [],
            "slot_ranges": {{"exec": [0x10100000, 0x10102000], "staging": [0x10102000, 0x10104000]}},
            "metadata_regions": [],
            "bootloader_region": None,
            "initial_coverage": [],
            "renode_version": "fake-renode-1.0",
            "image_loads": [],
            "backend_kind": "mram",
        }}),
    )
    seq = 0
    while True:
        seq += 1
        req_path = ipc_dir / f"req_{{seq}}.json"
        resp_path = ipc_dir / f"resp_{{seq}}.json"
        while not req_path.is_file():
            time.sleep(0.01)
        req = json.loads(req_path.read_text(encoding="utf-8"))
        cmd = req.get("cmd")
        if cmd == "shutdown":
            publish(resp_path, json.dumps({{"ok": True, "seq": seq}}))
            return
        if cmd == "boot":
            if die_on_boot:
                simulate_sigkill()
            time.sleep(0.05)
            publish(
                resp_path,
                json.dumps({{
                    "ok": True,
                    "seq": seq,
                    "worker_boot_s": 0.05,
                    "result": {{
                        "fault_at": 0,
                        "fault_requested": 0,
                        "fault_type": "rs",
                        "fault_injected": True,
                        "boot_outcome": "success",
                        "boot_slot": "exec",
                        "vtor": "0x10100000",
                        "signals": {{"marker_ok": True, "marker_actual": "0x50325041"}},
                    }},
                    "recovery_operations": [],
                    "trace_base_same_as_input": True,
                }}),
            )


def main():
    v = parse_robot_vars(sys.argv)
    if v.get("AUDIT_SESSION_DIR"):
        session_dir = Path(v["AUDIT_SESSION_DIR"])
        session_dir.mkdir(parents=True, exist_ok=True)
        publish(session_dir / "ready.json", json.dumps({{"ok": True, "startup_s": 0.05}}))
        seq = 0
        while True:
            seq += 1
            req_path = session_dir / f"req_{{seq}}.json"
            resp_path = session_dir / f"resp_{{seq}}.json"
            while not req_path.is_file():
                time.sleep(0.01)
            req = json.loads(req_path.read_text(encoding="utf-8"))
            cmd = req.get("cmd")
            if cmd == "shutdown":
                publish(resp_path, json.dumps({{"ok": True}}))
                return 0
            if cmd == "calibrate":
                write_calibration(Path(req["result_file"]))
                publish(resp_path, json.dumps({{"ok": True}}))
            elif cmd == "control":
                publish(
                    Path(req["result_file"]),
                    json.dumps({{
                        "fault_at": int(req.get("fault_at", -1)),
                        "fault_requested": int(req.get("fault_at", -1)),
                        "fault_type": "control",
                        "fault_injected": False,
                        "boot_outcome": "success",
                        "boot_slot": "exec",
                        "vtor": "0x10100000",
                        "signals": {{"marker_ok": True, "marker_actual": "0x50325041"}},
                    }}),
                )
                publish(resp_path, json.dumps({{"ok": True}}))
            elif cmd == "rs_worker":
                run_rs_worker_loop(Path(req["worker_dir"]), die_on_boot=False)
                publish(resp_path, json.dumps({{"ok": True}}))
        return 0

    if v.get("CALIBRATION_MODE", "").lower() == "true":
        write_calibration(Path(v["RESULT_FILE"]))
        return 0

    if v.get("FAULT_TYPE_CSV") == "rs_worker":
        # Standalone worker (worker 1 in a 2-worker search) gets SIGKILLed during boot.
        run_rs_worker_loop(Path(v["STATE_SEARCH_WORKER_DIR"]), die_on_boot=True)
        return 0

    if "FAULT_POINTS_CSV" in v and v["FAULT_POINTS_CSV"]:
        simulate_sigkill()

    # Control run.
    fault_at = int(v.get("FAULT_AT", "0"))
    Path(v["RESULT_FILE"]).write_text(
        json.dumps({{
            "fault_at": fault_at,
            "fault_requested": fault_at,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "vtor": "0x10100000",
            "signals": {{"marker_ok": True, "marker_actual": "0x50325041"}},
        }}),
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"""
    script_path.write_text(code, encoding="utf-8")
    script_path.chmod(script_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script_path


def test_oom_kill_detection_helpers(tmp_path: Path) -> None:
    cg = tmp_path / "cgroup"
    cg.mkdir()
    assert memory_telemetry.read_cgroup_oom_kill_count(cg) is None

    _write_events(cg, 0)
    assert memory_telemetry.read_cgroup_oom_kill_count(cg) == 0
    assert memory_telemetry.is_sigkill_returncode(-9) is True
    assert memory_telemetry.is_sigkill_returncode(137) is True
    assert memory_telemetry.is_sigkill_returncode(-15) is False
    assert memory_telemetry.is_sigkill_returncode(1) is False

    # SIGKILL without oom_kill increment -> not classified as OOM kill.
    assert memory_telemetry.detect_cgroup_oom_kill(-9, 0, cgroup_dir=cg) == (False, 0)

    # Increment oom_kill -> SIGKILL is classified as OOM kill with delta.
    _write_events(cg, 2)
    assert memory_telemetry.detect_cgroup_oom_kill(-9, 0, cgroup_dir=cg) == (True, 2)
    assert memory_telemetry.detect_cgroup_oom_kill(137, 1, cgroup_dir=cg) == (True, 1)

    # Non-SIGKILL exit even after oom_kill rise -> not classified as OOM kill.
    assert memory_telemetry.detect_cgroup_oom_kill(1, 0, cgroup_dir=cg) == (False, 0)


def _report_worker_0_ready_only_once_worker_1_is_seen_ready(monkeypatch) -> None:
    """Have the host admit both workers before it dispatches the first state.

    Worker 0 is reported ready only after the host has seen worker 1 ready,
    whichever process starts faster, so each worker gets one of the two states.
    """
    real_worker_cls = concurrent_state_search.RenodeStateSearchWorker
    made: dict[int, RenodeStateSearchWorker] = {}

    class _ReadyOncePeerIsReady(real_worker_cls):
        def __init__(self, **kwargs) -> None:
            super().__init__(**kwargs)
            made[self.worker_id] = self

        def wait_ready(self, timeout_s: float = 180.0):
            info = super().wait_ready(timeout_s)
            if self.worker_id == 0:
                deadline = time.monotonic() + float(timeout_s)
                while made[1].poll_ready(deadline=deadline, timeout_s=timeout_s) is None:
                    time.sleep(0.01)
            return info

    monkeypatch.setattr(
        concurrent_state_search, "RenodeStateSearchWorker", _ReadyOncePeerIsReady
    )


def test_state_search_worker_oom_kill_vs_plain_sigkill_end_to_end(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Acceptance Test 4: SIGKILL + oom_kill rise -> OOM infrastructure failure; SIGKILL alone -> existing classification."""
    profile_path = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    _report_worker_0_ready_only_once_worker_1_is_seen_ready(monkeypatch)

    # --- Case 1: SIGKILL with cgroup oom_kill increment ---
    cg_oom = tmp_path / "cg_oom"
    cg_oom.mkdir()
    _write_events(cg_oom, 0)
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(cg_oom))
    fake_renode_oom = _write_killable_fake_renode(
        tmp_path / "fake-renode-oom",
        cgroup_dir=cg_oom,
        increment_oom_kill=True,
    )
    report_oom_path = tmp_path / "report_oom.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile", str(profile_path),
            "--renode-test", str(fake_renode_oom),
            "--workers", "2",
            "--output", str(report_oom_path),
            "--no-assert-verdict",
        ],
    )
    rc_oom = audit_bootloader.main()
    assert rc_oom == 0
    rep_oom = json.loads(report_oom_path.read_text(encoding="utf-8"))
    rs_summary_oom = rep_oom["summary"]["runtime_sweep"]

    # Reported as an infrastructure failure naming OOM kill and worker count — never as a finding.
    assert rs_summary_oom["oom_kill_points"] == 1
    assert rs_summary_oom["infrastructure_error_points"] == 1
    assert rs_summary_oom["runner_error_points"] == 0
    assert rs_summary_oom["issue_points"] == 0
    assert rs_summary_oom["bricks"] == 0
    assert rs_summary_oom["unclassified_findings"] == 0
    assert rs_summary_oom["campaign_complete"] is False
    assert rs_summary_oom["campaign_integrity"]["oom_kills"] == 1
    assert rs_summary_oom["campaign_integrity"]["oom_kill_workers"] == 2
    assert rep_oom["security_aggregate"]["status"] == "INCONCLUSIVE"
    assert rep_oom["summary"]["verdict_status"] == "error"
    assert "OOM kill" in rep_oom["verdict"]
    assert "2 worker(s)" in rep_oom["verdict"]

    fault_rows_oom = [r for r in rep_oom["runtime_sweep_results"] if not r.get("is_control")]
    assert len(fault_rows_oom) == 1
    assert fault_rows_oom[0]["infrastructure_error"] is True
    assert fault_rows_oom[0]["fault_injected"] is False
    assert fault_rows_oom[0]["boot_outcome"] == "infra_error"
    assert fault_rows_oom[0]["error_kind"] == "worker_oom_kill"
    assert fault_rows_oom[0]["oom_kill_workers"] == 2
    assert "OOM kill" in fault_rows_oom[0]["error"]
    assert "2 worker(s)" in fault_rows_oom[0]["error"]

    # --- Case 2: SIGKILL without cgroup oom_kill increment ---
    cg_plain = tmp_path / "cg_plain"
    cg_plain.mkdir()
    _write_events(cg_plain, 0)
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(cg_plain))
    fake_renode_plain = _write_killable_fake_renode(
        tmp_path / "fake-renode-plain-sigkill",
        cgroup_dir=cg_plain,
        increment_oom_kill=False,
    )
    report_plain_path = tmp_path / "report_plain.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile", str(profile_path),
            "--renode-test", str(fake_renode_plain),
            "--workers", "2",
            "--output", str(report_plain_path),
            "--no-assert-verdict",
        ],
    )
    rc_plain = audit_bootloader.main()
    assert rc_plain == 0
    rep_plain = json.loads(report_plain_path.read_text(encoding="utf-8"))
    rs_summary_plain = rep_plain["summary"]["runtime_sweep"]

    # Preserves today's classification (runner_error / generic infrastructure error, no OOM kill).
    assert rs_summary_plain["oom_kill_points"] == 0
    assert rs_summary_plain["infrastructure_error_points"] == 1
    assert rs_summary_plain["runner_error_points"] == 1
    assert rs_summary_plain["campaign_integrity"]["oom_kills"] == 0
    assert "OOM kill" not in rep_plain["verdict"]
    assert "1 infrastructure error(s)" in rep_plain["verdict"]

    fault_rows_plain = [r for r in rep_plain["runtime_sweep_results"] if not r.get("is_control")]
    assert len(fault_rows_plain) == 1
    assert fault_rows_plain[0]["infrastructure_error"] is True
    assert fault_rows_plain[0]["error_kind"] == "runner_error"
    assert "OOM kill" not in fault_rows_plain[0]["error"]


def test_renode_state_search_worker_error_kind_oom_vs_crash(
    tmp_path: Path,
    monkeypatch,
) -> None:
    cg = tmp_path / "cg"
    cg.mkdir()
    _write_events(cg, 0)
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(cg))

    worker = object.__new__(RenodeStateSearchWorker)
    worker.worker_id = 1
    worker.num_workers = 3
    worker._oom_kill_baseline = 0
    worker.stdout_log = tmp_path / "out.log"
    worker.stderr_log = tmp_path / "err.log"
    worker._proc = SimpleNamespace(returncode=-9)

    # Without oom_kill increment -> worker_crash (existing classification).
    err_plain = worker._process_exit_error("crashed while executing boot seq 1")
    assert isinstance(err_plain, WorkerInfrastructureError)
    assert err_plain.error_kind == "worker_crash"
    assert "OOM kill" not in str(err_plain)

    # With oom_kill increment -> worker_oom_kill naming OOM kill and worker count.
    _write_events(cg, 1)
    err_oom = worker._process_exit_error("crashed while executing boot seq 1")
    assert isinstance(err_oom, WorkerInfrastructureError)
    assert err_oom.error_kind == "worker_oom_kill"
    assert "OOM kill" in str(err_oom)
    assert "3 worker(s)" in str(err_oom)


def test_ordinary_batch_sweep_and_persistent_session_oom_classification(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Non-state-search sweep and PersistentAuditSession also classify cgroup OOM kills cleanly."""
    cg = tmp_path / "cg_batch"
    cg.mkdir()
    _write_events(cg, 0)
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(cg))

    # 1) Ordinary 2-worker parallel sweep where batch subprocess is OOM-killed.
    base_profile = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    raw = yaml.safe_load(base_profile.read_text(encoding="utf-8"))
    raw["name"] = "oom_parallel_sweep_fixture"
    raw["platform"] = str(ROOT / raw["platform"])
    raw["bootloader"]["elf"] = str(ROOT / raw["bootloader"]["elf"])
    raw["images"]["exec"] = str(ROOT / raw["images"]["exec"])
    raw["fault_sweep"]["phase2_fault"] = {"enabled": False}
    raw["fault_sweep"]["max_writes"] = 2
    prof_path = tmp_path / "sweep_profile.yaml"
    prof_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

    fake_renode_oom = _write_killable_fake_renode(
        tmp_path / "fake-renode-batch-oom",
        cgroup_dir=cg,
        increment_oom_kill=True,
    )
    report_path = tmp_path / "batch_oom_report.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile", str(prof_path),
            "--renode-test", str(fake_renode_oom),
            "--workers", "2",
            "--no-trace-replay",
            "--output", str(report_path),
            "--no-assert-verdict",
        ],
    )
    rc = audit_bootloader.main()
    assert rc == 0
    rep = json.loads(report_path.read_text(encoding="utf-8"))
    rs = rep["summary"]["runtime_sweep"]
    assert rs["oom_kill_points"] == 2
    assert rs["issue_points"] == 0
    assert rs["bricks"] == 0
    assert "OOM kill" in rep["verdict"]
    assert "2 worker(s)" in rep["verdict"]
    assert rep["security_aggregate"]["status"] == "INCONCLUSIVE"
    assert rep["summary"]["verdict_status"] == "error"

    # 2) PersistentAuditSession raises RenodeOomKillError on SIGKILL + oom_kill rise,
    #    and plain RuntimeError on SIGKILL without oom_kill rise.
    session = object.__new__(PersistentAuditSession)
    session.num_workers = 1
    session.result_file = tmp_path / 'session_result.json'
    session.stdout_log = tmp_path / "s_out.log"
    session.stderr_log = tmp_path / "s_err.log"
    session._proc = SimpleNamespace(returncode=-9)

    _write_events(cg, 5)
    session._oom_kill_baseline = 5
    with pytest.raises(RuntimeError) as exc_plain:
        session._raise_exit_error("while running batch")
    assert not isinstance(exc_plain.value, RenodeOomKillError)

    _write_events(cg, 6)
    with pytest.raises(RenodeOomKillError) as exc_oom:
        session._raise_exit_error("while running batch")
    assert "OOM kill" in str(exc_oom.value)
    assert "1 worker(s)" in str(exc_oom.value)
