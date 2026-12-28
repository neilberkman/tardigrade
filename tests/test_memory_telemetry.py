# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Tests for Item 170 Part 1: process-tree peak memory and cgroup memory.peak reporting."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_bootloader  # noqa: E402
import audit_session as audit_session_mod  # noqa: E402
import calibration_cache  # noqa: E402
import memory_telemetry  # noqa: E402
import performance_budget  # noqa: E402
import renode_runner  # noqa: E402
from audit_session import PersistentAuditSession  # noqa: E402
from renode_runner import CalibrationResult  # noqa: E402


def _write_fake_renode_executable(script_path: Path) -> Path:
    """Create a real executable child process speaking Tardigrade's renode-test protocol.

    Supports:
    - AUDIT_SESSION_DIR (persistent session: calibrate, control, batch, rs_worker, shutdown)
    - CALIBRATION_MODE:true (single-point calibration writing trace + calibration JSON)
    - FAULT_TYPE_CSV:rs_worker (concurrent state-search worker IPC protocol)
    - Control run (FAULT_AT >= 999999)
    - Ordinary batch run (FAULT_POINTS_CSV)
    """
    code = f"""#!{sys.executable}
import hashlib
import json
import os
import sys
import time
from pathlib import Path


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
    # The host parses ready/response files as soon as they are visible, so
    # they appear complete under their final name: temp file, then rename.
    tmp = path.with_name(f".{{path.name}}.{{os.getpid()}}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def write_calibration(result_file: Path):
    time.sleep(0.12)
    trace_file = result_file.parent / "write_trace.csv"
    trace_file.write_text(
        "write_index,flash_offset,value,width,pc\\n"
        "0,0x00000100,0x11223344,4,0x10000100\\n"
        "1,0x00000104,0x55667788,4,0x10000108\\n"
        "2,0x00000108,0x99AABBCC,4,0x10000110\\n",
        encoding="utf-8",
    )
    result_file.write_text(
        json.dumps({{
            "calibration": True,
            "total_writes": 3,
            "total_erases": 0,
            "trace_file": str(trace_file),
            "calibration_stop_reason": "vtor_captured",
            "calibration_elapsed_s": 0.12,
            "calibration_emulated_s": 0.05,
            "calibration_boot_outcome": "success",
        }}),
        encoding="utf-8",
    )


def run_rs_worker_loop(ipc_dir: Path):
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
    time.sleep(0.12)
    publish(
        ipc_dir / "ready.json",
        json.dumps({{
            "ok": True,
            "startup_s": 0.1,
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
            time.sleep(0.08)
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
        elif cmd == "cross_check":
            publish(
                resp_path,
                json.dumps({{
                    "ok": True,
                    "seq": seq,
                    "worker_boot_s": 0.02,
                    "status": {{"ok": True}},
                }}),
            )
        else:
            publish(
                resp_path,
                json.dumps({{"ok": False, "error": f"unexpected cmd {{cmd}}"}}),
            )


def main():
    v = parse_robot_vars(sys.argv)
    # Allocate a small buffer so the worker process has measurable RSS and stays
    # alive long enough for host-side ProcessTreeSampler / RunMemoryTracker.
    _hold = bytearray(4 * 1024 * 1024)
    _hold[0] = 1
    _hold[-1] = 2

    if v.get("AUDIT_SESSION_DIR"):
        session_dir = Path(v["AUDIT_SESSION_DIR"])
        session_dir.mkdir(parents=True, exist_ok=True)
        time.sleep(0.08)
        publish(
            session_dir / "ready.json",
            json.dumps({{"ok": True, "startup_s": 0.08}}),
        )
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
                time.sleep(0.08)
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
                run_rs_worker_loop(Path(req["worker_dir"]))
                publish(resp_path, json.dumps({{"ok": True}}))
            else:
                publish(
                    resp_path,
                    json.dumps({{"ok": False, "error": f"unsupported session cmd {{cmd}}"}}),
                )
        return 0

    if v.get("CALIBRATION_MODE", "").lower() == "true":
        write_calibration(Path(v["RESULT_FILE"]))
        return 0

    if v.get("FAULT_TYPE_CSV") == "rs_worker":
        run_rs_worker_loop(Path(v["STATE_SEARCH_WORKER_DIR"]))
        return 0

    # Control or ordinary batch run.
    time.sleep(0.10)
    result_file = Path(v["RESULT_FILE"])
    if "FAULT_POINTS_CSV" in v and v["FAULT_POINTS_CSV"]:
        points = [int(x) for x in v["FAULT_POINTS_CSV"].split(",") if x.strip()]
        ftypes = [x for x in v.get("FAULT_TYPE_CSV", "").split(",") if x.strip()]
        if not ftypes:
            ftypes = ["w"] * len(points)
        rows = [
            {{
                "fault_at": fp,
                "fault_requested": fp,
                "fault_type": ft,
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "vtor": "0x10100000",
                "signals": {{"marker_ok": True, "marker_actual": "0x50325041"}},
            }}
            for fp, ft in zip(points, ftypes)
        ]
        result_file.write_text(json.dumps(rows), encoding="utf-8")
    else:
        fault_at = int(v.get("FAULT_AT", "0"))
        result_file.write_text(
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


def test_tree_rss_and_cgroup_memory_peak_readers(tmp_path: Path, monkeypatch) -> None:
    rss = memory_telemetry.tree_rss_bytes(os.getpid())
    assert rss > 0
    # performance_budget delegates to the shared helper cleanly when psutil is present.
    if memory_telemetry.psutil is not None:
        assert performance_budget._tree_rss_bytes(
            memory_telemetry.psutil.Process(os.getpid())
        ) > 0
    if Path("/proc").is_dir():
        assert memory_telemetry._proc_tree_rss_bytes(os.getpid()) > 0

    fake_cg = tmp_path / "cgroup"
    fake_cg.mkdir()
    assert memory_telemetry.read_cgroup_memory_peak(fake_cg) is None

    (fake_cg / "memory.peak").write_text("536870912\n", encoding="utf-8")
    assert memory_telemetry.read_cgroup_memory_peak(fake_cg) == 536870912

    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(fake_cg))
    assert memory_telemetry.read_cgroup_memory_peak() == 536870912

    (fake_cg / "memory.peak").write_text("not-a-number\n", encoding="utf-8")
    assert memory_telemetry.read_cgroup_memory_peak() is None


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS child process lookup")
def test_tree_rss_includes_grandchildren_without_listing_all_host_pids() -> None:
    import cProfile

    psutil = pytest.importorskip("psutil")
    # The grandchild announces itself and waits for EOF on the inherited pipe.
    grandchild = "import os, sys; print(os.getpid(), flush=True); sys.stdin.read()"
    child = (
        "import subprocess, sys; "
        f"subprocess.run([sys.executable, '-c', {grandchild!r}], check=True)"
    )
    with subprocess.Popen(
        [sys.executable, "-c", child], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    ) as proc:
        grandchild_pid = int(proc.stdout.readline())
        root = psutil.Process()
        with cProfile.Profile() as calls:
            rss = memory_telemetry.tree_rss_bytes(root)
        assert rss > 0
        assert psutil.pids.__code__ not in {entry.code for entry in calls.getstats()}
        descendants = {p.pid for p in memory_telemetry._descendants(root)}
        assert {proc.pid, grandchild_pid} <= descendants


def test_run_renode_subprocess_samples_peak_rss_into_active_tracker(tmp_path: Path) -> None:
    # The child holds a buffer larger than any pipe and writes it to stdout.
    # The write completes only once the host reads the pipe, and the host
    # reads it after the sampler has taken its first sample, so the child is
    # alive for that sample however long the sample takes.
    held_bytes = 4 * 1024 * 1024
    cmd = [
        sys.executable,
        "-c",
        "import sys; b = bytearray(b'x') * {}; sys.stdout.buffer.write(b)".format(held_bytes),
    ]
    tracker = memory_telemetry.RunMemoryTracker(default_worker_id="0")
    with tracker.track():
        proc = renode_runner.run_renode_subprocess(
            cmd,
            cwd=str(tmp_path),
            env=os.environ.copy(),
            timeout_s=120.0,
        )
    assert proc.returncode == 0
    assert len(proc.stdout) == held_bytes
    assert getattr(proc, "peak_rss_bytes", 0) > 0
    snap = tracker.snapshot(include_cgroup=False)
    assert snap["run_peak_rss_bytes"] > 0
    assert snap["worker_peak_rss_bytes"]["0"] > 0
    assert snap["max_worker_peak_rss_bytes"] == snap["worker_peak_rss_bytes"]["0"]


def test_persistent_audit_session_measures_calibration_peak_rss(
    tmp_path: Path,
    monkeypatch,
) -> None:
    mock_worker = tmp_path / "mock_session.py"
    mock_worker.write_text(
        """
import json, os, sys, time
from pathlib import Path

def publish(path, text):
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)

session_dir = Path(sys.argv[1])
_hold = bytearray(4 * 1024 * 1024)
_hold[0] = 7
publish(session_dir / "ready.json", json.dumps({"ok": True, "startup_s": 0.1}))
seq = 0
while True:
    seq += 1
    req_path = session_dir / f"req_{seq}.json"
    resp_path = session_dir / f"resp_{seq}.json"
    while not req_path.is_file():
        time.sleep(0.01)
    req = json.loads(req_path.read_text(encoding="utf-8"))
    if req["cmd"] == "shutdown":
        publish(resp_path, json.dumps({"ok": True}))
        break
    if req["cmd"] == "calibrate":
        time.sleep(0.12)
        Path(req["result_file"]).write_text(
            json.dumps({
                "calibration": True,
                "total_writes": 5,
                "total_erases": 0,
                "calibration_stop_reason": "vtor_captured",
                "calibration_elapsed_s": 0.12,
                "calibration_emulated_s": 0.05,
            }),
            encoding="utf-8",
        )
        publish(resp_path, json.dumps({"ok": True}))
""",
        encoding="utf-8",
    )

    def fake_prepare_cmd(renode_test, cmd, repo_root, env):
        session_dir = next(
            arg.split(":", 1)[1] for arg in cmd if isinstance(arg, str) and arg.startswith("AUDIT_SESSION_DIR:")
        )
        return [sys.executable, str(mock_worker), session_dir]

    monkeypatch.setattr(audit_session_mod, "prepare_renode_command", fake_prepare_cmd)
    profile = SimpleNamespace(
        name="mem_session_fixture",
        expect=SimpleNamespace(control_outcome="success", control_slot=None, control_image=None),
        fault_sweep=SimpleNamespace(
            max_writes_cap=100,
            calibration_stop=SimpleNamespace(address=None, success_criteria=False),
            sweep_hash_bypass_symbols=[],
            run_duration="1.0",
            boot_cycles=1,
            phase2_fault=SimpleNamespace(
                enabled=False,
                state_search=SimpleNamespace(enabled=False),
            ),
        ),
        has_update_sequence=False,
    )
    tracker = memory_telemetry.RunMemoryTracker()
    with tracker.track():
        with PersistentAuditSession(
            repo_root=ROOT,
            renode_test="fake-renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            robot_vars=[],
            work_dir=tmp_path,
        ) as session:
            cal = session.run_calibration(profile=profile)
            assert session.peak_rss_bytes > 0
    assert cal.peak_rss_bytes is not None and cal.peak_rss_bytes > 0
    snap = tracker.snapshot(include_cgroup=False)
    assert snap["worker_peak_rss_bytes"]["0"] > 0
    assert snap["run_peak_rss_bytes"] > 0


def test_calibration_cache_persists_and_validates_peak_rss_bytes(tmp_path: Path) -> None:
    cache_path = tmp_path / "cal_cache.json"
    cal = CalibrationResult(
        total_writes=10,
        total_erases=0,
        trace_file=None,
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        stop_reason="vtor_captured",
        peak_rss_bytes=123_456_789,
    )
    calibration_cache.save_calibration(
        str(cache_path),
        cal,
        "test-key",
        hmac_key=None,
    )
    loaded = calibration_cache.load_calibration(
        str(cache_path),
        "test-key",
        tmp_path / "restore",
        allow_unsigned=True,
    )
    assert loaded is not None
    assert loaded.peak_rss_bytes == 123_456_789

    # Backward compatibility: older v7 caches without peak_rss_bytes still load.
    raw = json.loads(cache_path.read_text(encoding="utf-8"))
    raw.pop("peak_rss_bytes", None)
    cache_path.write_text(json.dumps(raw), encoding="utf-8")
    loaded_legacy = calibration_cache.load_calibration(
        str(cache_path),
        "test-key",
        tmp_path / "restore_legacy",
        allow_unsigned=True,
    )
    assert loaded_legacy is not None
    assert loaded_legacy.peak_rss_bytes is None

    # Invalid negative/zero/bool peak_rss_bytes is rejected.
    raw["peak_rss_bytes"] = -5
    cache_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="peak_rss_bytes"):
        calibration_cache.load_calibration(
            str(cache_path),
            "test-key",
            tmp_path / "restore_bad",
            allow_unsigned=True,
        )


def _run_audit(monkeypatch, argv: list[str]) -> int:
    monkeypatch.setattr(sys, "argv", ["audit_bootloader.py", *argv])
    return audit_bootloader.main()


def test_two_worker_search_report_records_worker_run_and_cgroup_peak_memory(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Acceptance Test 3: two-worker search records per-worker peak RSS, run peak RSS, and cgroup memory.peak."""
    fake_renode = _write_fake_renode_executable(tmp_path / "fake-renode-test")
    fake_cg = tmp_path / "cgroup"
    fake_cg.mkdir()
    expected_cgroup_peak = 314_572_800  # 300 MiB
    (fake_cg / "memory.peak").write_text(f"{expected_cgroup_peak}\n", encoding="utf-8")
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(fake_cg))

    report_path = tmp_path / "search_report.json"
    profile_path = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    rc = _run_audit(monkeypatch, [
        "--profile", str(profile_path),
        "--renode-test", str(fake_renode),
        "--workers", "2",
        "--output", str(report_path),
        "--no-assert-verdict",
    ])
    assert rc == 0, f"audit_bootloader failed with rc={rc}"
    report = json.loads(report_path.read_text(encoding="utf-8"))

    mem = report["memory"]
    assert mem["run_peak_rss_bytes"] > 0
    assert set(mem["worker_peak_rss_bytes"].keys()) >= {"0", "1"}
    assert mem["worker_peak_rss_bytes"]["0"] > 0
    assert mem["worker_peak_rss_bytes"]["1"] > 0
    assert mem["max_worker_peak_rss_bytes"] >= max(
        mem["worker_peak_rss_bytes"]["0"],
        mem["worker_peak_rss_bytes"]["1"],
    )
    assert mem["cgroup_memory_peak_bytes"] == expected_cgroup_peak
    assert report["calibration"]["peak_rss_bytes"] > 0
    assert mem["calibration_peak_rss_bytes"] == report["calibration"]["peak_rss_bytes"]

    sweep_mem = report["summary"]["runtime_sweep"]["memory"]
    assert sweep_mem["run_peak_rss_bytes"] > 0
    assert sweep_mem["worker_peak_rss_bytes"]["0"] > 0
    assert sweep_mem["worker_peak_rss_bytes"]["1"] > 0
    assert sweep_mem["cgroup_memory_peak_bytes"] == expected_cgroup_peak

    rs_mem = report["summary"]["runtime_sweep"]["recovery_state_search"]["memory"]
    assert rs_mem["run_peak_rss_bytes"] > 0
    assert rs_mem["worker_peak_rss_bytes"]["0"] > 0
    assert rs_mem["worker_peak_rss_bytes"]["1"] > 0
    assert rs_mem["cgroup_memory_peak_bytes"] == expected_cgroup_peak

    # When memory.peak is not provided by the cgroup, cgroup_memory_peak_bytes is None.
    (fake_cg / "memory.peak").unlink()
    report_no_cg = tmp_path / "search_report_no_cg.json"
    rc2 = _run_audit(monkeypatch, [
        "--profile", str(profile_path),
        "--renode-test", str(fake_renode),
        "--workers", "2",
        "--output", str(report_no_cg),
        "--no-assert-verdict",
    ])
    assert rc2 == 0
    report2 = json.loads(report_no_cg.read_text(encoding="utf-8"))
    assert report2["memory"]["run_peak_rss_bytes"] > 0
    assert report2["memory"]["worker_peak_rss_bytes"]["0"] > 0
    assert report2["memory"]["worker_peak_rss_bytes"]["1"] > 0
    assert report2["memory"]["cgroup_memory_peak_bytes"] is None


def test_two_worker_parallel_sweep_report_records_memory_fields(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Ordinary parallel sweep (ProcessPoolExecutor) also records per-worker, run, and cgroup peak memory."""
    fake_renode = _write_fake_renode_executable(tmp_path / "fake-renode-test")
    fake_cg = tmp_path / "cgroup"
    fake_cg.mkdir()
    expected_cgroup_peak = 209_715_200  # 200 MiB
    (fake_cg / "memory.peak").write_text(f"{expected_cgroup_peak}\n", encoding="utf-8")
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(fake_cg))

    # Build a small execute-mode sweep profile without state_search.
    base_profile = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    import yaml
    raw = yaml.safe_load(base_profile.read_text(encoding="utf-8"))
    raw["name"] = "mem_parallel_sweep_fixture"
    raw["fault_sweep"]["phase2_fault"] = {"enabled": False}
    raw["fault_sweep"]["max_writes"] = 2
    prof_path = tmp_path / "sweep_profile.yaml"
    prof_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

    report_path = tmp_path / "sweep_report.json"
    rc = _run_audit(monkeypatch, [
        "--profile", str(prof_path),
        "--renode-test", str(fake_renode),
        "--workers", "2",
        "--no-trace-replay",
        "--output", str(report_path),
        "--no-assert-verdict",
    ])
    assert rc == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    mem = report["memory"]
    assert mem["run_peak_rss_bytes"] > 0
    assert mem["worker_peak_rss_bytes"]["0"] > 0
    assert mem["worker_peak_rss_bytes"]["1"] > 0
    assert mem["cgroup_memory_peak_bytes"] == expected_cgroup_peak
    assert report["summary"]["runtime_sweep"]["memory"]["worker_peak_rss_bytes"]["0"] > 0
    assert report["summary"]["runtime_sweep"]["memory"]["worker_peak_rss_bytes"]["1"] > 0


def test_live_renode_two_worker_search_records_memory_fields(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Live Renode Acceptance Test 3 on an example firmware (runs when renode-test is available)."""
    renode_test = os.environ.get("RENODE_TEST") or shutil.which("renode-test")
    if not renode_test:
        pytest.skip("renode-test is not installed in this environment")

    fake_cg = tmp_path / "cgroup"
    fake_cg.mkdir()
    expected_cgroup_peak = 419_430_400
    (fake_cg / "memory.peak").write_text(f"{expected_cgroup_peak}\n", encoding="utf-8")
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(fake_cg))

    report_path = tmp_path / "live_search_report.json"
    profile_path = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    rc = _run_audit(monkeypatch, [
        "--profile", str(profile_path),
        "--renode-test", str(renode_test),
        "--workers", "2",
        "--output", str(report_path),
        "--no-assert-verdict",
    ])
    assert rc == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    mem = report["memory"]
    assert mem["run_peak_rss_bytes"] > 0
    assert mem["worker_peak_rss_bytes"]["0"] > 0
    assert mem["worker_peak_rss_bytes"]["1"] > 0
    assert mem["cgroup_memory_peak_bytes"] == expected_cgroup_peak
    assert report["calibration"]["peak_rss_bytes"] > 0
    rs_mem = report["summary"]["runtime_sweep"]["recovery_state_search"]["memory"]
    assert rs_mem["run_peak_rss_bytes"] > 0
    assert rs_mem["worker_peak_rss_bytes"]["0"] > 0
    assert rs_mem["worker_peak_rss_bytes"]["1"] > 0
    assert rs_mem["cgroup_memory_peak_bytes"] == expected_cgroup_peak
