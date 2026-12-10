"""Acceptance tests for Round 68 items 239 (idle/shutdown worker exit & OOM) and 270 (peakless calibration cache)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_bootloader  # noqa: E402
import calibration_cache  # noqa: E402
import concurrent_state_search as css  # noqa: E402
import memory_telemetry  # noqa: E402
import profile_loader  # noqa: E402
from recovery_state import PersistentState  # noqa: E402
from renode_runner import CalibrationResult  # noqa: E402


# ---------------------------------------------------------------------------
# Idle & shutdown peer exit status and cgroup OOM classification
# ---------------------------------------------------------------------------


def _make_fake_ipc_worker_script(
    script_path: Path,
    *,
    crash_after_boots: Optional[int] = None,
    crash_signal: int = 9,
    exit_code_after_boots: Optional[int] = None,
    hold_boots: bool = False,
    oom_events_file: Optional[Path] = None,
    clean_exit_on_shutdown: bool = True,
) -> Path:
    """Create a real subprocess IPC worker speaking RenodeStateSearchWorker's protocol.

    After ``crash_after_boots`` answered boots, and once the host has taken
    the last response, the worker kills itself with ``crash_signal``, or exits
    with ``exit_code_after_boots`` when that is set. With ``hold_boots`` it
    takes a boot request and never answers it.
    """
    oom_file_repr = repr(str(oom_events_file)) if oom_events_file is not None else "None"
    script_path.write_text(
        textwrap.dedent(
            f"""\
            #!{sys.executable}
            import json, os, pathlib, signal, sys, threading, time

            def publish(path, text):
                tmp = path.with_name(f".{{path.name}}.{{os.getpid()}}.tmp")
                tmp.write_text(text, encoding="utf-8")
                os.replace(tmp, path)

            ipc_dir = pathlib.Path(sys.argv[1])
            ready_file = ipc_dir / "ready.json"
            ready_payload = {{
                "ok": True,
                "flash_base": 0x08000000,
                "startup_s": 0.01,
                "renode_version": "1.17.1",
                "backend_kind": "flash",
                "image_loads": [],
            }}
            publish(ready_file, json.dumps(ready_payload))

            boots_served = 0
            crash_after = {crash_after_boots!r}
            crash_sig = {int(crash_signal)}
            exit_code = {exit_code_after_boots!r}
            hold_boots = {bool(hold_boots)}
            oom_events = {oom_file_repr}
            clean_shutdown = {bool(clean_exit_on_shutdown)}

            while True:
                reqs = sorted(ipc_dir.glob("req_*.json"))
                if not reqs:
                    time.sleep(0.01)
                    continue
                req_path = reqs[0]
                req = json.loads(req_path.read_text(encoding="utf-8"))
                try:
                    req_path.unlink()
                except OSError:
                    pass
                seq = int(req["seq"])
                cmd = req.get("cmd")
                resp_path = ipc_dir / f"resp_{{seq}}.json"
                if cmd == "shutdown":
                    publish(resp_path, json.dumps({{"seq": seq, "ok": True}}))
                    raise SystemExit(0 if clean_shutdown else 17)
                if cmd == "boot":
                    if hold_boots:
                        # The boot stays in flight until the host ends this process.
                        threading.Event().wait()
                    boots_served += 1
                    resp = {{
                        "ok": True,
                        "seq": seq,
                        "result": {{
                            "boot_outcome": "success",
                            "effective_outcome": "success",
                            "fault_class": "recoverable",
                            "signals": {{"vtor_ok": True, "vector_valid": True}},
                        }},
                        "recovery_operations": [],
                        "trace_base_same_as_input": True,
                        "trace_base_file": None,
                        "trace_base_uncorrectable_words": [],
                        "read_set_observation": None,
                        "worker_boot_s": 0.01,
                    }}
                    publish(resp_path, json.dumps(resp))
                    if crash_after is not None and boots_served >= crash_after:
                        # The host removes the response once it has read it.
                        # From then on it sees this worker as idle.
                        while resp_path.exists():
                            time.sleep(0.005)
                        if exit_code is not None:
                            os._exit(exit_code)
                        if oom_events is not None:
                            publish(pathlib.Path(oom_events), "oom 1\\noom_kill 1\\n")
                        os.kill(os.getpid(), crash_sig)
            """
        ),
        encoding="utf-8",
    )
    script_path.chmod(0o755)
    return script_path


def _spawn_real_worker_wrapper(
    tmp_path: Path,
    *,
    worker_id: int,
    script: Path,
    cgroup_dir: Optional[Path] = None,
    worker_cls=None,
) -> css.RenodeStateSearchWorker:
    """Instantiate RenodeStateSearchWorker backed by a fast fake Python subprocess."""
    w = object.__new__(worker_cls or css.RenodeStateSearchWorker)
    w.worker_id = worker_id
    w.num_workers = 2
    w.repo_root = ROOT
    w.worker_dir = tmp_path / f"worker_{worker_id}"
    w.ipc_dir = w.worker_dir / "ipc"
    w.ipc_dir.mkdir(parents=True, exist_ok=True)
    w.rf_results = w.worker_dir / "robot"
    w.rf_results.mkdir(parents=True, exist_ok=True)
    w.stdout_log = w.worker_dir / "stdout.log"
    w.stderr_log = w.worker_dir / "stderr.log"
    w._audit_session = None
    w._session_worker_seq = None
    w._cmd = [sys.executable, str(script), str(w.ipc_dir)]
    w._env = os.environ.copy()
    if cgroup_dir is not None:
        w._env["TARDIGRADE_CGROUP_DIR"] = str(cgroup_dir)
    w._proc = None
    w._stdout_fp = None
    w._stderr_fp = None
    w._seq = 0
    w._pending_seq = None
    w._pending_state = None
    w._pending_record_rs = False
    w._pending_started_t = 0.0
    w._pending_cc_seq = None
    w._pending_cc_chain = []
    w._pending_cc_source_for = None
    w._pending_cc_deadline = 0.0
    w.ready_info = None
    w.flash_base = 0x08000000
    w.startup_s = 0.01
    w._started_monotonic = time.monotonic()
    w._oom_kill_baseline = memory_telemetry.read_cgroup_oom_kill_count(cgroup_dir)
    w.boot_timeout_s = 10.0
    w._exit_info = None
    w._exit_error = None
    w.bundle_dir = None
    w._launch_t = 0.0
    w._ready_t = 0.0
    w.launch_epoch_s = 0.0
    w.ready_epoch_s = 0.0
    w._coverage_mechanism = None
    return w


def _fake_cgroup(tmp_path: Path, monkeypatch) -> Tuple[Path, Path]:
    """Point OOM-kill classification at a cgroup directory with no OOM kills yet."""
    cgroup_dir = tmp_path / "cgroup"
    cgroup_dir.mkdir()
    events_file = cgroup_dir / "memory.events"
    events_file.write_text("oom 0\noom_kill 0\n", encoding="utf-8")
    monkeypatch.setenv("TARDIGRADE_CGROUP_DIR", str(cgroup_dir))
    return cgroup_dir, events_file


def _start_and_wait_ready(*workers: css.RenodeStateSearchWorker) -> None:
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.wait_ready(timeout_s=30.0)


def _state(fill: int) -> PersistentState:
    return PersistentState.from_bytes(
        bytearray([fill] * 64), name="nvm", base_address=0x08000000
    )


def test_idle_worker_oom_kill_fails_the_search_while_a_peer_boot_is_in_flight(
    tmp_path: Path, monkeypatch
) -> None:
    cgroup_dir, events_file = _fake_cgroup(tmp_path, monkeypatch)

    # Worker 0 never answers its boot. Worker 1 answers its boot, then is
    # SIGKILLed with the cgroup oom_kill counter raised.
    s0 = _make_fake_ipc_worker_script(tmp_path / "w0.py", hold_boots=True)
    s1 = _make_fake_ipc_worker_script(
        tmp_path / "w1.py",
        crash_after_boots=1,
        crash_signal=9,
        oom_events_file=events_file,
    )
    w0 = _spawn_real_worker_wrapper(tmp_path, worker_id=0, script=s0, cgroup_dir=cgroup_dir)
    w1 = _spawn_real_worker_wrapper(tmp_path, worker_id=1, script=s1, cgroup_dir=cgroup_dir)

    try:
        _start_and_wait_ready(w0, w1)
        coord = css.ConcurrentBootCoordinator([w0, w1])
        coord.start_window()
        coord._submit_to_worker(
            w0,
            ("state", 0),
            state=_state(0xFF),
            chain=[{"operation": "write", "operation_index": 0}],
            generation=1,
        )
        coord._submit_to_worker(
            w1,
            ("state", 1),
            state=_state(0xFF),
            chain=[{"operation": "write", "operation_index": 1}],
            generation=1,
        )

        # Worker 0's boot can never finish, so the wait ends only when the
        # coordinator sees worker 1's exit. It fails then, not at shutdown.
        with pytest.raises(css.WorkerInfrastructureError) as exc_info:
            coord.wait_all_idle()

        err = exc_info.value
        assert err is w1.exit_error()
        assert err.error_kind == "worker_oom_kill"
        assert err.worker_id == 1
        assert err.exit_status == -9
        assert err.exited_while_idle is True
        util = err.worker_utilization
        by_id = {entry["worker_id"]: entry for entry in util["per_worker"]}
        assert by_id[1]["boots_completed"] == 1
        assert by_id[1]["exit_status"] == -9
        assert by_id[1]["exited_while_idle"] is True
        assert by_id[1]["oom_killed"] is True
        assert by_id[1]["error_kind"] == "worker_oom_kill"
        assert by_id[0]["boots_completed"] == 0
        assert "exit_status" not in by_id[0]
        assert util["unexpected_worker_exits"] == [{
            "worker_id": 1,
            "exit_status": -9,
            "exited_while_idle": True,
            "oom_killed": True,
            "oom_kill_delta": 1,
            "error_kind": "worker_oom_kill",
        }]
        # Every worker was stopped, and later calls keep raising the same error.
        assert w0._proc.poll() is not None
        with pytest.raises(css.WorkerInfrastructureError) as again:
            coord.boot_state(_state(0x00), [{"operation": "write", "operation_index": 2}], 1)
        assert again.value is err
    finally:
        w0.terminate()
        w1.terminate()


@pytest.mark.parametrize("death", ["sigkill", "exit_0"])
@pytest.mark.parametrize("wait", ["boot_state", "submit_cross_check", "run_on_idle_worker"])
def test_exit_of_the_last_live_worker_while_idle_raises_instead_of_waiting(
    tmp_path: Path, monkeypatch, death: str, wait: str
) -> None:
    cgroup_dir, _events_file = _fake_cgroup(tmp_path, monkeypatch)
    script = _make_fake_ipc_worker_script(
        tmp_path / "only.py",
        crash_after_boots=1,
        exit_code_after_boots=0 if death == "exit_0" else None,
    )
    worker = _spawn_real_worker_wrapper(
        tmp_path, worker_id=0, script=script, cgroup_dir=cgroup_dir
    )
    polls_after_exit = []

    def count_polls_after_exit() -> None:
        # A coordinator that keeps waiting for an idle worker polls without end.
        if worker._proc is not None and worker._proc.returncode is not None:
            polls_after_exit.append(1)
            assert len(polls_after_exit) <= 20, "still waiting for a worker; none is alive"

    try:
        _start_and_wait_ready(worker)
        coord = css.ConcurrentBootCoordinator([worker], on_poll=count_polls_after_exit)
        first, _ops, _base = coord.boot_state(
            _state(0xFF), [{"operation": "write", "operation_index": 0}], 1
        )
        assert first["boot_outcome"] == "success"
        # The worker has answered and is idle. Wait for its process to end.
        expected_status = 0 if death == "exit_0" else -9
        assert worker._proc.wait(timeout=30.0) == expected_status

        with pytest.raises(css.WorkerInfrastructureError) as exc_info:
            if wait == "boot_state":
                coord.boot_state(
                    _state(0x00), [{"operation": "write", "operation_index": 1}], 1
                )
            elif wait == "submit_cross_check":
                coord.submit_cross_check(
                    state=_state(0x00),
                    chain=[{"operation": "write", "operation_index": 1}],
                    generation=2,
                    operation={"kind": "write", "operation_index": 1},
                )
            else:
                coord.run_on_idle_worker(lambda _worker: None)

        err = exc_info.value
        assert len(polls_after_exit) == 1
        assert err.error_kind == "worker_crash"
        assert err.worker_id == 0
        assert err.exit_status == expected_status
        assert err.exited_while_idle is True
        util = err.worker_utilization
        assert util["per_worker"][0]["boots_completed"] == 1
        assert util["per_worker"][0]["exit_status"] == expected_status
        assert util["per_worker"][0]["exited_while_idle"] is True
        if death == "sigkill":
            assert err is worker.exit_error()
            assert util["unexpected_worker_exits"] == [{
                "worker_id": 0,
                "exit_status": -9,
                "exited_while_idle": True,
                "oom_killed": False,
                "error_kind": "worker_crash",
            }]
        else:
            assert "unexpected_worker_exits" not in util
    finally:
        worker.terminate()


def test_idle_worker_that_exits_with_status_zero_leaves_the_search_to_its_peer(
    tmp_path: Path, monkeypatch
) -> None:
    cgroup_dir, _events_file = _fake_cgroup(tmp_path, monkeypatch)
    s0 = _make_fake_ipc_worker_script(tmp_path / "w0.py")
    s1 = _make_fake_ipc_worker_script(
        tmp_path / "w1.py", crash_after_boots=1, exit_code_after_boots=0
    )
    w0 = _spawn_real_worker_wrapper(tmp_path, worker_id=0, script=s0, cgroup_dir=cgroup_dir)
    w1 = _spawn_real_worker_wrapper(tmp_path, worker_id=1, script=s1, cgroup_dir=cgroup_dir)
    try:
        _start_and_wait_ready(w0, w1)
        coord = css.ConcurrentBootCoordinator([w0, w1])
        coord._submit_to_worker(
            w1,
            ("state", 1),
            state=_state(0xFF),
            chain=[{"operation": "write", "operation_index": 1}],
            generation=1,
        )
        coord.wait_all_idle()
        assert w1._proc.wait(timeout=30.0) == 0

        # An exit with status 0 is not a failure at shutdown either: the
        # search goes on with worker 0.
        result, _ops, _base = coord.boot_state(
            _state(0x00), [{"operation": "write", "operation_index": 2}], 1
        )
        assert result["boot_outcome"] == "success"
        assert coord.workers == [w0]
        util = coord.drain_and_summarize()
        by_id = {entry["worker_id"]: entry for entry in util["per_worker"]}
        assert by_id[0]["boots_completed"] == 1
        assert by_id[1]["boots_completed"] == 1
        assert by_id[1]["exit_status"] == 0
        assert by_id[1]["exited_while_idle"] is True
        assert by_id[1]["oom_killed"] is False
        assert "exit_status" not in by_id[0]
    finally:
        w0.terminate()
        w1.terminate()


def test_item239_clean_shutdown_records_exit_status_zero_and_no_failure(tmp_path: Path) -> None:
    s0 = _make_fake_ipc_worker_script(tmp_path / "clean0.py", clean_exit_on_shutdown=True)
    w0 = _spawn_real_worker_wrapper(tmp_path, worker_id=0, script=s0)
    try:
        w0.start()
        deadline = time.monotonic() + 5.0
        while w0.poll_ready(deadline=deadline) is None:
            time.sleep(0.01)

        assert w0.poll_idle_exit() is None
        w0.shutdown()
        einfo = w0.exit_info()
        assert einfo is not None
        assert einfo["exit_status"] == 0
        assert einfo["exited_while_idle"] is False
        assert einfo["oom_killed"] is False
        assert w0.exit_error() is None
    finally:
        w0.terminate()


def test_item239_inflight_sigkill_still_raises_oom_infrastructure_error(
    tmp_path: Path, monkeypatch
) -> None:
    cgroup_dir = tmp_path / "cgroup_inflight"
    cgroup_dir.mkdir()
    events_file = cgroup_dir / "memory.events"
    events_file.write_text("oom 0\noom_kill 0\n", encoding="utf-8")
    monkeypatch.setenv("TARDIGRADE_CGROUP_DIR", str(cgroup_dir))

    # Worker dies BEFORE writing resp_1.json (in-flight failure).
    killer = tmp_path / "inflight_kill.py"
    killer.write_text(
        textwrap.dedent(
            f"""\
            #!{sys.executable}
            import json, os, pathlib, sys, time
            def publish(path, text):
                tmp = path.with_name(f".{{path.name}}.{{os.getpid()}}.tmp")
                tmp.write_text(text, encoding="utf-8")
                os.replace(tmp, path)
            ipc_dir = pathlib.Path(sys.argv[1])
            publish(ipc_dir / "ready.json", json.dumps({{"ok": True, "flash_base": 0x08000000, "startup_s": 0.01}}))
            while True:
                reqs = sorted(ipc_dir.glob("req_*.json"))
                if not reqs:
                    time.sleep(0.01)
                    continue
                publish(pathlib.Path({str(events_file)!r}), "oom 1\\noom_kill 1\\n")
                os.kill(os.getpid(), 9)
            """
        ),
        encoding="utf-8",
    )
    killer.chmod(0o755)
    w = _spawn_real_worker_wrapper(tmp_path, worker_id=1, script=killer, cgroup_dir=cgroup_dir)
    try:
        w.start()
        deadline = time.monotonic() + 5.0
        while w.poll_ready(deadline=deadline) is None:
            time.sleep(0.01)
        base_state = PersistentState.from_bytes(
            bytearray(b"\xff" * 64), name="nvm", base_address=0x08000000
        )
        w.submit_boot(state=base_state, chain=[{"operation": "write", "operation_index": 0}], generation=1)
        with pytest.raises(css.WorkerInfrastructureError) as exc_info:
            poll_deadline = time.monotonic() + 5.0
            while time.monotonic() < poll_deadline:
                w.poll_boot()
                time.sleep(0.01)
        assert exc_info.value.error_kind == "worker_oom_kill"
    finally:
        w.terminate()


def test_search_fails_at_once_when_an_idle_worker_is_oom_killed_and_keeps_worker_statistics(
    tmp_path: Path, monkeypatch
) -> None:
    """Two-worker search: worker 1 is OOM-killed while idle; worker 0's boot is still in flight."""
    import base64
    from unittest import mock

    cgroup_dir, events_file = _fake_cgroup(tmp_path, monkeypatch)

    initial = PersistentState.from_bytes(
        bytearray([0xFF] * 256), name="nvm", base_address=0x08000000
    )
    init_bin = tmp_path / "initial_state.bin"
    init_bin.write_bytes(bytes(initial.materialize()["nvm"]))
    cal_ops = [
        {"kind": "write", "write_index": i + 1, "offset": i * 4, "width": 4, "value": i + 1, "sequence": i}
        for i in range(2)
    ]
    cal_json = tmp_path / "cal_ops.json"
    cal_json.write_text(json.dumps({"operations": cal_ops}), encoding="utf-8")

    # Build worker scripts that return full ready_info matching run_concurrent_state_search
    def _make_e2e_worker_script(path: Path, *, hold_boots: bool, crash_after: Optional[int]) -> Path:
        oom_repr = repr(str(events_file)) if crash_after is not None else "None"
        path.write_text(
            textwrap.dedent(
                f"""\
                #!{sys.executable}
                import json, os, pathlib, sys, threading, time
                def publish(path, text):
                    tmp = path.with_name(f".{{path.name}}.{{os.getpid()}}.tmp")
                    tmp.write_text(text, encoding="utf-8")
                    os.replace(tmp, path)
                ipc_dir = pathlib.Path(sys.argv[1])
                ready = {{
                    "ok": True,
                    "initial_state_file": {str(init_bin)!r},
                    "initial_state_identity": {initial.identity_hex()!r},
                    "initial_state_uncorrectable_words": [],
                    "calibration_operations_file": {str(cal_json)!r},
                    "total_writes": 2,
                    "total_erases": 0,
                    "flash_base": 0x08000000,
                    "flash_size": 256,
                    "page_size": 256,
                    "erase_fill": 0xFF,
                    "effective_backend_kind": "flash",
                    "effective_program_unit": 4,
                    "torn_word_mode": "untouched",
                    "torn_word_choices": [],
                    "torn_word_seed": 0,
                    "torn_word_point_modes": [],
                    "slot_ranges": {{"exec": [0x08000000, 0x08000100]}},
                    "metadata_regions": [],
                    "bootloader_region": None,
                    "initial_coverage": [],
                    "deferred_tracking_base": False,
                    "recovery_tracking_start_address": None,
                    "recovery_tracking_start_effective": 0,
                    "backend_kind": "flash",
                    "write_site_status": {{}},
                    "read_set_observability": {{"complete": True}},
                    "stimulus_setup_static_parts": [],
                    "startup_s": 0.01,
                    "renode_version": "1.17.1",
                    "image_loads": [],
                }}
                publish(ipc_dir / "ready.json", json.dumps(ready))
                boots = 0
                hold_boots = {hold_boots!r}
                crash_after = {crash_after!r}
                while True:
                    reqs = sorted(ipc_dir.glob("req_*.json"))
                    if not reqs:
                        time.sleep(0.01)
                        continue
                    req_path = reqs[0]
                    req = json.loads(req_path.read_text(encoding="utf-8"))
                    try:
                        req_path.unlink()
                    except OSError:
                        pass
                    seq = int(req["seq"])
                    cmd = req.get("cmd")
                    resp_path = ipc_dir / f"resp_{{seq}}.json"
                    if cmd == "shutdown":
                        publish(resp_path, json.dumps({{"seq": seq, "ok": True}}))
                        raise SystemExit(0)
                    if cmd == "boot":
                        if hold_boots:
                            # The boot stays in flight until the host ends this process.
                            threading.Event().wait()
                        boots += 1
                        resp = {{
                            "seq": seq,
                            "ok": True,
                            "worker_boot_s": 0.01,
                            "result": {{
                                "boot_outcome": "success",
                                "effective_outcome": "success",
                                "fault_class": "recoverable",
                                "signals": {{"vtor_ok": True, "vector_valid": True}},
                            }},
                            "recovery_operations": [],
                            "trace_base_same_as_input": True,
                        }}
                        publish(resp_path, json.dumps(resp))
                        if crash_after is not None and boots >= crash_after:
                            # The host removes the response once it has read it.
                            # From then on it sees this worker as idle.
                            while resp_path.exists():
                                time.sleep(0.005)
                            publish(pathlib.Path({oom_repr}), "oom 1\\noom_kill 1\\n")
                            os.kill(os.getpid(), 9)
                """
            ),
            encoding="utf-8",
        )
        path.chmod(0o755)
        return path

    # Worker 0 never answers its boot. Worker 1 answers its boot, then is
    # SIGKILLed with the cgroup oom_kill counter raised.
    s0 = _make_e2e_worker_script(tmp_path / "e2e_w0.py", hold_boots=True, crash_after=None)
    s1 = _make_e2e_worker_script(tmp_path / "e2e_w1.py", hold_boots=False, crash_after=1)

    ss_cfg = {
        "enabled": True,
        "first_cuts": {"mode": "all"},
        "max_cuts": 1,
        "max_new_states": 16,
        "max_wall_time_s": 30.0,
        "cross_check_every": 0,
        "workers": 2,
    }
    ss_b64 = base64.b64encode(json.dumps(ss_cfg).encode("utf-8")).decode("ascii")
    fake_profile = mock.MagicMock()
    fake_profile.name = "idle_oom_e2e"
    fake_profile.fault_sweep.phase2_fault.state_search = profile_loader.RecoveryStateSearchConfig(
        enabled=True, workers=2
    )

    real_worker_cls = css.RenodeStateSearchWorker
    made: Dict[int, css.RenodeStateSearchWorker] = {}

    class _ReadyOncePeerIsReady(real_worker_cls):
        """Worker 0 as the host sees it: ready only once worker 1 is seen ready too.

        Both workers are then admitted before the first state is dispatched,
        whichever process starts faster, so each gets one of the two states.
        """

        def wait_ready(self, timeout_s: float = 180.0):
            info = super().wait_ready(timeout_s)
            deadline = time.monotonic() + float(timeout_s)
            while made[1].poll_ready(deadline=deadline, timeout_s=timeout_s) is None:
                time.sleep(0.01)
            return info

    def _factory(**kw):
        wid = int(kw["worker_id"])
        made[wid] = _spawn_real_worker_wrapper(
            tmp_path / "e2e_run",
            worker_id=wid,
            script=s0 if wid == 0 else s1,
            cgroup_dir=cgroup_dir,
            worker_cls=_ReadyOncePeerIsReady if wid == 0 else real_worker_cls,
        )
        return made[wid]

    # Worker 0's boot can never finish, so the search ends only when the
    # coordinator sees worker 1's exit. It fails then, not at shutdown.
    with mock.patch.object(css, "RenodeStateSearchWorker", side_effect=_factory):
        with pytest.raises(css.WorkerInfrastructureError) as exc_info:
            css.run_concurrent_state_search(
                repo_root=ROOT,
                renode_test="renode-test",
                robot_suite="tests/ota_fault_point.robot",
                profile=fake_profile,
                robot_vars=["PHASE2_STATE_SEARCH_B64:" + ss_b64],
                work_dir=tmp_path / "e2e_work",
                renode_remote_server_dir="",
                num_workers=2,
            )

    err = exc_info.value
    assert err.error_kind == "worker_oom_kill"
    assert err.worker_id == 1
    assert err.exited_while_idle is True
    assert isinstance(err.worker_utilization, dict)
    by_id = {entry["worker_id"]: entry for entry in err.worker_utilization["per_worker"]}
    assert by_id[1]["boots_completed"] == 1
    assert by_id[1]["exit_status"] == -9
    assert by_id[1]["exited_while_idle"] is True
    assert by_id[1]["oom_killed"] is True
    assert by_id[1]["error_kind"] == "worker_oom_kill"
    assert by_id[0]["boots_completed"] == 0
    assert "exit_status" not in by_id[0]
    assert [
        record["worker_id"] for record in err.worker_utilization["unexpected_worker_exits"]
    ] == [1]
    assert made[0]._proc.poll() is not None


# ---------------------------------------------------------------------------
# Item 270: Peakless calibration cache under workers: auto & bounded memory
# ---------------------------------------------------------------------------


def test_item270_calibration_cache_records_has_peak_rss_and_loads_legacy_peakless(tmp_path: Path) -> None:
    hmac_key = b"test-hmac-key-for-item-270-peakless-cache"
    cache_with_peak = tmp_path / "with_peak.json"
    cal_peak = CalibrationResult(
        total_writes=10,
        total_erases=0,
        trace_file=None,
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        peak_rss_bytes=512 * 1024 * 1024,
    )
    calibration_cache.save_calibration(cache_with_peak, cal_peak, "key-peak", hmac_key=hmac_key)
    raw_peak = json.loads(cache_with_peak.read_text(encoding="utf-8"))
    assert raw_peak["has_peak_rss"] is True
    assert raw_peak["peak_rss_bytes"] == 512 * 1024 * 1024

    cache_no_peak = tmp_path / "no_peak.json"
    cal_no_peak = CalibrationResult(
        total_writes=10,
        total_erases=0,
        trace_file=None,
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        peak_rss_bytes=None,
    )
    calibration_cache.save_calibration(cache_no_peak, cal_no_peak, "key-nopeak", hmac_key=hmac_key)
    raw_no_peak = json.loads(cache_no_peak.read_text(encoding="utf-8"))
    assert raw_no_peak["has_peak_rss"] is False
    assert raw_no_peak["peak_rss_bytes"] is None

    # Legacy cache with both peak_rss_bytes and has_peak_rss stripped still validates and loads as None.
    legacy = dict(raw_no_peak)
    legacy.pop("peak_rss_bytes", None)
    legacy.pop("has_peak_rss", None)
    legacy_path = tmp_path / "legacy.json"
    legacy_bytes = (json.dumps(legacy, indent=2, sort_keys=True) + "\n").encode("utf-8")
    legacy_path.write_bytes(legacy_bytes)
    loaded = calibration_cache.load_calibration(
        legacy_path,
        "key-nopeak",
        work_dir=tmp_path / "work",
        allow_unsigned=True,
    )
    assert loaded is not None
    assert loaded.peak_rss_bytes is None


def test_item270_peakless_cache_under_bounded_cgroup_does_not_size_by_cpu_alone(
    tmp_path: Path, monkeypatch
) -> None:
    cgroup_dir = tmp_path / "cgroup_4g"
    cgroup_dir.mkdir()
    gib = 1024 * 1024 * 1024
    (cgroup_dir / "memory.max").write_text(f"{4 * gib}\n", encoding="utf-8")
    (cgroup_dir / "cpu.max").write_text("400000 100000\n", encoding="utf-8")
    monkeypatch.setenv("TARDIGRADE_CGROUP_DIR", str(cgroup_dir))

    # 1. Peakless cache with missing_calibration_peak=True under bounded 4 GiB cgroup -> sizes to 1 with warning
    decision_missing = memory_telemetry.resolve_worker_count(
        mode="auto",
        profile_max_workers=3,
        per_worker_peak_bytes=None,
        growth_factor=1.5,
        cgroup_dir=cgroup_dir,
        cpu_count=4,
        missing_calibration_peak=True,
    )
    assert decision_missing.effective_workers == 1
    assert decision_missing.capped_by_memory is True
    assert decision_missing.fallback_reason == "missing_calibration_peak"
    assert decision_missing.warning is not None
    assert "peak_rss_bytes" in decision_missing.warning
    assert decision_missing.to_dict()["fallback_reason"] == "missing_calibration_peak"

    # 2. Unpinned writable peakless cache triggers recalibration in audit_bootloader helper
    prof = profile_loader.load_profile(ROOT / "profiles" / "naive_bare_copy.yaml", repo_root=ROOT)
    prof.fault_sweep.workers = "auto"
    prof.fault_sweep.max_workers = 3
    writable_cache = tmp_path / "writable_cache.json"
    writable_cache.write_text("{}", encoding="utf-8")
    args_unpinned = argparse.Namespace(
        workers=1,
        _workers_explicit=False,
        _workers_sentinel=None,
        reuse_calibration_sha256="",
    )
    cal_peakless = CalibrationResult(
        total_writes=10,
        total_erases=0,
        trace_file=None,
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        peak_rss_bytes=None,
    )
    recal, fallback = audit_bootloader._should_recalibrate_peakless_cache(
        args_unpinned, prof, cal_peakless, str(writable_cache)
    )
    assert recal is True
    assert fallback is False

    # 3. Pinned peakless cache (--reuse-calibration-sha256) does NOT silently recalibrate;
    #    it requests missing_peak_fallback -> 1 worker + warning.
    args_pinned = argparse.Namespace(
        workers=1,
        _workers_explicit=False,
        _workers_sentinel=None,
        reuse_calibration_sha256="a" * 64,
    )
    recal_p, fallback_p = audit_bootloader._should_recalibrate_peakless_cache(
        args_pinned, prof, cal_peakless, str(writable_cache)
    )
    assert recal_p is False
    assert fallback_p is True

    # 4. Cache WITH a peak -> unchanged (no recalibration, caps 3 -> 1 or 2 from real 1.5 GiB * 1.5 peak)
    cal_with_peak = CalibrationResult(
        total_writes=10,
        total_erases=0,
        trace_file=None,
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        peak_rss_bytes=int(1.0 * gib),
    )
    recal_ok, fallback_ok = audit_bootloader._should_recalibrate_peakless_cache(
        args_unpinned, prof, cal_with_peak, str(writable_cache)
    )
    assert recal_ok is False
    assert fallback_ok is False
    decision_with_peak = memory_telemetry.resolve_worker_count(
        mode="auto",
        profile_max_workers=3,
        per_worker_peak_bytes=int(1.0 * gib),
        growth_factor=1.5,
        cgroup_dir=cgroup_dir,
        cpu_count=4,
    )
    # 4 GiB * 0.85 = 3.4 GiB; 3.4 / 1.5 = 2 workers
    assert decision_with_peak.effective_workers == 2
    assert decision_with_peak.fallback_reason is None

    # 5. Explicit workers=3 -> unchanged, keeps 3 and emits overrun warning when peak doesn't fit
    args_explicit = argparse.Namespace(
        workers=3,
        _workers_explicit=True,
        _workers_sentinel=None,
        reuse_calibration_sha256="",
    )
    recal_exp, fallback_exp = audit_bootloader._should_recalibrate_peakless_cache(
        args_explicit, prof, cal_peakless, str(writable_cache)
    )
    assert recal_exp is False
    assert fallback_exp is False
    decision_explicit = memory_telemetry.resolve_worker_count(
        mode="explicit",
        requested_workers=3,
        per_worker_peak_bytes=int(1.5 * gib),
        growth_factor=1.5,
        cgroup_dir=cgroup_dir,
        cpu_count=4,
    )
    assert decision_explicit.effective_workers == 3
    assert decision_explicit.projected_overrun is True
    assert decision_explicit.warning is not None
