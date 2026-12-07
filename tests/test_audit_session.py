# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import json
import sys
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
from audit_session import PersistentAuditSession  # noqa: E402
from renode_runner import RenodeTimeoutError  # noqa: E402
import sweep as sweep_mod  # noqa: E402


def _dummy_profile(control_outcome="success", state_search_enabled=True, plan_only=False, replay_only=False):
    return SimpleNamespace(
        name="session_fixture",
        expect=SimpleNamespace(
            control_outcome=control_outcome,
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
                enabled=state_search_enabled,
                state_search=SimpleNamespace(
                    enabled=state_search_enabled,
                    plan_only=plan_only,
                    replay_only=replay_only,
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


def test_persistent_audit_session_runs_calibrate_control_batch_and_shutdown(tmp_path, monkeypatch):
    mock_worker = tmp_path / "mock_session_worker.py"
    mock_worker.write_text(
        """
import json, os, sys, time
from pathlib import Path

session_dir = Path(sys.argv[1])
(session_dir / "ready.json").write_text(json.dumps({"ok": True, "startup_s": 1.25}), encoding="utf-8")

seq = 0
seen = []
while True:
    seq += 1
    req_path = session_dir / f"req_{seq}.json"
    resp_path = session_dir / f"resp_{seq}.json"
    while not req_path.is_file():
        time.sleep(0.01)
    req = json.loads(req_path.read_text(encoding="utf-8"))
    cmd = req["cmd"]
    seen.append(cmd)
    if cmd == "shutdown":
        resp_path.write_text(json.dumps({"ok": True, "seq": seq}), encoding="utf-8")
        req_path.unlink()
        break
    res_path = Path(req["result_file"])
    if cmd == "calibrate":
        res_path.write_text(json.dumps({
            "calibration": True,
            "total_writes": 12,
            "total_erases": 1,
            "calibration_stop_reason": "vtor_captured",
            "calibration_elapsed_s": 0.4,
            "calibration_emulated_s": 0.2,
            "trace_file": str(session_dir / "cal_trace.csv"),
        }), encoding="utf-8")
    elif cmd == "control":
        res_path.write_text(json.dumps({
            "fault_at": req["fault_at"],
            "fault_type": "w",
            "boot_outcome": "success",
            "boot_slot": "exec",
            "expected_exec_sha256_seen": req.get("expected_exec_sha256"),
        }), encoding="utf-8")
        Path(str(res_path) + ".read_fault_summary.json").write_text(
            json.dumps({"requested": False, "stats": {"planned": 0}}), encoding="utf-8"
        )
    elif cmd == "batch":
        prog = session_dir / "state_search_progress.json"
        prog.write_text(json.dumps({"sequence": 1, "timeout_s": 30.0}), encoding="utf-8")
        res_path.write_text(json.dumps([{
            "fault_at": 0,
            "fault_type": "rs",
            "boot_outcome": "success",
            "hash_bypass_seen": req["hash_bypass"],
            "overrides_seen": req["var_overrides"],
            "trace_seen": req["trace_file"],
        }]), encoding="utf-8")
        Path(str(res_path) + ".read_fault_summary.json").write_text(
            json.dumps({"requested": False, "stats": {"planned": 0}}), encoding="utf-8"
        )
    resp_path.write_text(json.dumps({"ok": True, "seq": seq, "result_file": str(res_path)}), encoding="utf-8")
    req_path.unlink()
(session_dir / "seen_cmds.json").write_text(json.dumps(seen), encoding="utf-8")
""".lstrip(),
        encoding="utf-8",
    )

    def fake_prepare(_renode_test, base_cmd, _cwd, _env):
        session_dir = next(
            arg.split(":", 1)[1] for arg in base_cmd if arg.startswith("AUDIT_SESSION_DIR:")
        )
        return [sys.executable, str(mock_worker), session_dir]

    monkeypatch.setattr(audit_session_mod, "prepare_renode_command", fake_prepare)
    profile = _dummy_profile()
    work_dir = tmp_path / "work"
    work_dir.mkdir()

    with PersistentAuditSession(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=profile,
        robot_vars=[],
        work_dir=work_dir,
    ) as session:
        cal = session.run_calibration(profile=profile)
        assert cal.total_writes == 12
        assert cal.total_erases == 1
        assert cal.trace_file.endswith("cal_trace.csv")

        ctrl = session.run_control(fault_at=1000000, expected_exec_sha256="deadbeef")
        assert ctrl["fault_at"] == -1
        assert ctrl["boot_outcome"] == "success"
        assert ctrl["expected_exec_sha256_seen"] == "deadbeef"
        assert ctrl["read_fault_summary"]["requested"] is False

        ckpt_file = tmp_path / "out.checkpoint.json"
        rows = session.run_batch(
            fault_points=[0],
            fault_types=["rs"],
            robot_vars=["STATE_SEARCH_CHECKPOINT:{}".format(ckpt_file)],
            trace_file=cal.trace_file,
            hash_bypass=True,
        )
        assert len(rows) == 1
        assert rows[0]["hash_bypass_seen"] is True
        assert rows[0]["overrides_seen"]["state_search_checkpoint"] == str(ckpt_file.resolve())
        assert rows[0]["trace_seen"] == str(Path(cal.trace_file).resolve())
        assert rows[0]["read_fault_summary"]["requested"] is False
        assert session.commands_run == ["calibrate", "control", "batch"]

    seen = json.loads((work_dir / "audit_session" / "seen_cmds.json").read_text(encoding="utf-8"))
    assert seen == ["calibrate", "control", "batch", "shutdown"]


def test_persistent_audit_session_timeout_kills_hung_process(tmp_path, monkeypatch):
    hung_worker = tmp_path / "hung_worker.py"
    hung_worker.write_text(
        """
import json, sys, time
from pathlib import Path
session_dir = Path(sys.argv[1])
(session_dir / "ready.json").write_text(json.dumps({"ok": True, "startup_s": 0.1}), encoding="utf-8")
time.sleep(60)
""".lstrip(),
        encoding="utf-8",
    )

    def fake_prepare(_renode_test, base_cmd, _cwd, _env):
        session_dir = next(
            arg.split(":", 1)[1] for arg in base_cmd if arg.startswith("AUDIT_SESSION_DIR:")
        )
        return [sys.executable, str(hung_worker), session_dir]

    monkeypatch.setattr(audit_session_mod, "prepare_renode_command", fake_prepare)
    work_dir = tmp_path / "work"
    work_dir.mkdir()

    with PersistentAuditSession(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_profile(),
        robot_vars=[],
        work_dir=work_dir,
    ) as session:
        with pytest.raises(RenodeTimeoutError, match="timed out during control"):
            session.run_control(fault_at=1000000, timeout_s=0.15)


def test_run_runtime_sweep_uses_audit_session_and_fails_closed_on_control_error(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sweep_mod,
        "run_single_point",
        lambda **_kw: pytest.fail("should not launch separate control process"),
    )
    monkeypatch.setattr(
        sweep_mod,
        "_run_batches_chunked",
        lambda **_kw: pytest.fail("should not launch separate batch process"),
    )

    class FakeSession:
        def __init__(self, control_outcome):
            self.control_outcome = control_outcome
            self.calls = []

        def run_control(self, *, fault_at, expected_exec_sha256=None):
            self.calls.append(("control", fault_at, expected_exec_sha256))
            return {
                "fault_at": fault_at,
                "fault_type": "w",
                "boot_outcome": self.control_outcome,
                "boot_slot": "exec",
                "signals": {},
            }

        def run_batch(self, **kwargs):
            self.calls.append(("batch", kwargs["fault_points"], kwargs["fault_types"], kwargs["hash_bypass"]))
            return [{"fault_at": 0, "fault_type": "rs", "boot_outcome": "success", "signals": {}}]

    # Passing control dispatches state-search batch on the same session.
    ok_session = FakeSession("success")
    results = sweep_mod.run_runtime_sweep(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_profile("success"),
        fault_points=[0],
        robot_vars=["EXPECTED_EXEC_SHA256:abc123"],
        work_dir=tmp_path,
        renode_remote_server_dir="",
        include_control=True,
        num_workers=1,
        evaluation_mode="execute",
        fault_types_list=["rs"],
        no_hash_bypass=False,
        audit_session=ok_session,
    )
    assert [c[0] for c in ok_session.calls] == ["control", "batch"]
    assert ok_session.calls[0] == ("control", 1000000, "abc123")
    assert ok_session.calls[1] == ("batch", [0], ["rs"], True)
    assert len(results) == 2
    assert results[-1]["is_control"] is True

    # Failing control aborts before dispatching batch.
    bad_session = FakeSession("hardfault")
    with pytest.raises(RuntimeError, match="Clean control failed"):
        sweep_mod.run_runtime_sweep(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=_dummy_profile("success"),
            fault_points=[0],
            robot_vars=[],
            work_dir=tmp_path,
            renode_remote_server_dir="",
            include_control=True,
            num_workers=1,
            evaluation_mode="execute",
            fault_types_list=["rs"],
            audit_session=bad_session,
        )
    assert [c[0] for c in bad_session.calls] == ["control"]


def test_should_reuse_single_worker_audit_session_eligibility(monkeypatch):
    args = SimpleNamespace(
        explain_multi_fault_plan=False,
        no_control=False,
        reuse_calibration=None,
    )
    monkeypatch.delenv("TARDIGRADE_DISABLE_SESSION_REUSE", raising=False)

    # State-search execute-mode sweeps (single- and multi-worker).
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(), "execute", args, 1
    ) is True
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(), "execute", args, 2
    ) is True
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(), "execute", args, 0
    ) is False
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(), "state", args, 1
    ) is False
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(plan_only=True), "execute", args, 1
    ) is False
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(replay_only=True), "execute", args, 1
    ) is False

    # Ordinary (non-state-search) execute-mode sweeps.
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(state_search_enabled=False), "execute", args, 1
    ) is True
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(state_search_enabled=False), "state", args, 1
    ) is False
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(state_search_enabled=False), "execute", args, 2
    ) is True
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(state_search_enabled=False),
        "execute",
        SimpleNamespace(explain_multi_fault_plan=False, no_control=True, reuse_calibration=None),
        2,
    ) is False
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(state_search_enabled=False),
        "execute",
        SimpleNamespace(explain_multi_fault_plan=False, no_control=False, reuse_calibration="cal.json"),
        2,
    ) is False
    fixed_prof = _dummy_profile(state_search_enabled=False)
    fixed_prof.fault_sweep.max_writes = 10
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        fixed_prof, "execute", args, 2
    ) is False
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        fixed_prof, "execute", args, 1
    ) is True

    monkeypatch.setenv("TARDIGRADE_DISABLE_SESSION_REUSE", "1")
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(), "execute", args, 1
    ) is False
    monkeypatch.delenv("TARDIGRADE_DISABLE_SESSION_REUSE", raising=False)

    with monkeypatch.context() as m:
        m.setattr(audit_bootloader, "run_calibration", lambda **_kw: None)
        assert audit_bootloader._should_reuse_single_worker_audit_session(
            _dummy_profile(), "execute", args, 1
        ) is False
    with monkeypatch.context() as m:
        m.setattr(sweep_mod, "_run_batches_chunked", lambda **_kw: [])
        assert audit_bootloader._should_reuse_single_worker_audit_session(
            _dummy_profile(state_search_enabled=False), "execute", args, 1
        ) is False
    with monkeypatch.context() as m:
        m.setattr(sweep_mod, "run_single_point", lambda **_kw: {})
        assert audit_bootloader._should_reuse_single_worker_audit_session(
            _dummy_profile(state_search_enabled=False), "execute", args, 1
        ) is False


def test_persistent_audit_session_enters_and_finishes_rs_worker_mode(tmp_path, monkeypatch):
    import time

    work_dir = tmp_path / "work_rs_worker"
    work_dir.mkdir()

    fake_script = tmp_path / "fake_rs_worker_session.py"
    fake_script.write_text(
        """
import json, os, sys, time
from pathlib import Path

session_dir = None
for i, arg in enumerate(sys.argv):
    if arg == "--variable" and i + 1 < len(sys.argv):
        val = sys.argv[i + 1]
        if val.startswith("AUDIT_SESSION_DIR:"):
            session_dir = Path(val.split(":", 1)[1])

assert session_dir is not None
(session_dir / "ready.json").write_text(json.dumps({"ok": True, "startup_s": 0.05}), encoding="utf-8")

seq = 0
seen = []
while True:
    seq += 1
    req_path = session_dir / f"req_{seq}.json"
    resp_path = session_dir / f"resp_{seq}.json"
    while not req_path.is_file():
        time.sleep(0.01)
    req = json.loads(req_path.read_text(encoding="utf-8"))
    cmd = req["cmd"]
    seen.append(cmd)
    req_path.unlink()
    if cmd == "shutdown":
        resp_path.write_text(json.dumps({"ok": True, "seq": seq}), encoding="utf-8")
        break
    if cmd == "rs_worker":
        worker_dir = Path(req["worker_dir"])
        worker_dir.mkdir(parents=True, exist_ok=True)
        (worker_dir / "ready.json").write_text(
            json.dumps({"ok": True, "flash_base": 0x10000000, "startup_s": 0.0}),
            encoding="utf-8",
        )
        wreq = worker_dir / "req_1.json"
        while not wreq.is_file():
            time.sleep(0.01)
        wdata = json.loads(wreq.read_text(encoding="utf-8"))
        wreq.unlink()
        assert wdata["cmd"] == "shutdown"
        (worker_dir / "resp_1.json").write_text(
            json.dumps({"ok": True, "seq": 1, "snapshot_start": None}),
            encoding="utf-8",
        )
        resp_path.write_text(json.dumps({"ok": True, "seq": seq, "cmd": cmd}), encoding="utf-8")
        continue
    resp_path.write_text(json.dumps({"ok": True, "seq": seq, "cmd": cmd}), encoding="utf-8")
(session_dir / "seen_cmds.json").write_text(json.dumps(seen), encoding="utf-8")
""",
        encoding="utf-8",
    )

    def fake_prepare(_renode_test, cmd, _repo_root, _env):
        return [sys.executable, str(fake_script)] + cmd[1:]

    monkeypatch.setattr(audit_session_mod, "prepare_renode_command", fake_prepare)
    profile = _dummy_profile()

    with PersistentAuditSession(
        repo_root=tmp_path,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=profile,
        robot_vars=[],
        work_dir=work_dir,
        keep_run_artifacts=True,
    ) as session:
        worker_dir = session.session_dir / "rs_worker_0"
        seq = session.enter_rs_worker(
            worker_dir=worker_dir,
            robot_vars=[],
            hash_bypass=True,
        )
        deadline = time.monotonic() + 10.0
        while not (worker_dir / "ready.json").is_file():
            assert time.monotonic() < deadline
            time.sleep(0.01)
        (worker_dir / "req_1.json").write_text(
            json.dumps({"cmd": "shutdown", "seq": 1}), encoding="utf-8"
        )
        while not (worker_dir / "resp_1.json").is_file():
            assert time.monotonic() < deadline
            time.sleep(0.01)
        session.finish_rs_worker(seq, timeout_s=10.0)

    seen = json.loads((work_dir / "audit_session" / "seen_cmds.json").read_text(encoding="utf-8"))
    assert seen == ["rs_worker", "shutdown"]


def test_run_runtime_sweep_uses_audit_session_for_ordinary_chunked_sweep(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sweep_mod,
        "run_single_point",
        lambda **_kw: pytest.fail("should not launch separate control process"),
    )
    monkeypatch.setattr(
        sweep_mod,
        "_run_batches_chunked",
        lambda **_kw: pytest.fail("should not launch separate chunked batch process"),
    )
    monkeypatch.setattr(
        sweep_mod,
        "_run_batch_with_fallback",
        lambda **_kw: pytest.fail("should not fall back when session succeeds"),
    )

    class FakeOrdinarySession:
        is_alive = True

        def __init__(self):
            self.calls = []

        def run_control(self, *, fault_at, expected_exec_sha256=None):
            self.calls.append(("control", fault_at, expected_exec_sha256))
            return {
                "fault_at": fault_at,
                "fault_type": "w",
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": {},
            }

        def run_batch(self, **kwargs):
            self.calls.append(
                ("batch", list(kwargs["fault_points"]), list(kwargs["fault_types"]), kwargs["hash_bypass"])
            )
            return [
                {
                    "fault_at": fp,
                    "fault_type": ft,
                    "fault_injected": True,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "signals": {},
                }
                for fp, ft in zip(kwargs["fault_points"], kwargs["fault_types"])
            ]

    session = FakeOrdinarySession()
    results = sweep_mod.run_runtime_sweep(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_profile("success", state_search_enabled=False),
        fault_points=[1, 2, 3, 0],
        robot_vars=["EXPECTED_EXEC_SHA256:cafebabe"],
        work_dir=tmp_path,
        renode_remote_server_dir="",
        include_control=True,
        num_workers=1,
        evaluation_mode="execute",
        max_batch_points=2,
        fault_types_list=["w", "w", "w", "e"],
        no_hash_bypass=False,
        audit_session=session,
    )

    assert session.calls == [
        ("control", 1000000, "cafebabe"),
        ("batch", [1, 2], ["w", "w"], True),
        ("batch", [3], ["w"], True),
        ("batch", [0], ["e"], True),
    ]
    assert len(results) == 5
    assert [(r["fault_at"], r["fault_type"]) for r in results[:-1]] == [
        (1, "w"),
        (2, "w"),
        (3, "w"),
        (0, "e"),
    ]
    assert results[-1]["is_control"] is True


def test_run_runtime_sweep_ordinary_session_chunk_failure_and_dead_session_fallback(tmp_path, monkeypatch):
    fallback_calls = []

    def fake_fallback(**kwargs):
        pts = list(kwargs["fault_points"])
        fts = list(kwargs["fault_types_list"]) if kwargs.get("fault_types_list") is not None else ["w"] * len(pts)
        fallback_calls.append((pts, fts))
        return [
            {
                "fault_at": fp,
                "fault_type": ft,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": {},
            }
            for fp, ft in zip(pts, fts)
        ]

    monkeypatch.setattr(sweep_mod, "_run_batch_with_fallback", fake_fallback)

    class FailingSession:
        def __init__(self):
            self.is_alive = True
            self.calls = []

        def run_control(self, *, fault_at, expected_exec_sha256=None):
            self.calls.append(("control", fault_at))
            return {
                "fault_at": fault_at,
                "fault_type": "w",
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": {},
            }

        def run_batch(self, **kwargs):
            pts = list(kwargs["fault_points"])
            self.calls.append(("batch", pts))
            if pts == [1, 2]:
                self.is_alive = False
                raise RenodeTimeoutError("timed out during batch")
            pytest.fail("dead session should not receive subsequent chunks")

    session = FailingSession()
    results = sweep_mod.run_runtime_sweep(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_profile("success", state_search_enabled=False),
        fault_points=[1, 2, 3, 4],
        robot_vars=[],
        work_dir=tmp_path,
        renode_remote_server_dir="",
        include_control=True,
        num_workers=1,
        evaluation_mode="execute",
        max_batch_points=2,
        fault_types_list=["w", "w", "w", "w"],
        audit_session=session,
    )

    assert session.calls == [("control", 1000000), ("batch", [1, 2])]
    assert fallback_calls == [([1, 2], ["w", "w"]), ([3, 4], ["w", "w"])]
    assert len(results) == 5
    assert [r["fault_at"] for r in results[:-1]] == [1, 2, 3, 4]


def test_run_runtime_sweep_single_point_session_timeout_records_wall_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sweep_mod,
        "_run_batch_with_fallback",
        lambda **_kw: pytest.fail("verified 1-point wall timeout should not retry"),
    )

    class SinglePointTimeoutSession:
        def __init__(self):
            self.is_alive = True

        def run_batch(self, **_kwargs):
            self.is_alive = False
            raise RenodeTimeoutError("verified point wall timeout")

    results = sweep_mod.run_runtime_sweep(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_profile("success", state_search_enabled=False),
        fault_points=[7],
        robot_vars=[],
        work_dir=tmp_path,
        renode_remote_server_dir="",
        include_control=False,
        num_workers=1,
        evaluation_mode="execute",
        fault_types_list=["w"],
        audit_session=SinglePointTimeoutSession(),
    )

    assert len(results) == 1
    assert results[0]["fault_at"] == 7
    assert results[0]["boot_outcome"] == "timeout"
    assert results[0]["error_kind"] == "wall_timeout"


def test_run_runtime_sweep_closes_ordinary_session_before_parallel_workers(tmp_path, monkeypatch):
    events = []

    class TrackingSession:
        def __init__(self):
            self.closed = False

        def run_control(self, *, fault_at, expected_exec_sha256=None):
            events.append("control")
            return {
                "fault_at": fault_at,
                "fault_type": "w",
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": {},
            }

        def close(self):
            self.closed = True
            events.append("session_close")

    class FakeFuture:
        def __init__(self, result):
            self._result = result

        def result(self):
            return self._result

    class FakePool:
        def __init__(self, max_workers):
            events.append(("pool_open", max_workers))

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def submit(self, _fn, **kwargs):
            pts = list(kwargs["fault_points"])
            return FakeFuture([
                {
                    "fault_at": fp,
                    "fault_type": "w",
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "signals": {},
                }
                for fp in pts
            ])

    monkeypatch.setattr(sweep_mod, "ProcessPoolExecutor", FakePool)
    monkeypatch.setattr(sweep_mod, "as_completed", lambda futs: list(futs))

    prof = _dummy_profile("success", state_search_enabled=False)
    prof.profile_path = str(tmp_path / "dummy.yaml")
    session = TrackingSession()
    results = sweep_mod.run_runtime_sweep(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=prof,
        fault_points=[1, 2],
        robot_vars=[],
        work_dir=tmp_path,
        renode_remote_server_dir="",
        include_control=True,
        num_workers=2,
        evaluation_mode="execute",
        fault_types_list=["w", "w"],
        audit_session=session,
    )

    assert session.closed is True
    assert events == ["control", "session_close", ("pool_open", 2)]
    assert len(results) == 3


def test_runtime_script_session_hygiene_hash_bypass_expected_hash_and_instruction_skip():
    import ast

    script_path = ROOT / "scripts" / "run_runtime_fault_sweep.py"
    source = script_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    incompatible = [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.JoinedStr, ast.FormattedValue, ast.AnnAssign))
    ]
    assert incompatible == []

    # 1. Hash bypass original words are captured before patching and restored on disable.
    assert "def _capture_hash_bypass_original_words():" in source
    assert "def restore_hash_bypass_original():" in source
    set_hb_start = source.index("def _set_session_hash_bypass(")
    set_hb_end = source.index("\ndef ", set_hb_start + 1)
    assert "restore_hash_bypass_original()" in source[set_hb_start:set_hb_end]

    # 2. Expected exec hash updates _base_phase_context across session commands.
    apply_start = source.index("def _apply_audit_session_request(")
    apply_end = source.index("\ndef ", apply_start + 1)
    assert "_base_phase_context['success_criteria']['expected_exec_sha256'] = expected_exec_sha256" in source[apply_start:apply_end]

    # 3. Instruction-skip restores original halfwords in a finally block.
    skip_start = source.index("def run_instruction_skip_fault(")
    skip_end = source.index("\ndef ", skip_start + 1)
    skip_block = source[skip_start:skip_end]
    assert "finally:" in skip_block
    assert "restore_instruction_halfwords(patch_meta)" in skip_block



