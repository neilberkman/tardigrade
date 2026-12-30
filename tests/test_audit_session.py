# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import json
import sys
from functools import partial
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
from audit_session_helpers import dummy_profile  # noqa: E402
from renode_runner import RenodeTimeoutError  # noqa: E402
import sweep as sweep_mod  # noqa: E402


_dummy_profile = partial(
    dummy_profile, name="session_fixture", state_search_enabled=True
)


def test_dummy_profiles_have_independent_nested_state():
    first = _dummy_profile()
    second = _dummy_profile()
    first.expect.control_slot = "exec"
    first.fault_sweep.sweep_hash_bypass_symbols.append("verify")
    first.fault_sweep.phase2_fault.state_search.enabled = False
    first.success_criteria.image_hash = True

    assert second.expect.control_slot is None
    assert second.fault_sweep.sweep_hash_bypass_symbols == []
    assert second.fault_sweep.phase2_fault.state_search.enabled is True
    assert second.success_criteria.image_hash is False


def test_skip_batch_timeout_reserves_measurement_fault_and_followup(tmp_path):
    from profile_loader import load_profile
    session = PersistentAuditSession.__new__(PersistentAuditSession)
    session.repo_root = ROOT
    session.session_dir = tmp_path
    session._seq = 0
    session._env = {}
    session.commands_run = []
    session.profile = load_profile(ROOT / 'profiles/mcuboot_head_move_nrf52_verify_instruction_skip.yaml')
    from test_instruction_skip import InstructionSkipFollowupTest
    runtime, state, _boots, _resets = InstructionSkipFollowupTest().runtime()
    status = runtime['run_until_done'](runtime['monitor'].Machine['sysbus.cpu'])
    outcome, slot, signals = runtime['evaluate_boot_outcome'](
        state['vtor'], state['pc'], fault_injected=True, p2_status=status,
        effective_criteria={'vtor_slot': 'any'},
    )
    row = runtime['_build_fault_result'](
        0x100, 'i', True, 0x100, 0, signals,
        boot_outcome=outcome, boot_slot=slot, p2_status=status,
        eff_criteria={'vtor_slot': 'any'},
    )
    observed = []

    def send(req, *, timeout_s, progress_file=None):
        observed.append(timeout_s)
        Path(req['result_file']).write_text(json.dumps([row]))

    session._send_and_wait = send
    assert session.run_batch(fault_points=[0x100], fault_types=['i:0x100'], robot_vars=[]) == [row]
    assert observed == [1350]


def test_campaign_control_rate_is_forwarded_to_standalone_skip_batch(tmp_path, monkeypatch):
    from profile_loader import load_profile
    from test_instruction_skip import InstructionSkipFollowupTest
    from sweep import run_runtime_sweep
    fixture = InstructionSkipFollowupTest()
    producer, state, _boots, _resets = fixture.runtime(measure_control=False)
    producer['get_optional_var'] = lambda name, *_args: 'configured' if name == 'instruction_skip_regions' else ''
    status = producer['run_control_phase1'](producer['monitor'].Machine['sysbus.cpu'])
    outcome, slot, signals = producer['evaluate_boot_outcome'](state['vtor'], state['pc'], fault_injected=False, p2_status=status, effective_criteria={'vtor_slot': 'any'})
    producer['merge_stop_status_signals'](signals, 'phase1', status)
    control = producer['_build_fault_result'](-1, 'control', False, 0, 0, signals,
        boot_outcome=outcome, boot_slot=slot, p2_status=status)
    observed = []
    def transport(cmd, **kwargs):
        variables = dict(value.split(':', 1) for index, value in enumerate(cmd)
                         if index and cmd[index - 1] == '--variable')
        if variables['FAULT_AT'] == '-1':
            row = control
        else:
            runtime, fresh, boots, _resets = fixture.runtime(measure_control=False)
            runtime['get_optional_var'] = lambda name, *_args: variables.get(name.upper(), '')
            row = runtime['run_instruction_skip_fault'](0x100)
            assert 'controls' not in fresh
            observed.append(row['signals']['instruction_skip_budget']['control'])
            row = [row]
        Path(variables['RESULT_FILE']).write_text(json.dumps(row))
        return SimpleNamespace(returncode=0, stdout='', stderr='')
    monkeypatch.setattr('renode_runner.run_renode_subprocess', transport)
    profile = load_profile(ROOT / 'profiles/mcuboot_head_move_nrf52_verify_instruction_skip.yaml')
    profile.success_criteria.vtor_in_slot = 'any'
    rows = run_runtime_sweep(repo_root=ROOT, renode_test='renode-test',
        robot_suite='tests/ota_fault_point.robot', profile=profile, fault_points=[0x100],
        fault_types_list=['i:0x100'], robot_vars=[], work_dir=tmp_path,
        renode_remote_server_dir='', include_control=True, evaluation_mode='execute')
    assert len(rows) == 2
    assert len(observed) == 1
    assert observed[0]['source'] == 'campaign_control'
    assert observed[0]['additional_boot'] is False


def test_persistent_audit_session_runs_calibrate_control_batch_and_shutdown(tmp_path, monkeypatch):
    mock_worker = tmp_path / "mock_session_worker.py"
    mock_worker.write_text(
        """
import json, os, sys, time
from pathlib import Path

def publish(path, text):
    # The host parses this file as soon as it is visible: write a temp file, then rename.
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)

session_dir = Path(sys.argv[1])
publish(session_dir / "ready.json", json.dumps({"ok": True, "startup_s": 1.25}))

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
        publish(resp_path, json.dumps({"ok": True, "seq": seq}))
        req_path.unlink()
        break
    res_path = Path(req["result_file"])
    if cmd == "calibrate":
        res_path.write_text(json.dumps({
            "calibration": True,
            "total_writes": 12,
            "total_erases": 1,
            "writeback_capacity": 2,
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
    publish(resp_path, json.dumps({"ok": True, "seq": seq, "result_file": str(res_path)}))
    req_path.unlink()
(session_dir / "seen_cmds.json").write_text(json.dumps(seen), encoding="utf-8")
""".lstrip(),
        encoding="utf-8",
    )

    def fake_prepare(_renode_test, base_cmd, _cwd, _env):
        assert not any(value.startswith(("RECOVERY_SYMBOLS_B64:", "RECOVERY_SYMBOLS_FILE:"))
                       for value in base_cmd)
        session_dir = next(
            arg.split(":", 1)[1] for arg in base_cmd if arg.startswith("AUDIT_SESSION_DIR:")
        )
        return [sys.executable, str(mock_worker), session_dir]

    monkeypatch.setattr(audit_session_mod, "prepare_renode_command", fake_prepare)
    from profile_loader import load_profile
    from renode_runner import externalize_large_runtime_payloads

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host.yaml")
    profile.fault_sweep.phase2_fault.state_search.order = "write_site"
    recovery_vars = [value for value in profile.robot_vars(ROOT, materialize=False)
                     if value.startswith("RECOVERY_SYMBOLS_B64:")]
    assert recovery_vars
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    recovery_files = externalize_large_runtime_payloads(recovery_vars, tmp_path / "symbols")

    with PersistentAuditSession(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=profile,
        robot_vars=recovery_vars + recovery_files,
        work_dir=work_dir,
    ) as session:
        payload, prepared = audit_session_mod._build_reconfigure_payload(
            profile=profile, robot_vars=recovery_vars + recovery_files, repo_root=ROOT,
            robot_suite=ROOT / "tests/ota_fault_point.robot", session_dir=session.session_dir,
            result_file=session.result_file, work_dir=work_dir, env=session._env,
        )
        assert not any(value.startswith(("RECOVERY_SYMBOLS_B64:", "RECOVERY_SYMBOLS_FILE:"))
                       for value in prepared)
        assert not payload["monitor_vars"]["recovery_symbols_file"]
        assert not payload["monitor_vars"]["recovery_symbols_b64"]
        cal = session.run_calibration(profile=profile)
        assert cal.total_writes == 12
        assert cal.total_erases == 1
        assert cal.writeback_capacity == 2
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
            robot_vars=["STATE_SEARCH_CHECKPOINT:{}".format(ckpt_file)] + recovery_files,
            trace_file=cal.trace_file,
            hash_bypass=True,
        )
        assert len(rows) == 1
        assert rows[0]["hash_bypass_seen"] is True
        assert rows[0]["overrides_seen"]["recovery_symbols_file"] == recovery_files[0].split(":", 1)[1]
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
import json, os, sys, threading
from pathlib import Path

def publish(path, text):
    # The host parses this file as soon as it is visible: write a temp file, then rename.
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)

session_dir = Path(sys.argv[1])
publish(session_dir / "ready.json", json.dumps({"ok": True, "startup_s": 0.1}))
threading.Event().wait(120)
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
        from tests.test_run_runtime_fault_sweep_script import _FakeClock

        proc = session._proc
        clock = _FakeClock(start=0)
        with monkeypatch.context() as patch:
            patch.setattr(
                audit_session_mod, "time",
                SimpleNamespace(monotonic=clock.time, sleep=clock.advance),
            )
            with pytest.raises(RenodeTimeoutError, match="timed out during control"):
                session.run_control(fault_at=1000000, timeout_s=0.15)
        assert clock.time() == pytest.approx(0.15)
        assert proc.poll() is not None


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
    ) is True
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(replay_only=True), "execute", args, 1
    ) is True
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(plan_only=True), "execute", args, 2
    ) is True
    assert audit_bootloader._should_reuse_single_worker_audit_session(
        _dummy_profile(replay_only=True), "execute", args, 2
    ) is True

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

def publish(path, text):
    # The host parses this file as soon as it is visible: write a temp file, then rename.
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)

session_dir = None
for i, arg in enumerate(sys.argv):
    if arg == "--variable" and i + 1 < len(sys.argv):
        val = sys.argv[i + 1]
        if val.startswith("AUDIT_SESSION_DIR:"):
            session_dir = Path(val.split(":", 1)[1])

assert session_dir is not None
publish(session_dir / "ready.json", json.dumps({"ok": True, "startup_s": 0.05}))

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
        publish(resp_path, json.dumps({"ok": True, "seq": seq}))
        break
    if cmd == "rs_worker":
        worker_dir = Path(req["worker_dir"])
        worker_dir.mkdir(parents=True, exist_ok=True)
        publish(
            worker_dir / "ready.json",
            json.dumps({"ok": True, "flash_base": 0x10000000, "startup_s": 0.0}),
        )
        wreq = worker_dir / "req_1.json"
        while not wreq.is_file():
            time.sleep(0.01)
        wdata = json.loads(wreq.read_text(encoding="utf-8"))
        wreq.unlink()
        assert wdata["cmd"] == "shutdown"
        publish(
            worker_dir / "resp_1.json",
            json.dumps({"ok": True, "seq": 1, "snapshot_start": None}),
        )
        publish(resp_path, json.dumps({"ok": True, "seq": seq, "cmd": cmd}))
        continue
    publish(resp_path, json.dumps({"ok": True, "seq": seq, "cmd": cmd}))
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
        # The fake worker parses the request as soon as it is visible.
        req_tmp = worker_dir / ".req_1.json.tmp"
        req_tmp.write_text(json.dumps({"cmd": "shutdown", "seq": 1}), encoding="utf-8")
        req_tmp.replace(worker_dir / "req_1.json")
        while not (worker_dir / "resp_1.json").is_file():
            assert time.monotonic() < deadline
            time.sleep(0.01)
        session.finish_rs_worker(seq, timeout_s=10.0)

    seen = json.loads((work_dir / "audit_session" / "seen_cmds.json").read_text(encoding="utf-8"))
    assert seen == ["rs_worker", "shutdown"]


@pytest.mark.parametrize("ended", [False, True])
@pytest.mark.parametrize("exit_path", [
    "complete", "empty", "explain", "phase_error", "main_error",
    "phase_interrupt", "main_interrupt",
])
def test_multi_fault_audit_closes_owned_session_once(tmp_path, monkeypatch, ended, exit_path):
    import copy
    import yaml
    from renode_runner import CalibrationResult
    from test_report_rejudge import _live_profile_dict, _live_rows
    from test_multi_fault_stage_types import _FakeRuntime, multi_measurement_response
    from trace_utils import flash_base_for_profile
    from writeback_reconstruction import write_trace_csv_header

    profile = _live_profile_dict()
    profile["platform"] = "platforms/cortex_m0_hybrid_nvm.repl"
    profile["memory"]["sram"]["end"] = 0x20002000
    profile["memory"]["slots"] = {
        "exec": {"base": 0x10100000, "size": 0x2000},
        "staging": {"base": 0x10102000, "size": 0x2000},
    }
    profile["fault_sweep"].update(
        evaluation_mode="execute", max_writes="auto",
        multi_fault={"enabled": True, "strategy": "pairwise_interesting",
                     "fallback_strategy": "none" if exit_path == "empty" else "boundary_pairs"},
    )
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(profile))
    loaded = audit_bootloader.load_profile(path)
    offset = loaded.memory.slots["exec"].base - flash_base_for_profile(loaded)
    trace = tmp_path / "write_trace.csv"
    trace.write_text(write_trace_csv_header(has_width=True) + "\n" + "\n".join(
        "{},{},{},8".format(index + 1, offset + index * 8, index)
        for index in range(2)
    ) + "\n")
    output = tmp_path / "report.json"
    sessions = []
    events = []

    def batch(points, types):
        rows = []
        for point, wire in zip(points, types):
            if wire.startswith("measure:") or wire.startswith("mf:"):
                events.append("phase")
                assert sessions[0].close_calls == (1 if ended else 0)
                if exit_path == "phase_error":
                    raise RuntimeError("stage execution failed")
                if exit_path == "phase_interrupt":
                    raise KeyboardInterrupt
                row = (multi_measurement_response(wire[8:]) if wire.startswith("measure:")
                       else _FakeRuntime().run(wire))
            else:
                row = copy.deepcopy(_live_rows()[point + 1])
            rows.append(row)
        if types == ["w"] * len(types):
            events.append("main_return")
            sessions[0].is_alive = not ended
        return rows

    class RecordingSession:
        def __init__(self, **kwargs):
            self.is_alive = False
            self.close_calls = 0
            sessions.append(self)

        def start(self):
            self.is_alive = True

        def run_calibration(self, **kwargs):
            runtime = _FakeRuntime()
            runtime.measurement_writes = 2
            runtime.measurement_erases = 0
            counts = runtime.ns["_dispatch_fault_point"](0, "measure:mf", None)["stage_measurement"]
            return CalibrationResult(
                total_writes=counts["program"], total_erases=counts["erase"],
                trace_file=str(trace), erase_trace_file=None, trace_file_bin=None,
                erase_trace_file_bin=None, stop_reason="vtor_captured",
            )

        def run_control(self, **kwargs):
            events.append("main")
            if exit_path.startswith("main_"):
                self.is_alive = not ended
                if exit_path == "main_interrupt":
                    raise KeyboardInterrupt
                raise RuntimeError("main execution failed")
            row = copy.deepcopy(_live_rows()[0])
            row["fault_at"] = row["fault_requested"] = kwargs["fault_at"]
            return row

        def run_batch(self, **kwargs):
            assert self.is_alive
            return batch(kwargs["fault_points"], kwargs["fault_types"])

        def close(self, **kwargs):
            self.close_calls += 1
            self.is_alive = False
            events.append("close")
            return True

    monkeypatch.delenv("TARDIGRADE_DISABLE_SESSION_REUSE", raising=False)
    monkeypatch.setattr(audit_bootloader, "PersistentAuditSession", RecordingSession)
    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda value: value)
    monkeypatch.setattr(audit_bootloader, "_common_robot_vars", lambda *a, **k: [])
    monkeypatch.setattr(audit_bootloader, "validate_compiled_flash_map", lambda *a, **k: {"status": "ok"})
    fallback = lambda **k: batch(
        k["fault_points"], k["fault_types_list"],
    )
    monkeypatch.setattr(sweep_mod, "_run_batch_with_fallback", fallback)
    monkeypatch.setattr(audit_bootloader._renode_runner_mod, "_run_batch_with_fallback", fallback)
    argv = ["--profile", str(path), "--output", str(output), "--workers", "1", "--quick"]
    if exit_path == "explain":
        argv.append("--explain-multi-fault-plan")
        # Explanation normally disables session allocation. Exercise cleanup
        # with an owned session independently of that optimization policy.
        monkeypatch.setattr(audit_bootloader, "_should_reuse_single_worker_audit_session", lambda *a: True)
    monkeypatch.setattr(sys, "argv", ["audit_bootloader.py", *argv])
    status = audit_bootloader.main()

    assert len(sessions) == 1
    assert sessions[0].close_calls == 1
    assert sessions[0].is_alive is False
    if exit_path in ("complete", "phase_error", "phase_interrupt"):
        assert "phase" in events
        if ended:
            assert events.index("close") < events.index("phase")
        else:
            assert events.index("phase") < events.index("close")
    if exit_path.endswith("interrupt"):
        assert status == 130
    elif exit_path.endswith("error"):
        assert status == 3
    else:
        assert status == (3 if exit_path == "empty" else 0)
        plan = json.loads(output.read_text())["summary"]["multi_fault_plan"]
        if exit_path == "empty":
            assert plan["sequences"] == 0
        elif exit_path == "explain":
            assert plan["execution_skipped"] is True
        else:
            assert plan["sequences"] > 0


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
        def __init__(self, max_workers, **_pool_options):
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


def test_run_runtime_sweep_routes_plan_only_and_replay_only_through_audit_session(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sweep_mod,
        "run_single_point",
        lambda **_kw: pytest.fail("should not launch separate control process"),
    )
    monkeypatch.setattr(
        sweep_mod,
        "ProcessPoolExecutor",
        lambda **_kw: pytest.fail("should not spawn worker pool for plan_only/replay_only"),
    )

    for mode_kw in ({"plan_only": True}, {"replay_only": True}):
        calls = []

        class FakeModeSession:
            def run_control(self, *, fault_at, expected_exec_sha256=None):
                calls.append(("control", fault_at))
                return {
                    "fault_at": fault_at,
                    "fault_type": "w",
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "signals": {},
                }

            def run_batch(self, **kwargs):
                calls.append(("batch", list(kwargs["fault_points"]), list(kwargs["fault_types"])))
                return [
                    {
                        "fault_at": 0,
                        "fault_type": "rs",
                        "boot_outcome": "success",
                        "boot_slot": "exec",
                        "signals": {},
                    }
                ]

        results = sweep_mod.run_runtime_sweep(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=_dummy_profile("success", **mode_kw),
            fault_points=[0],
            robot_vars=[],
            work_dir=tmp_path,
            renode_remote_server_dir="",
            include_control=True,
            num_workers=2,
            evaluation_mode="execute",
            fault_types_list=["rs"],
            audit_session=FakeModeSession(),
        )
        assert calls == [("control", 1000000), ("batch", [0], ["rs"])]
        assert len(results) == 2
        assert results[-1]["is_control"] is True


def test_single_worker_single_cut_sweep_with_setup_once_reuses_one_session(
    tmp_path, monkeypatch
):
    """Item 163 acceptance test 3: calibration, control, and fault batch share 1 emulator."""
    (tmp_path / "platform.repl").write_text('using "platforms/cortex_m4_flash_fast.repl"\nextraStorage: Memory.MappedMemory @ sysbus 0x10002000\n    size: 0x2000\n', encoding="utf-8")
    (tmp_path / "boot.elf").write_bytes(b"\x7fELF" + b"\x00" * 60)
    (tmp_path / "slot.bin").write_bytes(b"\x11" * 256)
    (tmp_path / "setup.resc").write_text("# setup\n", encoding="utf-8")
    (tmp_path / "suite.robot").write_text("*** Test Cases ***\n", encoding="utf-8")
    profile_path = tmp_path / "single_cut_profile.yaml"
    profile_path.write_text(
        """
schema_version: 1
name: single_cut_setup_once
platform: platform.repl
flash_backend: faultFlash
bootloader:
  elf: boot.elf
  entry: 0x10000000
setup_script: setup.resc
memory:
  sram: { start: 0x20000000, end: 0x20010000 }
  write_granularity: 4
  slots:
    exec: { base: 0x10000000, size: 0x2000 }
    staging: { base: 0x10002000, size: 0x2000 }
images:
  exec: slot.bin
  staging: slot.bin
success_criteria:
  vtor_in_slot: exec
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  fault_types: [power_loss]
  max_writes: auto
  max_writes_cap: 16
  setup_once_per_machine: true
  workers: 1
expect:
  should_find_issues: false
""".strip()
        + "\n",
        encoding="utf-8",
    )

    launch_log = tmp_path / "session_launches.jsonl"
    fake_renode = tmp_path / "fake_single_cut_session.py"
    fake_renode.write_text(
        f"""
import json, os, sys, time
from pathlib import Path

def publish(path, text):
    # The host parses this file as soon as it is visible: write a temp file, then rename.
    tmp = path.with_name(f".{{path.name}}.{{os.getpid()}}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)

session_dir = None
setup_once = None
for i, arg in enumerate(sys.argv):
    if arg == "--variable" and i + 1 < len(sys.argv):
        val = sys.argv[i + 1]
        if val.startswith("AUDIT_SESSION_DIR:"):
            session_dir = Path(val.split(":", 1)[1])
        elif val.startswith("SETUP_ONCE_PER_MACHINE:"):
            setup_once = val.split(":", 1)[1]

assert session_dir is not None, "expected PersistentAuditSession launch"
launch_log = Path({str(launch_log)!r})
with launch_log.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"pid": os.getpid(), "setup_once": setup_once}}) + "\\n")

publish(session_dir / "ready.json", json.dumps({{"ok": True, "startup_s": 0.05}}))

seq = 0
seen = []
while True:
    seq += 1
    req_path = session_dir / f"req_{{seq}}.json"
    resp_path = session_dir / f"resp_{{seq}}.json"
    while not req_path.is_file():
        time.sleep(0.01)
    req = json.loads(req_path.read_text(encoding="utf-8"))
    cmd = req["cmd"]
    seen.append(cmd)
    req_path.unlink()
    if cmd == "shutdown":
        publish(resp_path, json.dumps({{"ok": True, "seq": seq}}))
        break
    res_file = Path(req["result_file"])
    if cmd == "calibrate":
        trace_path = session_dir / "calibration_result_trace.csv"
        trace_path.write_text(
            "write_index,flash_offset,value,width\\n"
            "0,0,1,4\\n"
            "1,4,2,4\\n"
            "2,8,3,4\\n",
            encoding="utf-8",
        )
        res_file.write_text(
            json.dumps({{
                "calibration": True,
                "total_writes": 3,
                "total_erases": 0,
                "trace_file": str(trace_path),
                "calibration_stop_reason": "vtor_captured",
                "calibration_elapsed_s": 0.2,
                "calibration_emulated_s": 0.1,
                "boot_outcome": "success",
            }}),
            encoding="utf-8",
        )
    elif cmd == "control":
        res_file.write_text(
            json.dumps({{
                "fault_at": req["fault_at"],
                "fault_type": "w",
                "fault_injected": False,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": {{}},
            }}),
            encoding="utf-8",
        )
    elif cmd == "batch":
        rows = [
            {{
                "fault_at": int(fp),
                "fault_type": str(ft),
                "fault_injected": True,
                "fault_class": "clean_recovery",
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": {{}},
            }}
            for fp, ft in zip(req["fault_points"], req["fault_types"])
        ]
        res_file.write_text(json.dumps(rows), encoding="utf-8")
    publish(
        resp_path,
        json.dumps({{"ok": True, "seq": seq, "cmd": cmd, "result_file": str(res_file)}}),
    )

(session_dir / "seen_cmds.json").write_text(json.dumps(seen), encoding="utf-8")
""",
        encoding="utf-8",
    )

    def fake_prepare(_renode_test, cmd, _repo_root, _env):
        return [sys.executable, str(fake_renode)] + cmd[1:]

    monkeypatch.setattr(audit_session_mod, "prepare_renode_command", fake_prepare)
    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda name: name)
    monkeypatch.delenv("TARDIGRADE_DISABLE_SESSION_REUSE", raising=False)

    out_report = tmp_path / "report.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--repo-root",
            str(tmp_path),
            "--robot-suite",
            "suite.robot",
            "--renode-test",
            "renode-test",
            "--output",
            str(out_report),
            "--keep-run-artifacts",
            "--results-dir",
            str(tmp_path / "results"),
        ],
    )
    rc = audit_bootloader._main_single()
    assert rc == 0
    launches = [
        json.loads(line)
        for line in launch_log.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(launches) == 1
    assert launches[0]["setup_once"] == "true"

    seen_files = list((tmp_path / "results").rglob("seen_cmds.json"))
    assert len(seen_files) == 1
    seen_cmds = json.loads(seen_files[0].read_text(encoding="utf-8"))
    assert seen_cmds == ["calibrate", "control", "batch", "shutdown"]

    report = json.loads(out_report.read_text(encoding="utf-8"))
    assert report["verdict"].startswith("PASS")
    assert report["calibrated_writes"] == 3
    assert report["fault_points_tested"] == 3


def test_fallback_bisection_stops_at_shared_deadline_across_opposite_halves(
    tmp_path, monkeypatch
):
    """Item 187 AT1: two stalled cuts in opposite halves stop at the shared deadline."""
    import renode_runner

    clock = [1000.0]
    monkeypatch.setattr(renode_runner.time, "monotonic", lambda: clock[0])

    stalled = {2, 7}
    calls = []
    start = clock[0]
    deadline = start + 200.0
    reserve = 30.0
    effective_budget = 170.0

    def fake_run_batch(**kwargs):
        pts = list(kwargs["fault_points"])
        fts = kwargs.get("fault_types_list") or ["w"] * len(pts)
        max_timeout_s = kwargs.get("max_timeout_s")
        rem = (deadline - reserve) - clock[0]
        assert max_timeout_s is not None
        assert max_timeout_s <= rem + 1e-6
        calls.append((pts, max_timeout_s))
        if any(p in stalled for p in pts):
            cost = min(60.0, float(max_timeout_s))
            clock[0] += cost
            raise renode_runner.RenodeTimeoutError(
                "simulated timeout after {:.1f}s on {}".format(cost, pts)
            )
        clock[0] += min(5.0, float(max_timeout_s))
        return [
            {
                "fault_at": p,
                "fault_requested": p,
                "fault_type": ft,
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": {},
            }
            for p, ft in zip(pts, fts)
        ]

    monkeypatch.setattr(renode_runner, "run_batch", fake_run_batch)

    points = list(range(10))
    results = renode_runner._run_batch_with_fallback(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_profile("success"),
        fault_points=points,
        robot_vars=[],
        work_dir=tmp_path,
        renode_remote_server_dir="",
        fault_types_list=["w"] * len(points),
        deadline_monotonic=deadline,
        deadline_reserve_s=reserve,
    )

    elapsed = clock[0] - start
    assert elapsed <= effective_budget + 1e-6
    assert [r["fault_at"] for r in results] == points
    # Right half [5..9] was never bisected after the left branch consumed the budget.
    assert not any(any(p >= 5 for p in pts) and len(pts) < 10 for pts, _ in calls)
    skipped = [
        r for r in results if r.get("error_kind") == "sweep_deadline_exceeded"
    ]
    assert len(skipped) >= 5
    for row in skipped:
        assert row["fault_injected"] is False
        assert row["infrastructure_error"] is True
        assert row["boot_outcome"] == "infra_error"


def test_persistent_session_batches_carries_shared_deadline_across_chunks(
    tmp_path, monkeypatch
):
    """Item 187 AT2: shared deadline carries across sequential chunks and clamps retries."""
    import renode_runner

    real_run_batch = renode_runner.run_batch
    clock = [2000.0]
    monkeypatch.setattr(renode_runner.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sweep_mod._time_mod, "monotonic", lambda: clock[0])

    start = clock[0]
    deadline = start + 150.0
    reserve = 30.0  # effective budget = 120.0s

    session_calls = []
    fallback_calls = []

    class FakeTimedSession:
        is_alive = True

        def run_batch(self, **kwargs):
            pts = list(kwargs["fault_points"])
            fts = list(kwargs["fault_types"])
            cap = kwargs.get("max_timeout_s")
            session_calls.append((pts, cap))
            if pts == [0, 1, 2]:
                # Chunk 0 consumes 100s of the 120s effective budget.
                clock[0] += 100.0
                return [
                    {
                        "fault_at": p,
                        "fault_requested": p,
                        "fault_type": ft,
                        "fault_injected": True,
                        "boot_outcome": "success",
                        "boot_slot": "exec",
                        "signals": {},
                    }
                    for p, ft in zip(pts, fts)
                ]
            # Chunk 1 observes the remaining 20s budget and times out at that clamped cap.
            clock[0] += float(cap)
            raise renode_runner.RenodeTimeoutError("chunk 1 timed out at clamped budget")

    def fake_fallback(**kwargs):
        fallback_calls.append(kwargs)
        return []

    monkeypatch.setattr(sweep_mod, "_run_batch_with_fallback", fake_fallback)

    results = sweep_mod._run_persistent_session_batches(
        audit_session=FakeTimedSession(),
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_profile("success"),
        fault_points=[0, 1, 2, 3, 4, 5],
        robot_vars=[],
        work_dir=tmp_path,
        renode_remote_server_dir="",
        fault_types_list=["w"] * 6,
        max_batch_points=3,
        deadline_monotonic=deadline,
        deadline_reserve_s=reserve,
    )

    assert len(session_calls) == 2
    assert session_calls[0][0] == [0, 1, 2]
    assert session_calls[0][1] == pytest.approx(120.0)
    assert session_calls[1][0] == [3, 4, 5]
    assert session_calls[1][1] == pytest.approx(20.0)
    # No unbounded isolated retry tree was launched after chunk 1 exhausted the budget.
    assert fallback_calls == []
    assert clock[0] - start <= 120.0 + 1e-6
    assert [r["fault_at"] for r in results] == [0, 1, 2, 3, 4, 5]
    assert all(r["fault_injected"] is True for r in results[:3])
    for row in results[3:]:
        assert row["fault_injected"] is False
        assert row["infrastructure_error"] is True
        assert row["error_kind"] == "sweep_deadline_exceeded"

    # Also verify _run_batches_chunked carries the deadline across chunks and skips chunk 1 when chunk 0 exhausts it.
    clock[0] = 3000.0
    chunked_calls = []

    def fake_chunked_run_batch(**kwargs):
        pts = list(kwargs["fault_points"])
        fts = kwargs.get("fault_types_list") or ["w"] * len(pts)
        chunked_calls.append((pts, kwargs.get("max_timeout_s")))
        clock[0] += 55.0
        return [
            {
                "fault_at": p,
                "fault_requested": p,
                "fault_type": ft,
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": {},
            }
            for p, ft in zip(pts, fts)
        ]

    monkeypatch.setattr(renode_runner, "run_batch", fake_chunked_run_batch)
    chunked_results = renode_runner._run_batches_chunked(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_profile("success"),
        fault_points=[0, 1, 2, 3],
        robot_vars=[],
        work_dir=tmp_path / "chunked",
        renode_remote_server_dir="",
        fault_types_list=["w"] * 4,
        max_batch_points=2,
        deadline_monotonic=3000.0 + 80.0,
        deadline_reserve_s=30.0,  # effective budget = 50.0s; chunk 0 takes 55s -> chunk 1 skipped
    )
    assert len(chunked_calls) == 1
    assert chunked_calls[0][0] == [0, 1]
    assert chunked_calls[0][1] == pytest.approx(50.0)
    assert [r["fault_at"] for r in chunked_results] == [0, 1, 2, 3]
    assert all(r["fault_injected"] is True for r in chunked_results[:2])
    assert all(
        r["fault_injected"] is False and r["error_kind"] == "sweep_deadline_exceeded"
        for r in chunked_results[2:]
    )

    # Verify run_batch clamps subprocess timeout & Robot TEST_TIMEOUT to the remaining deadline.
    clock[0] = 4000.0
    captured_timeouts = []
    captured_cmds = []

    def fake_run_subprocess(cmd, **_kw):
        captured_cmds.append(list(cmd))
        captured_timeouts.append(_kw.get("timeout_s"))
        result_path = next(
            Path(cmd[idx + 1].split(":", 1)[1])
            for idx, arg in enumerate(cmd[:-1])
            if arg == "--variable" and cmd[idx + 1].startswith("RESULT_FILE:")
        )
        result_path.write_text(
            json.dumps([{"fault_at": 0, "fault_type": "w", "fault_injected": True}]),
            encoding="utf-8",
        )
        return type("Proc", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(renode_runner, "run_batch", real_run_batch)
    monkeypatch.setattr(renode_runner, "run_renode_subprocess", fake_run_subprocess)
    monkeypatch.setattr(
        renode_runner, "prepare_renode_command", lambda _rt, cmd, _rr, _env: cmd
    )
    renode_runner.run_batch(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=_dummy_profile("success"),
        fault_points=[0],
        robot_vars=[],
        work_dir=tmp_path / "clamped_batch",
        renode_remote_server_dir="",
        fault_types_list=["w"],
        deadline_monotonic=4000.0 + 75.0,
        deadline_reserve_s=30.0,  # 45s remaining
    )
    assert captured_timeouts == [pytest.approx(45.0)]
    assert "TEST_TIMEOUT:45 seconds" in captured_cmds[0]

    # Verify PersistentAuditSession.run_batch clamps timeout_s to the shared deadline
    # and raises RenodeTimeoutError when exhausted.
    session_stub = PersistentAuditSession.__new__(PersistentAuditSession)
    session_stub.repo_root = ROOT
    session_stub.session_dir = tmp_path / "stub_session"
    session_stub.session_dir.mkdir(parents=True, exist_ok=True)
    session_stub._seq = 0
    session_stub._env = {}
    session_stub.commands_run = []
    session_stub.profile = _dummy_profile("success")
    session_timeouts = []

    def fake_send_command(req, *, timeout_s, progress_file=None):
        session_timeouts.append(timeout_s)
        Path(req["result_file"]).write_text(
            json.dumps([{"fault_at": 0, "fault_type": "w", "fault_injected": True}]),
            encoding="utf-8",
        )
        return {"ok": True}

    session_stub._send_and_wait = fake_send_command
    clock[0] = 5000.0
    session_rows = session_stub.run_batch(
        fault_points=[0],
        fault_types=["w"],
        robot_vars=[],
        deadline_monotonic=5000.0 + 65.0,
        deadline_reserve_s=30.0,  # 35s remaining
    )
    assert len(session_rows) == 1
    assert session_timeouts == [pytest.approx(35.0)]
    clock[0] = 5040.0  # past deadline - reserve (5035.0)
    with pytest.raises(RenodeTimeoutError, match="shared sweep wall-clock deadline"):
        session_stub.run_batch(
            fault_points=[0],
            fault_types=["w"],
            robot_vars=[],
            deadline_monotonic=5000.0 + 65.0,
            deadline_reserve_s=30.0,
        )


def test_mid_batch_deadline_recovers_checkpointed_rows_and_marks_unreached_cuts(
    tmp_path, monkeypatch
):
    """Item 191 AT1 & AT2: completed rows survive mid-batch deadline expiry; hung cut and later chunks are sweep_deadline_exceeded."""
    import ast
    import subprocess
    import time
    import renode_runner
    from test_batch_checkpoint_read_faults import _ClockHeldUntilWorkerStalls

    mock_worker = tmp_path / "mock_hang_cut11_worker.py"
    mock_worker.write_text(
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
publish(session_dir / "ready.json", json.dumps({"ok": True, "startup_s": 0.05}))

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
        ck_path = Path(res_file + ".partial.jsonl")
        for fp, ft in zip(req["fault_points"], req["fault_types"]):
            if fp == 11:
                # Simulate a truncated trailing line before hanging until timeout SIGKILL.
                with ck_path.open("a", encoding="utf-8") as fh:
                    fh.write('{"fault_at": 11, "fault_type": ')
                    fh.flush()
                # The marker tells the host that the rows of cuts 0..10 are on disk.
                publish(stalled_marker, "hung at cut 11")
                time.sleep(30.0)
            row = {
                "fault_at": int(fp),
                "fault_requested": int(fp),
                "fault_type": str(ft),
                "fault_injected": True,
                "boot_outcome": "no_boot" if fp == 10 else "success",
                "boot_slot": None if fp == 10 else "exec",
                "fault_class": "brick" if fp == 10 else "recovered",
                "signals": {},
            }
            with ck_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, sort_keys=True) + "\\n")
                fh.flush()
                os.fsync(fh.fileno())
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
        return [sys.executable, str(mock_worker), session_dir, str(stalled_marker)]

    monkeypatch.setattr(audit_session_mod, "prepare_renode_command", fake_prepare)
    profile = _dummy_profile("success", state_search_enabled=False)
    work_dir = tmp_path / "work"
    work_dir.mkdir()

    # 16 points split into chunk 0 (0..11, 12 cuts) and chunk 1 (12..15, 4 cuts).
    points = list(range(16))
    ftypes = ["w"] * len(points)
    # The deadline passes when the worker has hung at cut 11, not after a
    # fixed time from the start of the batch.
    stalled_marker = tmp_path / "stalled_at_cut_11"
    with monkeypatch.context() as clock_patch:
        clock_patch.setattr(
            time, "monotonic", _ClockHeldUntilWorkerStalls(stalled_marker, 1.2)
        )
        with PersistentAuditSession(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            robot_vars=[],
            work_dir=work_dir,
        ) as session:
            deadline = time.monotonic() + 1.2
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
                max_batch_points=12,
                deadline_monotonic=deadline,
                deadline_reserve_s=0.0,
            )

    assert [r["fault_at"] for r in results] == points
    # AT1: cuts 0..10 survive with their real verdicts.
    for idx in range(11):
        row = results[idx]
        assert row["fault_injected"] is True
        assert row.get("infrastructure_error") is not True
        assert row.get("error_kind") != "sweep_deadline_exceeded"
        if idx == 10:
            assert row["boot_outcome"] == "no_boot"
            assert row["fault_class"] == "brick"
        else:
            assert row["boot_outcome"] == "success"
            assert row["fault_class"] == "recovered"
    # Only cut 11 of chunk 0 is marked sweep_deadline_exceeded.
    assert results[11]["fault_injected"] is False
    assert results[11]["infrastructure_error"] is True
    assert results[11]["error_kind"] == "sweep_deadline_exceeded"
    # AT2: chunk 1 (cuts 12..15, never started) is marked sweep_deadline_exceeded, fault_injected=False.
    for idx in range(12, 16):
        row = results[idx]
        assert row["fault_injected"] is False
        assert row["infrastructure_error"] is True
        assert row["error_kind"] == "sweep_deadline_exceeded"

    # Also verify runtime checkpoint helper + standalone run_batch/_run_batch_with_fallback recovery.
    runtime_path = ROOT / "scripts" / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"), filename=str(runtime_path))
    wanted = {"_json_safe", "_json_dump_text", "_batch_checkpoint_path", "_append_batch_checkpoint"}
    ns = {
        "json": json,
        "os": __import__("os"),
        "string_types": (str,),
        "integer_types": (int,),
    }
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(runtime_path), "exec"), ns)

    fb_work = tmp_path / "fallback_ck"
    fb_work.mkdir()
    fb_clock = [1000.0]
    monkeypatch.setattr(renode_runner.time, "monotonic", lambda: fb_clock[0])
    monkeypatch.setattr(
        renode_runner, "prepare_renode_command", lambda _rt, cmd, _rr, _env: cmd
    )

    def fake_timeout_subproc(cmd, **_kw):
        result_path = next(
            Path(cmd[i + 1].split(":", 1)[1])
            for i, arg in enumerate(cmd[:-1])
            if arg == "--variable" and cmd[i + 1].startswith("RESULT_FILE:")
        )
        ck = ns["_batch_checkpoint_path"](str(result_path))
        for fp in (0, 1):
            ns["_append_batch_checkpoint"](
                ck,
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
        fb_clock[0] += 50.0  # exhausts deadline
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=50.0, output="", stderr="")

    monkeypatch.setattr(renode_runner, "run_renode_subprocess", fake_timeout_subproc)
    fb_results = renode_runner._run_batch_with_fallback(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=profile,
        fault_points=[0, 1, 2],
        robot_vars=[],
        work_dir=fb_work,
        renode_remote_server_dir="",
        fault_types_list=["w", "w", "w"],
        deadline_monotonic=1050.0,
        deadline_reserve_s=0.0,
    )
    assert [r["fault_at"] for r in fb_results] == [0, 1, 2]
    assert fb_results[0]["fault_injected"] is True
    assert fb_results[1]["fault_injected"] is True
    assert fb_results[2]["fault_injected"] is False
    assert fb_results[2]["error_kind"] == "sweep_deadline_exceeded"


def test_sweep_deadline_reserve_must_be_less_than_deadline(
    tmp_path, monkeypatch, capsys
):
    """Item 193 AT1 & AT2: reject reserve >= deadline at startup before calibration; valid 600/60 works."""
    profile_path = tmp_path / "dummy_profile.yaml"
    profile_path.write_text("schema_version: 1\n", encoding="utf-8")
    out_path = tmp_path / "report.json"
    monkeypatch.delenv("OTA_SWEEP_DEADLINE_S", raising=False)
    monkeypatch.delenv("OTA_SWEEP_DEADLINE_RESERVE_S", raising=False)

    # AT1: --sweep-deadline-s 60 --sweep-deadline-reserve-s 60 fails before calibration naming both flags and values.
    calibration_called = []
    monkeypatch.setattr(
        audit_bootloader,
        "run_calibration",
        lambda **_kw: calibration_called.append(True),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--output",
            str(out_path),
            "--sweep-deadline-s",
            "60",
            "--sweep-deadline-reserve-s",
            "60",
        ],
    )
    with pytest.raises(SystemExit) as exc_info:
        audit_bootloader._main_single()
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert "--sweep-deadline-reserve-s" in err
    assert "--sweep-deadline-s" in err
    assert "60" in err
    assert calibration_called == []

    # Reserve strictly larger than deadline is also rejected with both values named.
    with pytest.raises(SystemExit) as exc_info:
        audit_bootloader.parse_args(
            [
                "--profile",
                str(profile_path),
                "--output",
                str(out_path),
                "--sweep-deadline-s",
                "45",
                "--sweep-deadline-reserve-s",
                "90",
            ]
        )
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert "--sweep-deadline-reserve-s" in err
    assert "--sweep-deadline-s" in err
    assert "90" in err
    assert "45" in err

    # Default reserve (30s) with deadline <= 30s is also rejected at startup.
    with pytest.raises(SystemExit) as exc_info:
        audit_bootloader.parse_args(
            [
                "--profile",
                str(profile_path),
                "--output",
                str(out_path),
                "--sweep-deadline-s",
                "30",
            ]
        )
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert "--sweep-deadline-reserve-s" in err
    assert "--sweep-deadline-s" in err
    assert "30" in err

    # Env vars with reserve >= deadline are also rejected at startup.
    monkeypatch.setenv("OTA_SWEEP_DEADLINE_S", "60")
    monkeypatch.setenv("OTA_SWEEP_DEADLINE_RESERVE_S", "60")
    with pytest.raises(SystemExit) as exc_info:
        audit_bootloader.parse_args(
            [
                "--profile",
                str(profile_path),
                "--output",
                str(out_path),
            ]
        )
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert "--sweep-deadline-reserve-s" in err
    assert "--sweep-deadline-s" in err
    assert "60" in err
    monkeypatch.delenv("OTA_SWEEP_DEADLINE_S", raising=False)
    monkeypatch.delenv("OTA_SWEEP_DEADLINE_RESERVE_S", raising=False)

    # AT2: --sweep-deadline-s 600 --sweep-deadline-reserve-s 60 behaves as before.
    parsed = audit_bootloader.parse_args(
        [
            "--profile",
            str(profile_path),
            "--output",
            str(out_path),
            "--sweep-deadline-s",
            "600",
            "--sweep-deadline-reserve-s",
            "60",
        ]
    )
    assert parsed.sweep_deadline_s == 600.0
    assert parsed.sweep_deadline_reserve_s == 60.0






