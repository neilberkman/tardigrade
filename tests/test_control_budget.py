"""Acceptance tests for separating control budget from --point-budget-s and reporting control failures (item 197)."""

from __future__ import annotations

import ast
import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
for _p in (str(ROOT), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import audit_bootloader
import audit_session
import renode_runner
import sweep as sweep_mod
from renode_runner import CalibrationResult
from sweep import CleanControlFailedError
from tardigrade import cli as tardigrade_cli


def _write_repro_profile(tmp_path: Path) -> Path:
    """Create a minimal execute-mode profile matching the item 197 reproduction setup."""
    profile = tmp_path / "repro_profile.yaml"
    profile.write_text(
        "\n".join(
            [
                "schema_version: 1",
                "name: repro_control_budget",
                "description: Control takes ~8s, cuts take 1-3s",
                "platform: platforms/cortex_m4_flash_fast.repl",
                "flash_backend: faultFlash",
                "bootloader:",
                "  elf: examples/vulnerable_ota/firmware.elf",
                "  entry: 0x10000000",
                "memory:",
                "  sram: { start: 0x20000000, end: 0x20020000 }",
                "  write_granularity: 4",
                "  slots:",
                "    exec: { base: 0x0000C000, size: 0x4000 }",
                "    staging: { base: 0x00010000, size: 0x4000 }",
                "images:",
                "  staging: examples/vulnerable_ota/firmware.bin",
                "fault_sweep:",
                "  evaluation_mode: execute",
                "  max_writes: auto",
                "  fault_types: [power_loss]",
                "  run_duration: 1.0",
                "  boot_cycles: 1",
                "success_criteria:",
                "  vtor_in_slot: exec",
                "expect:",
                "  control_outcome: success",
                "  should_find_issues: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return profile


def _make_calibration_result(tmp_path: Path, elapsed_s: float = 8.0) -> CalibrationResult:
    trace_file = tmp_path / "clean_trace.csv"
    rows = ["write_index,flash_offset,value,width"]
    for i in range(4):
        rows.append(f"{i},0x{0x1000 + i * 4:X},0x12345678,4")
    trace_file.write_text("\n".join(rows) + "\n", encoding="utf-8")
    return CalibrationResult(
        total_writes=4,
        total_erases=0,
        setup_writes=0,
        trace_file=str(trace_file),
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        elapsed_s=elapsed_s,
        emulated_s=1.0,
        stop_reason="success",
    )


def _patch_audit_env_for_mock_run(
    monkeypatch,
    tmp_path: Path,
    *,
    cal_elapsed_s: float = 8.0,
    run_sweep_side_effect=None,
    session_cls=None,
):
    cal = _make_calibration_result(tmp_path, elapsed_s=cal_elapsed_s)
    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda _arg: "renode-test")
    monkeypatch.setattr(audit_bootloader, "run_calibration", lambda **_kw: cal)
    if run_sweep_side_effect is not None:
        monkeypatch.setattr(audit_bootloader, "run_runtime_sweep", run_sweep_side_effect)
    if session_cls is not None:
        monkeypatch.setattr(audit_bootloader, "PersistentAuditSession", session_cls)
        monkeypatch.setattr(
            audit_bootloader,
            "_should_reuse_single_worker_audit_session",
            lambda *_a, **_kw: True,
        )
    return cal


def test_control_stall_is_reported_as_a_profile_budget_error(tmp_path, monkeypatch):
    from test_run_runtime_fault_sweep_script import _build_instruction_skip_runtime_env, _FakeClock
    from test_instruction_skip import InstructionSkipFollowupTest
    clock = _FakeClock()
    def runfor(state, duration, _watchdog, _label):
        state['insns'] += int(float(duration) * 100000000)
        clock.advance(float(duration))
    runtime, cpu, state = _build_instruction_skip_runtime_env(
        read_halfword=lambda _addr: 0xBF00, is_mapped=lambda _addr: True,
        runfor_handler=runfor, regs={15: 0x100}, clock=clock)
    runtime['progress_stall_timeout_s'] = 1.0
    status = runtime['run_until_done'](cpu, time_slice='0.02', stop_on_fault=False)
    producer, _state, _boots, _resets = InstructionSkipFollowupTest().runtime()
    outcome, slot, signals = runtime['evaluate_boot_outcome'](0, 0x100, fault_injected=False, p2_status=status)
    runtime['merge_stop_status_signals'](signals, 'phase1', status)
    row = producer['_build_fault_result'](-1, 'control', False, 0, 0, signals,
        boot_outcome=outcome, boot_slot=slot, p2_status=status)
    dispatched = []
    def transport(**kwargs):
        dispatched.append(kwargs.get('is_control'))
        assert kwargs.get('is_control')
        return row
    profile_path = _write_repro_profile(tmp_path)
    import yaml
    profile_data = yaml.safe_load(profile_path.read_text())
    profile_data['fault_sweep']['progress_stall_timeout_s'] = 1.0
    profile_path.write_text(yaml.safe_dump(profile_data))
    _patch_audit_env_for_mock_run(monkeypatch, tmp_path)
    monkeypatch.setattr(sweep_mod, 'run_single_point', transport)
    monkeypatch.setattr(audit_bootloader, '_should_reuse_single_worker_audit_session', lambda *_a, **_kw: False)
    output = tmp_path / 'report.json'
    monkeypatch.setattr(sys, 'argv', ['audit_bootloader.py', '--profile', str(profile_path),
        '--output', str(output), '--workers', '1'])
    assert audit_bootloader._main_single() == audit_bootloader.EXIT_INFRA_FAILURE
    report = json.loads(output.read_text())
    assert 'Profile budget error' in report['verdict']
    assert 'fault_sweep.progress_stall_timeout_s' in report['verdict']
    assert str(status['progress_stall']['longest_silent_s']) in report['verdict']
    assert dispatched == [True]


def test_control_point_budget_timeout_writes_error_report_without_traceback(
    tmp_path: Path, monkeypatch, capsys
):
    """Item 197 AT1: control timing out at 2s point budget writes report.json with verdict_status='error' and no traceback."""
    profile_path = _write_repro_profile(tmp_path)
    out_path = tmp_path / "report.json"

    dispatched: List[str] = []

    def fake_run_single_point(**kwargs):
        if kwargs.get("is_control"):
            dispatched.append("control")
            return {
                "fault_at": kwargs["fault_at"],
                "fault_requested": kwargs["fault_at"],
                "fault_type": "w",
                "fault_injected": False,
                "boot_outcome": "timeout",
                "boot_slot": None,
                "fault_class": "timeout",
                "point_budget_exceeded": True,
                "point_budget_s": 2.0,
                "signals": {
                    "phase1_stop_reason": "wall_timeout(2.0s;point_budget)",
                    "phase1_emulated_s": 0.25,
                    "point_budget_exceeded": True,
                },
            }
        dispatched.append("fault")
        raise AssertionError("fault cuts must not be dispatched when clean control fails")

    _patch_audit_env_for_mock_run(monkeypatch, tmp_path, cal_elapsed_s=8.0)
    monkeypatch.setattr(sweep_mod, "run_single_point", fake_run_single_point)
    monkeypatch.setattr(
        audit_bootloader,
        "_should_reuse_single_worker_audit_session",
        lambda *_a, **_kw: False,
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
            "--point-budget-s",
            "2",
            "--workers",
            "1",
        ],
    )

    rc = audit_bootloader._main_single()
    captured = capsys.readouterr()

    assert rc != 0
    assert rc == audit_bootloader.EXIT_INFRA_FAILURE
    assert "Traceback (most recent call last)" not in captured.err
    assert "Traceback (most recent call last)" not in captured.out
    assert dispatched == ["control"]

    assert out_path.is_file(), "report.json must be written on clean control timeout"
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["summary"]["verdict_status"] == "error"
    verdict = report["verdict"]
    assert verdict.startswith("ERROR")
    assert "control timed out" in verdict.lower()
    assert "2s" in verdict
    assert "point budget" in verdict.lower()

    ctrl_err = report["summary"]["runtime_sweep"]["control_error"]
    assert ctrl_err["is_timeout"] is True
    assert ctrl_err["budget_s"] == 2.0
    assert ctrl_err["budget_kind"] == "point_budget"
    assert ctrl_err["stop_reason"] == "wall_timeout(2.0s;point_budget)"
    assert len(report["runtime_sweep_results"]) == 1
    assert report["runtime_sweep_results"][0]["is_control"] is True


def test_control_budget_timeout_and_non_timeout_failure_write_error_report(
    tmp_path: Path, monkeypatch, capsys
):
    """Explicit --control-budget-s 2 timeout and non-timeout control failures both write report.json with verdict_status='error' and no traceback."""
    profile_path = _write_repro_profile(tmp_path)
    out_ctrl = tmp_path / "report_ctrl_budget.json"
    observed_ctrl_budgets: List[Any] = []

    def fake_single_ctrl_timeout(**kwargs):
        if kwargs.get("is_control"):
            observed_ctrl_budgets.append(kwargs.get("control_budget_s"))
            return {
                "fault_at": kwargs["fault_at"],
                "fault_requested": kwargs["fault_at"],
                "fault_type": "w",
                "fault_injected": False,
                "boot_outcome": "timeout",
                "boot_slot": None,
                "fault_class": "timeout",
                "point_budget_exceeded": True,
                "point_budget_s": 2.0,
                "signals": {
                    "phase1_stop_reason": "wall_timeout(2.0s;control_budget)",
                    "phase1_emulated_s": 0.25,
                    "point_budget_exceeded": True,
                },
            }
        raise AssertionError("fault dispatch must be aborted")

    _patch_audit_env_for_mock_run(monkeypatch, tmp_path, cal_elapsed_s=8.0)
    monkeypatch.setattr(sweep_mod, "run_single_point", fake_single_ctrl_timeout)
    monkeypatch.setattr(
        audit_bootloader,
        "_should_reuse_single_worker_audit_session",
        lambda *_a, **_kw: False,
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--output",
            str(out_ctrl),
            "--point-budget-s",
            "4",
            "--control-budget-s",
            "2",
            "--workers",
            "1",
        ],
    )

    rc = audit_bootloader._main_single()
    captured = capsys.readouterr()

    assert rc == audit_bootloader.EXIT_INFRA_FAILURE
    assert "Traceback (most recent call last)" not in captured.err
    assert observed_ctrl_budgets == [2.0]
    report = json.loads(out_ctrl.read_text(encoding="utf-8"))
    assert report["summary"]["verdict_status"] == "error"
    assert "control timed out" in report["verdict"].lower()
    assert "2s" in report["verdict"]
    assert "control budget" in report["verdict"].lower()

    # Non-timeout clean control failure also writes report.json with verdict_status='error' and no traceback.
    out_noboot = tmp_path / "report_noboot.json"

    def fake_single_ctrl_noboot(**kwargs):
        if kwargs.get("is_control"):
            return {
                "fault_at": kwargs["fault_at"],
                "fault_requested": kwargs["fault_at"],
                "fault_type": "w",
                "fault_injected": False,
                "boot_outcome": "no_boot",
                "boot_slot": None,
                "fault_class": "brick",
                "signals": {},
            }
        raise AssertionError("fault dispatch must be aborted")

    monkeypatch.setattr(sweep_mod, "run_single_point", fake_single_ctrl_noboot)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--output",
            str(out_noboot),
            "--workers",
            "1",
        ],
    )
    rc_nb = audit_bootloader._main_single()
    captured_nb = capsys.readouterr()
    assert rc_nb == audit_bootloader.EXIT_INFRA_FAILURE
    assert "Traceback (most recent call last)" not in captured_nb.err
    rep_nb = json.loads(out_noboot.read_text(encoding="utf-8"))
    assert rep_nb["summary"]["verdict_status"] == "error"
    assert "Clean control failed" in rep_nb["verdict"]


def test_point_budget_applies_to_cuts_only_while_control_uses_separate_budget(
    tmp_path: Path, monkeypatch
):
    """Item 197 AT2: with control bounded separately, --point-budget-s 4 lets an 8s control succeed and applies 4s to cuts only."""
    profile_path = _write_repro_profile(tmp_path)
    out_auto = tmp_path / "report_auto_control.json"
    cal = _make_calibration_result(tmp_path, elapsed_s=8.0)

    sent_payloads: List[Dict[str, Any]] = []

    class FakeControlSession(audit_session.PersistentAuditSession):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)

        def start(self) -> None:
            return None

        def close(self) -> None:
            return None

        def is_alive(self) -> bool:
            return True

        def run_calibration(self, **kwargs):
            return cal

        def _send_and_wait(self, payload, *, timeout_s, progress_file=None):
            sent_payloads.append(dict(payload))
            res_path = Path(payload["result_file"])
            cmd = payload["cmd"]
            overrides = payload.get("var_overrides") or {}
            if cmd == "control":
                # Simulate an 8s control boot: fails if bounded below 8s!
                pb = overrides.get("point_budget_s")
                if pb is not None and float(pb) < 8.0:
                    res = {
                        "fault_at": payload["fault_at"],
                        "fault_requested": payload["fault_at"],
                        "fault_type": "w",
                        "fault_injected": False,
                        "boot_outcome": "timeout",
                        "boot_slot": None,
                        "fault_class": "timeout",
                        "point_budget_exceeded": True,
                        "point_budget_s": float(pb),
                        "signals": {
                            "phase1_stop_reason": f"wall_timeout({float(pb):.1f}s;{overrides.get('point_budget_label', 'point_budget')})",
                            "phase1_emulated_s": 0.2,
                        },
                    }
                else:
                    res = {
                        "fault_at": payload["fault_at"],
                        "fault_requested": payload["fault_at"],
                        "fault_type": "w",
                        "fault_injected": False,
                        "boot_outcome": "success",
                        "boot_slot": "exec",
                        "fault_class": "recovered",
                        "signals": {},
                    }
                res_path.write_text(json.dumps(res), encoding="utf-8")
            elif cmd == "batch":
                rows = [
                    {
                        "fault_at": int(fp),
                        "fault_requested": int(fp),
                        "fault_type": str(ft),
                        "fault_injected": True,
                        "boot_outcome": "success",
                        "boot_slot": "exec",
                        "fault_class": "recovered",
                        "trace_replay": True,
                        "trace_replay_cross_check": {"matched": True, "checked": True},
                        "signals": {},
                    }
                    for fp, ft in zip(payload["fault_points"], payload["fault_types"])
                ]
                res_path.write_text(json.dumps(rows), encoding="utf-8")
            return {"ok": True}

    _patch_audit_env_for_mock_run(
        monkeypatch, tmp_path, cal_elapsed_s=8.0, session_cls=FakeControlSession
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--output",
            str(out_auto),
            "--point-budget-s",
            "4",
            "--workers",
            "1",
        ],
    )

    rc = audit_bootloader._main_single()
    assert rc == 0

    ctrl_payloads = [p for p in sent_payloads if p["cmd"] == "control"]
    batch_payloads = [p for p in sent_payloads if p["cmd"] == "batch"]
    assert len(ctrl_payloads) == 1
    assert len(batch_payloads) >= 1

    # Control got its own calibration-derived limit (8s * 3 + 10s = 34.0s), NOT 4s!
    ctrl_overrides = ctrl_payloads[0]["var_overrides"]
    assert float(ctrl_overrides["point_budget_s"]) == 34.0
    assert ctrl_overrides["point_budget_label"] == "control_budget"

    # Cuts got the 4s point budget ONLY.
    for bp in batch_payloads:
        assert bp["var_overrides"]["point_budget_s"] == "4.0"
        assert "point_budget_label" not in bp["var_overrides"]

    rep = json.loads(out_auto.read_text(encoding="utf-8"))
    assert rep["summary"]["verdict_status"] == "pass"

    # Also test explicit --control-budget-s 20 with --point-budget-s 4.
    sent_payloads.clear()
    out_explicit = tmp_path / "report_explicit_control.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--output",
            str(out_explicit),
            "--point-budget-s",
            "4",
            "--control-budget-s",
            "20",
            "--workers",
            "1",
        ],
    )
    rc2 = audit_bootloader._main_single()
    assert rc2 == 0
    ctrl2 = [p for p in sent_payloads if p["cmd"] == "control"][0]
    batch2 = [p for p in sent_payloads if p["cmd"] == "batch"][0]
    assert ctrl2["var_overrides"]["point_budget_s"] == "20.0"
    assert ctrl2["var_overrides"]["point_budget_label"] == "control_budget"
    assert batch2["var_overrides"]["point_budget_s"] == "4.0"


def test_run_single_point_decouples_control_from_point_budget(tmp_path: Path):
    """Non-session run_single_point(is_control=True) does not inherit OTA_RENODE_POINT_TIMEOUT_S."""
    import profile_loader

    profile = profile_loader.load_profile(_write_repro_profile(tmp_path))
    recorded: List[Dict[str, Any]] = []

    def fake_run(cmd, *, cwd, env, timeout_s):
        recorded.append({"cmd": list(cmd), "timeout_s": timeout_s})
        rf_results = Path(cmd[cmd.index("--results-dir") + 1])
        rf_results.mkdir(parents=True, exist_ok=True)
        res_var = next(
            cmd[i + 1]
            for i, tok in enumerate(cmd[:-1])
            if tok == "--variable" and cmd[i + 1].startswith("RESULT_FILE:")
        )
        res_file = Path(res_var.split(":", 1)[1])
        fa_var = next(
            cmd[i + 1]
            for i, tok in enumerate(cmd[:-1])
            if tok == "--variable" and cmd[i + 1].startswith("FAULT_AT:")
        )
        fa = int(fa_var.split(":", 1)[1])
        res_file.write_text(
            json.dumps(
                {
                    "fault_at": fa,
                    "fault_requested": fa,
                    "fault_type": "control" if fa < 0 else "w",
                    "fault_injected": fa >= 0,
                    "boot_outcome": "success",
                }
            ),
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    base_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("OTA_RENODE_POINT_TIMEOUT_S", "OTA_RENODE_CONTROL_TIMEOUT_S")
    }
    base_env["OTA_RENODE_POINT_TIMEOUT_S"] = "4"

    with (
        mock.patch.dict(os.environ, base_env, clear=True),
        mock.patch("renode_runner.run_renode_subprocess", side_effect=fake_run),
    ):
        # 1. Control without explicit control budget: must NOT get POINT_BUDGET_S:4.0
        #    and subprocess timeout must NOT be shrunk to 4s.
        renode_runner.run_single_point(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            fault_at=1000000,
            robot_vars=[],
            work_dir=tmp_path / "ctrl_unbounded",
            renode_remote_server_dir="",
            is_control=True,
        )
        # 2. Control with explicit control_budget_s=20: gets 20.0 + control_budget label.
        renode_runner.run_single_point(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            fault_at=1000000,
            robot_vars=[],
            work_dir=tmp_path / "ctrl_bounded",
            renode_remote_server_dir="",
            is_control=True,
            control_budget_s=20.0,
        )
        # 3. Ordinary fault point still gets POINT_BUDGET_S:4.0.
        renode_runner.run_single_point(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            fault_at=1,
            robot_vars=[],
            work_dir=tmp_path / "fault_cut",
            renode_remote_server_dir="",
            is_control=False,
        )

    assert not any(tok.startswith("POINT_BUDGET_S:") for tok in recorded[0]["cmd"])
    assert recorded[0]["timeout_s"] >= 600.0
    assert "POINT_BUDGET_S:20.0" in recorded[1]["cmd"]
    assert "POINT_BUDGET_LABEL:control_budget" in recorded[1]["cmd"]
    assert "POINT_BUDGET_S:4.0" in recorded[2]["cmd"]
    assert not any(tok.startswith("POINT_BUDGET_LABEL:") for tok in recorded[2]["cmd"])


def test_control_budget_cli_env_and_runtime_label(monkeypatch, capsys):
    """Validate --control-budget-s CLI parsing, env validation, and IronPython timeout reason formatting."""
    for bad in ("nan", "inf", "-inf", "0", "-5"):
        monkeypatch.setattr(
            sys,
            "argv",
            ["audit_bootloader.py", "dummy.yaml", f"--control-budget-s={bad}"],
        )
        with pytest.raises(SystemExit) as exc_info:
            audit_bootloader.parse_args()
        assert exc_info.value.code == 2
        assert "--control-budget-s" in capsys.readouterr().err

        with pytest.raises(SystemExit) as cli_exc:
            tardigrade_cli.main(
                [
                    "audit",
                    "--profile",
                    "dummy.yaml",
                    "--output",
                    "out.json",
                    f"--control-budget-s={bad}",
                ]
            )
        assert cli_exc.value.code == 2
        assert "--control-budget-s" in capsys.readouterr().err

    # Valid --control-budget-s forwards cleanly through tardigrade CLI.
    forwarded: Dict[str, Any] = {}

    def fake_run_audit(profile, output, renode_test, timeout, extra, repo_root=None):
        forwarded["extra"] = list(extra)
        return 0

    monkeypatch.setattr(tardigrade_cli, "run_audit", fake_run_audit)
    assert (
        tardigrade_cli.main(
            [
                "audit",
                "--profile",
                "dummy.yaml",
                "--output",
                "out.json",
                "--point-budget-s",
                "4",
                "--control-budget-s",
                "25",
            ]
        )
        == 0
    )
    assert "--point-budget-s" in forwarded["extra"]
    assert "--control-budget-s" in forwarded["extra"]
    assert "25.0" in forwarded["extra"]

    # Env parser rejects non-finite/non-numeric and returns None when unset or <= 0.
    assert renode_runner.configured_renode_control_budget({}) is None
    assert (
        renode_runner.configured_renode_control_budget(
            {"OTA_RENODE_CONTROL_TIMEOUT_S": "0"}
        )
        is None
    )
    assert (
        renode_runner.configured_renode_control_budget(
            {"OTA_RENODE_CONTROL_TIMEOUT_S": "18.5"}
        )
        == 18.5
    )
    for bad in ("nan", "inf", "abc"):
        with pytest.raises(RuntimeError, match="OTA_RENODE_CONTROL_TIMEOUT_S"):
            renode_runner.configured_renode_control_budget(
                {"OTA_RENODE_CONTROL_TIMEOUT_S": bad}
            )

    # Runtime helper formats both point_budget and control_budget labels cleanly.
    runtime_path = SCRIPTS_DIR / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"), filename=str(runtime_path))
    wanted = {
        "_start_point_budget",
        "_clear_point_budget",
        "_point_budget_elapsed_s",
        "_point_budget_timeout_reason",
    }
    ns: Dict[str, Any] = {
        "_time": time,
        "point_budget_s": 2.0,
        "point_budget_label": "point_budget",
        "_active_point_start_t": None,
        "_active_point_deadline": None,
        "_active_point_budget_exceeded": False,
    }
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            exec(
                compile(ast.Module(body=[node], type_ignores=[]), str(runtime_path), "exec"),
                ns,
            )
    ns["_start_point_budget"](2.0)
    assert ns["_point_budget_timeout_reason"]().endswith(";point_budget)")
    ns["point_budget_label"] = "control_budget"
    assert ns["_point_budget_timeout_reason"]().endswith(";control_budget)")
    ns["_clear_point_budget"]()
