from __future__ import annotations

import ast
import json
import os
import sys
import textwrap
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNTIME = SCRIPTS / "run_runtime_fault_sweep.py"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_session  # noqa: E402
import fault_classification  # noqa: E402
import profile_loader  # noqa: E402
import renode_runner  # noqa: E402
from recovery_state import completed_writes_before_cut  # noqa: E402


def _write_minimal_profile(tmp_path: Path, name: str = "budget_test") -> Path:
    profile_path = tmp_path / f"{name}.yaml"
    profile_path.write_text(
        textwrap.dedent(
            f"""
            schema_version: 1
            name: {name}
            description: per-point budget enforcement test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: {{ start: 0x20000000, end: 0x20020000 }}
              write_granularity: 4
              slots:
                exec: {{ base: 0x10000000, size: 0x1000 }}
                staging: {{ base: 0x10001000, size: 0x1000 }}
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            expect:
              should_find_issues: false
            """
        ).strip()
        + "\n",
        encoding="utf-8",
    )
    return profile_path


def _extract_runtime_ns(names: set[str], extra: dict | None = None) -> dict:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    assert {n.name for n in nodes} == names
    ns = {
        "_time": time,
        "as_int": int,
        "fmt_u32": lambda v: f"0x{int(v) & 0xFFFFFFFF:08X}",
        "log": lambda _msg: None,
        "point_budget_s": None,
        "_active_point_start_t": None,
        "_active_point_deadline": None,
        "_active_point_budget_exceeded": False,
    }
    if extra:
        ns.update(extra)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(RUNTIME), "exec"), ns)
    return ns


def test_run_batch_and_run_single_point_forward_point_budget_variable(tmp_path: Path) -> None:
    profile = profile_loader.load_profile(_write_minimal_profile(tmp_path))
    recorded_cmds: list[list[str]] = []

    def fake_run(cmd, *, cwd, env, timeout_s):
        recorded_cmds.append(list(cmd))
        rf_results = Path(cmd[cmd.index("--results-dir") + 1])
        rf_results.mkdir(parents=True, exist_ok=True)
        res_var = next(
            cmd[i + 1]
            for i, tok in enumerate(cmd[:-1])
            if tok == "--variable" and cmd[i + 1].startswith("RESULT_FILE:")
        )
        res_file = Path(res_var.split(":", 1)[1])
        if any(tok == "FAULT_POINTS_CSV:0,1,2" for tok in cmd):
            res_file.write_text(
                json.dumps([
                    {"fault_at": fp, "fault_requested": fp, "fault_type": "w", "fault_injected": True, "boot_outcome": "success"}
                    for fp in (0, 1, 2)
                ]),
                encoding="utf-8",
            )
        else:
            res_file.write_text(
                json.dumps({"fault_at": 1, "fault_requested": 1, "fault_type": "w", "fault_injected": True, "boot_outcome": "success"}),
                encoding="utf-8",
            )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with (
        mock.patch.dict(os.environ, {"OTA_RENODE_POINT_TIMEOUT_S": "5"}, clear=False),
        mock.patch("renode_runner.run_renode_subprocess", side_effect=fake_run),
    ):
        renode_runner.run_batch(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            fault_points=[0, 1, 2],
            robot_vars=[],
            work_dir=tmp_path / "batch_with_budget",
            renode_remote_server_dir="",
        )
        renode_runner.run_single_point(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            fault_at=1,
            robot_vars=[],
            work_dir=tmp_path / "single_with_budget",
            renode_remote_server_dir="",
        )
        renode_runner.run_single_point(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            fault_at=0,
            robot_vars=[],
            work_dir=tmp_path / "cal_with_budget",
            renode_remote_server_dir="",
            calibration=True,
        )

    assert "POINT_BUDGET_S:5.0" in recorded_cmds[0]
    assert "POINT_BUDGET_S:5.0" in recorded_cmds[1]
    assert not any(tok.startswith("POINT_BUDGET_S:") for tok in recorded_cmds[2])

    recorded_cmds.clear()
    env_without = {k: v for k, v in os.environ.items() if k != "OTA_RENODE_POINT_TIMEOUT_S"}
    with (
        mock.patch.dict(os.environ, env_without, clear=True),
        mock.patch("renode_runner.run_renode_subprocess", side_effect=fake_run),
    ):
        renode_runner.run_batch(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            fault_points=[0, 1, 2],
            robot_vars=[],
            work_dir=tmp_path / "batch_no_budget",
            renode_remote_server_dir="",
        )
    assert not any(tok.startswith("POINT_BUDGET_S:") for tok in recorded_cmds[0])


def test_audit_session_forwards_point_budget_override(tmp_path: Path) -> None:
    profile = profile_loader.load_profile(_write_minimal_profile(tmp_path))
    sent_payloads: list[dict] = []

    with mock.patch.dict(os.environ, {"OTA_RENODE_POINT_TIMEOUT_S": "7.5"}, clear=False):
        session = audit_session.PersistentAuditSession(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            robot_vars=[],
            work_dir=tmp_path / "work",
            renode_remote_server_dir="",
        )
    try:
        def fake_send(payload, *, timeout_s, progress_file=None):
            sent_payloads.append(dict(payload))
            res_path = Path(payload["result_file"])
            if payload["cmd"] == "control":
                res_path.write_text(json.dumps({"boot_outcome": "success"}), encoding="utf-8")
            else:
                res_path.write_text(json.dumps([]), encoding="utf-8")
            return {"ok": True}

        with mock.patch.object(session, "_send_and_wait", side_effect=fake_send):
            session.run_control()
            session.run_control(control_budget_s=25.0)
            session.run_batch(
                fault_points=[0, 1],
                fault_types=["w", "w"],
                robot_vars=[],
            )
    finally:
        session.close()

    # Clean control is decoupled from OTA_RENODE_POINT_TIMEOUT_S unless bounded separately.
    assert "var_overrides" not in sent_payloads[0]
    assert sent_payloads[1]["var_overrides"]["point_budget_s"] == "25.0"
    assert sent_payloads[1]["var_overrides"]["point_budget_label"] == "control_budget"
    assert sent_payloads[2]["var_overrides"]["point_budget_s"] == "7.5"


def test_per_point_budget_aborts_stalled_point_without_harming_following_points() -> None:
    """Simulated 3-point batch: point 0 stalls inside RunFor, points 1 & 2 finish fast."""
    from tests.test_runfor_abort_detection import WatchdogClock

    wanted = {
        "_start_point_budget",
        "_clear_point_budget",
        "_point_budget_remaining_s",
        "_point_budget_elapsed_s",
        "_point_budget_is_exceeded",
        "_point_budget_timeout_reason",
        "_runfor_fetch_preflight",
        "_run_for_with_watchdog",
        "run_until_done",
        "recovery_failure_outcome",
        "classify_fault_result",
    }

    class _Periph:
        def GetType(self):
            return SimpleNamespace(
                FullName="Antmicro.Renode.Peripherals.Memory.MappedMemory",
                GetInterfaces=lambda: [],
            )

    class _CPU:
        def __init__(self) -> None:
            self.IsHalted = False
            self.ExecutedInstructions = 0
            self.XProgramStatusRegister = 0
            self.pc = 0x10000101

        def GetRegisterUnsafe(self, reg: int) -> int:
            return self.pc

    active_point = {"id": 0}
    release = threading.Event()
    machine = SimpleNamespace()

    def pause() -> None:
        release.set()

    machine.Pause = pause

    def parse(command: str) -> None:
        assert command.startswith('emulation RunFor "')
        if active_point["id"] == 0:
            clock.block_until(release, 0.25, 0.5, 300.0)
        else:
            # Points 1 and 2 finish promptly and advance instructions/VTOR.
            cpu.ExecutedInstructions += 100
            vtor_state["val"] = 0x10000000
            sticky_vtor["captured"] = True
            sticky_vtor["value"] = 0x10000000
            sticky_vtor["slot"] = "exec"

    vtor_state = {"val": 0}
    sticky_vtor = {"captured": False, "value": 0, "slot": None}
    sticky_pc = {"captured": False, "value": 0, "slot": None}
    cpu = _CPU()

    bus = SimpleNamespace(
        WhatPeripheralIsAt=lambda _addr: _Periph(),
        ReadDoubleWord=lambda addr: vtor_state["val"] if addr == 0xE000ED08 else 0,
    )

    ns = _extract_runtime_ns(
        wanted,
        extra={
            "monitor": SimpleNamespace(Parse=parse, Machine=machine),
            "bus": bus,
            "run_duration": "1.0",
            "max_step_limit": 1000000,
            "runfor_watchdog_timeout_s": 300.0,
            "calibration_mode": False,
            "expect_control_outcome": "success",
            "no_boot_zero_write_slices": 10,
            "no_boot_min_emulated_s": 0.1,
            "progress_stall_timeout_s": 20.0,
            "slot_ranges": {"exec": (0x10000000, 0x10001000)},
            "success_vtor_slot": "exec",
            "success_pc_slot": "",
            "success_vector_offset": 0,
            "success_marker_addr": 0,
            "success_marker_value": 0,
            "sticky_vtor": sticky_vtor,
            "sticky_pc": sticky_pc,
            "_recovery_zero_vector_guard": False,
            "parse_duration_seconds": lambda s: float(s),
            "get_total_writes": lambda: 0,
            "get_total_erases": lambda: 0,
            "was_fault_injected": lambda: False,
            "capture_console_state": lambda include_recent=False: {
                "attached_names": [],
                "attached_count": 0,
                "last_line": None,
                "last_lines": [],
                "recent_logs": [],
            },
            "capture_sticky_pc": lambda _pc: False,
            "check_console_fatal": lambda: None,
            "_calibration_success_stop_observation": lambda *_a, **_kw: None,
            "backend": {"kind": "fast", "data": None},
            "_stuck_pc_poll_interval_s": 0.01,
            "point_budget_s": 0.5,
        },
    )

    statuses = []
    for pid in (0, 1, 2):
        clock = ns["_time"] = WatchdogClock()
        active_point["id"] = pid
        release.clear()
        cpu.IsHalted = False
        sticky_vtor.update({"captured": False, "value": 0, "slot": None})
        vtor_state["val"] = 0
        ns["_start_point_budget"]()
        try:
            st = ns["run_until_done"](
                cpu,
                time_slice="0.5",
                max_iters=10,
                wall_timeout=30.0,
                label=f"fp{pid}_p2",
                expect_writes=False,
                stop_on_fault=False,
                zero_writes_is_brick=False,
            )
        finally:
            ns["_clear_point_budget"]()
        assert release.is_set() == (pid == 0)
        statuses.append(st)

    # Point 0's stall was ended by the per-point budget pausing the machine.
    assert statuses[0]["elapsed_s"] == 0.5
    assert statuses[0].get("point_budget_exceeded") is True
    assert statuses[0].get("infrastructure_error") is not True
    assert statuses[0]["reason"] == "wall_timeout(0.5s;point_budget)"
    outcome0 = ns["recovery_failure_outcome"](
        {"stop_reason": statuses[0]["reason"]}, execution_observed=False
    )
    assert outcome0 == "timeout"
    assert ns["classify_fault_result"](outcome0, None, {}) == "incomplete"
    assert fault_classification.result_is_timeout({
        "boot_outcome": outcome0,
        "timeout": True,
        "point_budget_exceeded": True,
        "signals": {"phase2_stop_reason": statuses[0]["reason"]},
    }) is True

    # Points 1 and 2 ran cleanly inside the same batch and captured VTOR
    assert statuses[1]["reason"] == "vtor_captured"
    assert statuses[1].get("point_budget_exceeded") is not True
    assert statuses[2]["reason"] == "vtor_captured"
    assert statuses[2].get("point_budget_exceeded") is not True


def test_point_budget_skips_remaining_followup_cycles_when_budget_exhausted() -> None:
    wanted = {
        "_start_point_budget",
        "_clear_point_budget",
        "_point_budget_remaining_s",
        "_point_budget_elapsed_s",
        "_point_budget_is_exceeded",
        "_point_budget_timeout_reason",
        "_continue_followup_boot_cycles",
    }
    cycles_started: list[int] = []
    # The runtime's clock. A follow-up cycle moves it past the point budget.
    clock = SimpleNamespace(now=1000.0)

    def fake_boot_followup_cycle(cycle_index, fault_injected, label, effective_criteria=None, wall_timeout=None):
        cycles_started.append(cycle_index)
        clock.now += 0.25
        return {
            "cycle": cycle_index,
            "boot_outcome": "timeout",
            "boot_slot": None,
            "stop_reason": "wall_timeout(0.3s;point_budget)",
            "point_budget_exceeded": True,
            "writes": 0,
            "erases": 0,
        }

    ns = _extract_runtime_ns(
        wanted,
        extra={
            "_time": SimpleNamespace(time=lambda: clock.now),
            "boot_cycles": 4,
            "phase2_wall_timeout_s": 30.0,
            "backend": {"kind": "fast", "data": SimpleNamespace(FlashSize=4096, Flash=SimpleNamespace(ReadBytes=lambda _o, _n: b"\xff" * 4096))},
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": SimpleNamespace()}),
            "run_boot_cycle_hook": lambda *_a, **_kw: None,
            "restore_flash_and_boot": lambda *_a, **_kw: None,
            "_hash_bypass_active": False,
            "_mram_uncorrectable_target": lambda: None,
            "_boot_followup_cycle": fake_boot_followup_cycle,
            "analyze_boot_cycles": lambda recs: {"status": "timeout" if any(r.get("boot_outcome") == "timeout" for r in recs) else "ok"},
            "point_budget_s": 0.2,
        },
    )

    ns["_start_point_budget"]()
    try:
        records, analysis, _ms = ns["_continue_followup_boot_cycles"](
            [{"cycle": 0, "boot_outcome": "success", "writes": 0, "erases": 0}],
            start_cycle_index=1,
            fault_injected=True,
            label="fp0_fu",
        )
    finally:
        ns["_clear_point_budget"]()

    assert cycles_started == [1]
    assert len(records) == 2
    assert records[1]["boot_outcome"] == "timeout"
    assert records[1]["point_budget_exceeded"] is True
    assert analysis["status"] == "timeout"


def test_point_budget_cli_env_and_runtime_reject_non_finite_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Item 190 AT1 & AT2: reject nan/inf for --point-budget-s and related settings; finite 15 still works."""
    import audit_bootloader
    from tardigrade import cli as tardigrade_cli

    profile_path = _write_minimal_profile(tmp_path)
    out_path = tmp_path / "out.json"

    # AT1: audit_bootloader.py rejects nan, inf, and -inf with a usage error naming --point-budget-s.
    for bad in ("nan", "inf", "+inf", "-inf"):
        with pytest.raises(SystemExit) as exc_info:
            audit_bootloader.parse_args(
                [
                    "--profile",
                    str(profile_path),
                    "--output",
                    str(out_path),
                    f"--point-budget-s={bad}",
                ]
            )
        assert exc_info.value.code == 2
        captured = capsys.readouterr()
        assert "--point-budget-s" in captured.err

    # Also verify tardigrade CLI rejects nan/inf naming --point-budget-s.
    for bad in ("nan", "inf", "-inf"):
        with pytest.raises(SystemExit) as exc_info:
            tardigrade_cli.main(
                [
                    "audit",
                    "--profile",
                    str(profile_path),
                    "--output",
                    str(out_path),
                    f"--point-budget-s={bad}",
                ]
            )
        assert exc_info.value.code == 2
        captured = capsys.readouterr()
        assert "--point-budget-s" in captured.err

    # Also verify sibling CLI deadline flags reject nan/inf.
    for flag in ("--sweep-deadline-s", "--sweep-deadline-reserve-s"):
        for bad in ("nan", "inf"):
            with pytest.raises(SystemExit) as exc_info:
                audit_bootloader.parse_args(
                    [
                        "--profile",
                        str(profile_path),
                        "--output",
                        str(out_path),
                        f"{flag}={bad}",
                    ]
                )
            assert exc_info.value.code == 2
            captured = capsys.readouterr()
            assert flag in captured.err

    # Env vars feeding the same setting reject nan/inf/-inf.
    for bad in ("nan", "inf", "-inf"):
        with pytest.raises(RuntimeError, match="OTA_RENODE_POINT_TIMEOUT_S"):
            renode_runner.parse_renode_point_timeout(
                {"OTA_RENODE_POINT_TIMEOUT_S": bad}
            )
        with pytest.raises(RuntimeError, match="OTA_SWEEP_DEADLINE_S"):
            renode_runner.parse_sweep_deadline_seconds({"OTA_SWEEP_DEADLINE_S": bad})
        with pytest.raises(RuntimeError, match="OTA_SWEEP_DEADLINE_RESERVE_S"):
            renode_runner.parse_sweep_deadline_reserve_seconds(
                {"OTA_SWEEP_DEADLINE_RESERVE_S": bad}
            )

    # Runtime parser rejects nan/inf.
    ns = _extract_runtime_ns({"_parse_point_budget_var", "_start_point_budget"})
    for bad in ("nan", "inf", "-inf"):
        with pytest.raises(Exception, match="point_budget_s"):
            ns["_parse_point_budget_var"](bad)
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(Exception, match="point_budget_s"):
            ns["_start_point_budget"](bad_float)

    # Profile stall timeout also rejects non-finite YAML floats.
    bad_profile = tmp_path / "nan_stall.yaml"
    bad_profile.write_text(
        profile_path.read_text(encoding="utf-8")
        + "fault_sweep:\n  progress_stall_timeout_s: .nan\n",
        encoding="utf-8",
    )
    with pytest.raises(profile_loader.ProfileError, match="progress_stall_timeout_s"):
        profile_loader.load_profile(bad_profile, repo_root=ROOT)

    # AT2: --point-budget-s 15 behaves as before.
    parsed = audit_bootloader.parse_args(
        [
            "--profile",
            str(profile_path),
            "--output",
            str(out_path),
            "--point-budget-s",
            "15",
        ]
    )
    assert parsed.point_budget_s == 15.0
    assert (
        renode_runner.configured_renode_point_budget(
            {"OTA_RENODE_POINT_TIMEOUT_S": "15"}
        )
        == 15.0
    )
    assert ns["_parse_point_budget_var"]("15") == 15.0


def test_recovery_skipped_for_point_budget_reports_skip_reason_and_distinct_category(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Item 194 AT1 & AT2: recovery skipped due to point budget reports recovery_skipped_reason and distinct failure_category; started recovery timeout still reports initial_timeout."""
    from result_checks import _finalize_result_status

    clock = [500.0]

    class _FakeTime:
        @staticmethod
        def time() -> float:
            return clock[0]

    flash_bytes = bytearray(b"\xFF" * 16)
    recovery_started = []

    class _FakeSystemByte:
        pass

    class _FakeArray:
        @staticmethod
        def CreateInstance(_ty, n):
            return bytearray(n)

    fake_system = SimpleNamespace(Byte=_FakeSystemByte, Array=_FakeArray)
    monkeypatch.setitem(sys.modules, "System", fake_system)

    def _replay_write(offset, data):
        flash_bytes[offset : offset + len(data)] = bytes(data)

    def _replay_read(offset, size):
        return bytes(flash_bytes[offset : offset + size])

    def _fake_restore_and_boot(_saved_flash):
        recovery_started.append("restore")

    scenario = {
        "cc_status": None,
        "cc_advance_s": 0.0,
        "replay_advance_s": 0.0,
        "p2_status": {"reason": "vtor_captured", "iters": 2},
    }

    def _fake_reload():
        if scenario["replay_advance_s"]:
            clock[0] += scenario["replay_advance_s"]

    def _fake_cross_check(*_a, **_kw):
        if scenario["cc_advance_s"]:
            clock[0] += scenario["cc_advance_s"]
        return scenario["cc_status"]

    def _fake_run_until_done(*_a, **_kw):
        recovery_started.append("run_until_done")
        return dict(scenario["p2_status"])

    def _fake_evaluate_boot_outcome(
        _vtor, _pc, fault_injected=False, effective_criteria=None, p2_status=None
    ):
        signals = {}
        if isinstance(p2_status, dict) and p2_status.get("point_budget_exceeded"):
            signals["point_budget_exceeded"] = True
            return "timeout", None, signals
        return "success", "exec", signals

    def _fake_build_fault_result(
        fault_at,
        fault_type,
        fault_injected,
        fault_address,
        actual_writes,
        signals,
        boot_outcome="unknown",
        boot_slot=None,
        eff_criteria=None,
        p2_status=None,
        extra_fields=None,
        **_kw,
    ):
        row = {
            "fault_at": int(fault_at),
            "fault_requested": int(fault_at),
            "fault_type": str(fault_type),
            "fault_injected": bool(fault_injected),
            "fault_address": "0x{:08X}".format(int(fault_address)),
            "actual_writes": int(actual_writes),
            "boot_outcome": boot_outcome,
            "boot_slot": boot_slot,
            "fault_class": "incomplete" if boot_outcome == "timeout" else "recovered",
            "signals": dict(signals),
        }
        if extra_fields:
            row.update(extra_fields)
        rec_skip = (
            p2_status.get("recovery_skipped_reason")
            if isinstance(p2_status, dict)
            else None
        )
        if not rec_skip and isinstance(extra_fields, dict):
            rec_skip = extra_fields.get("recovery_skipped_reason")
        if rec_skip:
            row["recovery_skipped_reason"] = str(rec_skip)
            row["signals"]["recovery_skipped_reason"] = str(rec_skip)
        if (isinstance(p2_status, dict) and p2_status.get("point_budget_exceeded")) or ns[
            "_point_budget_is_exceeded"
        ]():
            row["timeout"] = True
            row["point_budget_exceeded"] = True
            row["signals"]["point_budget_exceeded"] = True
            row["point_budget_s"] = float(ns["point_budget_s"])
            row["point_elapsed_s"] = round(ns["_point_budget_elapsed_s"](), 3)
            row["boot_outcome"] = "timeout"
            row["fault_class"] = "incomplete"
        return row

    fake_cpu = SimpleNamespace(IsHalted=False, GetRegisterUnsafe=lambda _r: 0x08000000)
    fake_bus = SimpleNamespace(ReadDoubleWord=lambda _a: 0x08000000)
    fake_monitor = SimpleNamespace(Machine={"sysbus.cpu": fake_cpu})

    ns = _extract_runtime_ns(
        {
            "_start_point_budget",
            "_clear_point_budget",
            "_point_budget_remaining_s",
            "_point_budget_elapsed_s",
            "_point_budget_is_exceeded",
            "_point_budget_timeout_reason",
            "_trace_replay_recovery_decision",
            "_evaluate_trace_replay_recovery",
            "run_trace_replay_fault",
        },
        extra={
            "_time": _FakeTime(),
            "point_budget_s": 1.0,
            "System": fake_system,
            "monitor": fake_monitor,
            "bus": fake_bus,
            "backend": {
                "kind": "fast",
                "data": SimpleNamespace(
                    FlashSize=16,
                    Flash=SimpleNamespace(ReadBytes=_replay_read, WriteBytes=_replay_write),
                ),
            },
            "trace_data_loaded": [(1, 0, 0x11223344, 4)],
            "erase_trace_loaded": [],
            "erase_trace_file_path": "",
            "trace_file_path": "",
            "program_trace_file_path": "",
            "tracking_start_address_config": 0,
            "_hash_bypass_active": False,
            "torn_word_explicit": False,
            "torn_word": "fixed",
            "mram_torn_word": "half",
            "phase2_wall_timeout_s": 30.0,
            "phase2_time_slice": "0.05",
            "_last_recovery_setup_detail": None,
            "_TRACE_REPLAY_SUPPORTED_FAULT_TYPES": frozenset(("w",)),
            "_TRACE_REPLAY_WRITE_FAULT_TYPES": frozenset(("b", "s", "r", "d", "l")),
            "_base_fault_type_code": lambda v: str(v).split(":", 1)[0],
            "writeback_active": lambda: False,
            "run_trace_replay_fault_native": lambda *_a, **_kw: None,
            "_validated_writeback_trace": lambda t: list(t),
            "completed_writes_before_cut": completed_writes_before_cut,
            "reload_images_cached": _fake_reload,
            "_clear_mram_uncorrectable_words": lambda: None,
            "capture_metadata_delta_snapshot": lambda: None,
            "_replay_storage_geometry": lambda: (0x08000000, 16, 16, 0xFF),
            "_replay_storage_write_bytes": _replay_write,
            "_replay_storage_read_bytes": _replay_read,
            "to_py_bytes": bytes,
            "_mram_uncorrectable_target": lambda: None,
            "_snapshot_mram_fault_uncorrectable_offsets": lambda: [],
            "fmt_u32": lambda v: "0x{:08X}".format(int(v)),
            "as_int": int,
            "log": lambda _m: None,
            "_run_replay_cross_check_live_cut": _fake_cross_check,
            "restore_flash_and_boot": _fake_restore_and_boot,
            "collect_semantic_state": lambda *_a, **_kw: None,
            "reset_nvmc_for_recovery": lambda: None,
            "get_effective_criteria": lambda _ft: {},
            "arm_vtor_watchpoint": lambda: None,
            "disarm_vtor_watchpoint": lambda: None,
            "run_until_done": _fake_run_until_done,
            "get_total_writes": lambda: 0,
            "evaluate_boot_outcome": _fake_evaluate_boot_outcome,
            "_attach_uncorrectable_read_signals": lambda *_a, **_kw: None,
            "merge_stop_status_signals": lambda signals, prefix, st: signals.update(
                {f"{prefix}_stop_reason": st.get("reason")}
            ),
            "_build_fault_result": _fake_build_fault_result,
        },
    )

    # AT1a: Budget expires right after a matched live cross-check -> recovery skipped, distinct failure_category.
    recovery_started.clear()
    scenario.update(
        {
            "replay_advance_s": 0.1,
            "cc_advance_s": 1.1,
            "cc_status": {
                "checked": True,
                "matched": True,
                "cut": {"kind": "write", "index": 0, "fault_type": "w"},
                "replay_mode": "python",
            },
        }
    )
    ns["_start_point_budget"](1.0)
    try:
        row_after_cc = ns["run_trace_replay_fault"](0, "w")
    finally:
        ns["_clear_point_budget"]()
    assert recovery_started == []
    assert row_after_cc["trace_replay_cross_check"]["matched"] is True
    assert row_after_cc["point_budget_exceeded"] is True
    assert row_after_cc["recovery_skipped_reason"] == "point_budget_exceeded"
    assert row_after_cc["signals"]["recovery_skipped_reason"] == "point_budget_exceeded"
    _finalize_result_status(row_after_cc)
    assert row_after_cc["recovery_skipped_reason"] == "point_budget_exceeded"
    assert row_after_cc["failure_category"] == "recovery_skipped_point_budget"
    assert row_after_cc["failure_category"] != "initial_timeout"

    # AT1b: Budget expires before recovery even with no cross-check -> same recovery_skipped_reason & failure_category.
    recovery_started.clear()
    scenario.update({"replay_advance_s": 1.2, "cc_advance_s": 0.0, "cc_status": None})
    ns["_start_point_budget"](1.0)
    try:
        row_no_cc = ns["run_trace_replay_fault"](0, "w")
    finally:
        ns["_clear_point_budget"]()
    assert recovery_started == []
    assert "trace_replay_cross_check" not in row_no_cc
    assert row_no_cc["recovery_skipped_reason"] == "point_budget_exceeded"
    _finalize_result_status(row_no_cc)
    assert row_no_cc["failure_category"] == "recovery_skipped_point_budget"
    assert row_no_cc["failure_category"] != "initial_timeout"

    # AT2: Recovery boot starts within budget and then times out -> no recovery_skipped_reason, reports initial_timeout.
    recovery_started.clear()
    scenario.update(
        {
            "replay_advance_s": 0.05,
            "cc_advance_s": 0.05,
            "cc_status": {
                "checked": True,
                "matched": True,
                "cut": {"kind": "write", "index": 0, "fault_type": "w"},
                "replay_mode": "python",
            },
            "p2_status": {
                "reason": "wall_timeout(1.1s;point_budget)",
                "point_budget_exceeded": True,
                "iters": 4,
            },
        }
    )
    ns["_start_point_budget"](1.0)
    try:
        row_started_timeout = ns["run_trace_replay_fault"](0, "w")
    finally:
        ns["_clear_point_budget"]()
    assert recovery_started == ["restore", "run_until_done"]
    assert row_started_timeout.get("recovery_skipped_reason") is None
    assert "recovery_skipped_reason" not in row_started_timeout.get("signals", {})
    assert row_started_timeout["point_budget_exceeded"] is True
    _finalize_result_status(row_started_timeout)
    assert row_started_timeout["failure_category"] == "initial_timeout"


