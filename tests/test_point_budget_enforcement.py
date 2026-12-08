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


def _write_minimal_profile(tmp_path: Path, name: str = "budget_test") -> Path:
    profile_path = tmp_path / f"{name}.yaml"
    profile_path.write_text(
        textwrap.dedent(
            f"""
            schema_version: 1
            name: {name}
            description: per-point budget enforcement test
            platform: platforms/cortex_m4_flash_fast.repl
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
            session.run_batch(
                fault_points=[0, 1],
                fault_types=["w", "w"],
                robot_vars=[],
            )
    finally:
        session.close()

    assert sent_payloads[0]["var_overrides"]["point_budget_s"] == "7.5"
    assert sent_payloads[1]["var_overrides"]["point_budget_s"] == "7.5"


def test_per_point_budget_aborts_stalled_point_without_harming_following_points() -> None:
    """Simulated 3-point batch: point 0 stalls inside RunFor, points 1 & 2 finish fast."""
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
            # Point 0 stalls for up to 5s unless the per-point watchdog pauses it.
            release.wait(5.0)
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
            "point_budget_s": 0.3,
        },
    )

    statuses = []
    durations = []
    for pid in (0, 1, 2):
        active_point["id"] = pid
        release.clear()
        cpu.IsHalted = False
        sticky_vtor.update({"captured": False, "value": 0, "slot": None})
        vtor_state["val"] = 0
        t0 = time.monotonic()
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
        durations.append(time.monotonic() - t0)
        statuses.append(st)

    # Point 0 aborted by per-point budget around ~0.3s (far below 5s stall)
    assert durations[0] < 1.5
    assert statuses[0].get("point_budget_exceeded") is True
    assert statuses[0].get("infrastructure_error") is not True
    assert str(statuses[0]["reason"]).startswith("wall_timeout(")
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
    assert durations[1] < 0.5
    assert durations[2] < 0.5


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

    def fake_boot_followup_cycle(cycle_index, fault_injected, label, effective_criteria=None, wall_timeout=None):
        cycles_started.append(cycle_index)
        time.sleep(0.25)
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

