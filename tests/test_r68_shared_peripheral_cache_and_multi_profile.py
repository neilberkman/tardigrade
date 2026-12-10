# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 68 item 372: shared peripheral cache and multi-profile sessions."""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import audit_bootloader  # noqa: E402
import audit_session  # noqa: E402
import profile_loader  # noqa: E402
import renode_runner  # noqa: E402
from tardigrade import cli as tardigrade_cli  # noqa: E402


def _renode_test_bin() -> str | None:
    configured = os.environ.get("RENODE_TEST", "renode-test")
    if configured.startswith("docker://"):
        return configured
    return shutil.which(configured)


def _strip_timing_and_path_fields(obj: Any) -> Any:
    """Normalize report rows for parity comparisons (ignore wall/timing/path fields)."""
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            if (
                k.endswith(("_s", "_ms", "_us", "_epoch_s", "_utc", "_path", "_file", "_dir"))
                or k in (
                    "wall_time_breakdown",
                    "boot_time_breakdown",
                    "wall_seconds",
                    "elapsed_s",
                    "startup_s",
                    "artifacts_dir",
                    "snapshot_path",
                    "fault_snapshot_path",
                    "campaign_command",
                    "memory",
                    "peak_rss_bytes",
                    "phase1_wall_s",
                    "phase2_wall_s",
                    "pre_first_persistent_read_s",
                    "host_clock_wait_s",
                )
            ):
                continue
            out[k] = _strip_timing_and_path_fields(v)
        return out
    if isinstance(obj, list):
        return [_strip_timing_and_path_fields(item) for item in obj]
    return obj


def _normalize_report_for_parity(report: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "profile": report.get("profile"),
        "verdict": report.get("verdict"),
        "runtime_sweep_results": _strip_timing_and_path_fields(
            report.get("runtime_sweep_results") or []
        ),
    }


def _find_session_logs_and_ready(results_dir: Path) -> List[tuple[Path, str]]:
    found: List[tuple[Path, str]] = []
    for ready_path in sorted(results_dir.rglob("ready.json")):
        session_dir = ready_path.parent
        texts: List[str] = []
        for candidate in (
            session_dir / "session_stdout.log",
            session_dir / "session_stderr.log",
            session_dir / "rf_results" / "robot_output.xml",
        ):
            if candidate.is_file():
                texts.append(candidate.read_text(encoding="utf-8", errors="replace"))
        found.append((ready_path, "\n".join(texts)))
    return found


def test_default_peripheral_cache_dir_precedence(tmp_path: Path) -> None:
    explicit = tmp_path / "explicit"
    xdg = tmp_path / "xdg"
    home = tmp_path / "home"

    assert renode_runner.default_peripheral_cache_dir(
        {
            renode_runner.PERIPHERAL_CACHE_DIR_ENV: str(explicit),
            "XDG_CACHE_HOME": str(xdg),
            "HOME": str(home),
        }
    ) == explicit.resolve()

    assert renode_runner.default_peripheral_cache_dir(
        {"XDG_CACHE_HOME": str(xdg), "HOME": str(home)}
    ) == (xdg / "tardigrade" / "peripherals").resolve()

    assert renode_runner.default_peripheral_cache_dir(
        {"HOME": str(home)}
    ) == (home / ".cache" / "tardigrade" / "peripherals").resolve()


def test_attach_peripheral_compile_vars_shares_default_dir_across_work_dirs(
    tmp_path: Path,
) -> None:
    profile = profile_loader.load_profile(
        REPO_ROOT / "examples/mram_ecc_record_recovery/profile_handled.yaml",
        repo_root=REPO_ROOT,
    )
    base_vars = profile.robot_vars(REPO_ROOT)
    xdg = tmp_path / "shared_xdg"
    env = {"XDG_CACHE_HOME": str(xdg)}

    vars_none = renode_runner.attach_peripheral_compile_vars(
        base_vars, profile, REPO_ROOT, None, env=env
    )
    vars_a = renode_runner.attach_peripheral_compile_vars(
        base_vars, profile, REPO_ROOT, tmp_path / "run_a", env=env
    )
    vars_b = renode_runner.attach_peripheral_compile_vars(
        base_vars, profile, REPO_ROOT, tmp_path / "run_b", env=env
    )
    expected = str((xdg / "tardigrade" / "peripherals").resolve())
    for rvars in (vars_none, vars_a, vars_b):
        vmap = dict(v.split(":", 1) for v in rvars if ":" in v)
        assert vmap["PERIPHERAL_CACHE_DIR"] == expected
        assert vmap["PERIPHERAL_CACHE_ENABLED"] == "true"


def test_audit_cli_parses_multi_profile_output_dir_and_peripheral_cache_dir(
    tmp_path: Path,
) -> None:
    p1 = tmp_path / "p1.yaml"
    p2 = tmp_path / "p2.yaml"
    o1 = tmp_path / "o1.json"
    o2 = tmp_path / "o2.json"
    out_dir = tmp_path / "out_dir"
    cache_dir = tmp_path / "periph_cache"

    # Single profile + --output preserves scalar args.profile and args.output.
    single = audit_bootloader.parse_args(
        ["--profile", str(p1), "--output", str(o1), "--peripheral-cache-dir", str(cache_dir)]
    )
    assert single.profile == str(p1)
    assert single.profiles == [str(p1)]
    assert single.output == str(o1)
    assert single.outputs == [str(o1)]
    assert single.peripheral_cache_dir == cache_dir

    # Single profile + --output-dir.
    single_dir = audit_bootloader.parse_args(
        ["--profile", str(p1), "--output-dir", str(out_dir)]
    )
    assert single_dir.profile == str(p1)
    assert single_dir.output is None
    assert single_dir.output_dir == out_dir

    # Multiple profiles + matching --output flags.
    multi_out = audit_bootloader.parse_args(
        ["--profile", str(p1), "--profile", str(p2), "--output", str(o1), "--output", str(o2)]
    )
    assert multi_out.profiles == [str(p1), str(p2)]
    assert multi_out.outputs == [str(o1), str(o2)]

    # Multiple profiles + --output-dir.
    multi_dir = audit_bootloader.parse_args(
        ["--profile", str(p1), "--profile", str(p2), "--output-dir", str(out_dir)]
    )
    assert multi_dir.profiles == [str(p1), str(p2)]
    assert multi_dir.outputs is None
    assert multi_dir.output_dir == out_dir

    # Error cases: missing output, both --output and --output-dir, mismatched count, duplicate output.
    for bad_argv in (
        ["--profile", str(p1)],
        ["--profile", str(p1), "--output", str(o1), "--output-dir", str(out_dir)],
        ["--profile", str(p1), "--profile", str(p2), "--output", str(o1)],
        ["--profile", str(p1), "--profile", str(p2), "--output", str(o1), "--output", str(o1)],
        [
            "--profile", str(p1), "--profile", str(p2),
            "--output-dir", str(out_dir),
            "--resume-state-search", str(tmp_path / "ckpt.json"),
        ],
        [
            "--profile", str(p1), "--profile", str(p2),
            "--output-dir", str(out_dir),
            "--junit", str(tmp_path / "r.xml"),
        ],
    ):
        with pytest.raises(SystemExit) as exc_info:
            audit_bootloader.parse_args(bad_argv)
        assert exc_info.value.code == 2


def test_tardigrade_cli_forwards_multi_profile_and_peripheral_cache_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p1 = tmp_path / "p1.yaml"
    p2 = tmp_path / "p2.yaml"
    p1.write_text("schema_version: 1\n", encoding="utf-8")
    p2.write_text("schema_version: 1\n", encoding="utf-8")
    out_dir = tmp_path / "reports"
    cache_dir = tmp_path / "pcache"
    captured: Dict[str, Any] = {}

    class _FakeProc:
        pid = 99999

        def wait(self, timeout=None):
            return 0

    def _fake_popen(cmd, cwd=None, env=None, start_new_session=None):
        captured["cmd"] = list(cmd)
        captured["cwd"] = cwd
        return _FakeProc()

    monkeypatch.setattr(tardigrade_cli.subprocess, "Popen", _fake_popen)
    rc = tardigrade_cli.main([
        "audit",
        "--profile", str(p1),
        "--profile", str(p2),
        "--output-dir", str(out_dir),
        "--peripheral-cache-dir", str(cache_dir),
        "--renode-test", "docker://example:latest",
    ])
    assert rc == 0
    cmd = captured["cmd"]
    assert cmd.count("--profile") == 2
    assert str(p1.resolve()) in cmd
    assert str(p2.resolve()) in cmd
    assert "--output-dir" in cmd
    assert str(out_dir.resolve()) in cmd
    assert "--peripheral-cache-dir" in cmd
    assert str(cache_dir.resolve()) in cmd


def test_build_reconfigure_payload_resets_defaults_and_resolves_slot_images(
    tmp_path: Path,
) -> None:
    profile = profile_loader.load_profile(
        REPO_ROOT / "examples/mram_ecc_record_recovery/profile_handled.yaml",
        repo_root=REPO_ROOT,
    )
    rvars = profile.robot_vars(REPO_ROOT)
    session_dir = tmp_path / "session"
    session_dir.mkdir()
    result_file = session_dir / "session_init.json"
    cache_dir = tmp_path / "cache"

    req, _prepared = audit_session._build_reconfigure_payload(
        profile=profile,
        robot_vars=rvars,
        repo_root=REPO_ROOT,
        robot_suite=REPO_ROOT / "tests/ota_fault_point.robot",
        session_dir=session_dir,
        result_file=result_file,
        work_dir=tmp_path,
        env={renode_runner.PERIPHERAL_CACHE_DIR_ENV: str(cache_dir)},
    )
    assert req["cmd"] == "reconfigure"
    assert req["platform_repl"].endswith("platforms/cortex_m0_mram.repl")
    assert req["bootloader_elf"].endswith("firmware_handled.elf")
    assert req["peripheral_cache_dir"] == str(cache_dir.resolve())
    assert req["peripheral_cache_enabled"] is True
    assert any(Path(s).name == "NVMemoryController.cs" for s in req["peripheral_sources"])
    assert len(req["slot_images"]) == 1
    assert req["slot_images"][0][0] == "exec"
    assert req["slot_images"][0][2] == 0x10100000
    mvars = req["monitor_vars"]
    assert mvars["audit_session_dir"] == str(session_dir)
    assert mvars["host_launch_epoch_s"] == ""
    assert mvars["flash_backend"] == "mram"
    assert mvars["mram_torn_word"] == "uncorrectable"
    # Unset variables from Robot/.resc defaults are reset explicitly so prior profiles cannot leak.
    assert mvars["setup_script"] == ""
    assert mvars["slot_tertiary_base"] == ""
    assert mvars["watchdog_frequency"] == ""


def test_persistent_audit_session_reconfigure_tracks_platform_reloads(
    tmp_path: Path,
) -> None:
    profile_a = profile_loader.load_profile(
        REPO_ROOT / "examples/mram_ecc_record_recovery/profile_handled.yaml",
        repo_root=REPO_ROOT,
    )
    profile_b = profile_loader.load_profile(
        REPO_ROOT / "examples/mram_ecc_record_recovery/profile_unhandled.yaml",
        repo_root=REPO_ROOT,
    )
    session = audit_session.PersistentAuditSession(
        repo_root=REPO_ROOT,
        renode_test="docker://example:latest",
        robot_suite=str(REPO_ROOT / "tests/ota_fault_point.robot"),
        profile=profile_a,
        robot_vars=profile_a.robot_vars(REPO_ROOT),
        work_dir=tmp_path / "work",
    )

    class _AliveProc:
        def poll(self):
            return None

    session._proc = _AliveProc()  # type: ignore[assignment]
    seen_requests: List[Dict[str, Any]] = []

    def _responder() -> None:
        for seq, reloaded in ((1, True), (2, True)):
            req_p = session.session_dir / f"req_{seq}.json"
            resp_p = session.session_dir / f"resp_{seq}.json"
            while not req_p.is_file():
                time.sleep(0.01)
            req = json.loads(req_p.read_text(encoding="utf-8"))
            seen_requests.append(req)
            req_p.unlink()
            audit_session._atomic_write_json(
                resp_p,
                {
                    "ok": True,
                    "seq": seq,
                    "cmd": "reconfigure",
                    "platform_reloaded": reloaded,
                    "reconfigure_s": 0.02,
                },
            )

    thread = threading.Thread(target=_responder, daemon=True)
    thread.start()
    try:
        r1 = session.reconfigure(
            profile=profile_b,
            robot_vars=profile_b.robot_vars(REPO_ROOT),
            timeout_s=10.0,
        )
        r2 = session.reconfigure(
            profile=profile_a,
            robot_vars=profile_a.robot_vars(REPO_ROOT),
            timeout_s=10.0,
        )
    finally:
        thread.join(timeout=5.0)
        session._closed = True
        shutil.rmtree(session.bundle_dir, ignore_errors=True)
        shutil.rmtree(session.temp_root, ignore_errors=True)

    assert r1["platform_reloaded"] is True
    assert r2["platform_reloaded"] is True
    assert session.reconfigure_count == 2
    # Every reconfigure recreates the machine, so the two counts agree.
    assert session.platform_reloads == 2
    assert session.commands_run == ["reconfigure", "reconfigure"]
    assert seen_requests[0]["cmd"] == "reconfigure"
    assert seen_requests[0]["bootloader_elf"].endswith("firmware_unhandled.elf")
    # The request carries no switch for keeping the old machine.
    for request in seen_requests:
        assert "force_platform_reload" not in request


def test_multi_profile_audit_reuses_holder_and_rejects_duplicate_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = (REPO_ROOT / "examples/mram_ecc_record_recovery/profile_handled.yaml").resolve()
    profiles: List[Path] = []
    for idx in range(4):
        p = tmp_path / f"p{idx}.yaml"
        p.write_text(
            f"base_profile: {base}\nname: multi_unit_{idx}\n",
            encoding="utf-8",
        )
        profiles.append(p)

    # Duplicate profile names under --output-dir are refused cleanly.
    dup = tmp_path / "dup.yaml"
    dup.write_text(f"base_profile: {base}\nname: multi_unit_0\n", encoding="utf-8")
    dup_args = audit_bootloader.parse_args(
        ["--profile", str(profiles[0]), "--profile", str(dup), "--output-dir", str(tmp_path / "out_dup")]
    )
    assert audit_bootloader._run_multi_profile_audit(dup_args) == audit_bootloader.EXIT_USAGE_OR_PROFILE_ERROR

    class _FakeSession:
        def __init__(self) -> None:
            self.is_alive = True
            self.closed = 0
            self.reconfigures = 0

        def close(self, *, force: bool = False) -> None:
            self.is_alive = False
            self.closed += 1

    fake_session = _FakeSession()
    calls: List[tuple[str, str]] = []

    def _fake_main_single(
        parsed_args,
        *,
        preloaded_profile=None,
        shared_session_holder=None,
    ) -> int:
        assert shared_session_holder is not None
        assert preloaded_profile is not None
        calls.append((preloaded_profile.name, str(parsed_args.output)))
        if shared_session_holder["session"] is None:
            shared_session_holder["session"] = fake_session
            shared_session_holder["session_starts"] += 1
        else:
            assert shared_session_holder["session"] is fake_session
            fake_session.reconfigures += 1
        return 0

    monkeypatch.setattr(audit_bootloader, "_main_single", _fake_main_single)
    holder: Dict[str, Any] = {}
    args = audit_bootloader.parse_args(
        [
            "--profile", str(profiles[0]),
            "--profile", str(profiles[1]),
            "--profile", str(profiles[2]),
            "--profile", str(profiles[3]),
            "--output-dir", str(tmp_path / "out_ok"),
            "--results-dir", str(tmp_path / "res_ok"),
            "--keep-run-artifacts",
        ]
    )
    rc = audit_bootloader._run_multi_profile_audit(args, session_holder=holder)
    assert rc == 0
    assert len(calls) == 4
    assert [name for name, _ in calls] == [f"multi_unit_{i}" for i in range(4)]
    assert holder["session_starts"] == 1
    assert fake_session.reconfigures == 3
    assert fake_session.closed == 1
    assert holder["session"] is None
    assert Path(holder["work_dir"]).is_dir()
    assert str(holder["work_dir"]).startswith(str((tmp_path / "res_ok" / "audit_runs").resolve()))


def _mram_reconfigure_request(tmp_path: Path) -> Dict[str, Any]:
    """A reconfigure request as PersistentAuditSession.reconfigure sends it."""
    profile = profile_loader.load_profile(
        REPO_ROOT / "examples/mram_ecc_record_recovery/profile_handled.yaml",
        repo_root=REPO_ROOT,
    )
    session_dir = tmp_path / "session"
    session_dir.mkdir()
    req, _prepared = audit_session._build_reconfigure_payload(
        profile=profile,
        robot_vars=profile.robot_vars(REPO_ROOT),
        repo_root=REPO_ROOT,
        robot_suite=REPO_ROOT / "tests/ota_fault_point.robot",
        session_dir=session_dir,
        result_file=session_dir / "session_init.json",
        work_dir=tmp_path,
        env={renode_runner.PERIPHERAL_CACHE_DIR_ENV: str(tmp_path / "cache")},
    )
    return req


def test_reconfigure_to_a_profile_on_the_same_platform_recreates_the_machine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The session script and the runtime session loop handle one reconfigure together.

    run_runtime_fault_sweep.resc runs its embedded Python against a fake
    monitor. In place of the whole runtime it executes the runtime's own
    session-loop functions, which read the request files a
    PersistentAuditSession writes.
    """
    import types

    req = _mram_reconfigure_request(tmp_path)
    assert req["platform_repl"].endswith("platforms/cortex_m0_mram.repl")

    # Renode's CLR types, as far as the session loop uses them.
    system = types.ModuleType("System")
    system.Byte = int
    system.Array = types.SimpleNamespace(CreateInstance=lambda _type, count: bytearray(count))
    threading_module = types.ModuleType("System.Threading")
    threading_module.Thread = types.SimpleNamespace(Sleep=lambda _ms: None)
    system.Threading = threading_module
    monkeypatch.setitem(sys.modules, "System", system)
    monkeypatch.setitem(sys.modules, "System.Threading", threading_module)

    events: List[str] = []

    class _Bus:
        def __init__(self) -> None:
            self.loads: List[tuple] = []

        def LoadBinary(self, path, address):
            self.loads.append(("binary", path, address))

        def LoadELF(self, path):
            self.loads.append(("elf", path))

    class _Cpu:
        IsHalted = False

    class _Machine:
        def __init__(self) -> None:
            self.SystemBus = _Bus()
            self.cpu = _Cpu()

        def __getitem__(self, name):
            if name == "sysbus.cpu":
                return self.cpu
            raise KeyError(name)

    class _Monitor:
        def __init__(self, variables: Dict[str, Any]) -> None:
            self.variables = dict(variables)
            self.commands: List[str] = []
            self.Machine: Any = _Machine()
            self.machines: List[Any] = [self.Machine]

        def GetVariable(self, name):
            return self.variables.get(name, "")

        def Parse(self, command):
            self.commands.append(command)
            if command == "Clear":
                self.Machine = None
            elif command == "mach create":
                self.Machine = _Machine()
                self.machines.append(self.Machine)

    class _Mram:
        """The first profile's NVM backend, in the machine that gets replaced."""

        Size = 64
        EraseFill = 0
        WriteTraceEnabled = True
        EraseTraceEnabled = True

        def WriteBytes(self, *_args):
            events.append("storage_written")

        def Reset(self):
            events.append("backend_reset")

    # The session is running the profile the request names again: same
    # platform description, watchdog frequency and machine properties.
    tool_root = tmp_path / "tool"
    (tool_root / "scripts").mkdir(parents=True)
    (tool_root / "scripts" / "run_runtime_fault_sweep.py").write_text(
        "run_runtime_session_loop(globals())\n", encoding="utf-8"
    )
    monitor_variables = dict(req["monitor_vars"])
    monitor_variables["repo_root"] = str(tool_root)
    monitor_variables["result_file"] = str(tmp_path / "session_init.json")
    monitor = _Monitor(monitor_variables)

    # Requests as PersistentAuditSession leaves them for the session loop.
    session_dir = tmp_path / "ipc"
    session_dir.mkdir()
    (session_dir / "req_1.json").write_text(json.dumps(req), encoding="utf-8")
    (session_dir / "req_2.json").write_text(json.dumps({"cmd": "shutdown"}), encoding="utf-8")

    runtime_tree = ast.parse(
        (SCRIPTS_DIR / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    )
    wanted = {
        "_cleanup_after_audit_session_command",
        "_cleanup_before_reconfigure",
        "_run_persistent_audit_session",
    }
    selected = [
        node
        for node in runtime_tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in selected} == wanted
    session_loop = compile(ast.Module(body=selected, type_ignores=[]), "runtime", "exec")
    mram = _Mram()
    rc_injection_state = {"enabled": True, "active_frames": [1]}
    runtime_buses: List[Any] = []

    def run_runtime_session_loop(script_globals: Dict[str, Any]) -> None:
        runtime_buses.append(script_globals["bus"])
        runtime: Dict[str, Any] = {
            "os": os,
            "json": json,
            "_time": time,
            "monitor": script_globals["monitor"],
            "_tardigrade_session_state": script_globals["_tardigrade_session_state"],
            "result_file": str(tmp_path / "session_init.json"),
            "calibration_mode": True,
            "_session_emulator_start_and_load_s": 0.0,
            "_SESSION_VAR_OVERRIDES": {},
            "get_optional_var": lambda name, default="": (
                str(monitor.GetVariable(name) or "").strip() or default
            ),
            "_set_session_hash_bypass": lambda _enabled: None,
            "_write_state_search_json": lambda path, payload: Path(path).write_text(
                json.dumps(payload), encoding="utf-8"
            ),
            "_prepare_calibration_stop": lambda: events.append("calibration_stop_cleared"),
            "disarm_fault": lambda: events.append("fault_disarmed"),
            "disarm_vtor_watchpoint": lambda: events.append("vtor_watchpoint_disarmed"),
            "stimulus": types.SimpleNamespace(clear=lambda: events.append("stimulus_cleared")),
            "_calibration_trace_target": lambda: mram,
            "_clear_mram_uncorrectable_words": lambda: events.append("marks_cleared"),
            "_rc_injection_state": rc_injection_state,
            "backend": {"kind": "mram", "data": mram},
        }
        exec(session_loop, runtime, runtime)
        runtime["_run_persistent_audit_session"](str(session_dir))

    resc_text = (SCRIPTS_DIR / "run_runtime_fault_sweep.resc").read_text(encoding="utf-8")
    block = re.search(r'python """\n(.*?)\n"""', resc_text, re.DOTALL)
    assert block is not None
    namespace: Dict[str, Any] = {
        "monitor": monitor,
        "run_runtime_session_loop": run_runtime_session_loop,
    }
    exec(compile(block.group(1), "run_runtime_fault_sweep.resc", "exec"), namespace, namespace)

    # The reconfigure was acknowledged and the session then shut down cleanly.
    response = json.loads((session_dir / "resp_1.json").read_text(encoding="utf-8"))
    assert response["ok"] is True
    assert response["cmd"] == "reconfigure"
    assert response["platform_reloaded"] is True
    assert json.loads((session_dir / "resp_2.json").read_text(encoding="utf-8"))["ok"] is True
    assert not (session_dir / "req_1.json").exists()

    # The machine was created again from the platform description ...
    assert len(monitor.machines) == 2, monitor.commands
    first_machine, second_machine = monitor.machines
    recreate = [
        "Clear",
        "mach create",
        "mach set 0",
        "machine LoadPlatformDescription @{}".format(req["platform_repl"]),
    ]
    start = monitor.commands.index("Clear")
    assert monitor.commands[start : start + len(recreate)] == recreate
    # ... rather than reset and partly wiped in place.
    assert "machine Reset" not in monitor.commands
    assert "machine Pause" not in monitor.commands
    assert "storage_written" not in events
    assert "backend_reset" not in events
    assert "marks_cleared" not in events

    # Hooks, stimulus and traces of the first profile were detached before that.
    for expected in (
        "fault_disarmed",
        "stimulus_cleared",
        "vtor_watchpoint_disarmed",
        "calibration_stop_cleared",
    ):
        assert expected in events
    assert mram.WriteTraceEnabled is False
    assert mram.EraseTraceEnabled is False
    assert rc_injection_state == {"enabled": False, "active_frames": []}
    assert first_machine.cpu.IsHalted is True

    # Images were loaded into the new machine and the runtime ran against it.
    assert first_machine.SystemBus.loads == []
    assert ("elf", req["bootloader_elf"]) in second_machine.SystemBus.loads
    for _slot, path, address in req["slot_images"]:
        assert ("binary", path, address) in second_machine.SystemBus.loads
    assert runtime_buses == [first_machine.SystemBus, second_machine.SystemBus]
    assert '$flash_backend="mram"' in monitor.commands


def test_run_runtime_fault_sweep_resc_embedded_python_is_ironpython_27_compatible() -> None:
    resc_text = (SCRIPTS_DIR / "run_runtime_fault_sweep.resc").read_text(encoding="utf-8")
    m = re.search(r'python """\n(.*?)\n"""', resc_text, re.DOTALL)
    assert m is not None, "could not locate embedded Python block in run_runtime_fault_sweep.resc"
    tree = ast.parse(m.group(1))
    for node in ast.walk(tree):
        assert not isinstance(node, ast.JoinedStr), "f-strings are invalid in IronPython 2.7"
        assert not isinstance(node, ast.AnnAssign), "type annotations are invalid in IronPython 2.7"
        assert not isinstance(node, ast.Nonlocal), "nonlocal is invalid in IronPython 2.7"
        if isinstance(node, ast.FunctionDef):
            assert not node.args.kwonlyargs
            assert node.returns is None


@pytest.mark.skipif(
    _renode_test_bin() is None,
    reason="live Renode shared peripheral cache E2E test requires renode-test",
)
def test_shared_peripheral_cache_reuses_assembly_across_audit_processes_e2e(
    tmp_path: Path,
) -> None:
    """Acceptance test 1 (item 372): second audit hits shared cache and starts faster."""
    renode_test = _renode_test_bin()
    assert renode_test is not None
    profile_path = REPO_ROOT / "examples/mram_ecc_record_recovery/profile_handled.yaml"
    cache_dir = tmp_path / "shared_periph_cache"

    def _run_one(label: str) -> tuple[Dict[str, Any], float, str]:
        out_json = tmp_path / f"{label}.json"
        res_dir = tmp_path / f"results_{label}"
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "audit_bootloader.py"),
                "--profile", str(profile_path),
                "--output", str(out_json),
                "--renode-test", renode_test,
                "--results-dir", str(res_dir),
                "--peripheral-cache-dir", str(cache_dir),
                "--quick",
                "--workers", "1",
                "--keep-run-artifacts",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=240,
        )
        assert proc.returncode == 0, f"{label} failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        sessions = _find_session_logs_and_ready(res_dir)
        assert len(sessions) == 1, f"expected 1 session for {label}, found {len(sessions)}"
        ready_path, log_text = sessions[0]
        ready = json.loads(ready_path.read_text(encoding="utf-8"))
        report = json.loads(out_json.read_text(encoding="utf-8"))
        return report, float(ready["startup_s"]), log_text

    report1, startup1, log1 = _run_one("audit1")
    report2, startup2, log2 = _run_one("audit2")
    report3, startup3, log3 = _run_one("audit3")

    m_comp = re.search(
        r"\[tardigrade-peripherals\] compiled: key=([0-9a-f]+).*?compile_s=([0-9.]+)",
        log1,
    )
    assert m_comp is not None, f"audit1 did not compile peripherals:\n{log1[-2000:]}"
    key1 = m_comp.group(1)
    compile_s = float(m_comp.group(2))
    assert compile_s > 0.0

    load_times: List[float] = []
    for label, log_txt in (("audit2", log2), ("audit3", log3)):
        m_hit = re.search(
            r"\[tardigrade-peripherals\] cache hit: key=([0-9a-f]+).*?load_s=([0-9.]+)",
            log_txt,
        )
        assert m_hit is not None, f"{label} did not hit shared peripheral cache:\n{log_txt[-2000:]}"
        assert "[tardigrade-peripherals] compiled:" not in log_txt
        assert m_hit.group(1) == key1
        load_s = float(m_hit.group(2))
        load_times.append(load_s)
        assert load_s <= compile_s * 0.25, (
            f"expected cache hit load_s ({load_s:.3f}s) <= 25% of compile_s ({compile_s:.3f}s)"
        )

    best_warm_startup = min(startup2, startup3)
    best_load_s = min(load_times)
    expected_saving_s = max(0.0, compile_s - best_load_s)
    assert startup1 - best_warm_startup >= expected_saving_s * 0.65, (
        f"expected cached startup faster by compile saving ({expected_saving_s:.3f}s, "
        f"compile_s={compile_s:.3f}s, load_s={best_load_s:.3f}s): "
        f"startup1={startup1:.3f}s, startup2={startup2:.3f}s, startup3={startup3:.3f}s"
    )
    assert _normalize_report_for_parity(report1) == _normalize_report_for_parity(report2)
    assert _normalize_report_for_parity(report1) == _normalize_report_for_parity(report3)


@pytest.mark.skipif(
    _renode_test_bin() is None,
    reason="live Renode multi-profile session E2E test requires renode-test",
)
def test_multi_profile_run_reuses_single_emulator_session_e2e(
    tmp_path: Path,
) -> None:
    """Acceptance test 2 (item 372): 4 profiles share 1 emulator process, identical reports, faster by >= 3 starts."""
    renode_test = _renode_test_bin()
    assert renode_test is not None
    handled_base = (REPO_ROOT / "examples/mram_ecc_record_recovery/profile_handled.yaml").resolve()
    unhandled_base = (REPO_ROOT / "examples/mram_ecc_record_recovery/profile_unhandled.yaml").resolve()

    specs = [
        ("multi_handled_uncorr", handled_base, "uncorrectable"),
        ("multi_handled_half", handled_base, "half"),
        ("multi_unhandled_uncorr", unhandled_base, "uncorrectable"),
        ("multi_handled_erased", handled_base, "erased"),
    ]
    profile_paths: List[Path] = []
    for name, base, torn_mode in specs:
        p = tmp_path / f"{name}.yaml"
        p.write_text(
            f"base_profile: {base}\n"
            f"name: {name}\n"
            f"fault_sweep:\n"
            f"  mram_torn_word: {torn_mode}\n",
            encoding="utf-8",
        )
        profile_paths.append(p)

    cache_dir = tmp_path / "warm_periph_cache"
    # Pre-warm the peripheral cache so both separate and multi-profile runs measure warm starts.
    warm_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "audit_bootloader.py"),
            "--profile", str(profile_paths[0]),
            "--output", str(tmp_path / "warmup.json"),
            "--renode-test", renode_test,
            "--peripheral-cache-dir", str(cache_dir),
            "--quick",
            "--workers", "1",
            "--no-assert-verdict",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert warm_proc.returncode == 0, warm_proc.stderr

    # 1. Run four separate audit processes.
    separate_reports: Dict[str, Dict[str, Any]] = {}
    separate_startups: List[float] = []
    t_sep0 = time.monotonic()
    for idx, ((name, _, _), p_path) in enumerate(zip(specs, profile_paths)):
        out_p = tmp_path / f"sep_{name}.json"
        res_dir = tmp_path / f"sep_res_{idx}"
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "audit_bootloader.py"),
                "--profile", str(p_path),
                "--output", str(out_p),
                "--renode-test", renode_test,
                "--results-dir", str(res_dir),
                "--peripheral-cache-dir", str(cache_dir),
                "--quick",
                "--workers", "1",
                "--no-assert-verdict",
                "--keep-run-artifacts",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=240,
        )
        assert proc.returncode == 0, f"separate {name} failed:\n{proc.stderr}"
        sessions = _find_session_logs_and_ready(res_dir)
        assert len(sessions) == 1
        ready = json.loads(sessions[0][0].read_text(encoding="utf-8"))
        separate_startups.append(float(ready["startup_s"]))
        separate_reports[name] = json.loads(out_p.read_text(encoding="utf-8"))
    separate_wall_s = time.monotonic() - t_sep0

    # 2. Run one multi-profile audit process while counting unique Renode child PIDs.
    multi_out_dir = tmp_path / "multi_out"
    multi_res_dir = tmp_path / "multi_res"
    cmd = [
        sys.executable,
        str(SCRIPTS_DIR / "audit_bootloader.py"),
    ]
    for p_path in profile_paths:
        cmd.extend(["--profile", str(p_path)])
    cmd.extend([
        "--output-dir", str(multi_out_dir),
        "--renode-test", renode_test,
        "--results-dir", str(multi_res_dir),
        "--peripheral-cache-dir", str(cache_dir),
        "--quick",
        "--workers", "1",
        "--no-assert-verdict",
        "--keep-run-artifacts",
    ])

    observed_renode_pids: set[int] = set()
    stop_poll = threading.Event()

    def _descendant_renode_pids(root_pid: int) -> set[int]:
        try:
            ps_out = subprocess.check_output(
                ["ps", "-eo", "pid=,ppid=,args="],
                text=True,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            return set()
        children_by_parent: Dict[int, List[tuple[int, str]]] = {}
        for line in ps_out.splitlines():
            parts = line.strip().split(None, 2)
            if len(parts) < 3:
                continue
            try:
                pid = int(parts[0])
                ppid = int(parts[1])
            except ValueError:
                continue
            children_by_parent.setdefault(ppid, []).append((pid, parts[2]))
        found: set[int] = set()
        stack = [root_pid]
        visited = {root_pid}
        while stack:
            cur = stack.pop()
            for child_pid, args_str in children_by_parent.get(cur, ()):
                if child_pid in visited:
                    continue
                visited.add(child_pid)
                stack.append(child_pid)
                tokens = args_str.split()
                exe_name = os.path.basename(tokens[0]).lower() if tokens else ""
                lower = args_str.lower()
                if (
                    exe_name in ("renode", "renode.exe")
                    or ("mono" in exe_name and "renode" in lower and "run_tests" not in lower)
                ):
                    found.add(child_pid)
        return found

    t_multi0 = time.monotonic()
    multi_proc = subprocess.Popen(
        cmd,
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    def _poll_loop() -> None:
        while not stop_poll.is_set() and multi_proc.poll() is None:
            observed_renode_pids.update(_descendant_renode_pids(multi_proc.pid))
            time.sleep(0.2)

    poller = threading.Thread(target=_poll_loop, daemon=True)
    poller.start()
    try:
        multi_stdout, multi_stderr = multi_proc.communicate(timeout=360)
    finally:
        stop_poll.set()
        poller.join(timeout=5.0)
    multi_wall_s = time.monotonic() - t_multi0

    assert multi_proc.returncode == 0, f"multi-profile failed:\nSTDOUT:\n{multi_stdout}\nSTDERR:\n{multi_stderr}"

    # Verify exactly ONE Renode session started and each reused profile got a
    # machine recreated from its platform description.
    multi_sessions = _find_session_logs_and_ready(multi_res_dir)
    assert len(multi_sessions) == 1, f"expected 1 Renode session, found {len(multi_sessions)}"
    renode_pid_lines = re.findall(r"Running suite on Renode pid (\d+)", multi_sessions[0][1])
    if renode_pid_lines:
        assert len(set(renode_pid_lines)) == 1, f"unexpected Renode PIDs in session log: {renode_pid_lines}"
    assert multi_stderr.count("Reusing persistent emulator session") == 3, multi_stderr
    assert multi_stderr.count("platform_reloaded=True") == 3, multi_stderr
    assert "platform_reloaded=False" not in multi_stderr, multi_stderr
    if observed_renode_pids:
        assert len(observed_renode_pids) == 1, (
            f"expected 1 emulator process during multi-profile run, observed PIDs={sorted(observed_renode_pids)}"
        )

    # Verify all 4 reports match the 4 separate runs identically (timing fields excepted).
    for name, _, _ in specs:
        multi_report_path = multi_out_dir / f"{name}.json"
        assert multi_report_path.is_file(), f"missing report {multi_report_path}"
        multi_report = json.loads(multi_report_path.read_text(encoding="utf-8"))
        assert _normalize_report_for_parity(multi_report) == _normalize_report_for_parity(
            separate_reports[name]
        ), f"report parity mismatch for {name}"

    # Verify wall-time saving is at least three session starts.
    three_starts_s = sum(sorted(separate_startups)[:3])
    saved_s = separate_wall_s - multi_wall_s
    assert saved_s >= three_starts_s * 0.9, (
        f"expected multi-profile wall time shorter by at least 3 session starts "
        f"(three_starts_s={three_starts_s:.2f}s, saved_s={saved_s:.2f}s, "
        f"separate_wall_s={separate_wall_s:.2f}s, multi_wall_s={multi_wall_s:.2f}s, "
        f"separate_startups={separate_startups})"
    )
