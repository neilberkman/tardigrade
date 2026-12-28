#!/usr/bin/env python3
"""Acceptance tests for Round 65 items 245, 253, and 259.

- Item 245: Robot XML FAIL extraction surfaces the underlying KeywordException
  and preserves run logs on infrastructure failure at a path that exists after exit.
- Item 253: SIGINT, SIGTERM, and --timeout terminate child Renode process groups,
  remove temporary directories, and print a single clean line without tracebacks.
- Item 259: ProfileError prints a single 'PROFILE ERROR:' line with exit 2 and no
  traceback (traceback behind --debug); successful audits print concise stdout
  (verdict + report path) unless --summary-json is requested.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import signal
import stat
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))

import audit_bootloader
from process_cleanup import extract_robot_failure_messages, format_robot_failure_summary


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        return exc.errno != errno.ESRCH


# Bound on a wait for another process to reach a state. It ends a run that
# hangs; a healthy run reaches the state long before, however loaded the host.
HANG_GUARD_S = 120.0


def _stop_survivors(pids: list[int]) -> list[int]:
    """Wait for the processes to be gone; kill and return those that are not."""
    hang_guard = time.monotonic() + HANG_GUARD_S
    while any(_pid_alive(pid) for pid in pids) and time.monotonic() < hang_guard:
        time.sleep(0.05)
    survivors = [pid for pid in pids if _pid_alive(pid)]
    for pid in survivors:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    return survivors


@contextlib.contextmanager
def _children_start_with_default_sigint():
    """Give processes started in this block the default SIGINT action.

    A child inherits an ignored SIGINT, and a test runner started as a
    background job of a non-interactive shell has SIGINT ignored. A handled
    signal is reset to its default action in the child instead.
    """
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, previous)


def _write_fake_failing_renode(script_path: Path) -> Path:
    """Write a fake renode-test that writes robot_output.xml with AttributeError and exits 1."""
    script_path.write_text(
        textwrap.dedent(
            """\
            #!{py}
            import sys
            from pathlib import Path

            results_dir = None
            args = sys.argv[1:]
            for idx, arg in enumerate(args):
                if arg in ("-r", "--results-dir") and idx + 1 < len(args):
                    results_dir = Path(args[idx + 1])
                    break
                if arg.startswith("--results-dir="):
                    results_dir = Path(arg.split("=", 1)[1])
                    break
            if results_dir is not None:
                results_dir.mkdir(parents=True, exist_ok=True)
                (results_dir / "robot_output.xml").write_text(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<robot><suite name="audit"><test name="Run">'
                    '<kw name="Execute Script">'
                    '<msg level="FAIL">KeywordException: &apos;MappedMemory&apos; object has no attribute &apos;FlashSize&apos;\\n  at line 42</msg>'
                    '<status status="FAIL"/>'
                    '</kw><status status="FAIL"/></test></suite></robot>',
                    encoding="utf-8",
                )
            print("Some tests failed :( See logs for details", file=sys.stderr)
            sys.exit(1)
            """
        ).format(py=sys.executable),
        encoding="utf-8",
    )
    script_path.chmod(script_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script_path


def _write_fake_sleeping_renode(
    script_path: Path,
    pid_file: Path,
    work_dir_file: Path,
) -> Path:
    """Write a fake renode-test that spawns a stubborn child and sleeps until killed.

    ``pid_file`` appears, complete, once both processes run and
    ``work_dir_file`` is written.
    """
    script_path.write_text(
        textwrap.dedent(
            """\
            #!{py}
            import os
            import signal
            import subprocess
            import sys
            import time
            from pathlib import Path

            def publish(path, text):
                # The test reads the file as soon as it is visible.
                tmp = path.with_name(".{{}}.{{}}.tmp".format(path.name, os.getpid()))
                tmp.write_text(text, encoding="utf-8")
                os.replace(tmp, path)

            # Record own PID and current temp work dir (derived from --results-dir).
            results_dir = None
            args = sys.argv[1:]
            for idx, arg in enumerate(args):
                if arg in ("-r", "--results-dir") and idx + 1 < len(args):
                    results_dir = Path(args[idx + 1])
                    break
                if arg.startswith("--results-dir="):
                    results_dir = Path(arg.split("=", 1)[1])
                    break
            if results_dir is not None:
                # Find the ota_audit_* temporary ancestor.
                for parent in [results_dir, *results_dir.parents]:
                    if parent.name.startswith("ota_audit_"):
                        Path({work_dir_file!r}).write_text(str(parent), encoding="utf-8")
                        break

            # Spawn a child in the same process group (mimicking mono/renode child).
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
            publish(Path({pid_file!r}), f"{{os.getpid()}}\\n{{child.pid}}\\n")

            # Wait indefinitely until terminated by signal.
            try:
                while True:
                    time.sleep(0.2)
            finally:
                try:
                    child.terminate()
                except Exception:
                    pass
            """
        ).format(
            py=sys.executable,
            pid_file=str(pid_file),
            work_dir_file=str(work_dir_file),
        ),
        encoding="utf-8",
    )
    script_path.chmod(script_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script_path


# ---------------------------------------------------------------------------
# Item 245: Robot XML failure extraction + retained failure logs
# ---------------------------------------------------------------------------


def test_extract_robot_failure_messages_parses_robot_output_xml(tmp_path: Path) -> None:
    (tmp_path / "robot_output.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<robot><suite name="s"><test name="t"><kw name="k">'
        '<msg level="INFO">Starting</msg>'
        '<msg level="FAIL">KeywordException: \'MappedMemory\' object has no attribute \'FlashSize\'</msg>'
        '<status status="FAIL"/>'
        '</kw></test></suite></robot>',
        encoding="utf-8",
    )
    msgs = extract_robot_failure_messages(tmp_path)
    assert len(msgs) == 1
    assert "has no attribute 'FlashSize'" in msgs[0]
    summary = format_robot_failure_summary(tmp_path)
    assert summary.startswith("Robot failure:\n")
    assert "has no attribute 'FlashSize'" in summary


@pytest.mark.parametrize(
    "profile_rel",
    [
        "profiles/naive_bare_copy.yaml",
        "examples/log_kv_recovery/profile.yaml",
    ],
)
def test_infra_failure_surfaces_robot_xml_cause_and_preserves_logs_dir(
    tmp_path: Path,
    profile_rel: str,
) -> None:
    fake_renode = _write_fake_failing_renode(tmp_path / "fake-renode-test")
    results_dir = tmp_path / "results"
    out_json = tmp_path / "audit.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/audit_bootloader.py"),
            "--profile",
            str(ROOT / profile_rel),
            "--repo-root",
            str(ROOT),
            "--renode-test",
            str(fake_renode),
            "--results-dir",
            str(results_dir),
            "--output",
            str(out_json),
            "--quick",
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_S,
    )
    assert proc.returncode == 3
    assert "INFRASTRUCTURE FAILURE:" in proc.stderr
    assert "has no attribute 'FlashSize'" in proc.stderr
    m = re.search(r"Run logs saved to:\s+(\S+)", proc.stderr)
    assert m is not None, f"Expected saved log path in stderr:\n{proc.stderr}"
    saved_dir = Path(m.group(1))
    assert saved_dir.is_dir(), f"Saved log dir does not exist after exit: {saved_dir}"
    xml_files = list(saved_dir.rglob("robot_output.xml"))
    assert xml_files, f"Expected robot_output.xml preserved under {saved_dir}"


# ---------------------------------------------------------------------------
# Item 253: SIGINT, SIGTERM, and --timeout clean up child Renode + temp dir
# ---------------------------------------------------------------------------


def _run_audit_until_stopped(tmp_path: Path, mode: str, timeout_s: int):
    """Run ``tardigrade audit`` over a fake renode-test that never returns, and stop it.

    The signal is sent once the fake renode-test has published its PIDs. In
    ``timeout`` mode the audit stops itself after ``timeout_s`` seconds.
    Returns the finished process, its stderr, the two fake Renode PIDs, and
    the file naming the audit's temporary directory. The PIDs are ``None``
    when the audit ended before it launched renode-test.
    """
    label = f"{mode}_{timeout_s}"
    pid_file = tmp_path / f"pids_{label}.txt"
    work_dir_file = tmp_path / f"workdir_{label}.txt"
    fake_renode = _write_fake_sleeping_renode(
        tmp_path / f"fake-renode-{label}",
        pid_file=pid_file,
        work_dir_file=work_dir_file,
    )
    out_json = tmp_path / f"out_{label}.json"

    cmd = [
        sys.executable,
        "-m",
        "tardigrade.cli",
        "audit",
        "--profile",
        str(ROOT / "profiles/demo_mcuboot_offset_upgrade.yaml"),
        "--repo-root",
        str(ROOT),
        "--renode-test",
        str(fake_renode),
        "--output",
        str(out_json),
        "--quick",
    ]
    if mode == "timeout":
        cmd.extend(["--timeout", str(timeout_s)])

    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    with _children_start_with_default_sigint():
        proc = subprocess.Popen(
            cmd,
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
    pids = None
    try:
        # Wait until fake renode-test has launched and written its PIDs.
        hang_guard = time.monotonic() + HANG_GUARD_S
        while not pid_file.is_file() and proc.poll() is None:
            assert time.monotonic() < hang_guard, "audit neither launched renode-test nor exited"
            time.sleep(0.05)
        if pid_file.is_file():
            pids = [int(line) for line in pid_file.read_text(encoding="utf-8").split()]
            assert len(pids) == 2

            if mode == "sigint":
                os.kill(proc.pid, signal.SIGINT)
            elif mode == "sigterm":
                os.kill(proc.pid, signal.SIGTERM)

        _stdout, stderr = proc.communicate(timeout=HANG_GUARD_S)
    finally:
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.wait(timeout=HANG_GUARD_S)
            # The killed command can no longer stop its renode-test.
            for pid in pids or ():
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
    return proc, stderr, pids, work_dir_file


@pytest.mark.parametrize("mode", ["sigint", "sigterm", "timeout"])
def test_interrupt_and_timeout_terminate_renode_and_clean_temp_dir(
    tmp_path: Path,
    mode: str,
) -> None:
    # The audit's own timeout has to outlast its startup for renode-test to be
    # running when it fires. On a host too loaded for that, the run says
    # nothing about stopping Renode, and the timeout is doubled.
    timeout_s = 4
    while True:
        proc, stderr, pids, work_dir_file = _run_audit_until_stopped(tmp_path, mode, timeout_s)
        if pids is not None:
            break
        assert mode == "timeout" and proc.returncode == 124, (
            f"Audit exited prematurely ({proc.returncode}): {stderr}"
        )
        timeout_s *= 2
        assert timeout_s <= 64, f"audit did not launch renode-test within its timeout: {stderr}"

    survivors = _stop_survivors(pids)
    assert not survivors, f"Renode processes {survivors} still alive after {mode}"

    if work_dir_file.is_file():
        temp_work_dir = Path(work_dir_file.read_text(encoding="utf-8").strip())
        assert not temp_work_dir.exists(), f"Temp dir survived {mode}: {temp_work_dir}"

    assert "Traceback (most recent call last)" not in stderr
    assert "KeyboardInterrupt" not in stderr
    if mode == "timeout":
        assert proc.returncode == 124
        assert f"audit exceeded {timeout_s}s; no report written" in stderr
        assert "interrupted;" not in stderr
    elif mode == "sigint":
        assert proc.returncode == 130
        assert "interrupted; stopped" in stderr
    else:
        assert proc.returncode == 143
        assert "interrupted; stopped" in stderr


# ---------------------------------------------------------------------------
# Item 259: Clean PROFILE ERROR without traceback + bounded stdout output
# ---------------------------------------------------------------------------


def test_profile_error_prints_single_stderr_line_without_traceback(tmp_path: Path) -> None:
    bad_profile = tmp_path / "bad_fault_type.yaml"
    bad_profile.write_text(
        textwrap.dedent(
            """\
            schema_version: 1
            name: bad_ft
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x00000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x0000C000, size: 0x1000 }
                staging: { base: 0x00010000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            fault_sweep:
              mode: runtime
              evaluation_mode: execute
              fault_types: [power_los]
            """
        ),
        encoding="utf-8",
    )
    out_json = tmp_path / "out.json"

    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/audit_bootloader.py"),
            "--profile",
            str(bad_profile),
            "--repo-root",
            str(ROOT),
            "--output",
            str(out_json),
            "--quick",
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_S,
    )
    assert proc.returncode == 2
    stderr_lines = [line for line in proc.stderr.splitlines() if line.strip()]
    assert len(stderr_lines) == 1, f"Expected exactly 1 stderr line, got:\n{proc.stderr}"
    assert stderr_lines[0].startswith("PROFILE ERROR: ")
    assert "power_los" in stderr_lines[0]
    assert "INFRASTRUCTURE FAILURE" not in proc.stderr
    assert "Traceback" not in proc.stderr

    # With --debug, traceback is included.
    proc_debug = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/audit_bootloader.py"),
            "--profile",
            str(bad_profile),
            "--repo-root",
            str(ROOT),
            "--output",
            str(out_json),
            "--quick",
            "--debug",
        ],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_S,
    )
    assert proc_debug.returncode == 2
    assert "PROFILE ERROR:" in proc_debug.stderr
    assert "Traceback (most recent call last)" in proc_debug.stderr


def test_successful_audit_stdout_is_concise_by_default_and_json_with_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    profile_path = ROOT / "profiles/demo_mcuboot_offset_upgrade.yaml"
    out_json = tmp_path / "report.json"

    fake_rows = [
        {
            "fault_at": 1000000,
            "fault_requested": -1,
            "fault_type": "control",
            "fault_injected": False,
            "is_control": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recovered",
            "signals": {},
        },
        {
            "fault_at": 1,
            "fault_requested": 1,
            "fault_type": "w",
            "fault_injected": True,
            "is_control": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recovered",
            "signals": {},
        },
    ]
    from renode_runner import CalibrationResult

    trace_csv = tmp_path / "trace.csv"
    trace_csv.write_text("write_index,flash_offset,value,width\n1,0x1000,0x12345678,4\n", encoding="utf-8")
    fake_cal = CalibrationResult(
        total_writes=1,
        total_erases=0,
        setup_writes=0,
        trace_file=str(trace_csv),
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        elapsed_s=0.1,
        emulated_s=0.1,
        stop_reason="success",
    )

    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda _t: "renode-test")
    monkeypatch.setattr(audit_bootloader, "run_calibration", lambda **_kw: fake_cal)
    monkeypatch.setattr(audit_bootloader, "run_runtime_sweep", lambda **_kw: list(fake_rows))
    monkeypatch.setattr(
        audit_bootloader,
        "_should_reuse_single_worker_audit_session",
        lambda *_a, **_kw: False,
    )

    # Default: concise 2-line stdout, no huge JSON dump.
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--repo-root",
            str(ROOT),
            "--output",
            str(out_json),
            "--quick",
            "--no-assert-verdict",
        ],
    )
    rc = audit_bootloader.main()
    assert rc == 0
    out_default = capsys.readouterr().out
    out_lines = [line for line in out_default.splitlines() if line.strip()]
    assert len(out_lines) <= 4, f"Expected concise stdout, got {len(out_lines)} lines:\n{out_default}"
    assert any(line.startswith("Verdict: ") for line in out_lines)
    assert any(str(out_json) in line for line in out_lines)

    # With --summary-json: valid JSON summary on stdout.
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--repo-root",
            str(ROOT),
            "--output",
            str(out_json),
            "--quick",
            "--no-assert-verdict",
            "--summary-json",
        ],
    )
    rc_json = audit_bootloader.main()
    assert rc_json == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["profile"] == "demo_mcuboot_offset_upgrade"
    assert "verdict" in parsed
    assert "summary" in parsed
