# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 68 items 355, 356, 357, 358, 362, and 363."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import audit_bootloader  # noqa: E402
import audit_session  # noqa: E402
import renode_runner  # noqa: E402
import run_demo  # noqa: E402
import run_scenario  # noqa: E402
import sweep  # noqa: E402
from tardigrade import cli  # noqa: E402
from test_errors_signals_and_output import (  # noqa: E402
    HANG_GUARD_S,
    _children_start_with_default_sigint,
)


# ---------------------------------------------------------------------------
# Item 355: State-mode demo wording & --evaluation-mode help default
# ---------------------------------------------------------------------------


def test_item355_demo_state_mode_summary_does_not_say_next_boot() -> None:
    """Item 355: state-mode demo findings say 'modelled copy state judged <outcome>', never 'next boot'."""
    broken_payload = {
        "profile": "naive_bare_copy",
        "summary": {
            "runtime_sweep": {
                "returned_fault_points": 3,
                "issue_points": 1,
                "failures": [
                    {
                        "fault_at": 0,
                        "fault_address": "0x10000000",
                        "outcome": "hard_fault",
                    }
                ],
            }
        },
        "runtime_sweep_results": [
            {
                "fault_at": 0,
                "is_control": False,
                "boot_outcome": "hard_fault",
                "boot_slot": None,
                "signals": {
                    "evaluation_mode": "state",
                    "copy_completed": False,
                },
            }
        ],
    }
    broken = run_demo.result_from_report(
        broken_payload,
        label="broken",
        report_path=ROOT / "results/demo/naive_bare_copy.json",
    )
    recovering = run_demo.DemoResult(
        label="recovering",
        profile="demo_mcuboot_offset_upgrade",
        report_path=ROOT / "results/demo/demo_mcuboot_offset_upgrade.json",
        points_run=3,
        findings=0,
    )
    rendered = run_demo.format_summary(
        [broken, recovering], repo_root=ROOT, in_docker=False, installed_cli=True
    )
    assert "modelled copy state judged hard_fault" in rendered
    assert "next boot" not in rendered

    # Also detects state mode on pre-existing reports with only signals.copy_completed.
    legacy_state_payload = json.loads(json.dumps(broken_payload))
    del legacy_state_payload["runtime_sweep_results"][0]["signals"]["evaluation_mode"]
    broken_legacy = run_demo.result_from_report(
        legacy_state_payload,
        label="broken",
        report_path=ROOT / "results/demo/naive_bare_copy.json",
    )
    rendered_legacy = run_demo.format_summary(
        [broken_legacy, recovering], repo_root=ROOT, in_docker=False, installed_cli=True
    )
    assert "modelled copy state judged hard_fault" in rendered_legacy
    assert "next boot" not in rendered_legacy


def test_item355_evaluation_mode_help_has_no_stale_state_default() -> None:
    """Item 355: --evaluation-mode defaults to None and documents profile/platform default."""
    parser = audit_bootloader.build_arg_parser()
    action = next(a for a in parser._actions if "--evaluation-mode" in a.option_strings)
    assert action.default is None
    assert "Default: the profile's evaluation_mode" in (action.help or "")
    assert "execute on executable platforms" in (action.help or "")
    assert "state on pure NVMemory platforms" in (action.help or "")

    cli_help = cli.build_arg_parser()._subparsers_map["audit"].format_help()
    assert "--evaluation-mode" in cli_help
    assert "Default: state." not in cli_help

    ref_text = (ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
    for line in ref_text.splitlines():
        if "`--evaluation-mode`" in line:
            assert "Default: `state`" not in line


# ---------------------------------------------------------------------------
# Item 356: run_scenario.py --quick / --fault-start / --fault-end + SIGTERM tempdir cleanup
# ---------------------------------------------------------------------------


def test_item356_run_scenario_accepts_quick_and_fault_range_flags(tmp_path: Path) -> None:
    """Item 356: run_scenario.py supports --quick, --fault-start, --fault-end, and --workers."""
    args = run_scenario.parse_args(
        [
            "--scenario",
            str(tmp_path / "s.yaml"),
            "--output",
            str(tmp_path / "out.json"),
            "--quick",
            "--fault-start",
            "2",
            "--fault-end",
            "10",
            "--workers",
            "2",
        ]
    )
    assert args.quick is True
    assert args.fault_start == 2
    assert args.fault_end == 10
    assert args.workers == "2"

    cmd = run_scenario.build_audit_command(
        ROOT,
        tmp_path / "step_profile.yaml",
        tmp_path / "step_report.json",
        {},
        args,
    )
    assert "--quick" in cmd
    assert cmd[cmd.index("--fault-start") + 1] == "2"
    assert cmd[cmd.index("--fault-end") + 1] == "10"
    assert cmd[cmd.index("--workers") + 1] == "2"


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_run_scenario_signaled_during_an_audit_step_removes_its_tempdir(
    tmp_path: Path, sig: int
) -> None:
    """SIGINT and SIGTERM during an audit step clean up tardigrade_scenario_* temp dirs."""
    scenario_file = tmp_path / "slow_scenario.yaml"
    scenario_file.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "name": "slow_interrupt_test",
                "base_profile": str(ROOT / "profiles" / "naive_bare_copy.yaml"),
                "steps": [{"id": "step1", "kind": "audit"}],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    # The fake renode-test publishes the marker, complete, once it runs, then
    # stays until it is stopped.
    marker = tmp_path / "started.txt"
    fake_renode = tmp_path / "fake_renode_sleep.py"
    fake_renode.write_text(
        f"#!{sys.executable}\n"
        "import os, pathlib, threading\n"
        f"marker = pathlib.Path({str(marker)!r})\n"
        "tmp = marker.with_name('.started.{}.tmp'.format(os.getpid()))\n"
        "tmp.write_text(str(os.getpid()) + '\\n', encoding='utf-8')\n"
        "os.replace(tmp, marker)\n"
        "threading.Event().wait()\n",
        encoding="utf-8",
    )
    fake_renode.chmod(0o755)

    before_dirs = set(Path("/tmp").glob("tardigrade_scenario_*"))
    tmp_env = os.environ.copy()
    sub_tmp = tmp_path / "scenario_tmp"
    sub_tmp.mkdir()
    tmp_env["TMPDIR"] = str(sub_tmp)

    with _children_start_with_default_sigint():
        proc = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "scripts" / "run_scenario.py"),
                "--scenario",
                str(scenario_file),
                "--output",
                str(tmp_path / "out.json"),
                "--renode-test",
                str(fake_renode),
                "--quick",
            ],
            cwd=str(ROOT),
            env=tmp_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
    try:
        # The signal is sent once the audit step has launched renode-test.
        hang_guard = time.monotonic() + HANG_GUARD_S
        while not marker.is_file():
            assert proc.poll() is None, f"run_scenario exited before renode-test ran (rc={proc.returncode})"
            assert time.monotonic() < hang_guard, "the audit step never launched renode-test"
            time.sleep(0.05)
        created = list(sub_tmp.glob("tardigrade_scenario_*"))
        assert created, "renode-test ran without a scenario tempdir"

        os.kill(proc.pid, sig)
        proc.communicate(timeout=HANG_GUARD_S)
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=HANG_GUARD_S)
        # Nothing stops a renode-test whose audit was killed before it could.
        if marker.is_file():
            try:
                os.kill(int(marker.read_text(encoding="utf-8")), signal.SIGKILL)
            except OSError:
                pass

    assert proc.returncode == 128 + int(sig)
    leftovers = list(sub_tmp.glob("tardigrade_scenario_*"))
    assert leftovers == [], f"tempdir left behind after {sig}: {leftovers}"
    assert set(Path("/tmp").glob("tardigrade_scenario_*")) == before_dirs


# ---------------------------------------------------------------------------
# Item 357: tardigrade report --rejudge refuses --junit/--sarif/--html with report usage
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "flag,target",
    [
        ("--junit", "rj.xml"),
        ("--sarif", "rj.sarif"),
        ("--html", "rj.html"),
    ],
)
def test_item357_rejudge_refuses_format_flags_with_report_usage(
    tmp_path: Path, capsys, flag: str, target: str
) -> None:
    """Item 357: tardigrade report --rejudge refuses --junit/--sarif/--html with exit 2 and report usage."""
    dummy_report = tmp_path / "run.json"
    dummy_report.write_text("{}", encoding="utf-8")
    with pytest.raises(SystemExit) as exc_info:
        cli.main(
            [
                "report",
                "--rejudge",
                "--profile",
                str(ROOT / "profiles" / "naive_bare_copy.yaml"),
                str(dummy_report),
                "--output",
                str(tmp_path / "rejudged.json"),
                flag,
                str(tmp_path / target),
            ]
        )
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert "usage: tardigrade report" in err
    assert "--rejudge cannot be combined with --junit, --sarif, or --html" in err
    assert not (tmp_path / target).exists()

    help_text = cli.build_arg_parser()._subparsers_map["report"].format_help()
    assert "not with --rejudge" in help_text


# ---------------------------------------------------------------------------
# Item 358: Ceiling label upfront and measured rate + >1h warning after first chunks
# ---------------------------------------------------------------------------


def test_item358_upfront_estimate_labeled_as_ceiling_and_measured_rate_drives_warning(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    """Item 358: upfront estimate is labeled 'up to ... ceiling'; measured chunk rate drives ETA & >1h warning."""
    dummy_profile = SimpleNamespace(
        platform="platforms/cortex_m0_nvm.repl",
        update_sequence=[],
        fault_sweep=SimpleNamespace(run_duration="0.005"),
    )
    chosen = sweep._auto_execute_batch_points(
        profile=dummy_profile,
        evaluation_mode="state",
        fault_points=list(range(200)),
        fault_types_list=None,
        trace_file=None,
        trace_file_bin=None,
        max_batch_points=0,
    )
    assert chosen >= 1
    upfront_err = capsys.readouterr().err
    assert "up to " in upfront_err
    assert "ceiling" in upfront_err
    assert "total est" not in upfront_err
    # Multi-chunk sweeps defer the >1h warning until a measured chunk rate exists.
    assert "WARNING:" not in upfront_err

    # Simulate _run_batches_chunked with 2 chunks where chunk 1 takes 20s for 1 point
    # and 500 points remain -> measured 20.0 s/point, about 2h 47m remaining -> triggers >1h warning!
    clock = [100.0]

    def fake_monotonic():
        return clock[0]

    def fake_run_batch_with_fallback(**kwargs):
        pts = kwargs["fault_points"]
        clock[0] += 20.0 * len(pts)
        return [{"fault_at": fp, "boot_outcome": "success"} for fp in pts]

    monkeypatch.setattr(renode_runner.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(
        renode_runner, "_run_batch_with_fallback", fake_run_batch_with_fallback
    )

    fault_points = list(range(200))
    renode_runner._run_batches_chunked(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=dummy_profile,
        fault_points=fault_points,
        robot_vars=[],
        work_dir=tmp_path,
        renode_remote_server_dir="",
        max_batch_points=10,
    )
    chunk_err = capsys.readouterr().err
    assert "20.0 s/point, about " in chunk_err
    assert "remaining (10/200 points)" in chunk_err
    assert chunk_err.count("WARNING: Estimated remaining sweep runtime") == 1
    assert "exceeds 1 hour" in chunk_err


# ---------------------------------------------------------------------------
# Item 362: Getting-started bounded sweep matches 19 points and ~15 s
# ---------------------------------------------------------------------------


def test_item362_getting_started_bounded_sweep_point_count_and_runtime() -> None:
    """Item 362: getting-started bounded sweep command's exclusive range matches documented 19 points & ~15 s."""
    text = (ROOT / "docs" / "getting-started.md").read_text(encoding="utf-8")
    m = re.search(
        r"--fault-start\s+(\d+).*?--fault-end\s+(\d+)",
        text,
        re.DOTALL,
    )
    assert m is not None
    expected_points = int(m.group(2)) - int(m.group(1))
    assert expected_points == 19
    assert "19 power-loss points" in text
    assert "about 15 s" in text


# ---------------------------------------------------------------------------
# Item 363: Interrupt message counts live session Renode process stopped by close()
# ---------------------------------------------------------------------------


def test_item363_session_close_returns_true_when_stopping_live_process(
    tmp_path: Path,
) -> None:
    """Item 363: PersistentAuditSession.close(force=True) returns True when a live process was stopped."""
    sess = object.__new__(audit_session.PersistentAuditSession)
    sess._closed = False
    sess._stdout_fp = None
    sess._stderr_fp = None
    sess.bundle_dir = tmp_path / "bundle"
    sess.temp_root = tmp_path / "temp"
    sess.session_dir = tmp_path / "session"
    sess.bundle_dir.mkdir()
    sess.temp_root.mkdir()
    sess.session_dir.mkdir()
    sess._memory_sampler = None
    terminated = []

    class FakeLiveProc:
        pid = 999999

        def poll(self):
            return None

    sess._proc = FakeLiveProc()
    sess._stop_memory_sampler = lambda: None
    sess._terminate_proc = lambda graceful=True: terminated.append(graceful)

    assert sess.close(force=True) is True
    assert terminated == [True]
    # Calling close() a second time returns False (already closed).
    assert sess.close(force=True) is False


def test_item363_interrupt_counts_session_renode_process_not_zero(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    """Item 363: KeyboardInterrupt during persistent session reports 'stopped 1 Renode process', not 0."""
    profile_path = ROOT / "profiles" / "demo_mcuboot_offset_upgrade.yaml"
    output_path = tmp_path / "out.json"

    class FakeSession:
        def __init__(self, *args, **kwargs):
            self.closed = False

        def start(self):
            return None

        def run_calibration(self, *args, **kwargs):
            raise KeyboardInterrupt()

        def close(self, *, force: bool = False) -> bool:
            if self.closed:
                return False
            self.closed = True
            return True

    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda tool: tool)
    monkeypatch.setattr(audit_bootloader, "PersistentAuditSession", FakeSession)
    monkeypatch.setattr(
        audit_bootloader,
        "should_auto_discover_trigger",
        lambda profile, eval_mode: False,
    )
    monkeypatch.setattr(
        audit_bootloader,
        "validate_compiled_flash_map",
        lambda profile, repo_root: {"status": "ok"},
    )
    monkeypatch.setattr(
        audit_bootloader,
        "calibrate_flash_timing",
        lambda **kwargs: (kwargs["robot_vars"], None),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--output",
            str(output_path),
            "--repo-root",
            str(ROOT),
            "--quick",
        ],
    )
    rc = audit_bootloader.main()
    err = capsys.readouterr().err
    assert rc == 128 + int(signal.SIGINT)
    assert "interrupted; stopped 1 Renode process" in err
    assert "stopped 0 Renode" not in err
