from __future__ import annotations

import json
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_bootloader  # noqa: E402
import audit_session  # noqa: E402
import profile_loader  # noqa: E402
import renode_runner  # noqa: E402
import sweep  # noqa: E402


def _write_minimal_profile(tmp_path: Path, name: str = "cleanup_test") -> Path:
    profile_path = tmp_path / f"{name}.yaml"
    profile_path.write_text(
        textwrap.dedent(
            f"""
            schema_version: 1
            name: {name}
            description: transient artifact cleanup test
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


def _find_transient_paths(root: Path) -> list[Path]:
    found: list[Path] = []
    for path in root.rglob("*"):
        if path.name in (".tmp", ".dotnet_bundle") or (
            path.name == "tmp" and path.parent.name == "audit_session"
        ):
            found.append(path)
    return found


def test_cleanup_transient_runtime_dirs_removes_nested_dirs_and_keeps_logs(tmp_path: Path) -> None:
    run_dir = tmp_path / "results" / "audit_runs" / "20261207T000000Z"
    transient_dirs = [
        run_dir / ".dotnet_bundle",
        run_dir / "point_1" / ".tmp",
        run_dir / "batch_0" / ".tmp",
        run_dir / "worker_0" / ".dotnet_bundle",
        run_dir / "worker_0" / "chunk_0000" / "batch_0" / ".tmp",
        run_dir / "state_search_worker_1" / ".tmp",
        run_dir / "state_search_worker_1" / ".dotnet_bundle",
        run_dir / "audit_session" / "tmp",
    ]
    for td in transient_dirs:
        td.mkdir(parents=True, exist_ok=True)
        (td / "junk.bin").write_bytes(b"transient")

    keep_files = [
        run_dir / "worker_0" / "chunk_0000" / "robot" / "output.xml",
        run_dir / "audit_session" / "session_stdout.log",
        run_dir / "audit_session" / "rf_results" / "log.html",
        run_dir / "report.json",
        run_dir / "custom_subdir" / "tmp" / "user_data.txt",
    ]
    for kf in keep_files:
        kf.parent.mkdir(parents=True, exist_ok=True)
        kf.write_text("keep", encoding="utf-8")

    removed = renode_runner.cleanup_transient_runtime_dirs(tmp_path / "results")
    assert removed == len(transient_dirs)
    assert _find_transient_paths(tmp_path / "results") == []
    for kf in keep_files:
        assert kf.is_file(), f"expected kept file {kf} to remain"


def test_run_single_point_and_run_batch_remove_tmp_when_keep_run_artifacts_enabled(tmp_path: Path) -> None:
    profile = profile_loader.load_profile(_write_minimal_profile(tmp_path))

    def fake_single(cmd, *, cwd, env, timeout_s):
        tmp_dir = Path(env["TMPDIR"])
        tmp_dir.mkdir(parents=True, exist_ok=True)
        (tmp_dir / "scratch.tmp").write_text("x", encoding="utf-8")
        rf_results = Path(cmd[cmd.index("--results-dir") + 1])
        rf_results.mkdir(parents=True, exist_ok=True)
        (rf_results / "log.html").write_text("ok", encoding="utf-8")
        result_var = next(
            cmd[i + 1]
            for i, tok in enumerate(cmd[:-1])
            if tok == "--variable" and cmd[i + 1].startswith("RESULT_FILE:")
        )
        Path(result_var.split(":", 1)[1]).write_text(
            json.dumps({
                "fault_at": 3,
                "fault_requested": 3,
                "fault_type": "w",
                "fault_injected": True,
                "boot_outcome": "success",
            }),
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    single_work = tmp_path / "single_work"
    with mock.patch("renode_runner.run_renode_subprocess", side_effect=fake_single):
        renode_runner.run_single_point(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            fault_at=3,
            robot_vars=[],
            work_dir=single_work,
            renode_remote_server_dir="",
            keep_run_artifacts=True,
        )

    assert not (single_work / "cleanup_test_fault_3" / ".tmp").exists()
    assert (single_work / "cleanup_test_fault_3" / "robot" / "log.html").is_file()

    def fake_batch(cmd, *, cwd, env, timeout_s):
        tmp_dir = Path(env["TMPDIR"])
        tmp_dir.mkdir(parents=True, exist_ok=True)
        (tmp_dir / "scratch.tmp").write_text("x", encoding="utf-8")
        rf_results = Path(cmd[cmd.index("--results-dir") + 1])
        rf_results.mkdir(parents=True, exist_ok=True)
        (rf_results / "log.html").write_text("ok", encoding="utf-8")
        result_var = next(
            cmd[i + 1]
            for i, tok in enumerate(cmd[:-1])
            if tok == "--variable" and cmd[i + 1].startswith("RESULT_FILE:")
        )
        Path(result_var.split(":", 1)[1]).write_text(
            json.dumps([
                {
                    "fault_at": 1,
                    "fault_requested": 1,
                    "fault_type": "w",
                    "fault_injected": True,
                    "boot_outcome": "success",
                },
                {
                    "fault_at": 2,
                    "fault_requested": 2,
                    "fault_type": "w",
                    "fault_injected": True,
                    "boot_outcome": "success",
                },
            ]),
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    batch_work = tmp_path / "batch_work"
    with mock.patch("renode_runner.run_renode_subprocess", side_effect=fake_batch):
        renode_runner.run_batch(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            fault_points=[1, 2],
            robot_vars=[],
            work_dir=batch_work,
            renode_remote_server_dir="",
            keep_run_artifacts=True,
        )

    assert not (batch_work / "cleanup_test_batch" / ".tmp").exists()
    assert (batch_work / "cleanup_test_batch" / "robot" / "log.html").is_file()


def test_persistent_audit_session_close_always_removes_bundle_and_tmp(tmp_path: Path) -> None:
    profile = profile_loader.load_profile(_write_minimal_profile(tmp_path))
    work_dir = tmp_path / "results" / "audit_runs" / "20261207T000001Z"
    work_dir.mkdir(parents=True, exist_ok=True)

    session = audit_session.PersistentAuditSession(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=profile,
        robot_vars=[],
        work_dir=work_dir,
        renode_remote_server_dir="",
        keep_run_artifacts=True,
    )
    (session.bundle_dir / "extracted.so").write_bytes(b"dotnet")
    (session.temp_root / "renode.tmp").write_bytes(b"tmp")
    (session.session_dir / "session_stdout.log").write_text("session ok\n", encoding="utf-8")
    (session.rf_results / "log.html").write_text("robot log\n", encoding="utf-8")

    session.close()

    assert not session.bundle_dir.exists()
    assert not session.temp_root.exists()
    assert (session.session_dir / "session_stdout.log").is_file()
    assert (session.rf_results / "log.html").is_file()
    assert _find_transient_paths(tmp_path / "results") == []


def test_multi_worker_sweep_keep_run_artifacts_leaves_zero_transient_dirs(tmp_path: Path) -> None:
    profile = profile_loader.load_profile(_write_minimal_profile(tmp_path))
    results_dir = tmp_path / "results"
    work_dir = results_dir / "audit_runs" / "20261207T000002Z"
    work_dir.mkdir(parents=True, exist_ok=True)

    def fake_worker(**kwargs):
        base_work_dir = Path(kwargs["work_dir_str"])
        worker_dir = base_work_dir / f"worker_{kwargs['worker_id']}"
        chunk_dir = worker_dir / "chunk_0000"
        (base_work_dir / ".dotnet_bundle").mkdir(parents=True, exist_ok=True)
        (worker_dir / ".dotnet_bundle").mkdir(parents=True, exist_ok=True)
        (worker_dir / ".tmp").mkdir(parents=True, exist_ok=True)
        (chunk_dir / "batch" / ".tmp").mkdir(parents=True, exist_ok=True)
        (chunk_dir / "robot").mkdir(parents=True, exist_ok=True)
        (chunk_dir / "robot" / "output.xml").write_text("<robot/>", encoding="utf-8")
        return [
            {
                "fault_at": fp,
                "fault_requested": fp,
                "fault_type": "w",
                "fault_injected": True,
                "boot_outcome": "hard_fault",
                "fault_class": "brick",
            }
            for fp in kwargs["fault_points"]
        ]

    class InlineFuture:
        def __init__(self, value):
            self._value = value

        def result(self):
            return self._value

    class InlineExecutor:
        def __init__(self, max_workers):
            self.max_workers = max_workers

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def submit(self, fn, *args, **kwargs):
            return InlineFuture(fn(*args, **kwargs))

    with (
        mock.patch("sweep._run_batch_worker", side_effect=fake_worker),
        mock.patch("sweep.ProcessPoolExecutor", InlineExecutor),
        mock.patch("sweep.as_completed", side_effect=lambda futs: list(futs)),
    ):
        results = sweep.run_runtime_sweep(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            fault_points=[1, 2, 3, 4],
            robot_vars=[],
            work_dir=work_dir,
            renode_remote_server_dir="",
            include_control=False,
            num_workers=2,
            keep_run_artifacts=True,
        )

    assert len(results) == 4
    assert _find_transient_paths(results_dir) == []
    assert (work_dir / "worker_0" / "chunk_0000" / "robot" / "output.xml").is_file()
    assert (work_dir / "worker_1" / "chunk_0000" / "robot" / "output.xml").is_file()


def test_audit_bootloader_main_keep_run_artifacts_cleans_nested_transient_dirs(tmp_path: Path) -> None:
    profile_path = _write_minimal_profile(tmp_path, name="audit_cleanup")
    results_dir = tmp_path / "results"
    report_path = results_dir / "report.json"

    def fake_cal(**kwargs):
        work_dir = Path(kwargs["work_dir"])
        (work_dir / ".dotnet_bundle").mkdir(parents=True, exist_ok=True)
        (work_dir / "point_cal" / ".tmp").mkdir(parents=True, exist_ok=True)
        (work_dir / "audit_session" / "tmp").mkdir(parents=True, exist_ok=True)
        (work_dir / "audit_session" / "session_stdout.log").write_text("cal ok\n", encoding="utf-8")
        trace_path = work_dir / "cal_writes.trace"
        trace_path.write_text(
            "write_index,flash_offset,value\n"
            "1,0x00000000,0x11223344\n"
            "2,0x00000004,0x55667788\n",
            encoding="utf-8",
        )
        return renode_runner.CalibrationResult(
            total_writes=2,
            total_erases=0,
            trace_file=str(trace_path),
            erase_trace_file=None,
            trace_file_bin=None,
            erase_trace_file_bin=None,
        )

    def fake_sweep(**kwargs):
        work_dir = Path(kwargs["work_dir"])
        (work_dir / "batch_0" / ".tmp").mkdir(parents=True, exist_ok=True)
        (work_dir / "worker_0" / ".tmp").mkdir(parents=True, exist_ok=True)
        (work_dir / "worker_0" / ".dotnet_bundle").mkdir(parents=True, exist_ok=True)
        (work_dir / "worker_0" / "robot").mkdir(parents=True, exist_ok=True)
        (work_dir / "worker_0" / "robot" / "log.html").write_text("kept", encoding="utf-8")
        return [
            {
                "is_control": True,
                "fault_at": -1,
                "fault_requested": -1,
                "fault_type": "control",
                "fault_injected": False,
                "boot_outcome": "success",
                "fault_class": "benign",
            },
            {
                "fault_at": 1,
                "fault_requested": 1,
                "fault_type": "w",
                "fault_injected": True,
                "boot_outcome": "success",
                "fault_class": "benign",
            },
        ]

    argv = [
        "audit_bootloader.py",
        "--profile", str(profile_path),
        "--repo-root", str(ROOT),
        "--results-dir", str(results_dir),
        "--keep-run-artifacts",
        "--output", str(report_path),
        "--evaluation-mode", "execute",
        "--fault-start", "1",
        "--fault-end", "2",
        "--no-trace-replay",
        "--no-assert-verdict",
    ]
    with (
        mock.patch.object(sys, "argv", argv),
        mock.patch("audit_bootloader.ensure_tool", return_value="/usr/bin/renode-test"),
        mock.patch("audit_bootloader.run_calibration", side_effect=fake_cal),
        mock.patch("audit_bootloader.run_runtime_sweep", side_effect=fake_sweep),
    ):
        rc = audit_bootloader.main()

    assert rc == 0
    assert report_path.is_file()
    assert _find_transient_paths(results_dir) == []
    assert list(results_dir.rglob("session_stdout.log"))
    assert list(results_dir.rglob("log.html"))


def test_audit_bootloader_main_cleans_transient_dirs_on_failure_too(tmp_path: Path) -> None:
    profile_path = _write_minimal_profile(tmp_path, name="audit_cleanup_fail")
    results_dir = tmp_path / "results"
    report_path = results_dir / "report.json"

    def failing_sweep(**kwargs):
        work_dir = Path(kwargs["work_dir"])
        (work_dir / ".dotnet_bundle").mkdir(parents=True, exist_ok=True)
        (work_dir / "batch_0" / ".tmp").mkdir(parents=True, exist_ok=True)
        (work_dir / "audit_session" / "tmp").mkdir(parents=True, exist_ok=True)
        (work_dir / "audit_session" / "session_stderr.log").write_text("boom\n", encoding="utf-8")
        raise RuntimeError("simulated infra crash")

    argv = [
        "audit_bootloader.py",
        "--profile", str(profile_path),
        "--repo-root", str(ROOT),
        "--results-dir", str(results_dir),
        "--keep-run-artifacts",
        "--output", str(report_path),
        "--fault-start", "1",
        "--fault-end", "2",
        "--no-trace-replay",
        "--no-assert-verdict",
    ]
    with (
        mock.patch.object(sys, "argv", argv),
        mock.patch("audit_bootloader.ensure_tool", return_value="/usr/bin/renode-test"),
        mock.patch("audit_bootloader.run_runtime_sweep", side_effect=failing_sweep),
    ):
        rc = audit_bootloader.main()

    assert rc != 0
    assert _find_transient_paths(results_dir) == []
    assert list(results_dir.rglob("session_stderr.log"))
