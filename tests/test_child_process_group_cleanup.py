# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""A command that is interrupted leaves none of the processes it started running.

Every test starts a stand-in for ``renode-test`` that publishes its PID and
then stays until the test releases it through a file. A stand-in that is still
running at the release records that it outlived the command under test, so no
test depends on how long a stop takes.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_session  # noqa: E402
import concurrent_state_search  # noqa: E402
import memory_telemetry  # noqa: E402
import process_cleanup  # noqa: E402
import renode_runner  # noqa: E402
from profile_loader import load_profile  # noqa: E402

PROFILE = ROOT / "profiles" / "naive_bare_copy.yaml"
ROBOT_SUITE = "tests/ota_fault_point.robot"

# Bound on a wait for another process to reach a state. It ends a run that
# hangs; a healthy run reaches the state long before, however loaded the host.
HANG_GUARD_S = 120.0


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


def _write_stand_in(path: Path, *, on_sigterm: str = "exit") -> SimpleNamespace:
    """Write an executable that stays until ``release`` exists.

    Each instance publishes ``started/<pid>``, complete, once it runs with its
    SIGTERM action in place: ``exit`` (the default action), ``ignore``, or
    ``record``, which publishes ``sigterm/<pid>`` and carries on. An instance
    that is still running when ``release`` appears publishes ``outlived/<pid>``
    and exits.
    """
    box = path.with_name(path.name + ".d")
    stand_in = SimpleNamespace(
        path=path,
        started=box / "started",
        sigterm=box / "sigterm",
        outlived=box / "outlived",
        release=box / "release",
    )
    for directory in (stand_in.started, stand_in.sigterm, stand_in.outlived):
        directory.mkdir(parents=True)
    sigterm_action = {
        "exit": "",
        "ignore": "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n",
        "record": "signal.signal(signal.SIGTERM, lambda *_: publish({sigterm!r}))\n".format(
            sigterm=str(stand_in.sigterm)
        ),
    }[on_sigterm]
    path.write_text(
        f"#!{sys.executable}\n"
        "import os, signal, time\n"
        "def publish(directory):\n"
        "    # The test lists the directory as soon as the name is visible.\n"
        "    tmp = os.path.join(directory, '.{}.tmp'.format(os.getpid()))\n"
        "    open(tmp, 'w').close()\n"
        "    os.replace(tmp, os.path.join(directory, str(os.getpid())))\n"
        + sigterm_action
        + f"publish({str(stand_in.started)!r})\n"
        f"while not os.path.exists({str(stand_in.release)!r}):\n"
        "    time.sleep(0.02)\n"
        f"publish({str(stand_in.outlived)!r})\n",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return stand_in


def _pids(directory: Path) -> list[int]:
    return sorted(int(entry.name) for entry in directory.iterdir() if entry.name.isdigit())


def _wait_for_first_pid(directory: Path, still_running) -> int:
    hang_guard = time.monotonic() + HANG_GUARD_S
    while not _pids(directory):
        assert still_running(), "the command ended before its stand-in got that far"
        assert time.monotonic() < hang_guard, f"nothing was published in {directory}"
        time.sleep(0.02)
    return _pids(directory)[0]


def _release_and_wait_until_gone(stand_in: SimpleNamespace, pids: list[int]) -> None:
    """Let every stand-in that is still running end, and wait for all of them."""
    stand_in.release.touch()
    hang_guard = time.monotonic() + HANG_GUARD_S
    for pid in pids:
        while True:
            try:
                # A stand-in the test process started itself has to be reaped.
                if os.waitpid(pid, os.WNOHANG)[0] == pid:
                    break
            except ChildProcessError:
                try:
                    os.kill(pid, 0)
                except OSError:
                    break
            assert time.monotonic() < hang_guard, f"stand-in {pid} did not end after its release"
            time.sleep(0.02)


def _interrupt_first_sample(monkeypatch) -> list[int]:
    """Raise KeyboardInterrupt from ProcessTreeSampler.start(), as a signal
    that arrives while the first sample is taken does. Returns the list that
    receives the PID each sampler was started for."""
    sampled: list[int] = []

    def start(self):
        sampled.append(self.pid)
        raise KeyboardInterrupt()

    monkeypatch.setattr(memory_telemetry.ProcessTreeSampler, "start", start)
    return sampled


@pytest.mark.parametrize(
    ("sig", "callers_registry"),
    [(signal.SIGTERM, False), (signal.SIGINT, True)],
    ids=["sigterm", "sigint_in_callers_registry"],
)
def test_run_scenario_stops_a_renode_test_that_outlasts_its_audit_step(
    tmp_path: Path, sig: int, callers_registry: bool
) -> None:
    """The audit step is killed while its renode-test still ignores SIGTERM.

    The scenario runner uses the process-group registry it was started with,
    or one of its own that it removes.
    """
    scenario_file = tmp_path / "scenario.yaml"
    scenario_file.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "name": "stubborn_renode_test",
                "base_profile": str(PROFILE),
                "steps": [{"id": "step1", "kind": "audit"}],
            }
        ),
        encoding="utf-8",
    )
    stand_in = _write_stand_in(tmp_path / "renode-test", on_sigterm="ignore")
    run_tmp = tmp_path / "tmp"
    run_tmp.mkdir()
    env = os.environ.copy()
    env["TMPDIR"] = str(run_tmp)
    registry = tmp_path / "registry"
    if callers_registry:
        registry.mkdir()
        env[process_cleanup.PGID_REGISTRY_ENV] = str(registry)
    else:
        env.pop(process_cleanup.PGID_REGISTRY_ENV, None)

    with _children_start_with_default_sigint():
        proc = subprocess.Popen(
            [
                sys.executable,
                str(SCRIPTS / "run_scenario.py"),
                "--scenario",
                str(scenario_file),
                "--output",
                str(tmp_path / "out.json"),
                "--renode-test",
                str(stand_in.path),
                "--quick",
            ],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
    try:
        # The signal is sent once renode-test runs with SIGTERM ignored.
        _wait_for_first_pid(stand_in.started, lambda: proc.poll() is None)
        os.kill(proc.pid, sig)
        _stdout, stderr = proc.communicate(timeout=HANG_GUARD_S)
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=HANG_GUARD_S)
        launched = _pids(stand_in.started)
        _release_and_wait_until_gone(stand_in, launched)

    assert proc.returncode == 128 + int(sig), stderr
    assert launched
    assert _pids(stand_in.outlived) == [], "renode-test was running after run_scenario exited"
    assert list(run_tmp.glob("tardigrade_scenario_*")) == []
    assert list(run_tmp.glob("tardigrade_pgids_*")) == []
    if callers_registry:
        assert list(registry.iterdir()) == []


def test_registry_entry_outlives_a_terminating_process_killed_during_the_grace_period(
    tmp_path: Path,
) -> None:
    registry = tmp_path / "registry"
    stand_in = _write_stand_in(tmp_path / "renode-test", on_sigterm="record")
    group = subprocess.Popen([str(stand_in.path)], start_new_session=True)
    terminator = None
    try:
        _wait_for_first_pid(stand_in.started, lambda: group.poll() is None)
        process_cleanup.register_child_pgid(group.pid, registry_dir=registry)
        entry = registry / f"{group.pid}.pgid"
        assert entry.is_file()

        # A second process starts stopping the registered groups and is killed
        # after its SIGTERM, before its grace period ends.
        terminator = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import sys\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "from pathlib import Path\n"
                "from process_cleanup import terminate_registered_process_groups\n"
                "terminate_registered_process_groups(Path(sys.argv[2]), grace_s=86400.0)\n",
                str(SCRIPTS),
                str(registry),
            ]
        )
        _wait_for_first_pid(stand_in.sigterm, lambda: terminator.poll() is None)
        terminator.kill()
        terminator.wait()

        assert group.poll() is None
        assert entry.is_file(), "the registry no longer names a group that is still running"

        # The process that shares the registry stops the group from the entry.
        assert process_cleanup.terminate_registered_process_groups(registry, grace_s=0.0) >= 1
        assert group.wait() == -signal.SIGKILL
        assert not entry.exists()
    finally:
        if terminator is not None and terminator.poll() is None:
            terminator.kill()
            terminator.wait()
        stand_in.release.touch()
        group.wait()
        process_cleanup.unregister_child_pgid(group.pid, registry_dir=registry)
    assert _pids(stand_in.outlived) == []


def test_run_renode_subprocess_stops_its_child_when_the_first_sample_is_interrupted(
    tmp_path: Path, monkeypatch
) -> None:
    stand_in = _write_stand_in(tmp_path / "renode-test")
    sampled = _interrupt_first_sample(monkeypatch)
    try:
        with pytest.raises(KeyboardInterrupt):
            renode_runner.run_renode_subprocess(
                [str(stand_in.path)],
                cwd=str(tmp_path),
                env=os.environ.copy(),
                timeout_s=None,
            )
    finally:
        _release_and_wait_until_gone(stand_in, sampled)
    assert len(sampled) == 1
    assert _pids(stand_in.outlived) == [], "the child was running after the interrupt propagated"


def test_audit_session_start_stops_its_child_when_the_first_sample_is_interrupted(
    tmp_path: Path, monkeypatch
) -> None:
    stand_in = _write_stand_in(tmp_path / "renode-test")
    sampled = _interrupt_first_sample(monkeypatch)
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    session = audit_session.PersistentAuditSession(
        repo_root=ROOT,
        renode_test=str(stand_in.path),
        robot_suite=ROBOT_SUITE,
        profile=load_profile(PROFILE),
        robot_vars=[],
        work_dir=work_dir,
    )
    try:
        with pytest.raises(KeyboardInterrupt):
            session.start()
    finally:
        _release_and_wait_until_gone(stand_in, sampled)
        session.close()
    assert len(sampled) == 1
    assert _pids(stand_in.outlived) == [], "the child was running after the interrupt propagated"


def test_state_search_worker_start_stops_its_child_when_registration_is_interrupted(
    tmp_path: Path, monkeypatch
) -> None:
    stand_in = _write_stand_in(tmp_path / "renode-test")
    worker = concurrent_state_search.RenodeStateSearchWorker(
        worker_id=1,
        repo_root=ROOT,
        renode_test=str(stand_in.path),
        robot_suite=ROBOT_SUITE,
        profile=load_profile(PROFILE),
        robot_vars=[],
        work_dir=tmp_path / "work",
        renode_remote_server_dir="",
    )
    launched: list[int] = []

    def interrupted(pgid, **_kwargs):
        launched.append(pgid)
        raise KeyboardInterrupt()

    monkeypatch.setattr(concurrent_state_search, "register_child_pgid", interrupted)
    try:
        with pytest.raises(KeyboardInterrupt):
            worker.start()
    finally:
        _release_and_wait_until_gone(stand_in, launched)
        worker.terminate()
    assert len(launched) == 1
    assert _pids(stand_in.outlived) == [], "the child was running after the interrupt propagated"
