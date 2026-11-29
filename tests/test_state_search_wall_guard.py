# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import json
from pathlib import Path
import signal
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import renode_runner
from recovery_search import RecoveryStateExplorer
from recovery_state import PersistentState, merge_operation_traces


def trace(*values):
    return merge_operation_traces([
        {"write_index": index, "offset": 0, "width": 1, "value": value}
        for index, value in enumerate(values, 1)
    ], [])


def search(seconds, boot_times, check_times=(), *, deeper=False):
    now = [0]
    calls = []
    boot_times = iter(boot_times)
    check_times = iter(check_times)

    def boot(_state, _chain, generation):
        calls.append("boot")
        now[0] += next(boot_times)
        return {"boot_outcome": "success"}, trace(10, 20, 30) if deeper and generation == 1 else ()

    def check(*_):
        calls.append("cross_check")
        now[0] += next(check_times)
        return {"matched": True}

    explorer = RecoveryStateExplorer(
        PersistentState.from_bytes(b"\xff"), trace(1, 2, 3, 4),
        first_cuts=(0,) if deeper else (0, 1, 2, 3), max_cuts=2,
        max_new_states=10, max_wall_time_s=seconds, clock=lambda: now[0],
        boot_state=boot, cross_check_every=1, cross_check=check,
    )
    return explorer, calls


def test_boot_admission_uses_the_slowest_sample_and_keeps_the_pending_visit():
    explorer, calls = search(9, [5, 1, 1, 1])
    results, summary = explorer.run()

    assert calls == ["boot"]
    assert len(results) == 1
    assert summary["stopped_reason"] == "max_wall_time_s"
    assert summary["elapsed_s"] == 5
    assert len(explorer.checkpoint({})["pending_visits"]) == 1

    # A slower historical sample still matters after a faster boot. Work
    # estimated to take exactly the remaining budget is admitted.
    explorer, calls = search(10, [5, 1, 1, 1])
    results, summary = explorer.run()
    assert len(results) == len(calls) == 2
    assert summary["elapsed_s"] == 6
    assert summary["stopped_reason"] == "max_wall_time_s"


def test_cross_check_requires_its_own_measured_time():
    explorer, calls = search(11, [2, 1, 1], [5, 5], deeper=True)
    results, summary = explorer.run()

    assert calls == ["boot", "cross_check", "boot"]
    assert len(results) == 2
    assert summary["cross_checks_passed"] == 1
    assert summary["stopped_reason"] == "max_wall_time_s"
    assert summary["elapsed_s"] == 8


def test_boot_is_rechecked_after_live_check_and_resumes_the_pending_visit():
    explorer, calls = search(9, [3, 3], [7], deeper=True)
    results, summary = explorer.run()

    assert calls == ["boot", "cross_check"]
    assert len(results) == 1
    assert summary["stopped_reason"] == "max_wall_time_s"
    checkpoint = json.loads(json.dumps(explorer.checkpoint({})))
    assert checkpoint["longest_work_s"] == {"boot": 3, "cross_check": 7}

    resumed, calls = search(20, [3, 3], [1, 1], deeper=True)
    resumed.restore(checkpoint, {})
    rows, summary = resumed.run()
    assert calls == ["cross_check", "boot", "cross_check", "boot"]
    assert summary["complete"]
    assert summary["cross_checks_passed"] == 2
    assert summary["longest_work_s"] == {"boot": 3, "cross_check": 7}
    assert [row["recovery_state_search"]["resume_origin"] for row in rows] == [
        "before_resume", "after_resume", "after_resume",
    ]


def test_restored_boot_duration_blocks_an_undersized_resume_budget():
    explorer, _ = search(8, [5, 1, 1, 1])
    explorer.run()
    checkpoint = json.loads(json.dumps(explorer.checkpoint({})))

    resumed, calls = search(1, [1, 1, 1])
    resumed.restore(checkpoint, {})
    rows, summary = resumed.run()
    assert calls == []
    assert len(rows) == 1
    assert summary["stopped_reason"] == "max_wall_time_s"


def test_saves_are_spaced_by_write_cost_and_capped_at_a_share_of_wall_time():
    from recovery_checkpoint import CheckpointCadence

    cadence = CheckpointCadence()
    assert cadence.due(0.0, 0)
    cadence.saved(0.0, 0.5, 0)
    assert not cadence.due(10.0, 0)
    # The first boot result is saved without waiting for the interval.
    assert cadence.due(10.0, 1)
    cadence.saved(10.0, 10.5, 1)
    assert not cadence.due(40.4, 2)
    assert cadence.due(40.5, 2)

    # The third save costs eight times the one before it. Spacing alone
    # would allow the next after 76 seconds. The five seconds written so far
    # and four more fit one twentieth of the wall time only from 176 s on.
    cadence.saved(40.5, 44.5, 2)
    assert not cadence.due(120.5, 900)
    assert not cadence.due(175.9, 900)
    assert cadence.due(176.0, 900)
    assert cadence.report()["interval_s"] == 131.5
    cadence.saved(176.0, 180.0, 900)
    assert cadence.total_s / 180.0 == 0.05

    # Equal costs settle at nineteen seconds of search per second written.
    assert not cadence.due(255.9, 950)
    assert cadence.due(256.0, 950)

    # The final save is counted without moving the recurring schedule.
    cadence.saved(260.0, 266.0)
    assert cadence.saved_at == 180.0
    assert cadence.report() == {
        "count": 5, "write_s": 15.0, "longest_write_s": 6.0, "wall_s": 266.0,
        "interval_s": 234.0,
    }

    # A resumed search starts from the duration stored in its checkpoint.
    resumed = CheckpointCadence(write_s=10.0)
    assert resumed.report() == {"count": 0, "write_s": 0.0, "longest_write_s": 0.0}
    assert resumed.due(50.0, 7)
    resumed.saved(50.0, 62.0, 7)
    assert not resumed.due(517.9, 8)
    assert resumed.due(518.0, 8)


def test_partial_report_refers_to_checkpoint_rows():
    from recovery_checkpoint import partial_report

    explorer, _ = search(100, [1, 1, 1, 1])
    explorer.run()
    explorer.summary["coverage_by_boot"] = [{"boot_index": index} for index in range(4)]
    report = partial_report(
        explorer.summary, "report.checkpoint.json", len(explorer.results), 4.0004,
        explorer.budget.longest_s,
    )

    assert "runtime_sweep_results" not in report
    assert report["runtime_sweep_results_source"] == {
        "path": "report.checkpoint.json", "key": "results", "rows": 4,
    }
    summary = report["summary"]["runtime_sweep"]["recovery_state_search"]
    assert summary["states_booted"] == 4
    assert summary["stopped_reason"] == "in_progress" and not summary["complete"]
    assert summary["elapsed_s"] == 4.0
    assert summary["longest_work_s"] == {"boot": 1, "cross_check": 0.0}
    # Per-boot lists stay in the checkpoint.
    assert "coverage_by_boot" not in summary and "corpus" not in summary
    assert not report["summary"]["runtime_sweep"]["campaign_complete"]


def test_snapshot_writer_shares_equal_chunks_without_hashing_their_bytes(monkeypatch):
    import recovery_checkpoint
    from recovery_state import RegionState

    class Chunk(bytes):
        def __hash__(self):
            raise AssertionError("chunk bytes were hashed")

    size = PersistentState.from_bytes(b"\xff").regions[0].chunk_size
    erased, written = b"\xff" * size, b"\x01" * size
    encoded = []

    def encode(value):
        encoded.append(bytes(value))
        return value.hex()

    monkeypatch.setattr(recovery_checkpoint, "_encode_bytes", encode, raising=False)
    shared = Chunk(erased)
    first = PersistentState([RegionState("nvm", 0, [shared, Chunk(erased), Chunk(written)], size)])
    second = PersistentState([RegionState("nvm", 0, [shared, Chunk(written), Chunk(written)], size)])
    assert first.regions[0].chunks[0] is shared

    writer = recovery_checkpoint.SnapshotWriter()
    identities = [writer.reference(first), writer.reference(second)]

    # Equal contents share one stored chunk. A chunk object seen before is
    # not encoded again.
    assert writer.chunks == [erased.hex(), written.hex()]
    assert [writer.states[identity]["regions"][0][3] for identity in identities] == [
        [0, 0, 1], [0, 1, 1],
    ]
    assert encoded == [erased, erased, written, written, written]


def test_progress_is_reported_only_before_work_that_can_start():
    explorer, calls = search(5, [5, 1, 1, 1])
    reported = []
    _, summary = explorer.run(reported.append)

    assert calls == ["boot"]
    assert summary["stopped_reason"] == "max_wall_time_s"
    # One report precedes the frame expansion and one the boot. The expired
    # budget gets none, as the final snapshot follows at once.
    assert reported == [0, 0]


def test_snapshot_taken_before_corpus_replay_resumes_with_the_replay():
    from chain_keys import cut_keys

    operations = trace(0x10, 0x20)
    keys = cut_keys(operations, [("target", "boot_go"), ("other", "boot_go")], 0, ())
    operations = tuple(
        dict(operation, corpus_key=key) for operation, key in zip(operations, keys)
    )

    def corpus_search():
        return RecoveryStateExplorer(
            PersistentState.from_bytes(b"\xff"), operations, first_cuts=(0, 1),
            max_cuts=2, max_new_states=10, max_wall_time_s=30, clock=lambda: 1.0,
            boot_state=lambda *_: ({"boot_outcome": "success", "signals": {}}, ()),
            corpus_entries=[{"id": "saved", "keys": [keys[0]]}],
            corpus_replay_max_entries=1,
        )

    saved = json.loads(json.dumps(corpus_search().checkpoint({}, 0.0)))
    assert saved["corpus_replayed"] is False
    resumed = corpus_search()
    resumed.restore(saved, {})
    _, summary = resumed.run()
    assert summary["corpus"]["replay_boots"] == 1

    # A snapshot taken after the replay keeps its boot out of the resume.
    replayed = corpus_search()
    replayed.budget.max_new_states = 0
    assert replayed.run()[1]["stopped_reason"] == "max_new_states"
    saved = json.loads(json.dumps(replayed.checkpoint({})))
    assert saved["corpus_replayed"] is True
    boots = []
    resumed = corpus_search()
    resumed.boot_state = lambda *_: boots.append(1) or ({"boot_outcome": "success"}, ())
    resumed.restore(saved, {})
    _, summary = resumed.run()
    assert summary["complete"] and summary["corpus"]["replay_boots"] == 1
    assert len(boots) == summary["states_booted"] - 1


def test_resume_allowance_covers_measured_checkpoint_loads_and_stays_finite():
    from recovery_checkpoint import resume_allowance_s

    # Bytes, then the slower of two measurements of parsing and restoring
    # that file inside Renode 1.17.0 and inside Renode 1.16.1.
    measured = [
        (31844836, 5.198, 5.003), (42767114, 6.574, 6.158), (75552383, 9.711, 8.471),
        (130203858, 17.012, 16.379), (239566784, 34.280, 32.723),
        (567854551, 68.001, 63.954),
    ]
    for size, *seconds in measured:
        assert resume_allowance_s(size) >= 3 * max(seconds)
        assert resume_allowance_s(size, 180.0) == 180.0 + resume_allowance_s(size)

    # A hang while loading a 1 GB checkpoint is still cut off within minutes.
    assert resume_allowance_s(0, 180.0) == 180.0
    assert resume_allowance_s(10 ** 9, 180.0) == 680.0


def test_search_guard_uses_new_allowance_then_kills_on_stale_progress(tmp_path, monkeypatch):
    progress = tmp_path / "progress.json"
    clock = [0.0]
    proc = Mock(pid=123, args=["renode-test"])

    def communicate(timeout=None):
        if timeout is None:
            return "partial stdout", ""
        clock[0] += timeout
        if clock[0] == 1.0:
            progress.write_text(json.dumps({"sequence": 1, "timeout_s": 8.0}))
        raise subprocess.TimeoutExpired(proc.args, timeout)

    proc.communicate.side_effect = communicate
    kill = Mock()
    monkeypatch.setattr(renode_runner.subprocess, "Popen", Mock(return_value=proc))
    monkeypatch.setattr(renode_runner.os, "killpg", kill)
    monkeypatch.setattr(renode_runner.time, "monotonic", lambda: clock[0])

    with pytest.raises(subprocess.TimeoutExpired) as exc:
        renode_runner.run_renode_subprocess(
            proc.args, cwd=str(tmp_path), env={}, timeout_s=2, progress_file=progress,
        )

    assert clock[0] == 9.0
    assert exc.value.timeout == 8.0
    assert exc.value.stdout == "partial stdout"
    kill.assert_called_once_with(123, signal.SIGKILL)


def test_only_the_search_batch_uses_the_progress_guard(tmp_path, monkeypatch):
    profile = SimpleNamespace(
        name="search",
        fault_sweep=SimpleNamespace(
            run_duration="4",
            phase2_fault=SimpleNamespace(
                state_search=SimpleNamespace(enabled=True, max_wall_time_s=901),
            ),
        ),
    )
    monkeypatch.setenv("OTA_RENODE_POINT_TIMEOUT_S", "30")
    monkeypatch.delenv("OTA_RENODE_ROBOT_TIMEOUT_MINUTES", raising=False)
    commands = []

    def run(cmd, *, cwd, env, timeout_s, **kwargs):
        commands.append((cmd, timeout_s, kwargs))
        path = next(arg.split(":", 1)[1] for arg in cmd if arg.startswith("RESULT_FILE:"))
        Path(path).write_text("[]")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(renode_runner, "run_renode_subprocess", run)
    for fault_type in ("rs", "w"):
        renode_runner.run_batch(
            repo_root=ROOT, renode_test="renode-test", robot_suite="suite.robot",
            profile=profile, fault_points=[0], fault_types_list=[fault_type],
            robot_vars=[], work_dir=tmp_path, renode_remote_server_dir="",
        )

    search_cmd, search_timeout, search_options = commands[0]
    assert "TEST_TIMEOUT:NONE" in search_cmd
    assert "STATE_SEARCH_GUARD_TIMEOUT_S:180.0" in search_cmd
    assert search_timeout == 180
    assert search_options["progress_file"].name == "state_search_progress.json"
    ordinary_cmd, _, ordinary_options = commands[1]
    assert "TEST_TIMEOUT:18 minutes" in ordinary_cmd
    assert ordinary_options == {}
