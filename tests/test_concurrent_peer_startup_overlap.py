# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import base64
import json
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from chain_corpus import corpus_text, empty_corpus, update_corpus  # noqa: E402
from concurrent_state_search import (  # noqa: E402
    WorkerInfrastructureError,
    run_concurrent_state_search,
)
from profile_loader import RecoveryStateSearchConfig  # noqa: E402
from read_set_reuse import compute_state_delta_from_bytes  # noqa: E402
from recovery_state import PersistentState, apply_completed_operation  # noqa: E402


def _make_initial_state(size: int = 256, base: int = 0x10100000) -> PersistentState:
    return PersistentState.from_bytes(
        bytearray([0x00] * size), name="nvm", base_address=base
    )


def _write_op(index: int, offset: int, value: int, width: int = 4):
    return {
        "kind": "write",
        "operation": "write",
        "write_index": index + 1,
        "operation_index": index,
        "trace_sequence": index,
        "region": "nvm",
        "offset": offset,
        "width": width,
        "value": value,
        "completed_value": value,
        "pc": "0x10000010",
        "call_context": "0x10000010@0x1000{:04X}".format(index),
    }


def _make_calibration_ops(count: int = 10):
    return [_write_op(i, i * 16, 0x22220000 + i) for i in range(count)]


def _deterministic_boot(state: PersistentState, chain, generation: int, *, read_set_mode: bool = True):
    first_idx = int(chain[0]["operation_index"]) if chain else 0
    raw = bytearray(state.materialize()["nvm"])
    head_word = int.from_bytes(bytes(raw[0:4]), "little")
    tail_word = int.from_bytes(bytes(raw[first_idx * 16 : first_idx * 16 + 4]), "little")
    outcome = "no_boot" if (first_idx % 5 == 4) else "success"
    fault_class = "brick" if outcome == "no_boot" else "clean"
    ops = []
    if generation == 1 and outcome == "success":
        ops = [_write_op(0, ((first_idx + 1) * 16) % 240, (head_word ^ tail_word ^ 0xA5A5) & 0xFFFFFFFF)]
    final_raw = bytearray(raw)
    if ops:
        s_next = apply_completed_operation(state, ops[0])
        final_raw = bytearray(s_next.materialize()["nvm"])
    res = {
        "boot_outcome": outcome,
        "fault_class": fault_class,
        "fault_injected": True,
        "fault_at": first_idx,
        "fault_type": "rs",
        "signals": {},
        "recovery_coverage": [0x10000000 + (first_idx % 3) * 4],
    }
    if read_set_mode:
        delta = compute_state_delta_from_bytes(state, {"nvm": bytes(final_raw)})
        res["_read_set_observation"] = {
            "read_spans": [(0, 32)],
            "write_delta": delta,
            "final_state": {"nvm": bytes(final_raw)},
            "read_tracking_complete": True,
        }
    return res, ops, state


class _AsyncTimingWorker:
    """Stub worker supporting non-blocking poll_ready() with configurable startup delay."""

    def __init__(
        self,
        *,
        worker_id: int,
        td_path: Path,
        init_bin: Path,
        cal_json: Path,
        initial_identity: str,
        cal_ops: list,
        startup_delay_s: float = 0.0,
        boot_delay_s: float = 0.02,
        read_set_mode: bool = True,
        on_boot_done=None,
    ) -> None:
        self.worker_id = int(worker_id)
        self.worker_dir = td_path / f"w_{worker_id}"
        self.worker_dir.mkdir(exist_ok=True)
        self.bundle_dir = None
        self._audit_session = None
        self._init_bin = init_bin
        self._cal_json = cal_json
        self._initial_identity = initial_identity
        self._cal_ops = cal_ops
        self._startup_delay_s = float(startup_delay_s)
        self._boot_delay_s = float(boot_delay_s)
        self._read_set_mode = bool(read_set_mode)
        self._on_boot_done = on_boot_done

        self.launch_t: float = 0.0
        self.ready_t: float = 0.0
        self.startup_s: float = 0.0
        self.ready_info = None
        self.flash_base = 0x10100000
        self.submitted_boots: int = 0
        self.completed_boots: int = 0
        self.cross_checks_run: int = 0
        self.configure_calls: list[str] = []
        self.shutdown_called: bool = False
        self.terminated: bool = False

        self._seq = 0
        self._pending_lock = threading.Lock()
        self._pending_result = None
        self._pending_error = None
        self._pending_cc_result = None
        self._busy = False

    def _ready_payload(self):
        return {
            "ok": True,
            "initial_state_file": str(self._init_bin),
            "initial_state_identity": self._initial_identity,
            "initial_state_uncorrectable_words": [],
            "calibration_operations_file": str(self._cal_json),
            "total_writes": len(self._cal_ops),
            "total_erases": 0,
            "flash_base": 0x10100000,
            "flash_size": 256,
            "page_size": 256,
            "erase_fill": 0xFF,
            "effective_backend_kind": "mram",
            "effective_program_unit": 4,
            "torn_word_mode": "corrupted",
            "torn_word_choices": [],
            "torn_word_seed": 7,
            "torn_word_point_modes": [],
            "slot_ranges": {"exec": [0x10100000, 0x10100100]},
            "metadata_regions": [],
            "bootloader_region": None,
            "initial_coverage": [],
            "deferred_tracking_base": False,
            "recovery_tracking_start_address": None,
            "recovery_tracking_start_effective": 0,
            "backend_kind": "mram",
            "write_site_status": {},
            "read_set_observability": {"complete": True},
            "stimulus_setup_static_parts": [],
            "stimulus_setup_gen_sensitive": False,
            "renode_version": "1.17.1",
            "image_loads": [],
            "resolved_volatile_regions": None,
            "startup_s": self._startup_delay_s,
            "recovery_coverage_enabled": False,
            "phase2_wall_timeout_s": 60.0,
        }

    def start(self) -> None:
        self.launch_t = time.monotonic()

    def poll_ready(self, *, deadline=None, timeout_s=None):
        if self.ready_info is not None:
            return self.ready_info
        now = time.monotonic()
        if now - self.launch_t >= self._startup_delay_s:
            self.ready_t = now
            self.startup_s = max(self._startup_delay_s, now - self.launch_t)
            self.ready_info = self._ready_payload()
            return self.ready_info
        if deadline is not None and now >= deadline:
            raise WorkerInfrastructureError(
                f"worker {self.worker_id} startup timeout",
                worker_id=self.worker_id,
                error_kind="worker_timeout",
            )
        return None

    def wait_ready(self, timeout_s: float = 180.0):
        deadline = time.monotonic() + float(timeout_s)
        while True:
            info = self.poll_ready(deadline=deadline, timeout_s=timeout_s)
            if info is not None:
                return info
            time.sleep(0.005)

    def run_preflight(self, samples, remaining_wall_s, *, on_wait=None):
        time.sleep(0.02)
        if on_wait is not None:
            on_wait()
        return {
            "ok": True,
            "preflight": [{"parity": True}],
            "coverage_selection": None,
            "failure": None,
            "preflight_exhausted": False,
            "elapsed_s": 0.02,
        }

    def configure_coverage(self, mechanism, timeout_s: float = 30.0):
        self.configure_calls.append(mechanism)
        return mechanism

    def is_busy(self) -> bool:
        return self._busy

    def submit_boot(self, *, state, chain, generation, **_kw) -> int:
        self._seq += 1
        seq = self._seq
        self.submitted_boots += 1
        self._busy = True

        def _work():
            try:
                if self._boot_delay_s > 0:
                    time.sleep(self._boot_delay_s)
                res, ops, base = _deterministic_boot(
                    state, chain, generation, read_set_mode=self._read_set_mode
                )
                now = time.monotonic()
                with self._pending_lock:
                    self._pending_result = (
                        seq,
                        res,
                        ops,
                        base,
                        max(0.001, self._boot_delay_s),
                    )
                if self._on_boot_done is not None:
                    self._on_boot_done(self.worker_id, now)
            except BaseException as exc:
                with self._pending_lock:
                    self._pending_error = exc

        threading.Thread(target=_work, daemon=True).start()
        return seq

    def poll_boot(self):
        with self._pending_lock:
            if self._pending_error is not None:
                err = self._pending_error
                self._pending_error = None
                self._busy = False
                raise err
            payload = self._pending_result
            if payload is not None:
                self._pending_result = None
                self._busy = False
                self.completed_boots += 1
                return payload
        return None

    def submit_cross_check(self, *, state, chain, generation, operation, source_for=None) -> int:
        self._seq += 1
        seq = self._seq
        self._busy = True
        self.cross_checks_run += 1

        def _work():
            time.sleep(0.005)
            status = {"matched": True, "state_identity": state.identity_hex()}
            with self._pending_lock:
                self._pending_cc_result = (seq, status, 0.005)

        threading.Thread(target=_work, daemon=True).start()
        return seq

    def poll_cross_check(self):
        with self._pending_lock:
            payload = self._pending_cc_result
            if payload is not None:
                self._pending_cc_result = None
                self._busy = False
                return payload
        return None

    def run_cross_check(self, *, state, chain, generation, operation, source_for=None, on_wait=None):
        self.cross_checks_run += 1
        time.sleep(0.005)
        if on_wait is not None:
            on_wait()
        return {"matched": True, "state_identity": state.identity_hex()}

    def shutdown(self):
        self.shutdown_called = True
        return None

    def terminate(self):
        self.terminated = True


def _run_scenario(
    *,
    num_workers: int,
    peer_startup_delay_s: float,
    boot_delay_s: float = 0.025,
    peer_identity_override: str | None = None,
    max_new_states: int = 16,
    cal_op_count: int = 10,
    cross_check_every: int = 3,
    read_set_reuse: bool = True,
):
    initial = _make_initial_state()
    cal_ops = _make_calibration_ops(cal_op_count)
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        init_bin = td_path / "initial_state.bin"
        init_bin.write_bytes(bytes(initial.materialize()["nvm"]))
        cal_json = td_path / "calibration_operations.json"
        cal_json.write_text(json.dumps({"operations": cal_ops}), encoding="utf-8")

        created: list[_AsyncTimingWorker] = []
        commit_events: list[tuple[int, float]] = []

        def _factory(**kw):
            wid = int(kw["worker_id"])
            ident = (
                peer_identity_override
                if (wid > 0 and peer_identity_override is not None)
                else initial.identity_hex()
            )
            w = _AsyncTimingWorker(
                worker_id=wid,
                td_path=td_path,
                init_bin=init_bin,
                cal_json=cal_json,
                initial_identity=ident,
                cal_ops=cal_ops,
                startup_delay_s=0.0 if wid == 0 else peer_startup_delay_s,
                boot_delay_s=boot_delay_s,
                read_set_mode=read_set_reuse,
                on_boot_done=lambda worker_id, ts: commit_events.append((worker_id, ts)),
            )
            created.append(w)
            return w

        ss_cfg = {
            "enabled": True,
            "first_cuts": {"mode": "all"},
            "max_cuts": 2,
            "max_new_states": max_new_states,
            "max_wall_time_s": 60.0,
            "cross_check_every": cross_check_every,
            "determinism_preflight": 1,
            "workers": num_workers,
            "read_set_reuse": {"enabled": read_set_reuse},
        }
        ss_b64 = base64.b64encode(json.dumps(ss_cfg).encode("utf-8")).decode("ascii")
        fake_profile = mock.MagicMock()
        fake_profile.name = "peer_overlap_test"
        fake_profile.fault_sweep.phase2_fault.state_search = RecoveryStateSearchConfig(
            enabled=True, workers=num_workers
        )

        search_started_t = time.monotonic()
        with mock.patch(
            "concurrent_state_search.RenodeStateSearchWorker",
            side_effect=_factory,
        ):
            rows = run_concurrent_state_search(
                repo_root=td_path,
                renode_test="renode-test",
                robot_suite="tests/ota_fault_point.robot",
                profile=fake_profile,
                robot_vars=["PHASE2_STATE_SEARCH_B64:" + ss_b64],
                work_dir=td_path,
                renode_remote_server_dir="",
                num_workers=num_workers,
            )
        return rows, created, search_started_t, commit_events


def test_peer_startup_overlaps_preflight_and_first_committed_state() -> None:
    """Acceptance test 1: first exploration state commits before peer 1 finishes startup."""
    rows, workers, control_end_t, commit_events = _run_scenario(
        num_workers=2,
        peer_startup_delay_s=0.35,
        boot_delay_s=0.03,
        max_new_states=18,
    )
    assert len(workers) == 2
    assert len(commit_events) > 0
    w1 = workers[1]
    assert w1.ready_t > w1.launch_t
    peer_startup_s = w1.ready_t - w1.launch_t
    first_commit_t = commit_events[0][1]
    time_to_first_state = first_commit_t - control_end_t

    assert time_to_first_state < peer_startup_s
    assert first_commit_t < w1.ready_t
    # Once ready, peer 1 is admitted and contributes boots to the frontier.
    assert w1.completed_boots > 0
    util = rows[0]["recovery_state_search_summary"]["worker_utilization"]
    assert util["workers"] == 2
    assert util["workers_used"] == 2


def test_lazy_peer_admission_matches_serial_and_all_ready_results_exactly() -> None:
    """Acceptance test 2: states, reuse, cross-checks, and published corpus match exactly."""
    rows_serial, _, _, _ = _run_scenario(
        num_workers=1,
        peer_startup_delay_s=0.0,
        boot_delay_s=0.01,
        max_new_states=14,
        cross_check_every=3,
        read_set_reuse=True,
    )
    rows_eager, _, _, _ = _run_scenario(
        num_workers=2,
        peer_startup_delay_s=0.0,
        boot_delay_s=0.01,
        max_new_states=14,
        cross_check_every=3,
        read_set_reuse=True,
    )
    rows_overlap, workers_overlap, _, _ = _run_scenario(
        num_workers=2,
        peer_startup_delay_s=0.10,
        boot_delay_s=0.02,
        max_new_states=14,
        cross_check_every=3,
        read_set_reuse=True,
    )
    assert workers_overlap[1].completed_boots > 0

    def _signature(rows):
        summary = rows[0]["recovery_state_search_summary"]
        states = [
            (
                r["recovery_state_search"]["state_identity"],
                r["boot_outcome"],
                r["fault_class"],
            )
            for r in rows
            if isinstance(r.get("recovery_state_search"), dict)
        ]
        rs = summary.get("read_set_reuse") or {}
        corpus, _ = update_corpus(empty_corpus(), rows, [])
        return {
            "states": states,
            "states_booted": summary.get("states_booted"),
            "cross_checks_run": summary.get("cross_checks_run"),
            "reused_boots": rs.get("reused_boots"),
            "unique_boots": rs.get("unique_boots"),
            "corpus_yaml": corpus_text(corpus),
        }

    sig_serial = _signature(rows_serial)
    sig_eager = _signature(rows_eager)
    sig_overlap = _signature(rows_overlap)
    assert sig_overlap == sig_serial
    assert sig_eager == sig_serial


def test_diverging_peer_caught_before_taking_any_state() -> None:
    """Acceptance test 3: peer with diverging initial_state_identity fails before taking any state."""
    created_holder: list[_AsyncTimingWorker] = []
    initial = _make_initial_state()
    cal_ops = _make_calibration_ops(10)
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        init_bin = td_path / "initial_state.bin"
        init_bin.write_bytes(bytes(initial.materialize()["nvm"]))
        cal_json = td_path / "calibration_operations.json"
        cal_json.write_text(json.dumps({"operations": cal_ops}), encoding="utf-8")

        def _factory(**kw):
            wid = int(kw["worker_id"])
            w = _AsyncTimingWorker(
                worker_id=wid,
                td_path=td_path,
                init_bin=init_bin,
                cal_json=cal_json,
                initial_identity=initial.identity_hex() if wid == 0 else "f" * 64,
                cal_ops=cal_ops,
                startup_delay_s=0.0 if wid == 0 else 0.08,
                boot_delay_s=0.04,
            )
            created_holder.append(w)
            return w

        ss_cfg = {
            "enabled": True,
            "first_cuts": {"mode": "all"},
            "max_cuts": 2,
            "max_new_states": 16,
            "max_wall_time_s": 60.0,
            "cross_check_every": 0,
            "workers": 2,
        }
        ss_b64 = base64.b64encode(json.dumps(ss_cfg).encode("utf-8")).decode("ascii")
        fake_profile = mock.MagicMock()
        fake_profile.name = "diverge_test"
        fake_profile.fault_sweep.phase2_fault.state_search = RecoveryStateSearchConfig(
            enabled=True, workers=2
        )

        with mock.patch(
            "concurrent_state_search.RenodeStateSearchWorker",
            side_effect=_factory,
        ):
            with pytest.raises(WorkerInfrastructureError) as excinfo:
                run_concurrent_state_search(
                    repo_root=td_path,
                    renode_test="renode-test",
                    robot_suite="tests/ota_fault_point.robot",
                    profile=fake_profile,
                    robot_vars=["PHASE2_STATE_SEARCH_B64:" + ss_b64],
                    work_dir=td_path,
                    renode_remote_server_dir="",
                    num_workers=2,
                )

    assert excinfo.value.error_kind == "worker_state_divergence"
    assert excinfo.value.worker_id == 1
    assert len(created_holder) == 2
    assert created_holder[1].submitted_boots == 0
    assert created_holder[0].terminated is True
    assert created_holder[1].terminated is True


def test_short_search_terminates_unready_peer_without_blocking() -> None:
    """When search finishes before a slow peer starts, teardown terminates it immediately."""
    t0 = time.monotonic()
    rows, workers, _, _ = _run_scenario(
        num_workers=2,
        peer_startup_delay_s=30.0,
        boot_delay_s=0.005,
        max_new_states=4,
        cal_op_count=4,
        cross_check_every=0,
    )
    elapsed = time.monotonic() - t0
    assert elapsed < 5.0
    assert len(workers) == 2
    assert workers[0].shutdown_called is True
    assert workers[1].shutdown_called is False
    assert workers[1].terminated is True
    util = rows[0]["recovery_state_search_summary"]["worker_utilization"]
    assert util["workers"] == 2
    assert util["workers_used"] == 1
    assert len(util["per_worker"]) == 2
