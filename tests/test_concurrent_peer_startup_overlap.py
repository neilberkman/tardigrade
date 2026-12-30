# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import base64
import json
import sys
import tempfile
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


class _PolledWorker:
    """Stub worker that advances on the host's polls, never on elapsed time.

    Worker 0 is ready at once. A peer reports ready on the first ``poll_ready``
    after worker 0 has handed ``ready_after_boots`` boot results to the host,
    and never when that is ``None``. A boot result is handed over on the
    ``boot_polls``-th ``poll_boot`` after its ``submit_boot``. Each step is
    appended to ``events``, which all workers of one search share; the host
    drives every worker from one thread, so the list is the order of events.
    """

    def __init__(
        self,
        *,
        worker_id: int,
        td_path: Path,
        init_bin: Path,
        cal_json: Path,
        initial_identity: str,
        cal_ops: list,
        events: list,
        delivered_by_worker: dict,
        ready_after_boots: int | None = 0,
        boot_polls: int = 1,
        read_set_mode: bool = True,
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
        self._events = events
        self._delivered_by_worker = delivered_by_worker
        self._ready_after_boots = ready_after_boots
        self._boot_polls = max(1, int(boot_polls))
        self._read_set_mode = bool(read_set_mode)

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
        self._pending_result = None
        self._pending_polls_left = 0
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
            "startup_s": 0.0,
            "recovery_coverage_enabled": False,
            "phase2_wall_timeout_s": 60.0,
        }

    def start(self) -> None:
        self._events.append(("launch", self.worker_id))

    def _startup_finished(self) -> bool:
        if self.worker_id == 0:
            return True
        if self._ready_after_boots is None:
            return False
        return self._delivered_by_worker.get(0, 0) >= self._ready_after_boots

    def poll_ready(self, *, deadline=None, timeout_s=None):
        if self.ready_info is not None:
            return self.ready_info
        if self._startup_finished():
            self.ready_info = self._ready_payload()
            self._events.append(("ready", self.worker_id))
            return self.ready_info
        self._events.append(("still_starting", self.worker_id))
        # Hang guard: the host's own startup deadline, far beyond a healthy run.
        if deadline is not None and time.monotonic() >= deadline:
            raise WorkerInfrastructureError(
                f"worker {self.worker_id} startup timeout",
                worker_id=self.worker_id,
                error_kind="worker_timeout",
            )
        return None

    def wait_ready(self, timeout_s: float = 180.0):
        info = self.poll_ready()
        assert info is not None, (
            f"the host blocked on worker {self.worker_id}, which is still starting"
        )
        return info

    def run_preflight(self, samples, remaining_wall_s, *, on_wait=None):
        self._events.append(("preflight_start", self.worker_id))
        if on_wait is not None:
            on_wait()
        self._events.append(("preflight_done", self.worker_id))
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
        res, ops, base = _deterministic_boot(
            state, chain, generation, read_set_mode=self._read_set_mode
        )
        self._pending_result = (seq, res, ops, base, 0.001)
        self._pending_polls_left = self._boot_polls
        self._events.append(("boot_submitted", self.worker_id, self.submitted_boots))
        return seq

    def poll_boot(self):
        if self._pending_result is None:
            return None
        self._pending_polls_left -= 1
        if self._pending_polls_left > 0:
            return None
        payload = self._pending_result
        self._pending_result = None
        self._busy = False
        self.completed_boots += 1
        self._delivered_by_worker[self.worker_id] = self.completed_boots
        self._events.append(("boot_delivered", self.worker_id, self.completed_boots))
        return payload

    def submit_cross_check(self, *, state, chain, generation, operation, source_for=None, timeout_s=None) -> int:
        self._seq += 1
        seq = self._seq
        self._busy = True
        self.cross_checks_run += 1
        status = {"matched": True, "state_identity": state.identity_hex()}
        self._pending_cc_result = (seq, status, 0.005)
        return seq

    def poll_cross_check(self):
        payload = self._pending_cc_result
        if payload is not None:
            self._pending_cc_result = None
            self._busy = False
            return payload
        return None

    def run_cross_check(self, *, state, chain, generation, operation, source_for=None, on_wait=None, timeout_s=None):
        self.cross_checks_run += 1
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
    peer_ready_after_boots: int | None = 0,
    boot_polls: dict[int, int] | None = None,
    peer_identity_override: str | None = None,
    max_new_states: int = 16,
    cal_op_count: int = 10,
    cross_check_every: int = 3,
    determinism_preflight: int | None = 1,
    read_set_reuse: bool | None = True,
    created: list | None = None,
    events: list | None = None,
):
    """Run one search over stub workers; return its rows, the workers, and their event log.

    ``peer_ready_after_boots`` is the number of boot results worker 0 hands to
    the host before a peer reports ready; ``None`` keeps peers starting for the
    whole search. ``boot_polls`` maps a worker id to the number of host polls
    one of its boots takes. A caller that expects the search to raise passes
    its own ``created`` and ``events`` lists to read afterwards.
    """
    created = [] if created is None else created
    events = [] if events is None else events
    initial = _make_initial_state()
    cal_ops = _make_calibration_ops(cal_op_count)
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        init_bin = td_path / "initial_state.bin"
        init_bin.write_bytes(bytes(initial.materialize()["nvm"]))
        cal_json = td_path / "calibration_operations.json"
        cal_json.write_text(json.dumps({"operations": cal_ops}), encoding="utf-8")

        delivered_by_worker: dict[int, int] = {}

        def _factory(**kw):
            wid = int(kw["worker_id"])
            ident = (
                peer_identity_override
                if (wid > 0 and peer_identity_override is not None)
                else initial.identity_hex()
            )
            w = _PolledWorker(
                worker_id=wid,
                td_path=td_path,
                init_bin=init_bin,
                cal_json=cal_json,
                initial_identity=ident,
                cal_ops=cal_ops,
                events=events,
                delivered_by_worker=delivered_by_worker,
                ready_after_boots=peer_ready_after_boots,
                boot_polls=(boot_polls or {}).get(wid, 1),
                read_set_mode=read_set_reuse is not False,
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
            "workers": num_workers,
        }
        if determinism_preflight is not None:
            ss_cfg["determinism_preflight"] = determinism_preflight
        if read_set_reuse is not None:
            ss_cfg["read_set_reuse"] = {"enabled": read_set_reuse}
        ss_b64 = base64.b64encode(json.dumps(ss_cfg).encode("utf-8")).decode("ascii")
        fake_profile = mock.MagicMock()
        fake_profile.name = "peer_overlap_test"
        fake_profile.fault_sweep.phase2_fault.state_search = RecoveryStateSearchConfig(
            enabled=True, workers=num_workers
        )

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
        return rows, created, events


def test_peer_startup_overlaps_preflight_and_first_committed_state() -> None:
    """Acceptance test 1: first exploration state commits before peer 1 finishes startup."""
    # The peer finishes starting only after worker 0 has handed its first boot
    # result to the host. A host that waited for the peer before the preflight
    # or before the first state would never get there.
    rows, workers, events = _run_scenario(
        num_workers=2,
        peer_ready_after_boots=1,
        max_new_states=18,
    )
    assert len(workers) == 2
    w1 = workers[1]
    peer_launched = events.index(("launch", 1))
    preflight_started = events.index(("preflight_start", 0))
    preflight_done = events.index(("preflight_done", 0))
    first_state_done = events.index(("boot_delivered", 0, 1))
    peer_ready = events.index(("ready", 1))

    # The peer was launched before the preflight, was polled during it while
    # still starting, and became ready only after the first state.
    assert peer_launched < preflight_started
    assert ("still_starting", 1) in events[preflight_started:preflight_done]
    assert preflight_done < first_state_done < peer_ready
    assert ("still_starting", 1) in events[preflight_done:first_state_done]
    # Once ready, peer 1 is admitted and contributes boots to the frontier.
    assert events.index(("boot_submitted", 1, 1)) > peer_ready
    assert w1.completed_boots > 0
    util = rows[0]["recovery_state_search_summary"]["worker_utilization"]
    assert util["workers"] == 2
    assert util["workers_used"] == 2


def test_lazy_peer_admission_matches_serial_and_all_ready_results_exactly() -> None:
    """Acceptance test 2: states, reuse, cross-checks, and published corpus match exactly."""
    rows_serial, _, _ = _run_scenario(
        num_workers=1,
        max_new_states=14,
        cross_check_every=3,
        read_set_reuse=True,
    )
    rows_eager, workers_eager, events_eager = _run_scenario(
        num_workers=2,
        peer_ready_after_boots=0,
        max_new_states=14,
        cross_check_every=3,
        read_set_reuse=True,
    )
    # The peer joins after two states, and its boots take one host poll where
    # worker 0's take three, so its results reach the host ahead of worker 0's.
    rows_overlap, workers_overlap, events_overlap = _run_scenario(
        num_workers=2,
        peer_ready_after_boots=2,
        boot_polls={0: 3, 1: 1},
        max_new_states=14,
        cross_check_every=3,
        read_set_reuse=True,
    )
    assert events_eager.index(("ready", 1)) < events_eager.index(("boot_submitted", 0, 1))
    assert workers_eager[1].completed_boots > 0
    assert events_overlap.index(("boot_delivered", 0, 2)) < events_overlap.index(("ready", 1))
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
    workers: list[_PolledWorker] = []
    events: list[tuple] = []
    with pytest.raises(WorkerInfrastructureError) as excinfo:
        _run_scenario(
            num_workers=2,
            peer_ready_after_boots=1,
            peer_identity_override="f" * 64,
            max_new_states=16,
            cross_check_every=0,
            determinism_preflight=None,
            read_set_reuse=None,
            created=workers,
            events=events,
        )

    assert excinfo.value.error_kind == "worker_state_divergence"
    assert excinfo.value.worker_id == 1
    assert len(workers) == 2
    # Worker 0 was exploring when the peer reported its state.
    assert events.index(("boot_delivered", 0, 1)) < events.index(("ready", 1))
    assert workers[1].submitted_boots == 0
    assert workers[0].terminated is True
    assert workers[1].terminated is True


def test_short_search_terminates_unready_peer_without_blocking() -> None:
    """When search finishes before a slow peer starts, teardown terminates it immediately."""
    # The peer never finishes starting. The search returns anyway: neither the
    # run nor the teardown waits for it.
    rows, workers, events = _run_scenario(
        num_workers=2,
        peer_ready_after_boots=None,
        max_new_states=4,
        cal_op_count=4,
        cross_check_every=0,
    )
    assert len(workers) == 2
    assert ("still_starting", 1) in events
    assert ("ready", 1) not in events
    assert workers[0].shutdown_called is True
    assert workers[1].shutdown_called is False
    assert workers[1].terminated is True
    util = rows[0]["recovery_state_search_summary"]["worker_utilization"]
    assert util["workers"] == 2
    assert util["workers_used"] == 1
    assert len(util["per_worker"]) == 2
