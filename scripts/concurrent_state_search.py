# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Concurrent multi-worker recovery state search coordinator.

Runs N persistent Renode emulator workers concurrently under a single host
RecoveryStateExplorer, dispatching independent frontier states in parallel
and committing results strictly in canonical serial order so report rows,
reuse decisions, and corpus deltas are byte-identical to a serial run.
"""

from __future__ import annotations

import base64
import copy
import inspect
import json
import math
import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from boot_time_breakdown import add_emulator_start_to_breakdown
from chain_keys import entry_id as chain_entry_id
from first_cut_states import compute_first_cut_states, draw_torn_word_for_point
from memory_telemetry import (
    RunMemoryTracker,
    detect_cgroup_oom_kill,
    format_oom_kill_error,
    read_cgroup_oom_kill_count,
)
from process_cleanup import (
    format_robot_failure_summary,
    register_child_pgid,
    unregister_child_pgid,
)
from read_set_reuse import _deserialize_delta, compute_immutable_region_digest
from compact_trace import compact_trace
from compact_trace import configure_spill as configure_trace_spill
from compact_trace import discard_spill as discard_trace_spill
from recovery_checkpoint import (
    CheckpointCadence,
    IncrementalCheckpointWriter,
    cleanup_checkpoint_journal,
    compact_checkpoint_file,
    load_checkpoint_file,
    partial_report,
    resume_allowance_s,
    trace_json_digest,
    write_checkpoint_json,
)
from recovery_search import (
    POINT_BUDGET_REPLAY_REASON,
    RecoverySearchError,
    RecoveryStateExplorer,
    SearchWallTimeReached,
    _PrefixWalker,
    build_first_cut_selection_error_result,
    format_cut,
    select_first_cut_operations,
)
from recovery_state import PersistentState, apply_interrupted_operation
from recovery_trace_comparison import RecoveryTraceMismatch, compare_recovery_traces
from renode_runner import (
    RenodeTimeoutError,
    attach_peripheral_compile_vars,
    configured_renode_point_budget,
    externalize_large_runtime_payloads,
    merge_robot_vars,
    parse_renode_point_timeout,
    parse_renode_robot_timeout_minutes,
    prepare_renode_command,
    prepare_run_environment,
    profile_robot_timeout_minutes,
    timed_suite_minutes,
)


class WorkerInfrastructureError(RuntimeError):
    """Raised when a concurrent state-search worker crashes, times out, or errors."""

    def __init__(
        self,
        message: str,
        *,
        worker_id: Optional[int] = None,
        error_kind: str = "worker_crash",
        exit_status: Optional[int] = None,
        exited_while_idle: bool = False,
        worker_utilization: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.worker_id = worker_id
        self.error_kind = error_kind
        self.exit_status = exit_status
        self.exited_while_idle = exited_while_idle
        self.worker_utilization = worker_utilization


def _atomic_write_json(path: Path, payload: Any) -> None:
    tmp = path.with_name("{}.tmp.{}".format(path.name, os.getpid()))
    try:
        with open(tmp, "w", encoding="utf-8") as stream:
            write_checkpoint_json(stream, payload, default=str)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _atomic_write_bytes(path: Path, raw: bytes) -> None:
    tmp = path.with_name("{}.tmp.{}".format(path.name, os.getpid()))
    try:
        with open(tmp, "wb") as stream:
            stream.write(raw)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _generation_torn_word_mode(
    operation: Dict[str, Any],
    generation: int,
    active_mode: str,
    active_choices: Sequence[Tuple[str, int]],
    active_seed: int,
    point_modes: Dict[Tuple[str, int], str],
) -> str:
    operation_kind = str(
        operation.get("kind") or operation.get("operation") or "write"
    ).strip().lower()
    lookup_kind = "erase" if operation_kind in ("erase", "e") else "program"
    if int(generation) == 1:
        planned = (point_modes or {}).get((lookup_kind, int(operation["operation_index"])))
        if planned is not None:
            return str(planned)
    if not active_choices:
        return active_mode
    return draw_torn_word_for_point(
        int(operation["operation_index"]),
        active_choices,
        active_seed,
        operation_kind,
    )


def _boot_cache_key(
    state: PersistentState,
    chain: Sequence[Dict[str, Any]],
    generation: int,
    corpus_replay: bool,
    record_read_set: bool,
    corpus_replay_needs_trace: Optional[bool] = None,
) -> Tuple[Any, ...]:
    chain_sig = tuple(
        (
            str(cut.get("operation", "")),
            int(cut.get("operation_index", 0)),
            str(cut.get("address", "")),
        )
        for cut in (chain or ())
    )
    return (
        state.identity_hex(),
        int(generation),
        bool(corpus_replay),
        corpus_replay_needs_trace if corpus_replay else None,
        bool(record_read_set),
        chain_sig,
    )


def _deserialize_worker_read_set_obs(
    raw_obs: Optional[Dict[str, Any]],
    flash_base: int,
) -> Optional[Dict[str, Any]]:
    if not isinstance(raw_obs, dict):
        return None
    obs: Dict[str, Any] = {}
    for key in ("complete", "incomplete_reason", "untracked_regions", "has_recovery_trace"):
        if key in raw_obs:
            obs[key] = raw_obs[key]
    for span_key in ("spans_by_region", "written_spans_by_region"):
        if raw_obs.get(span_key) is not None:
            obs[span_key] = {
                str(r): tuple((int(s), int(e)) for s, e in spans)
                for r, spans in raw_obs[span_key].items()
            }
    if raw_obs.get("final_state_delta") is not None:
        obs["final_state_delta"] = _deserialize_delta(raw_obs["final_state_delta"])
    final_file = raw_obs.get("final_state_file")
    if final_file:
        fp = Path(final_file)
        try:
            raw_bytes = bytearray(fp.read_bytes())
        finally:
            try:
                fp.unlink()
            except OSError:
                pass
        marks = [
            (str(item[0]), int(item[1]))
            for item in (raw_obs.get("final_state_uncorrectable_words") or ())
        ]
        obs["final_state"] = PersistentState.from_bytes(
            raw_bytes,
            name="nvm",
            base_address=int(flash_base),
            uncorrectable_words=marks,
        )
    return obs


def _merge_worker_snapshot_summaries(
    summaries: Sequence[Optional[Dict[str, Any]]],
) -> Optional[Dict[str, Any]]:
    active_list = [s for s in summaries if isinstance(s, dict) and s.get("requested")]
    if not active_list:
        return None
    first = copy.deepcopy(active_list[0])
    snapshot_boots = sum(int(s.get("snapshot_boots", 0) or 0) for s in active_list)
    cold_boots = sum(int(s.get("cold_boots", 0) or 0) for s in active_list)
    ver_run = sum(int(s.get("verifications_run", 0) or 0) for s in active_list)
    ver_pass = sum(int(s.get("verifications_passed", 0) or 0) for s in active_list)
    ver_fail = sum(int(s.get("verifications_failed", 0) or 0) for s in active_list)
    fu_snapshot_boots = sum(
        int(s.get("followup_snapshot_boots", 0) or 0) for s in active_list
    )
    fu_cold_boots = sum(
        int(s.get("followup_cold_boots", 0) or 0) for s in active_list
    )
    fu_ver_run = sum(
        int(s.get("followup_verifications_run", 0) or 0) for s in active_list
    )
    fu_ver_pass = sum(
        int(s.get("followup_verifications_passed", 0) or 0) for s in active_list
    )
    fu_ver_fail = sum(
        int(s.get("followup_verifications_failed", 0) or 0) for s in active_list
    )
    fu_fallback_any = any(bool(s.get("followup_fallback_to_cold")) for s in active_list)
    fu_fallback_reason = next(
        (
            s.get("followup_fallback_reason")
            for s in active_list
            if s.get("followup_fallback_reason")
        ),
        None,
    )
    fu_refused_reason = next(
        (
            s.get("followup_refused_reason")
            for s in active_list
            if s.get("followup_refused_reason")
        ),
        None,
    )
    fu_snapshot_point = next(
        (
            s.get("followup_snapshot_point")
            for s in active_list
            if s.get("followup_snapshot_point") is not None
        ),
        None,
    )
    fu_earliest_read = next(
        (
            s.get("followup_earliest_read")
            for s in active_list
            if s.get("followup_earliest_read") is not None
        ),
        None,
    )
    fu_last_mismatch = next(
        (
            s.get("followup_last_mismatch")
            for s in active_list
            if s.get("followup_last_mismatch") is not None
        ),
        None,
    )
    capture_wall_s = sum(float(s.get("capture_wall_s", 0.0) or 0.0) for s in active_list)
    verification_wall_s = sum(
        float(s.get("verification_wall_s", 0.0) or 0.0) for s in active_list
    )
    fallback_any = any(bool(s.get("fallback_to_cold")) for s in active_list)
    fallback_reason = next(
        (s.get("fallback_reason") for s in active_list if s.get("fallback_reason")),
        None,
    )
    refused_reason = next(
        (s.get("refused_reason") for s in active_list if s.get("refused_reason")),
        None,
    )
    earliest_read = next(
        (s.get("earliest_read") for s in active_list if s.get("earliest_read") is not None),
        None,
    )
    snapshot_point = next(
        (s.get("snapshot_point") for s in active_list if s.get("snapshot_point") is not None),
        None,
    )
    last_mismatch = next(
        (s.get("last_mismatch") for s in active_list if s.get("last_mismatch") is not None),
        None,
    )
    fu_enabled = bool(first.get("followup_cycles_enabled", False))
    merged = {
        "requested": True,
        "active": bool(
            any(bool(s.get("active")) for s in active_list) and not fallback_any
        ),
        "scope": first.get(
            "scope", "cycle_0_and_followup" if fu_enabled else "cycle_0_only"
        ),
        "mode": first.get("mode", "auto"),
        "configured_address": first.get("configured_address"),
        "fallback_to_cold": fallback_any,
        "fallback_reason": fallback_reason,
        "refused_reason": refused_reason,
        "earliest_read": copy.deepcopy(earliest_read),
        "snapshot_point": copy.deepcopy(snapshot_point),
        "variants_captured": max(int(s.get("variants_captured", 0) or 0) for s in active_list),
        "variants_refused": max(int(s.get("variants_refused", 0) or 0) for s in active_list),
        "snapshot_boots": snapshot_boots,
        "cold_boots": cold_boots,
        "verify_every": int(first.get("verify_every", 10) or 10),
        "verifications_run": ver_run,
        "verifications_passed": ver_pass,
        "verifications_failed": ver_fail,
        "followup_cycles_enabled": fu_enabled,
        "followup_active": bool(
            any(bool(s.get("followup_active")) for s in active_list)
            and not fu_fallback_any
            and not fallback_any
        ),
        "followup_fallback_to_cold": fu_fallback_any,
        "followup_fallback_reason": fu_fallback_reason,
        "followup_refused_reason": fu_refused_reason,
        "followup_snapshot_point": copy.deepcopy(fu_snapshot_point),
        "followup_variants_captured": max(
            int(s.get("followup_variants_captured", 0) or 0) for s in active_list
        ),
        "followup_variants_refused": max(
            int(s.get("followup_variants_refused", 0) or 0) for s in active_list
        ),
        "followup_snapshot_boots": fu_snapshot_boots,
        "followup_cold_boots": fu_cold_boots,
        "followup_verifications_run": fu_ver_run,
        "followup_verifications_passed": fu_ver_pass,
        "followup_verifications_failed": fu_ver_fail,
        "capture_wall_s": round(capture_wall_s, 6),
        "verification_wall_s": round(verification_wall_s, 6),
    }
    if first.get("observed_persistent_ranges"):
        merged["observed_persistent_ranges"] = copy.deepcopy(
            first["observed_persistent_ranges"]
        )
    if first.get("immutable_region_sha256"):
        merged["immutable_region_sha256"] = str(first["immutable_region_sha256"])
    if last_mismatch is not None:
        merged["last_mismatch"] = copy.deepcopy(last_mismatch)
    if fu_earliest_read is not None:
        merged["followup_earliest_read"] = copy.deepcopy(fu_earliest_read)
    if fu_last_mismatch is not None:
        merged["followup_last_mismatch"] = copy.deepcopy(fu_last_mismatch)
    return merged


class StateSearchWorkerInterface:
    """Minimal worker contract implemented by Renode workers and test fakes."""

    worker_id: int
    startup_s: float = 0.0

    def is_busy(self) -> bool:
        raise NotImplementedError

    def submit_boot(
        self,
        *,
        state: PersistentState,
        chain: Sequence[Dict[str, Any]],
        generation: int,
        observe_trace: bool = False,
        corpus_replay: bool = False,
        record_read_set: bool = False,
        capture_final_state: bool = False,
        allow_snapshot_start: bool = True,
    ) -> int:
        raise NotImplementedError

    def poll_boot(self) -> Optional[Tuple[int, Dict[str, Any], List[Dict[str, Any]], PersistentState, float]]:
        """Return ``(seq, result, operations, trace_base, boot_wall_s)`` or None.

        Raises ``WorkerInfrastructureError`` on worker crash, timeout, or IPC error.
        """
        raise NotImplementedError

    def poll_idle_exit(self) -> Optional[Dict[str, Any]]:
        """Check whether an idle worker process has exited unexpectedly."""
        return None

    def exit_info(self) -> Optional[Dict[str, Any]]:
        """Return recorded exit status / OOM classification metadata, if observed."""
        return None

    def exit_error(self) -> Optional[WorkerInfrastructureError]:
        """Return the classified WorkerInfrastructureError for an unexpected exit, if any."""
        return None

    def shutdown(self) -> Optional[Dict[str, Any]]:
        return None

    def terminate(self) -> None:
        pass


class ConcurrentBootCoordinator:
    """Schedules independent frontier states across N workers with serial commit order.

    Every boot committed into ``RecoveryStateExplorer`` is consumed in the
    explorer's exact deterministic serial order. Speculative prefetches that
    become unnecessary (e.g., due to read-set reuse or search limits) are
    cleanly discarded without affecting report rows or reuse counts. Any worker
    crash or infrastructure error aborts all workers and propagates immediately.
    """

    def __init__(
        self,
        workers: Sequence[StateSearchWorkerInterface],
        *,
        all_workers: Optional[Sequence[StateSearchWorkerInterface]] = None,
        on_poll: Optional[Callable[[], None]] = None,
        poll_interval_s: float = 0.005,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not workers:
            raise ValueError("ConcurrentBootCoordinator requires at least one worker")
        self.workers: List[StateSearchWorkerInterface] = list(workers)
        self._all_workers: List[StateSearchWorkerInterface] = (
            list(all_workers) if all_workers is not None else list(workers)
        )
        for w in self.workers:
            if w not in self._all_workers:
                self._all_workers.append(w)
        self._on_poll: Optional[Callable[[], None]] = on_poll
        self.poll_interval_s = float(poll_interval_s)
        self.clock = clock
        self._in_flight: Dict[int, Tuple[Tuple[Any, ...], int, float]] = {}
        self._in_flight_cc: Dict[int, Tuple[int, float]] = {}
        self._external_busy: set[int] = set()
        self._completed_cc_wall_s: float = 0.0
        self._key_to_worker: Dict[Tuple[Any, ...], int] = {}
        self._completed: Dict[
            Tuple[Any, ...],
            Tuple[int, Dict[str, Any], List[Dict[str, Any]], PersistentState],
        ] = {}
        self._completed_boot_s: Dict[Tuple[Any, ...], float] = {}
        self._per_worker: Dict[int, Dict[str, Any]] = {
            w.worker_id: {
                "worker_id": int(w.worker_id),
                "startup_s": round(float(getattr(w, "startup_s", 0.0) or 0.0), 6),
                "boots_completed": 0,
                "boots_committed": 0,
                "replay_boots_completed": 0,
                "speculative_boots_discarded": 0,
                "active_s": 0.0,
            }
            for w in self._all_workers
        }
        self._started_at: Optional[float] = None
        self._first_error: Optional[BaseException] = None
        self._idle_exits: List[Tuple[StateSearchWorkerInterface, Dict[str, Any]]] = []

    def admit_worker(self, worker: StateSearchWorkerInterface) -> None:
        """Admit a newly ready peer worker so it can begin taking work."""
        if worker not in self._all_workers:
            self._all_workers.append(worker)
        if worker.worker_id not in self._per_worker:
            self._per_worker[worker.worker_id] = {
                "worker_id": int(worker.worker_id),
                "startup_s": round(float(getattr(worker, "startup_s", 0.0) or 0.0), 6),
                "boots_completed": 0,
                "boots_committed": 0,
                "replay_boots_completed": 0,
                "speculative_boots_discarded": 0,
                "active_s": 0.0,
            }
        else:
            self._per_worker[worker.worker_id]["startup_s"] = round(
                float(getattr(worker, "startup_s", 0.0) or 0.0), 6
            )
        if worker not in self.workers:
            self.workers.append(worker)
            self.workers.sort(key=lambda w: int(w.worker_id))

    def start_window(self) -> None:
        self._started_at = self.clock()

    def _abort_all_workers(self) -> None:
        for worker in self._all_workers:
            try:
                worker.terminate()
            except Exception:
                pass

    def record_worker_exit(self, worker_id: int, info: Mapping[str, Any]) -> None:
        """Record observed exit status and OOM classification for ``worker_id``."""
        st = self._per_worker.get(int(worker_id))
        if st is None:
            return
        if "exit_status" in info:
            st["exit_status"] = info["exit_status"]
        if "exited_while_idle" in info:
            st["exited_while_idle"] = bool(info["exited_while_idle"])
        if "oom_killed" in info:
            st["oom_killed"] = bool(info["oom_killed"])
        if info.get("oom_kill_delta"):
            st["oom_kill_delta"] = int(info["oom_kill_delta"])
        if info.get("error_kind"):
            st["error_kind"] = str(info["error_kind"])

    def _fail_on_idle_worker_exit(self) -> None:
        """Fail the search when an idle worker's exit leaves it without a usable result.

        A worker that exited with a failure status while idle fails the search
        as soon as the exit is seen: the run is refused at shutdown for that
        exit anyway, so booting on with the surviving workers only produces a
        result that is thrown away. A search with no live worker left fails
        whatever the exit status was, because nothing can serve another boot.
        The error is the worker's own exit error when it has one (which keeps
        an OOM kill apart from a crash) and carries the per-worker statistics.
        """
        failed = [
            (worker, info)
            for worker, info in self._idle_exits
            if info.get("exit_status", 0) != 0
        ]
        if not failed and self.workers:
            return
        candidates = failed or self._idle_exits
        if candidates:
            # Prefer reporting an OOM kill over a generic crash when several exited.
            worker, info = next(
                (item for item in candidates if item[1].get("oom_killed")),
                candidates[0],
            )
            get_err = getattr(worker, "exit_error", None)
            err = (get_err() if callable(get_err) else None) or WorkerInfrastructureError(
                "worker {} exited unexpectedly while idle (rc={})".format(
                    worker.worker_id, info.get("exit_status")
                ),
                worker_id=worker.worker_id,
                error_kind=str(info.get("error_kind") or "worker_crash"),
                exit_status=info.get("exit_status"),
                exited_while_idle=True,
            )
        else:
            err = WorkerInfrastructureError(
                "no live state-search worker remains", error_kind="worker_crash"
            )
        worker_util = self.utilization_summary()
        if failed:
            worker_util["unexpected_worker_exits"] = [
                dict(item_info, worker_id=int(item_worker.worker_id))
                for item_worker, item_info in failed
            ]
        err.worker_utilization = worker_util
        self._first_error = err
        self._abort_all_workers()
        raise err

    def _poll_all(self) -> None:
        if self._first_error is not None:
            raise self._first_error
        if self._on_poll is not None:
            try:
                self._on_poll()
            except BaseException as exc:
                self._first_error = exc
                self._abort_all_workers()
                raise
        for worker in list(self.workers):
            wid = worker.worker_id
            if wid not in self._in_flight:
                if wid not in self._in_flight_cc and wid not in self._external_busy:
                    poll_idle = getattr(worker, "poll_idle_exit", None)
                    idle_exit = poll_idle() if callable(poll_idle) else None
                    if idle_exit is not None:
                        self.record_worker_exit(wid, idle_exit)
                        self._idle_exits.append((worker, dict(idle_exit)))
                        self.workers.remove(worker)
                continue
            try:
                done = worker.poll_boot()
            except BaseException as exc:
                self._first_error = exc
                self._abort_all_workers()
                raise
            if done is None:
                continue
            seq, result, ops, trace_base, boot_s = done
            key, expected_seq, started_t = self._in_flight.pop(wid)
            self._key_to_worker.pop(key, None)
            if seq != expected_seq:
                err = WorkerInfrastructureError(
                    "worker {} returned out-of-order response seq {} (expected {})".format(
                        wid, seq, expected_seq
                    ),
                    worker_id=wid,
                    error_kind="worker_protocol_error",
                )
                self._first_error = err
                self._abort_all_workers()
                raise err
            elapsed_wall = max(0.0, self.clock() - started_t)
            measured_active = float(boot_s) if boot_s and boot_s > 0 else elapsed_wall
            stats = self._per_worker[wid]
            stats["boots_completed"] += 1
            if isinstance(key, tuple) and key and key[0] == "corpus_replay":
                stats["replay_boots_completed"] += 1
            active_add = min(elapsed_wall, measured_active) if elapsed_wall > 0 else measured_active
            stats["active_s"] += active_add
            self._completed[key] = (wid, result, ops, trace_base)
            self._completed_boot_s[key] = active_add
        self._fail_on_idle_worker_exit()
        for worker in self.workers:
            wid = worker.worker_id
            if wid not in self._in_flight_cc:
                continue
            try:
                cc_done = worker.poll_cross_check()
            except BaseException as exc:
                self._first_error = exc
                self._abort_all_workers()
                raise
            if cc_done is None:
                continue
            seq, status, cc_s = cc_done
            expected_seq, started_t = self._in_flight_cc.pop(wid)
            if seq != expected_seq:
                err = WorkerInfrastructureError(
                    "worker {} returned out-of-order cross-check response seq {} (expected {})".format(
                        wid, seq, expected_seq
                    ),
                    worker_id=wid,
                    error_kind="worker_protocol_error",
                )
                self._first_error = err
                self._abort_all_workers()
                raise err
            if not isinstance(status, dict) or status.get("matched") is not True:
                err = WorkerInfrastructureError(
                    "worker {} cross-check returned no positive proof".format(wid),
                    worker_id=wid,
                    error_kind="worker_cross_check_error",
                )
                self._first_error = err
                self._abort_all_workers()
                raise err
            elapsed_wall = max(0.0, self.clock() - started_t)
            measured_active = float(cc_s) if cc_s and cc_s > 0 else elapsed_wall
            active_add = min(elapsed_wall, measured_active) if elapsed_wall > 0 else measured_active
            self._per_worker[wid]["active_s"] += active_add
            self._completed_cc_wall_s += active_add

    @property
    def completed_cc_wall_s(self) -> float:
        return self._completed_cc_wall_s

    def _idle_workers(self) -> List[StateSearchWorkerInterface]:
        return [
            w
            for w in self.workers
            if w.worker_id not in self._in_flight
            and w.worker_id not in self._in_flight_cc
            and w.worker_id not in self._external_busy
        ]

    def _submit_to_worker(
        self,
        worker: StateSearchWorkerInterface,
        key: Tuple[Any, ...],
        *,
        state: PersistentState,
        chain: Sequence[Dict[str, Any]],
        generation: int,
        observe_trace: bool = False,
        corpus_replay: bool = False,
        corpus_replay_needs_trace: Optional[bool] = None,
        record_read_set: bool = False,
        capture_final_state: bool = False,
        allow_snapshot_start: bool = True,
    ) -> None:
        if self._started_at is None:
            self._started_at = self.clock()
        try:
            submit_kwargs: Dict[str, Any] = {
                "state": state,
                "chain": chain,
                "generation": generation,
                "observe_trace": observe_trace,
                "corpus_replay": corpus_replay,
                "record_read_set": record_read_set,
                "capture_final_state": capture_final_state,
                "allow_snapshot_start": allow_snapshot_start,
            }
            if corpus_replay_needs_trace is not None:
                submit_kwargs["corpus_replay_needs_trace"] = corpus_replay_needs_trace
            seq = worker.submit_boot(**submit_kwargs)
        except BaseException as exc:
            self._first_error = exc
            self._abort_all_workers()
            raise
        self._in_flight[worker.worker_id] = (key, seq, self.clock())
        self._key_to_worker[key] = worker.worker_id

    def prefetch(self, explorer: RecoveryStateExplorer, selected: Any) -> None:
        """Dispatch up to N upcoming distinct frontier states onto idle workers."""
        self._poll_all()
        idle = self._idle_workers()
        if not idle:
            return
        corpus_replay = bool(getattr(explorer, "_corpus_replay_active", False))
        record_rs = bool(getattr(explorer, "_read_set_active", False))
        candidates = explorer.peek_independent_frontier_candidates(
            limit=len(self.workers) + len(self._completed) + len(self._in_flight),
            selected=selected,
        )
        for cand_state, cand_chain, cand_gen in candidates:
            if not idle:
                break
            key = _boot_cache_key(
                cand_state, cand_chain, cand_gen, corpus_replay, record_rs
            )
            if key in self._completed or key in self._key_to_worker:
                continue
            worker = idle.pop(0)
            self._submit_to_worker(
                worker,
                key,
                state=cand_state,
                chain=cand_chain,
                generation=cand_gen,
                corpus_replay=corpus_replay,
                record_read_set=record_rs,
                allow_snapshot_start=True,
            )

    def run_parallel_corpus_replay(
        self,
        explorer: RecoveryStateExplorer,
        started: float,
        prefix_dedup_enabled: bool,
        deeper_key_prefixes: Any,
        deeper_point_prefixes: Any,
        defer_entries: Callable[[Sequence[Any], str], None],
    ) -> int:
        """Replay independent corpus chains across all ready workers with serial commit order.

        Each chain's cuts always run in strict sequence (cut k+1 waits for cut k's
        recovery trace), shared non-final prefixes are coalesced when determinism
        is verified, newly admitted peer workers join replay as soon as ready, and
        all rows, traces, frames, coverage, and records commit in canonical serial
        order.
        """
        if self._started_at is None:
            self._started_at = self.clock()
        max_entries = int(explorer.corpus_replay_max_entries)
        all_entries = list(explorer.corpus_entries)
        window = all_entries[:max_entries]
        overflow = all_entries[max_entries:]
        records = explorer.summary["corpus"]["records"]

        entry_states: List[Dict[str, Any]] = []
        for ordinal, entry in enumerate(window):
            expected_cuts = len(entry.get("keys") or entry.get("point_ids") or ())
            entry_states.append({
                "ordinal": ordinal,
                "entry": entry,
                "expected_cuts": expected_cuts,
                "record": {
                    "entry_id": str(entry.get("id") or ""),
                    "status": "replayed",
                    "previous_outcome": entry.get("last_outcome"),
                    "resolutions": [],
                    "resolved_keys": [],
                },
                "operations": explorer.calibration_operations,
                "trace_base": explorer.initial_state,
                "chain": (),
                "next_cut": 0,
                "status": "ready_to_resolve" if expected_cuts > 0 else "finished",
                "pending_step": None,
                "steps": [],
                "commit_cut": 0,
                "final_result": None,
                "replay_wall_time_exhausted": False,
            })

        prefix_cache: Dict[Any, Dict[str, Any]] = {}
        claimed_prefixes: Dict[Any, Dict[str, Any]] = {}
        waiting_on_prefix: Dict[Any, List[Dict[str, Any]]] = {}
        in_flight_entries: Dict[Tuple[str, int, int], Tuple[Dict[str, Any], Dict[str, Any]]] = {}

        def _prepare_entry(est: Dict[str, Any]) -> None:
            while est["status"] == "ready_to_resolve":
                cut_index = est["next_cut"]
                if cut_index >= est["expected_cuts"]:
                    est["status"] = "finished"
                    return
                entry = est["entry"]
                position, resolution, requested_key = explorer._resolve_corpus_cut(
                    entry, cut_index, est["operations"]
                )
                public_resolution = dict(resolution)
                observed = public_resolution.pop("observed", None)
                if observed is not None:
                    public_resolution["observed_key"] = observed
                if position is None:
                    est["steps"].append({
                        "kind": "not_found",
                        "cut_index": cut_index,
                        "public_resolution": public_resolution,
                        "requested_key": requested_key,
                    })
                    est["next_cut"] = est["expected_cuts"]
                    est["status"] = "finished"
                    return
                observed_key = resolution["observed"]
                operation = est["operations"][position]
                walker = _PrefixWalker(
                    est["trace_base"], est["operations"], explorer.erase_fill
                )
                prefix, erases = walker.state_at(position)
                candidate = apply_interrupted_operation(
                    prefix,
                    operation,
                    backend_kind=explorer.backend_kind,
                    torn_word_mode=explorer._mode_for_cut(
                        operation, cut_index + 1, est["chain"]
                    ),
                    erase_fill=explorer.erase_fill,
                    corruption_seed=explorer.corruption_seed,
                    total_erases=erases,
                    page_size=explorer.page_size,
                    erase_geometry=explorer.erase_geometry,
                    program_unit=explorer.program_unit,
                )
                next_chain = est["chain"] + (format_cut(operation, explorer.flash_base),)
                is_final_cut = (cut_index + 1 == est["expected_cuts"])
                generation = cut_index + 1
                configured_prefix = (entry.get("keys") or ())[:cut_index + 1]
                resolved_so_far = [
                    s["observed"] for s in est["steps"] if "observed" in s
                ] + [observed_key]
                prefix_id = chain_entry_id(configured_prefix or resolved_so_far)
                point_prefix = tuple((entry.get("point_ids") or ())[:cut_index + 1])
                shared_deeper = bool(
                    prefix_dedup_enabled
                    and (
                        prefix_id in deeper_key_prefixes
                        or (point_prefix and point_prefix in deeper_point_prefixes)
                    )
                )
                if not is_final_cut or shared_deeper:
                    needs_trace = True
                elif explorer.replay_only or not explorer._reuse_corpus_states:
                    needs_trace = False
                elif explorer.order == "best_first":
                    needs_trace = True
                else:
                    needs_trace = generation < explorer.max_cuts
                prefix_key = None
                if prefix_dedup_enabled:
                    prefix_key = (
                        candidate.identity_hex(),
                        tuple(
                            (
                                str(c.get("operation", "")),
                                int(c.get("operation_index", 0)),
                                int(c.get("trace_sequence", 0)),
                                str(c.get("address", "")),
                            )
                            for c in next_chain
                        ),
                    )
                step_info = {
                    "cut_index": cut_index,
                    "candidate": candidate,
                    "chain": next_chain,
                    "operation": operation,
                    "is_final_cut": is_final_cut,
                    "generation": generation,
                    "configured_prefix": configured_prefix,
                    "prefix_id": prefix_id,
                    "needs_trace": needs_trace,
                    "prefix_key": prefix_key,
                    "public_resolution": public_resolution,
                    "observed": observed_key,
                }
                if prefix_dedup_enabled and not is_final_cut:
                    cached = prefix_cache.get(prefix_key)
                    claimed = claimed_prefixes.get(prefix_key)
                    earlier_claimed = (
                        claimed is not None and claimed["owner"][0] < est["ordinal"]
                    )
                    if (
                        cached is not None
                        and cached["producer_ordinal"] < est["ordinal"]
                        and not earlier_claimed
                        and (not needs_trace or cached["has_trace"])
                    ):
                        est["steps"].append({
                            "kind": "reused",
                            **step_info,
                            "cached": cached,
                        })
                        est["operations"] = cached["operations"]
                        est["trace_base"] = cached["trace_base"]
                        est["chain"] = next_chain
                        est["next_cut"] = cut_index + 1
                        continue
                    if earlier_claimed and (not needs_trace or claimed["has_trace"]):
                        est["pending_step"] = step_info
                        est["status"] = "waiting_prefix"
                        waiting_on_prefix.setdefault(prefix_key, []).append(est)
                        return
                if prefix_dedup_enabled and prefix_key is not None:
                    cached = prefix_cache.get(prefix_key)
                    claimed = claimed_prefixes.get(prefix_key)
                    cached_covers = (
                        cached is not None
                        and cached["producer_ordinal"] <= est["ordinal"]
                        and (not needs_trace or cached["has_trace"])
                    )
                    claimed_covers = (
                        claimed is not None
                        and claimed["owner"][0] <= est["ordinal"]
                        and (not needs_trace or claimed["has_trace"])
                    )
                    if not cached_covers and not claimed_covers:
                        claimed_prefixes[prefix_key] = {
                            "owner": (est["ordinal"], cut_index),
                            "has_trace": bool(needs_trace),
                        }
                est["pending_step"] = step_info
                est["status"] = "ready_to_dispatch"
                return

        def _harvest_completions() -> bool:
            harvested = False
            for dispatch_key, (est, step_info) in list(in_flight_entries.items()):
                if dispatch_key not in self._completed:
                    continue
                harvested = True
                in_flight_entries.pop(dispatch_key)
                wid, result, raw_ops, trace_base = self._completed.pop(dispatch_key)
                boot_elapsed_s = self._completed_boot_s.pop(dispatch_key, 0.0)
                normalized_ops = explorer._normalize_trace(raw_ops)
                # A boot the point budget cut off has a truncated trace: the
                # entry's next cut is not resolved in it and no other entry
                # reuses it as its prefix.
                budget_truncated = explorer._result_timed_out_by_point_budget(result)
                est["steps"].append({
                    "kind": "booted",
                    **step_info,
                    "worker_id": wid,
                    "result": result,
                    "operations": normalized_ops,
                    "trace_base": trace_base,
                    "boot_elapsed_s": boot_elapsed_s,
                    "point_budget_exceeded": budget_truncated,
                })
                est["operations"] = normalized_ops
                est["trace_base"] = trace_base
                est["chain"] = step_info["chain"]
                est["next_cut"] = step_info["cut_index"] + 1
                est["pending_step"] = None
                if budget_truncated and not step_info["is_final_cut"]:
                    est["next_cut"] = est["expected_cuts"]
                est["status"] = (
                    "finished"
                    if est["next_cut"] >= est["expected_cuts"]
                    else "ready_to_resolve"
                )
                pk = step_info["prefix_key"]
                if prefix_dedup_enabled and pk is not None:
                    prev_cached = prefix_cache.get(pk)
                    should_cache = not budget_truncated and (
                        prev_cached is None
                        or (step_info["needs_trace"] and not prev_cached["has_trace"])
                        or (
                            est["ordinal"] < prev_cached["producer_ordinal"]
                            and (step_info["needs_trace"] or not prev_cached["has_trace"])
                        )
                    )
                    if should_cache:
                        prefix_cache[pk] = {
                            "result": result,
                            "operations": normalized_ops,
                            "trace_base": trace_base,
                            "has_trace": bool(step_info["needs_trace"]),
                            "producer_ordinal": int(est["ordinal"]),
                        }
                    claimed = claimed_prefixes.get(pk)
                    if claimed is not None and claimed["owner"] == (
                        est["ordinal"],
                        step_info["cut_index"],
                    ):
                        claimed_prefixes.pop(pk, None)
                    claimed_now = claimed_prefixes.get(pk)
                    waiters = waiting_on_prefix.get(pk)
                    if waiters:
                        still_waiting: List[Dict[str, Any]] = []
                        cached_now = prefix_cache.get(pk)
                        for w_est in waiters:
                            w_step = w_est["pending_step"]
                            blocked_by_earlier_claim = (
                                claimed_now is not None
                                and claimed_now["owner"][0] < w_est["ordinal"]
                            )
                            if (
                                cached_now is not None
                                and cached_now["producer_ordinal"] < w_est["ordinal"]
                                and not blocked_by_earlier_claim
                                and (not w_step["needs_trace"] or cached_now["has_trace"])
                            ):
                                w_est["steps"].append({
                                    "kind": "reused",
                                    **w_step,
                                    "cached": cached_now,
                                })
                                w_est["operations"] = cached_now["operations"]
                                w_est["trace_base"] = cached_now["trace_base"]
                                w_est["chain"] = w_step["chain"]
                                w_est["next_cut"] = w_step["cut_index"] + 1
                                w_est["pending_step"] = None
                                w_est["status"] = (
                                    "finished"
                                    if w_est["next_cut"] >= w_est["expected_cuts"]
                                    else "ready_to_resolve"
                                )
                            elif budget_truncated and not blocked_by_earlier_claim:
                                # The boot this entry waited for is not reused.
                                # It resolves the cut again and boots the
                                # prefix itself (or waits on an earlier entry
                                # that now does).
                                w_est["pending_step"] = None
                                w_est["status"] = "ready_to_resolve"
                            else:
                                still_waiting.append(w_est)
                        if still_waiting:
                            waiting_on_prefix[pk] = still_waiting
                        else:
                            waiting_on_prefix.pop(pk, None)
            return harvested

        commit_ordinal = 0
        prefix_boots_reused = 0
        wall_stopped = False
        max_wall = explorer.corpus_replay_max_wall_time_s

        while commit_ordinal < len(entry_states):
            self._poll_all()
            made_progress = _harvest_completions()

            # Commit completed steps strictly in canonical (entry_ordinal, cut_index) order.
            while commit_ordinal < len(entry_states):
                est = entry_states[commit_ordinal]
                record = est["record"]
                entry = est["entry"]
                if (
                    est["commit_cut"] == 0
                    and max_wall is not None
                    and explorer.budget.clock() - started >= max_wall
                ):
                    defer_entries(
                        all_entries[commit_ordinal:], "replay_wall_time_limit"
                    )
                    wall_stopped = True
                    break

                if est["status"] == "ready_to_resolve":
                    _prepare_entry(est)
                    made_progress = True

                while est["commit_cut"] < len(est["steps"]):
                    step = est["steps"][est["commit_cut"]]
                    record["resolutions"].append(step["public_resolution"])
                    if step["kind"] == "not_found":
                        record["status"] = "not_found"
                        record["key"] = step["requested_key"]
                        explorer.summary["corpus"]["entries_not_found"] += 1
                        est["commit_cut"] = len(est["steps"])
                        made_progress = True
                        break
                    record["resolved_keys"].append(step["observed"])
                    if step["kind"] == "reused":
                        est["final_result"] = step["cached"]["result"]
                        prefix_boots_reused += 1
                        est["commit_cut"] += 1
                        made_progress = True
                        continue
                    if max_wall is not None:
                        elapsed_s = explorer.budget.clock() - started
                        if not explorer.budget.work_fits("boot", max_wall - elapsed_s):
                            record["status"] = "budget_exhausted"
                            explorer.summary["corpus"]["entries_deferred"] += 1
                            self._per_worker[step["worker_id"]][
                                "speculative_boots_discarded"
                            ] += 1
                            step["discarded"] = True
                            est["replay_wall_time_exhausted"] = True
                            est["commit_cut"] = len(est["steps"])
                            made_progress = True
                            break
                    committed_result, _, _ = explorer._commit_corpus_boot(
                        step["candidate"],
                        step["chain"],
                        (step["result"], step["operations"], step["trace_base"]),
                        elapsed_s=step["boot_elapsed_s"],
                        has_deeper_cut=not step["is_final_cut"],
                    )
                    self._per_worker[step["worker_id"]]["boots_committed"] += 1
                    prefix_resolutions = copy.deepcopy(record["resolutions"])
                    committed_result["corpus_replay"] = {
                        "entry_id": record["entry_id"],
                        "prefix_entry_id": step["prefix_id"],
                        "final": False,
                        "previous_outcome": entry.get("last_outcome"),
                        "previous_signature": copy.deepcopy(entry.get("signature")),
                        "resolutions": prefix_resolutions,
                    }
                    if entry.get("keys"):
                        committed_result["corpus_replay"]["recorded_keys"] = (
                            copy.deepcopy(list(step["configured_prefix"]))
                        )
                    elif entry.get("point_ids"):
                        committed_result["corpus_replay"]["recorded_point_ids"] = (
                            copy.deepcopy(list(entry["point_ids"]))
                        )
                    est["final_result"] = committed_result
                    est["commit_cut"] += 1
                    made_progress = True
                    if step["point_budget_exceeded"] and not step["is_final_cut"]:
                        # The entry has no complete replay in this run.
                        record["status"] = "budget_exhausted"
                        record["reason"] = POINT_BUDGET_REPLAY_REASON
                        explorer.summary["corpus"]["entries_deferred"] += 1
                        break

                entry_done = (
                    record["status"] in ("not_found", "budget_exhausted")
                    or (
                        est["status"] == "finished"
                        and est["commit_cut"] == len(est["steps"])
                    )
                )
                if not entry_done:
                    break

                if record["status"] == "replayed" and est["final_result"] is not None:
                    est["final_result"]["corpus_replay"] = {
                        "entry_id": record["entry_id"],
                        "prefix_entry_id": chain_entry_id(
                            (entry.get("keys") or record["resolved_keys"])
                        ),
                        "final": True,
                        "previous_outcome": entry.get("last_outcome"),
                        "previous_signature": copy.deepcopy(entry.get("signature")),
                        "resolutions": copy.deepcopy(record["resolutions"]),
                    }
                    if entry.get("keys"):
                        est["final_result"]["corpus_replay"]["recorded_keys"] = (
                            copy.deepcopy(list(entry["keys"]))
                        )
                    elif entry.get("point_ids"):
                        est["final_result"]["corpus_replay"]["recorded_point_ids"] = (
                            copy.deepcopy(list(entry["point_ids"]))
                        )
                    explorer.summary["corpus"]["entries_replayed"] += 1
                    if any(
                        isinstance(res, dict) and res.get("status") == "approximate"
                        for res in (record.get("resolutions") or ())
                    ):
                        explorer.summary["corpus"]["entries_approximate"] += 1
                records.append(record)
                if est["replay_wall_time_exhausted"]:
                    defer_entries(
                        all_entries[commit_ordinal + 1:], "replay_wall_time_limit"
                    )
                    wall_stopped = True
                    break
                commit_ordinal += 1
                made_progress = True

            if wall_stopped or commit_ordinal >= len(entry_states):
                break

            # Prepare all ready entries in ascending ordinal order so shared prefixes
            # are claimed deterministically by the earliest entry.
            for idx in range(commit_ordinal, len(entry_states)):
                est = entry_states[idx]
                if est["status"] == "ready_to_resolve":
                    _prepare_entry(est)
                    made_progress = True

            # Dispatch ready replay cuts onto all idle workers in ascending ordinal order.
            wall_ok_for_dispatch = (
                max_wall is None or (explorer.budget.clock() - started) < max_wall
            )
            if wall_ok_for_dispatch:
                idle = self._idle_workers()
                if idle:
                    for idx in range(commit_ordinal, len(entry_states)):
                        if not idle:
                            break
                        est = entry_states[idx]
                        if est["status"] != "ready_to_dispatch":
                            continue
                        step_info = est["pending_step"]
                        worker = idle.pop(0)
                        dispatch_key = (
                            "corpus_replay",
                            est["ordinal"],
                            step_info["cut_index"],
                        )
                        self._submit_to_worker(
                            worker,
                            dispatch_key,
                            state=step_info["candidate"],
                            chain=step_info["chain"],
                            generation=step_info["generation"],
                            corpus_replay=True,
                            corpus_replay_needs_trace=step_info["needs_trace"],
                            record_read_set=False,
                            allow_snapshot_start=True,
                        )
                        in_flight_entries[dispatch_key] = (est, step_info)
                        est["status"] = "in_flight"
                        made_progress = True

            if not made_progress:
                time.sleep(self.poll_interval_s)

        if not wall_stopped and overflow:
            defer_entries(overflow, "replay_entry_limit")

        # Drain any speculative replay boots left running if wall-time cap stopped replay early.
        if in_flight_entries:
            self.wait_all_idle()
            for dispatch_key in list(in_flight_entries.keys()):
                in_flight_entries.pop(dispatch_key, None)
                if dispatch_key in self._completed:
                    wid, _, _, _ = self._completed.pop(dispatch_key)
                    self._completed_boot_s.pop(dispatch_key, None)
                    self._per_worker[wid]["speculative_boots_discarded"] += 1
        if wall_stopped:
            for idx in range(commit_ordinal, len(entry_states)):
                est = entry_states[idx]
                for step_idx in range(est["commit_cut"], len(est["steps"])):
                    step = est["steps"][step_idx]
                    if step.get("kind") == "booted" and not step.get("discarded"):
                        self._per_worker[step["worker_id"]][
                            "speculative_boots_discarded"
                        ] += 1
                        step["discarded"] = True

        return prefix_boots_reused

    def boot_state(
        self,
        state: PersistentState,
        chain: Sequence[Dict[str, Any]],
        generation: int,
        *,
        corpus_replay: bool = False,
        corpus_replay_needs_trace: Optional[bool] = None,
        record_read_set: bool = False,
        capture_final_state: bool = False,
        allow_snapshot_start: bool = True,
        observe_trace: bool = False,
        on_commit_wait: Optional[Callable[[], None]] = None,
    ) -> Tuple[Dict[str, Any], List[Dict[str, Any]], PersistentState]:
        """Return the boot result for ``(state, chain, generation)`` in serial order."""
        if self._started_at is None:
            self._started_at = self.clock()
        direct_mode = bool(capture_final_state or observe_trace or not allow_snapshot_start)
        key = _boot_cache_key(
            state,
            chain,
            generation,
            corpus_replay,
            record_read_set,
            corpus_replay_needs_trace=corpus_replay_needs_trace,
        )
        if direct_mode:
            key = key + ("direct", id(state), self.clock())

        self._poll_all()
        if not direct_mode and key in self._completed:
            wid, result, ops, trace_base = self._completed.pop(key)
            self._per_worker[wid]["boots_committed"] += 1
            return result, ops, trace_base

        if key not in self._key_to_worker:
            while not self._idle_workers():
                self._poll_all()
                if not direct_mode and key in self._completed:
                    wid, result, ops, trace_base = self._completed.pop(key)
                    self._per_worker[wid]["boots_committed"] += 1
                    return result, ops, trace_base
                time.sleep(self.poll_interval_s)
            worker = self._idle_workers()[0]
            self._submit_to_worker(
                worker,
                key,
                state=state,
                chain=chain,
                generation=generation,
                observe_trace=observe_trace,
                corpus_replay=corpus_replay,
                corpus_replay_needs_trace=corpus_replay_needs_trace,
                record_read_set=record_read_set,
                capture_final_state=capture_final_state,
                allow_snapshot_start=allow_snapshot_start,
            )

        while key not in self._completed:
            self._poll_all()
            if key not in self._completed:
                if on_commit_wait is not None:
                    on_commit_wait()
                time.sleep(self.poll_interval_s)

        wid, result, ops, trace_base = self._completed.pop(key)
        self._per_worker[wid]["boots_committed"] += 1
        return result, ops, trace_base

    def wait_all_idle(self) -> None:
        while self._in_flight or self._in_flight_cc:
            self._poll_all()
            if self._in_flight or self._in_flight_cc:
                time.sleep(self.poll_interval_s)

    def wait_cross_checks_idle(self) -> None:
        """Wait for all in-flight asynchronous cross-checks to finish and pass."""
        while self._in_flight_cc:
            self._poll_all()
            if self._in_flight_cc:
                time.sleep(self.poll_interval_s)

    def submit_cross_check(
        self,
        *,
        state: PersistentState,
        chain: Sequence[Dict[str, Any]],
        generation: int,
        operation: Dict[str, Any],
        source_for: Optional[Callable[[Sequence[Dict[str, Any]]], Tuple[Any, int, Any, Any]]] = None,
        timeout_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Dispatch a live cross-check onto an idle worker.

        With ``len(workers) > 1`` and workers supporting async
        ``submit_cross_check``/``poll_cross_check``, the check runs in parallel
        with frontier boots and peer cross-checks; every dispatched check is
        polled during exploration and awaited before finalizing results or
        writing checkpoints, failing closed on any mismatch.
        """
        if self._started_at is None:
            self._started_at = self.clock()
        while True:
            self._poll_all()
            idle = self._idle_workers()
            if idle:
                worker = idle[0]
                break
            time.sleep(self.poll_interval_s)
        if len(self.workers) <= 1 or not hasattr(worker, "submit_cross_check"):
            wid = worker.worker_id
            self._external_busy.add(wid)
            t0 = self.clock()
            try:
                return worker.run_cross_check(
                    state=state,
                    chain=chain,
                    generation=generation,
                    operation=operation,
                    source_for=source_for,
                    timeout_s=timeout_s,
                )
            except BaseException as exc:
                self._first_error = exc
                self._abort_all_workers()
                raise
            finally:
                elapsed = max(0.0, self.clock() - t0)
                self._per_worker[wid]["active_s"] += elapsed
                self._completed_cc_wall_s += elapsed
                self._external_busy.discard(wid)
        try:
            seq = worker.submit_cross_check(
                state=state,
                chain=chain,
                generation=generation,
                operation=operation,
                source_for=source_for,
                timeout_s=timeout_s,
            )
        except BaseException as exc:
            self._first_error = exc
            self._abort_all_workers()
            raise
        self._in_flight_cc[worker.worker_id] = (seq, self.clock())
        return {
            "matched": True,
            "state_identity": state.identity_hex(),
        }

    def run_on_idle_worker(
        self,
        fn: Callable[[StateSearchWorkerInterface], Any],
        *,
        on_start: Optional[Callable[[], None]] = None,
    ) -> Any:
        """Reserve one idle worker for a synchronous task while peers keep running."""
        if self._started_at is None:
            self._started_at = self.clock()
        while True:
            self._poll_all()
            idle = self._idle_workers()
            if idle:
                worker = idle[0]
                break
            time.sleep(self.poll_interval_s)
        wid = worker.worker_id
        self._external_busy.add(wid)
        t0 = self.clock()
        try:
            if on_start is not None:
                on_start()
            return fn(worker)
        finally:
            elapsed = max(0.0, self.clock() - t0)
            self._per_worker[wid]["active_s"] += elapsed
            self._external_busy.discard(wid)

    def drain_and_summarize(self, wall_time_s: Optional[float] = None) -> Dict[str, Any]:
        """Drain remaining speculative boots and compute utilization metrics."""
        self.wait_all_idle()
        for key in list(self._completed.keys()):
            wid, _, _, _ = self._completed.pop(key)
            self._per_worker[wid]["speculative_boots_discarded"] += 1
        return self.utilization_summary(wall_time_s)

    def utilization_summary(self, wall_time_s: Optional[float] = None) -> Dict[str, Any]:
        """Compute utilization metrics from the boots completed so far."""
        if wall_time_s is None:
            wall_time_s = (
                max(0.0, self.clock() - self._started_at)
                if self._started_at is not None
                else 0.0
            )
        wall_s = max(0.0, float(wall_time_s))
        per_worker_report = []
        total_active_s = 0.0
        total_idle_s = 0.0
        total_boots = 0
        total_committed = 0
        total_discarded = 0
        workers_used = 0
        for w in self._all_workers:
            st = self._per_worker[w.worker_id]
            observed_startup = float(getattr(w, "startup_s", 0.0) or 0.0)
            if observed_startup > 0.0:
                st["startup_s"] = round(observed_startup, 6)
            active_s = min(wall_s, float(st["active_s"])) if wall_s > 0 else float(st["active_s"])
            idle_s = max(0.0, wall_s - active_s)
            util = (active_s / wall_s) if wall_s > 0 else 0.0
            if st["boots_completed"] > 0:
                workers_used += 1
            total_active_s += active_s
            total_idle_s += idle_s
            total_boots += int(st["boots_completed"])
            total_committed += int(st["boots_committed"])
            total_discarded += int(st["speculative_boots_discarded"])
            entry = {
                "worker_id": int(st["worker_id"]),
                "startup_s": round(float(st["startup_s"]), 6),
                "boots_completed": int(st["boots_completed"]),
                "boots_committed": int(st["boots_committed"]),
                "replay_boots_completed": int(st["replay_boots_completed"]),
                "speculative_boots_discarded": int(st["speculative_boots_discarded"]),
                "active_s": round(active_s, 6),
                "idle_s": round(idle_s, 6),
                "utilization": round(util, 4),
            }
            if "exit_status" in st:
                entry["exit_status"] = st["exit_status"]
            if st.get("exited_while_idle") is not None:
                entry["exited_while_idle"] = bool(st["exited_while_idle"])
            if st.get("oom_killed") is not None:
                entry["oom_killed"] = bool(st["oom_killed"])
            if st.get("oom_kill_delta"):
                entry["oom_kill_delta"] = int(st["oom_kill_delta"])
            if st.get("error_kind"):
                entry["error_kind"] = str(st["error_kind"])
            per_worker_report.append(entry)
        denom = len(self._all_workers) * wall_s
        agg_util = (total_active_s / denom) if denom > 0 else 0.0
        return {
            "workers": len(self._all_workers),
            "workers_used": workers_used,
            "wall_time_s": round(wall_s, 6),
            "total_active_s": round(total_active_s, 6),
            "total_idle_s": round(total_idle_s, 6),
            "aggregate_utilization": round(min(1.0, agg_util), 4),
            "boots_completed": total_boots,
            "boots_committed": total_committed,
            "speculative_boots_discarded": total_discarded,
            "per_worker": per_worker_report,
        }


class RenodeStateSearchWorker(StateSearchWorkerInterface):
    """Persistent Renode subprocess serving state-search boots over atomic IPC files."""

    def __init__(
        self,
        *,
        worker_id: int,
        repo_root: Path,
        renode_test: str,
        robot_suite: str,
        profile: Any,
        robot_vars: Sequence[str],
        work_dir: Path,
        renode_remote_server_dir: str,
        trace_file: Optional[str] = None,
        program_trace_file: Optional[str] = None,
        erase_trace_file: Optional[str] = None,
        trace_file_bin: Optional[str] = None,
        erase_trace_file_bin: Optional[str] = None,
        boot_timeout_s: float = 300.0,
        audit_session: Optional[Any] = None,
        hash_bypass: bool = True,
        num_workers: int = 1,
    ) -> None:
        self.worker_id = int(worker_id)
        self.num_workers = max(1, int(num_workers))
        self._oom_kill_baseline: Optional[int] = None
        self.repo_root = Path(repo_root)
        self.boot_timeout_s = max(30.0, float(boot_timeout_s))
        self._audit_session = audit_session
        self._session_worker_seq: Optional[int] = None
        self._session_robot_vars = list(robot_vars)
        self._session_trace_files = {
            "trace_file": trace_file,
            "program_trace_file": program_trace_file,
            "erase_trace_file": erase_trace_file,
            "trace_file_bin": trace_file_bin,
            "erase_trace_file_bin": erase_trace_file_bin,
        }
        self._session_hash_bypass = bool(hash_bypass)
        if audit_session is not None:
            self.worker_dir = (
                Path(audit_session.session_dir) / "rs_worker_{}".format(self.worker_id)
            ).resolve()
            self.ipc_dir = self.worker_dir
            self.ipc_dir.mkdir(parents=True, exist_ok=True)
            self.rf_results = audit_session.rf_results
            self.temp_root = audit_session.temp_root
            self.bundle_dir = None
            self.result_file = self.worker_dir / "session_worker_result.json"
            self.renode_config = audit_session.renode_config
            self.stdout_log = audit_session.stdout_log
            self.stderr_log = audit_session.stderr_log
            self._cmd = None
            self._env = None
        else:
            self.worker_dir = (Path(work_dir) / "state_search_worker_{}".format(self.worker_id)).resolve()
            self.ipc_dir = (self.worker_dir / "ipc").resolve()
            self.ipc_dir.mkdir(parents=True, exist_ok=True)
            self.rf_results = self.worker_dir / "robot"
            self.temp_root = self.worker_dir / ".tmp"
            self.bundle_dir = self.worker_dir / ".dotnet_bundle"
            self.bundle_dir.mkdir(parents=True, exist_ok=True)
            self.result_file = self.worker_dir / "result.json"
            self.renode_config = self.worker_dir / "renode.config"
            self.stdout_log = self.worker_dir / "worker_stdout.log"
            self.stderr_log = self.worker_dir / "worker_stderr.log"

            filtered_vars = [
                v for v in robot_vars
                if not v.startswith((
                    "TEST_TIMEOUT:",
                    "STATE_SEARCH_CHECKPOINT:",
                    "STATE_SEARCH_RESUME:",
                    "STATE_SEARCH_PARTIAL_REPORT:",
                    "STATE_SEARCH_GUARD_TIMEOUT_S:",
                    "STATE_SEARCH_WORKER_DIR:",
                ))
            ]
            filtered_vars = merge_robot_vars(
                filtered_vars,
                ["STATE_SEARCH_WORKER_DIR:{}".format(self.ipc_dir)],
            )
            env = prepare_run_environment(os.environ.copy(), self.bundle_dir, self.temp_root)
            explicit_point_budget = configured_renode_point_budget(env)
            if (
                explicit_point_budget is not None
                and not any(str(v).startswith("POINT_BUDGET_S:") for v in filtered_vars)
            ):
                filtered_vars = merge_robot_vars(
                    filtered_vars,
                    ["POINT_BUDGET_S:{}".format(explicit_point_budget)],
                )
            filtered_vars = attach_peripheral_compile_vars(
                filtered_vars, profile, self.repo_root, work_dir, env=env
            )
            filtered_vars = externalize_large_runtime_payloads(filtered_vars, self.worker_dir)
            cmd = [
                renode_test,
                "--renode-config", str(self.renode_config),
                robot_suite,
                "--results-dir", str(self.rf_results),
                "--variable", "FAULT_POINTS_CSV:0",
                "--variable", "FAULT_AT:0",
                "--variable", "RESULT_FILE:{}".format(self.result_file),
                "--variable", "CALIBRATION_MODE:false",
                "--variable", "TRACE_FILE:{}".format(trace_file or ""),
                "--variable", "PROGRAM_TRACE_FILE:{}".format(program_trace_file or ""),
                "--variable", "ERASE_TRACE_FILE:{}".format(erase_trace_file or ""),
                "--variable", "TRACE_FILE_BIN:{}".format(trace_file_bin or ""),
                "--variable", "ERASE_TRACE_FILE_BIN:{}".format(erase_trace_file_bin or ""),
                "--variable", "FAULT_TYPES:write",
                "--variable", "FAULT_TYPE_CSV:rs_worker",
                "--variable", "TEST_TIMEOUT:NONE",
                "--variable", "HOST_LAUNCH_EPOCH_S:{:.6f}".format(time.time()),
            ]
            if renode_remote_server_dir:
                cmd.extend([
                    "--robot-framework-remote-server-full-directory",
                    renode_remote_server_dir,
                ])
            for rv in filtered_vars:
                cmd.extend(["--variable", rv])
            self._cmd = prepare_renode_command(renode_test, cmd, self.repo_root, env)
            self._env = env
        self._proc: Optional[subprocess.Popen] = None
        self._stdout_fp = None
        self._stderr_fp = None
        self._seq = 0
        self._pending_seq: Optional[int] = None
        self._pending_state: Optional[PersistentState] = None
        self._pending_record_rs: bool = False
        self._pending_started_t: float = 0.0
        self._pending_cc_seq: Optional[int] = None
        self._pending_cc_chain: List[Dict[str, Any]] = []
        self._pending_cc_source_for: Optional[
            Callable[[Sequence[Dict[str, Any]]], Tuple[Any, int, Any, Any]]
        ] = None
        self._pending_cc_deadline: float = 0.0
        self.ready_info: Optional[Dict[str, Any]] = None
        self.flash_base: int = 0
        self.startup_s: float = 0.0
        self._exit_info: Optional[Dict[str, Any]] = None
        self._exit_error: Optional[WorkerInfrastructureError] = None
        self._launch_t: float = 0.0
        self._ready_t: float = 0.0
        self.launch_epoch_s: float = 0.0
        self.ready_epoch_s: float = 0.0
        self._coverage_mechanism: Optional[str] = None

    def start(self) -> None:
        self._launch_t = time.monotonic()
        self.launch_epoch_s = time.time()
        self._oom_kill_baseline = read_cgroup_oom_kill_count()
        if self._audit_session is not None:
            session_baseline = getattr(self._audit_session, "_oom_kill_baseline", None)
            if isinstance(session_baseline, int) and self._oom_kill_baseline is not None:
                self._oom_kill_baseline = min(self._oom_kill_baseline, session_baseline)
            elif isinstance(session_baseline, int):
                self._oom_kill_baseline = session_baseline
            ready_path = self.ipc_dir / "ready.json"
            if ready_path.exists():
                try:
                    ready_path.unlink()
                except OSError:
                    pass
            self._session_worker_seq = self._audit_session.enter_rs_worker(
                worker_dir=self.ipc_dir,
                robot_vars=self._session_robot_vars,
                hash_bypass=self._session_hash_bypass,
                **self._session_trace_files,
            )
            self._proc = getattr(self._audit_session, "_proc", None)
            return
        self._stdout_fp = open(self.stdout_log, "w", encoding="utf-8")
        try:
            self._stderr_fp = open(self.stderr_log, "w", encoding="utf-8")
            self._proc = subprocess.Popen(
                self._cmd,
                cwd=str(self.repo_root),
                env=self._env,
                stdout=self._stdout_fp,
                stderr=self._stderr_fp,
                start_new_session=True,
            )
            register_child_pgid(self._proc.pid)
        except BaseException:
            # The caller tracks a worker once start() returns, so a child that
            # was launched before the failure is stopped here.
            self.terminate()
            raise

    def _read_tail_logs(self) -> str:
        snippets = []
        for label, path in (("STDOUT", self.stdout_log), ("STDERR", self.stderr_log)):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
                if text.strip():
                    snippets.append("{}:\n{}".format(label, text[-1500:]))
            except OSError:
                pass
        return "\n".join(snippets)

    def _process_exit_error(self, phase: str) -> WorkerInfrastructureError:
        rc = self._proc.returncode if self._proc is not None else -1
        tail = self._read_tail_logs()
        rf_dir = getattr(self, "rf_results", None)
        rf_summary = format_robot_failure_summary(rf_dir) if rf_dir is not None else ""
        detail = "{}\n{}".format(rf_summary, tail) if rf_summary and tail else (rf_summary or tail)
        oom_killed, oom_delta = detect_cgroup_oom_kill(rc, self._oom_kill_baseline)
        if oom_killed:
            return WorkerInfrastructureError(
                format_oom_kill_error(
                    context=phase,
                    returncode=rc,
                    oom_kill_delta=oom_delta,
                    num_workers=self.num_workers,
                    worker_id=self.worker_id,
                    tail_logs=detail,
                ),
                worker_id=self.worker_id,
                error_kind="worker_oom_kill",
            )
        return WorkerInfrastructureError(
            "worker {} {} (rc={})\n{}".format(self.worker_id, phase, rc, detail),
            worker_id=self.worker_id,
            error_kind="worker_crash",
        )

    def poll_ready(
        self,
        *,
        deadline: Optional[float] = None,
        timeout_s: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        """Non-blocking readiness check; returns ready_info once ready or None while starting."""
        if self.ready_info is not None:
            return self.ready_info
        ready_path = self.ipc_dir / "ready.json"
        if ready_path.is_file():
            try:
                info = json.loads(ready_path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise WorkerInfrastructureError(
                    "worker {} wrote malformed ready.json: {}".format(self.worker_id, exc),
                    worker_id=self.worker_id,
                    error_kind="worker_protocol_error",
                )
            if not info.get("ok"):
                raise WorkerInfrastructureError(
                    "worker {} startup failed: {}\n{}".format(
                        self.worker_id,
                        info.get("error", "unknown error"),
                        info.get("traceback", ""),
                    ),
                    worker_id=self.worker_id,
                    error_kind="worker_startup_error",
                )
            self.ready_info = info
            self.flash_base = int(info["flash_base"])
            self._ready_t = time.monotonic()
            self.ready_epoch_s = time.time()
            if self._audit_session is not None:
                self.startup_s = float(info.get("startup_s", 0.0) or 0.0)
            else:
                self.startup_s = max(
                    float(info.get("startup_s", 0.0) or 0.0),
                    max(0.0, self._ready_t - self._launch_t),
                )
            return info
        if self._proc is not None and self._proc.poll() is not None:
            raise self._process_exit_error("exited prematurely during startup")
        if deadline is not None and time.monotonic() >= deadline:
            elapsed_label = (
                float(timeout_s)
                if timeout_s is not None
                else max(0.0, time.monotonic() - self._launch_t)
            )
            raise WorkerInfrastructureError(
                "worker {} timed out waiting for startup after {:.1f}s\n{}".format(
                    self.worker_id, elapsed_label, self._read_tail_logs()
                ),
                worker_id=self.worker_id,
                error_kind="worker_timeout",
            )
        return None

    def wait_ready(self, timeout_s: float = 180.0) -> Dict[str, Any]:
        deadline = time.monotonic() + float(timeout_s)
        while True:
            info = self.poll_ready(deadline=deadline, timeout_s=timeout_s)
            if info is not None:
                return info
            time.sleep(0.02)

    def is_busy(self) -> bool:
        return self._pending_seq is not None or getattr(self, "_pending_cc_seq", None) is not None

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def submit_boot(
        self,
        *,
        state: PersistentState,
        chain: Sequence[Dict[str, Any]],
        generation: int,
        observe_trace: bool = False,
        corpus_replay: bool = False,
        corpus_replay_needs_trace: Optional[bool] = None,
        record_read_set: bool = False,
        capture_final_state: bool = False,
        allow_snapshot_start: bool = True,
        coverage_mechanism: Optional[str] = None,
    ) -> int:
        if self._pending_seq is not None:
            raise RuntimeError("worker {} already has an in-flight request".format(self.worker_id))
        seq = self._next_seq()
        state_file = self.ipc_dir / "state_{}.bin".format(seq)
        _atomic_write_bytes(state_file, bytes(state.materialize()["nvm"]))
        req_file = self.ipc_dir / "req_{}.json".format(seq)
        payload: Dict[str, Any] = {
            "cmd": "boot",
            "seq": seq,
            "state_file": str(state_file),
            "uncorrectable_words": [
                [str(r), int(o)] for r, o in sorted(state.uncorrectable_words)
            ],
            "chain": list(chain),
            "generation": int(generation),
            "observe_trace": bool(observe_trace),
            "corpus_replay": bool(corpus_replay),
            "corpus_replay_needs_trace": corpus_replay_needs_trace,
            "record_read_set": bool(record_read_set),
            "capture_final_state": bool(capture_final_state),
            "allow_snapshot_start": bool(allow_snapshot_start),
            "allow_point_budget": not bool(capture_final_state),
        }
        eff_cov = (
            coverage_mechanism
            if coverage_mechanism is not None
            else self._coverage_mechanism
        )
        if eff_cov is not None:
            payload["coverage_mechanism"] = str(eff_cov)
        _atomic_write_json(req_file, payload)
        self._pending_seq = seq
        self._pending_state = state
        self._pending_record_rs = bool(record_read_set or capture_final_state)
        self._pending_started_t = time.monotonic()
        return seq

    def poll_boot(
        self,
    ) -> Optional[Tuple[int, Dict[str, Any], List[Dict[str, Any]], PersistentState, float]]:
        if self._pending_seq is None:
            return None
        seq = self._pending_seq
        resp_file = self.ipc_dir / "resp_{}.json".format(seq)
        if resp_file.is_file():
            try:
                resp = json.loads(resp_file.read_text(encoding="utf-8"))
            except Exception as exc:
                self._pending_seq = None
                raise WorkerInfrastructureError(
                    "worker {} returned malformed response JSON for seq {}: {}".format(
                        self.worker_id, seq, exc
                    ),
                    worker_id=self.worker_id,
                    error_kind="worker_protocol_error",
                )
            finally:
                try:
                    resp_file.unlink()
                except OSError:
                    pass
            input_state = self._pending_state
            attach_obs = self._pending_record_rs
            self._pending_seq = None
            self._pending_state = None
            self._pending_record_rs = False
            if not resp.get("ok"):
                raise WorkerInfrastructureError(
                    "worker {} boot error on seq {}: {}\n{}".format(
                        self.worker_id,
                        seq,
                        resp.get("error", "unknown error"),
                        resp.get("traceback", ""),
                    ),
                    worker_id=self.worker_id,
                    error_kind="worker_boot_error",
                )
            result = resp["result"]
            ops = resp.get("recovery_operations") or []
            if resp.get("trace_base_same_as_input", True) or not resp.get("trace_base_file"):
                trace_base = input_state
            else:
                tb_path = Path(resp["trace_base_file"])
                try:
                    tb_bytes = bytearray(tb_path.read_bytes())
                finally:
                    try:
                        tb_path.unlink()
                    except OSError:
                        pass
                tb_marks = [
                    (str(item[0]), int(item[1]))
                    for item in (resp.get("trace_base_uncorrectable_words") or ())
                ]
                trace_base = PersistentState.from_bytes(
                    tb_bytes,
                    name="nvm",
                    base_address=self.flash_base,
                    uncorrectable_words=tb_marks,
                )
            if attach_obs and resp.get("read_set_observation") is not None:
                result["_read_set_observation"] = _deserialize_worker_read_set_obs(
                    resp["read_set_observation"], self.flash_base
                )
            boot_s = float(resp.get("worker_boot_s", 0.0) or 0.0)
            return seq, result, ops, trace_base, boot_s

        if self._proc is not None and self._proc.poll() is not None:
            self._pending_seq = None
            raise self._process_exit_error("crashed while executing boot seq {}".format(seq))
        if time.monotonic() - self._pending_started_t >= self.boot_timeout_s:
            self._pending_seq = None
            raise WorkerInfrastructureError(
                "worker {} timed out executing boot seq {} after {:.1f}s\n{}".format(
                    self.worker_id, seq, self.boot_timeout_s, self._read_tail_logs()
                ),
                worker_id=self.worker_id,
                error_kind="worker_timeout",
            )
        return None

    def configure_coverage(self, mechanism: str, timeout_s: float = 30.0) -> str:
        """Apply the qualified recovery_coverage mechanism on this worker."""
        if self._pending_seq is not None:
            raise RuntimeError("worker {} is busy".format(self.worker_id))
        mech = str(mechanism or "").strip().lower()
        if not mech:
            raise WorkerInfrastructureError(
                "worker {} received empty recovery coverage mechanism".format(self.worker_id),
                worker_id=self.worker_id,
                error_kind="worker_coverage_config_error",
            )
        seq = self._next_seq()
        req_file = self.ipc_dir / "req_{}.json".format(seq)
        _atomic_write_json(req_file, {
            "cmd": "configure_coverage",
            "seq": seq,
            "mechanism": mech,
        })
        resp_file = self.ipc_dir / "resp_{}.json".format(seq)
        deadline = time.monotonic() + max(5.0, float(timeout_s))
        while True:
            if resp_file.is_file():
                try:
                    resp = json.loads(resp_file.read_text(encoding="utf-8"))
                except Exception as exc:
                    raise WorkerInfrastructureError(
                        "worker {} returned malformed configure_coverage JSON for seq {}: {}".format(
                            self.worker_id, seq, exc
                        ),
                        worker_id=self.worker_id,
                        error_kind="worker_coverage_config_error",
                    )
                finally:
                    try:
                        resp_file.unlink()
                    except OSError:
                        pass
                if not resp.get("ok"):
                    raise WorkerInfrastructureError(
                        "worker {} refused recovery coverage mechanism {!r}: {}\n{}".format(
                            self.worker_id,
                            mech,
                            resp.get("error", "unknown"),
                            resp.get("traceback", ""),
                        ),
                        worker_id=self.worker_id,
                        error_kind="worker_coverage_config_error",
                    )
                applied = str(resp.get("selected_mechanism") or "").strip().lower()
                if applied != mech:
                    raise WorkerInfrastructureError(
                        "worker {} acknowledged recovery coverage mechanism {!r}, expected {!r}".format(
                            self.worker_id, applied, mech
                        ),
                        worker_id=self.worker_id,
                        error_kind="worker_coverage_config_error",
                    )
                self._coverage_mechanism = mech
                return applied
            if self._proc is not None and self._proc.poll() is not None:
                raise self._process_exit_error("crashed during configure_coverage")
            if time.monotonic() >= deadline:
                raise WorkerInfrastructureError(
                    "worker {} timed out during configure_coverage".format(self.worker_id),
                    worker_id=self.worker_id,
                    error_kind="worker_timeout",
                )
            time.sleep(0.01)

    def run_preflight(
        self,
        samples: Sequence[Tuple[PersistentState, Sequence[Dict[str, Any]]]],
        remaining_wall_s: float,
        *,
        on_wait: Optional[Callable[[], None]] = None,
    ) -> Dict[str, Any]:
        if self._pending_seq is not None:
            raise RuntimeError("worker {} is busy".format(self.worker_id))
        seq = self._next_seq()
        sample_payloads = []
        for idx, (st, chain) in enumerate(samples):
            sf = self.ipc_dir / "pf_{}_{}.bin".format(seq, idx)
            _atomic_write_bytes(sf, bytes(st.materialize()["nvm"]))
            sample_payloads.append({
                "state_file": str(sf),
                "uncorrectable_words": [
                    [str(r), int(o)] for r, o in sorted(st.uncorrectable_words)
                ],
                "chain": list(chain),
            })
        req_file = self.ipc_dir / "req_{}.json".format(seq)
        _atomic_write_json(req_file, {
            "cmd": "preflight",
            "seq": seq,
            "samples": sample_payloads,
            "remaining_wall_s": float(remaining_wall_s),
        })
        resp_file = self.ipc_dir / "resp_{}.json".format(seq)
        deadline = time.monotonic() + max(self.boot_timeout_s, float(remaining_wall_s) + 60.0)
        while True:
            if resp_file.is_file():
                try:
                    resp = json.loads(resp_file.read_text(encoding="utf-8"))
                finally:
                    try:
                        resp_file.unlink()
                    except OSError:
                        pass
                if not resp.get("ok"):
                    raise WorkerInfrastructureError(
                        "worker {} preflight error: {}\n{}".format(
                            self.worker_id,
                            resp.get("error", "unknown"),
                            resp.get("traceback", ""),
                        ),
                        worker_id=self.worker_id,
                        error_kind="worker_preflight_error",
                    )
                return resp
            if self._proc is not None and self._proc.poll() is not None:
                raise self._process_exit_error("crashed during determinism preflight")
            if time.monotonic() >= deadline:
                raise WorkerInfrastructureError(
                    "worker {} timed out during determinism preflight".format(self.worker_id),
                    worker_id=self.worker_id,
                    error_kind="worker_timeout",
                )
            if on_wait is not None:
                on_wait()
            time.sleep(0.01)

    def submit_cross_check(
        self,
        *,
        state: PersistentState,
        chain: Sequence[Dict[str, Any]],
        generation: int,
        operation: Dict[str, Any],
        source_for: Optional[Callable[[Sequence[Dict[str, Any]]], Tuple[Any, int, Any, Any]]] = None,
        timeout_s: Optional[float] = None,
    ) -> int:
        if self._pending_seq is not None or getattr(self, "_pending_cc_seq", None) is not None:
            raise RuntimeError("worker {} is busy".format(self.worker_id))
        seq = self._next_seq()
        sf = self.ipc_dir / "cc_{}.bin".format(seq)
        _atomic_write_bytes(sf, bytes(state.materialize()["nvm"]))
        req_file = self.ipc_dir / "req_{}.json".format(seq)
        _atomic_write_json(req_file, {
            "cmd": "cross_check",
            "seq": seq,
            "state_file": str(sf),
            "uncorrectable_words": [
                [str(r), int(o)] for r, o in sorted(state.uncorrectable_words)
            ],
            "chain": list(chain),
            "generation": int(generation),
            "operation": dict(operation) if isinstance(operation, dict) else operation,
            "include_diagnostic": bool(source_for is not None),
        })
        self._pending_cc_seq = seq
        self._pending_cc_chain = list(chain)
        self._pending_cc_source_for = source_for
        self._pending_cc_started_t = time.monotonic()
        self._pending_cc_generation = int(generation)
        self._pending_cc_operation = dict(operation)
        self._pending_cc_deadline = (
            self._pending_cc_started_t + self.boot_timeout_s * max(1, len(chain))
        )
        if timeout_s is not None:
            self._pending_cc_deadline = min(
                self._pending_cc_deadline, self._pending_cc_started_t + float(timeout_s)
            )
        return seq

    def poll_cross_check(self) -> Optional[Tuple[int, Dict[str, Any], float]]:
        seq = getattr(self, "_pending_cc_seq", None)
        if seq is None:
            return None
        resp_file = self.ipc_dir / "resp_{}.json".format(seq)
        if resp_file.is_file():
            try:
                resp = json.loads(resp_file.read_text(encoding="utf-8"))
            finally:
                try:
                    resp_file.unlink()
                except OSError:
                    pass
            chain = self._pending_cc_chain
            source_for = self._pending_cc_source_for
            self._pending_cc_seq = None
            self._pending_cc_chain = []
            self._pending_cc_source_for = None
            if resp.get("ok"):
                cc_s = float(resp.get("worker_boot_s", 0.0) or 0.0)
                return seq, resp.get("status"), cc_s
            if isinstance(resp.get("deferred_mismatch"), dict):
                dm = resp["deferred_mismatch"]
                status = dm.get("status") or {}
                ordinal = int(dm.get("ordinal", len(chain)))
                live_start = dm.get("live_start")
                live_ops = dm.get("live_operations") or []
                live_base = dm.get("live_base")
                base = int(dm.get("base", self.flash_base))
                fill = int(dm.get("fill", 0xFF))
                if source_for is not None:
                    expected, full_length, computed_start, computed_base = source_for(
                        chain[:ordinal]
                    )
                else:
                    expected, full_length, computed_start, computed_base = (
                        [], 0, None, None
                    )
                difference = status.get("first_difference")
                comparison = compare_recovery_traces(
                    expected,
                    live_ops,
                    computed_start,
                    live_start,
                    base,
                    fill,
                    difference,
                    cut_reached=difference is not None,
                    trace_bases=(computed_base, live_base),
                )
                comparison["cuts"] = list(chain[:ordinal])
                if status.get("first_unreached_cut"):
                    comparison["first_unreached_cut"] = status["first_unreached_cut"]
                    comparison["live_boot_outcome"] = status.get("live_boot_outcome")
                    comparison["live_fault_class"] = status.get("live_fault_class")
                comparison["computed_full_trace_length"] = full_length
                comparison["cut"] = ordinal
                reason = status.get("error") or "recovery state cross-check mismatch"
                if difference:
                    reason = (
                        "recovery state cross-check mismatch at {} "
                        "({}; expected={} observed={})"
                    ).format(
                        difference.get("address", difference.get("name")),
                        difference["kind"],
                        difference.get("expected"),
                        difference.get("observed"),
                    )
                raise RecoveryTraceMismatch(
                    reason,
                    comparison,
                    status.get("error_kind", "recovery_state_cross_check_mismatch"),
                )
            if isinstance(resp.get("mismatch"), dict):
                mm = resp["mismatch"]
                raise RecoveryTraceMismatch(
                    mm.get("reason", "recovery state cross-check mismatch"),
                    mm.get("comparison") or {},
                    mm.get("kind", "recovery_state_cross_check_mismatch"),
                )
            raise WorkerInfrastructureError(
                "worker {} cross-check error: {}\n{}".format(
                    self.worker_id,
                    resp.get("error", "unknown"),
                    resp.get("traceback", ""),
                ),
                worker_id=self.worker_id,
                error_kind="worker_cross_check_error",
            )
        if self._proc is not None and self._proc.poll() is not None:
            self._pending_cc_seq = None
            raise self._process_exit_error("crashed during cross-check")
        if time.monotonic() >= self._pending_cc_deadline:
            self._pending_cc_seq = None
            raise WorkerInfrastructureError(
                (
                    "worker {} did not answer cross-check seq {} "
                    "(chain_length={}, generation={}, cut={}) after {:.1f}s; "
                    "emulator process alive={}\n{}"
                ).format(
                    self.worker_id,
                    seq,
                    len(self._pending_cc_chain),
                    self._pending_cc_generation,
                    json.dumps(self._pending_cc_operation, sort_keys=True),
                    max(0.0, time.monotonic() - self._pending_cc_started_t),
                    self._proc.poll() is None if self._proc is not None else "unknown",
                    self._read_tail_logs(),
                ),
                worker_id=self.worker_id,
                error_kind="worker_cross_check_timeout",
            )
        return None

    def run_cross_check(
        self,
        *,
        state: PersistentState,
        chain: Sequence[Dict[str, Any]],
        generation: int,
        operation: Dict[str, Any],
        source_for: Optional[Callable[[Sequence[Dict[str, Any]]], Tuple[Any, int, Any, Any]]] = None,
        on_wait: Optional[Callable[[], None]] = None,
        timeout_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        self.submit_cross_check(
            state=state,
            chain=chain,
            generation=generation,
            operation=operation,
            source_for=source_for,
            timeout_s=timeout_s,
        )
        while True:
            done = self.poll_cross_check()
            if done is not None:
                return done[1]
            if on_wait is not None:
                on_wait()
            time.sleep(0.01)

    def _record_process_exit(
        self,
        rc: int,
        *,
        phase: str,
        while_idle: bool,
    ) -> Dict[str, Any]:
        if self._exit_info is not None:
            return dict(self._exit_info)
        oom_killed, oom_delta = detect_cgroup_oom_kill(rc, self._oom_kill_baseline)
        info: Dict[str, Any] = {
            "exit_status": int(rc),
            "exited_while_idle": bool(while_idle),
            "oom_killed": bool(oom_killed),
        }
        if oom_killed:
            if oom_delta > 0:
                info["oom_kill_delta"] = int(oom_delta)
            info["error_kind"] = "worker_oom_kill"
            tail = self._read_tail_logs()
            rf_dir = getattr(self, "rf_results", None)
            rf_summary = format_robot_failure_summary(rf_dir) if rf_dir is not None else ""
            detail = "{}\n{}".format(rf_summary, tail) if rf_summary and tail else (rf_summary or tail)
            self._exit_error = WorkerInfrastructureError(
                format_oom_kill_error(
                    context=phase,
                    returncode=rc,
                    oom_kill_delta=oom_delta,
                    num_workers=self.num_workers,
                    worker_id=self.worker_id,
                    tail_logs=detail,
                ),
                worker_id=self.worker_id,
                error_kind="worker_oom_kill",
                exit_status=int(rc),
                exited_while_idle=bool(while_idle),
            )
        elif rc != 0:
            info["error_kind"] = "worker_crash"
            tail = self._read_tail_logs()
            rf_dir = getattr(self, "rf_results", None)
            rf_summary = format_robot_failure_summary(rf_dir) if rf_dir is not None else ""
            detail = "{}\n{}".format(rf_summary, tail) if rf_summary and tail else (rf_summary or tail)
            self._exit_error = WorkerInfrastructureError(
                "worker {} {} (rc={})\n{}".format(self.worker_id, phase, rc, detail),
                worker_id=self.worker_id,
                error_kind="worker_crash",
                exit_status=int(rc),
                exited_while_idle=bool(while_idle),
            )
        self._exit_info = info
        return dict(info)

    def poll_idle_exit(self) -> Optional[Dict[str, Any]]:
        if self._exit_info is not None:
            return dict(self._exit_info) if self._exit_info.get("exited_while_idle") else None
        if self._proc is None:
            return None
        rc = self._proc.poll()
        if rc is None:
            return None
        return self._record_process_exit(
            rc,
            phase="exited unexpectedly while idle",
            while_idle=True,
        )

    def exit_info(self) -> Optional[Dict[str, Any]]:
        return dict(self._exit_info) if self._exit_info is not None else None

    def exit_error(self) -> Optional[WorkerInfrastructureError]:
        return self._exit_error

    def shutdown(self) -> Optional[Dict[str, Any]]:
        snap_summary = None
        if self._proc is not None:
            pre_rc = self._proc.poll()
            if pre_rc is not None:
                if self._exit_info is None:
                    self._record_process_exit(
                        pre_rc,
                        phase="exited unexpectedly while idle before shutdown",
                        while_idle=True,
                    )
            else:
                try:
                    seq = self._next_seq()
                    req_file = self.ipc_dir / "req_{}.json".format(seq)
                    _atomic_write_json(req_file, {"cmd": "shutdown", "seq": seq})
                    resp_file = self.ipc_dir / "resp_{}.json".format(seq)
                    deadline = time.monotonic() + 30.0
                    while time.monotonic() < deadline:
                        if resp_file.is_file():
                            resp = json.loads(resp_file.read_text(encoding="utf-8"))
                            snap_summary = resp.get("snapshot_start")
                            try:
                                resp_file.unlink()
                            except OSError:
                                pass
                            break
                        if self._proc.poll() is not None:
                            break
                        time.sleep(0.02)
                    if self._audit_session is not None:
                        if self._session_worker_seq is not None:
                            self._audit_session.finish_rs_worker(
                                self._session_worker_seq, timeout_s=30.0
                            )
                        post_rc = self._proc.poll()
                        if post_rc is None or post_rc == 0:
                            self._record_process_exit(0, phase="shutdown", while_idle=False)
                        else:
                            self._record_process_exit(
                                post_rc,
                                phase="exited unexpectedly during shutdown",
                                while_idle=False,
                            )
                    else:
                        post_rc = self._proc.wait(timeout=15.0)
                        self._record_process_exit(
                            post_rc,
                            phase="exited unexpectedly during shutdown",
                            while_idle=False,
                        )
                except Exception:
                    post_rc = self._proc.poll()
                    if post_rc is not None and self._exit_info is None:
                        self._record_process_exit(
                            post_rc,
                            phase="exited unexpectedly during shutdown",
                            while_idle=False,
                        )
                    self.terminate()
        self._close_logs()
        return snap_summary

    def terminate(self) -> None:
        if self._audit_session is not None:
            try:
                self._audit_session._terminate_proc()
            except Exception:
                pass
            self._proc = None
            self._session_worker_seq = None
            self._close_logs()
            return
        if self._proc is not None and self._proc.poll() is None:
            try:
                os.killpg(os.getpgid(self._proc.pid), signal.SIGTERM)
            except Exception:
                try:
                    self._proc.terminate()
                except Exception:
                    pass
            try:
                self._proc.wait(timeout=5.0)
            except Exception:
                try:
                    os.killpg(os.getpgid(self._proc.pid), signal.SIGKILL)
                except Exception:
                    try:
                        self._proc.kill()
                    except Exception:
                        pass
        if self._proc is not None:
            unregister_child_pgid(self._proc.pid)
        self._close_logs()

    def _close_logs(self) -> None:
        for attr in ("_stdout_fp", "_stderr_fp"):
            fp = getattr(self, attr, None)
            if fp is not None:
                try:
                    fp.close()
                except Exception:
                    pass
                setattr(self, attr, None)


def _decode_robot_var_map(robot_vars: Sequence[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in robot_vars:
        if ":" in item:
            k, v = item.split(":", 1)
            out[k] = v
    return out


def _load_phase2_state_search_config(var_map: Dict[str, str]) -> Dict[str, Any]:
    file_path = str(var_map.get("PHASE2_STATE_SEARCH_FILE", "") or "").strip()
    if file_path and os.path.isfile(file_path):
        with open(file_path, "r", encoding="utf-8") as stream:
            return json.load(stream)
    b64 = str(var_map.get("PHASE2_STATE_SEARCH_B64", "") or "").strip()
    if b64:
        return json.loads(base64.b64decode(b64).decode("utf-8"))
    return {}


def _load_chain_corpus(var_map: Dict[str, str]) -> Optional[Dict[str, Any]]:
    path = str(var_map.get("CHAIN_CORPUS_FILE", "") or "").strip()
    if path and os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as stream:
            return json.load(stream)
    return None


def _mismatch_results(
    explorer: RecoveryStateExplorer,
    mismatch: RecoveryTraceMismatch,
    preflight: Any = None,
) -> List[Dict[str, Any]]:
    completed_replays = [
        dict(result)
        for result in getattr(explorer, "results", ())
        if isinstance(result, dict)
        and result.get("corpus_replay_step") is True
        and isinstance(result.get("corpus_replay"), dict)
        and result["corpus_replay"].get("final") is True
    ]
    row = mismatch.result()
    row["recovery_state_search_summary"] = dict(
        explorer.summary,
        complete=False,
        stopped_reason=mismatch.kind,
    )
    if preflight:
        row["determinism_preflight"] = preflight
    return completed_replays + [row]


def run_concurrent_state_search(
    *,
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    profile: Any,
    robot_vars: Sequence[str],
    work_dir: Path,
    renode_remote_server_dir: str,
    num_workers: int,
    trace_file: Optional[str] = None,
    program_trace_file: Optional[str] = None,
    erase_trace_file: Optional[str] = None,
    trace_file_bin: Optional[str] = None,
    erase_trace_file_bin: Optional[str] = None,
    keep_run_artifacts: bool = False,
    audit_session: Optional[Any] = None,
    no_hash_bypass: bool = False,
) -> List[Dict[str, Any]]:
    """Run one recovery state search concurrently across ``num_workers`` Renode workers."""
    n_workers = max(1, int(num_workers))
    var_map = _decode_robot_var_map(robot_vars)
    phase2_state_search = _load_phase2_state_search_config(var_map)
    chain_corpus = _load_chain_corpus(var_map)
    checkpoint_path = str(var_map.get("STATE_SEARCH_CHECKPOINT", "") or "").strip()
    partial_path = str(var_map.get("STATE_SEARCH_PARTIAL_REPORT", "") or "").strip()
    resume_path = str(var_map.get("STATE_SEARCH_RESUME", "") or "").strip()
    shard_count = int(phase2_state_search.get("shard_count", 1) or 1)
    shard_index = int(phase2_state_search.get("shard_index", 0) or 0)
    shard_partition = str(
        phase2_state_search.get("shard_partition", "state_identity") or "state_identity"
    )
    reusable_session = (
        audit_session
        if (
            audit_session is not None
            and hasattr(audit_session, "enter_rs_worker")
            and hasattr(audit_session, "finish_rs_worker")
        )
        else None
    )

    env_timeout = parse_renode_point_timeout(os.environ)
    profile_timeout_m = profile_robot_timeout_minutes(profile, include_state_search=False)
    boot_timeout_s = max(
        180.0,
        float(env_timeout or 0.0),
        float(profile_timeout_m or 0.0) * 60.0,
    )

    workers: List[RenodeStateSearchWorker] = []
    for wid in range(n_workers):
        w = RenodeStateSearchWorker(
            worker_id=wid,
            repo_root=repo_root,
            renode_test=renode_test,
            robot_suite=robot_suite,
            profile=profile,
            robot_vars=robot_vars,
            work_dir=work_dir,
            renode_remote_server_dir=renode_remote_server_dir,
            trace_file=trace_file,
            program_trace_file=program_trace_file,
            erase_trace_file=erase_trace_file,
            trace_file_bin=trace_file_bin,
            erase_trace_file_bin=erase_trace_file_bin,
            boot_timeout_s=boot_timeout_s,
            audit_session=reusable_session if wid == 0 else None,
            hash_bypass=not bool(no_hash_bypass),
            num_workers=n_workers,
        )
        workers.append(w)

    spill_dir = tempfile.mkdtemp(prefix="state-search-traces-host-")
    configure_trace_spill(spill_dir)
    snapshot_summaries: List[Optional[Dict[str, Any]]] = []
    started_workers: List[RenodeStateSearchWorker] = []
    search_memory = RunMemoryTracker()
    search_memory_ctx = search_memory.track()
    search_memory_ctx.__enter__()
    try:
        # Start all N workers concurrently so startup costs overlap; track each
        # worker immediately so partial launch failures still clean up earlier ones.
        for w in workers:
            w.start()
            started_workers.append(w)
            w_proc = getattr(w, "_proc", None)
            w_pid = getattr(w_proc, "pid", None) if w_proc is not None else None
            if isinstance(w_pid, int) and w_pid > 0:
                search_memory.register_worker(w.worker_id, w_pid)
        if reusable_session is not None:
            prior_peak = getattr(reusable_session, "peak_rss_bytes", None)
            if isinstance(prior_peak, int) and not isinstance(prior_peak, bool) and prior_peak > 0:
                search_memory.record_worker_peak("0", prior_peak)
        ready_timeout_s = max(180.0, boot_timeout_s)
        peer_ready_deadline = time.monotonic() + ready_timeout_s
        r0 = workers[0].wait_ready(timeout_s=ready_timeout_s)
        pending_peers: List[RenodeStateSearchWorker] = list(workers[1:])
        ready_peers_unadmitted: List[RenodeStateSearchWorker] = []
        admitted_worker_ids: set[int] = {workers[0].worker_id}
        selected_coverage_mechanism: Optional[str] = None
        coverage_ready = False
        coordinator_ref: List[Optional[ConcurrentBootCoordinator]] = [None]

        def _check_peer_identity(peer: RenodeStateSearchWorker, info: Dict[str, Any]) -> None:
            if info.get("initial_state_identity") != r0.get("initial_state_identity"):
                raise WorkerInfrastructureError(
                    "worker {} initial_state_identity {} disagrees with worker 0 {}".format(
                        peer.worker_id,
                        info.get("initial_state_identity"),
                        r0.get("initial_state_identity"),
                    ),
                    worker_id=peer.worker_id,
                    error_kind="worker_state_divergence",
                )

        def _configure_worker_coverage(peer: RenodeStateSearchWorker, mechanism: str) -> None:
            configure_fn = getattr(peer, "configure_coverage", None)
            if not callable(configure_fn):
                raise WorkerInfrastructureError(
                    "worker {} does not support recovery coverage mechanism propagation".format(
                        peer.worker_id
                    ),
                    worker_id=peer.worker_id,
                    error_kind="worker_coverage_config_error",
                )
            try:
                applied_mech = configure_fn(mechanism)
            except WorkerInfrastructureError:
                raise
            except Exception as exc:
                raise WorkerInfrastructureError(
                    "worker {} failed to apply recovery coverage mechanism {!r}: {}".format(
                        peer.worker_id, mechanism, exc
                    ),
                    worker_id=peer.worker_id,
                    error_kind="worker_coverage_config_error",
                )
            if str(applied_mech or "").strip().lower() != mechanism:
                raise WorkerInfrastructureError(
                    "worker {} applied recovery coverage mechanism {!r}, expected {!r}".format(
                        peer.worker_id, applied_mech, mechanism
                    ),
                    worker_id=peer.worker_id,
                    error_kind="worker_coverage_config_error",
                )

        def poll_pending_peers(*, block_legacy_stubs: bool = False) -> None:
            if pending_peers:
                for peer in list(pending_peers):
                    poll_fn = getattr(peer, "poll_ready", None)
                    if callable(poll_fn):
                        info = poll_fn(
                            deadline=peer_ready_deadline,
                            timeout_s=ready_timeout_s,
                        )
                    elif block_legacy_stubs:
                        info = peer.wait_ready(timeout_s=ready_timeout_s)
                    else:
                        info = None
                    if info is not None:
                        _check_peer_identity(peer, info)
                        pending_peers.remove(peer)
                        ready_peers_unadmitted.append(peer)
            if coverage_ready and coordinator_ref[0] is not None:
                while ready_peers_unadmitted:
                    peer = ready_peers_unadmitted.pop(0)
                    if selected_coverage_mechanism:
                        _configure_worker_coverage(peer, selected_coverage_mechanism)
                    coordinator_ref[0].admit_worker(peer)
                    admitted_worker_ids.add(peer.worker_id)

        flash_base = int(r0["flash_base"])
        page_size = int(r0["page_size"])
        from erase_geometry import bind_erase_geometry
        erase_regions = r0.get("erase_regions")
        if erase_regions is None:
            erase_regions = profile._slot_erase_geometry()[0]
        geometry_at = bind_erase_geometry(erase_regions, page_size)
        erase_fill = int(r0["erase_fill"])
        effective_backend_kind = str(r0["effective_backend_kind"])
        effective_program_unit = int(r0["effective_program_unit"])
        total_writes = int(r0["total_writes"])
        total_erases = int(r0["total_erases"])
        active_mode = str(r0["torn_word_mode"])
        active_choices = [(str(m), int(w)) for m, w in (r0.get("torn_word_choices") or ())]
        active_seed = int(r0.get("torn_word_seed", 0) or 0)
        point_modes = {
            (str(k0), int(k1)): str(v)
            for k0, k1, v in (r0.get("torn_word_point_modes") or ())
        }
        slot_ranges = {
            str(k): (int(v[0]), int(v[1]))
            for k, v in (r0.get("slot_ranges") or {}).items()
        }
        metadata_regions = [
            (int(item[0]), int(item[1]))
            for item in (r0.get("metadata_regions") or ())
            if isinstance(item, (list, tuple)) and len(item) >= 2
        ]
        bootloader_region = r0.get("bootloader_region")
        initial_coverage = list(r0.get("initial_coverage") or ())

        init_raw = bytearray(Path(r0["initial_state_file"]).read_bytes())
        init_marks = [
            (str(item[0]), int(item[1]))
            for item in (r0.get("initial_state_uncorrectable_words") or ())
        ]
        initial_state = PersistentState.from_bytes(
            init_raw,
            name="nvm",
            base_address=flash_base,
            uncorrectable_words=init_marks,
        )
        raw_cal = json.loads(
            Path(r0["calibration_operations_file"]).read_text(encoding="utf-8")
        )
        calibration_operations = (
            raw_cal.get("operations", []) if isinstance(raw_cal, dict) else raw_cal
        )

        try:
            selected, excluded = select_first_cut_operations(
                calibration_operations, phase2_state_search.get("first_cuts")
            )
        except RecoverySearchError as exc:
            return [build_first_cut_selection_error_result(
                str(exc),
                first_cuts_config=phase2_state_search.get("first_cuts"),
                order=phase2_state_search.get("order", "breadth_first"),
                replay_only=bool(phase2_state_search.get("replay_only", False)),
                corpus_configured=chain_corpus is not None,
                corpus_entries_available=len((chain_corpus or {}).get("entries") or ()),
                workers=n_workers,
            )]
        if not selected:
            return [build_first_cut_selection_error_result(
                "recovery state search selected no in-range first cuts",
                first_cuts_config=phase2_state_search.get("first_cuts"),
                order=phase2_state_search.get("order", "breadth_first"),
                replay_only=bool(phase2_state_search.get("replay_only", False)),
                corpus_configured=chain_corpus is not None,
                corpus_entries_available=len((chain_corpus or {}).get("entries") or ()),
                workers=n_workers,
            )]

        def torn_word_for_cut(operation: Dict[str, Any], generation: int, _chain: Any) -> str:
            return _generation_torn_word_mode(
                operation, generation, active_mode, active_choices, active_seed, point_modes
            )

        first_cuts_config = phase2_state_search.get("first_cuts") or {}
        first_cut_mode = str(first_cuts_config.get("mode") or "").strip().lower()
        use_distinct_first_cuts = first_cut_mode != "keys" and (
            bool(first_cuts_config.get("distinct_states"))
            or first_cut_mode == "distinct_states"
        )
        first_cut_analysis = None
        if use_distinct_first_cuts:
            first_cut_analysis = compute_first_cut_states(
                initial_state,
                calibration_operations,
                include_writes=any(kind == "write" for kind, _ in selected),
                include_erases=any(kind == "erase" for kind, _ in selected),
                backend_kind=effective_backend_kind,
                torn_word_mode=active_mode,
                torn_word_choices=active_choices,
                torn_word_seed=active_seed,
                torn_word_modes=point_modes,
                torn_word_overrides=point_modes,
                erase_fill=erase_fill,
                corruption_seed=active_seed,
                page_size=page_size,
                erase_geometry=geometry_at,
                program_unit=effective_program_unit,
                flash_base=flash_base,
                cap=first_cuts_config.get("max_distinct_states"),
                slots=dict(slot_ranges),
                allowed_write_indices=[idx for kind, idx in selected if kind == "write"],
                allowed_erase_indices=[idx for kind, idx in selected if kind == "erase"],
            )
            selected = tuple(
                (rep["operation"], int(rep["operation_index"]))
                for rep in first_cut_analysis.get("selected_representatives", ())
            )

        read_set_cfg = phase2_state_search.get("read_set_reuse") or {}
        read_set_requested = bool(
            isinstance(read_set_cfg, dict) and read_set_cfg.get("enabled")
        )
        rs_obs_info = r0.get("read_set_observability") or {}
        rs_complete = bool(rs_obs_info.get("complete", True))
        rs_incomplete_reason = rs_obs_info.get("incomplete_reason")
        rs_untracked = list(rs_obs_info.get("untracked_regions") or ())
        rs_obs_ranges_report = rs_obs_info.get("observed_persistent_ranges")
        rs_obs_offset_spans = tuple(
            (int(item[0]), int(item[1]))
            for item in (rs_obs_info.get("observed_persistent_offset_spans") or ())
            if isinstance(item, (list, tuple)) and len(item) == 2
        )
        rs_imm_sha = rs_obs_info.get("immutable_region_sha256")

        stim_static = tuple(r0.get("stimulus_setup_static_parts") or ())
        stim_gen_sensitive = bool(r0.get("stimulus_setup_gen_sensitive", False))

        def stimulus_setup_key(state: Any, _chain: Any, generation: int) -> Tuple[Any, ...]:
            gen = max(1, int(generation))
            reset_kind = "power_loss" if gen > 1 else "power_on"
            key = stim_static + ((reset_kind, gen) if stim_gen_sensitive else (reset_kind,))
            if rs_obs_offset_spans and state is not None:
                imm = compute_immutable_region_digest(
                    state, "nvm", rs_obs_offset_spans, program_unit=effective_program_unit
                )
                key = key + (imm,)
            return key

        search_t0 = time.monotonic()

        def clock() -> float:
            return max(0.0, time.monotonic() - search_t0)

        coordinator = ConcurrentBootCoordinator(
            [workers[0]],
            all_workers=workers,
            on_poll=poll_pending_peers,
            clock=time.monotonic,
        )
        coordinator_ref[0] = coordinator
        cadence = CheckpointCadence()

        def boot_state(state: PersistentState, chain: Any, generation: int):
            replay_active = bool(getattr(explorer, "_corpus_replay_active", False))
            replay_needs_trace = (
                bool(getattr(explorer, "_corpus_replay_needs_trace", True))
                if replay_active
                else None
            )
            return coordinator.boot_state(
                state,
                chain,
                generation,
                corpus_replay=replay_active,
                corpus_replay_needs_trace=replay_needs_trace,
                record_read_set=(
                    bool(getattr(explorer, "_read_set_active", False))
                    and not replay_active
                ),
                allow_snapshot_start=True,
            )

        def verify_read_set_reuse(state: PersistentState, chain: Any, generation: int, _donor: Any):
            real_res, real_ops, _ = coordinator.boot_state(
                state,
                chain,
                generation,
                corpus_replay=False,
                record_read_set=False,
                capture_final_state=True,
                allow_snapshot_start=False,
            )
            real_obs = real_res.pop("_read_set_observation", None) or {}
            return real_res, real_ops, real_obs.get("final_state")

        def cross_check(state: PersistentState, chain: Any, generation: int, operation: Any):
            if int(generation) < 2 or len(chain) < 2:
                return False
            return coordinator.submit_cross_check(
                state=state,
                chain=chain,
                generation=generation,
                operation=operation,
                source_for=explorer.cross_check_source,
                timeout_s=float(phase2_state_search.get("max_wall_time_s", 900)),
            )

        explorer_class: Any = RecoveryStateExplorer
        shard_options: Dict[str, Any] = {}
        if shard_count > 1:
            from recovery_search_shard import ShardedRecoveryStateExplorer

            explorer_class = ShardedRecoveryStateExplorer
            shard_options = {
                "shard_count": shard_count,
                "shard_index": shard_index,
                "shard_partition": shard_partition,
            }

        explorer = explorer_class(
            initial_state,
            calibration_operations,
            first_cuts=selected,
            max_cuts=int(phase2_state_search.get("max_cuts", 2)),
            max_new_states=int(phase2_state_search.get("max_new_states", 1000)),
            max_wall_time_s=float(phase2_state_search.get("max_wall_time_s", 900)),
            clock=clock,
            boot_state=boot_state,
            flash_base=flash_base,
            address_ranges=phase2_state_search.get("address_ranges") or (),
            backend_kind=effective_backend_kind,
            torn_word_mode=active_mode,
            torn_word_for_cut=torn_word_for_cut,
            erase_fill=erase_fill,
            corruption_seed=active_seed,
            page_size=page_size,
            erase_geometry=geometry_at,
            program_unit=effective_program_unit,
            recovery_fault_types=(
                phase2_state_search.get("fault_types") or ("power_loss",)
            ),
            cross_check_every=int(phase2_state_search.get("cross_check_every", 100)),
            cross_check=cross_check,
            plan_only=False,
            replay_only=False,
            order=str(phase2_state_search.get("order", "breadth_first") or "breadth_first"),
            max_boots_without_new_coverage=phase2_state_search.get(
                "max_boots_without_new_coverage"
            ),
            initial_coverage=initial_coverage,
            slot_ranges=dict(slot_ranges),
            critical_regions=phase2_state_search.get("critical_regions") or (),
            metadata_regions=metadata_regions,
            bootloader_region=bootloader_region,
            corpus_entries=(chain_corpus or {}).get("entries") or (),
            corpus_configured=chain_corpus is not None,
            corpus_replay_max_entries=int(
                ((chain_corpus or {}).get("config") or {}).get("replay_max_entries", 0)
            ),
            corpus_replay_max_wall_time_s=(
                ((chain_corpus or {}).get("config") or {}).get("replay_max_wall_time_s")
            ),
            read_set_reuse=read_set_cfg if read_set_requested else False,
            determinism_verified=False,
            read_tracking_complete=rs_complete,
            read_tracking_incomplete_reason=rs_incomplete_reason,
            untracked_regions=rs_untracked,
            stimulus_setup_key=stimulus_setup_key if read_set_requested else None,
            verify_read_set_reuse=verify_read_set_reuse if read_set_requested else None,
            prefetch_frontier=coordinator.prefetch,
            replay_corpus_parallel=(
                coordinator.run_parallel_corpus_replay if n_workers > 1 else None
            ),
            driver_functions=(
                (chain_corpus or {}).get("driver_functions")
                or phase2_state_search.get("driver_functions")
                or ()
            ),
            **shard_options,
        )

        inputs: Dict[str, Any] = {}
        incremental_writer = (
            IncrementalCheckpointWriter(
                checkpoint_path,
                default=str,
                write_stub=lambda p, payload: _atomic_write_json(Path(p), payload),
            )
            if checkpoint_path
            else None
        )

        def write_snapshot(checkpoint: Dict[str, Any], elapsed_s: float, started: float, recurring: bool = True) -> None:
            checkpoint["checkpoint_write_s"] = cadence.write_s
            if incremental_writer is not None:
                incremental_writer.write_delta(checkpoint)
            else:
                _atomic_write_json(Path(checkpoint_path), checkpoint)
            booted = len(explorer.results)
            if partial_path:
                name = os.path.relpath(checkpoint_path, os.path.dirname(partial_path) or ".")
                _atomic_write_json(
                    Path(partial_path),
                    partial_report(
                        explorer.summary, name, booted, elapsed_s, explorer.budget.longest_s
                    ),
                )
            cadence.saved(started, clock(), booted if recurring else None)

        def save_progress(elapsed_s: float) -> None:
            if not checkpoint_path:
                return
            now = clock()
            if not cadence.due(now, len(explorer.results)):
                return
            # Ensure every cross-check counted in explorer.summary has passed
            # before persisting an intermediate checkpoint.
            coordinator.wait_cross_checks_idle()
            cp = explorer.checkpoint(
                inputs,
                elapsed_s,
                compact_traces=True,
                snapshot_writer=(
                    incremental_writer.snapshot_writer
                    if incremental_writer is not None
                    else None
                ),
            )
            if cp is not None:
                write_snapshot(cp, elapsed_s, now)

        if checkpoint_path:
            inputs = dict(phase2_state_search.get("checkpoint_inputs") or {})
            inputs["renode_version"] = str(r0.get("renode_version") or "")
            inputs["initial_state_identity"] = initial_state.identity_hex()
            inputs["calibration_trace_sha256"] = trace_json_digest(calibration_operations)
            if resume_path:
                try:
                    restored = load_checkpoint_file(resume_path)
                    explorer.restore(restored, inputs)
                    cadence.write_s = float(restored.get("checkpoint_write_s", 0.0))
                except ValueError as exc:
                    return [{
                        "fault_at": 0,
                        "fault_requested": 0,
                        "fault_type": "rs",
                        "fault_injected": False,
                        "boot_outcome": "infra_error",
                        "infrastructure_error": True,
                        "error": str(exc),
                        "signals": {},
                    }]
            save_progress(explorer._prior_elapsed)

        calibration_operations = compact_trace(calibration_operations)

        samples = int(phase2_state_search.get("determinism_preflight", 0))
        preflight_explicit = bool(
            phase2_state_search.get("determinism_preflight_explicit", False)
        )
        coverage_parity_required = bool(r0.get("recovery_coverage_enabled", False))
        if (
            not preflight_explicit
            and (coverage_parity_required or (read_set_requested and rs_complete))
        ):
            samples = max(1, samples)

        preflight: List[Any] = []
        coverage_selection = None
        preflight_exhausted = False
        preflight_wall_s = 0.0
        preflight_ran = False
        if samples > 0:
            pf_samples = list(explorer.preflight_states(samples))
            if pf_samples:
                preflight_ran = True
                remaining_wall_s = max(
                    0.0,
                    explorer.budget.max_wall_time_s - explorer._prior_elapsed,
                )
                pf_wall_t0 = time.monotonic()
                pf_fn = workers[0].run_preflight
                try:
                    supports_on_wait = "on_wait" in inspect.signature(pf_fn).parameters
                except (TypeError, ValueError):
                    supports_on_wait = False
                if supports_on_wait:
                    pf_resp = pf_fn(
                        pf_samples, remaining_wall_s, on_wait=poll_pending_peers
                    )
                else:
                    pf_resp = pf_fn(pf_samples, remaining_wall_s)
                preflight_wall_s = max(0.0, time.monotonic() - pf_wall_t0)
                preflight = list(pf_resp.get("preflight") or ())
                coverage_selection = pf_resp.get("coverage_selection")
                preflight_exhausted = bool(pf_resp.get("preflight_exhausted", False))
                if pf_resp.get("failure") is not None:
                    fl = pf_resp["failure"]
                    mismatch = RecoveryTraceMismatch(
                        fl.get("reason", "determinism preflight failed"),
                        fl.get("comparison") or {},
                        fl.get("kind", "recovery_state_determinism_preflight"),
                    )
                    row = mismatch.result()
                    row["determinism_preflight"] = preflight
                    if coverage_selection is not None:
                        row["recovery_coverage_mechanism_selection"] = coverage_selection
                    row["recovery_state_search_summary"] = {
                        "complete": False,
                        "states_booted": 0,
                        "cross_checks_run": 0,
                        "determinism_preflight_wall_s": round(preflight_wall_s, 6),
                        "stopped_reason": "determinism_preflight",
                        "workers": n_workers,
                    }
                    return [row]
                if preflight or preflight_exhausted:
                    explorer._prior_elapsed += float(pf_resp.get("elapsed_s", 0.0) or 0.0)

        determinism_ok = bool(not preflight_exhausted and len(preflight) >= 1)
        explorer.set_determinism_verified(determinism_ok)

        selected_coverage_mechanism: Optional[str] = None
        if isinstance(coverage_selection, dict) and coverage_selection.get("selected"):
            selected_coverage_mechanism = (
                str(coverage_selection["selected"]).strip().lower()
            )
        elif coverage_parity_required and not preflight_exhausted:
            if preflight_ran:
                raise WorkerInfrastructureError(
                    "recovery coverage preflight completed without selecting a mechanism",
                    worker_id=0,
                    error_kind="worker_coverage_config_error",
                )
            cov_candidates = [
                str(c).strip().lower()
                for c in (r0.get("recovery_coverage_candidates") or ())
                if str(c).strip()
            ]
            if cov_candidates:
                selected_coverage_mechanism = cov_candidates[0]

        if selected_coverage_mechanism:
            _configure_worker_coverage(workers[0], selected_coverage_mechanism)
        coverage_ready = True
        poll_pending_peers(block_legacy_stubs=True)

        if read_set_requested:
            explorer.configure_read_set_reuse(
                determinism_verified=determinism_ok,
                read_tracking_complete=rs_complete,
                read_tracking_incomplete_reason=rs_incomplete_reason,
                untracked_regions=rs_untracked,
                observed_persistent_ranges=rs_obs_ranges_report,
                immutable_region_sha256=rs_imm_sha,
            )

        run_started = time.monotonic()
        coordinator.start_window()
        try:
            results, summary = explorer.run(save_progress, preflight_exhausted)
            coordinator.wait_all_idle()
            poll_pending_peers()
        except RecoveryTraceMismatch as exc:
            return _mismatch_results(explorer, exc, preflight)
        except RecoverySearchError as exc:
            if isinstance(coordinator._first_error, WorkerInfrastructureError):
                raise coordinator._first_error from exc
            raise
        run_wall_s = max(0.0, time.monotonic() - run_started)
        worker_util = coordinator.drain_and_summarize(wall_time_s=run_wall_s)
        if coordinator.completed_cc_wall_s > 0.0:
            summary["cross_check_wall_s"] = round(
                max(
                    float(summary.get("cross_check_wall_s", 0.0) or 0.0),
                    coordinator.completed_cc_wall_s,
                ),
                6,
            )

        if preflight:
            summary["determinism_preflight"] = preflight
        if preflight_ran or preflight or preflight_exhausted:
            summary["determinism_preflight_wall_s"] = round(preflight_wall_s, 6)
        if coverage_selection is not None:
            summary["recovery_coverage_mechanism_selection"] = coverage_selection

        # Shut down workers cleanly and collect snapshot_start summaries before report finalize.
        search_memory.sample_once()
        unexpected_exit_errors: List[WorkerInfrastructureError] = []
        unexpected_exit_records: List[Dict[str, Any]] = []
        per_worker_by_id = {
            int(entry["worker_id"]): entry
            for entry in worker_util.get("per_worker", [])
            if isinstance(entry, dict) and "worker_id" in entry
        }
        for w in workers:
            search_memory.unregister_worker(w.worker_id)
            stub_peak = getattr(w, "peak_rss_bytes", None)
            if isinstance(stub_peak, int) and not isinstance(stub_peak, bool) and stub_peak > 0:
                search_memory.record_worker_peak(w.worker_id, stub_peak)
            if w.worker_id in admitted_worker_ids or getattr(w, "ready_info", None) is not None:
                snapshot_summaries.append(w.shutdown())
            else:
                w.terminate()
                snapshot_summaries.append(None)
            get_exit_info = getattr(w, "exit_info", None)
            einfo = get_exit_info() if callable(get_exit_info) else None
            if einfo is not None:
                coordinator.record_worker_exit(w.worker_id, einfo)
                pw_entry = per_worker_by_id.get(int(w.worker_id))
                if pw_entry is not None:
                    pw_entry["exit_status"] = einfo["exit_status"]
                    pw_entry["exited_while_idle"] = bool(einfo.get("exited_while_idle", False))
                    pw_entry["oom_killed"] = bool(einfo.get("oom_killed", False))
                    if einfo.get("oom_kill_delta"):
                        pw_entry["oom_kill_delta"] = int(einfo["oom_kill_delta"])
                    if einfo.get("error_kind"):
                        pw_entry["error_kind"] = str(einfo["error_kind"])
                if einfo.get("exit_status", 0) != 0:
                    unexpected_exit_records.append(
                        {"worker_id": int(w.worker_id), **einfo}
                    )
                    get_exit_err = getattr(w, "exit_error", None)
                    err = get_exit_err() if callable(get_exit_err) else None
                    if err is None:
                        err = WorkerInfrastructureError(
                            "worker {} exited unexpectedly (rc={})".format(
                                w.worker_id, einfo["exit_status"]
                            ),
                            worker_id=w.worker_id,
                            error_kind=str(einfo.get("error_kind") or "worker_crash"),
                            exit_status=int(einfo["exit_status"]),
                            exited_while_idle=bool(einfo.get("exited_while_idle", False)),
                        )
                    unexpected_exit_errors.append(err)
            if w in started_workers:
                started_workers.remove(w)

        if unexpected_exit_records:
            worker_util["unexpected_worker_exits"] = unexpected_exit_records
            # Prefer reporting an OOM kill over a generic crash when multiple peers died.
            chosen_err = next(
                (e for e in unexpected_exit_errors if e.error_kind == "worker_oom_kill"),
                unexpected_exit_errors[0],
            )
            chosen_err.worker_utilization = copy.deepcopy(worker_util)
            raise chosen_err

        merged_snapshot_start = _merge_worker_snapshot_summaries(snapshot_summaries)
        if merged_snapshot_start is not None:
            summary["snapshot_start"] = merged_snapshot_start

        checkpoint = None
        assemble_s = 0.0
        if checkpoint_path:
            assemble_started = clock()
            checkpoint = explorer.checkpoint(
                inputs,
                compact_traces=True,
                snapshot_writer=(
                    incremental_writer.snapshot_writer
                    if incremental_writer is not None
                    else None
                ),
            )
            if checkpoint is not None:
                checkpoint["results"] = [dict(row) for row in checkpoint["results"]]
            assemble_s = clock() - assemble_started

        explorer.compare_boot_snapshots()

        if checkpoint_path:
            if checkpoint is not None:
                write_started = clock() - assemble_s
                checkpoint["calibration_operations"] = calibration_operations
                comparison_evidence: Dict[str, Any] = {}
                for saved, reported in zip(checkpoint["results"], results):
                    search = reported["recovery_state_search"]
                    equivalent = search.get("equivalent_chains", [])
                    evidence: Dict[str, Any] = {}
                    if equivalent != saved["recovery_state_search"].get("equivalent_chains", []):
                        evidence["equivalent_chains"] = equivalent
                    if "_sibling_snapshot_comparison" in reported:
                        evidence["sibling_snapshot_comparison"] = reported["_sibling_snapshot_comparison"]
                    if evidence:
                        comparison_evidence[search["state_identity"]] = evidence
                checkpoint["report_comparison_evidence"] = comparison_evidence
                write_snapshot(checkpoint, explorer._elapsed, write_started, recurring=False)
                compact_checkpoint_file(checkpoint_path, default=str)
                summary["checkpoint"] = os.path.basename(checkpoint_path)
            elif os.path.isfile(checkpoint_path):
                cleanup_checkpoint_journal(checkpoint_path)
                try:
                    os.unlink(checkpoint_path)
                except OSError:
                    pass
            else:
                cleanup_checkpoint_journal(checkpoint_path)
            summary["checkpoint_saves"] = cadence.report()

        if not results and summary.get("stopped_reason") == "max_wall_time_s":
            results.append({
                "fault_at": 0,
                "fault_requested": 0,
                "fault_type": "rs",
                "fault_injected": False,
                "boot_outcome": "skipped",
                "skip_reason": "max_wall_time_s",
                "signals": {},
            })

        if first_cut_analysis is not None:
            summary["first_cut_strategy"] = "distinct_states"
            summary["first_cut_cap"] = first_cut_analysis.get("cap")
            for domain in ("program", "erase"):
                domain_summary = first_cut_analysis.get(domain) or {}
                for field in (
                    "candidate_cuts",
                    "distinct_states",
                    "planned_states",
                    "duplicate_cuts",
                    "capped_states",
                ):
                    summary["first_cut_{}_{}".format(domain, field)] = int(
                        domain_summary.get(field, 0)
                    )
            for field in (
                "candidate_cuts",
                "distinct_states",
                "planned_states",
                "duplicate_cuts",
                "capped_states",
            ):
                summary["first_cut_{}".format(field)] = int(
                    first_cut_analysis.get(field, 0)
                )

        if isinstance(summary.get("write_site"), dict):
            summary["write_site"] = dict(summary["write_site"])
            summary["write_site"].update(r0.get("write_site_status") or {})

        summary["first_cut_mode"] = first_cut_mode or "quick"
        summary["first_cut_programs_out_of_range"] = int(excluded.get("write", 0))
        summary["first_cut_erases_out_of_range"] = int(excluded.get("erase", 0))
        summary["first_cuts_out_of_range"] = sum(excluded.values())
        summary["calibration_writes"] = int(total_writes)
        summary["calibration_erases"] = int(total_erases)
        summary["calibration_operations"] = len(calibration_operations)
        if r0.get("deferred_tracking_base"):
            summary["calibration_base_state_identity"] = initial_state.identity_hex()
            summary["deferred_tracking_base"] = True
        if r0.get("recovery_tracking_start_address") is not None:
            summary["recovery_tracking_start_address"] = "0x{:08X}".format(
                int(r0["recovery_tracking_start_address"]) & 0xFFFFFFFF
            )
        if r0.get("backend_kind") == "mram" and int(r0.get("recovery_tracking_start_effective") or 0):
            summary["recovery_boots_reaching_deferred_gate"] = sum(
                1 for row in results
                if row.get("recovery_tracking_gate", {}).get("reached") is True
            )
            summary["recovery_boots_before_deferred_gate"] = sum(
                1 for row in results
                if row.get("recovery_tracking_gate", {}).get("reached") is False
            )

        if shard_options:
            explorer.partition["renode_version"] = str(r0.get("renode_version") or "")
            if not results:
                results.append({
                    "fault_type": "rs",
                    "fault_requested": 0,
                    "fault_at": 0,
                    "fault_injected": False,
                    "boot_outcome": "skipped",
                    "skip_reason": summary.get("stopped_reason"),
                    "signals": {},
                })
            results[0]["state_search_shard"] = explorer.partition

        summary["workers"] = n_workers
        summary["worker_utilization"] = worker_util
        summary["memory"] = search_memory.snapshot()
        summary["session_reuse"] = {
            "enabled": bool(reusable_session is not None),
            "reused_worker_id": 0 if reusable_session is not None else None,
        }

        resolved_vol = r0.get("resolved_volatile_regions")
        if isinstance(resolved_vol, list):
            for row in results:
                row["resolved_volatile_regions"] = [dict(reg) for reg in resolved_vol]

        startup_attr_s = float(r0.get("startup_s", 0.0) or 0.0)
        for row in results:
            if isinstance(row, dict) and isinstance(row.get("boot_time_breakdown"), dict):
                row["boot_time_breakdown"] = add_emulator_start_to_breakdown(
                    row["boot_time_breakdown"], startup_attr_s
                )
                break

        if results:
            results[0]["image_loads"] = r0.get("image_loads")
            results[0]["recovery_state_search_summary"] = dict(summary)

        return results
    finally:
        for w in started_workers:
            try:
                search_memory.unregister_worker(w.worker_id)
            except Exception:
                pass
            try:
                w.terminate()
            except Exception:
                pass
        try:
            search_memory_ctx.__exit__(None, None, None)
        except Exception:
            pass
        discard_trace_spill()
        if os.path.isdir(spill_dir):
            shutil.rmtree(spill_dir, ignore_errors=True)
        for w in workers:
            if getattr(w, "_audit_session", None) is not None:
                continue
            if w.bundle_dir is not None:
                shutil.rmtree(w.bundle_dir, ignore_errors=True)
            if getattr(w, "temp_root", None) is not None:
                shutil.rmtree(w.temp_root, ignore_errors=True)
            if not keep_run_artifacts:
                shutil.rmtree(w.worker_dir, ignore_errors=True)
