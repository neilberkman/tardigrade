# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import base64
import itertools
import json
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from chain_corpus import corpus_text, entry_id, update_corpus  # noqa: E402
from concurrent_state_search import run_concurrent_state_search  # noqa: E402
from profile_loader import RecoveryStateSearchConfig  # noqa: E402
from recovery_state import PersistentState, apply_completed_operation  # noqa: E402
from test_chain_corpus import point_budget_stopped_boot  # noqa: E402


FLASH_BASE = 0x10100000


def _initial_state(size: int = 512) -> PersistentState:
    return PersistentState.from_bytes(
        bytearray([0x00] * size), name="nvm", base_address=FLASH_BASE
    )


def _key(fn: str, offset: int, index_hint: int, occurrence: int = 1) -> dict:
    return {
        "kind": "write",
        "function": fn,
        "call_chain": ["main", fn],
        "target": {"range": "exec", "offset": offset},
        "occurrence": occurrence,
        "index_hint": index_hint,
    }


def _op(index: int, fn: str, offset: int, value: int) -> dict:
    return {
        "kind": "write",
        "operation": "write",
        "write_index": index + 1,
        "operation_index": index,
        "trace_sequence": index,
        "region": "nvm",
        "offset": offset,
        "width": 4,
        "value": value,
        "completed_value": value,
        "pc": "0x10000{:03X}".format(0x10 + index * 4),
        "call_context": "0x10000010@0x1000{:04X}".format(index),
        "corpus_key": _key(fn, offset, index),
    }


def _make_calibration_ops():
    return [
        _op(i, f"cal_write_{i}", i * 16, 0x33000000 + i)
        for i in range(6)
    ]


def _make_entry(keys: list[dict], *, last_outcome: str = "fail") -> dict:
    return {
        "id": entry_id(keys),
        "keys": list(keys),
        "purposes": ["failure"],
        "last_outcome": last_outcome,
        "signature": {"outcome": "no_boot", "issue_reasons": ["boot_outcome"]},
    }


def _deterministic_corpus_boot(state: PersistentState, chain, generation: int):
    """Deterministic multi-cut model whose cut k+1 operations depend on cut k."""
    cut0_idx = int(chain[0]["operation_index"])
    gen = int(generation)
    # Recovery writes depend on the exact cut chain prefix so cut 2 can only be
    # resolved from cut 1's recovery trace (and cut 3 from cut 2's trace).
    ops = []
    if gen == 1:
        ops = [
            _op(0, f"rec1_{cut0_idx}_a", 128 + cut0_idx * 16, 0xA100 + cut0_idx),
            _op(1, f"rec1_{cut0_idx}_b", 256 + cut0_idx * 16, 0xB100 + cut0_idx),
        ]
    elif gen == 2:
        cut1_idx = int(chain[1]["operation_index"])
        ops = [
            _op(0, f"rec2_{cut0_idx}_{cut1_idx}_a", 384 + cut0_idx * 8, 0xC200 + cut1_idx),
            _op(1, f"rec2_{cut0_idx}_{cut1_idx}_b", 448 + cut0_idx * 8, 0xD200 + cut1_idx),
        ]
    outcome = "no_boot" if (gen >= 2 or cut0_idx % 2 == 1) else "success"
    fault_class = "brick" if outcome == "no_boot" else "clean"
    result = {
        "boot_outcome": outcome,
        "fault_class": fault_class,
        "fault_injected": True,
        "fault_at": cut0_idx,
        "fault_type": "rs",
        "signals": {},
        "recovery_coverage": [0x10000000 + cut0_idx * 4 + gen],
    }
    return result, ops, state


class _ParallelReplayWorker:
    """Async stub worker recording dispatch order and delaying delivery by poll count.

    A peer with ``ready_when`` reports ready on the first ``poll_ready`` for
    which that callable is true. With ``dispatch_log``, the host's
    ``submit_boot`` and the ``poll_boot`` that hands a result over append
    ``(step, worker_id, seq, corpus_replay)`` to it, in the host's own order.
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
        delay_fn,
        events: list,
        events_lock: threading.Lock,
        event_order=None,
        ready_when=None,
        dispatch_log: list | None = None,
        boot_fn=None,
    ) -> None:
        self._boot_fn = boot_fn or _deterministic_corpus_boot
        self.worker_id = int(worker_id)
        self.worker_dir = td_path / f"w_{worker_id}"
        self.worker_dir.mkdir(exist_ok=True)
        self.bundle_dir = None
        self._audit_session = None
        self._init_bin = init_bin
        self._cal_json = cal_json
        self._initial_identity = initial_identity
        self._cal_ops = cal_ops
        self._delay_fn = delay_fn
        self._events = events
        self._events_lock = events_lock
        self._event_order = event_order if event_order is not None else itertools.count()
        self._polls_left = 0
        self._ready_when = ready_when
        self._dispatch_log = dispatch_log

        self.startup_s = 0.0
        self.ready_info = None
        self.flash_base = FLASH_BASE

        self._seq = 0
        self._lock = threading.Lock()
        self._pending_result = None
        self._pending_error = None
        self._pending_replay = False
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
            "flash_base": FLASH_BASE,
            "flash_size": 512,
            "page_size": 256,
            "erase_regions": [],
            "erase_fill": 0xFF,
            "effective_backend_kind": "mram",
            "effective_program_unit": 4,
            "torn_word_mode": "corrupted",
            "torn_word_choices": [],
            "torn_word_seed": 3,
            "torn_word_point_modes": [],
            "slot_ranges": {"exec": [FLASH_BASE, FLASH_BASE + 512]},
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
        pass

    def poll_ready(self, *, deadline=None, timeout_s=None):
        if self.ready_info is not None:
            return self.ready_info
        if self._ready_when is None or self._ready_when():
            self.ready_info = self._ready_payload()
            if self._dispatch_log is not None:
                self._dispatch_log.append(("ready", self.worker_id, 0, False))
            return self.ready_info
        return None

    def wait_ready(self, timeout_s: float = 180.0):
        info = self.poll_ready()
        assert info is not None, (
            f"the host blocked on worker {self.worker_id}, which is still starting"
        )
        return info

    def run_preflight(self, samples, remaining_wall_s, *, on_wait=None):
        if on_wait is not None:
            on_wait()
        return {
            "ok": True,
            "preflight": [{"parity": True}],
            "coverage_selection": None,
            "failure": None,
            "preflight_exhausted": False,
            "elapsed_s": 0.001,
        }

    def is_busy(self) -> bool:
        return self._busy

    def submit_boot(self, *, state, chain, generation, corpus_replay=False, **_kw) -> int:
        self._seq += 1
        seq = self._seq
        self._busy = True
        chain_copy = [dict(c) for c in chain]
        self._pending_replay = bool(corpus_replay)
        if self._dispatch_log is not None:
            self._dispatch_log.append(("submit", self.worker_id, seq, bool(corpus_replay)))

        start = next(self._event_order)
        self._polls_left = self._delay_fn(self.worker_id, chain_copy, generation, corpus_replay)

        def _work():
            try:
                res, ops, base = self._boot_fn(state, chain_copy, generation)
                with self._events_lock:
                    self._events.append({
                        "worker_id": self.worker_id,
                        "corpus_replay": bool(corpus_replay),
                        "generation": int(generation),
                        "chain_sig": tuple(
                            (int(c["operation_index"]), str(c.get("address", "")))
                            for c in chain_copy
                        ),
                        "start": start,
                        "end": next(self._event_order),
                    })
                with self._lock:
                    self._pending_result = (seq, res, ops, base, 0.001)
            except BaseException as exc:
                with self._lock:
                    self._pending_error = exc

        threading.Thread(target=_work, daemon=True).start()
        return seq

    def poll_boot(self):
        if self._polls_left:
            self._polls_left -= 1
            return None
        with self._lock:
            if self._pending_error is not None:
                err = self._pending_error
                self._pending_error = None
                self._busy = False
                raise err
            payload = self._pending_result
            if payload is not None:
                self._pending_result = None
                self._busy = False
                if self._dispatch_log is not None:
                    self._dispatch_log.append(
                        ("deliver", self.worker_id, payload[0], self._pending_replay)
                    )
                return payload
        return None

    def shutdown(self):
        return None

    def terminate(self):
        pass


def _run_corpus_search(
    *,
    num_workers: int,
    corpus_entries: list[dict],
    delay_fn,
    max_new_states: int = 4,
    max_cuts: int = 3,
    replay_max_entries: int = 50,
    replay_max_wall_time_s: float | None = None,
    peer_ready_when=None,
    dispatch_log: list | None = None,
    determinism_preflight: int = 1,
    boot_fn=None,
):
    initial = _initial_state()
    cal_ops = _make_calibration_ops()
    events: list[dict] = []
    events_lock = threading.Lock()
    event_order = itertools.count()

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        init_bin = td_path / "initial_state.bin"
        init_bin.write_bytes(bytes(initial.materialize()["nvm"]))
        cal_json = td_path / "calibration_operations.json"
        cal_json.write_text(json.dumps({"operations": cal_ops}), encoding="utf-8")

        corpus_payload = {
            "entries": list(corpus_entries),
            "config": {
                "replay_max_entries": replay_max_entries,
                "replay_max_wall_time_s": replay_max_wall_time_s,
            },
        }
        corpus_file = td_path / "corpus_envelope.json"
        corpus_file.write_text(json.dumps(corpus_payload), encoding="utf-8")

        ss_cfg = {
            "enabled": True,
            "first_cuts": {"mode": "all"},
            "max_cuts": max_cuts,
            "max_new_states": max_new_states,
            "max_wall_time_s": 60.0,
            "cross_check_every": 0,
            "determinism_preflight": determinism_preflight,
            "workers": num_workers,
        }
        ss_b64 = base64.b64encode(json.dumps(ss_cfg).encode("utf-8")).decode("ascii")
        fake_profile = mock.MagicMock()
        fake_profile.name = "parallel_replay_test"
        fake_profile.fault_sweep.phase2_fault.state_search = RecoveryStateSearchConfig(
            enabled=True, workers=num_workers
        )

        def _factory(**kw):
            wid = int(kw["worker_id"])
            return _ParallelReplayWorker(
                worker_id=wid,
                td_path=td_path,
                init_bin=init_bin,
                cal_json=cal_json,
                initial_identity=initial.identity_hex(),
                cal_ops=cal_ops,
                delay_fn=delay_fn,
                events=events,
                events_lock=events_lock,
                event_order=event_order,
                ready_when=None if wid == 0 else peer_ready_when,
                dispatch_log=dispatch_log,
                boot_fn=boot_fn,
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
                robot_vars=[
                    "PHASE2_STATE_SEARCH_B64:" + ss_b64,
                    "CHAIN_CORPUS_FILE:" + str(corpus_file),
                ],
                work_dir=td_path,
                renode_remote_server_dir="",
                num_workers=num_workers,
            )
    return rows, events


def _replay_boots_in_flight_together(dispatch_log: list) -> list[tuple[int, int]]:
    """Pairs of workers that each had a replay boot with the host at the same time.

    A boot is in flight from the host's ``submit_boot`` until the ``poll_boot``
    that hands its result over. The pair ``(a, b)`` means worker ``b`` was
    given a replay boot while worker ``a``'s replay boot was in flight.
    """
    in_flight: set[int] = set()
    pairs: list[tuple[int, int]] = []
    for step, worker_id, _seq, corpus_replay in dispatch_log:
        if not corpus_replay:
            continue
        if step == "submit":
            pairs.extend((other, worker_id) for other in sorted(in_flight))
            in_flight.add(worker_id)
        elif step == "deliver":
            in_flight.discard(worker_id)
    return pairs


def test_parallel_corpus_replay_runs_replay_boots_on_both_workers_at_once() -> None:
    """Acceptance test 1: two workers both execute replay boots, and their boots overlap."""
    # Four independent 2-cut chains: 8 replay boots.
    entries = [
        _make_entry([
            _key(f"cal_write_{i}", i * 16, i),
            _key(f"rec1_{i}_a", 128 + i * 16, 0),
        ])
        for i in range(4)
    ]

    def _no_delay(_wid, _chain, _gen, _is_replay):
        return 0.0

    dispatch_1: list = []
    dispatch_2: list = []
    rows_1, events_1 = _run_corpus_search(
        num_workers=1, corpus_entries=entries, delay_fn=_no_delay, max_new_states=2,
        dispatch_log=dispatch_1,
    )
    rows_2, events_2 = _run_corpus_search(
        num_workers=2, corpus_entries=entries, delay_fn=_no_delay, max_new_states=2,
        dispatch_log=dispatch_2,
    )

    sum_2 = rows_2[0]["recovery_state_search_summary"]

    replay_events_2 = [e for e in events_2 if e["corpus_replay"]]
    workers_seen = {e["worker_id"] for e in replay_events_2}
    assert workers_seen == {0, 1}
    assert len(replay_events_2) == 8

    per_worker = sum_2["worker_utilization"]["per_worker"]
    assert per_worker[0]["replay_boots_completed"] > 0
    assert per_worker[1]["replay_boots_completed"] > 0
    assert (
        per_worker[0]["replay_boots_completed"]
        + per_worker[1]["replay_boots_completed"]
        == 8
    )

    # With two workers the host gives worker 1 a replay boot while worker 0's
    # is still in flight. With one worker no two replay boots are ever in
    # flight together, for the same eight boots.
    assert (0, 1) in _replay_boots_in_flight_together(dispatch_2)
    assert _replay_boots_in_flight_together(dispatch_1) == []
    assert len([e for e in events_1 if e["corpus_replay"]]) == 8
    assert sorted(e["chain_sig"] for e in events_1 if e["corpus_replay"]) == sorted(
        e["chain_sig"] for e in replay_events_2
    )


def test_parallel_corpus_replay_matches_serial_resolutions_reuse_and_corpus_bytes() -> None:
    """Acceptance test 2: resolutions, entries_replayed, prefix_boots_reused, and published corpus are byte-identical."""
    # Mix of shared prefixes (depth 1 & depth 2 fan-out), standalone 1-cut final on shared prefix,
    # independent multi-cut chains, and a not_found entry.
    k0 = _key("cal_write_0", 0, 0)
    k0_a = _key("rec1_0_a", 128, 0)
    k0_b = _key("rec1_0_b", 256, 1)
    k0_a_1 = _key("rec2_0_0_a", 384, 0)
    k0_a_2 = _key("rec2_0_0_b", 448, 1)
    k1 = _key("cal_write_1", 16, 1)
    k1_a = _key("rec1_1_a", 144, 0)
    k2 = _key("cal_write_2", 32, 2)
    k2_b = _key("rec1_2_b", 288, 1)
    k_missing = _key("nonexistent_fn", 999, 99)

    entries = [
        _make_entry([k0, k0_a, k0_a_1]),   # boots k0, k0->k0_a, k0->k0_a->k0_a_1
        _make_entry([k0, k0_a, k0_a_2]),   # reuses k0 AND k0->k0_a!
        _make_entry([k0, k0_b]),           # reuses k0, boots k0->k0_b
        _make_entry([k0]),                 # final cut on k0 -> must still physically boot!
        _make_entry([k1, k1_a]),           # independent chain
        _make_entry([k_missing]),          # not_found
        _make_entry([k2, k2_b]),           # independent chain
    ]
    base_corpus = {"schema_version": 1, "entries": list(entries), "retired": []}

    # Deliberately skew boot delays so worker 1 (running later entries, including
    # the standalone 1-cut final [k0]) finishes BEFORE worker 0 (running entry 0's [k0]).
    def _skewed_delay(wid, chain, gen, is_replay):
        if not is_replay:
            return 0
        if wid == 0 and int(chain[0]["operation_index"]) == 0:
            return 4
        return 0

    rows_1, _ = _run_corpus_search(
        num_workers=1, corpus_entries=entries, delay_fn=_skewed_delay, max_new_states=4
    )
    rows_2, _ = _run_corpus_search(
        num_workers=2, corpus_entries=entries, delay_fn=_skewed_delay, max_new_states=4
    )
    rows_3, _ = _run_corpus_search(
        num_workers=3, corpus_entries=entries, delay_fn=_skewed_delay, max_new_states=4
    )

    def _snapshot(rows):
        summary = rows[0]["recovery_state_search_summary"]
        corp = summary["corpus"]
        updated, _ = update_corpus(base_corpus, rows, corp["records"])
        state_rows = [
            (
                r["recovery_state_search"]["state_identity"],
                r["boot_outcome"],
                r.get("corpus_replay"),
            )
            for r in rows
            if isinstance(r.get("recovery_state_search"), dict)
        ]
        return {
            "entries_replayed": corp["entries_replayed"],
            "entries_not_found": corp["entries_not_found"],
            "entries_deferred": corp["entries_deferred"],
            "replay_boots": corp["replay_boots"],
            "prefix_boots_reused": corp["prefix_boots_reused"],
            "records": corp["records"],
            "state_rows": state_rows,
            "corpus_yaml": corpus_text(updated),
        }

    snap_1 = _snapshot(rows_1)
    snap_2 = _snapshot(rows_2)
    snap_3 = _snapshot(rows_3)

    # Confirm prefix dedup actually fired (k0 reused twice + k0->k0_a reused once = 3).
    assert snap_1["prefix_boots_reused"] == 3
    assert snap_1["entries_replayed"] == 6
    assert snap_1["entries_not_found"] == 1
    assert snap_2 == snap_1
    assert snap_3 == snap_1


def test_parallel_corpus_replay_preserves_per_chain_boot_order() -> None:
    """Acceptance test 3: cut k+1 of any chain never starts before cut k completes."""
    entries = [
        _make_entry([
            _key(f"cal_write_{i}", i * 16, i),
            _key(f"rec1_{i}_a", 128 + i * 16, 0),
            _key(f"rec2_{i}_0_a", 384 + i * 8, 0),
        ])
        for i in range(4)
    ]

    def _varied_delay(wid, chain, gen, is_replay):
        if not is_replay:
            return 0
        return ((int(chain[0]["operation_index"]) + int(gen) + wid) % 3)

    rows, events = _run_corpus_search(
        num_workers=3, corpus_entries=entries, delay_fn=_varied_delay, max_new_states=2
    )
    replay_events = [e for e in events if e["corpus_replay"]]
    assert len(replay_events) == 12  # 4 independent chains * 3 cuts each

    # Group by chain root (cut 0's operation_index) and verify strict temporal order gen 1 -> 2 -> 3.
    by_root: dict[int, dict[int, dict]] = {}
    for ev in replay_events:
        root_idx = ev["chain_sig"][0][0]
        by_root.setdefault(root_idx, {})[ev["generation"]] = ev

    assert set(by_root.keys()) == {0, 1, 2, 3}
    for root_idx, gen_map in by_root.items():
        assert set(gen_map.keys()) == {1, 2, 3}
        assert gen_map[2]["start"] > gen_map[1]["end"], (
            f"chain {root_idx}: cut 2 started before cut 1 completed"
        )
        assert gen_map[3]["start"] > gen_map[2]["end"], (
            f"chain {root_idx}: cut 3 started before cut 2 completed"
        )
    assert rows[0]["recovery_state_search_summary"]["corpus"]["entries_replayed"] == 4


def test_peer_admitted_mid_replay_joins_parallel_corpus_replay_and_wall_cap_defers() -> None:
    """Peer admitted mid-replay takes replay boots; replay wall-time cap defers cleanly."""
    entries = [
        _make_entry([
            _key(f"cal_write_{i}", i * 16, i),
            _key(f"rec1_{i}_a", 128 + i * 16, 0),
        ])
        for i in range(5)
    ]

    def _no_delay(_wid, _chain, _gen, _is_replay):
        return 0

    # Peer 1 finishes starting once worker 0 has been given its first replay
    # boot, so the host admits it while replay is under way, and it joins.
    dispatch: list = []

    def _replay_under_way() -> bool:
        return any(step == "submit" and replay for step, _wid, _seq, replay in dispatch)

    rows_admit, _ = _run_corpus_search(
        num_workers=2,
        corpus_entries=entries,
        delay_fn=_no_delay,
        max_new_states=2,
        peer_ready_when=_replay_under_way,
        dispatch_log=dispatch,
    )
    replay_submits = [
        index for index, (step, _wid, _seq, replay) in enumerate(dispatch)
        if step == "submit" and replay
    ]
    peer_ready = dispatch.index(("ready", 1, 0, False))
    assert replay_submits[0] < peer_ready < replay_submits[-1]
    assert dispatch[replay_submits[0]][1] == 0
    pw = rows_admit[0]["recovery_state_search_summary"]["worker_utilization"]["per_worker"]
    assert pw[0]["replay_boots_completed"] > 0
    assert pw[1]["replay_boots_completed"] > 0

    # The first replay delivery consumes the entire allowance. The host
    # must defer the remaining entries even when workers finish immediately.
    dispatch.clear()

    def replay_clock():
        return 0.125 if any(
            step == "deliver" and replay for step, _wid, _seq, replay in dispatch
        ) else 0.0

    with mock.patch("concurrent_state_search.time", wraps=time) as clock:
        clock.monotonic = replay_clock
        rows_cap, _ = _run_corpus_search(
            num_workers=2,
            corpus_entries=entries,
            delay_fn=_no_delay,
            max_new_states=2,
            replay_max_wall_time_s=0.125,
            dispatch_log=dispatch,
        )
    assert replay_clock() == 0.125
    corp_cap = rows_cap[0]["recovery_state_search_summary"]["corpus"]
    assert corp_cap["entries_deferred"] == len(entries)
    assert corp_cap["deferred_reason"] == "replay_wall_time_limit"
    assert corp_cap["replay_max_wall_time_s"] == 0.125
    assert len(corp_cap["records"]) == len(entries)
    assert all(r["reason"] == "replay_wall_time_limit" for r in corp_cap["records"])


def _first_cut_zero_boot_stopped_once_by_point_budget():
    """Boot model whose first boot of the cut at write 0 is stopped by the point budget.

    The stopped boot reports only the first of its two recovery writes. Every
    later boot, of that cut or any other, runs to its end.
    """
    lock = threading.Lock()
    boots_of_cut_zero = [0]

    def boot(state, chain, generation):
        result, ops, base = _deterministic_corpus_boot(state, chain, generation)
        if generation == 1 and int(chain[0]["operation_index"]) == 0:
            with lock:
                boots_of_cut_zero[0] += 1
                stopped = boots_of_cut_zero[0] == 1
            if stopped:
                return dict(result, **point_budget_stopped_boot()), ops[:1], base
        return result, ops, base

    return boot


def test_replay_stopped_by_point_budget_is_incomplete_and_its_prefix_boot_is_not_reused() -> None:
    k0 = _key("cal_write_0", 0, 0)
    k0_a = _key("rec1_0_a", 128, 0)
    k0_b = _key("rec1_0_b", 256, 1)
    k1 = _key("cal_write_1", 16, 1)
    k1_a = _key("rec1_1_a", 144, 0)
    entries = [
        _make_entry([k0, k0_b]),   # first-cut boot stopped before the write of its second cut
        _make_entry([k0, k0_a]),   # same first cut: boots it again instead of reusing that boot
        _make_entry([k1, k1_a]),   # independent chain, replayed after the stopped entry
    ]
    base_corpus = {"schema_version": 1, "entries": list(entries), "retired": []}

    def _no_delay(_wid, _chain, _gen, _is_replay):
        return 0.0

    def _snapshot(num_workers):
        rows, events = _run_corpus_search(
            num_workers=num_workers,
            corpus_entries=entries,
            delay_fn=_no_delay,
            max_new_states=200,
            boot_fn=_first_cut_zero_boot_stopped_once_by_point_budget(),
        )
        summary = rows[0]["recovery_state_search_summary"]
        corp = summary["corpus"]
        updated, update = update_corpus(base_corpus, rows, corp["records"])
        replay_rows = [
            (
                tuple(c["operation_index"] for c in r["recovery_state_search"]["chain"]["cuts"]),
                r["boot_outcome"],
                r["corpus_replay"]["entry_id"],
                r["corpus_replay"]["final"],
            )
            for r in rows
            if r.get("corpus_replay_step")
        ]
        return {
            "complete": summary["complete"],
            "stopped_reason": summary["stopped_reason"],
            "records": corp["records"],
            "counts": (
                corp["entries_replayed"], corp["entries_not_found"], corp["entries_deferred"],
            ),
            "replay_boots": corp["replay_boots"],
            "prefix_boots_reused": corp["prefix_boots_reused"],
            "replay_rows": replay_rows,
            "classifications": update["classifications"],
            "corpus_yaml": corpus_text(updated),
        }

    serial = _snapshot(1)

    stopped, sibling, independent = serial["records"]
    assert (stopped["status"], stopped.get("reason")) == ("budget_exhausted", "point_budget_exceeded")
    assert stopped["resolved_keys"] == [k0]
    assert sibling["status"] == independent["status"] == "replayed"
    assert serial["counts"] == (2, 0, 1)
    # Write 0 is cut twice: once for the stopped entry and again for its sibling.
    assert serial["prefix_boots_reused"] == 0
    assert serial["replay_boots"] == 5
    assert serial["replay_rows"] == [
        ((0,), "timeout", entries[0]["id"], False),
        ((0,), "success", entries[1]["id"], False),
        ((0, 0), "no_boot", entries[1]["id"], True),
        ((1,), "no_boot", entries[2]["id"], False),
        ((1, 0), "no_boot", entries[2]["id"], True),
    ]
    assert serial["classifications"]["incomplete_replay"] == 1
    assert "not_found" not in serial["classifications"]
    assert (serial["complete"], serial["stopped_reason"]) == (False, "point_budget_exceeded")

    assert _snapshot(2) == serial
    assert _snapshot(3) == serial
