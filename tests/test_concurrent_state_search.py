# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for concurrent multi-worker recovery state search (Item 72)."""

import copy
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

SCRIPTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts"))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from audit_bootloader import parse_args
from audit_report import complete_state_search_policy_reason
from chain_corpus import update_corpus
from concurrent_state_search import (
    ConcurrentBootCoordinator,
    StateSearchWorkerInterface,
    WorkerInfrastructureError,
    _merge_worker_snapshot_summaries,
)
from performance_budget import _state_search_metrics
from profile_loader import (
    ProfileError,
    RecoveryStateSearchConfig,
    _parse_recovery_state_search,
)
from read_set_reuse import compute_state_delta_from_bytes
from recovery_search import RecoveryStateExplorer
from recovery_state import PersistentState, apply_completed_operation


def _make_initial_state(size=256, base=0x10100000):
    return PersistentState.from_bytes(
        bytearray([0x00] * size), name="nvm", base_address=base
    )


def _write_op(index, offset, value, width=4, pc="0x10000010", call_ctx=None):
    op = {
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
        "pc": pc,
    }
    if call_ctx is not None:
        op["call_context"] = call_ctx
    return op


def _make_calibration_ops(count=8):
    return [
        _write_op(i, i * 16, 0x11110000 + i, call_ctx="0x10000010@0x1000{:04X}".format(i))
        for i in range(count)
    ]


def _make_deterministic_boot_fn(
    *,
    read_set_mode=False,
    infra_error_at_first_cut=None,
):
    """Pure deterministic boot model shared between serial and concurrent runs."""

    def boot(state, chain, generation):
        first_idx = int(chain[0]["operation_index"]) if chain else 0
        raw = bytearray(state.materialize()["nvm"])
        # Read only bytes [0..32) when read_set_mode is True, so cuts at offset >= 32
        # match earlier states on their read set and exercise speculative discard!
        head_word = int.from_bytes(bytes(raw[0:4]), "little")
        tail_word = int.from_bytes(bytes(raw[first_idx * 16 : first_idx * 16 + 4]), "little")
        if infra_error_at_first_cut is not None and first_idx == infra_error_at_first_cut and generation == 1:
            return (
                {
                    "fault_at": first_idx,
                    "fault_requested": first_idx,
                    "fault_type": "rs",
                    "fault_injected": True,
                    "fault_address": chain[-1]["address"],
                    "boot_outcome": "infra_error",
                    "boot_slot": None,
                    "fault_class": None,
                    "infrastructure_error": True,
                    "error": "simulated per-boot infra error",
                    "recovery_writes": 0,
                    "semantic_state": {"head": head_word},
                    "fault_semantic_state": {"head": head_word},
                    "signals": {},
                },
                [],
                state,
            )

        rec_ops = [
            _write_op(0, 192, (head_word ^ 0xA5A50000) & 0xFFFFFFFF, pc="0x10000080"),
            _write_op(
                1,
                208,
                ((head_word if read_set_mode else tail_word) ^ 0x5A5A0000) & 0xFFFFFFFF,
                pc="0x10000090",
            ),
        ]
        if generation >= 2 and not read_set_mode:
            rec_ops = []
        outcome = "success" if (head_word & 1) == 0 else "boot_failure"
        fault_class = "recoverable" if outcome == "success" else "brick"
        post_state = state
        for op in rec_ops:
            post_state = apply_completed_operation(post_state, op, erase_fill=0x00)
        res = {
            "fault_at": first_idx,
            "fault_requested": first_idx,
            "fault_type": "rs",
            "fault_injected": True,
            "fault_address": chain[-1]["address"],
            "boot_outcome": outcome,
            "boot_slot": "exec" if outcome == "success" else None,
            "fault_class": fault_class,
            "infrastructure_error": False,
            "recovery_writes": len(rec_ops),
            "semantic_state": {"head": head_word, "writes": len(rec_ops)},
            "fault_semantic_state": {"head": head_word},
            "signals": {"recovery_state_generation": int(generation)},
            "recovery_coverage": {
                "executed_pcs": [0x10000100 + first_idx * 4, 0x10000200 + int(generation) * 4]
            },
        }
        if read_set_mode:
            post_raw = bytes(post_state.materialize()["nvm"])
            delta = compute_state_delta_from_bytes(
                state,
                {"nvm": post_raw},
                written_spans_by_region={"nvm": [(192, 196), (208, 212)] if rec_ops else []},
                program_unit=4,
            )
            res["_read_set_observation"] = {
                "complete": True,
                "spans_by_region": {"nvm": [(0, 32)]},
                "written_spans_by_region": {"nvm": [(192, 196), (208, 212)] if rec_ops else []},
                "has_recovery_trace": generation < 2,
                "final_state_delta": delta,
                "final_state": post_state,
            }
        return res, rec_ops, state

    return boot


def _worker_wire_payload(field, context, function_name="run_recovery_state_search_worker"):
    """Evaluate the runner's wire dictionary with deterministic emulator inputs."""
    import ast
    from pathlib import Path

    tree = ast.parse((Path(SCRIPTS_DIR) / "run_runtime_fault_sweep.py").read_text())
    layout = next(node for node in tree.body if isinstance(node, ast.Assign)
                  and any(isinstance(target, ast.Name) and target.id == "postmortem_layout"
                          for target in node.targets))
    context.setdefault("postmortem_layout", ast.literal_eval(layout.value))
    worker = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                  and node.name == function_name)
    payload = next(
        node for node in ast.walk(worker)
        if isinstance(node, ast.Dict)
        and any(isinstance(key, ast.Constant) and key.value == field for key in node.keys)
    )
    return eval(compile(ast.Expression(payload), "worker_payload", "eval"), context)


def _serve_unanswered_worker(ipc, port):
    """Serve real IPC boots and release cross-check replies on test control."""
    import socket
    from pathlib import Path
    from concurrent_state_search import _atomic_write_json

    ipc = Path(ipc)
    initial_state = _make_initial_state()
    cal = _make_calibration_ops(2)
    init_bin_path = str(ipc / "initial_state.bin")
    Path(init_bin_path).write_bytes(initial_state.materialize()["nvm"])
    cal_ops_path = str(ipc / "calibration_operations.json")
    _atomic_write_json(Path(cal_ops_path), {"operations": cal})
    context = dict(
        initial_state=initial_state, init_bin_path=init_bin_path,
        cal_ops_path=cal_ops_path, total_writes=len(cal), total_erases=0,
        flash_base=0x10100000, flash_size=256, page_size=16, erase_fill=0,
        effective_backend_kind="mram", effective_program_unit=4,
        active_mode="corrupted", active_choices=[], active_seed=0,
        serialized_point_modes=[], slot_ranges={}, _ss_metadata_regions=[],
        _ss_bootloader_region=None, backend={"kind": "mram"},
        tracking_start_address_config=0, recovery_tracking_start_address=None,
        _recovery_tracking_start=lambda: 0, rs_complete=True,
        rs_incomplete_reason=None, rs_untracked=[], _ss_obs_report=[],
        _ss_obs_spans=[], _ss_imm_sha=None, static_stim_parts=[],
        stim_gen_sensitive=False, renode_version="stub", image_load_provenance=lambda: [],
        resolved_vol=None, _session_emulator_start_and_load_s=0,
        cov_enabled=False, cov_candidates=[], phase2_wall_timeout_s=60,
    )
    _atomic_write_json(ipc / "ready.json", _worker_wire_payload("initial_state_file", context))
    boot = _make_deterministic_boot_fn()
    channel = socket.create_connection(("127.0.0.1", int(port))).makefile("rwb", buffering=0)
    seq = 1
    while channel.readline():
        req_path = ipc / "req_{}.json".format(seq)
        command = "idle"
        if req_path.is_file():
            req = json.loads(req_path.read_text())
            command = req["cmd"]
            if command == "cross_check":
                print("stub emulator executing cross-check seq {}".format(seq), flush=True)
                print("stub runner has not returned", file=sys.stderr, flush=True)
                channel.write(json.dumps(req).encode() + b"\n")
                # The response is released only by the test control channel.
                while True:
                    action = channel.readline()
                    if not action:
                        return
                    if action == b"answer\n":
                        expected = PersistentState.from_bytes(
                            Path(req["state_file"]).read_bytes(), name="nvm", base_address=0x10100000
                        )
                        status = _worker_wire_payload("matched", dict(mismatch=None, expected=expected),
                                                      "_phase2_chain_cross_check")
                        payload = _worker_wire_payload("status", dict(
                            next_seq=seq, status=status, _time=time, cc_t0=time.time(),
                        ))
                        _atomic_write_json(ipc / "resp_{}.json".format(seq), payload)
                        req_path.unlink()
                        seq += 1
                        channel.write(b"answered\n")
                        break
                    channel.write(b"unanswered\n")
                continue
            if command == "shutdown":
                from types import SimpleNamespace
                payload = _worker_wire_payload("boots_executed", dict(
                    next_seq=seq, boots_executed=seq - 1, snapshot_mgr=SimpleNamespace(requested=False),
                ))
                _atomic_write_json(ipc / "resp_{}.json".format(seq), payload)
                channel.write(b"shutdown\n")
                return
            assert command == "boot", req
            st = PersistentState.from_bytes(Path(req["state_file"]).read_bytes(),
                                           name="nvm", base_address=0x10100000)
            res, ops, _ = boot(st, req["chain"], req["generation"])
            payload = _worker_wire_payload("trace_base_same_as_input", dict(
                next_seq=seq, res=res, ops=ops, tb_same=True, tb_file=None,
                tb_marks=[], ser_obs=None, _time=time, boot_t0=time.time(),
            ))
            _atomic_write_json(ipc / "resp_{}.json".format(seq), payload)
            req_path.unlink()
            seq += 1
        channel.write(command.encode() + b"\n")


def _run_unanswered_worker(wall_cap, pool_size=2, *, answer=False, idle_wait_events=None, answer_events=None):
    """Drive the sweep, real pool and stub subprocesses with a controlled clock."""
    import socket
    from pathlib import Path
    from profile_loader import load_profile
    from sweep import run_runtime_sweep

    repo = Path(SCRIPTS_DIR).parent
    profile = load_profile(repo / "examples/phase2_mram_parity/profile_state_search.yaml")
    config = profile.fault_sweep.phase2_fault.state_search
    config.workers = pool_size
    # Use the same long boot budget as the nRF52 revert search.
    profile.fault_sweep.run_duration = "20.0"
    config.max_wall_time_s = wall_cap
    config.first_cut_mode = "all"
    config.determinism_preflight = 0
    clock = [0.0]
    channels = []
    commands = []
    requests = []
    waiting_cross_checks = set()
    finished_channels = set()
    with tempfile.TemporaryDirectory() as td, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()

        def stub_command(_runner, command, *_args):
            ipc = next(command[index + 1].split(":", 1)[1]
                       for index, value in enumerate(command)
                       if value == "--variable" and command[index + 1].startswith("STATE_SEARCH_WORKER_DIR:"))
            commands.append(ipc)
            return [sys.executable, "-c",
                    "import runpy, sys; runpy.run_path(sys.argv[1])['_serve_unanswered_worker'](*sys.argv[2:])",
                    __file__, ipc, str(listener.getsockname()[1])]

        def advance_workers(_interval):
            while len(channels) < len(commands):
                connection, _ = listener.accept()
                channels.append(connection.makefile("rwb", buffering=0))
                connection.close()
            if idle_wait_events is not None and not idle_wait_events:
                pending = [json.loads(path.read_text()) for ipc in commands
                           for path in Path(ipc).glob("req_*.json")]
                if len(pending) == pool_size and all(
                    req["cmd"] == "boot" and req["generation"] >= 2 for req in pending
                ):
                    clock[0] = float(wall_cap) + 1
                    idle_wait_events.append((len(pending), clock[0]))
                    return
            for channel in channels:
                if channel in finished_channels:
                    continue
                channel.write(b"answer\n" if answer and channel in waiting_cross_checks else b"step\n")
                reply = channel.readline().decode().strip()
                if reply.startswith("{"):
                    requests.append(json.loads(reply))
                    waiting_cross_checks.add(channel)
                    clock[0] = max(clock[0], float(wall_cap)) + 1 if answer else clock[0] + float(wall_cap)
                elif reply == "answered":
                    waiting_cross_checks.discard(channel)
                    if answer_events is not None:
                        answer_events.append(clock[0])
                elif reply == "shutdown":
                    finished_channels.add(channel)
                elif reply == "unanswered":
                    raise AssertionError("cross-check exceeded the search wall cap")
                elif reply == "boot":
                    clock[0] = max(clock[0], 6.0)

        try:
            with mock.patch("concurrent_state_search.prepare_renode_command", stub_command), mock.patch(
                "concurrent_state_search.time.monotonic", lambda: clock[0]
            ), mock.patch("concurrent_state_search.time.sleep", advance_workers):
                if pool_size == 1:
                    from concurrent_state_search import run_concurrent_state_search
                    try:
                        rows = run_concurrent_state_search(
                            repo_root=repo, renode_test="stub-worker", robot_suite="tests/ota_fault_point.robot",
                            profile=profile, robot_vars=profile.robot_vars(repo, materialize=False),
                            work_dir=Path(td), renode_remote_server_dir="", num_workers=1,
                        )
                    except WorkerInfrastructureError as exc:
                        rows = exc
                else:
                    rows = run_runtime_sweep(
                        repo_root=repo, renode_test="stub-worker", robot_suite="tests/ota_fault_point.robot",
                        profile=profile, fault_points=[0], robot_vars=profile.robot_vars(repo, materialize=False),
                        work_dir=Path(td), renode_remote_server_dir="", include_control=False,
                        num_workers=2, evaluation_mode="execute", fault_types_list=["rs"],
                    )
        finally:
            for channel in channels:
                channel.close()
    return profile, rows, requests


class _ThreadedFakeWorker(StateSearchWorkerInterface):
    """Threaded worker fake executing boots truly concurrently with crash injection.

    With ``dispatch_log``, the host's ``submit_boot`` and the ``poll_boot``
    that hands a result over append ``(step, worker_id)`` to it, in the host's
    own order.
    """

    def __init__(
        self,
        worker_id,
        boot_fn,
        *,
        crash_on_seq=None,
        protocol_bad_seq=False,
        delay_polls=0,
        dispatch_log=None,
    ):
        self.worker_id = int(worker_id)
        self._dispatch_log = dispatch_log
        self.startup_s = 0.01
        self._boot_fn = boot_fn
        self._crash_on_seq = crash_on_seq
        self._protocol_bad_seq = protocol_bad_seq
        self._delay_polls = delay_polls
        self._seq = 0
        self._lock = threading.Lock()
        self._busy = False
        self._done_payload = None
        self._done_error = None
        self._thread = None
        self.terminated = False

    def is_busy(self):
        with self._lock:
            return self._busy

    def submit_boot(
        self,
        *,
        state,
        chain,
        generation,
        observe_trace=False,
        corpus_replay=False,
        record_read_set=False,
        capture_final_state=False,
        allow_snapshot_start=True,
    ):
        self._seq += 1
        seq = self._seq
        self._polls_left = self._delay_polls
        with self._lock:
            self._busy = True
            self._done_payload = None
            self._done_error = None
        if self._dispatch_log is not None:
            self._dispatch_log.append(("submit", self.worker_id))

        def _run():
            try:
                if self._crash_on_seq is not None and seq == self._crash_on_seq:
                    raise WorkerInfrastructureError(
                        "simulated crash on worker {} seq {}".format(self.worker_id, seq),
                        worker_id=self.worker_id,
                        error_kind="worker_crash",
                    )
                res, ops, base = self._boot_fn(state, chain, generation)
                res_copy = copy.deepcopy(res)
                if not record_read_set and not capture_final_state:
                    res_copy.pop("_read_set_observation", None)
                ret_seq = seq + 99 if self._protocol_bad_seq else seq
                with self._lock:
                    self._done_payload = (ret_seq, res_copy, copy.deepcopy(ops), base, 0.001)
            except BaseException as exc:
                with self._lock:
                    self._done_error = exc

        self._thread = threading.Thread(target=_run, daemon=True)
        self._thread.start()
        return seq

    def poll_boot(self):
        if self._polls_left:
            self._polls_left -= 1
            return None
        with self._lock:
            if self._done_error is not None:
                err = self._done_error
                self._done_error = None
                self._busy = False
                raise err
            if self._done_payload is not None:
                payload = self._done_payload
                self._done_payload = None
                self._busy = False
                if self._dispatch_log is not None:
                    self._dispatch_log.append(("deliver", self.worker_id))
                return payload
        return None

    def terminate(self):
        self.terminated = True


def _most_boots_in_flight(dispatch_log):
    """Largest number of boots the host had out at once, from a worker dispatch log."""
    in_flight = most = 0
    for step, _worker_id in dispatch_log:
        in_flight += 1 if step == "submit" else -1
        most = max(most, in_flight)
    return most


def _run_explorer_serial(
    initial,
    cal_ops,
    boot_fn,
    *,
    order="breadth_first",
    max_cuts=2,
    max_new_states=100,
    read_set_reuse=False,
):
    first_cuts = [("write", i) for i in range(len(cal_ops))]
    t = [0.0]

    def clock():
        t[0] += 0.001
        return t[0]

    def _boot(state, chain, generation):
        res, ops, base = boot_fn(state, chain, generation)
        res = copy.deepcopy(res)
        if not getattr(exp, "_read_set_active", False):
            res.pop("_read_set_observation", None)
        return res, ops, base

    def _verify(state, chain, generation, _donor):
        res, ops, _ = boot_fn(state, chain, generation)
        res = copy.deepcopy(res)
        obs = res.pop("_read_set_observation", None) or {}
        return res, ops, obs.get("final_state")

    exp = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=first_cuts,
        max_cuts=max_cuts,
        max_new_states=max_new_states,
        max_wall_time_s=600.0,
        clock=clock,
        boot_state=_boot,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        erase_fill=0x00,
        order=order,
        read_set_reuse={"enabled": True, "verify_every": 2} if read_set_reuse else False,
        determinism_verified=True,
        read_tracking_complete=True,
        verify_read_set_reuse=_verify if read_set_reuse else None,
    )
    return exp.run()


def _run_explorer_concurrent(
    initial,
    cal_ops,
    boot_fn,
    *,
    workers_count=4,
    order="breadth_first",
    max_cuts=2,
    max_new_states=100,
    read_set_reuse=False,
    worker_delays=None,
    crash_worker=None,
    dispatch_log=None,
):
    first_cuts = [("write", i) for i in range(len(cal_ops))]
    t = [0.0]

    def clock():
        t[0] += 0.001
        return t[0]

    workers = []
    for wid in range(workers_count):
        extra_delay = (
            worker_delays[wid] if worker_delays and wid < len(worker_delays) else 0
        )
        crash_seq = 1 if (crash_worker is not None and wid == crash_worker) else None
        workers.append(
            _ThreadedFakeWorker(
                wid,
                boot_fn,
                crash_on_seq=crash_seq,
                delay_polls=extra_delay,
                dispatch_log=dispatch_log,
            )
        )
    coord = ConcurrentBootCoordinator(workers, poll_interval_s=0.002, clock=clock)

    def _boot(state, chain, generation):
        return coord.boot_state(
            state,
            chain,
            generation,
            corpus_replay=bool(getattr(exp, "_corpus_replay_active", False)),
            record_read_set=bool(getattr(exp, "_read_set_active", False)),
        )

    def _verify(state, chain, generation, _donor):
        res, ops, _ = coord.boot_state(
            state,
            chain,
            generation,
            corpus_replay=False,
            record_read_set=False,
            capture_final_state=True,
            allow_snapshot_start=False,
        )
        obs = res.pop("_read_set_observation", None) or {}
        return res, ops, obs.get("final_state")

    exp = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=first_cuts,
        max_cuts=max_cuts,
        max_new_states=max_new_states,
        max_wall_time_s=600.0,
        clock=clock,
        boot_state=_boot,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        erase_fill=0x00,
        order=order,
        read_set_reuse={"enabled": True, "verify_every": 2} if read_set_reuse else False,
        determinism_verified=True,
        read_tracking_complete=True,
        verify_read_set_reuse=_verify if read_set_reuse else None,
        prefetch_frontier=coord.prefetch,
    )
    coord.start_window()
    results, summary = exp.run()
    util = coord.drain_and_summarize()
    return results, summary, util, workers


def _strip_wall_summary_fields(rows):
    cleaned = copy.deepcopy(rows)
    for row in cleaned:
        if "recovery_state_search_summary" in row:
            row["recovery_state_search_summary"].pop("elapsed_s", None)
            row["recovery_state_search_summary"].pop("longest_work_s", None)
    return cleaned


class TestConcurrentStateSearch(unittest.TestCase):
    def test_byte_identical_rows_and_corpus_deltas_across_orders(self):
        """Acceptance Test 1: N workers produces byte-identical rows & corpus deltas to 1 worker."""
        initial = _make_initial_state()
        cal_ops = _make_calibration_ops(6)
        # Deliberately skew delays so higher workers finish BEFORE worker 0!
        boot_fn = _make_deterministic_boot_fn()

        for order in ("breadth_first", "best_first", "coverage_guided", "write_site"):
            serial_rows, serial_summary = _run_explorer_serial(
                initial, cal_ops, boot_fn, order=order, max_cuts=2
            )
            conc_rows, conc_summary, util, _ = _run_explorer_concurrent(
                initial,
                cal_ops,
                boot_fn,
                workers_count=4,
                order=order,
                max_cuts=2,
                worker_delays=[3, 2, 1, 0],
            )
            self.assertEqual(
                json.dumps(_strip_wall_summary_fields(serial_rows), sort_keys=True),
                json.dumps(_strip_wall_summary_fields(conc_rows), sort_keys=True),
                "Rows diverged for order={}".format(order),
            )
            self.assertEqual(serial_summary["states_booted"], conc_summary["states_booted"])
            self.assertEqual(serial_summary["states_reused"], conc_summary["states_reused"])
            self.assertEqual(util["workers"], 4)
            self.assertGreaterEqual(util["workers_used"], 2)

            # Verify corpus update output is byte-identical too.
            base_corpus = {"schema_version": 1, "entries": []}
            c_serial, d_serial = update_corpus(
                copy.deepcopy(base_corpus),
                serial_rows,
                [],
            )
            c_conc, d_conc = update_corpus(
                copy.deepcopy(base_corpus),
                conc_rows,
                [],
            )
            self.assertEqual(
                json.dumps(c_serial, sort_keys=True),
                json.dumps(c_conc, sort_keys=True),
            )
            self.assertEqual(
                json.dumps(d_serial, sort_keys=True),
                json.dumps(d_conc, sort_keys=True),
            )

    def test_byte_identical_with_read_set_reuse_and_speculative_discard(self):
        """Read-set reuse stays byte-identical even when speculative boots are discarded."""
        initial = _make_initial_state()
        cal_ops = _make_calibration_ops(8)
        boot_fn = _make_deterministic_boot_fn(read_set_mode=True)

        serial_rows, serial_summary = _run_explorer_serial(
            initial, cal_ops, boot_fn, max_cuts=2, read_set_reuse=True
        )
        conc_rows, conc_summary, util, _ = _run_explorer_concurrent(
            initial,
            cal_ops,
            boot_fn,
            workers_count=4,
            max_cuts=2,
            read_set_reuse=True,
            worker_delays=[3, 2, 1, 0],
        )
        self.assertGreater(serial_summary["states_reused_by_read_set"], 0)
        self.assertEqual(
            serial_summary["states_reused_by_read_set"],
            conc_summary["states_reused_by_read_set"],
        )
        self.assertEqual(
            serial_summary["states_reused_exact"],
            conc_summary["states_reused_exact"],
        )
        self.assertEqual(
            json.dumps(_strip_wall_summary_fields(serial_rows), sort_keys=True),
            json.dumps(_strip_wall_summary_fields(conc_rows), sort_keys=True),
        )
        self.assertGreaterEqual(util["speculative_boots_discarded"], 0)

    def test_n_workers_boot_n_frontier_states_at_once_and_report_utilization(self):
        """Acceptance Test 2: N workers boot up to N frontier states at once + utilization."""
        initial = _make_initial_state()
        cal_ops = _make_calibration_ops(8)
        boot_fn = _make_deterministic_boot_fn()

        dispatch_1 = []
        r1, s1, u1, _ = _run_explorer_concurrent(
            initial, cal_ops, boot_fn, workers_count=1, max_cuts=2, max_new_states=8,
            dispatch_log=dispatch_1,
        )
        dispatch_4 = []
        r4, s4, u4, _ = _run_explorer_concurrent(
            initial, cal_ops, boot_fn, workers_count=4, max_cuts=2, max_new_states=8,
            dispatch_log=dispatch_4,
        )

        self.assertEqual(s1["states_booted"], 8)
        self.assertEqual(s4["states_booted"], 8)
        self.assertEqual(
            json.dumps(_strip_wall_summary_fields(r1), sort_keys=True),
            json.dumps(_strip_wall_summary_fields(r4), sort_keys=True),
        )
        # One worker has one boot out at a time. Four workers are each given a
        # state before the host takes any result back.
        self.assertEqual(_most_boots_in_flight(dispatch_1), 1)
        self.assertEqual(_most_boots_in_flight(dispatch_4), 4)
        self.assertEqual(u4["workers"], 4)
        self.assertEqual(u4["workers_used"], 4)
        self.assertEqual(u4["total_active_s"], u4["boots_completed"] * 0.001)
        self.assertEqual(
            u4["aggregate_utilization"],
            round(u4["total_active_s"] / (4 * u4["wall_time_s"]), 4),
        )
        self.assertEqual(len(u4["per_worker"]), 4)
        for pw in u4["per_worker"]:
            self.assertGreater(pw["boots_completed"], 0)
            self.assertEqual(pw["active_s"], pw["boots_completed"] * 0.001)
            self.assertEqual(pw["utilization"], round(pw["active_s"] / u4["wall_time_s"], 4))

    def test_worker_crash_aborts_cleanly_and_terminates_all_workers(self):
        """Acceptance Test 3a: Worker crash propagates as infrastructure error and terminates peers."""
        initial = _make_initial_state()
        cal_ops = _make_calibration_ops(8)
        boot_fn = _make_deterministic_boot_fn()
        workers = [
            _ThreadedFakeWorker(wid, boot_fn, crash_on_seq=(1 if wid == 2 else None))
            for wid in range(4)
        ]
        coord = ConcurrentBootCoordinator(workers, poll_interval_s=0.002)
        exp = RecoveryStateExplorer(
            initial,
            cal_ops,
            first_cuts=[("write", i) for i in range(8)],
            max_cuts=2,
            max_new_states=20,
            max_wall_time_s=60.0,
            clock=time.monotonic,
            boot_state=lambda s, c, g: coord.boot_state(s, c, g),
            flash_base=0x10100000,
            backend_kind="mram",
            torn_word_mode="corrupted",
            erase_fill=0x00,
            prefetch_frontier=coord.prefetch,
        )
        with self.assertRaises(WorkerInfrastructureError) as ctx:
            exp.run()
        self.assertEqual(ctx.exception.worker_id, 2)
        self.assertEqual(ctx.exception.error_kind, "worker_crash")
        self.assertTrue(all(w.terminated for w in workers))

    def test_state_level_infra_error_preserved_without_drop_or_duplication(self):
        """Acceptance Test 3b: Per-state infra_error is preserved identically, never dropped/duplicated."""
        initial = _make_initial_state()
        cal_ops = _make_calibration_ops(6)
        boot_fn = _make_deterministic_boot_fn(infra_error_at_first_cut=3)

        serial_rows, serial_summary = _run_explorer_serial(
            initial, cal_ops, boot_fn, max_cuts=2
        )
        conc_rows, conc_summary, _, _ = _run_explorer_concurrent(
            initial,
            cal_ops,
            boot_fn,
            workers_count=4,
            max_cuts=2,
            worker_delays=[3, 2, 1, 0],
        )
        self.assertEqual(
            json.dumps(_strip_wall_summary_fields(serial_rows), sort_keys=True),
            json.dumps(_strip_wall_summary_fields(conc_rows), sort_keys=True),
        )
        infra_rows = [r for r in conc_rows if r.get("infrastructure_error")]
        self.assertEqual(len(infra_rows), 1)
        self.assertEqual(infra_rows[0]["fault_at"], 3)
        # Ensure zero duplicated state identities
        identities = [r["recovery_state_search"]["state_identity"] for r in conc_rows]
        self.assertEqual(len(identities), len(set(identities)))
        self.assertEqual(serial_summary["states_booted"], conc_summary["states_booted"])

    def test_profile_loader_and_cli_workers_validation(self):
        cfg = _parse_recovery_state_search({"enabled": True, "workers": 4})
        self.assertEqual(cfg.workers, 4)
        self.assertEqual(cfg.to_runtime_dict()["workers"], 4)

        cfg_default = _parse_recovery_state_search({"enabled": True})
        self.assertEqual(cfg_default.workers, 1)
        self.assertNotIn("workers", cfg_default.to_runtime_dict())

        with self.assertRaises(ProfileError):
            RecoveryStateSearchConfig(enabled=False, workers=2)
        with self.assertRaises(ProfileError):
            _parse_recovery_state_search({"enabled": True, "workers": 0})
        with self.assertRaises(ProfileError):
            _parse_recovery_state_search({"enabled": True, "workers": 65})
        with self.assertRaises(ProfileError):
            _parse_recovery_state_search({"enabled": True, "workers": True})

        with mock.patch.object(
            sys, "argv", ["audit_bootloader.py", "--profile", "foo.yaml", "--output", "out.json"]
        ):
            args_default = parse_args()
        self.assertEqual(args_default.workers, 1)
        self.assertFalse(getattr(args_default, "_workers_explicit", False))

        with mock.patch.object(
            sys,
            "argv",
            ["audit_bootloader.py", "--profile", "foo.yaml", "--output", "out.json", "--workers", "1"],
        ):
            args_explicit = parse_args()
        self.assertEqual(args_explicit.workers, 1)
        self.assertTrue(getattr(args_explicit, "_workers_explicit", False))

        with mock.patch.object(
            sys,
            "argv",
            ["audit_bootloader.py", "--profile", "foo.yaml", "--output", "out.json", "--workers", "4"],
        ):
            args_four = parse_args()
        self.assertEqual(args_four.workers, 4)
        self.assertTrue(getattr(args_four, "_workers_explicit", False))

    def test_report_policy_perf_metrics_and_snapshot_merge(self):
        search = {
            "complete": True,
            "stopped_reason": "complete",
            "first_cut_states_computed": 4,
            "states_computed": 10,
            "states_booted": 10,
            "states_reused": 0,
            "first_cuts_selected": 4,
            "recovery_operations_considered": 20,
            "first_cuts_out_of_range": 0,
            "first_cut_programs_out_of_range": 0,
            "first_cut_erases_out_of_range": 0,
            "cross_checks_run": 1,
            "cross_checks_passed": 1,
            "workers": 4,
            "worker_utilization": {
                "workers": 4,
                "workers_used": 4,
                "aggregate_utilization": 0.85,
            },
            "corpus": {
                "configured": False,
                "entries_available": 0,
                "entries_replayed": 0,
                "entries_not_found": 0,
                "entries_deferred": 0,
                "replay_boots": 0,
                "replay_boots_counted_in_states_booted": True,
            },
        }
        self.assertIsNone(
            complete_state_search_policy_reason(
                {
                    "recovery_state_search": search,
                    "campaign_integrity": {"complete": True},
                    "unclassified_findings": 0,
                },
                allow_empty_corpus=True,
            )
        )
        metrics = _state_search_metrics(search)
        self.assertEqual(metrics["workers"], 4)
        self.assertEqual(metrics["worker_utilization"]["aggregate_utilization"], 0.85)

        bad_search = copy.deepcopy(search)
        bad_search["workers"] = 0
        self.assertIsNotNone(
            complete_state_search_policy_reason(
                {
                    "recovery_state_search": bad_search,
                    "campaign_integrity": {"complete": True},
                    "unclassified_findings": 0,
                },
                allow_empty_corpus=True,
            )
        )

        merged = _merge_worker_snapshot_summaries([
            {
                "requested": True,
                "active": True,
                "mode": "auto",
                "snapshot_boots": 5,
                "cold_boots": 0,
                "verifications_run": 1,
                "verifications_passed": 1,
                "verifications_failed": 0,
                "fallback_to_cold": False,
                "capture_wall_s": 0.3,
                "variants_captured": 1,
                "variants_refused": 0,
                "verify_every": 10,
            },
            {
                "requested": True,
                "active": False,
                "mode": "auto",
                "snapshot_boots": 2,
                "cold_boots": 3,
                "verifications_run": 1,
                "verifications_passed": 0,
                "verifications_failed": 1,
                "fallback_to_cold": True,
                "fallback_reason": "snapshot_cold_boot_mismatch",
                "capture_wall_s": 0.4,
                "variants_captured": 1,
                "variants_refused": 0,
                "verify_every": 10,
            },
        ])
        self.assertEqual(merged["snapshot_boots"], 7)
        self.assertEqual(merged["cold_boots"], 3)
        self.assertTrue(merged["fallback_to_cold"])
        self.assertFalse(merged["active"])
        self.assertEqual(merged["verifications_failed"], 1)

    def test_cross_check_answer_after_search_wall_cap_is_a_budget_stop(self):
        from audit_report import summarize_runtime_sweep

        for pool_size in (1, 2):
            with self.subTest(pool_size=pool_size):
                answer_events = []
                profile, rows, requests = _run_unanswered_worker(
                    15, pool_size, answer=True, answer_events=answer_events
                )
                self.assertIsInstance(rows, list, str(rows))
                summary = summarize_runtime_sweep(
                    rows, profile=profile, expected_fault_points=1, expected_control_points=0,
                    planned_fault_types=["rs"],
                )
                self.assertTrue(requests)
                self.assertEqual(len(answer_events), len(requests))
                self.assertTrue(all(t > 15 for t in answer_events))
                self.assertEqual(summary["recovery_state_search"]["stopped_reason"], "max_wall_time_s")
                self.assertEqual(summary["infrastructure_error_points"], 0)
                self.assertEqual(summary["timeout_points"], 0)
                self.assertTrue(all(row.get("error_kind") != "worker_cross_check_timeout" for row in rows))

    def test_cross_check_wait_for_busy_boots_does_not_consume_request_allowance(self):
        from audit_report import summarize_runtime_sweep

        idle_wait_events = []
        answer_events = []
        profile, rows, requests = _run_unanswered_worker(
            15, answer=True, idle_wait_events=idle_wait_events, answer_events=answer_events
        )
        summary = summarize_runtime_sweep(
            rows, profile=profile, expected_fault_points=1, expected_control_points=0,
            planned_fault_types=["rs"],
        )
        self.assertEqual(idle_wait_events, [(2, 16.0)])
        self.assertEqual(summary["infrastructure_error_points"], 0)
        self.assertEqual(len(requests), 1)
        self.assertEqual(summary["recovery_state_search"]["stopped_reason"], "max_wall_time_s")
        self.assertEqual(len(answer_events), len(requests))
        self.assertEqual(summary["timeout_points"], 0)

    def test_unanswered_cross_check_obeys_search_wall_cap_with_worker_diagnostics(self):
        for wall_cap in (15, 900):
            with self.subTest(wall_cap=wall_cap):
                _, rows, requests = _run_unanswered_worker(wall_cap)
                self.assertEqual(len(rows), 1)
                row = rows[0]
                self.assertEqual(row["error_kind"], "worker_cross_check_timeout")
                self.assertEqual(len(requests), 1)
                request = requests[0]
                self.assertIn("seq {}".format(request["seq"]), row["error"])
                self.assertIn("chain_length={}".format(len(request["chain"])), row["error"])
                self.assertIn("generation={}".format(request["generation"]), row["error"])
                self.assertIn(json.dumps(request["operation"], sort_keys=True), row["error"])
                self.assertIn("after {:.1f}s".format(wall_cap), row["error"])
                self.assertIn("emulator process alive=True", row["error"])
                self.assertIn("STDOUT:", row["error"])
                self.assertIn("stub emulator executing cross-check", row["error"])
                self.assertIn("STDERR:\nstub runner has not returned", row["error"])

    def test_unanswered_cross_check_in_single_worker_pool_keeps_infrastructure_cause(self):
        _, error, requests = _run_unanswered_worker(900, pool_size=1)
        self.assertEqual(len(requests), 1)
        self.assertEqual(error.error_kind, "worker_cross_check_timeout")
        self.assertIn("after 900.0s", str(error))
        self.assertIn("emulator process alive=True", str(error))
        self.assertIn("stub runner has not returned", str(error))

    def test_unanswered_cross_check_fails_as_infrastructure_without_run_duration_advice(self):
        from audit_report import assemble_audit_verdict, summarize_runtime_sweep

        profile, rows, _ = _run_unanswered_worker(900)
        summary = summarize_runtime_sweep(
            rows, profile=profile, expected_fault_points=1, expected_control_points=0,
            planned_fault_types=["rs"],
        )
        verdict, causes = assemble_audit_verdict(summary, profile.expect)
        self.assertTrue(verdict.startswith("FAIL"), verdict)
        self.assertIn("worker did not answer a cross-check", verdict)
        self.assertNotIn("run_duration", verdict)
        self.assertEqual(causes[0]["id"], "infrastructure")
        self.assertEqual(causes[0]["kind"], "worker_cross_check_timeout")
        self.assertEqual(summary["infrastructure_error_points"], 1)
        self.assertEqual(summary["timeout_points"], 0)
        self.assertFalse(summary["campaign_complete"])
        self.assertFalse(summary["recovery_state_search"]["complete"])
        self.assertEqual(summary["recovery_state_search"]["stopped_reason"], "worker_cross_check_timeout")

    def test_sweep_converts_worker_crash_and_timeout_like_serial_failure(self):
        """Acceptance Test 3c: sweep.py reports concurrent worker crashes identically to serial."""
        # The sweep deletes transient directories anywhere under its work_dir.
        work_dir = tempfile.TemporaryDirectory()
        self.addCleanup(work_dir.cleanup)
        from pathlib import Path
        from sweep import run_runtime_sweep

        fake_search_cfg = RecoveryStateSearchConfig(enabled=True, workers=2)
        fake_profile = mock.MagicMock()
        fake_profile.name = "test_concurrent"
        fake_profile.fault_sweep.phase2_fault.state_search = fake_search_cfg
        fake_profile.fault_sweep.evaluation_mode = "execute"

        for err_kind, expected_outcome, expected_infra, expected_timeout in (
            ("worker_crash", "infra_error", True, False),
            ("worker_timeout", "timeout", False, True),
        ):
            with mock.patch(
                "concurrent_state_search.run_concurrent_state_search",
                side_effect=WorkerInfrastructureError(
                    "boom {}".format(err_kind),
                    worker_id=1,
                    error_kind=err_kind,
                ),
            ), mock.patch("sweep.build_control_robot_vars", return_value=[]), mock.patch(
                "sweep.build_fault_robot_vars", return_value=[]
            ):
                rows = run_runtime_sweep(
                    repo_root=Path(work_dir.name),
                    renode_test="renode-test",
                    robot_suite="tests/ota_fault_point.robot",
                    profile=fake_profile,
                    fault_points=[0],
                    robot_vars=[],
                    work_dir=Path(work_dir.name),
                    renode_remote_server_dir="",
                    include_control=False,
                    num_workers=2,
                    evaluation_mode="execute",
                    fault_types_list=["rs"],
                )
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row["fault_type"], "rs")
            self.assertEqual(row["boot_outcome"], expected_outcome)
            self.assertEqual(bool(row["infrastructure_error"]), expected_infra)
            self.assertEqual(bool(row["timeout"]), expected_timeout)
            self.assertFalse(row["fault_injected"])
            self.assertIn("boom", row["error"])

    def test_sharded_concurrent_search_matches_serial_and_skips_foreign_prefetch(self):
        """Item 113: sharded search with workers=2 matches serial parity with zero foreign prefetch."""
        from recovery_search_shard import ShardedRecoveryStateExplorer

        initial = PersistentState.from_bytes(
            bytearray([0xFF] * 256), name="nvm", base_address=0x10000000
        )
        cal_ops = _make_calibration_ops(count=6)
        boot_fn = _make_deterministic_boot_fn()
        selected = tuple(("write", i) for i in range(6))

        for shard_count in (4,):
            for shard_index in range(shard_count):
                serial_exp = ShardedRecoveryStateExplorer(
                    initial,
                    cal_ops,
                    first_cuts=selected,
                    max_cuts=2,
                    max_new_states=200,
                    max_wall_time_s=60.0,
                    clock=lambda: 0.0,
                    boot_state=boot_fn,
                    flash_base=0x10000000,
                    shard_count=shard_count,
                    shard_index=shard_index,
                    shard_partition="state_identity",
                )
                serial_rows, serial_summary = serial_exp.run()

                workers = [_ThreadedFakeWorker(i, boot_fn, delay_polls=2) for i in range(2)]
                coordinator = ConcurrentBootCoordinator(workers, poll_interval_s=0.001)
                conc_exp = ShardedRecoveryStateExplorer(
                    initial,
                    cal_ops,
                    first_cuts=selected,
                    max_cuts=2,
                    max_new_states=200,
                    max_wall_time_s=60.0,
                    clock=lambda: 0.0,
                    boot_state=lambda st, ch, gen: coordinator.boot_state(st, ch, gen),
                    flash_base=0x10000000,
                    prefetch_frontier=coordinator.prefetch,
                    shard_count=shard_count,
                    shard_index=shard_index,
                    shard_partition="state_identity",
                )
                coordinator.start_window()
                conc_rows, conc_summary = conc_exp.run()
                util = coordinator.drain_and_summarize(wall_time_s=0.1)

                self.assertEqual(
                    [r["recovery_state_search"]["state_identity"] for r in conc_rows],
                    [r["recovery_state_search"]["state_identity"] for r in serial_rows],
                )
                self.assertEqual(
                    [r["boot_outcome"] for r in conc_rows],
                    [r["boot_outcome"] for r in serial_rows],
                )
                self.assertEqual(conc_exp.partition, serial_exp.partition)
                self.assertEqual(
                    conc_summary["states_booted"], serial_summary["states_booted"]
                )
                # Shard-aware prefetch must never speculatively boot foreign states.
                self.assertEqual(util["speculative_boots_discarded"], 0)
                if serial_summary["states_booted"] >= 2:
                    self.assertEqual(util["workers_used"], 2)

    def test_sharded_sweep_dispatches_concurrent_workers_with_audit_session_reuse(self):
        """Item 113: sharded workers=2 runs concurrent search and forwards audit_session."""
        # The sweep deletes transient directories anywhere under its work_dir.
        work_dir = tempfile.TemporaryDirectory()
        self.addCleanup(work_dir.cleanup)
        from pathlib import Path
        from sweep import run_runtime_sweep

        fake_search_cfg = RecoveryStateSearchConfig(
            enabled=True, workers=2, shard_count=4, shard_index=0
        )
        fake_profile = mock.MagicMock()
        fake_profile.name = "test_sharded_concurrent"
        fake_profile.fault_sweep.phase2_fault.state_search = fake_search_cfg
        fake_profile.fault_sweep.evaluation_mode = "execute"
        fake_profile.expect.control_outcome = "success"
        fake_profile.expect.control_slot = None
        fake_profile.expect.control_image = None
        fake_profile.has_update_sequence = False
        fake_profile.success_criteria.image_hash = False
        fake_profile.success_criteria.pc_in_slot = ""
        fake_profile.success_criteria.vtor_in_slot = ""
        fake_profile.success_criteria.marker = None
        fake_profile.success_criteria.marker_address = None
        fake_profile.success_criteria.marker_value = None
        fake_profile.success_criteria.otadata_expect = None
        fake_profile.success_criteria.allowed_images = ()
        fake_profile.success_criteria.approved_image_running = None

        captured = {}

        class _FakeSession:
            def __init__(self):
                self.control_calls = 0

            def run_control(self, **_kw):
                self.control_calls += 1
                return {
                    "fault_at": -1,
                    "fault_type": "control",
                    "fault_injected": False,
                    "boot_outcome": "success",
                    "final_boot_outcome": "success",
                    "signals": {},
                }

            def enter_rs_worker(self, **_kw):
                return 1

            def finish_rs_worker(self, _seq, **_kw):
                pass

        session = _FakeSession()

        def _fake_concurrent(**kwargs):
            captured.update(kwargs)
            return [{
                "fault_at": 0,
                "fault_type": "rs",
                "fault_injected": True,
                "boot_outcome": "success",
                "signals": {},
            }]

        with mock.patch(
            "concurrent_state_search.run_concurrent_state_search",
            side_effect=_fake_concurrent,
        ), mock.patch("sweep.build_control_robot_vars", return_value=[]), mock.patch(
            "sweep.build_fault_robot_vars", return_value=[]
        ):
            rows = run_runtime_sweep(
                repo_root=Path(work_dir.name),
                renode_test="renode-test",
                robot_suite="tests/ota_fault_point.robot",
                profile=fake_profile,
                fault_points=[0],
                robot_vars=[],
                work_dir=Path(work_dir.name),
                renode_remote_server_dir="",
                include_control=True,
                num_workers=2,
                evaluation_mode="execute",
                fault_types_list=["rs"],
                audit_session=session,
            )

        self.assertEqual(session.control_calls, 1)
        self.assertEqual(captured["num_workers"], 2)
        self.assertIs(captured["audit_session"], session)
        self.assertEqual(len(rows), 2)

    def test_corpus_replay_strips_read_set_observation_for_concurrent_and_single_worker(self):
        """Item 120: corpus-replay rows never leak _read_set_observation or raw bytes."""
        import json
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        from chain_corpus import entry_id
        from chain_keys import cut_keys
        from read_set_reuse import compute_state_delta_from_bytes
        from recovery_search_shard import ShardedRecoveryStateExplorer
        from report_formats import write_audit_report

        initial = PersistentState.from_bytes(
            bytearray([0xFF] * 256), name="nvm", base_address=0x10000000
        )
        cal_ops = _make_calibration_ops(count=12)
        cal_keys = cut_keys(
            cal_ops,
            [("nvm_write_{}".format(i), "boot_go") for i in range(len(cal_ops))],
            0x10000000,
            (),
        )
        for op, key in zip(cal_ops, cal_keys):
            op["corpus_key"] = key
        first_key = cal_keys[0]
        selected = tuple(("write", i) for i in range(len(cal_ops)))
        base_boot_fn = _make_deterministic_boot_fn()

        def boot_with_writing_obs(state, chain, generation):
            res, ops, trace_base = base_boot_fn(state, chain, generation)
            post = bytearray(state.materialize()["nvm"])
            post[0:4] = b"\x11\x22\x33\x44"
            delta = compute_state_delta_from_bytes(
                state,
                {"nvm": bytes(post)},
                written_spans_by_region={"nvm": ((0, 4),)},
                program_unit=4,
            )
            # Contains raw CPython bytes inside final_state_delta['writes_by_region']['nvm'].
            self.assertIsInstance(delta["writes_by_region"]["nvm"][0][1], bytes)
            res["_read_set_observation"] = {
                "complete": True,
                "spans_by_region": {"nvm": ((0, 256),)},
                "written_spans_by_region": {"nvm": ((0, 4),)},
                "has_recovery_trace": bool(ops),
                "final_state_delta": delta,
            }
            return res, ops, trace_base

        corpus_entry = {
            "id": entry_id([first_key]),
            "keys": [dict(first_key)],
        }

        def _assert_write_audit_report_succeeds(rows, summary):
            with tempfile.TemporaryDirectory() as td:
                out_path = Path(td) / "report.json"
                args = SimpleNamespace(
                    output=str(out_path),
                    junit=None,
                    sarif=None,
                    html=None,
                    clause_mapping=None,
                    profile="fake.yaml",
                )
                profile = SimpleNamespace(name="fake", bootloader_elf=None)
                data = {
                    "verdict": "PASS",
                    "runtime_sweep_results": rows,
                    "recovery_state_search": summary,
                }
                write_audit_report(args, data, profile, Path(td))
                parsed = json.loads(out_path.read_text(encoding="utf-8"))
                self.assertEqual(len(parsed["runtime_sweep_results"]), len(rows))
                for row in parsed["runtime_sweep_results"]:
                    self.assertNotIn("_read_set_observation", row)

        # 1. Single-worker (workers=1) corpus replay (both replay_only=False and True).
        for replay_only in (False, True):
            exp_single = ShardedRecoveryStateExplorer(
                initial,
                cal_ops,
                first_cuts=selected,
                max_cuts=2,
                max_new_states=64,
                max_wall_time_s=60.0,
                clock=lambda: 0.0,
                boot_state=boot_with_writing_obs,
                flash_base=0x10000000,
                shard_count=4,
                shard_index=0,
                shard_partition="state_identity",
                corpus_entries=[corpus_entry],
                corpus_configured=True,
                corpus_replay_max_entries=1,
                replay_only=replay_only,
                read_set_reuse=True,
                read_set_verify_every=1,
                determinism_verified=True,
                read_tracking_complete=True,
            )
            rows_single, summary_single = exp_single.run()
            self.assertGreaterEqual(summary_single["corpus"]["entries_replayed"], 1)
            self.assertTrue(any(r.get("corpus_replay_step") for r in rows_single))
            for row in rows_single:
                self.assertNotIn("_read_set_observation", row)
            _assert_write_audit_report_succeeds(rows_single, summary_single)

        # 2. Sharded concurrent (workers=2, shard_count=4) with read_set_reuse=True:
        #    test both the normal skip (record_read_set=False during corpus replay)
        #    and defense-in-depth when a worker still returns _read_set_observation
        #    with raw CPython bytes on a corpus-replay row.
        for force_worker_obs_on_replay in (False, True):
            workers = [
                _ThreadedFakeWorker(i, boot_with_writing_obs, delay_polls=2)
                for i in range(2)
            ]
            coordinator = ConcurrentBootCoordinator(workers, poll_interval_s=0.001)
            recorded_flags = []

            def _conc_boot(st, ch, gen, _force=force_worker_obs_on_replay):
                replay_active = bool(getattr(exp_conc, "_corpus_replay_active", False))
                rec_rs = (
                    bool(getattr(exp_conc, "_read_set_active", False))
                    if _force
                    else (bool(getattr(exp_conc, "_read_set_active", False)) and not replay_active)
                )
                recorded_flags.append((replay_active, rec_rs))
                return coordinator.boot_state(
                    st,
                    ch,
                    gen,
                    corpus_replay=replay_active,
                    record_read_set=rec_rs,
                )

            exp_conc = ShardedRecoveryStateExplorer(
                initial,
                cal_ops,
                first_cuts=selected,
                max_cuts=2,
                max_new_states=64,
                max_wall_time_s=60.0,
                clock=lambda: 0.0,
                boot_state=_conc_boot,
                flash_base=0x10000000,
                prefetch_frontier=coordinator.prefetch,
                shard_count=4,
                shard_index=0,
                shard_partition="state_identity",
                corpus_entries=[corpus_entry],
                corpus_configured=True,
                corpus_replay_max_entries=1,
                read_set_reuse=True,
                read_set_verify_every=1,
                determinism_verified=True,
                read_tracking_complete=True,
            )
            coordinator.start_window()
            rows_conc, summary_conc = exp_conc.run()
            util = coordinator.drain_and_summarize(wall_time_s=0.1)

            self.assertEqual(util["workers_used"], 2)
            self.assertGreaterEqual(summary_conc["corpus"]["entries_replayed"], 1)
            self.assertTrue(any(r.get("corpus_replay_step") for r in rows_conc))
            for row in rows_conc:
                self.assertNotIn("_read_set_observation", row)
            if force_worker_obs_on_replay:
                self.assertTrue(any(is_replay and rec for is_replay, rec in recorded_flags))
            else:
                self.assertTrue(any(is_replay and not rec for is_replay, rec in recorded_flags))
            _assert_write_audit_report_succeeds(rows_conc, summary_conc)

    def test_concurrent_search_propagates_recovery_coverage_mechanism_to_all_workers(self):
        """Item 123: auto fallback, explicit mechanism, and fail-closed propagation."""
        import base64
        import json
        import tempfile
        from pathlib import Path
        from concurrent_state_search import (
            RenodeStateSearchWorker,
            run_concurrent_state_search,
        )

        initial = PersistentState.from_bytes(
            bytearray([0xFF] * 256), name="nvm", base_address=0x10000000
        )
        cal_ops = _make_calibration_ops(count=8)
        base_boot_fn = _make_deterministic_boot_fn()

        def _run_with_stub_workers(
            *,
            requested_mech: str,
            candidates: list,
            selected_mech: str,
            fail_worker_id: int | None = None,
            mismatch_worker_id: int | None = None,
        ):
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                init_bin = td_path / "initial_state.bin"
                init_bin.write_bytes(bytes(initial.materialize()["nvm"]))
                cal_json = td_path / "calibration_operations.json"
                cal_json.write_text(
                    json.dumps({"operations": cal_ops}), encoding="utf-8"
                )
                created_workers = []

                class _CovStubWorker:
                    def __init__(self, *, worker_id, **_kw):
                        self.worker_id = int(worker_id)
                        self.worker_dir = td_path / "w{}".format(worker_id)
                        self.worker_dir.mkdir(exist_ok=True)
                        self.bundle_dir = None
                        self._audit_session = None
                        self.startup_s = 0.01
                        self.flash_base = 0x10000000
                        self.preflight_calls = 0
                        self.configure_calls = []
                        self.selected_mechanism = None
                        self.boot_mechanisms = []
                        self.terminated = False
                        self._seq = 0
                        self._pending = None
                        created_workers.append(self)

                    def start(self):
                        pass

                    def wait_ready(self, timeout_s=180.0):
                        return {
                            "ok": True,
                            "initial_state_file": str(init_bin),
                            "initial_state_identity": initial.identity_hex(),
                            "initial_state_uncorrectable_words": [],
                            "calibration_operations_file": str(cal_json),
                            "total_writes": len(cal_ops),
                            "total_erases": 0,
                            "flash_base": 0x10000000,
                            "flash_size": 256,
                            "page_size": 256,
                            "erase_fill": 0xFF,
                            "effective_backend_kind": "mram",
                            "effective_program_unit": 4,
                            "torn_word_mode": "corrupted",
                            "torn_word_choices": [],
                            "torn_word_seed": 0,
                            "torn_word_point_modes": [],
                            "slot_ranges": {"exec": [0x10000000, 0x10000100]},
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
                            "startup_s": 0.01,
                            "recovery_coverage_enabled": True,
                            "recovery_coverage_candidates": list(candidates),
                            "phase2_wall_timeout_s": 60.0,
                        }

                    def run_preflight(self, samples, remaining_wall_s):
                        self.preflight_calls += 1
                        # Worker 0 qualifies fallback candidate and updates its local state.
                        self.selected_mechanism = selected_mech
                        cand_log = []
                        for c in candidates:
                            if c == selected_mech:
                                cand_log.append({"mechanism": c, "parity": True})
                                break
                            cand_log.append(
                                {
                                    "mechanism": c,
                                    "parity": False,
                                    "failed_comparison": "recording_on_vs_off",
                                }
                            )
                        return {
                            "ok": True,
                            "preflight": [
                                {"parity": True, "coverage_mechanism": selected_mech}
                            ],
                            "coverage_selection": {
                                "requested": requested_mech,
                                "selected": selected_mech,
                                "candidates": cand_log,
                            },
                            "failure": None,
                            "preflight_exhausted": False,
                            "elapsed_s": 0.01,
                        }

                    def configure_coverage(self, mechanism, timeout_s=30.0):
                        self.configure_calls.append(mechanism)
                        if fail_worker_id == self.worker_id:
                            raise WorkerInfrastructureError(
                                "worker {} refused {}".format(self.worker_id, mechanism),
                                worker_id=self.worker_id,
                                error_kind="worker_coverage_config_error",
                            )
                        if mismatch_worker_id == self.worker_id:
                            return "block_begin_hook"
                        self.selected_mechanism = mechanism
                        return mechanism

                    def is_busy(self):
                        return self._pending is not None

                    def submit_boot(self, *, state, chain, generation, **_kw):
                        self._seq += 1
                        # Mirrors _recovery_coverage_mechanism(): falls back to candidates[0]
                        # if selected_mechanism was never propagated!
                        eff_mech = self.selected_mechanism or candidates[0]
                        self.boot_mechanisms.append(eff_mech)
                        res, ops, base = base_boot_fn(state, chain, generation)
                        res["recovery_coverage_mechanism"] = eff_mech
                        self._pending = (self._seq, res, ops, base, 0.005)
                        return self._seq

                    def poll_boot(self):
                        if self._pending is None:
                            return None
                        payload = self._pending
                        self._pending = None
                        return payload

                    def shutdown(self):
                        return None

                    def terminate(self):
                        self.terminated = True

                ss_cfg = {
                    "enabled": True,
                    "first_cuts": {"mode": "all"},
                    "max_cuts": 2,
                    "max_new_states": 32,
                    "max_wall_time_s": 60.0,
                    "cross_check_every": 0,
                    "workers": 2,
                }
                ss_b64 = base64.b64encode(
                    json.dumps(ss_cfg).encode("utf-8")
                ).decode("ascii")
                fake_profile = mock.MagicMock()
                fake_profile.name = "cov_prop_test"
                fake_profile.fault_sweep.phase2_fault.state_search = (
                    RecoveryStateSearchConfig(enabled=True, workers=2)
                )

                with mock.patch(
                    "concurrent_state_search.RenodeStateSearchWorker",
                    side_effect=lambda **kw: _CovStubWorker(**kw),
                ):
                    rows = run_concurrent_state_search(
                        repo_root=td_path,
                        renode_test="renode-test",
                        robot_suite="tests/ota_fault_point.robot",
                        profile=fake_profile,
                        robot_vars=["PHASE2_STATE_SEARCH_B64:" + ss_b64],
                        work_dir=td_path,
                        renode_remote_server_dir="",
                        num_workers=2,
                    )
                return rows, created_workers

        # Acceptance Test 1: auto mode rejects block_begin_hook on worker 0 and selects
        # oneshot_address_hooks -> propagated to BOTH workers; zero boots use block_begin_hook.
        rows_auto, workers_auto = _run_with_stub_workers(
            requested_mech="auto",
            candidates=["block_begin_hook", "oneshot_address_hooks", "execution_tracing"],
            selected_mech="oneshot_address_hooks",
        )
        self.assertEqual(workers_auto[0].preflight_calls, 1)
        self.assertEqual(workers_auto[1].preflight_calls, 0)
        self.assertEqual(workers_auto[0].configure_calls, ["oneshot_address_hooks"])
        self.assertEqual(workers_auto[1].configure_calls, ["oneshot_address_hooks"])
        self.assertGreater(len(workers_auto[0].boot_mechanisms), 0)
        self.assertGreater(len(workers_auto[1].boot_mechanisms), 0)
        for w in workers_auto:
            self.assertTrue(all(m == "oneshot_address_hooks" for m in w.boot_mechanisms))
            self.assertNotIn("block_begin_hook", w.boot_mechanisms)
        summary_auto = rows_auto[0]["recovery_state_search_summary"]
        self.assertEqual(
            summary_auto["recovery_coverage_mechanism_selection"]["selected"],
            "oneshot_address_hooks",
        )

        # Acceptance Test 2: explicit mechanism execution_tracing qualifies once on worker 0
        # and runs uniformly on both workers without requalifying on worker 1.
        rows_exp, workers_exp = _run_with_stub_workers(
            requested_mech="execution_tracing",
            candidates=["execution_tracing"],
            selected_mech="execution_tracing",
        )
        self.assertEqual(workers_exp[0].preflight_calls, 1)
        self.assertEqual(workers_exp[1].preflight_calls, 0)
        self.assertEqual(workers_exp[0].configure_calls, ["execution_tracing"])
        self.assertEqual(workers_exp[1].configure_calls, ["execution_tracing"])
        for w in workers_exp:
            self.assertGreater(len(w.boot_mechanisms), 0)
            self.assertTrue(all(m == "execution_tracing" for m in w.boot_mechanisms))
        self.assertEqual(
            rows_exp[0]["recovery_state_search_summary"][
                "recovery_coverage_mechanism_selection"
            ]["selected"],
            "execution_tracing",
        )

        # Acceptance Test 3: worker 1 refuses configure_coverage (or returns wrong mechanism)
        # -> fails closed with WorkerInfrastructureError before dispatching any boots.
        with self.assertRaises(WorkerInfrastructureError) as ctx_refuse:
            _run_with_stub_workers(
                requested_mech="auto",
                candidates=["block_begin_hook", "oneshot_address_hooks", "execution_tracing"],
                selected_mech="oneshot_address_hooks",
                fail_worker_id=1,
            )
        self.assertEqual(ctx_refuse.exception.error_kind, "worker_coverage_config_error")
        self.assertEqual(ctx_refuse.exception.worker_id, 1)

        with self.assertRaises(WorkerInfrastructureError) as ctx_mismatch:
            _run_with_stub_workers(
                requested_mech="auto",
                candidates=["block_begin_hook", "oneshot_address_hooks", "execution_tracing"],
                selected_mech="oneshot_address_hooks",
                mismatch_worker_id=1,
            )
        self.assertEqual(ctx_mismatch.exception.error_kind, "worker_coverage_config_error")

        # Also test RenodeStateSearchWorker.configure_coverage() and submit_boot() IPC wire format.
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            w = object.__new__(RenodeStateSearchWorker)
            w.worker_id = 1
            w.ipc_dir = td_path
            w._seq = 0
            w._pending_seq = None
            w._pending_state = None
            w._pending_record_rs = False
            w._pending_started_t = 0.0
            w._proc = None
            w._coverage_mechanism = None

            # Positive ack + boot request carries coverage_mechanism.
            (td_path / "resp_1.json").write_text(
                json.dumps({"ok": True, "seq": 1, "selected_mechanism": "oneshot_address_hooks"}),
                encoding="utf-8",
            )
            applied = w.configure_coverage("oneshot_address_hooks", timeout_s=5.0)
            self.assertEqual(applied, "oneshot_address_hooks")
            req1 = json.loads((td_path / "req_1.json").read_text(encoding="utf-8"))
            self.assertEqual(
                req1,
                {"cmd": "configure_coverage", "seq": 1, "mechanism": "oneshot_address_hooks"},
            )
            w.submit_boot(state=initial, chain=(), generation=1)
            req2 = json.loads((td_path / "req_2.json").read_text(encoding="utf-8"))
            self.assertEqual(req2["cmd"], "boot")
            self.assertEqual(req2["coverage_mechanism"], "oneshot_address_hooks")

            # Negative refusal raises WorkerInfrastructureError.
            w._pending_seq = None
            (td_path / "resp_3.json").write_text(
                json.dumps({"ok": False, "seq": 3, "error": "mechanism rejected"}),
                encoding="utf-8",
            )
            with self.assertRaises(WorkerInfrastructureError) as ctx_wire:
                w.configure_coverage("execution_tracing", timeout_s=5.0)
            self.assertEqual(ctx_wire.exception.error_kind, "worker_coverage_config_error")

    def test_partial_worker_launch_failure_cleans_up_started_workers_logs_and_reused_session(self):
        """Item 124: partial launch failure terminates worker 0, closes logs, and aborts reused session."""
        import base64
        import json
        import tempfile
        from pathlib import Path
        from concurrent_state_search import (
            RenodeStateSearchWorker,
            run_concurrent_state_search,
        )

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
        fake_profile.name = "partial_launch_test"
        fake_profile.fault_sweep.phase2_fault.state_search = RecoveryStateSearchConfig(
            enabled=True, workers=2
        )

        # Acceptance Test 1: stub workers where worker 0 starts and worker 1 raises OSError.
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            stubs = []

            class _LaunchStubWorker:
                def __init__(self, *, worker_id, **_kw):
                    self.worker_id = int(worker_id)
                    self.worker_dir = td_path / "stub_w{}".format(worker_id)
                    self.worker_dir.mkdir(exist_ok=True)
                    self.bundle_dir = None
                    self._audit_session = None
                    self.started = False
                    self.terminated = False
                    stubs.append(self)

                def start(self):
                    if self.worker_id == 1:
                        raise OSError("spawn failed")
                    self.started = True

                def terminate(self):
                    self.terminated = True

            with mock.patch(
                "concurrent_state_search.RenodeStateSearchWorker",
                side_effect=lambda **kw: _LaunchStubWorker(**kw),
            ):
                with self.assertRaisesRegex(OSError, "spawn failed"):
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
            self.assertEqual(len(stubs), 2)
            self.assertTrue(stubs[0].started)
            self.assertTrue(stubs[0].terminated)
            self.assertFalse(stubs[1].started)

        # Acceptance Test 2: real RenodeStateSearchWorker instances where subprocess.Popen
        # succeeds for worker 0 and raises OSError for worker 1 -> worker 0's process is
        # terminated and neither worker leaves _stdout_fp or _stderr_fp open.
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            real_workers = []
            opened_handles = []

            class _FakePopen:
                def __init__(self):
                    self.pid = 999999
                    self.terminated = False
                    self.killed = False
                    self.returncode = None

                def poll(self):
                    return self.returncode

                def terminate(self):
                    self.terminated = True
                    self.returncode = -15

                def kill(self):
                    self.killed = True
                    self.returncode = -9

                def wait(self, timeout=None):
                    if self.returncode is None:
                        self.returncode = -15
                    return self.returncode

            fake_proc_0 = _FakePopen()
            popen_calls = [0]

            def _fake_popen(*_args, **kwargs):
                popen_calls[0] += 1
                if kwargs.get("stdout") is not None:
                    opened_handles.append(kwargs["stdout"])
                if kwargs.get("stderr") is not None:
                    opened_handles.append(kwargs["stderr"])
                if popen_calls[0] == 2:
                    raise OSError("spawn failed")
                return fake_proc_0

            orig_init = RenodeStateSearchWorker.__init__

            def _capturing_init(self, *args, **kwargs):
                orig_init(self, *args, **kwargs)
                real_workers.append(self)

            with mock.patch.object(
                RenodeStateSearchWorker, "__init__", _capturing_init
            ), mock.patch(
                "concurrent_state_search.subprocess.Popen", side_effect=_fake_popen
            ), mock.patch(
                "concurrent_state_search.os.killpg", side_effect=OSError("no pg")
            ), mock.patch(
                "concurrent_state_search.prepare_renode_command",
                side_effect=lambda _rt, cmd, *_a, **_kw: list(cmd),
            ):
                with self.assertRaisesRegex(OSError, "spawn failed"):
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
            self.assertEqual(len(real_workers), 2)
            self.assertTrue(fake_proc_0.terminated or fake_proc_0.killed)
            for w in real_workers:
                self.assertIsNone(w._stdout_fp)
                self.assertIsNone(w._stderr_fp)
            # Every stdout/stderr handle opened for both workers must be closed.
            self.assertEqual(len(opened_handles), 4)
            self.assertTrue(all(fp.closed for fp in opened_handles))

        # Acceptance Test 3: reused audit_session for worker 0 enters rs_worker while
        # worker 1's start() raises OSError -> audit_session._terminate_proc() is called.
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            session_events = []

            class _FakeReusableSession:
                def __init__(self):
                    self.session_dir = td_path / "sess"
                    self.session_dir.mkdir(exist_ok=True)
                    self.rf_results = self.session_dir / "rf"
                    self.temp_root = self.session_dir / "tmp"
                    self.renode_config = self.session_dir / "renode.config"
                    self.stdout_log = self.session_dir / "stdout.log"
                    self.stderr_log = self.session_dir / "stderr.log"
                    self._proc = mock.MagicMock()
                    self._proc.poll.return_value = None

                def enter_rs_worker(self, **_kw):
                    session_events.append("enter_rs_worker")
                    return 7

                def finish_rs_worker(self, _seq, **_kw):
                    session_events.append("finish_rs_worker")

                def _terminate_proc(self):
                    session_events.append("terminate_proc")

            session = _FakeReusableSession()
            real_workers_sess = []
            orig_init = RenodeStateSearchWorker.__init__

            def _capturing_init_sess(self, *args, **kwargs):
                orig_init(self, *args, **kwargs)
                real_workers_sess.append(self)

            with mock.patch.object(
                RenodeStateSearchWorker, "__init__", _capturing_init_sess
            ), mock.patch(
                "concurrent_state_search.subprocess.Popen",
                side_effect=OSError("worker 1 spawn failed"),
            ), mock.patch(
                "concurrent_state_search.prepare_renode_command",
                side_effect=lambda _rt, cmd, *_a, **_kw: list(cmd),
            ):
                with self.assertRaisesRegex(OSError, "worker 1 spawn failed"):
                    run_concurrent_state_search(
                        repo_root=td_path,
                        renode_test="renode-test",
                        robot_suite="tests/ota_fault_point.robot",
                        profile=fake_profile,
                        robot_vars=["PHASE2_STATE_SEARCH_B64:" + ss_b64],
                        work_dir=td_path,
                        renode_remote_server_dir="",
                        num_workers=2,
                        audit_session=session,
                    )
            self.assertEqual(session_events, ["enter_rs_worker", "terminate_proc"])
            self.assertEqual(len(real_workers_sess), 2)
            for w in real_workers_sess:
                self.assertIsNone(w._stdout_fp)
                self.assertIsNone(w._stderr_fp)

    def test_run_cross_check_defers_sources_on_pass_and_reconstructs_mismatch_in_cpython(self):
        """Passing cross-checks omit sources JSON; deferred mismatches rebuild RecoveryTraceMismatch."""
        import json
        import tempfile
        from pathlib import Path
        from concurrent_state_search import RenodeStateSearchWorker
        from recovery_trace_comparison import RecoveryTraceMismatch

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            w = object.__new__(RenodeStateSearchWorker)
            w.worker_id = 0
            w.ipc_dir = td_path
            w.boot_timeout_s = 10.0
            w.flash_base = 0x08000000
            w._proc = None
            w._seq = 0
            w._pending_seq = None

            state = PersistentState.from_bytes(bytearray(b"\xFF" * 16), name="nvm", base_address=0x08000000)
            chain = [
                {"operation": "write", "operation_index": 0, "trace_sequence": 0},
                {"operation": "write", "operation_index": 1, "trace_sequence": 1},
            ]
            source_calls = []

            def _source_for(prefix):
                source_calls.append(len(prefix))
                expected_ops = [
                    {"kind": "write", "region": "nvm", "offset": 0, "width": 4, "value": 0x11223344},
                    {"kind": "write", "region": "nvm", "offset": 4, "width": 4, "value": 0x55667788},
                ]
                return expected_ops, 5, "start_aa", "base_bb"

            # Passing cross-check: no sources serialized, source_for never invoked.
            (td_path / "resp_1.json").write_text(
                json.dumps({"ok": True, "seq": 1, "status": {"matched": True}}),
                encoding="utf-8",
            )
            status = w.run_cross_check(
                state=state,
                chain=chain,
                generation=2,
                operation=chain[-1],
                source_for=_source_for,
            )
            self.assertEqual(status, {"matched": True})
            self.assertEqual(source_calls, [])
            req1 = json.loads((td_path / "req_1.json").read_text(encoding="utf-8"))
            self.assertNotIn("sources", req1)
            self.assertTrue(req1.get("include_diagnostic"))

            # Deferred mismatch: CPython invokes source_for once and builds exact RecoveryTraceMismatch.
            (td_path / "resp_2.json").write_text(
                json.dumps({
                    "ok": False,
                    "seq": 2,
                    "deferred_mismatch": {
                        "status": {
                            "matched": False,
                            "error_kind": "recovery_state_cross_check_mismatch",
                            "first_difference": {
                                "kind": "bytes",
                                "region": "nvm",
                                "offset": 4,
                                "address": "0x08000004",
                                "expected": "0x88",
                                "observed": "0x99",
                            },
                        },
                        "ordinal": 2,
                        "live_start": "start_aa",
                        "live_operations": [
                            {"kind": "write", "region": "nvm", "offset": 0, "width": 4, "value": 0x11223344},
                            {"kind": "write", "region": "nvm", "offset": 4, "width": 4, "value": 0x55667799},
                        ],
                        "live_base": "base_bb",
                        "base": 0x08000000,
                        "fill": 0xFF,
                    },
                }),
                encoding="utf-8",
            )
            with self.assertRaises(RecoveryTraceMismatch) as ctx:
                w.run_cross_check(
                    state=state,
                    chain=chain,
                    generation=2,
                    operation=chain[-1],
                    source_for=_source_for,
                )
            self.assertEqual(source_calls, [2])
            mm = ctx.exception
            self.assertEqual(mm.kind, "recovery_state_cross_check_mismatch")
            self.assertEqual(mm.comparison["cut"], 2)
            self.assertEqual(mm.comparison["computed_full_trace_length"], 5)
            self.assertEqual(mm.comparison["classification"], "same operations, different data")
            self.assertEqual(mm.comparison["cuts"], chain)
            self.assertIn("0x08000004", mm.reason)

    def test_run_on_idle_worker_keeps_peer_workers_running(self):
        """run_on_idle_worker reserves one worker without stalling peer boot workers."""
        from concurrent_state_search import ConcurrentBootCoordinator

        # Worker 0's boot stays in flight until the reserved task has returned.
        task_returned = threading.Event()

        def _fake_boot(state, chain, generation, **_kw):
            if not task_returned.wait(timeout=120.0):
                raise AssertionError("the reserved task did not return")
            return {"boot_outcome": "success"}, [], state

        workers = [
            _ThreadedFakeWorker(0, _fake_boot),
            _ThreadedFakeWorker(1, _fake_boot),
        ]
        # Every reading of the coordinator's clock is one second after the last.
        ticks = iter(range(1, 1_000_000))
        coord = ConcurrentBootCoordinator(
            workers, poll_interval_s=0.002, clock=lambda: float(next(ticks))
        )

        st0 = PersistentState.from_bytes(bytearray(b"\x01" * 8), name="nvm", base_address=0)
        # Put worker 0 in flight with a boot; worker 1 is idle.
        coord._submit_to_worker(
            workers[0],
            ("k0",),
            state=st0,
            chain=({"operation": "write", "operation_index": 0},),
            generation=1,
        )
        chosen = []
        peer_busy_during_task = []

        def _task(w):
            chosen.append(w.worker_id)
            # Worker 0 must still be in flight (we did NOT wait_all_idle).
            peer_busy_during_task.append(0 in coord._in_flight)
            # Reserve must exclude worker 1 from _idle_workers().
            self.assertNotIn(w, coord._idle_workers())
            return "ok"

        res = coord.run_on_idle_worker(_task)
        task_returned.set()
        self.assertEqual(res, "ok")
        self.assertEqual(chosen, [1])
        self.assertEqual(peer_busy_during_task, [True])
        # After returning, worker 1 is released back to idle and active_s was recorded.
        self.assertIn(workers[1], coord._idle_workers())
        self.assertGreater(coord._per_worker[1]["active_s"], 0.0)
        # Drain remaining boot on worker 0 cleanly.
        coord.wait_all_idle()
        self.assertIn(("k0",), coord._completed)

    def test_state_search_call_context_range_scoping_helpers_and_cs_guards(self):
        """Range-scoped call_context omits stack dumps outside address_ranges while keeping pc."""
        import ast
        from pathlib import Path
        from compact_trace import normalize_compact_trace

        root = Path(__file__).resolve().parents[1]
        # Extract the two standalone IronPython-compatible helpers from run_runtime_fault_sweep.py.
        src = (root / "scripts" / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        ns = {
            "normalize_compact_trace": normalize_compact_trace,
            "CompactTrace": type(normalize_compact_trace([])),
        }
        ns["globals"] = lambda: ns
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name in (
                "_state_search_call_context_range_spec",
                "_state_search_strip_out_of_range_call_context",
            ):
                code = compile(ast.Module(body=[node], type_ignores=[]), "<helper>", "exec")
                exec(code, ns)

        range_spec = ns["_state_search_call_context_range_spec"]
        strip_ctx = ns["_state_search_strip_out_of_range_call_context"]

        # Inclusive end -> half-open byte-offset spans.
        spec, spans = range_spec(
            [{"start": 0x08020000, "end": 0x080203FF}, {"start": 0x0807E000, "end": 0x0807FFFF}],
            0x08000000,
        )
        self.assertEqual(spec, "131072:132096,516096:524288")
        self.assertEqual(spans, ((0x20000, 0x20400), (0x7E000, 0x80000)))
        self.assertEqual(range_spec([], 0x08000000), (None, ()))

        raw_ops = [
            {"kind": "write", "write_index": 1, "region": "nvm", "offset": 0x20000, "width": 4, "value": 1, "pc": "0x08001000", "call_context": "ctx_in"},
            {"kind": "write", "write_index": 2, "region": "nvm", "offset": 0x30000, "width": 4, "value": 2, "pc": "0x08001004", "call_context": "ctx_out"},
            {"kind": "erase", "erase_index": 1, "region": "nvm", "offset": 0x70000, "erase_size": 0x10000, "pc": "0x08001008", "call_context": "ctx_erase_overlap"},
            {"kind": "erase", "erase_index": 2, "region": "nvm", "offset": 0x40000, "erase_size": 0x4000, "pc": "0x0800100C", "call_context": "ctx_erase_out"},
        ]
        # Verify both list and CompactTrace inputs.
        for container in (raw_ops, normalize_compact_trace(raw_ops)):
            cleaned = list(strip_ctx(container, spans))
            self.assertEqual(cleaned[0].get("call_context"), "ctx_in")
            self.assertNotIn("call_context", cleaned[1])
            self.assertEqual(cleaned[1].get("pc"), "0x08001004")
            self.assertEqual(cleaned[2].get("call_context"), "ctx_erase_overlap")
            self.assertNotIn("call_context", cleaned[3])
            self.assertEqual(cleaned[3].get("pc"), "0x0800100C")

        # Verify C# FaultTracker + controllers wire ShouldCaptureCallContext and keep faultHit unconditional.
        ft_cs = (root / "peripherals" / "FaultTracker.cs").read_text(encoding="utf-8")
        self.assertIn("public void SetCallContextRanges(string spec)", ft_cs)
        self.assertIn("public void ClearCallContextRanges()", ft_cs)
        self.assertIn("public bool ShouldCaptureCallContext(long byteOffset, int width)", ft_cs)
        self.assertIn("if((captureTraceCtx || faultHit) && string.IsNullOrEmpty(effectiveCtx))", ft_cs)
        for cs_name in ("NRF52NVMC.cs", "STM32F4FlashController.cs"):
            cs_src = (root / "peripherals" / cs_name).read_text(encoding="utf-8")
            self.assertIn("SetCallContextRanges", cs_src)
            self.assertIn("ClearCallContextRanges", cs_src)
            self.assertIn("ShouldCaptureCallContext", cs_src)

    def test_async_pipelined_cross_checks_overlap_across_workers_and_fail_closed(self):
        """submit_cross_check runs cross-checks concurrently across N workers and propagates mismatches."""
        import threading
        from concurrent_state_search import ConcurrentBootCoordinator
        from recovery_trace_comparison import RecoveryTraceMismatch

        class _AsyncCCWorker(_ThreadedFakeWorker):
            """A cross-check stays in flight until ``finished`` is set, then reports ``cc_s``."""

            def __init__(self, wid, finished, *, cc_s=0.05, fail_mismatch=False):
                super().__init__(wid, lambda s, c, g, **_kw: ({"boot_outcome": "success"}, [], s))
                self._finished = finished
                self._cc_s = cc_s
                self._fail_mismatch = fail_mismatch
                self._cc_pending = None

            def submit_cross_check(self, *, state, chain, generation, operation, source_for=None, timeout_s=None):
                self._seq += 1
                self._cc_pending = (self._seq, state)
                return self._seq

            def poll_cross_check(self):
                if self._cc_pending is None or not self._finished.is_set():
                    return None
                seq, state = self._cc_pending
                self._cc_pending = None
                if self._fail_mismatch:
                    raise RecoveryTraceMismatch(
                        "synthetic mismatch", {"classification": "different operation sequence"},
                    )
                return (seq, {"matched": True, "state_identity": state.identity_hex()}, self._cc_s)

        def _ticking_clock():
            # Every reading is one second after the last.
            ticks = iter(range(1, 1_000_000))
            return lambda: float(next(ticks))

        # 1. Three cross-checks are in flight on 3 workers at once, and each one's own time is counted.
        finished = threading.Event()
        workers = [_AsyncCCWorker(i, finished, cc_s=0.08) for i in range(3)]
        coord = ConcurrentBootCoordinator(workers, poll_interval_s=0.002, clock=_ticking_clock())
        st = PersistentState.from_bytes(bytearray(b"\xAA" * 8), name="nvm", base_address=0)
        chain = ({"operation": "write", "operation_index": 0}, {"operation": "write", "operation_index": 1})
        for _ in range(3):
            out = coord.submit_cross_check(state=st, chain=chain, generation=2, operation=chain[-1])
            self.assertEqual(out, {"matched": True, "state_identity": st.identity_hex()})
        # All 3 must be in flight simultaneously before wait_all_idle().
        self.assertEqual(len(coord._in_flight_cc), 3)
        finished.set()
        coord.wait_all_idle()
        self.assertEqual(len(coord._in_flight_cc), 0)
        self.assertAlmostEqual(coord.completed_cc_wall_s, 3 * 0.08)

        # 2. A mismatching pipelined cross-check fails closed on wait_all_idle() and aborts all workers.
        bad_finished = threading.Event()
        bad_workers = [
            _AsyncCCWorker(0, bad_finished, fail_mismatch=True),
            _AsyncCCWorker(1, bad_finished),
        ]
        bad_coord = ConcurrentBootCoordinator(bad_workers, poll_interval_s=0.002)
        bad_coord.submit_cross_check(state=st, chain=chain, generation=2, operation=chain[-1])
        bad_coord.submit_cross_check(state=st, chain=chain, generation=2, operation=chain[-1])
        self.assertEqual(len(bad_coord._in_flight_cc), 2)
        bad_finished.set()
        with self.assertRaises(RecoveryTraceMismatch):
            bad_coord.wait_all_idle()
        self.assertTrue(all(w.terminated for w in bad_workers))


if __name__ == "__main__":
    unittest.main()
