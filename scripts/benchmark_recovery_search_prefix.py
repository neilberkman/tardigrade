#!/usr/bin/env python3
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Microbenchmark completed-prefix traversal across long excluded spans."""

from __future__ import annotations

import argparse
import gc
import json
import os
import statistics
import sys
import time
from pathlib import Path


ROOT = Path(
    os.environ.get("TARDIGRADE_BENCH_ROOT", Path(__file__).resolve().parents[1])
).resolve()
sys.path.insert(0, str(ROOT / "scripts"))

from chain_keys import digest  # noqa: E402
from recovery_search import RecoveryStateExplorer  # noqa: E402
from recovery_state import PersistentState, merge_operation_traces  # noqa: E402


def _write(index: int, offset: int, value: int):
    return {
        "write_index": index,
        "offset": offset,
        "value": value,
        "width": 1,
    }


def _run(operation_count: int, selected_every: int, state_bytes: int):
    calibration = merge_operation_traces([_write(1, 0, 0)], [])
    recovery = merge_operation_traces(
        [
            _write(
                index + 1,
                0
                if (
                    index == operation_count - 1
                    or (index + 1) % selected_every == 0
                )
                else 1,
                index & 0xFF,
            )
            for index in range(operation_count)
        ],
        [],
    )

    def boot(_state, _chain, generation):
        return (
            {"fault_injected": True, "boot_outcome": "success", "signals": {}},
            recovery if generation == 1 else (),
        )

    rows, summary = RecoveryStateExplorer(
        PersistentState.from_bytes(b"\xff" * state_bytes),
        calibration,
        first_cuts=(0,),
        max_cuts=2,
        max_new_states=operation_count // selected_every + 10,
        max_wall_time_s=3600,
        clock=lambda: 0.0,
        boot_state=boot,
        backend_kind="mram",
        torn_word_mode="untouched",
        recovery_fault_types=("power_loss",),
        address_ranges=({"start": 0, "end": 0},),
        order="breadth_first",
    ).run()
    return rows, summary


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--operations", type=int, default=50_000)
    parser.add_argument("--selected-every", type=int, default=1_000)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--state-bytes", type=int, default=2)
    args = parser.parse_args(argv)
    if (
        args.operations < 2
        or args.runs < 1
        or args.selected_every < 1
        or args.state_bytes < 2
    ):
        parser.error(
            "--operations must be at least 2; --runs and --selected-every "
            "must be positive; --state-bytes must be at least 2"
        )

    _run(min(args.operations, 2_000), args.selected_every, args.state_bytes)
    wall = []
    cpu = []
    rows = summary = None
    for _ in range(args.runs):
        gc.collect()
        wall_started = time.perf_counter()
        cpu_started = time.process_time()
        rows, summary = _run(
            args.operations, args.selected_every, args.state_bytes
        )
        cpu.append(time.process_time() - cpu_started)
        wall.append(time.perf_counter() - wall_started)

    payload = {
        "operations": args.operations,
        "selected_every": args.selected_every,
        "runs": args.runs,
        "state_bytes": args.state_bytes,
        "wall_s": {
            "min": min(wall),
            "median": statistics.median(wall),
            "samples": wall,
        },
        "cpu_s": {
            "min": min(cpu),
            "median": statistics.median(cpu),
            "samples": cpu,
        },
        "result_digest": digest(rows),
        "states_booted": summary["states_booted"],
        "recovery_operations_seen": summary["recovery_operations_seen"],
        "recovery_operations_considered": summary[
            "recovery_operations_considered"
        ],
        "recovery_operations_excluded_by_address": summary[
            "recovery_operations_excluded_by_address"
        ],
    }
    print(json.dumps(payload, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
