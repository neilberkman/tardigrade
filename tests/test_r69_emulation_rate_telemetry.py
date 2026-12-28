# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for item 400: per-boot emulation rate and host-to-emulated ratio."""

from __future__ import annotations

import ast
import json
import math
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import summarize_runtime_sweep  # noqa: E402
from boot_time_breakdown import (  # noqa: E402
    add_emulator_start_to_breakdown,
    build_boot_time_breakdown,
    compute_emulation_rate,
    summarize_boot_time_breakdowns,
)
from calibration_cache import _validate_runtime_telemetry  # noqa: E402
from performance_budget import (  # noqa: E402
    PerformanceError,
    analyze_audit_report,
    check_budget,
)


def _load_sweep_helpers(*names: str) -> dict:
    src = (SCRIPTS / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    wanted = set(names)
    ns: dict = {
        "build_boot_time_breakdown": build_boot_time_breakdown,
        "compute_emulation_rate": compute_emulation_rate,
    }
    found = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            segment = ast.get_source_segment(src, node)
            assert segment is not None
            exec(segment, ns)
            found.add(node.name)
    missing = wanted - found
    assert not missing, f"helpers not found in run_runtime_fault_sweep.py: {sorted(missing)}"
    return ns


def test_emulation_rate_known_values_and_campaign_percentiles() -> None:
    """Item 400 test 2: known instruction count, emulated length, and host time."""
    # Host-paced boot: 50_000 instructions over 5.0 s emulated, taking 5.0 s host
    # (4.9 s host_clock_wait_s + 0.02 s pre_read + 0.08 s cut_boot).
    host_paced_bd = build_boot_time_breakdown(
        measured_boot_wall_s=5.15,
        components={
            "emulator_start_and_load_s": 0.05,
            "host_clock_wait_s": 4.90,
            "pre_first_persistent_read_s": 0.02,
            "cut_boot_s": 0.08,
            "followup_boots_s": 0.0,
            "state_probe_s": 0.05,
            "harness_and_stimulus_waits_s": 0.05,
        },
        executed_instructions=50_000,
        emulated_s=5.0,
    )
    assert host_paced_bd["executed_instructions"] == 50_000
    assert host_paced_bd["emulated_s"] == pytest.approx(5.0, abs=1e-6)
    assert host_paced_bd["emulation_host_s"] == pytest.approx(5.0, abs=1e-6)
    assert host_paced_bd["instructions_per_host_s"] == pytest.approx(10_000.0, abs=1e-3)
    assert host_paced_bd["host_to_emulated_ratio"] == pytest.approx(1.0, abs=1e-6)

    # Compute-bound boot: 20_000_000 instructions over 1.0 s emulated, taking 2.0 s host.
    compute_bound_bd = build_boot_time_breakdown(
        measured_boot_wall_s=2.10,
        components={
            "emulator_start_and_load_s": 0.04,
            "host_clock_wait_s": 0.0,
            "pre_first_persistent_read_s": 0.4,
            "cut_boot_s": 1.6,
            "followup_boots_s": 0.0,
            "state_probe_s": 0.03,
            "harness_and_stimulus_waits_s": 0.03,
        },
        executed_instructions=20_000_000,
        emulated_s=1.0,
    )
    assert compute_bound_bd["emulation_host_s"] == pytest.approx(2.0, abs=1e-6)
    assert compute_bound_bd["instructions_per_host_s"] == pytest.approx(10_000_000.0, abs=1e-3)
    assert compute_bound_bd["host_to_emulated_ratio"] == pytest.approx(2.0, abs=1e-6)

    # Fast idle boot with immediate advance: 50_000 instructions over 5.0 s emulated, 0.25 s host.
    fast_idle_bd = build_boot_time_breakdown(
        measured_boot_wall_s=0.35,
        components={
            "emulator_start_and_load_s": 0.04,
            "host_clock_wait_s": 0.0,
            "pre_first_persistent_read_s": 0.05,
            "cut_boot_s": 0.20,
            "followup_boots_s": 0.0,
            "state_probe_s": 0.03,
            "harness_and_stimulus_waits_s": 0.03,
        },
        executed_instructions=50_000,
        emulated_s=5.0,
    )
    assert fast_idle_bd["emulation_host_s"] == pytest.approx(0.25, abs=1e-6)
    assert fast_idle_bd["instructions_per_host_s"] == pytest.approx(200_000.0, abs=1e-3)
    assert fast_idle_bd["host_to_emulated_ratio"] == pytest.approx(0.05, abs=1e-6)

    # Adding one-time emulator cold-start wall time must not distort rate or ratio.
    with_cold_start = add_emulator_start_to_breakdown(host_paced_bd, 14.5)
    assert with_cold_start["emulation_host_s"] == pytest.approx(5.0, abs=1e-6)
    assert with_cold_start["instructions_per_host_s"] == pytest.approx(10_000.0, abs=1e-3)
    assert with_cold_start["host_to_emulated_ratio"] == pytest.approx(1.0, abs=1e-6)

    rows = [
        {
            "fault_at": 0,
            "fault_type": "rs",
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recovered",
            "boot_time_breakdown": with_cold_start,
        },
        {
            "fault_at": 1,
            "fault_type": "rs",
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recovered",
            "boot_time_breakdown": compute_bound_bd,
        },
        {
            "fault_at": 2,
            "fault_type": "rs",
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recovered",
            "boot_time_breakdown": fast_idle_bd,
        },
    ]

    summary = summarize_boot_time_breakdowns(rows)
    assert summary["booted_states"] == 3
    em_rate = summary["emulation_rate"]
    assert em_rate["booted_states_with_rate"] == 3
    assert em_rate["booted_states_with_ratio"] == 3
    assert em_rate["total_executed_instructions"] == 20_100_000
    assert em_rate["total_emulated_s"] == pytest.approx(11.0, abs=1e-6)
    assert em_rate["total_emulation_host_s"] == pytest.approx(7.25, abs=1e-6)

    assert em_rate["instructions_per_host_s"]["count"] == 3
    assert em_rate["instructions_per_host_s"]["min"] == pytest.approx(10_000.0, abs=1e-3)
    assert em_rate["instructions_per_host_s"]["p50"] == pytest.approx(200_000.0, abs=1e-3)
    assert em_rate["instructions_per_host_s"]["max"] == pytest.approx(10_000_000.0, abs=1e-3)

    assert em_rate["host_to_emulated_ratio"]["count"] == 3
    assert em_rate["host_to_emulated_ratio"]["min"] == pytest.approx(0.05, abs=1e-6)
    assert em_rate["host_to_emulated_ratio"]["p50"] == pytest.approx(1.0, abs=1e-6)
    assert em_rate["host_to_emulated_ratio"]["max"] == pytest.approx(2.0, abs=1e-6)

    sweep_summary = summarize_runtime_sweep(rows, total_writes=3)
    assert sweep_summary["boot_time_breakdown"]["emulation_rate"] == em_rate


def test_emulation_rate_handles_zero_and_missing_denominators_safely() -> None:
    """Zero or missing emulated/host durations produce None, never Inf/NaN, and pass cache validation."""
    zero_host = compute_emulation_rate(1_000, 1.0, 0.0)
    assert zero_host["instructions_per_host_s"] is None
    assert zero_host["host_to_emulated_ratio"] == 0.0

    zero_emul = compute_emulation_rate(1_000, 0.0, 0.5)
    assert zero_emul["instructions_per_host_s"] == pytest.approx(2_000.0, abs=1e-3)
    assert zero_emul["host_to_emulated_ratio"] is None

    nan_inf = compute_emulation_rate(float("nan"), float("inf"), -1.0)
    assert nan_inf == {
        "executed_instructions": None,
        "emulated_s": None,
        "emulation_host_s": None,
        "instructions_per_host_s": None,
        "host_to_emulated_ratio": None,
    }

    bd = build_boot_time_breakdown(
        measured_boot_wall_s=0.5,
        components={"cut_boot_s": 0.5},
        executed_instructions=None,
        emulated_s=0.0,
    )
    assert bd["instructions_per_host_s"] is None
    assert bd["host_to_emulated_ratio"] is None
    # Calibration cache strict runtime telemetry validator accepts the breakdown.
    _validate_runtime_telemetry(bd, "boot_time_breakdown")

    # Non-finite values are rejected by performance_budget validator.
    bad_bd = dict(bd)
    bad_bd["host_to_emulated_ratio"] = math.inf
    with pytest.raises(PerformanceError, match="host_to_emulated_ratio"):
        analyze_audit_report(
            {
                "profile": "bad_rate",
                "verdict": "PASS",
                "runtime_sweep_results": [{"fault_at": 0, "fault_type": "rs", "boot_time_breakdown": bad_bd}],
            }
        )


@pytest.mark.parametrize("snapshot", [False, True], ids=["cold", "snapshot"])
@pytest.mark.parametrize(
    ("count", "host_s", "emulated_s"),
    [("100", 0.5, 1.0), ("bad", 0.5, 1.0), ("100", 0.0, 0.0)],
)
def test_followup_cycle_timing(snapshot, count, host_s, emulated_s):
    from boot_cycle_analysis import analyze_boot_cycles
    from snapshot_boot_start import SnapshotBootManager
    from test_post_reset_success_window import (
        ALLOWED_HASH, _build_integrated_harness, _load_runtime_functions,
    )

    clock = SimpleNamespace(seconds=0.0, time=lambda: clock.seconds)
    restores = []

    def step(state, *_):
        state["instructions"] += 100
        state["virtual_time"].seconds += 1.0
        clock.seconds += host_s

    runtime, _, _, cpu = _build_integrated_harness(
        memory_specs=[], mem_values={}, image_hash_ref={"digest": ALLOWED_HASH}, step_fn=step,
    )
    runtime.update(_time=clock, success_terminal_after_reset=False)

    def boot(cpu_ref, **kwargs):
        status = runtime["run_until_done"](cpu_ref, max_iters=1, **kwargs)
        # Exercise alternate counter representations on a real stop record.
        return dict(status, executed_instructions=count, emulated_s=emulated_s)

    def restore(source):
        restores.append(source)
        clock.seconds += 0.25

    def probe(context):
        if context["cycle"]:
            clock.seconds += 0.125

    manager = SnapshotBootManager(enabled=snapshot)
    ns = _load_runtime_functions(
        "run_followup_boot_cycles", "_continue_followup_boot_cycles",
        "_boot_followup_cycle", "build_cycle_record",
        extra_namespace={
            "_time": clock,
            "boot_cycles": 2,
            "phase2_wall_timeout_s": 5.0,
            "phase2_time_slice": "1",
            "_hash_bypass_active": False,
            "backend": {
                "kind": "mram",
                "data": SimpleNamespace(Size=4, ReadBytes=lambda _, size: bytes(size)),
            },
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": cpu}),
            "bus": runtime["bus"],
            "as_int": int,
            "run_boot_cycle_hook": lambda *_: None,
            "_snapshot_mram_uncorrectable_offsets": list,
            "_snapshot_mram_uncorrectable_addresses": list,
            "_pending_followup_snapshot_ctx": {"snapshot_mgr": manager, "outer_cold_verified": True},
            "_capture_followup_pre_first_read_snapshot": lambda *_: {"ok": True},
            "_restore_pre_first_read_snapshot_state": lambda *a, **kw: restore("snapshot"),
            "restore_flash_and_boot": lambda _: restore("cold"),
            "reset_nvmc_for_recovery": lambda: None,
            "arm_vtor_watchpoint": lambda: None,
            "disarm_vtor_watchpoint": lambda: None,
            "run_until_done": boot,
            "evaluate_boot_outcome": runtime["evaluate_boot_outcome"],
            "collect_semantic_state": probe,
            "analyze_boot_cycles": lambda records: analyze_boot_cycles(records, 2),
        },
    )
    records, _, elapsed_ms = ns["run_followup_boot_cycles"]("success", "exec", {})
    assert restores == ["snapshot" if snapshot else "cold"]
    assert "_followup_timing" not in records[1]
    timing = records[1]["boot_time_breakdown"]
    assert timing["cycle"] == 1
    assert timing["machine_load_s"] == 0.25
    assert timing["boot_wall_s"] == 0.25 + host_s
    assert timing["measured_wall_s"] == 0.375 + host_s == elapsed_ms / 1000
    assert timing["harness_and_stimulus_waits_s"] == timing["details"]["evaluate_and_record_s"] == 0.125
    for key, value in compute_emulation_rate(count, emulated_s, host_s).items():
        assert timing[key] == value


def test_assemble_boot_time_breakdown_uses_stubbed_clocks_and_excludes_cal_phase1() -> None:
    """Item 400 test 2: _assemble_boot_time_breakdown computes exact rate & ratio from stubbed clocks."""
    ns = _load_sweep_helpers(
        "_diff_timing_counters",
        "_special_timing_sum",
        "_assemble_boot_time_breakdown",
    )
    assemble = ns["_assemble_boot_time_breakdown"]

    counters0 = {
        "state_probe_s": 0.0,
        "setup_script_s": 0.0,
        "boot_cycle_hook_s": 0.0,
        "stimulus_wall_s": 0.0,
        "state_probe_calls": 0,
        "state_probe_stages": {},
    }
    counters1 = dict(counters0, state_probe_s=0.1, state_probe_calls=1)

    # Stubbed clocks: 10.0 -> 13.0 total wall (plus 4.0 s calibration phase 1 wall).
    # p2_status ran 4_000_000 instructions over 2.0 s emulated in 2.5 s host
    # (host_clock_wait_s=0.5, pre_first_persistent_read_s=0.5, cut_boot_s=1.5).
    boot_ctx = {
        "started_t": 10.0,
        "machine_load_s": 0.2,
        "calibration_phase1_wall_s": 4.0,
        "excluded_snapshot_overhead_s": 0.0,
        "counters_start": counters0,
        "boot_run_ended_t": 12.9,
        "counters_at_boot_run_end": counters0,
    }
    p2_status = {
        "executed_instructions": 4_000_000,
        "emulated_s": 2.0,
        "elapsed_s": 2.7,
        "wall_time_breakdown": {
            "run_for_s": 2.5,
            "settle_run_for_s": 0.0,
            "outside_run_for_s": 0.2,
            "host_clock_wait_s": 0.5,
            "pre_first_persistent_read_s": 0.5,
            "cut_boot_s": 1.5,
        },
        "first_persistent_read": {
            "observable": True,
            "observed": True,
            "status": "observed",
        },
    }
    followup = [
        {
            "cycle": 1,
            "boot_wall_s": 0.8,
            "measured_wall_s": 0.9,
            "executed_instructions": 800_000,
            "emulated_s": 1.0,
            "emulation_host_s": 0.8,
            "instructions_per_host_s": 1_000_000.0,
            "host_to_emulated_ratio": 0.8,
        }
    ]
    bd = assemble(
        boot_ctx,
        p2_status,
        followup,
        0.0,
        0.0,
        0.0,
        12.9,
        counters0,
        13.0,
        counters1,
    )
    assert bd["executed_instructions"] == 4_000_000
    assert bd["emulated_s"] == pytest.approx(2.0, abs=1e-6)
    # Must reflect p2_status emulation host time (2.5 s), NOT +4.0 s calibration_phase1_wall_s.
    assert bd["emulation_host_s"] == pytest.approx(2.5, abs=1e-6)
    assert bd["instructions_per_host_s"] == pytest.approx(1_600_000.0, abs=1e-3)
    assert bd["host_to_emulated_ratio"] == pytest.approx(1.25, abs=1e-6)

    summary = summarize_boot_time_breakdowns([{"boot_time_breakdown": bd}])
    assert summary["emulation_rate"]["instructions_per_host_s"]["p50"] == pytest.approx(1_600_000.0, abs=1e-3)
    assert summary["emulation_rate"]["host_to_emulated_ratio"]["p50"] == pytest.approx(1.25, abs=1e-6)
    assert summary["followup_boot_cycles"]["emulation_rate"]["cycles_with_rate"] == 1
    assert summary["followup_boot_cycles"]["emulation_rate"]["instructions_per_host_s"]["p50"] == pytest.approx(
        1_000_000.0, abs=1e-3
    )
    assert summary["followup_boot_cycles"]["emulation_rate"]["host_to_emulated_ratio"]["p50"] == pytest.approx(
        0.8, abs=1e-6
    )

    # Perf budgets can assert on emulation_rate percentiles directly.
    audit_summary = analyze_audit_report(
        {
            "profile": "rate_budget",
            "verdict": "PASS",
            "runtime_sweep_results": [
                {
                    "fault_at": 0,
                    "fault_type": "rs",
                    "boot_outcome": "success",
                    "boot_time_breakdown": bd,
                }
            ],
        }
    )
    checked = check_budget(
        {"schema_version": 1, "audit": audit_summary},
        {
            "schema_version": 1,
            "max": {
                "audit.boot_time_breakdown.emulation_rate.host_to_emulated_ratio.p50": 1.5,
            },
            "equals": {
                "audit.boot_time_breakdown.emulation_rate.booted_states_with_rate": 1,
            },
        },
    )
    assert checked["passed"] is True


def test_performance_tuning_docs_explain_immediate_advance_and_name_rate_fields() -> None:
    """Item 400 test 3: performance-tuning guide explains when immediate advance helps and names rate fields."""
    text = (ROOT / "docs" / "performance-tuning.md").read_text(encoding="utf-8")
    assert "emulation.advance_immediately" in text
    assert "faster than its emulated length" in text or "faster than their emulated length" in text
    for field in (
        "instructions_per_host_s",
        "host_to_emulated_ratio",
        "emulation_rate",
        "host_clock_wait_s",
        "executed_instructions",
        "emulated_s",
        "emulation_host_s",
    ):
        assert field in text, f"docs/performance-tuning.md must document {field}"
    # Verify the JSON example block names both per-boot and campaign percentile fields.
    assert "boot_time_breakdown" in text
    assert "p50" in text and "p95" in text
    # Verify seven components (not stale "six mutually exclusive components").
    assert "six mutually exclusive components" not in text
    assert "seven mutually exclusive components" in text
