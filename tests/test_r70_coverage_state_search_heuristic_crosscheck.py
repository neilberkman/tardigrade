# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for recovery coverage baseline, state_search schema/runtime,
heuristic sharding/fallback, distinct_states phase cap docs, and trace-replay
cross-check selection.
"""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path
from typing import Any, Dict, List

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from audit_bootloader import _calibration_point_coverage  # noqa: E402
from fault_plan import CalibrationInputs, build_fault_plan  # noqa: E402
from first_cut_states import select_capped_states_across_phases  # noqa: E402
from profile_loader import (  # noqa: E402
    ProfileError,
    RecoveryStateSearchConfig,
    _parse_trace_replay_cross_check,
    load_profile,
)
from profile_schema import PROFILE_SECTIONS  # noqa: E402
from recovery_coverage import summarize_recovery_coverage  # noqa: E402
from replay_cross_check import (  # noqa: E402
    TRACE_REPLAY_CROSS_CHECK_FIELD_TYPES,
    ReplayCrossCheckError,
    select_replay_cross_check_cuts,
)
from write_trace_heuristic import classify_trace, summarize_classification  # noqa: E402


WRITING_PROFILES = REPO_ROOT / "docs" / "writing-profiles.md"


def _minimal_profile_yaml(tmp_path: Path, extra_fault_sweep: str = "") -> Path:
    extra_block = ""
    if extra_fault_sweep:
        extra_block = "\n" + textwrap.indent(
            textwrap.dedent(extra_fault_sweep).strip("\n"),
            "  ",
        )
    prof = tmp_path / "profile.yaml"
    prof.write_text(
        textwrap.dedent(
            """\
            schema_version: 1
            name: r70-test-profile
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: sysbus.flash_ctrl
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x08000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              page_size: 4096
              write_granularity: 4
              slots:
                primary:
                  base: 0x08010000
                  size: 0x10000
                secondary:
                  base: 0x08020000
                  size: 0x10000
            images:
              secondary: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: primary
            expect:
              should_find_issues: false
            fault_sweep:
              mode: runtime
              evaluation_mode: execute
              fault_types:
                - power_loss
            """
        )
        + extra_block
        + "\n",
        encoding="utf-8",
    )
    return prof


def _section_fields(section_id: str) -> Dict[str, Any]:
    for sec in PROFILE_SECTIONS:
        if sec.section_id == section_id:
            return {f.name: f for f in sec.fields}
    raise KeyError(section_id)


def _extract_reference_table_rows(doc_text: str, heading: str) -> Dict[str, List[str]]:
    marker = f"### {heading}\n"
    start = doc_text.index(marker)
    rest = doc_text[start + len(marker) :]
    rows: Dict[str, List[str]] = {}
    in_table = False
    for line in rest.splitlines():
        if line.startswith("### ") or line.startswith("## "):
            break
        if line.startswith("| `"):
            in_table = True
            cols = [c.strip() for c in line.strip().strip("|").split("|")]
            key = cols[0].strip("`")
            rows[key] = cols
        elif in_table and not line.strip().startswith("|"):
            break
    return rows


# ---------------------------------------------------------------------------
# Item 455: recovery coverage baseline alignment with state search
# ---------------------------------------------------------------------------


def _sample_coverage_scope() -> Dict[str, Any]:
    return {
        "enabled": True,
        "mechanism": "block_hook",
        "probe_pcs": [0x08000100, 0x08000110, 0x08000120],
        "basic_blocks": [
            {"pc": 0x08000100, "start": 0x08000100, "end": 0x08000110},
            {"pc": 0x08000110, "start": 0x08000110, "end": 0x08000120},
            {"pc": 0x08000120, "start": 0x08000120, "end": 0x08000130},
        ],
        "functions": [
            {
                "id": "recover_boot@0x08000100",
                "name": "recover_boot",
                "start": 0x08000100,
                "end": 0x08000130,
                "start_address": "0x08000100",
                "end_address": "0x08000130",
                "size_bytes": 0x30,
                "probe_pcs": [0x08000100, 0x08000110, 0x08000120],
            }
        ],
        "lines": [],
    }


def test_state_search_coverage_summary_seeds_new_units_with_control_pcs():
    scope = _sample_coverage_scope()
    results = [
        {
            "is_control": True,
            "fault_at": -1,
            "fault_type": "control",
            "recovery_coverage": {"executed_pcs": [0x08000100, 0x08000110]},
        },
        {
            "fault_at": 0,
            "fault_type": "w",
            "fault_injected": True,
            "state_identity": "st-1",
            "recovery_coverage": {"executed_pcs": [0x08000100, 0x08000110]},
        },
        {
            "fault_at": 1,
            "fault_type": "w",
            "fault_injected": True,
            "state_identity": "st-2",
            "recovery_coverage": {"executed_pcs": [0x08000100, 0x08000120]},
        },
    ]
    search_summary = {
        "coverage_by_boot": [
            {"state_identity": "st-1", "boot_index": 1},
            {"state_identity": "st-2", "boot_index": 2},
        ],
        "boots_reaching_new_coverage": 1,
        "consecutive_boots_without_new_coverage": 0,
    }

    summary = summarize_recovery_coverage(
        results, scope, state_search_summary=search_summary
    )
    assert summary is not None
    assert summary["boots_reaching_new_coverage"] == 1
    assert summary["coverage_by_boot"][0]["new_units"] == 0
    assert summary["coverage_by_boot"][0]["consecutive_boots_without_new_coverage"] == 1
    assert summary["coverage_by_boot"][0]["cumulative_units"] == 2
    assert summary["coverage_by_boot"][1]["new_units"] == 1
    assert summary["coverage_by_boot"][1]["consecutive_boots_without_new_coverage"] == 0
    assert summary["coverage_by_boot"][1]["cumulative_units"] == 3

    # Without state_search_summary, cut-boot-only baseline is preserved.
    non_search = summarize_recovery_coverage(results, scope, state_search_summary=None)
    assert non_search is not None
    assert non_search["coverage_by_boot"][0]["new_units"] == 2
    assert non_search["boots_reaching_new_coverage"] == 2

    doc_text = WRITING_PROFILES.read_text(encoding="utf-8")
    assert "seeded with the clean control boot" in doc_text
    assert "relative\n  to the clean control boot plus prior cut boots" in doc_text


# ---------------------------------------------------------------------------
# Item 456: state_search reference rows and 2-cut pc: chains in runtime
# ---------------------------------------------------------------------------


def test_state_search_reference_matches_loader_defaults_and_constraints(tmp_path: Path):
    doc_text = WRITING_PROFILES.read_text(encoding="utf-8")

    # 1. address_ranges filters later cut candidates, not state identity.
    ss_fields = _section_fields("fault_sweep.phase2_fault.state_search")
    assert "state identity" in ss_fields["address_ranges"].description.lower()
    assert "candidate" in ss_fields["address_ranges"].description.lower()

    # 2. plan_only preflight note accurately says default 0 unless explicitly set.
    assert "records zero preflight samples" in doc_text

    # 3. verify_every defaults to 10 and rejects 0 in both reuse configs.
    ss_default = RecoveryStateSearchConfig(enabled=True)
    assert ss_default.read_set_verify_every == 10
    assert ss_default.read_set_max_entries == 4096
    assert ss_default.snapshot_start_verify_every == 10

    with pytest.raises(ProfileError):
        RecoveryStateSearchConfig(enabled=True, read_set_verify_every=0)
    with pytest.raises(ProfileError):
        RecoveryStateSearchConfig(enabled=True, snapshot_start_verify_every=0)

    rs_fields = _section_fields("fault_sweep.phase2_fault.state_search.read_set_reuse")
    sn_fields = _section_fields("fault_sweep.phase2_fault.state_search.snapshot_start")
    assert rs_fields["verify_every"].type == "int (>= 1)"
    assert rs_fields["verify_every"].default == "`10`"
    assert rs_fields["max_entries"].default == "`4096`"
    assert sn_fields["verify_every"].type == "int (>= 1)"
    assert sn_fields["verify_every"].default == "`10`"

    # 4. phase2_fault.chains accepts 2..8 in loader AND runtime pc: dispatch.
    prof_path = _minimal_profile_yaml(
        tmp_path,
        extra_fault_sweep="""
        phase2_fault:
          enabled: true
          chains:
            - [[0, power_loss], [1, power_loss]]
        """,
    )
    loaded = load_profile(prof_path)
    assert len(loaded.fault_sweep.phase2_fault.chains) == 1
    assert len(loaded.fault_sweep.phase2_fault.chains[0]) == 2
    assert "two through eight" in doc_text

    runtime_src = (SCRIPTS_DIR / "run_runtime_fault_sweep.py").read_text(
        encoding="utf-8"
    )
    assert "if not 2 <= len(cuts) <= 8:" in runtime_src
    assert "if len(parts) < 4 or len(parts) % 2:" in runtime_src

    # 5. cross_check_every uses global boot ordinal (first cuts included).
    assert "global search boot ordinal" in doc_text


# ---------------------------------------------------------------------------
# Item 457: heuristic shard overlap, max_heuristic_points, traceless fallback
# ---------------------------------------------------------------------------


def test_sharded_heuristic_reports_shared_core_and_disjoint_tier3(
    tmp_path: Path, capsys
):
    slot_ranges = {
        "primary": (0x08010000, 0x08020000),
        "secondary": (0x08020000, 0x08030000),
    }
    flash_base = 0x08000000
    page_size = 4096
    # Build a trace with trailer writes (tier 1) + many bulk writes (tier 3).
    offsets = [0x1F000 + i * 4 for i in range(12)] + [
        0x11000 + i * 4 for i in range(200)
    ]
    trace = [(i + 1, off) for i, off in enumerate(offsets)]

    d0 = classify_trace(
        trace,
        slot_ranges,
        flash_base=flash_base,
        page_size=page_size,
        tier3_step=4,
        shard_count=2,
        shard_index=0,
        return_details=True,
    )
    d1 = classify_trace(
        trace,
        slot_ranges,
        flash_base=flash_base,
        page_size=page_size,
        tier3_step=4,
        shard_count=2,
        shard_index=1,
        return_details=True,
    )
    assert d0["shared_core"] == d1["shared_core"]
    assert len(d0["shared_core"]) >= 12
    assert d0["shared_core"].issubset(set(d0["fault_points"]))
    assert d1["shared_core"].issubset(set(d1["fault_points"]))
    assert d0["shard_exclusive"]
    assert d1["shard_exclusive"]
    assert d0["shard_exclusive"].isdisjoint(d1["shard_exclusive"])

    s0 = summarize_classification(
        trace,
        d0["fault_points"],
        slot_ranges,
        flash_base=flash_base,
        page_size=page_size,
        tier_details=d0,
    )
    assert s0["shared_core_count"] == len(d0["shared_core"])
    assert s0["shard_exclusive_count"] == len(d0["shard_exclusive"])
    assert s0["sharding_scope"] == "tier3_only_shared_core"

    # End-to-end build_fault_plan prints shared core note to stderr.
    trace_file = tmp_path / "write_trace.csv"
    trace_file.write_text(
        "write_index,flash_offset,value\n"
        + "\n".join(f"{idx},{off},0" for idx, off in trace)
        + "\n",
        encoding="utf-8",
    )
    prof_path = _minimal_profile_yaml(
        tmp_path,
        extra_fault_sweep="""
        heuristic:
          tier3_step: 4
          shard_count: 2
          shard_index: 0
        """,
    )
    profile = load_profile(prof_path)
    plan = build_fault_plan(
        profile,
        CalibrationInputs(max_writes=len(trace), trace_file=str(trace_file)),
    )
    err = capsys.readouterr().err
    assert "Shared core across all 2 shards" in err
    assert plan.heuristic_summary is not None
    assert plan.heuristic_summary["sharding_scope"] == "tier3_only_shared_core"


def test_max_heuristic_points_preserves_tier1_by_default_and_caps_when_disabled():
    slot_ranges = {
        "primary": (0x08010000, 0x08020000),
    }
    # 100 trailer writes (all tier 1).
    trace = [(i + 1, 0x1F000 + i * 4) for i in range(100)]

    kept = classify_trace(
        trace,
        slot_ranges,
        flash_base=0x08000000,
        page_size=4096,
        target_points=64,
        preserve_critical_tiers=True,
    )
    assert len(kept) == 100

    strict = classify_trace(
        trace,
        slot_ranges,
        flash_base=0x08000000,
        page_size=4096,
        target_points=64,
        preserve_critical_tiers=False,
    )
    assert len(strict) == 64


def test_traceless_implicit_heuristic_warns_and_quick_falls_back_to_three_points(
    tmp_path: Path, capsys
):
    # 1. Implicit default heuristic with no trace warns and falls back to every write.
    prof_default = load_profile(_minimal_profile_yaml(tmp_path))
    plan_default = build_fault_plan(
        prof_default,
        CalibrationInputs(max_writes=20, trace_file=None),
    )
    err_default = capsys.readouterr().err
    assert len(plan_default.fault_points) == 20
    assert "falling back to every-write sweep" in err_default

    # 2. --quick with quick_use_heuristic: true and no trace applies 3-point reduction per family.
    prof_quick = load_profile(
        _minimal_profile_yaml(
            tmp_path,
            extra_fault_sweep="""
            fault_types:
              - power_loss
              - interrupted_erase
            quick_use_heuristic: true
            """,
        )
    )
    plan_quick = build_fault_plan(
        prof_quick,
        CalibrationInputs(max_writes=20, total_erases=10, trace_file=None),
        quick=True,
    )
    err_quick = capsys.readouterr().err
    assert "applying --quick three-point reduction" in err_quick
    write_points = [
        pt for pt, ft in zip(plan_quick.fault_points, plan_quick.fault_types_list) if ft == "w"
    ]
    erase_points = [
        pt for pt, ft in zip(plan_quick.fault_points, plan_quick.fault_types_list) if ft == "e"
    ]
    assert len(write_points) == 3
    assert len(erase_points) == 3

    coverage = _calibration_point_coverage(
        profile=prof_quick,
        fault_points=plan_quick.fault_points,
        planned_fault_types=plan_quick.fault_types_list,
        calibrated_program_operations=20,
        planned_program_operations=20,
        calibrated_erases=10,
        fault_start=None,
        fault_end=None,
        quick=True,
        heuristic_used=False,
    )
    assert "quick" in coverage["program"]["representation"]
    assert "quick" in coverage["erase"]["representation"]


# ---------------------------------------------------------------------------
# Item 458: distinct_states phase cap when active phases outnumber cap
# ---------------------------------------------------------------------------


def test_distinct_states_phase_cap_lists_zero_quota_phases_and_matches_docs():
    phases = [
        {"phase_index": i, "region": f"phase_{i}"} for i in range(6)
    ]
    representatives = [
        {
            "phase_index": i,
            "operation": "program",
            "operation_index": i * 2 + j,
            "state_identity": f"state-{i}-{j}",
        }
        for i in range(6)
        for j in range(2)
    ]

    selected = select_capped_states_across_phases(
        representatives, phases, cap=3
    )
    assert len(selected) == 3
    tested_phases = [p for p in phases if p["selected_states"] == 1]
    untested_phases = [p for p in phases if p["selected_states"] == 0]
    assert len(tested_phases) == 3
    assert len(untested_phases) == 3
    for phase in untested_phases:
        assert phase["tested_in_full"] is False
        assert len(phase["omitted_representatives"]) == 2
        assert phase["selected_representatives"] == []

    doc_text = WRITING_PROFILES.read_text(encoding="utf-8")
    assert "When active phases outnumber `max_distinct_states`" in doc_text
    assert "first_cut_states.phases[].tested_in_full" in doc_text
    assert "first_cut_states.phases[].selected_states" in doc_text


# ---------------------------------------------------------------------------
# Item 459: trace_replay_cross_check mapping types, position mode, docs
# ---------------------------------------------------------------------------


def test_trace_replay_cross_check_schema_docs_and_selection_modes():
    doc_text = WRITING_PROFILES.read_text(encoding="utf-8")
    schema_fields = _section_fields("fault_sweep.trace_replay_cross_check")
    doc_rows = _extract_reference_table_rows(
        doc_text, "`fault_sweep.trace_replay_cross_check` (mapping form)"
    )

    assert set(schema_fields.keys()) == set(TRACE_REPLAY_CROSS_CHECK_FIELD_TYPES.keys())
    assert set(doc_rows.keys()) == set(TRACE_REPLAY_CROSS_CHECK_FIELD_TYPES.keys())
    for key, expected_type in TRACE_REPLAY_CROSS_CHECK_FIELD_TYPES.items():
        assert schema_fields[key].type == expected_type
        assert doc_rows[key][1] == expected_type

    # Position mode drops implicit every-100 unless every is explicitly given.
    pos_only = select_replay_cross_check_cuts(
        [0, 50, 100, 150, 200],
        every=100,
        config={"first": True, "last": True},
    )
    assert pos_only["mode"] == "position"
    assert pos_only["program"] == [0, 200]

    pos_with_every = select_replay_cross_check_cuts(
        [0, 50, 100, 150, 200],
        every=100,
        config={"first": True, "last": True, "every": 100},
    )
    assert pos_with_every["mode"] == "position"
    assert pos_with_every["program"] == [0, 100, 200]

    # Non-boolean first/last refused in both replay_cross_check and profile_loader.
    with pytest.raises(ReplayCrossCheckError, match="boolean"):
        select_replay_cross_check_cuts([0, 1, 2], config={"first": 3})
    with pytest.raises(ProfileError, match="boolean"):
        _parse_trace_replay_cross_check({"first": 3})

    # Interval mode checks index 0 only when planned and adds last planned > 0 fallback.
    fallback = select_replay_cross_check_cuts([5, 17, 42], every=100)
    assert fallback["mode"] == "interval_with_later_cut_fallback"
    assert fallback["program"] == [42]
    assert 0 not in fallback["program"]

    assert "interval_with_later_cut_fallback" in doc_text
    assert "position mode" in doc_text
