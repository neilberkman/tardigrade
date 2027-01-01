from __future__ import annotations

import ast
import json
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_bootloader import (
    _calibration_point_coverage,
    _first_cut_accounting_needs_erase_trace,
)
from boundary_snapshot import write_snapshot
from fault_plan import CalibrationInputs, build_fault_plan
from first_cut_states import (
    analyze_profile_first_cut_states,
    compute_first_cut_states,
    draw_torn_word_for_point,
    segment_trace_phases,
)
from merge_runtime_sweep_reports import merge_runtime_sweep_payloads
from point_counts import (
    build_point_counts,
    merge_point_counts,
    render_point_counts_markdown,
    render_point_counts_text,
)
from profile_loader import ProfileError, load_profile
from recovery_state import (
    PersistentState,
    RecoveryStateComputer,
    apply_completed_operation,
    apply_interrupted_operation,
    merge_operation_traces,
)
from render_results_html import render_point_counts_panel, runtime_payload
from report_junit import junit_report
from report_points import ReportRun
from report_sarif import sarif_report
from zero_day_results import format_profile_cell
from zero_day_summary import format_console_summary, format_step_summary


def _make_base_state(size: int = 0x4000, fill: int = 0xFF, base_address: int = 0) -> PersistentState:
    return PersistentState.from_bytes(
        bytearray([fill & 0xFF]) * size,
        name="nvm",
        base_address=base_address,
    )



def test_per_address_phase_and_state_corruption_use_profile_regions(tmp_path):
    from test_calibration_coverage import per_address_profile
    from first_cut_states import classify_operation_phase_region
    from erase_geometry import erase_geometry_at
    from recovery_state import PersistentState, apply_interrupted_operation
    profile = per_address_profile(tmp_path)
    regions, page = profile._slot_erase_geometry(ROOT)
    lookup = lambda address: erase_geometry_at(address, regions, page)
    slots = {name: (slot.base, slot.base + slot.size) for name, slot in profile.memory.slots.items()}
    assert classify_operation_phase_region(0x08008000, slots=slots, page_size=page,
        erase_geometry=lookup) == "exec_data"
    assert classify_operation_phase_region(0x08010000, slots=slots, page_size=page,
        erase_geometry=lookup) == "exec_trailer"
    initial = PersistentState.from_bytes(b"\xff" * 0x40000, base_address=0x08000000)
    operation = {"kind": "write", "region": "nvm", "offset": 0x8000,
                 "width": 4, "value": 0xffffffff, "write_index": 1}
    faulted = apply_interrupted_operation(initial, operation, fault_type="l",
        page_size=page, erase_geometry=lookup)
    changed = [i for i, value in enumerate(faulted.read("nvm", 0, 0x40000)) if value != 0xff]
    assert changed and all(0x8000 <= i < 0xc000 for i in changed)

def test_nonprogram_stores_affect_identity_without_becoming_cuts(tmp_path):
    import io
    from writeback_reconstruction import PersistentStore, export_write_trace
    stream = io.StringIO()
    export_write_trace(stream, [PersistentStore(0, 4, 0x10000013, 4),
                               (1, 4, 0x10000015, 4, 0x20000012)])
    path = tmp_path / "trace.csv"
    path.write_text(stream.getvalue())
    from trace_utils import load_clean_write_trace, build_clean_operation_trace
    from recovery_state import normalize_trace
    operations = normalize_trace(build_clean_operation_trace(load_clean_write_trace(str(path)), [], 0x10000000))
    state = PersistentState.from_bytes(bytearray(16), base_address=0x10000000)
    result = compute_first_cut_states(state, operations, flash_base=0x10000000,
                                      torn_word_mode='untouched')
    assert len(result['cut_to_state']) == 1
    expected = state.write('nvm', 4, (0x10000013).to_bytes(4, 'little'))
    assert result['cut_to_state']['w:0'] == expected.identity_hex()
    assert [op['kind'] for op, _ in RecoveryStateComputer(state, operations).iter_cut_states()] == ['write']


@pytest.mark.parametrize("repeat_position", ["middle", "end", "only"])
def test_quick_selection_does_not_move_when_programs_repeat_a_value(
    tmp_path: Path, repeat_position: str, monkeypatch,
) -> None:
    import yaml
    from unittest import mock
    import audit_bootloader
    from renode_runner import CalibrationResult, _synthetic_failed_batch_results
    from writeback_reconstruction import write_trace_csv_header

    raw = yaml.safe_load((ROOT / "examples/recovery_vector_fault/profile.yaml").read_text())
    raw["fault_sweep"].pop("points")
    raw["fault_sweep"]["max_writes_cap"] = 64
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    profile = load_profile(profile_path, repo_root=ROOT)

    programs = [(0x800 + index * 4, index) for index in range(12)]
    if repeat_position == "only":
        programs = [(0x800, 0xFFFFFFFF)] * 12
    repeated = list(programs)
    position = 4 if repeat_position == "middle" else len(programs)
    repeated[position:position] = [programs[position - 1]] * 20
    selected_states = []
    for label, events in (("original", programs), ("repeated", repeated)):
        trace = tmp_path / (label + "_trace.csv")
        trace.write_text("\n".join([
            write_trace_csv_header(has_width=True),
            *[f"{index},{offset},{value},4"
              for index, (offset, value) in enumerate(events, 1)],
        ]) + "\n", encoding="utf-8")
        calibration = CalibrationInputs(max_writes=len(events), trace_file=str(trace),
                                        backend_name=profile.flash_backend)
        full = build_fault_plan(profile, calibration, repo_root=ROOT)
        assert full.fault_points == list(range(len(events)))
        cal = CalibrationResult(total_writes=len(events), total_erases=0,
            trace_file=str(trace), erase_trace_file=None, trace_file_bin=None,
            erase_trace_file_bin=None)
        output = tmp_path / (label + ".json")
        def failed_sweep(**kwargs):
            return _synthetic_failed_batch_results(fault_points=kwargs["fault_points"],
                fault_types_list=kwargs.get("fault_types_list"), error="test runner unavailable",
                timeout=False, error_kind="runner_error")
        with (
            mock.patch.object(audit_bootloader, "ensure_tool", return_value="fake-renode-test"),
            mock.patch.object(audit_bootloader, "run_calibration", return_value=cal),
            mock.patch.object(audit_bootloader, "run_runtime_sweep", side_effect=failed_sweep),
        ):
            monkeypatch.setattr(sys, "argv", ["audit_bootloader.py", "--profile", str(profile_path),
                "--quick", "--no-control", "--no-assert-verdict", "--output", str(output)])
            assert audit_bootloader.main() == 0
        report = json.loads(output.read_text())
        states = full.first_cut_states_summary["cut_to_state"]
        selected_states.append([states[f"w:{point['fault_at']}"]
                                for point in report["runtime_sweep_plan"]])
    assert len(selected_states[0]) == (1 if repeat_position == "only" else 3)
    assert selected_states[1] == selected_states[0]


def test_phase2_quick_grid_samples_states_then_each_measured_recovery(tmp_path):
    import yaml
    from test_phase2_fault_parity import _Phase2Runtime
    from writeback_reconstruction import write_trace_csv_header

    raw = yaml.safe_load((ROOT / "examples/recovery_vector_fault/profile.yaml").read_text())
    raw["fault_sweep"].pop("points")
    raw["fault_sweep"]["phase2_fault"] = {"enabled": True, "max_points": 5}
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(raw))
    profile = load_profile(path, repo_root=ROOT)
    selected = []
    programs = [(0x800 + index * 4, index) for index in range(12)]
    for label, events in (("original", programs),
                          ("repeated", programs[:4] + [programs[3]] * 20 + programs[4:])):
        trace = tmp_path / (label + ".csv")
        trace.write_text("\n".join([
            write_trace_csv_header(has_width=True),
            *[f"{index},{offset},{value},4"
              for index, (offset, value) in enumerate(events, 1)],
        ]) + "\n")
        calls = []
        def measure(request):
            calls.append(request)
            runtime = _Phase2Runtime()
            runtime.measurement_writes = 2
            return runtime.ns["run_phase2_fault"](
                int(request.split(":")[1]), 0, measure_only=True,
            )["stage_measurement"]
        plan = build_fault_plan(profile, CalibrationInputs(
            max_writes=len(events), trace_file=str(trace), backend_name=profile.flash_backend,
        ), quick=True, repo_root=ROOT, measure_stage=measure)
        assert plan.first_cut_states_summary is not None
        states = plan.first_cut_states_summary["cut_to_state"]
        selected.append([states["w:" + request.split(":")[1]] for request in calls])
        assert len(calls) == len(set(calls)) == 3
        assert {int(wire.split(":")[2]) for wire in plan.fault_types_list
                if wire.startswith("p2:")} == {0, 1}
        assert all(bound["measured"] == 2 and bound["cap"] == 5
                   for bound in plan.secondary_stage_bounds)
    assert selected[0] == selected[1]


def test_quick_writeback_cli_groups_committed_states(tmp_path, monkeypatch):
    import yaml
    from unittest import mock
    import audit_bootloader
    from renode_runner import CalibrationResult, _synthetic_failed_batch_results
    from writeback_reconstruction import write_trace_csv_header

    raw = yaml.safe_load((ROOT / "examples/recovery_vector_fault/profile.yaml").read_text())
    raw["fault_sweep"].pop("points")
    raw["fault_sweep"].update(max_writes="auto", durability_model="writeback")
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(raw))
    trace = tmp_path / "trace.csv"
    trace.write_text(write_trace_csv_header(has_width=True) + "\n" +
        "1,2048,1,4\n2,2052,2,4\n3,2056,3,4\n4,2060,4,4\n")
    cal = CalibrationResult(total_writes=4, total_erases=0, trace_file=str(trace),
        erase_trace_file=None, trace_file_bin=None, erase_trace_file_bin=None,
        writeback_capacity=2)
    def failed_sweep(**kwargs):
        return _synthetic_failed_batch_results(fault_points=kwargs["fault_points"],
            fault_types_list=kwargs.get("fault_types_list"), error="runner unavailable",
            timeout=False, error_kind="runner_error")
    output = tmp_path / "audit.json"
    with (mock.patch.object(audit_bootloader, "ensure_tool", return_value="unused"),
          mock.patch.object(audit_bootloader, "run_calibration", return_value=cal),
          mock.patch.object(audit_bootloader, "run_runtime_sweep", side_effect=failed_sweep)):
        monkeypatch.setattr(sys, "argv", ["audit_bootloader.py", "--profile", str(path),
            "--quick", "--no-control", "--no-assert-verdict", "--output", str(output)])
        assert audit_bootloader.main() == 0
    report = json.loads(output.read_text())
    assert [point["fault_at"] for point in report["runtime_sweep_plan"]] == [0, 3]
    assert report["first_cut_states"]["distinct_states"] == 2


@pytest.mark.parametrize("capacity", [0, 2, 32])
@pytest.mark.parametrize("erase_flushes", [False, True])
@pytest.mark.parametrize("barrier", [0x10000014, 20], ids=["bus-address", "offset"])
def test_writeback_first_cut_states_match_durable_snapshot_reconstruction(
    capacity: int, erase_flushes: bool, barrier: int, tmp_path: Path,
) -> None:
    import io
    import yaml
    from first_cut_states import build_initial_state_for_profile
    from writeback_reconstruction import (
        decode_erase_trace_rows, decode_write_trace_rows,
        erase_trace_csv_header, reconstruct_committed_snapshot, write_trace_csv_header,
    )

    offsets = (0, 0x1000, 0x1004, 0x1008, 4, 20, 24, 28)
    trace = [(index, offset, index, 4) for index, offset in enumerate(offsets, 1)]
    write_csv = "\n".join([
        write_trace_csv_header(has_width=True),
        *[f"{index},{offset},{value},{width}" for index, offset, value, width in trace],
    ]) + "\n"
    erase_csv = "\n".join([
        erase_trace_csv_header(), "1,0,3,4096",
    ]) + "\n"
    write_path = tmp_path / "writes.csv"
    erase_path = tmp_path / "erases.csv"
    write_path.write_text(write_csv, encoding="utf-8")
    erase_path.write_text(erase_csv, encoding="utf-8")
    writes = list(decode_write_trace_rows(io.StringIO(write_csv), require_width=True))
    erases = list(decode_erase_trace_rows(io.StringIO(erase_csv)))
    operations = merge_operation_traces(writes, erases)
    raw = yaml.safe_load((ROOT / "examples/recovery_vector_fault/profile.yaml").read_text())
    raw["fault_sweep"].pop("points")
    raw["fault_sweep"]["max_writes_cap"] = 16
    raw["fault_sweep"]["durability_model"] = "writeback"
    raw["fault_sweep"]["writeback"] = {"buffer_capacity": capacity,
        "barriers": [{"address": barrier}], "erase_flushes_domain": erase_flushes}
    profile_path = tmp_path / "writeback.yaml"
    profile_path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    profile = load_profile(profile_path, repo_root=ROOT)
    initial = build_initial_state_for_profile(profile, operations=operations, repo_root=ROOT)
    analysis = analyze_profile_first_cut_states(profile, trace_file=str(write_path),
        erase_trace_file=str(erase_path), total_writes=len(trace), total_erases=1,
        repo_root=ROOT, writeback_capacity=capacity)
    for point in range(len(trace)):
        image, _ = reconstruct_committed_snapshot(initial.region().materialize(),
            trace, [(0, 3, 4096)], point, 0x10000000, 4096, capacity, barriers=(barrier,),
            erase_flushes_domain=erase_flushes)
        expected = PersistentState.from_bytes(image, name="nvm", base_address=0x10000000)
        assert analysis["cut_to_state"][f"w:{point}"] == expected.identity_hex()


def test_state_computation_reuses_recovery_state_across_backends() -> None:
    # 1. Fast flash backend: write of 0xFFFFFFFF to already-erased flash leaves
    # prefix unchanged, so cut before write 0 and cut before write 1 share one
    # persistent state under torn_word='fixed' (untouched).
    fast_initial = _make_base_state(size=0x2000, fill=0xFF, base_address=0x08000000)
    fast_ops = merge_operation_traces(
        [
            {"write_index": 1, "offset": 0x0, "value": 0xFFFFFFFF, "width": 4},
            {"write_index": 2, "offset": 0x4, "value": 0x12345678, "width": 4},
            {"write_index": 3, "offset": 0x4, "value": 0x12345678, "width": 4},
            {"write_index": 4, "offset": 0x8, "value": 0xCAFEBABE, "width": 4},
        ],
        [],
    )
    fast_analysis = compute_first_cut_states(
        fast_initial,
        fast_ops,
        backend_kind="fast",
        torn_word_mode="fixed",
        erase_fill=0xFF,
        flash_base=0x08000000,
    )
    ref_states = [
        state.identity_hex()
        for _, state in RecoveryStateComputer(
            fast_initial,
            fast_ops,
            fault_type="w",
            backend_kind="fast",
            torn_word_mode="fixed",
            erase_fill=0xFF,
        ).iter_cut_states()
    ]
    assert ref_states[0] == ref_states[1]
    assert ref_states[2] == ref_states[3]
    assert ref_states[0] != ref_states[2]
    assert fast_analysis["candidate_cuts"] == 4
    assert fast_analysis["distinct_states"] == 2
    assert fast_analysis["duplicate_cuts"] == 2
    reps = fast_analysis["representatives"]
    assert [r["operation_index"] for r in reps] == [0, 2]
    assert [c["operation_index"] for c in reps[0]["duplicate_cuts"]] == [1]
    assert [c["operation_index"] for c in reps[1]["duplicate_cuts"]] == [3]

    # 2. CFI vs Fast flash interrupted erase on non-erased sector:
    # Fast flash erases the entire page on fixed interrupted erase; CFI erases
    # only the lower half of the sector.
    pre_populated = bytearray([0xAA]) * 0x2000
    cfi_initial = PersistentState.from_bytes(pre_populated, name="nvm", base_address=0)
    erase_ops = merge_operation_traces(
        [],
        [{"erase_index": 1, "offset": 0x0, "writes_at_this_point": 0, "erase_size": 0x1000}],
    )
    fast_erase = compute_first_cut_states(
        cfi_initial,
        erase_ops,
        include_writes=False,
        include_erases=True,
        backend_kind="fast",
        torn_word_mode="fixed",
        erase_fill=0xFF,
    )
    cfi_erase = compute_first_cut_states(
        cfi_initial,
        erase_ops,
        include_writes=False,
        include_erases=True,
        backend_kind="cfi",
        torn_word_mode="fixed",
        erase_fill=0xFF,
    )
    assert (
        fast_erase["representatives"][0]["state_identity"]
        != cfi_erase["representatives"][0]["state_identity"]
    )

    # Corruption seeding incorporates the number of already-completed erases.
    # Distinct-state planning must advance that counter in lockstep with the
    # canonical recovery-state iterator, rather than using the trace's final
    # erase count for every candidate.
    interleaved_ops = merge_operation_traces(
        [
            {"write_index": 1, "offset": 0x20, "value": 0xAAAAAAAA, "width": 4},
            {"write_index": 2, "offset": 0x24, "value": 0xBBBBBBBB, "width": 4},
        ],
        [
            {
                "erase_index": 1,
                "offset": 0x100,
                "writes_at_this_point": 1,
                "erase_size": 0x100,
            }
        ],
    )
    corrupted = compute_first_cut_states(
        fast_initial,
        interleaved_ops,
        include_erases=False,
        write_fault_type="bit_corruption",
        backend_kind="fast",
        torn_word_mode="fixed",
        erase_fill=0xFF,
        corruption_seed=9,
    )
    canonical = []
    prefix = fast_initial
    completed_erases = 0
    for operation in interleaved_ops:
        if operation["kind"] == "write":
            canonical.append(
                apply_interrupted_operation(
                    prefix,
                    operation,
                    fault_type="bit_corruption",
                    backend_kind="fast",
                    torn_word_mode="fixed",
                    erase_fill=0xFF,
                    corruption_seed=9,
                    total_erases=completed_erases,
                ).identity_hex()
            )
        prefix = apply_completed_operation(prefix, operation, erase_fill=0xFF)
        if operation["kind"] == "erase":
            completed_erases += 1
    assert [corrupted["cut_to_state"][f"w:{idx}"] for idx in range(2)] == canonical


def test_first_cut_states_use_disagreeing_pinned_torn_word_mode() -> None:
    initial = _make_base_state(size=0x100, fill=0xFF)
    operations = merge_operation_traces(
        [{"write_index": 1, "offset": 0, "value": 0x12345678, "width": 4}],
        [],
    )
    overrides = {("program", 0): "programmed"}

    analysis = compute_first_cut_states(
        initial,
        operations,
        backend_kind="fast",
        torn_word_mode="untouched",
        torn_word_choices=[("untouched", 1)],
        torn_word_modes=overrides,
        torn_word_overrides=overrides,
        erase_fill=0xFF,
    )
    expected = apply_interrupted_operation(
        initial,
        operations[0],
        fault_type="w",
        backend_kind="fast",
        torn_word_mode="programmed",
        erase_fill=0xFF,
    )

    assert analysis["cut_to_torn_word"] == {"w:0": "programmed"}
    assert analysis["cut_to_state"] == {"w:0": expected.identity_hex()}
    assert analysis["cut_to_representative"] == {"w:0": "w:0"}
    assert analysis["selected_representatives"][0]["state_identity"] == (
        expected.identity_hex()
    )


def test_exhaustive_phase2_first_cut_accounting_requests_erase_trace() -> None:
    profile = load_profile(ROOT / "profiles/mcuboot_pr3011_move_broken.yaml")

    assert profile.fault_sweep.phase2_fault.pairs
    assert _first_cut_accounting_needs_erase_trace(
        profile,
        "execute",
        profile.fault_sweep.fault_types,
    )
    assert not _first_cut_accounting_needs_erase_trace(
        profile,
        "state",
        profile.fault_sweep.fault_types,
    )


def test_mram_torn_word_modes_and_uncorrectable_marks() -> None:
    # 16-byte MRAM program unit where pre-boot already holds TARGET_VALUE in the
    # lower 8 bytes [0x100..0x107]. Writes 1..3 under mram_torn_word='half' all
    # leave the same 16-byte unit state; write 4 leaves a second distinct state.
    buf = bytearray(0x2000)
    buf[0x100:0x108] = struct.pack("<II", 0x56414C31, 0x54524754)
    mram_initial = PersistentState.from_bytes(
        buf, name="nvm", base_address=0x10100000
    )
    u0 = _little_endian_val = int.from_bytes(
        buf[0x100:0x110], byteorder="little"
    )
    u_after_w3_bytes = bytearray(buf[0x100:0x110])
    u_after_w3_bytes[8:12] = struct.pack("<I", 0x444F4E45)
    u_after_w3 = int.from_bytes(u_after_w3_bytes, byteorder="little")
    u_after_w4_bytes = bytearray(u_after_w3_bytes)
    u_after_w4_bytes[12:16] = struct.pack("<I", 0x50524F47)
    u_after_w4 = int.from_bytes(u_after_w4_bytes, byteorder="little")

    mram_ops = merge_operation_traces(
        [
            {
                "write_index": 1,
                "offset": 0x100,
                "width": 16,
                "pre_program_value": u0,
                "value": u0,
                "completed_value": u0,
            },
            {
                "write_index": 2,
                "offset": 0x100,
                "width": 16,
                "pre_program_value": u0,
                "value": u0,
                "completed_value": u0,
            },
            {
                "write_index": 3,
                "offset": 0x100,
                "width": 16,
                "pre_program_value": u0,
                "value": u_after_w3,
                "completed_value": u_after_w3,
            },
            {
                "write_index": 4,
                "offset": 0x100,
                "width": 16,
                "pre_program_value": u_after_w3,
                "value": u_after_w4,
                "completed_value": u_after_w4,
            },
        ],
        [],
    )
    half_analysis = compute_first_cut_states(
        mram_initial,
        mram_ops,
        backend_kind="mram",
        torn_word_mode="half",
        erase_fill=0x00,
        program_unit=16,
        flash_base=0x10100000,
    )
    # In 'half' mode, lower 8 bytes come from intended[:8] (TARGET_VALUE for all 4)
    # and upper 8 bytes are filled with erase_fill (0x00), so all 4 cuts leave 1 state!
    assert half_analysis["candidate_cuts"] == 4
    assert half_analysis["distinct_states"] == 1
    assert half_analysis["duplicate_cuts"] == 3
    assert [r["operation_index"] for r in half_analysis["representatives"]] == [0]
    assert [
        c["operation_index"]
        for c in half_analysis["representatives"][0]["duplicate_cuts"]
    ] == [1, 2, 3]

    # In 'half_retain' mode, upper 8 bytes retain previous[8:16], so cuts 0, 1, 2
    # share one state and cut 3 (after write 3 modified bytes[8:12]) is a second state!
    half_retain_analysis = compute_first_cut_states(
        mram_initial,
        mram_ops,
        backend_kind="mram",
        torn_word_mode="half_retain",
        erase_fill=0x00,
        program_unit=16,
        flash_base=0x10100000,
    )
    assert half_retain_analysis["candidate_cuts"] == 4
    assert half_retain_analysis["distinct_states"] == 2
    assert half_retain_analysis["duplicate_cuts"] == 2
    assert [r["operation_index"] for r in half_retain_analysis["representatives"]] == [0, 3]
    assert [
        c["operation_index"]
        for c in half_retain_analysis["representatives"][0]["duplicate_cuts"]
    ] == [1, 2]

    # Under 'uncorrectable', cuts 0, 1, and 2 all mark offset 0x100 uncorrectable
    # with the same underlying bytes u0, while cut 3 marks offset 0x100
    # uncorrectable with underlying bytes u_after_w3. If another write targets
    # offset 0x110, its uncorrectable mark is at 0x110 (a distinct state even if
    # bytes are unchanged!).
    two_unit_ops = merge_operation_traces(
        [
            {
                "write_index": 1,
                "offset": 0x100,
                "width": 16,
                "pre_program_value": u0,
                "value": u0,
                "completed_value": u0,
            },
            {
                "write_index": 2,
                "offset": 0x100,
                "width": 16,
                "pre_program_value": u0,
                "value": u0,
                "completed_value": u0,
            },
            {
                "write_index": 3,
                "offset": 0x110,
                "width": 16,
                "pre_program_value": 0,
                "value": 0,
                "completed_value": 0,
            },
        ],
        [],
    )
    uncorr_analysis = compute_first_cut_states(
        mram_initial,
        two_unit_ops,
        backend_kind="mram",
        torn_word_mode="uncorrectable",
        erase_fill=0x00,
        program_unit=16,
        flash_base=0x10100000,
    )
    # Cut 0 and Cut 1 both leave bytes unchanged and mark 0x100 uncorrectable -> same state.
    # Cut 2 leaves bytes unchanged but marks 0x110 uncorrectable -> distinct state!
    assert uncorr_analysis["distinct_states"] == 2
    assert uncorr_analysis["duplicate_cuts"] == 1
    assert [r["operation_index"] for r in uncorr_analysis["representatives"]] == [0, 2]
    assert all(
        r["uncorrectable_words"] == 1 for r in uncorr_analysis["representatives"]
    )

    # Under 'untouched', all three no-op writes leave identical bytes and 0 marks -> 1 state!
    untouched_analysis = compute_first_cut_states(
        mram_initial,
        two_unit_ops,
        backend_kind="mram",
        torn_word_mode="untouched",
        erase_fill=0x00,
        program_unit=16,
        flash_base=0x10100000,
    )
    assert untouched_analysis["distinct_states"] == 1
    assert untouched_analysis["duplicate_cuts"] == 2


def test_weighted_torn_word_choices_draw_matches_runtime() -> None:
    choices = (("untouched", 1), ("programmed", 1), ("uncorrectable", 2))
    program = [
        draw_torn_word_for_point(
            idx, choices, seed=42, operation_kind="program"
        )
        for idx in range(16)
    ]
    erase = [
        draw_torn_word_for_point(idx, choices, seed=42, operation_kind="erase")
        for idx in range(16)
    ]
    assert set(program + erase).issubset(
        {"untouched", "programmed", "uncorrectable"}
    )
    assert program != erase
    assert program == [
        draw_torn_word_for_point(
            idx, choices, seed=42, operation_kind="program"
        )
        for idx in range(16)
    ]


def test_first_cut_states_use_planned_kind_qualified_modes() -> None:
    initial = _make_base_state(size=0x100, fill=0xFF, base_address=0)
    operations = merge_operation_traces(
        [
            {"write_index": 1, "offset": 0, "value": 0x11223344, "width": 4},
            {"write_index": 2, "offset": 4, "value": 0x55667788, "width": 4},
        ],
        [
            {
                "erase_index": 1,
                "offset": 0,
                "writes_at_this_point": 1,
                "erase_size": 16,
            }
        ],
    )
    planned = {
        ("program", 0): "untouched",
        ("program", 1): "programmed",
        ("erase", 0): "half",
    }

    summary = compute_first_cut_states(
        initial,
        operations,
        include_erases=True,
        backend_kind="mram",
        torn_word_mode="fixed",
        torn_word_modes=planned,
        erase_fill=0xFF,
        page_size=16,
        program_unit=4,
    )

    assert summary["cut_to_torn_word"] == {
        "e:0": "half",
        "w:0": "untouched",
        "w:1": "programmed",
    }


def test_cross_domain_erase_and_write_duplicate_grouping() -> None:
    # Sector 0 is already erased (0xFF). Cutting before erase 0 (fixed/programmed
    # on an already-0xFF sector) leaves all 0xFF. Cutting before write 0 (with
    # torn_word='fixed' -> untouched) ALSO leaves all 0xFF!
    # The earliest cut in trace sequence order (erase 0) is the representative
    # and stands for write 0.
    initial = _make_base_state(size=0x2000, fill=0xFF, base_address=0)
    ops = merge_operation_traces(
        [
            {"write_index": 1, "offset": 0x0, "value": 0x11223344, "width": 4},
            {"write_index": 2, "offset": 0x4, "value": 0x55667788, "width": 4},
        ],
        [
            {"erase_index": 1, "offset": 0x0, "writes_at_this_point": 0, "erase_size": 0x1000},
        ],
    )
    analysis = compute_first_cut_states(
        initial,
        ops,
        include_writes=True,
        include_erases=True,
        backend_kind="fast",
        torn_word_mode="fixed",
        erase_fill=0xFF,
    )
    assert analysis["candidate_cuts"] == 3
    assert analysis["distinct_states"] == 2
    assert analysis["duplicate_cuts"] == 1
    rep0, rep1 = analysis["representatives"]
    assert (rep0["operation"], rep0["operation_index"]) == ("erase", 0)
    assert [(c["operation"], c["operation_index"]) for c in rep0["duplicate_cuts"]] == [
        ("write", 0)
    ]
    assert (rep1["operation"], rep1["operation_index"]) == ("write", 1)


def test_cap_spreads_across_phases_and_preserves_short_phases() -> None:
    # Construct a trace with 4 phases:
    # Phase 0: 3 staging_trailer setup writes (0x000F7FF0..0x000F7FF8)
    # Phase 1: 100 exec_data bulk copy writes (0x0000C000..0x0000C18C)
    # Phase 2: 2 scratch erases (0x000F8000, 0x000F9000)
    # Phase 3: 4 exec_trailer commit writes (0x00081FF0..0x00081FFC)
    # Total distinct states: 3 + 100 + 2 + 4 = 109.
    # With cap=25, fair share is 25 // 4 = 6, so all three short phases
    # (3, 2, 4 <= 6) must be tested in full (9 states), and the long bulk-copy
    # phase gets the remaining 16 states evenly spaced across its 100 states!
    buf = bytearray([0xFF]) * 0x100000
    # Make scratch non-0xFF so its two erases produce 2 new distinct states.
    buf[0x000F8000:0x000FA000] = bytearray([0x55]) * 0x2000
    initial = PersistentState.from_bytes(buf, name="nvm", base_address=0)

    writes = []
    # Phase 0: 3 writes in staging_trailer [0x000F7000..0x000F8000)
    for i in range(3):
        writes.append(
            {
                "write_index": len(writes) + 1,
                "offset": 0x000F7FF0 + i * 4,
                "value": 0x1000 + i,
                "width": 4,
            }
        )
    # Phase 1: 100 writes in exec_data [0x0000C000..0x00081000)
    for i in range(100):
        writes.append(
            {
                "write_index": len(writes) + 1,
                "offset": 0x0000C000 + i * 4,
                "value": 0x2000 + i,
                "width": 4,
            }
        )
    writes_before_scratch_erases = len(writes)
    # Phase 3: 4 writes in exec_trailer [0x00081000..0x00082000)
    for i in range(4):
        writes.append(
            {
                "write_index": len(writes) + 1,
                "offset": 0x00081FF0 + i * 4,
                "value": 0x3000 + i,
                "width": 4,
            }
        )
    erases = [
        {
            "erase_index": 1,
            "offset": 0x000F8000,
            "writes_at_this_point": writes_before_scratch_erases,
            "erase_size": 0x1000,
        },
        {
            "erase_index": 2,
            "offset": 0x000F9000,
            "writes_at_this_point": writes_before_scratch_erases,
            "erase_size": 0x1000,
        },
    ]
    ops = merge_operation_traces(writes, erases)
    slots = {
        "exec": (0x0000C000, 0x00082000),
        "staging": (0x00082000, 0x000F8000),
    }
    partitions = [("scratch", 0x000F8000, 0x000FA000)]

    # Use torn_word_mode="programmed" so every write and erase leaves a distinct state.
    capped = compute_first_cut_states(
        initial,
        ops,
        include_writes=True,
        include_erases=True,
        backend_kind="fast",
        torn_word_mode="programmed",
        erase_fill=0xFF,
        page_size=0x1000,
        flash_base=0,
        cap=25,
        slots=slots,
        partitions=partitions,
    )
    assert capped["distinct_states"] == 109
    assert capped["selected_states"] == 25
    assert capped["capped_states"] == 84

    phases = capped["phases"]
    assert [p["region"] for p in phases] == [
        "staging_trailer",
        "exec_data",
        "scratch",
        "exec_trailer",
    ]
    # Short phases are tested in full!
    assert phases[0]["distinct_states"] == 3
    assert phases[0]["selected_states"] == 3
    assert phases[0]["tested_in_full"] is True

    assert phases[2]["distinct_states"] == 2
    assert phases[2]["selected_states"] == 2
    assert phases[2]["tested_in_full"] is True

    assert phases[3]["distinct_states"] == 4
    assert phases[3]["selected_states"] == 4
    assert phases[3]["tested_in_full"] is True

    # Long phase gets the remaining 16 states, spanning its first and last cut.
    assert phases[1]["distinct_states"] == 100
    assert phases[1]["selected_states"] == 16
    assert phases[1]["capped_states"] == 84
    assert phases[1]["tested_in_full"] is False
    assert phases[1]["selected_representatives"][0] == "w:3"
    assert phases[1]["selected_representatives"][-1] == "w:102"

    # Selection is completely deterministic across repeated calls.
    capped_again = compute_first_cut_states(
        initial,
        ops,
        include_writes=True,
        include_erases=True,
        backend_kind="fast",
        torn_word_mode="programmed",
        erase_fill=0xFF,
        page_size=0x1000,
        flash_base=0,
        cap=25,
        slots=slots,
        partitions=partitions,
    )
    assert [
        (r["operation"], r["operation_index"])
        for r in capped["selected_representatives"]
    ] == [
        (r["operation"], r["operation_index"])
        for r in capped_again["selected_representatives"]
    ]


def test_point_counts_and_all_renderers_report_first_cut_states() -> None:
    initial = _make_base_state(size=0x2000, fill=0xFF, base_address=0)
    ops = merge_operation_traces(
        [
            {"write_index": 1, "offset": 0x0, "value": 0xFFFFFFFF, "width": 4},
            {"write_index": 2, "offset": 0x4, "value": 0x11111111, "width": 4},
            {"write_index": 3, "offset": 0x4, "value": 0x11111111, "width": 4},
            {"write_index": 4, "offset": 0x8, "value": 0x22222222, "width": 4},
        ],
        [
            {"erase_index": 1, "offset": 0x1000, "writes_at_this_point": 4, "erase_size": 0x1000},
        ],
    )
    # Make page 0x1000 non-erased so erase 1 leaves a distinct erase state.
    initial = initial.write("nvm", 0x1000, b"\x00\x00\x00\x00")
    analysis = compute_first_cut_states(
        initial,
        ops,
        include_writes=True,
        include_erases=True,
        backend_kind="fast",
        torn_word_mode="fixed",
        erase_fill=0xFF,
    )
    # Write states: w=0 ( stands for w=1 ), w=2 ( stands for w=3 ) -> 2 distinct write states, 2 duplicates.
    # Erase states: e=0 -> 1 distinct erase state, 0 duplicates.
    # Total: 5 candidate cuts, 3 distinct states, 2 duplicate cuts.
    assert analysis["candidate_cuts"] == 5
    assert analysis["distinct_states"] == 3
    assert analysis["duplicate_cuts"] == 2

    # Simulate evaluating w=0 and e=0, while w=2 is skipped -> 2 of 3 distinct states tested!
    results = [
        {"is_control": True, "boot_outcome": "success"},
        {
            "fault_at": 0,
            "fault_type": "w",
            "operation_kind": "program",
            "fault_injected": True,
            "boot_outcome": "success",
        },
        {
            "fault_at": 2,
            "fault_type": "w",
            "operation_kind": "program",
            "fault_injected": False,
            "boot_outcome": "skipped",
        },
        {
            "fault_at": 0,
            "fault_type": "e",
            "operation_kind": "erase",
            "fault_injected": True,
            "boot_outcome": "success",
        },
    ]
    counts = build_point_counts(
        results,
        planned_fault_types=["w", "w", "e"],
        expected_control_points=1,
        calibration={
            "program": {
                "calibrated": 4,
                "planned_range": 4,
                "representation": ["distinct_states"],
                "representative_groups": analysis["program"]["representative_groups"],
            },
            "erase": {
                "calibrated": 1,
                "planned_range": 1,
                "representation": ["distinct_states"],
                "representative_groups": analysis["erase"]["representative_groups"],
            },
            "first_cut_states": analysis,
        },
    )
    fcs = counts["first_cut_states"]
    assert fcs["available"] is True
    assert fcs["candidate_cuts"] == 5
    assert fcs["distinct_states"] == 3
    assert fcs["planned_states"] == 3
    assert fcs["tested_states"] == 2
    assert fcs["duplicate_cuts"] == 2
    assert fcs["capped_states"] == 0
    assert fcs["summary"] == "2 of 3 distinct first-cut states tested"
    assert fcs["program"]["tested_states"] == 1
    assert fcs["program"]["distinct_states"] == 2
    assert fcs["program"]["duplicate_cuts"] == 2
    assert fcs["erase"]["tested_states"] == 1
    assert fcs["erase"]["distinct_states"] == 1
    # Direct cut at w=0 also represents duplicate w=1 in calibration coverage.
    assert counts["calibration"]["program"]["cut_directly"] == 1
    assert counts["calibration"]["program"]["represented_without_cut"] == 1

    text = render_point_counts_text(counts)
    assert "2 of 3 distinct first-cut states tested" in text
    assert "1 of 2 distinct first-cut states tested" in text
    assert "1 of 1 distinct first-cut states tested" in text

    md = render_point_counts_markdown(counts)
    assert "### First-cut persistent states" in md
    assert "2 of 3 distinct first-cut states tested" in md

    payload = {
        "profile": "test_profile",
        "verdict": "PASS",
        "calibrated_writes": 4,
        "calibrated_erases": 1,
        "setup_writes": 0,
        "summary": {
            "runtime_sweep": {
                "total_fault_points": 3,
                "issue_points": 0,
                "bricks": 0,
                "point_counts": counts,
            }
        },
        "runtime_sweep_results": results,
    }
    html = render_point_counts_panel(payload)
    assert "first-cut persistent states" in html
    assert "2 of 3 distinct first-cut states tested" in html

    audit = ReportRun(payload, "test_profile", ROOT / "test.yaml")
    suite = ET.fromstring(junit_report([audit]))
    exported = suite.find(".//property[@name='point_counts']")
    assert json.loads(exported.attrib["value"])["first_cut_states"] == fcs
    assert sarif_report([audit], ROOT)["runs"][0]["properties"]["first_cut_states"] == fcs
    # The standalone exporters also accept audit records without a saved summary.
    raw = {"first_cut_states": analysis, "runtime_sweep_results": results}
    assert ReportRun(raw, "raw").counts["first_cut_states"]["summary"] == fcs["summary"]
    rebuilt = runtime_payload(results, "raw", raw)
    assert rebuilt["summary"]["runtime_sweep"]["point_counts"]["first_cut_states"]["summary"] == fcs["summary"]

    record = {
        "profile": "mcuboot_head_move_small_upgrade",
        "verdict": "PASS",
        "security_status": "CLEAN",
        "points": 3,
        "issue_points": 0,
        "bricks": 0,
        "timeouts": 0,
        "wall_time_s": 1.2,
        "mcuboot_commit": "abc1234",
        "zephyr_commit": "def5678",
        "point_counts": counts,
    }
    cell = format_profile_cell(record)
    assert "2 of 3 distinct first-cut states tested" in cell
    assert "duplicate cuts 2" in cell

    console = format_console_summary(record)
    assert "2 of 3 distinct first-cut states tested" in console

    step_md = format_step_summary(record)
    assert "2 of 3 distinct first-cut states tested" in step_md

    merged = merge_point_counts(counts)
    assert merged["first_cut_states"]["summary"] == "2 of 3 distinct first-cut states tested"

    # Also verify merge_runtime_sweep_payloads preserves first_cut_states.
    slice_a = {
        "engine": "renode-test",
        "profile": "test_profile",
        "profile_path": None,
        "schema_version": 1,
        "calibrated_writes": 4,
        "calibrated_erases": 1,
        "setup_writes": 0,
        "quick": False,
        "verdict": "PASS",
        "first_cut_states": analysis,
        "summary": {"runtime_sweep": {"point_counts": counts}},
        "runtime_sweep_results": results[:2],
    }
    slice_b = {
        "engine": "renode-test",
        "profile": "test_profile",
        "profile_path": None,
        "schema_version": 1,
        "calibrated_writes": 4,
        "calibrated_erases": 1,
        "setup_writes": 0,
        "quick": False,
        "verdict": "PASS",
        "first_cut_states": analysis,
        "summary": {"runtime_sweep": {"point_counts": counts}},
        "runtime_sweep_results": [results[0], results[3]],
    }
    merged_payload = merge_runtime_sweep_payloads([slice_a, slice_b])
    merged_fcs = merged_payload["summary"]["runtime_sweep"]["point_counts"][
        "first_cut_states"
    ]
    assert merged_payload["first_cut_states"] == analysis
    assert merged_fcs["summary"] == "2 of 3 distinct first-cut states tested"
    assert merged_fcs["duplicate_cuts"] == 2


def test_deferred_mram_tracking_base_and_program_trace_validation(tmp_path: Path) -> None:
    (tmp_path / "mram16.repl").write_text(
        "mramTracker: Miscellaneous.MappedMRAMTracker @ sysbus 0x40000000\n"
        "    FlashBaseAddress: 0x10100000\n"
        "    FlashSize: 0x2000\n"
        "    ProgramUnitSize: 16\n"
        "    EraseFill: 0x00\n",
        encoding="utf-8",
    )
    prof_path = tmp_path / "deferred_mram.yaml"
    prof_path.write_text(
        """
schema_version: 1
name: deferred_mram_distinct
platform: mram16.repl
flash_backend: mramTracker
bootloader: { elf: firmware.elf, entry: 0x10000000 }
memory:
  sram: { start: 0x20000000, end: 0x20002000 }
  write_granularity: 16
  page_size: 0x1000
  slots:
    exec: { base: 0x10100000, size: 0x1000 }
    staging: { base: 0x10101000, size: 0x1000 }
images: { staging: firmware.bin }
success_criteria: { vtor_in_slot: exec }
fault_sweep:
  evaluation_mode: execute
  sweep_strategy: distinct_states
  mram_torn_word: half
  tracking_start_address: 0x10000200
""",
        encoding="utf-8",
    )
    profile = load_profile(prof_path, strict=True)

    # Create a deferred tracking base snapshot where offset 0x100 already has pre-gate bytes.
    base_bytes = bytearray(0x2000)
    unit_pre = bytes.fromhex("314c4156544752540000000000000000")
    unit_post = bytes.fromhex("314c415654475254454e4f44474f5250")
    base_bytes[0x100:0x110] = unit_pre

    prog_csv = tmp_path / "cal_program_trace.csv"
    prog_csv.write_text(
        "write_index,program_address,offset,width,intended_hex,pre_program_hex,post_program_hex,faulted\n"
        f"1,0x10100100,0x100,16,{unit_pre.hex()},{unit_pre.hex()},{unit_pre.hex()},false\n"
        f"2,0x10100100,0x100,16,{unit_post.hex()},{unit_pre.hex()},{unit_post.hex()},false\n",
        encoding="utf-8",
    )
    tb_path = Path(str(prog_csv) + ".tracking_base.bin")
    write_snapshot(
        str(tb_path),
        {
            "nvm": bytes(base_bytes),
            "uncorrectable_words": bytes(len(base_bytes) // 16),
        },
        "test-tracking-base-v1",
    )
    plan = build_fault_plan(
        profile,
        CalibrationInputs(
            max_writes=2,
            program_trace_file=str(prog_csv),
            backend_name="mramTracker",
        ),
    )
    # Under mram_torn_word='half', both writes have the same lower 8 bytes in
    # intended_hex, so both cuts leave 1 distinct state (w=0 stands for w=1)!
    assert plan.fault_points == [0]
    assert plan.first_cut_states_summary is not None
    assert plan.first_cut_states_summary["distinct_states"] == 1
    assert plan.first_cut_states_summary["duplicate_cuts"] == 1

    # Corrupt pre_program_hex so it disagrees with the tracking base snapshot -> must refuse!
    bad_prog_csv = tmp_path / "bad_program_trace.csv"
    bad_prog_csv.write_text(
        "write_index,program_address,offset,width,intended_hex,pre_program_hex,post_program_hex,faulted\n"
        f"1,0x10100100,0x100,16,{unit_pre.hex()},{'ff' * 16},{unit_pre.hex()},false\n",
        encoding="utf-8",
    )
    bad_tb_path = Path(str(bad_prog_csv) + ".tracking_base.bin")
    bad_tb_path.write_bytes(tb_path.read_bytes())
    with pytest.raises(ProfileError, match="pre-program bytes disagree"):
        build_fault_plan(
            profile,
            CalibrationInputs(
                max_writes=1,
                program_trace_file=str(bad_prog_csv),
                backend_name="mramTracker",
            ),
        )


def test_load_time_and_plan_time_refusals(tmp_path: Path) -> None:
    (tmp_path / "mram.repl").write_text(
        "mram: Memory.MappedMRAMTracker @ sysbus 0x10100000\n"
        "    FlashBaseAddress: 0x10100000\n"
        "    FlashSize: 0x4000\n"
        "    ProgramUnitSize: 8\n",
        encoding="utf-8",
    )
    (tmp_path / "mapped_only.repl").write_text(
        "flash: Memory.MappedMemory @ sysbus 0x10000000\n    size: 0x4000\n",
        encoding="utf-8",
    )
    (tmp_path / "fast_flash.repl").write_text(
        "flash: Memory.MappedMemory @ sysbus 0x08000000\n    size: 0x20000\n"
        "faultFlash: Miscellaneous.STM32F4FastFlash @ sysbus 0x40023C00\n"
        "    Flash: flash\n"
        "    FlashBaseAddress: 0x08000000\n"
        "    FlashSize: 0x20000\n",
        encoding="utf-8",
    )

    def write_profile(name: str, body: str) -> Path:
        p = tmp_path / f"{name}.yaml"
        p.write_text(
            "schema_version: 1\n"
            f"name: {name}\n"
            "bootloader: { elf: firmware.elf, entry: 0x10000000 }\n"
            "memory:\n"
            "  sram: { start: 0x20000000, end: 0x20002000 }\n"
            "  slots:\n"
            "    exec: { base: 0x10100000, size: 0x2000 }\n"
            "    staging: { base: 0x10102000, size: 0x2000 }\n"
            "images: { staging: firmware.bin }\n"
            "success_criteria: { vtor_in_slot: exec }\n"
            + body,
            encoding="utf-8",
        )
        return p

    # 1. Unknown sweep_strategy
    p_unknown = write_profile(
        "unknown_strategy",
        "platform: mram.repl\nflash_backend: mram\nfault_sweep:\n  evaluation_mode: execute\n  sweep_strategy: magic_states\n",
    )
    with pytest.raises(ProfileError, match="fault_sweep.sweep_strategy"):
        load_profile(p_unknown)

    # 2. evaluation_mode != execute (state mode)
    p_state = write_profile(
        "state_mode",
        "platform: mram.repl\nflash_backend: mram\nfault_sweep:\n  evaluation_mode: state\n  sweep_strategy: distinct_states\n",
    )
    with pytest.raises(ProfileError, match="evaluation_mode 'execute'"):
        load_profile(p_state)

    # 3. durability_model: writeback
    p_wb = write_profile(
        "writeback_mode",
        "platform: mram.repl\nflash_backend: mram\nfault_sweep:\n  evaluation_mode: execute\n  durability_model: writeback\n  sweep_strategy: distinct_states\n",
    )
    with pytest.raises(ProfileError, match="durability_model"):
        load_profile(p_wb)

    # 4. Separate nvm_controller
    p_ctrl = write_profile(
        "sep_controller",
        "platform: mram.repl\nflash_backend: mram\nnvm_controller: gfc\nfault_sweep:\n  evaluation_mode: execute\n  sweep_strategy: distinct_states\n",
    )
    with pytest.raises(ProfileError, match="nvm_controller"):
        load_profile(p_ctrl)

    # 5. Separate otp_peripheral
    p_otp = write_profile(
        "sep_otp",
        "platform: mram.repl\nflash_backend: mram\notp_peripheral: otp\nfault_sweep:\n  evaluation_mode: execute\n  sweep_strategy: distinct_states\n",
    )
    with pytest.raises(ProfileError, match="otp_peripheral"):
        load_profile(p_otp)

    # 6. Controller-only flash_backend: nvm_ctrl
    p_nvm_ctrl = write_profile(
        "ctrl_only",
        "platform: mram.repl\nflash_backend: nvm_ctrl\nfault_sweep:\n  evaluation_mode: execute\n  sweep_strategy: distinct_states\n",
    )
    with pytest.raises(ProfileError, match="flash_backend"):
        load_profile(p_nvm_ctrl)

    # 7. Plain MappedMemory platform with no trace peripheral
    p_mapped = write_profile(
        "mapped_only",
        "platform: mapped_only.repl\nflash_backend: flash\nfault_sweep:\n  evaluation_mode: execute\n  sweep_strategy: distinct_states\n",
    )
    with pytest.raises(ProfileError, match="width-explicit trace-capable backend"):
        load_profile(p_mapped)

    # 8. Deferred tracking_start_address on non-MRAM backend
    p_deferred_flash = write_profile(
        "deferred_flash",
        "platform: fast_flash.repl\nflash_backend: faultFlash\nfault_sweep:\n  evaluation_mode: execute\n  sweep_strategy: distinct_states\n  tracking_start_address: 0x08001000\n",
    )
    with pytest.raises(ProfileError, match="tracking_start_address.*TrackingBaseSnapshot"):
        load_profile(p_deferred_flash)

    # 9. Non-halting / non-cut fault_types
    p_bit = write_profile(
        "non_halting_ft",
        "platform: fast_flash.repl\nflash_backend: faultFlash\nfault_sweep:\n  evaluation_mode: execute\n  sweep_strategy: distinct_states\n  fault_types: [power_loss, bit_corruption]\n",
    )
    with pytest.raises(ProfileError, match="fault_sweep.fault_types.*bit_corruption"):
        load_profile(p_bit)

    # 10. max_distinct_states without sweep_strategy: distinct_states
    p_cap_wrong = write_profile(
        "cap_wrong_strategy",
        "platform: fast_flash.repl\nflash_backend: faultFlash\nfault_sweep:\n  evaluation_mode: execute\n  sweep_strategy: exhaustive\n  max_distinct_states: 10\n",
    )
    with pytest.raises(ProfileError, match="max_distinct_states"):
        load_profile(p_cap_wrong, strict=True)

    # 11. Plan-time refusal when trace file is missing or lacks explicit width column
    p_valid = write_profile(
        "valid_distinct",
        "platform: fast_flash.repl\nflash_backend: faultFlash\nfault_sweep:\n  evaluation_mode: execute\n  sweep_strategy: distinct_states\n",
    )
    valid_profile = load_profile(p_valid, strict=True)
    with pytest.raises(ProfileError, match="width-explicit calibration write trace"):
        build_fault_plan(
            valid_profile,
            CalibrationInputs(max_writes=5, trace_file=None, backend_name="faultFlash"),
        )

    widthless_trace = tmp_path / "widthless_trace.csv"
    widthless_trace.write_text(
        "write_index,flash_offset,value\n1,0,123\n",
        encoding="utf-8",
    )
    with pytest.raises(ProfileError, match="width"):
        build_fault_plan(
            valid_profile,
            CalibrationInputs(
                max_writes=1,
                trace_file=str(widthless_trace),
                backend_name="faultFlash",
            ),
        )


def test_combination_with_state_search_and_phase2_fault(tmp_path: Path) -> None:
    (tmp_path / "firmware.bin").write_bytes(b"")
    (tmp_path / "fast_flash.repl").write_text(
        "flash: Memory.MappedMemory @ sysbus 0x08000000\n    size: 0x20000\n"
        "faultFlash: Miscellaneous.STM32F4FastFlash @ sysbus 0x40023C00\n"
        "    Flash: flash\n"
        "    FlashBaseAddress: 0x08000000\n"
        "    FlashSize: 0x20000\n",
        encoding="utf-8",
    )
    trace_path = tmp_path / "cal_trace.csv"
    # Write 1 writes 0xFFFFFFFF to erased flash -> Cut 0 and Cut 1 leave same state!
    # Write 2 writes 0x11111111 -> Cut 2 leaves new state.
    trace_path.write_text(
        "write_index,flash_offset,value,width\n"
        "1,0,0xFFFFFFFF,4\n"
        "2,4,0x11111111,4\n"
        "3,8,0x22222222,4\n"
        "4,12,0x33333333,4\n",
        encoding="utf-8",
    )

    # 1. state_search + sweep_strategy: distinct_states
    ss_yaml = tmp_path / "ss.yaml"
    ss_yaml.write_text(
        """
schema_version: 1
name: ss_distinct
platform: fast_flash.repl
flash_backend: faultFlash
bootloader: { elf: firmware.elf, entry: 0x10000000 }
memory:
  sram: { start: 0x20000000, end: 0x20002000 }
  slots:
    exec: { base: 0x08000000, size: 0x10000 }
    staging: { base: 0x08010000, size: 0x10000 }
images: { staging: firmware.bin }
success_criteria: { vtor_in_slot: exec }
fault_sweep:
  evaluation_mode: execute
  sweep_strategy: distinct_states
  max_distinct_states: 2
  phase2_fault:
    enabled: true
    fault_types: [power_loss]
    state_search:
      enabled: true
""",
        encoding="utf-8",
    )
    ss_profile = load_profile(ss_yaml, strict=True)
    assert ss_profile.fault_sweep.phase2_fault.state_search.first_cut_mode == "distinct_states"
    rt_dict = ss_profile.fault_sweep.phase2_fault.state_search.to_runtime_dict()
    assert rt_dict["first_cuts"]["distinct_states"] is True
    assert rt_dict["first_cuts"]["max_distinct_states"] == 2

    # 2. phase2_fault explicit pairs + sweep_strategy: distinct_states
    # Pair [0, 5] and Pair [1, 5] share the same second cut (5) and their first
    # cuts (0 and 1) leave the exact same first-cut state, so [1, 5] is
    # deduplicated into representative [0, 5], while [2, 5] is kept.
    pairs_yaml = tmp_path / "pairs.yaml"
    pairs_yaml.write_text(
        """
schema_version: 1
name: pairs_distinct
platform: fast_flash.repl
flash_backend: faultFlash
bootloader: { elf: firmware.elf, entry: 0x10000000 }
memory:
  sram: { start: 0x20000000, end: 0x20002000 }
  slots:
    exec: { base: 0x08000000, size: 0x10000 }
    staging: { base: 0x08010000, size: 0x10000 }
images: { staging: firmware.bin }
success_criteria: { vtor_in_slot: exec }
fault_sweep:
  evaluation_mode: execute
  sweep_strategy: distinct_states
  phase2_fault:
    enabled: true
    fault_types: [power_loss]
    pairs:
      - [0, 5]
      - [1, 5]
      - [2, 5]
""",
        encoding="utf-8",
    )
    pairs_profile = load_profile(pairs_yaml, strict=True)
    pairs_plan = build_fault_plan(
        pairs_profile,
        CalibrationInputs(
            max_writes=4,
            trace_file=str(trace_path),
            backend_name="faultFlash",
        ),
    )
    assert pairs_plan.fault_types_list == ["p2:0:5:w:w", "p2:2:5:w:w"]
    assert pairs_plan.first_cut_states_summary["candidate_cuts"] == 3
    assert "w:3" not in pairs_plan.first_cut_states_summary["cut_to_state"]

    runtime_tree = ast.parse(
        (SCRIPTS / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    )
    helper_node = next(
        node
        for node in runtime_tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_state_search_apply_distinct_first_cuts"
    )
    helper_ns: dict[str, object] = {}
    exec(
        compile(
            ast.Module(body=[helper_node], type_ignores=[]),
            "<state-search-distinct-first-cuts>",
            "exec",
        ),
        helper_ns,
    )
    selected = helper_ns["_state_search_apply_distinct_first_cuts"](
        (("write", 0), ("write", 1), ("write", 2)),
        pairs_plan.first_cut_states_summary,
    )
    # No cap is configured: state search must still replace duplicate cut 1
    # with the same representatives used by direct distinct-state planning.
    assert selected == (("write", 0), ("write", 2))


def test_existing_profiles_plan_identically_to_main() -> None:
    for rel in (
        "profiles/mcuboot_pr3011_move_broken.yaml",
        "profiles/mcuboot_pr3011_move_fixed.yaml",
        "profiles/mcuboot_pr3011_move_broken_state_search.yaml",
        "profiles/mcuboot_head_move_small_upgrade.yaml",
        "profiles/mcuboot_head_move_stm32f4_fast_upgrade.yaml",
        "profiles/mcuboot_head_move_nrf52_upgrade.yaml",
        "examples/phase2_mram_parity/profile_trace_replay_16_half.yaml",
    ):
        profile = load_profile(ROOT / rel)
        assert profile.fault_sweep.sweep_strategy in ("heuristic", "exhaustive")
        plan = build_fault_plan(
            profile,
            CalibrationInputs(max_writes=16, total_erases=2),
            repo_root=ROOT,
        )
        if profile.fault_sweep.phase2_fault.pairs:
            assert len(plan.fault_points) == len(profile.fault_sweep.phase2_fault.pairs)
        elif profile.fault_sweep.phase2_fault.state_search.enabled:
            assert plan.fault_types_list == ["rs"]
        elif "swap_progress" in profile.fault_sweep.fault_types:
            assert plan.fault_points == list(range(16))
        else:
            assert plan.fault_points == list(range(16))


def test_bootloader_elf_pt_load_segments_in_initial_state(tmp_path: Path) -> None:
    # Build a minimal little-endian 32-bit ELF with one PT_LOAD segment at 0x08000800..0x08001000
    # (the upper half of page 0 at 0x08000000..0x08001000).
    seg_bytes = b"\x12\x34\x56\x78" * 512
    e_ident = b"\x7fELF\x01\x01\x01" + (b"\x00" * 9)
    elf_header = e_ident + struct.pack(
        "<HHIIIIIHHHHHH",
        2,          # e_type = ET_EXEC
        40,         # e_machine = EM_ARM
        1,          # e_version
        0x08000000, # e_entry
        52,         # e_phoff
        0,          # e_shoff
        0,          # e_flags
        52,         # e_ehsize
        32,         # e_phentsize
        1,          # e_phnum
        40,         # e_shentsize
        0,          # e_shnum
        0,          # e_shstrndx
    )
    phdr = struct.pack(
        "<8I",
        1,              # PT_LOAD
        84,             # p_offset
        0x08000800,     # p_vaddr
        0x08000800,     # p_paddr
        len(seg_bytes), # p_filesz
        len(seg_bytes), # p_memsz
        5,              # p_flags
        4,              # p_align
    )
    (tmp_path / "bootloader.elf").write_bytes(elf_header + phdr + seg_bytes)
    (tmp_path / "firmware.bin").write_bytes(b"\xff" * 64)
    (tmp_path / "platform.repl").write_text(
        """
faultFlash: Memory.STM32F4FastFlash @ sysbus
    FlashBaseAddress: 0x08000000
    FlashSize: 0x20000
    PageSize: 4096
""",
        encoding="utf-8",
    )
    trace_path = tmp_path / "result_trace.csv"
    trace_path.write_text(
        "write_index,flash_offset,value,width\n1,0,0xAABBCCDD,4\n",
        encoding="utf-8",
    )
    erase_path = tmp_path / "result_erase_trace.csv"
    erase_path.write_text(
        "erase_index,flash_offset,writes_at_this_point,erase_size\n1,0,0,4096\n",
        encoding="utf-8",
    )
    prof_path = tmp_path / "profile.yaml"
    prof_path.write_text(
        """
schema_version: 1
name: elf_segment_distinct
platform: platform.repl
flash_backend: faultFlash
bootloader: { elf: bootloader.elf, entry: 0x08000000 }
memory:
  sram: { start: 0x20000000, end: 0x20010000 }
  page_size: 4096
  slots:
    exec: { base: 0x08004000, size: 0x8000 }
    staging: { base: 0x0800C000, size: 0x8000 }
images: { staging: firmware.bin }
success_criteria: { vtor_in_slot: exec }
fault_sweep:
  evaluation_mode: execute
  sweep_strategy: distinct_states
  fault_types: [power_loss, interrupted_erase]
""",
        encoding="utf-8",
    )
    prof = load_profile(prof_path, strict=True)
    summary = analyze_profile_first_cut_states(
        prof,
        trace_file=str(trace_path),
        erase_trace_file=str(erase_path),
        total_writes=1,
        total_erases=1,
        include_writes=True,
        include_erases=True,
    )
    # Half-sector interrupted erase of 0x08000000..0x08001000 retains the ELF PT_LOAD
    # bytes in the upper half (0x08000800..0x08001000), whereas completed erase before w=0
    # clears the upper half to 0xFF. They must be distinct states.
    assert summary["candidate_cuts"] == 2
    assert summary["distinct_states"] == 2
    assert summary["duplicate_cuts"] == 0


def test_first_cut_states_report_compact_when_sampled_and_full_on_request(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Item 180 AT1 & AT2: 10,000 distinct ops sampled with --max-cuts 24 stay compact (<1 MB) with exact counts; --full-first-cut-states writes all N once."""
    from unittest import mock
    import audit_bootloader
    from first_cut_states import format_first_cut_states_for_report
    from recovery_state import RegionState
    from renode_runner import CalibrationResult

    n_ops = 10_000
    base_addr = 0x10100000
    flash_size = 0x20000  # 128 KiB (> 10,000 * 8 = 80,000 bytes)
    initial = PersistentState(
        [RegionState.from_bytes("nvm", base_addr, b"\xff" * flash_size)]
    )
    ops = [
        {
            "kind": "write",
            "operation_index": idx,
            "write_index": idx + 1,
            "sequence": idx,
            "offset": idx * 8,
            "width": 8,
            "value": 0x1122334455667788 ^ idx,
            "intended_bytes": (0x1122334455667788 ^ idx).to_bytes(8, "little"),
        }
        for idx in range(n_ops)
    ]
    full_analysis = compute_first_cut_states(
        initial,
        ops,
        backend_kind="mram",
        torn_word_mode="programmed",
        cap=None,
    )
    assert full_analysis["candidate_cuts"] == n_ops
    assert full_analysis["distinct_states"] == n_ops
    assert full_analysis["duplicate_cuts"] == 0

    # Simulate --max-cuts 24 sampling 24 cuts across the 10,000 distinct ops.
    sampled_indices = [int(round(i * (n_ops - 1) / 23.0)) for i in range(24)]
    executed_cuts = [("write", idx) for idx in sampled_indices]

    # AT1: Compact report view when sampled.
    compact = format_first_cut_states_for_report(
        full_analysis,
        executed_cuts=executed_cuts,
        sampled=True,
        include_full_tables=False,
    )
    assert "selected_representatives" not in compact
    assert compact["candidate_cuts"] == n_ops
    assert compact["distinct_states"] == n_ops
    assert compact["duplicate_cuts"] == 0
    assert compact["program"]["candidate_cuts"] == n_ops
    assert compact["program"]["distinct_states"] == n_ops
    assert compact["program"]["duplicate_cuts"] == 0
    assert compact["erase"]["candidate_cuts"] == 0
    assert compact["erase"]["distinct_states"] == 0
    assert compact["sampled"] is True
    assert compact["tables_omitted"] is True
    assert compact["omitted_representatives"] == n_ops - 24
    assert compact["omitted_cut_entries"] == n_ops - 24
    assert len(compact["representatives"]) == 24
    assert len(compact["cut_to_state"]) == 24
    assert len(compact["cut_to_torn_word"]) == 24
    assert len(compact["cut_to_representative"]) == 24
    assert len(compact["program"]["representative_groups"]) == 24
    compact_json = json.dumps(compact)
    assert len(compact_json) < 1_000_000

    # Verify offline point_counts on the compacted report still reports exact 24 of 10,000 tested.
    sampled_rows = [
        {
            "fault_at": idx,
            "fault_requested": idx,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "success",
        }
        for idx in sampled_indices
    ]
    rebuilt_counts = build_point_counts(
        results=sampled_rows,
        first_cut_states=compact,
    )
    fcs_counts = rebuilt_counts["first_cut_states"]
    assert fcs_counts["candidate_cuts"] == n_ops
    assert fcs_counts["distinct_states"] == n_ops
    assert fcs_counts["tested_states"] == 24
    assert fcs_counts["program"]["distinct_states"] == n_ops
    assert fcs_counts["program"]["tested_states"] == 24
    assert fcs_counts["summary"] == f"24 of {n_ops} distinct first-cut states tested"

    # AT2: Full tables on request -> all N descriptors and maps present ONCE (no selected_representatives duplicate).
    full_report = format_first_cut_states_for_report(
        full_analysis,
        executed_cuts=executed_cuts,
        sampled=True,
        include_full_tables=True,
    )
    assert "selected_representatives" not in full_report
    assert full_report["tables_omitted"] is False
    assert len(full_report["representatives"]) == n_ops
    assert len(full_report["cut_to_state"]) == n_ops
    assert len(full_report["cut_to_torn_word"]) == n_ops
    assert len(full_report["cut_to_representative"]) == n_ops

    # End-to-end audit_bootloader.main() check with --max-cuts 24 (compact) vs --full-first-cut-states.
    import yaml

    base_prof = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    raw = yaml.safe_load(base_prof.read_text(encoding="utf-8"))
    raw["name"] = "fcs_compact_e2e"
    raw["platform"] = str(ROOT / raw["platform"])
    raw["bootloader"]["elf"] = str(ROOT / raw["bootloader"]["elf"])
    raw["images"]["exec"] = str(ROOT / raw["images"]["exec"])
    raw["fault_sweep"]["phase2_fault"] = {"enabled": False}
    raw["fault_sweep"]["sweep_strategy"] = "distinct_states"
    raw["fault_sweep"]["max_writes"] = n_ops
    prof_path = tmp_path / "profile.yaml"
    prof_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

    trace_csv = tmp_path / "write_trace.csv"
    trace_csv.write_text(
        "write_index,flash_offset,value,width,pc\n"
        + "".join(
            f"{idx},0x{idx * 8:08X},0x{(0x11223344 ^ idx):08X},8,0x10000100\n"
            for idx in range(n_ops)
        ),
        encoding="utf-8",
    )

    def _run_e2e(extra_cli: list[str], out_name: str) -> dict:
        out_path = tmp_path / out_name

        def fake_cal(**_kwargs):
            return CalibrationResult(
                total_writes=n_ops,
                total_erases=0,
                trace_file=str(trace_csv),
                erase_trace_file=None,
                trace_file_bin=None,
                erase_trace_file_bin=None,
                stop_reason="vtor_captured",
                elapsed_s=0.1,
                emulated_s=0.05,
            )

        def fake_sweep(**kwargs):
            fps = kwargs["fault_points"]
            fts = kwargs.get("fault_types_list") or ["w"] * len(fps)
            rows_out = [
                {
                    "fault_at": int(fp),
                    "fault_requested": int(fp),
                    "fault_type": ft,
                    "fault_injected": True,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "vtor": "0x10100000",
                    "is_control": False,
                    "signals": {"marker_ok": True, "marker_actual": "0x50325041"},
                }
                for fp, ft in zip(fps, fts)
            ]
            rows_out.append({
                "fault_at": 1_000_000,
                "fault_requested": 1_000_000,
                "fault_type": "control",
                "fault_injected": False,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "vtor": "0x10100000",
                "is_control": True,
                "signals": {"marker_ok": True, "marker_actual": "0x50325041"},
            })
            return rows_out

        with (
            mock.patch.object(audit_bootloader, "ensure_tool", return_value="fake-renode-test"),
            mock.patch.object(audit_bootloader, "run_calibration", side_effect=fake_cal),
            mock.patch.object(audit_bootloader, "run_runtime_sweep", side_effect=fake_sweep),
            mock.patch("first_cut_states.analyze_profile_first_cut_states", return_value=full_analysis),
        ):
            monkeypatch.setattr(
                sys,
                "argv",
                [
                    "audit_bootloader.py",
                    "--profile", str(prof_path),
                    "--output", str(out_path),
                    "--max-cuts", "24",
                    "--no-assert-verdict",
                    *extra_cli,
                ],
            )
            rc = audit_bootloader.main()
        assert rc == 0
        return json.loads(out_path.read_text(encoding="utf-8"))

    rep_compact = _run_e2e([], "compact_report.json")
    fcs_compact = rep_compact["first_cut_states"]
    assert "selected_representatives" not in fcs_compact
    assert fcs_compact["candidate_cuts"] == n_ops
    assert fcs_compact["distinct_states"] == n_ops
    assert fcs_compact["duplicate_cuts"] == 0
    assert fcs_compact["tables_omitted"] is True
    assert len(fcs_compact["representatives"]) == 24
    assert len(fcs_compact["cut_to_state"]) == 24
    assert len(json.dumps(fcs_compact)) < 1_000_000
    assert rep_compact["summary"]["runtime_sweep"]["point_counts"]["first_cut_states"]["distinct_states"] == n_ops
    assert rep_compact["summary"]["runtime_sweep"]["point_counts"]["first_cut_states"]["tested_states"] == 24

    rep_full = _run_e2e(["--full-first-cut-states"], "full_report.json")
    fcs_full = rep_full["first_cut_states"]
    assert "selected_representatives" not in fcs_full
    assert fcs_full["tables_omitted"] is False
    assert len(fcs_full["representatives"]) == n_ops
    assert len(fcs_full["cut_to_state"]) == n_ops
    assert len(fcs_full["cut_to_torn_word"]) == n_ops
    assert len(fcs_full["cut_to_representative"]) == n_ops


def test_sampled_multi_mode_first_cut_states_matches_execution_modes(
    tmp_path: Path, monkeypatch
) -> None:
    """Item 184 AT1 & AT2: sampled --max-cuts multi-mode first_cut_states and row annotations agree with execution modes."""
    import base64
    import json
    from unittest import mock
    import yaml

    import audit_bootloader
    from fault_plan import CalibrationInputs, build_fault_plan
    from profile_loader import load_profile
    from renode_runner import CalibrationResult

    base_prof = ROOT / "examples/phase2_mram_parity/profile_trace_replay_16_half.yaml"
    raw = yaml.safe_load(base_prof.read_text(encoding="utf-8"))
    raw["name"] = "sampled_multi_mode_parity"
    raw["platform"] = str(ROOT / raw["platform"])
    raw["bootloader"]["elf"] = str(ROOT / raw["bootloader"]["elf"])
    raw["images"]["exec"] = str(ROOT / raw["images"]["exec"])
    raw["fault_sweep"]["sweep_strategy"] = "exhaustive"
    raw["fault_sweep"]["fault_types"] = ["power_loss", "interrupted_erase"]
    raw["fault_sweep"]["include_erase_fault_points"] = True
    raw["fault_sweep"]["mram_torn_word"] = [
        "untouched",
        "programmed",
        "uncorrectable",
        "corrupted",
    ]
    raw["fault_sweep"]["max_writes"] = "auto"
    raw["fault_sweep"]["max_writes_cap"] = 10
    # Pre-populate 0x400..0x49F with non-0xFF words so each erase mutates state distinctly from w:0..w:9.
    raw["pre_boot_state"] = list(raw.get("pre_boot_state") or []) + [
        {"address": 0x10100400 + i * 16, "u32": 0xA0A0A0A0 + i}
        for i in range(10)
    ]
    prof_path = tmp_path / "profile.yaml"
    prof_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    profile = load_profile(prof_path, repo_root=ROOT)

    # Build 10 program operations (distinct 16-byte words at distinct offsets)
    # and 10 erase operations (distinct 16-byte words at distinct offsets).
    bus_base = 0x10100000
    prog_csv = tmp_path / "cal_program_trace.csv"
    prog_lines = [
        "write_index,program_address,offset,width,intended_hex,pre_program_hex,post_program_hex,faulted,pc"
    ]
    for i in range(10):
        off = 0x200 + i * 16
        intended = bytes([(0x10 + i) & 0xFF] * 16).hex()
        pre = ("00" * 16)
        prog_lines.append(
            f"{i + 1},0x{bus_base + off:08X},{off},16,{intended},{pre},{intended},false,0x10000100"
        )
    prog_csv.write_text("\n".join(prog_lines) + "\n", encoding="utf-8")

    erase_csv = tmp_path / "cal_erase_trace.csv"
    erase_lines = ["erase_index,flash_offset,writes_at_this_point,erase_size,pc"]
    for i in range(10):
        # Erase the distinct pre-populated non-0xFF words at 0x400 + i*16.
        off = 0x400 + i * 16
        erase_lines.append(f"{i + 1},0x{off:X},10,16,0x10000200")
    erase_csv.write_text("\n".join(erase_lines) + "\n", encoding="utf-8")

    cal = CalibrationResult(
        total_writes=10,
        total_erases=10,
        trace_file=None,
        program_trace_file=str(prog_csv),
        erase_trace_file=str(erase_csv),
        trace_file_bin=None,
        erase_trace_file_bin=None,
        stop_reason="vtor_captured",
        elapsed_s=0.1,
        emulated_s=0.05,
    )

    cal_inputs = CalibrationInputs(
        max_writes=10,
        total_erases=10,
        trace_file=None,
        program_trace_file=str(prog_csv),
        erase_trace_file=str(erase_csv),
        backend_name="mramTracker",
    )

    # AT1: build_fault_plan() with --max-cuts 10 keeps first_cut_states_summary aligned with plan.torn_word_modes.
    plan = build_fault_plan(
        profile=profile,
        calibration=cal_inputs,
        max_cuts=10,
        repo_root=ROOT,
    )
    assert len(plan.fault_points) == 10
    assert plan.fault_types_list is not None
    assert plan.torn_word_modes is not None
    assert len(plan.torn_word_modes) == 10
    fcs = plan.first_cut_states_summary
    assert isinstance(fcs, dict)

    rep_by_label = {}
    for rep in fcs["representatives"]:
        op_prefix = "e" if rep["operation"] == "erase" else "w"
        rep_by_label[f"{op_prefix}:{int(rep['operation_index'])}"] = rep

    for point, fault_type, exec_mode in zip(
        plan.fault_points, plan.fault_types_list, plan.torn_word_modes
    ):
        op_prefix = "e" if str(fault_type).startswith(("e", "a")) else "w"
        key = f"{op_prefix}:{int(point)}"
        assert fcs["cut_to_torn_word"][key] == exec_mode, (
            f"cut_to_torn_word[{key}]={fcs['cut_to_torn_word'][key]!r} != exec_mode={exec_mode!r}"
        )
        rep_label = fcs["cut_to_representative"][key]
        rep = rep_by_label[rep_label]
        assert rep["torn_word"] == exec_mode, (
            f"rep[{rep_label}]['torn_word']={rep['torn_word']!r} != exec_mode={exec_mode!r}"
        )
        expected_uncorr = 1 if exec_mode == "uncorrectable" else 0
        assert rep["uncorrectable_words"] == expected_uncorr, (
            f"rep[{rep_label}]['uncorrectable_words']={rep['uncorrectable_words']} != {expected_uncorr}"
        )

    # AT2: End-to-end report assembly annotates every non-control row's first_cut_state.torn_word
    # with the exact executed torn-word mode passed via TORN_WORD_POINT_MODES_B64.
    out_path = tmp_path / "report.json"

    def fake_sweep(**kwargs):
        fps = kwargs["fault_points"]
        fts = kwargs.get("fault_types_list") or ["w"] * len(fps)
        rvars = kwargs.get("robot_vars") or []
        modes_by_op = {}
        for var in rvars:
            if isinstance(var, str) and var.startswith("TORN_WORD_POINT_MODES_B64:"):
                raw_b64 = var.split(":", 1)[1]
                decoded = json.loads(base64.b64decode(raw_b64).decode("utf-8"))
                for key_str, mode_val in decoded.items():
                    kind_s, idx_s = str(key_str).split(":", 1)
                    modes_by_op[(kind_s, int(idx_s))] = str(mode_val)
        rows_out = []
        for fp, ft in zip(fps, fts):
            op_kind = "erase" if str(ft).startswith(("e", "a")) else "program"
            exec_mode = modes_by_op[(op_kind, int(fp))]
            rows_out.append({
                "fault_at": int(fp),
                "fault_requested": int(fp),
                "fault_type": ft,
                "operation_kind": op_kind,
                "fault_injected": True,
                "mram_torn_word": exec_mode,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "vtor": "0x10100000",
                "is_control": False,
                "signals": {
                    "marker_ok": True,
                    "marker_actual": "0x50325041",
                    "mram_torn_word_mode": exec_mode,
                },
            })
        rows_out.append({
            "fault_at": 1_000_000,
            "fault_requested": 1_000_000,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "vtor": "0x10100000",
            "is_control": True,
            "signals": {"marker_ok": True, "marker_actual": "0x50325041"},
        })
        return rows_out

    with (
        mock.patch.object(audit_bootloader, "ensure_tool", return_value="fake-renode-test"),
        mock.patch.object(audit_bootloader, "run_calibration", return_value=cal),
        mock.patch.object(audit_bootloader, "run_runtime_sweep", side_effect=fake_sweep),
    ):
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "audit_bootloader.py",
                "--profile", str(prof_path),
                "--output", str(out_path),
                "--max-cuts", "10",
                "--no-assert-verdict",
            ],
        )
        rc = audit_bootloader.main()
    assert rc == 0
    report = json.loads(out_path.read_text(encoding="utf-8"))
    non_control = [r for r in report["runtime_sweep_results"] if not r.get("is_control")]
    assert len(non_control) == 10
    for row in non_control:
        assert row.get("first_cut_state") is not None
        assert row["first_cut_state"]["torn_word"] == row["mram_torn_word"]
    report_fcs = report["first_cut_states"]
    for row in non_control:
        op_prefix = "e" if row["operation_kind"] == "erase" else "w"
        key = f"{op_prefix}:{int(row['fault_at'])}"
        assert report_fcs["cut_to_torn_word"][key] == row["mram_torn_word"]


def test_executed_cuts_only_excludes_synthetic_oom_rows_and_filters_nested_duplicates(
    tmp_path: Path, monkeypatch
) -> None:
    """Item 185 AT1 & AT2: OOM synthetic rows are excluded from executed_cuts_only and nested duplicate lists are filtered."""
    import copy
    import json
    from unittest import mock
    import yaml

    import audit_bootloader
    from first_cut_states import (
        compute_first_cut_states,
        format_first_cut_states_for_report,
    )
    from recovery_state import PersistentState, RegionState
    from renode_runner import CalibrationResult, _synthetic_failed_batch_results

    # AT2: Two candidate cuts (w:0 and w:1) producing the same state identity;
    # executed_cuts={("write", 0)} filters represented_cuts to only w:0, empties duplicate_cuts,
    # keeps aggregate counts intact, and does not mutate the input dictionary.
    initial = PersistentState((RegionState.from_bytes("nvm", 0x10100000, bytearray(b"\xFF" * 64)),))
    dup_ops = [
        {"kind": "write", "write_index": 1, "operation_index": 0, "sequence": 0, "offset": 0, "width": 4, "value": 0xFFFFFFFF},
        {"kind": "write", "write_index": 2, "operation_index": 1, "sequence": 1, "offset": 4, "width": 4, "value": 0xFFFFFFFF},
    ]
    raw_analysis = compute_first_cut_states(
        initial,
        dup_ops,
        include_writes=True,
        include_erases=False,
        backend_kind="mram",
        torn_word_mode="untouched",
        flash_base=0x10100000,
    )
    assert raw_analysis["candidate_cuts"] == 2
    assert raw_analysis["distinct_states"] == 1
    assert raw_analysis["duplicate_cuts"] == 1
    assert len(raw_analysis["representatives"][0]["represented_cuts"]) == 2
    assert len(raw_analysis["representatives"][0]["duplicate_cuts"]) == 1

    snapshot_before = copy.deepcopy(raw_analysis)
    formatted = format_first_cut_states_for_report(
        raw_analysis,
        executed_cuts={("write", 0)},
        sampled=True,
    )
    assert raw_analysis == snapshot_before
    assert formatted["detail_scope"] == "executed_cuts_only"
    assert formatted["candidate_cuts"] == 2
    assert formatted["distinct_states"] == 1
    assert formatted["duplicate_cuts"] == 1
    assert len(formatted["representatives"]) == 1
    rep0 = formatted["representatives"][0]
    assert rep0["duplicate_count"] == 1
    assert [int(c["operation_index"]) for c in rep0["represented_cuts"]] == [0]
    assert rep0["duplicate_cuts"] == []
    assert list(formatted["cut_to_state"].keys()) == ["w:0"]

    # AT1: 6-cut plan where cuts 0-1 complete with fault_injected=True and cuts 2-5 are
    # synthetic worker_oom_kill rows (fault_injected=False).
    base_prof = ROOT / "examples/phase2_mram_parity/profile_trace_replay_16_half.yaml"
    raw = yaml.safe_load(base_prof.read_text(encoding="utf-8"))
    raw["name"] = "oom_executed_cuts_only"
    raw["platform"] = str(ROOT / raw["platform"])
    raw["bootloader"]["elf"] = str(ROOT / raw["bootloader"]["elf"])
    raw["images"]["exec"] = str(ROOT / raw["images"]["exec"])
    raw["fault_sweep"]["sweep_strategy"] = "exhaustive"
    raw["fault_sweep"]["fault_types"] = ["power_loss"]
    raw["fault_sweep"]["mram_torn_word"] = "half"
    raw["fault_sweep"]["max_writes"] = "auto"
    raw["fault_sweep"]["max_writes_cap"] = 6
    prof_path = tmp_path / "profile_oom.yaml"
    prof_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

    bus_base = 0x10100000
    prog_csv = tmp_path / "oom_program_trace.csv"
    prog_lines = [
        "write_index,program_address,offset,width,intended_hex,pre_program_hex,post_program_hex,faulted,pc"
    ]
    for i in range(6):
        off = 0x200 + i * 16
        intended = bytes([(0x20 + i) & 0xFF] * 16).hex()
        pre = "00" * 16
        prog_lines.append(
            f"{i + 1},0x{bus_base + off:08X},{off},16,{intended},{pre},{intended},false,0x10000100"
        )
    prog_csv.write_text("\n".join(prog_lines) + "\n", encoding="utf-8")

    cal = CalibrationResult(
        total_writes=6,
        total_erases=0,
        trace_file=None,
        program_trace_file=str(prog_csv),
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        stop_reason="vtor_captured",
        elapsed_s=0.1,
        emulated_s=0.05,
    )

    def fake_oom_sweep(**kwargs):
        fps = list(kwargs["fault_points"])
        fts = list(kwargs.get("fault_types_list") or ["w"] * len(fps))
        assert fps == [0, 1, 2, 3, 4, 5]
        rows_out = [
            {
                "fault_at": int(fp),
                "fault_requested": int(fp),
                "fault_type": ft,
                "operation_kind": "program",
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "vtor": "0x10100000",
                "is_control": False,
                "signals": {"marker_ok": True, "marker_actual": "0x50325041"},
            }
            for fp, ft in zip(fps[:2], fts[:2])
        ]
        rows_out.extend(
            _synthetic_failed_batch_results(
                fault_points=fps[2:],
                fault_types_list=fts[2:],
                error="worker killed by OOM",
                timeout=False,
                error_kind="worker_oom_kill",
                oom_kill_workers=2,
            )
        )
        rows_out.append({
            "fault_at": 1_000_000,
            "fault_requested": 1_000_000,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "vtor": "0x10100000",
            "is_control": True,
            "signals": {"marker_ok": True, "marker_actual": "0x50325041"},
        })
        return rows_out

    out_path = tmp_path / "oom_report.json"
    with (
        mock.patch.object(audit_bootloader, "ensure_tool", return_value="fake-renode-test"),
        mock.patch.object(audit_bootloader, "run_calibration", return_value=cal),
        mock.patch.object(audit_bootloader, "run_runtime_sweep", side_effect=fake_oom_sweep),
    ):
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "audit_bootloader.py",
                "--profile", str(prof_path),
                "--output", str(out_path),
                "--no-assert-verdict",
            ],
        )
        audit_bootloader.main()

    report = json.loads(out_path.read_text(encoding="utf-8"))
    fcs = report["first_cut_states"]
    assert fcs["detail_scope"] == "executed_cuts_only"
    assert fcs["tables_omitted"] is True
    assert fcs["candidate_cuts"] == 6
    assert fcs["distinct_states"] == 6
    assert sorted(fcs["cut_to_state"].keys()) == ["w:0", "w:1"]
    assert sorted(fcs["cut_to_torn_word"].keys()) == ["w:0", "w:1"]
    assert sorted(fcs["cut_to_representative"].keys()) == ["w:0", "w:1"]
    assert [int(r["operation_index"]) for r in fcs["representatives"]] == [0, 1]
    assert fcs["omitted_representatives"] == 4
    assert fcs["omitted_cut_entries"] == 4


