#!/usr/bin/env python3
"""Tests for calibration coverage classification and verdict gating."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))


from audit_report import compute_verdict  # noqa: E402
from self_test import check_verdict  # noqa: E402
from trace_utils import (  # noqa: E402
    annotate_clean_trace,
    build_clean_operation_trace,
    load_exact_program_trace,
    load_clean_erase_trace,
    load_clean_write_trace,
    summarize_calibration_coverage,
)
from fault_inject import MetadataFaultRegion  # noqa: E402
import renode_runner  # noqa: E402


def _slot(name_base: int, size: int = 0x1000) -> SimpleNamespace:
    return SimpleNamespace(base=name_base, size=size)


def _write_trace(path: Path, rows: list[str]) -> None:
    path.write_text(
        "write_index,flash_offset,value\n" + "\n".join(rows) + ("\n" if rows else ""),
        encoding="utf-8",
    )


def _program_trace(path: Path, rows: list[str]) -> None:
    path.write_text(
        "write_index,program_address,offset,width,intended_hex,"
        "pre_program_hex,post_program_hex,faulted\n"
        + "\n".join(rows)
        + ("\n" if rows else ""),
        encoding="utf-8",
    )


def _program_row(
    index: int,
    address: int,
    offset: int,
    width: int = 16,
    byte: int = 0x11,
) -> str:
    data = "{:02x}".format(byte) * width
    pre = "ff" * width
    return "{},{:#x},{},{},{},{},{},false".format(
        index, address, offset, width, data, pre, data
    )


def _base_summary() -> dict:
    return {
        "bricks": 0,
        "issue_points": 0,
        "semantic_issue_points": 0,
        "invariant_issue_points": 0,
        "metadata_delta_issue_points": 0,
        "timeout_points": 0,
        "resilient_rollbacks": 0,
        "control": {
            "boot_outcome": "success",
            "effective_outcome": "success",
            "final_boot_outcome": "success",
            "issue_count": 0,
        },
    }



def test_store_trace_rows_are_excluded_from_program_coverage(tmp_path):
    import io
    from writeback_reconstruction import PersistentStore, export_write_trace
    stream = io.StringIO()
    export_write_trace(stream, [PersistentStore(0, 4, 0x10000013, 4),
                               (1, 4, 0x10000015, 4, 0x20000012)])
    path = tmp_path / "trace.csv"
    path.write_text(stream.getvalue())
    from trace_utils import annotate_clean_trace, load_normalized_write_spans
    coverage = summarize_calibration_coverage(trace_file=str(path), erase_trace_file=None,
        flash_base=0x10000000, slots={'exec': _slot(0x10000000)}, page_size=16)
    from debug_point import _checkpoint_clean_trace
    from recovery_state import normalize_trace
    from result_checks import check_write_order_constraints
    from profile_loader import WriteOrderConstraint
    entries = load_clean_write_trace(str(path))
    operations = normalize_trace(build_clean_operation_trace(entries, [], 0x10000000))
    debug_ops = _checkpoint_clean_trace(operations, 0x10000000, None)
    assert [op['kind'] for op in debug_ops] == ['store', 'write']
    constraints = [WriteOrderConstraint(first_start=8, first_size=4, then_start=4, then_size=4)]
    assert check_write_order_constraints(entries, constraints) == check_write_order_constraints(entries[1:], constraints)
    assert coverage['writes'] == 1 and coverage['slot_data_writes'] + coverage['slot_trailer_writes'] == 1
    assert len(load_normalized_write_spans(str(path), 0x10000000, 4)) == 1
    rows = [{'fault_at': 0, 'fault_type': 'w', 'fault_injected': True}]
    annotate_clean_trace(rows, str(path), None, 0x10000000)
    assert rows[0]['fault_window']['at']['address'] == '0x10000004'
    assert rows[0]['fault_window']['at']['kind'] == 'write'
    assert rows[0]['fault_window']['at']['write_index'] == 1
    assert rows[0]['fault_window']['before']['kind'] == 'store'


def per_address_profile(tmp_path, platform="platforms/stm32f4.repl", base=0x08008000, size=0x18000):
    import yaml
    from profile_loader import load_profile
    data = yaml.safe_load((ROOT / "profiles/mcuboot_pr2206_scratch_geom_fixed.yaml").read_text())
    data["platform"] = platform
    data["memory"].pop("page_size", None)
    data["memory"].pop("erase_regions", None)
    data["memory"].pop("postmortem_partitions", None)
    data["memory"]["slots"] = {"exec": {"base": base, "size": size},
                               "staging": {"base": base + 0x100000, "size": size}}
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(data))
    return load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("platform,base,size,trailer", [
    ("platforms/stm32f4.repl", 0x08008000, 0x18000, 0x08010000),
    ("platforms/stm32f4.repl", 0x08020000, 0x20000, 0x08020000),
    ("platforms/cortex_m4_flash_fast.repl", 0x08008000, 0x18000, 0x0801f000),
])
def test_per_address_coverage_separates_last_sector_or_counts_indivisible_slot(
    tmp_path, platform, base, size, trailer
):
    profile = per_address_profile(tmp_path, platform, base, size)
    regions, fallback = profile._slot_erase_geometry(ROOT)
    path = tmp_path / "trace.csv"
    _write_trace(path, [f"1,{base - 0x08000000},1", f"2,{base + size - 4 - 0x08000000},1"])
    coverage = summarize_calibration_coverage(str(path), None, 0x08000000,
        profile.memory.slots, profile.memory.page_size, erase_regions=regions)
    assert coverage["status"] == "slot_activity"
    assert coverage["slot_data_writes"] == (2 if trailer == base else 1)
    assert coverage["slot_trailer_writes"] == (0 if trailer == base else 1)




def test_per_address_state_cursor_uses_region_for_missing_erase_size(tmp_path):
    from sweep import _MCUbootTraceCursor
    profile = per_address_profile(tmp_path)
    regions, page = profile._slot_erase_geometry(ROOT)
    cursor = _MCUbootTraceCursor(b"\x00" * 0x40000, flash_base=0x08000000,
        write_entries=[], erase_entries=[], page_size=page, erase_regions=regions)
    cursor._apply_erase({"flash_offset": 0x8000, "erase_size": 0})
    assert bytes(cursor.flash[0x8000:0xc000]) == b"\xff" * 0x4000
    assert cursor.flash[0xc000] == 0


def test_summarize_calibration_coverage_detects_slot_activity() -> None:
    with tempfile.TemporaryDirectory() as td:
        trace_file = Path(td) / "trace.csv"
        _write_trace(trace_file, ["1,8448,305419896"])
        coverage = summarize_calibration_coverage(
            trace_file=str(trace_file),
            erase_trace_file=None,
            flash_base=0,
            slots={"exec": _slot(0x1000), "staging": _slot(0x2000)},
            page_size=0x100,
        )
    assert coverage["status"] == "slot_activity"
    assert coverage["slot_data_writes"] == 1
    assert coverage["slot_trailer_writes"] == 0


def test_exact_program_trace_provides_slot_coverage_without_legacy_trace(
    tmp_path: Path,
) -> None:
    program_trace = tmp_path / "programs.csv"
    _program_trace(program_trace, [_program_row(1, 0x1800, 0x800)])

    coverage = summarize_calibration_coverage(
        trace_file=None,
        erase_trace_file=None,
        flash_base=0x1000,
        slots={"exec": _slot(0x1000)},
        page_size=0x100,
        program_trace_file=str(program_trace),
    )

    assert coverage["status"] == "slot_activity"
    assert coverage["write_trace_source"] == "exact_mram_program_trace"
    assert coverage["writes"] == 1
    assert coverage["exact_programs"] == 1


def test_run_calibration_preserves_exact_program_trace_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    program_trace = tmp_path / "programs.csv"
    _program_trace(program_trace, [_program_row(1, 0x1000, 0, width=4)])
    monkeypatch.setattr(
        renode_runner,
        "run_single_point",
        lambda **_kwargs: {
            "total_writes": 1,
            "total_erases": 0,
            "writeback_capacity": 2,
            "calibration_stop_reason": "vtor_captured",
            "program_trace_file": str(program_trace),
            "barrier_audit": {
                "total_phases": 1,
                "phases": [
                    {
                        "domain": "exec",
                        "start_write": 1,
                        "end_write": 1,
                        "write_count": 1,
                        "barrier_at_end": True,
                    }
                ],
                "total_barrier_events": 0,
                "missing_barriers": 0,
                "verdict": "ok",
            },
        },
    )
    profile = SimpleNamespace(
        expect=SimpleNamespace(control_outcome="success"),
        fault_sweep=SimpleNamespace(max_writes_cap=10),
    )

    calibration = renode_runner.run_calibration(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="suite.robot",
        profile=profile,
        robot_vars=[],
        work_dir=tmp_path,
        renode_remote_server_dir="",
    )

    assert calibration.program_trace_file == str(program_trace)
    assert calibration.writeback_capacity == 2
    assert calibration.barrier_audit is not None
    assert calibration.barrier_audit["verdict"] == "ok"


@pytest.mark.parametrize(
    ("address", "offset", "expected_status", "expected_count"),
    [
        (0x1F10, 0xF10, "metadata_only", "slot_trailer_writes"),
        (0x3000, 0x2000, "named_metadata_only", "metadata_region_writes"),
        (0x4000, 0x3000, "outside_slots_only", "outside_slot_writes"),
    ],
)
def test_exact_program_trace_classifies_non_data_regions(
    tmp_path: Path,
    address: int,
    offset: int,
    expected_status: str,
    expected_count: str,
) -> None:
    program_trace = tmp_path / "programs.csv"
    _program_trace(program_trace, [_program_row(1, address, offset)])

    coverage = summarize_calibration_coverage(
        trace_file=None,
        erase_trace_file=None,
        flash_base=0x1000,
        slots={"exec": _slot(0x1000)},
        page_size=0x100,
        metadata_regions=[
            MetadataFaultRegion(name="state", start=0x3000, end=0x3100)
        ],
        program_trace_file=str(program_trace),
    )

    assert coverage["status"] == expected_status
    assert coverage[expected_count] == 1


def test_empty_exact_program_trace_is_available_but_has_no_activity(
    tmp_path: Path,
) -> None:
    program_trace = tmp_path / "programs.csv"
    _program_trace(program_trace, [])

    coverage = summarize_calibration_coverage(
        trace_file=None,
        erase_trace_file=None,
        flash_base=0x1000,
        slots={"exec": _slot(0x1000)},
        page_size=0x100,
        program_trace_file=str(program_trace),
    )

    assert coverage["status"] == "no_nvm_activity"
    assert coverage["write_trace_source"] == "exact_mram_program_trace"
    assert coverage["writes"] == 0


def test_exact_program_width_classifies_both_sides_of_region_boundary(
    tmp_path: Path,
) -> None:
    program_trace = tmp_path / "programs.csv"
    _program_trace(
        program_trace,
        [_program_row(1, 0x1EF8, 0xEF8, width=16)],
    )

    coverage = summarize_calibration_coverage(
        trace_file=None,
        erase_trace_file=None,
        flash_base=0x1000,
        slots={"exec": _slot(0x1000)},
        page_size=0x100,
        program_trace_file=str(program_trace),
    )

    assert coverage["slot_data_writes"] == 1
    assert coverage["slot_trailer_writes"] == 1
    assert coverage["cross_region_programs"] == 1


def test_width_aware_write_classifies_every_touched_region(tmp_path: Path) -> None:
    trace_file = tmp_path / "writes.csv"
    trace_file.write_text(
        "write_index,flash_offset,value,width\n"
        "1,0xffc,0x1122334455667788,8\n",
        encoding="utf-8",
    )

    coverage = summarize_calibration_coverage(
        trace_file=str(trace_file),
        erase_trace_file=None,
        flash_base=0,
        slots={"exec": _slot(0x1000)},
        page_size=0x100,
    )

    assert coverage["status"] == "slot_activity"
    assert coverage["slot_data_writes"] == 1
    assert coverage["outside_slot_writes"] == 1
    assert coverage["cross_region_writes"] == 1


def test_erase_size_classifies_every_touched_region(tmp_path: Path) -> None:
    erase_trace = tmp_path / "erases.csv"
    erase_trace.write_text(
        "erase_index,flash_offset,writes_at_this_point,erase_size\n"
        "1,0,0,0x1100\n",
        encoding="utf-8",
    )

    coverage = summarize_calibration_coverage(
        trace_file=None,
        erase_trace_file=str(erase_trace),
        flash_base=0,
        slots={"exec": _slot(0x1000)},
        page_size=0x100,
    )

    assert coverage["status"] == "slot_activity"
    assert coverage["slot_data_erases"] == 1
    assert coverage["outside_slot_erases"] == 1
    assert coverage["cross_region_erases"] == 1


def test_width_aware_write_splits_at_trace_address_map_boundary(
    tmp_path: Path,
) -> None:
    trace_file = tmp_path / "aliased-writes.csv"
    trace_file.write_text(
        "write_index,flash_offset,value,width\n"
        "1,0xffc,0x1122334455667788,8\n",
        encoding="utf-8",
    )

    coverage = summarize_calibration_coverage(
        trace_file=str(trace_file),
        erase_trace_file=None,
        flash_base=0,
        slots={"exec": _slot(0x3000)},
        page_size=0x100,
        trace_address_map=[
            {"offset_start": 0, "offset_end": 0x1000, "address_addend": 0},
            {
                "offset_start": 0x1000,
                "offset_end": 0x2000,
                "address_addend": 0x2000,
            },
        ],
    )

    assert coverage["status"] == "slot_activity"
    assert coverage["slot_data_writes"] == 1
    assert coverage["outside_slot_writes"] == 1
    assert coverage["cross_region_writes"] == 1


@pytest.mark.parametrize(
    "rows",
    [
        ["1,0x1000,0,4,00,00000000,00000000,false"],
        [
            _program_row(1, 0x1000, 0, width=4),
            _program_row(1, 0x1004, 4, width=4),
        ],
        [_program_row(1, 0xFFFFFFFF, 0xFFFFEFFF, width=2)],
        [
            _program_row(1, 0x1000, 0, width=4),
            _program_row(2, 0x1008, 4, width=4),
        ],
    ],
)
def test_exact_program_trace_fails_closed_on_invalid_events(
    tmp_path: Path, rows: list[str]
) -> None:
    program_trace = tmp_path / "bad-programs.csv"
    _program_trace(program_trace, rows)

    with pytest.raises(ValueError):
        load_exact_program_trace(str(program_trace))


@pytest.mark.parametrize(
    "address,offset,width,bad_address,bad_offset",
    [
        (0, 0, 2, -1, 0),
        (0, 0, 1, 0, -1),
        (0xFFFFFFFF, 0, 1, 0x100000000, 0),
        (0xFFFFFFFE, 0, 2, 0xFFFFFFFF, 0),
        (0xFFFFFFFE, 0xFFFFFFFE, 2, 0xFFFFFFFE, 0xFFFFFFFF),
    ],
)
def test_exact_mram_uint32_spans_in_analysis_and_replay(
    tmp_path, runtime_trace_readers, address, offset, width, bad_address, bad_offset
):
    trace = tmp_path / "program.csv"
    runtime = runtime_trace_readers["load_mram_program_trace_data"]
    good = _program_row(1, address, offset, width)
    bad = _program_row(1, bad_address, bad_offset, width)
    # Runtime defaults to replay. Host observation is the other default.
    for host_args, runtime_args in [({"for_replay": True}, {}), ({}, {"for_replay": False})]:
        _program_trace(trace, [bad])
        with pytest.raises(ValueError, match="program span is outside uint32"):
            runtime(str(trace), **runtime_args)
        with pytest.raises(ValueError, match="program span is outside uint32"):
            load_exact_program_trace(str(trace), **host_args)
        _program_trace(trace, [good])
        host_row = load_exact_program_trace(str(trace), **host_args)[0]
        event = runtime(str(trace), **runtime_args)[0]
        assert host_row["program_address"] == address
        assert host_row["offset"] == event["offset"] == offset
        assert host_row["program_width"] == event["width"] == width
        assert int.from_bytes(bytes.fromhex(host_row["intended_bytes"]), "little") == event["value"]


def test_exact_mram_measurements_require_uint32_indices(tmp_path, runtime_trace_readers):
    trace = tmp_path / "program.csv"
    runtime = runtime_trace_readers["load_mram_program_trace_data"]
    _program_trace(trace, [_program_row(0x100000000, 0, 0)])
    with pytest.raises(ValueError, match="positive uint32"):
        load_exact_program_trace(str(trace))
    with pytest.raises(ValueError, match="positive uint32"):
        runtime(str(trace), for_replay=False)
    _program_trace(trace, [_program_row(0xFFFFFFFF, 0, 0)])
    assert load_exact_program_trace(str(trace))[0]["write_index"] == 0xFFFFFFFF
    assert runtime(str(trace), for_replay=False)[0]["write_index"] == 0xFFFFFFFF


@pytest.mark.parametrize(
    "records,error",
    [
        ([(2, 0, 16)], "contiguous from one"),
        ([(1, 0, 16), (3, 16, 16)], "contiguous from one"),
        ([(1, 0, 3)], "power of two"),
        ([(1, 8, 16)], "not aligned"),
    ],
    ids=["start-at-two", "gap", "three-bytes", "partial-unit"],
)
def test_exact_mram_replay_refuses_incomplete_units_or_prefixes(
    tmp_path, runtime_trace_readers, records, error
):
    from calibration_cache import save_calibration
    from first_cut_states import load_calibration_operations_for_profile
    from profile_loader import ProfileError, load_profile

    trace = tmp_path / "program.csv"
    _program_trace(trace, [
        _program_row(index, 0x10100000 + offset, offset, width)
        for index, offset, width in records
    ])
    cal = renode_runner.CalibrationResult(
        total_writes=records[-1][0], total_erases=0, trace_file=None,
        trace_file_bin=None, erase_trace_file=None, erase_trace_file_bin=None,
        program_trace_file=str(trace),
    )
    with pytest.raises(ValueError, match=error):
        save_calibration(str(tmp_path / "cache.json"), cal, "key")

    profile = load_profile(ROOT / "examples/phase2_mram_parity/profile_trace_replay_16_half.yaml")
    with pytest.raises(ProfileError, match=error):
        load_calibration_operations_for_profile(
            profile, program_trace_file=trace, repo_root=ROOT
        )
    runtime = runtime_trace_readers["load_mram_program_trace_data"]
    with pytest.raises(ValueError, match=error):
        runtime(str(trace))
    with pytest.raises(ValueError, match=error):
        load_exact_program_trace(str(trace), for_replay=True)
    host = load_exact_program_trace(str(trace))
    measured = runtime(str(trace), for_replay=False)
    assert [(e["write_index"], e["offset"], e["program_width"]) for e in host] == records
    assert [(e["write_index"], e["offset"], e["width"]) for e in measured] == records
    coverage = summarize_calibration_coverage(
        None, None, 0x10100000, profile.memory.slots, program_trace_file=str(trace),
    )
    assert coverage["exact_programs"] == len(records)


@pytest.mark.parametrize(
    "runtime_trace_readers", [{"kind": "mram", "data": SimpleNamespace(ProgramUnitSize=16)}],
    indirect=True, ids=["unit-16"],
)
def test_exact_mram_replay_requires_the_configured_program_unit(
    tmp_path, runtime_trace_readers
):
    from first_cut_states import load_calibration_operations_for_profile
    from profile_loader import ProfileError, load_profile

    profile = load_profile(ROOT / "examples/phase2_mram_parity/profile_trace_replay_16_half.yaml")
    trace = tmp_path / "program.csv"
    runtime = runtime_trace_readers["load_mram_program_trace_data"]
    _program_trace(trace, [_program_row(1, 0x10100000, 0, 8)])
    with pytest.raises(ValueError, match="whole program unit of 16 bytes"):
        runtime(str(trace))
    with pytest.raises(ProfileError, match="whole program unit of 16 bytes"):
        load_calibration_operations_for_profile(profile, program_trace_file=trace, repo_root=ROOT)
    assert runtime(str(trace), for_replay=False)[0]["width"] == 8
    _program_trace(trace, [_program_row(1, 0x10100000, 0, 16)])
    events = load_calibration_operations_for_profile(profile, program_trace_file=trace, repo_root=ROOT)
    assert events[0]["value"] == runtime(str(trace))[0]["value"]


def test_exact_program_trace_fails_closed_on_missing_file_and_columns(
    tmp_path: Path,
) -> None:
    with pytest.raises(ValueError, match="regular file"):
        load_exact_program_trace(str(tmp_path / "missing.csv"))

    missing_column = tmp_path / "missing-column.csv"
    missing_column.write_text(
        "write_index,program_address,offset\n1,0x1000,0\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="header"):
        load_exact_program_trace(str(missing_column))


def test_coexisting_write_traces_use_legacy_once_and_require_agreement(
    tmp_path: Path,
) -> None:
    write_trace = tmp_path / "writes.csv"
    _write_trace(write_trace, ["1,256,286331153"])
    program_trace = tmp_path / "programs.csv"
    _program_trace(program_trace, [_program_row(1, 0x1100, 0x100, width=4)])

    coverage = summarize_calibration_coverage(
        trace_file=str(write_trace),
        erase_trace_file=None,
        flash_base=0x1000,
        slots={"exec": _slot(0x1000)},
        page_size=0x100,
        program_trace_file=str(program_trace),
    )

    assert coverage["write_trace_source"] == "legacy_write_trace"
    assert coverage["coexisting_write_traces"] is True
    assert coverage["writes"] == 1
    assert coverage["slot_data_writes"] == 1

    _program_trace(program_trace, [_program_row(1, 0x1104, 0x104, width=4)])
    with pytest.raises(ValueError, match="contradicts"):
        summarize_calibration_coverage(
            trace_file=str(write_trace),
            erase_trace_file=None,
            flash_base=0x1000,
            slots={"exec": _slot(0x1000)},
            page_size=0x100,
            program_trace_file=str(program_trace),
        )


def test_summarize_calibration_coverage_detects_metadata_only() -> None:
    with tempfile.TemporaryDirectory() as td:
        trace_file = Path(td) / "trace.csv"
        _write_trace(trace_file, ["1,12096,305419896"])
        coverage = summarize_calibration_coverage(
            trace_file=str(trace_file),
            erase_trace_file=None,
            flash_base=0,
            slots={"exec": _slot(0x1000), "staging": _slot(0x2000)},
            page_size=0x100,
        )
    assert coverage["status"] == "metadata_only"
    assert coverage["slot_trailer_writes"] == 1
    assert coverage["slot_data_writes"] == 0


def test_summarize_calibration_coverage_detects_no_activity() -> None:
    with tempfile.TemporaryDirectory() as td:
        trace_file = Path(td) / "trace.csv"
        _write_trace(trace_file, [])
        coverage = summarize_calibration_coverage(
            trace_file=str(trace_file),
            erase_trace_file=None,
            flash_base=0,
            slots={"exec": _slot(0x1000), "staging": _slot(0x2000)},
            page_size=0x100,
        )
    assert coverage["status"] == "no_nvm_activity"
    assert coverage["writes"] == 0
    assert coverage["erases"] == 0


def test_summarize_calibration_coverage_detects_named_metadata_activity() -> None:
    with tempfile.TemporaryDirectory() as td:
        trace_file = Path(td) / "trace.csv"
        _write_trace(trace_file, ["1,61440,305419896"])
        coverage = summarize_calibration_coverage(
            trace_file=str(trace_file),
            erase_trace_file=None,
            flash_base=0,
            slots={"exec": _slot(0x1000), "staging": _slot(0x2000)},
            page_size=0x100,
            metadata_regions=[MetadataFaultRegion(name="otadata0", start=0xF000, end=0xF100)],
        )
    assert coverage["status"] == "named_metadata_only"
    assert coverage["metadata_region_writes"] == 1
    assert coverage["outside_slot_writes"] == 0
    assert coverage["metadata_region_breakdown"] == {"otadata0": 1}


def test_aliased_trace_offsets_are_classified_by_canonical_address() -> None:
    with tempfile.TemporaryDirectory() as td:
        trace_file = Path(td) / "trace.csv"
        _write_trace(
            trace_file,
            [
                "1,1048552,4294967041",
                "2,1572840,4294967041",
            ],
        )
        slots = {
            "secure": _slot(0x10080000, 0x80000),
            "nonsecure": _slot(0x00100000, 0x80000),
        }
        coverage = summarize_calibration_coverage(
            trace_file=str(trace_file),
            erase_trace_file=None,
            flash_base=0x10080000,
            slots=slots,
            page_size=0x100,
            trace_address_map=[
                {"offset_start": 0x80000, "offset_end": 0x100000, "address_addend": 0x10000000},
                {"offset_start": 0x100000, "offset_end": 0x180000, "address_addend": 0},
            ],
        )
    assert coverage["status"] == "metadata_only"
    assert coverage["slot_trailer_writes"] == 2
    assert coverage["outside_slot_writes"] == 0


def test_aliased_trace_operation_addresses_use_canonical_aliases() -> None:
    ops = build_clean_operation_trace(
        [
            {"write_index": 1, "flash_offset": 0x0FFFE8, "value": 1},
            {"write_index": 2, "flash_offset": 0x17FFE8, "value": 1},
        ],
        [],
        0x10080000,
        trace_address_map=[
            {"offset_start": 0x80000, "offset_end": 0x100000, "address_addend": 0x10000000},
            {"offset_start": 0x100000, "offset_end": 0x180000, "address_addend": 0},
        ],
    )
    assert [item["address"] for item in ops] == ["0x100FFFE8", "0x0017FFE8"]


def test_width_aware_clean_trace_is_preserved_in_operation_metadata(tmp_path: Path) -> None:
    trace_file = tmp_path / "widths.csv"
    trace_file.write_text(
        "write_index,flash_offset,value,width\n1,0,4660,2\n2,4,1,4\n",
        encoding="utf-8",
    )
    entries = load_clean_write_trace(str(trace_file))
    assert entries[0]["width"] == 2
    ops = build_clean_operation_trace(entries, [], 0x08000000)
    assert ops[0]["width"] == 2


def test_mram_program_unit_width_is_preserved_in_operation_metadata(tmp_path: Path) -> None:
    trace_file = tmp_path / "mram-width.csv"
    trace_file.write_text(
        "write_index,flash_offset,value,width\n1,0,4660,16\n",
        encoding="utf-8",
    )
    entries = load_clean_write_trace(str(trace_file))
    assert entries[0]["width"] == 16
    ops = build_clean_operation_trace(entries, [], 0x10100000)
    assert ops[0]["width"] == 16


@pytest.mark.parametrize(
    "rows",
    [
        "-1,0,1\n",
        "1,-1,1\n",
        "2,0,1\n2,4,2\n",
        "2,0,1\n1,4,2\n",
    ],
)
def test_clean_write_trace_fails_closed_on_bad_provenance(tmp_path: Path, rows: str) -> None:
    trace_file = tmp_path / "bad.csv"
    trace_file.write_text("write_index,flash_offset,value\n" + rows, encoding="utf-8")
    with pytest.raises(ValueError):
        load_clean_write_trace(str(trace_file))


def test_clean_trace_bounds_and_negative_erase_offsets_fail_closed(tmp_path: Path) -> None:
    write_trace = tmp_path / "write.csv"
    write_trace.write_text(
        "write_index,flash_offset,value\n1,16,1\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="outside flash"):
        load_clean_write_trace(str(write_trace), flash_size=16)

    erase_trace = tmp_path / "erase.csv"
    erase_trace.write_text(
        "erase_index,flash_offset,writes_at_this_point,erase_size\n"
        "1,-1,0,4\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="offset is negative"):
        load_clean_erase_trace(str(erase_trace), flash_size=16, page_size=4)


def test_clean_erase_trace_rejects_nonblank_malformed_size_but_keeps_legacy_blank(
    tmp_path: Path,
) -> None:
    malformed = tmp_path / "malformed-erase.csv"
    malformed.write_text(
        "erase_index,flash_offset,writes_at_this_point,erase_size\n"
        "1,0,0,nope\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="size is malformed"):
        load_clean_erase_trace(str(malformed), flash_size=16, page_size=4)

    legacy = tmp_path / "legacy-erase.csv"
    legacy.write_text(
        "flash_offset,writes_at_this_point\n0,0\n",
        encoding="utf-8",
    )
    entries = load_clean_erase_trace(str(legacy), flash_size=16, page_size=4)
    assert entries[0]["erase_index"] == 1
    assert entries[0]["erase_size"] == 0


@pytest.mark.parametrize(
    "header,row,error",
    [
        (
            "erase_index,writes_at_this_point,erase_size",
            "1,0,4096",
            "missing flash_offset",
        ),
        (
            "erase_index,flash_offset,offset,erase_size",
            "1,0,0,4096",
            "conflicting offset columns",
        ),
        (
            "erase_index,flash_offset,erase_size,unknown",
            "1,0,4096,1",
            "unexpected columns",
        ),
    ],
)
def test_clean_erase_trace_rejects_ambiguous_or_incomplete_headers(
    tmp_path: Path, header: str, row: str, error: str
) -> None:
    erase_trace = tmp_path / "bad-header.csv"
    erase_trace.write_text("{}\n{}\n".format(header, row), encoding="utf-8")

    with pytest.raises(ValueError, match=error):
        load_clean_erase_trace(str(erase_trace))


def test_supplied_missing_clean_trace_paths_fail_closed(tmp_path: Path) -> None:
    slots = {"exec": _slot(0x1000)}

    with pytest.raises(ValueError, match="write trace path is not a regular file"):
        summarize_calibration_coverage(
            trace_file=str(tmp_path / "missing-write.csv"),
            erase_trace_file=None,
            flash_base=0,
            slots=slots,
        )
    with pytest.raises(ValueError, match="erase trace path is not a regular file"):
        summarize_calibration_coverage(
            trace_file=None,
            erase_trace_file=str(tmp_path / "missing-erase.csv"),
            flash_base=0,
            slots=slots,
        )
    with pytest.raises(ValueError, match="write trace path is not a regular file"):
        annotate_clean_trace([], str(tmp_path / "missing-write.csv"), None, 0)


def test_clean_trace_annotation_reports_to_stderr_without_runtime_error(
    tmp_path: Path,
) -> None:
    trace_file = tmp_path / "writes.csv"
    trace_file.write_text(
        "write_index,flash_offset,value\n1,0,1\n", encoding="utf-8"
    )
    metadata = annotate_clean_trace([], str(trace_file), None, 0x08000000)
    assert metadata is not None
    assert metadata["writes"] == 1


def test_trace_utils_enforces_pc_uint32_bounds_and_row_width(
    tmp_path: Path,
) -> None:
    write_trace = tmp_path / "write_pc.csv"
    write_trace.write_text(
        "write_index,flash_offset,value,width,pc\n"
        "1,0,7,4,0x08000100\n"
        "2,4,8,4,\n",
        encoding="utf-8",
    )
    write_entries = load_clean_write_trace(str(write_trace))
    assert write_entries[0]["pc"] == "0x08000100"
    assert "pc" not in write_entries[1]

    erase_trace = tmp_path / "erase_pc.csv"
    erase_trace.write_text(
        "erase_index,flash_offset,writes_at_this_point,erase_size,pc\n"
        "1,0,0,4096,0x08000200\n"
        "2,4096,2,4096,\n",
        encoding="utf-8",
    )
    erase_entries = load_clean_erase_trace(str(erase_trace))
    assert erase_entries[0]["pc"] == "0x08000200"
    assert "pc" not in erase_entries[1]

    program_trace = tmp_path / "program_pc.csv"
    program_trace.write_text(
        "write_index,program_address,offset,width,intended_hex,"
        "pre_program_hex,post_program_hex,faulted,pc\n"
        "1,0x10001000,4096,4,11223344,ffffffff,11223344,false,0x10000300\n"
        "2,0x10001004,4100,4,55667788,ffffffff,55667788,false,\n",
        encoding="utf-8",
    )
    program_entries = load_exact_program_trace(str(program_trace))
    assert program_entries[0]["pc"] == "0x10000300"
    assert "pc" not in program_entries[1]

    for bad_pc in ("0", "0x0", "-1", "0x100000000", "bogus"):
        write_trace.write_text(
            f"write_index,flash_offset,value,pc\n1,0,7,{bad_pc}\n",
            encoding="utf-8",
        )
        with pytest.raises(ValueError):
            load_clean_write_trace(str(write_trace))

        erase_trace.write_text(
            "erase_index,flash_offset,writes_at_this_point,erase_size,pc\n"
            f"1,0,0,4096,{bad_pc}\n",
            encoding="utf-8",
        )
        with pytest.raises(ValueError):
            load_clean_erase_trace(str(erase_trace))

        program_trace.write_text(
            "write_index,program_address,offset,width,intended_hex,"
            "pre_program_hex,post_program_hex,faulted,pc\n"
            f"1,0x10001000,4096,4,11223344,ffffffff,11223344,false,{bad_pc}\n",
            encoding="utf-8",
        )
        with pytest.raises(ValueError):
            load_exact_program_trace(str(program_trace))

    # Row missing the trailing pc separator (wrong column count) must fail closed.
    write_trace.write_text(
        "write_index,flash_offset,value,pc\n1,0,7\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_clean_write_trace(str(write_trace))

    erase_trace.write_text(
        "erase_index,flash_offset,writes_at_this_point,erase_size,pc\n1,0,0,4096\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_clean_erase_trace(str(erase_trace))

    program_trace.write_text(
        "write_index,program_address,offset,width,intended_hex,"
        "pre_program_hex,post_program_hex,faulted,pc\n"
        "1,0x10001000,4096,4,11223344,ffffffff,11223344,false\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_exact_program_trace(str(program_trace))


@pytest.fixture(scope="module")
def runtime_trace_readers(request):
    import ast
    import os
    import struct
    from writeback_reconstruction import erase_trace_csv_header, validate_erase_trace_data

    runtime_path = SCRIPTS / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"))
    wanted = {
        "_validated_erase_trace",
        "effective_page_size",
        "erase_geometry_at",
        "_write_calibration_erase_trace_artifacts",
        "as_int",
        "fmt_u32",
        "_decode_exact_program_bytes",
        "_little_endian_trace_value",
        "load_trace_data",
        "load_erase_trace_data",
        "load_mram_program_trace_data",
    }
    nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    namespace: dict[str, object] = {
        "postmortem_layout": {},
        "backend": getattr(request, "param", {"kind": "fast", "data": SimpleNamespace(PageSize=4096)}),
        "erase_trace_csv_header": erase_trace_csv_header,
        "validate_erase_trace_data": validate_erase_trace_data,
        "struct": struct,
        "os": os,
    }
    exec(
        compile(ast.Module(body=nodes, type_ignores=[]), str(runtime_path), "exec"),
        namespace,
    )
    from test_runtime_fault_sweep_loader import bind_runtime_geometry
    return bind_runtime_geometry(namespace)


@pytest.fixture(scope="module")
def flash_profile():
    from profile_loader import load_profile

    return load_profile(ROOT / "profiles/esp_idf_ota_rollback.yaml")


@pytest.mark.parametrize(
    "kind,record,error",
    [
        ("write", "1,0,,4", "value is malformed"),
        ("write", "1,0,17", "has wrong column count"),
        ("write", "1,0,17,", "width is malformed"),
        ("write", "1,0,256,1", "value exceeds width 1"),
        ("write", "1,0,-1,4", "value exceeds width 4"),
        ("write", "1,0,17,3", "has unsupported write width 3"),
        ("write", "1,0,17,4,", "has wrong column count"),
        ("write", "1,0x100000000,17,4", "offset exceeds uint32 range"),
        ("write", "0x100000000,0,17,4", "index exceeds uint32 range"),
        ("erase", ",0,0,64", "erase_index is malformed"),
        ("erase", "1,0,,64", "writes_at_this_point is malformed"),
        ("erase", "1,0,0", "has wrong column count"),
        ("erase", "1,0,0,0x100000000", "erase_size exceeds uint32 range"),
    ],
)
def test_flash_csv_readers_report_the_same_invalid_row(
    tmp_path, runtime_trace_readers, flash_profile, kind, record, error
):
    from calibration_cache import _parse_trace_csv
    from first_cut_states import load_calibration_operations_for_profile
    from profile_loader import ProfileError
    from writeback_reconstruction import erase_trace_csv_header, write_trace_csv_header

    trace = tmp_path / "events.csv"
    if kind == "write":
        header = write_trace_csv_header(has_width=True)
        host, runtime = load_clean_write_trace, runtime_trace_readers["load_trace_data"]
        paths = {"trace_file": str(trace)}
    else:
        header = erase_trace_csv_header()
        host, runtime = load_clean_erase_trace, runtime_trace_readers["load_erase_trace_data"]
        paths = {"erase_trace_file": str(trace)}
    trace.write_text(f"{header}\n{record}\n", encoding="utf-8")
    with pytest.raises(ValueError) as host_error:
        host(str(trace))
    with pytest.raises(ValueError) as runtime_error:
        runtime(str(trace))
    with pytest.raises(ValueError) as cache_error:
        _parse_trace_csv(trace.read_bytes(), name=f"{kind} trace")
    with pytest.raises(ProfileError) as planner_error:
        load_calibration_operations_for_profile(flash_profile, repo_root=ROOT, **paths)
    for caught in (host_error, runtime_error, cache_error, planner_error):
        assert str(caught.value) == f"{kind} trace row 2 {error}"


@pytest.mark.parametrize("alias", ["write_width", "length"])
def test_flash_csv_width_aliases_and_context_require_complete_rows(
    tmp_path, runtime_trace_readers, flash_profile, alias
):
    from calibration_cache import _parse_trace_csv
    from first_cut_states import load_calibration_operations_for_profile
    from profile_loader import ProfileError
    from writeback_reconstruction import write_trace_csv_header

    trace = tmp_path / "writes.csv"
    header = write_trace_csv_header(has_width=True, has_pc=True)
    legacy = header.replace("width", alias)
    trace.write_text(f"{legacy}\n1,0,17,4,\n", encoding="utf-8")
    assert load_clean_write_trace(str(trace))[0]["width"] == 4
    assert runtime_trace_readers["load_trace_data"](trace) == [(1, 0, 17, 4)]
    with pytest.raises(ValueError, match="unexpected header"):
        _parse_trace_csv(trace.read_bytes(), name="write trace")
    with pytest.raises(ProfileError, match="width"):
        load_calibration_operations_for_profile(flash_profile, trace_file=trace, repo_root=ROOT)

    trace.write_text(f"{legacy},call_context\n1,0,17,4,0x80,caller\n", encoding="utf-8")
    entry = load_clean_write_trace(str(trace))[0]
    assert (entry["pc"], entry["call_context"]) == ("0x00000080", "caller")
    trace.write_text(f"{legacy}\n1,0,256,1,\n", encoding="utf-8")
    for loader in (load_clean_write_trace, runtime_trace_readers["load_trace_data"]):
        with pytest.raises(ValueError, match="value exceeds width 1"):
            loader(str(trace))


@pytest.mark.parametrize("alias", ["writes_at", "write_index", "write_count_at_erase"])
def test_flash_csv_erase_aliases_preserve_context_and_reject_missing_counts(
    tmp_path, runtime_trace_readers, alias
):
    trace = tmp_path / "erases.csv"
    header = f"offset,{alias},pc,call_context"
    trace.write_text(f"{header}\n64,0,0x80,caller\n", encoding="utf-8")
    entry = load_clean_erase_trace(str(trace))[0]
    assert (entry["erase_index"], entry["flash_offset"], entry["erase_size"]) == (1, 64, 0)
    assert (entry["writes_at_this_point"], entry["pc"], entry["call_context"]) == (
        0, "0x00000080", "caller"
    )
    with pytest.raises(ValueError):
        runtime_trace_readers["load_erase_trace_data"](trace)
    trace.write_text(f"{header}\n64,,0x80,caller\n", encoding="utf-8")
    with pytest.raises(ValueError, match="erase trace row 2 writes_at_this_point is malformed"):
        load_clean_erase_trace(str(trace))


def test_flash_csv_absent_columns_keep_legacy_width_and_unknown_erase_timing(
    tmp_path, runtime_trace_readers, flash_profile
):
    from calibration_cache import _parse_trace_csv
    from first_cut_states import load_calibration_operations_for_profile
    from profile_loader import ProfileError

    trace = tmp_path / "events.csv"
    _write_trace(trace, ["0,0,17"])
    assert load_clean_write_trace(str(trace))[0]["write_index"] == 0
    assert runtime_trace_readers["load_trace_data"](trace) == [(0, 0, 17)]
    with pytest.raises(ValueError, match="positive"):
        _parse_trace_csv(trace.read_bytes(), name="write trace")
    _write_trace(trace, ["1,0,17"])
    assert "width" not in load_clean_write_trace(str(trace))[0]
    assert runtime_trace_readers["load_trace_data"](trace) == [(1, 0, 17)]
    assert _parse_trace_csv(trace.read_bytes(), name="write trace") == [(1, 0, 17)]
    with pytest.raises(ProfileError, match="width"):
        load_calibration_operations_for_profile(flash_profile, trace_file=trace, repo_root=ROOT)

    trace.write_text("flash_offset,writes_at_this_point\n0,0\n", encoding="utf-8")
    replay = runtime_trace_readers["load_erase_trace_data"]
    assert replay(trace) == [(0, 0, 0)]
    with pytest.raises(ValueError, match="erase_size"):
        replay(trace, require_replay_metadata=True)
    trace.write_text("erase_index,flash_offset,erase_size\n1,0,64\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="writes_at_this_point"):
        load_calibration_operations_for_profile(
            flash_profile, erase_trace_file=trace, repo_root=ROOT
        )
    trace.write_text("flash_offset\n0\n", encoding="utf-8")
    assert load_clean_erase_trace(str(trace))[0]["writes_at_this_point"] is None
    with pytest.raises(ValueError, match="writes_at_this_point"):
        replay(trace)


def test_flash_csv_reuse_refuses_decreasing_erase_counts_before_restoring(
    tmp_path, runtime_trace_readers
):
    import json
    import subprocess
    from calibration_cache import _artifact_payload, load_calibration, save_calibration

    trace = tmp_path / "erases.csv"
    cache = tmp_path / "cache.json"
    export = runtime_trace_readers["_write_calibration_erase_trace_artifacts"]
    export(str(trace), [(1, 0, 0, 64, 0), (2, 64, 1, 64, 0)], False)
    cal = renode_runner.CalibrationResult(
        total_writes=1, total_erases=2, trace_file=None, trace_file_bin=None,
        erase_trace_file=str(trace), erase_trace_file_bin=None,
    )
    save_calibration(str(cache), cal, "saved")
    # Earlier caches allowed a decreasing write count. Keep the digest valid.
    payload = json.loads(cache.read_text())
    export(str(trace), [(1, 0, 1, 64, 0), (2, 64, 0, 64, 0)], False)
    payload["erase_trace_file_b64"], payload["erase_trace_file_sha256"] = _artifact_payload(
        str(trace)
    )
    cache.write_text(json.dumps(payload), encoding="utf-8")
    restored = tmp_path / "restored"
    restored.mkdir()
    error = "erase trace row 3 writes_at_this_point is out of order"
    with pytest.raises(ValueError, match=error):
        load_calibration(str(cache), "saved", restored, allow_unsigned=True)
    assert not list(restored.iterdir())
    result = subprocess.run(
        [sys.executable, "scripts/audit_bootloader.py", "--check-only",
         "--profile", "profiles/esp_idf_ota_rollback.yaml", "--reuse-calibration",
         str(cache), "--trust-unsigned-calibration-cache"],
        cwd=ROOT, text=True, capture_output=True,
    )
    assert result.returncode != 0
    assert error in result.stderr


def test_other_trace_readers_enforce_pc_bounds_and_row_width(
    tmp_path: Path, runtime_trace_readers,
) -> None:
    from first_cut_states import load_calibration_operations_for_profile
    from profile_loader import ProfileError
    from trigger_discovery import _validate_trace_artifacts
    from write_trace_heuristic import load_trace

    namespace = runtime_trace_readers
    load_trace_data = namespace["load_trace_data"]
    load_erase_trace_data = namespace["load_erase_trace_data"]
    load_mram_program_trace_data = namespace["load_mram_program_trace_data"]

    write_csv = tmp_path / "write.csv"
    erase_csv = tmp_path / "erase.csv"
    prog_csv = tmp_path / "prog.csv"

    # Valid pc and 16-byte width accepted by runtime loaders and heuristic loader.
    write_csv.write_text(
        "write_index,flash_offset,value,width,pc\n"
        "1,0x100,0x1234,16,0x08000100\n"
        "2,0x110,0x5678,16,\n",
        encoding="utf-8",
    )
    assert load_trace_data(str(write_csv)) == [
        (1, 0x100, 0x1234, 16),
        (2, 0x110, 0x5678, 16),
    ]
    assert load_trace(str(write_csv)) == [(1, 0x100), (2, 0x110)]

    # Invalid pc rejected by runtime loaders, first_cut_states, and trigger_discovery.
    write_csv.write_text(
        "write_index,flash_offset,value,width,pc\n1,0,7,4,0x100000000\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_trace_data(str(write_csv))

    profile_stub = SimpleNamespace(
        platform="platforms/stm32f4_fast.repl",
        flash_backend="faultFlash",
        extra_peripherals=[],
        resolve_path=lambda root, rel: str(Path(root) / rel),
    )
    with pytest.raises(ProfileError):
        load_calibration_operations_for_profile(
            profile_stub,
            total_writes=1,
            total_erases=0,
            trace_file=str(write_csv),
            erase_trace_file=None,
            repo_root=ROOT,
        )

    erase_csv.write_text(
        "erase_index,flash_offset,writes_at_this_point,erase_size,pc\n"
        "1,0,0,4096,0x100000000\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_erase_trace_data(str(erase_csv), require_replay_metadata=True)

    prog_csv.write_text(
        "write_index,program_address,offset,width,intended_hex,"
        "pre_program_hex,post_program_hex,faulted,pc\n"
        "1,0x10001000,4096,4,11223344,ffffffff,11223344,false,0x100000000\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_mram_program_trace_data(str(prog_csv))

    write_csv.write_text(
        "write_index,flash_offset,value,pc\n1,0,7,not_an_int\n",
        encoding="utf-8",
    )
    assert "non-integer pc" in (
        _validate_trace_artifacts({"trace_file": str(write_csv)}) or ""
    )


def test_compute_verdict_fails_clean_profile_when_calibration_only_touches_metadata() -> None:
    summary = _base_summary()
    summary["calibration_coverage"] = {
        "status": "metadata_only",
        "reason": "Calibration touched slot trailers/metadata but never moved slot data.",
    }
    verdict = compute_verdict(
        summary,
        SimpleNamespace(
            should_find_issues=False,
            control_outcome="success",
            allow_control_only_issues=False,
        ),
    )
    assert verdict == "FAIL — Calibration touched slot trailers/metadata but never moved slot data."


def test_compute_verdict_allows_clean_profile_when_named_metadata_was_exercised() -> None:
    summary = _base_summary()
    summary["calibration_coverage"] = {
        "status": "named_metadata_only",
        "reason": "Calibration touched declared metadata regions (otadata0) but never moved slot data.",
    }
    verdict = compute_verdict(
        summary,
        SimpleNamespace(
            should_find_issues=False,
            control_outcome="success",
            allow_control_only_issues=False,
        ),
    )
    assert verdict == "PASS"


def test_compute_verdict_fails_closed_for_required_unavailable_calibration() -> None:
    summary = _base_summary()
    summary["configured_fault_types"] = ["power_loss"]
    summary["calibration_coverage"] = {
        "status": "unavailable",
        "reason": "No calibration trace available.",
    }
    verdict = compute_verdict(
        summary,
        SimpleNamespace(
            should_find_issues=False,
            control_outcome="success",
            allow_control_only_issues=False,
        ),
    )
    assert verdict == "FAIL — No calibration trace available."


def test_compute_verdict_keeps_unavailable_optional_calibration_diagnostic() -> None:
    summary = _base_summary()
    summary["configured_fault_types"] = ["read_bit_flip"]
    summary["calibration_coverage"] = {
        "status": "unavailable",
        "reason": "No calibration trace available.",
    }
    verdict = compute_verdict(
        summary,
        SimpleNamespace(
            should_find_issues=False,
            control_outcome="success",
            allow_control_only_issues=False,
        ),
    )
    assert verdict == "PASS"


def test_compute_verdict_fails_closed_for_legacy_unavailable_calibration() -> None:
    summary = _base_summary()
    summary["calibration_coverage"] = {
        "status": "unavailable",
        "reason": "No calibration trace available.",
    }
    verdict = compute_verdict(
        summary,
        SimpleNamespace(
            should_find_issues=False,
            control_outcome="success",
            allow_control_only_issues=False,
        ),
    )
    assert verdict == "FAIL — No calibration trace available."


def test_compute_verdict_preserves_control_only_opt_in() -> None:
    summary = _base_summary()
    summary["campaign_integrity"] = {
        "complete": True,
        "requested": 0,
        "returned": 0,
        "injected": 0,
        "control_points": 1,
        "expected_control_points": 1,
        "intentional_control_only": True,
    }
    summary["control"] = {
        "boot_outcome": "wrong_image",
        "effective_outcome": "wrong_image",
        "final_boot_outcome": "wrong_image",
        "issue_count": 0,
    }
    summary["calibration_coverage"] = {
        "status": "no_nvm_activity",
        "reason": "Calibration produced no NVM writes or erases.",
    }
    verdict = compute_verdict(
        summary,
        SimpleNamespace(
            should_find_issues=True,
            control_outcome="wrong_image",
            allow_control_only_issues=True,
        ),
    )
    assert verdict == "PASS — control exhibits expected wrong_image"

    # Without intentional_control_only, a non-exempt NVM sweep still hits the
    # coverage gate before control_only_issue can pass.
    non_intentional = dict(summary)
    non_intentional["campaign_integrity"] = {
        "complete": True,
        "requested": 10,
        "returned": 10,
        "injected": 10,
        "control_points": 1,
        "expected_control_points": 1,
        "intentional_control_only": False,
    }
    non_intentional["configured_fault_types"] = ["power_loss"]
    verdict_blocked = compute_verdict(
        non_intentional,
        SimpleNamespace(
            should_find_issues=True,
            control_outcome="wrong_image",
            allow_control_only_issues=True,
        ),
    )
    assert verdict_blocked == "FAIL — Calibration produced no NVM writes or erases."


def test_self_test_rejects_clean_profile_when_calibration_never_exercised_slot_data() -> None:
    passed, reason = check_verdict(
        Path("profiles/clean.yaml"),
        {"expect": {"should_find_issues": False, "control_outcome": "success"}},
        {
            "summary": {
                "runtime_sweep": {
                    **_base_summary(),
                    "calibration_coverage": {
                        "status": "no_nvm_activity",
                        "reason": "Calibration produced no NVM writes or erases.",
                    },
                }
            }
        },
        1,
    )
    assert passed is False
    assert reason == "Calibration produced no NVM writes or erases."


def test_self_test_accepts_named_metadata_only_calibration_for_clean_profile() -> None:
    passed, reason = check_verdict(
        Path("profiles/clean.yaml"),
        {"expect": {"should_find_issues": False, "control_outcome": "success"}},
        {
            "summary": {
                "runtime_sweep": {
                    **_base_summary(),
                    "calibration_coverage": {
                        "status": "named_metadata_only",
                        "reason": "Calibration touched declared metadata regions (otadata0) but never moved slot data.",
                    },
                }
            }
        },
        1,
    )
    assert passed is True
    assert reason == "No issues found, as expected"
