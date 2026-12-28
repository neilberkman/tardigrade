"""Cut rotation across runs and the cumulative coverage merged from them."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fault_plan import (  # noqa: E402
    CalibrationInputs,
    build_fault_plan,
    rotate_operation_cuts,
)
from merge_cut_coverage import (  # noqa: E402
    CutCoverageError,
    merge_files,
    merge_payloads,
    render_text,
)
from profile_loader import ProfileError, load_profile  # noqa: E402
from result_checks import annotate_result_checks  # noqa: E402

WRITES = 12
ERASES = 6


def _write_profile(
    tmp_path: Path,
    fault_sweep_extra: str = "",
    modes: str = "[half, untouched, programmed]",
    firmware: bytes = b"firmware image A",
    memory_extra: str = "",
) -> Path:
    (tmp_path / "platform.repl").write_text(
        "mram: Memory.MappedMRAMTracker @ sysbus 0x10000000\n    size: 0x2000\n",
        encoding="utf-8",
    )
    (tmp_path / "firmware.elf").write_bytes(firmware)
    (tmp_path / "firmware.bin").write_bytes(firmware)
    path = tmp_path / "profile.yaml"
    path.write_text(
        """
schema_version: 1
name: rotated
platform: platform.repl
flash_backend: mram
bootloader: {{ elf: firmware.elf, entry: 0x10000000 }}
memory:
  sram: {{ start: 0x20000000, end: 0x20001000 }}
  slots:
    exec: {{ base: 0x10000000, size: 0x1000 }}
    staging: {{ base: 0x10001000, size: 0x1000 }}
{memory_extra}images: {{ staging: firmware.bin }}
success_criteria: {{ vtor_in_slot: exec }}
fault_sweep:
  evaluation_mode: execute
  sweep_strategy: exhaustive
  include_erase_fault_points: true
  mram_torn_word: {modes}
{extra}
""".format(modes=modes, extra=fault_sweep_extra, memory_extra=memory_extra),
        encoding="utf-8",
    )
    return path


def _plan(tmp_path: Path, count=None, index=None, **kwargs):
    extra = (
        "  cut_rotation: {{ count: {}, index: {} }}\n".format(count, index)
        if count is not None
        else ""
    )
    profile = load_profile(
        _write_profile(tmp_path, extra, **kwargs.pop("profile", {})), strict=True
    )
    calibration = kwargs.pop("calibration", None) or _trace_calibration(tmp_path, "default")
    plan = build_fault_plan(profile, calibration, repo_root=tmp_path, **kwargs)
    types = plan.fault_types_list or ["w"] * len(plan.fault_points)
    return profile, plan, list(zip(plan.fault_points, types, plan.torn_word_modes or [None] * len(types)))


def _cells(entries):
    return {
        ("program" if fault_type == "w" else "erase", point, mode)
        for point, fault_type, mode in entries
    }


def test_rotation_runs_are_disjoint_and_together_cover_every_cut_under_every_mode(
    tmp_path: Path,
) -> None:
    _profile, full_plan, full = _plan(tmp_path)
    cuts = {(kind, point) for kind, point, _mode in _cells(full)}
    assert len(cuts) == len(full)  # the unrotated plan takes each cut once

    seen: set = set()
    sizes = []
    for index in range(4):
        _p, plan, entries = _plan(tmp_path, count=4, index=index)
        cells = _cells(entries)
        assert len(cells) == len(entries)  # a run takes a cut under one mode
        assert not (cells & seen)
        seen |= cells
        sizes.append(len(entries))
        assert plan.cut_rotation_summary["index"] == index
        assert plan.cut_rotation_summary["count"] == 4

    assert seen == {
        (kind, point, mode)
        for kind, point in cuts
        for mode in ("half", "untouched", "programmed")
    }
    assert sum(sizes) == 3 * len(full)
    assert full_plan.cut_rotation_summary is None


def test_rotation_without_a_mode_list_splits_the_cuts_by_position(tmp_path: Path) -> None:
    covered: list = []
    for index in range(3):
        _p, plan, entries = _plan(
            tmp_path, count=3, index=index, profile={"modes": "untouched"}
        )
        assert plan.torn_word_modes is None
        assert plan.cut_rotation_summary["modes"] == []
        assert plan.cut_rotation_summary["scalar_mode"] == "untouched"
        covered.extend((fault_type, point) for point, fault_type, _mode in entries)

    assert sorted(covered) == sorted(
        [("w", point) for point in range(WRITES)] + [("e", point) for point in range(ERASES)]
    )


def test_rotation_summary_names_every_cut_and_the_slice_taken(tmp_path: Path) -> None:
    _p, plan, entries = _plan(tmp_path, count=3, index=1)
    summary = plan.cut_rotation_summary

    assert summary["modes"] == ["half", "untouched", "programmed"]
    assert summary["kinds"]["program"]["cuts"] == list(range(WRITES))
    assert summary["kinds"]["erase"]["cuts"] == list(range(ERASES))
    # With as many runs as modes, every run takes every cut, in a rotated mode.
    assert summary["kinds"]["program"]["selected"] == list(range(WRITES))
    assert [mode for point, fault_type, mode in entries if fault_type == "w"][:4] == [
        "untouched", "half", "programmed", "untouched",
    ]
    other = _plan(tmp_path, count=3, index=2)[1].cut_rotation_summary
    assert other["plan_sha256"] == summary["plan_sha256"]
    assert _plan(tmp_path, count=4, index=2)[1].cut_rotation_summary["plan_sha256"] != (
        summary["plan_sha256"]
    )


@pytest.mark.parametrize(
    ("entries", "message"),
    [
        # Bit corruption cuts the same program but applies no torn-word outcome.
        ([(0, "w"), (0, "b"), (1, "w"), (1, "b")], r"also holds fault type\(s\) b"),
        # A compound cut is an erase cut and a program cut, not program 0.
        ([(0, "w"), (0, "p2:0:1:e:w")], r"also holds fault type\(s\) p2:0:1:e:w"),
        ([(0, "pc:0:w:1:w:0:w")], r"also holds fault type\(s\) pc:0:w:1:w:0:w"),
        ([(0, "w"), (5, "rs")], r"also holds fault type\(s\) rs"),
        ([], "no power_loss program cut or interrupted_erase cut to divide"),
    ],
)
def test_rotation_refuses_fault_mechanisms_it_cannot_credit(entries, message) -> None:
    with pytest.raises(ProfileError, match=message):
        rotate_operation_cuts(entries, count=2, index=0, modes=["untouched", "uncorrectable"])


def _trace_calibration(
    tmp_path: Path, name: str, moved_write=None, value=None
) -> CalibrationInputs:
    """Calibration inputs with the write and erase traces a calibration run saves."""
    write_trace = tmp_path / "{}_writes.csv".format(name)
    write_trace.write_text(
        "write_index,flash_offset,value\n"
        + "".join(
            "{},{},0x{:08X}\n".format(
                index,
                (moved_write[1] if moved_write and moved_write[0] == index else 0x100 + 8 * index),
                index if value is None else value,
            )
            for index in range(WRITES)
        ),
        encoding="utf-8",
    )
    erase_trace = tmp_path / "{}_erases.csv".format(name)
    erase_trace.write_text(
        "erase_index,flash_offset,erase_size,writes_at_this_point\n"
        + "".join(
            "{},{},256,{}\n".format(index, 0x1000 + 256 * index, index)
            for index in range(ERASES)
        ),
        encoding="utf-8",
    )
    return CalibrationInputs(
        max_writes=WRITES,
        total_erases=ERASES,
        trace_file=str(write_trace),
        erase_trace_file=str(erase_trace),
    )


def test_rotation_identity_follows_the_campaign_and_not_the_slice(tmp_path: Path) -> None:
    def digest(index=0, **kwargs):
        return _plan(tmp_path, count=3, index=index, **kwargs)[1].cut_rotation_summary[
            "plan_sha256"
        ]

    base = digest(calibration=_trace_calibration(tmp_path, "base"))
    assert digest(index=2, calibration=_trace_calibration(tmp_path, "again")) == base

    # The same number of writes with one of them moved is another campaign.
    assert digest(
        calibration=_trace_calibration(tmp_path, "moved", moved_write=(5, 0x900))
    ) != base
    # So is other firmware, a single mode in place of the list, or another single mode.
    assert digest(
        calibration=_trace_calibration(tmp_path, "fw"), profile={"firmware": b"firmware image B"}
    ) != base
    untouched = digest(profile={"modes": "untouched"})
    uncorrectable = digest(profile={"modes": "uncorrectable"})
    assert len({base, untouched, uncorrectable}) == 3

    summary = _plan(
        tmp_path, count=3, index=1, calibration=_trace_calibration(tmp_path, "rec")
    )[1].cut_rotation_summary
    assert len(summary["operations_sha256"]["program"]) == 64
    assert len(summary["operations_sha256"]["erase"]) == 64
    assert summary["kinds"]["erase"]["fault_type"] == "e"

    # The same offsets programmed with other data are another campaign.
    assert digest(calibration=_trace_calibration(tmp_path, "data", value=777)) != base
    # So is any other effective setting of the profile, here the boot cycles.
    assert _plan(
        tmp_path, count=3, index=0, calibration=_trace_calibration(tmp_path, "cycles"),
        profile={"modes": "[half, untouched, programmed]\n  boot_cycles: 2"},
    )[1].cut_rotation_summary["plan_sha256"] != base

    # The last traced write moving changes the identity as much as the first.
    assert digest(
        calibration=_trace_calibration(tmp_path, "last", moved_write=(WRITES - 1, 0x900))
    ) != base
    assert len(summary["campaign_sha256"]) == 64


@pytest.mark.parametrize(
    ("extra", "kwargs", "message"),
    [
        ("  cut_rotation: { count: 2, index: 0 }\n", {}, "at least the number of torn-word modes"),
        ("  cut_rotation: { count: 3, index: 0 }\n", {"quick": True}, "cannot be combined with --quick"),
        (
            "  cut_rotation: { count: 3, index: 0 }\n  mram_torn_word_overrides: { 'e[0]': half }\n",
            {},
            "remove the torn-word overrides",
        ),
    ],
)
def test_rotation_refuses_plans_it_cannot_divide(tmp_path: Path, extra, kwargs, message) -> None:
    profile = load_profile(_write_profile(tmp_path, extra), strict=True)
    with pytest.raises(ProfileError, match=message):
        build_fault_plan(
            profile,
            CalibrationInputs(max_writes=WRITES, total_erases=ERASES),
            repo_root=tmp_path,
            **kwargs
        )


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("3", "expected mapping"),
        ("{ count: 3 }", "index"),
        ("{ count: 0, index: 0 }", "count: expected integer >= 1"),
        ("{ count: 3, index: 3 }", r"index: expected integer in \[0, count\)"),
        ("{ count: 3, index: 1, stride: 2 }", "unknown field"),
        ("{ count: true, index: 0 }", "count: expected integer"),
    ],
)
def test_profile_loader_rejects_malformed_cut_rotation(tmp_path: Path, value, message) -> None:
    with pytest.raises(ProfileError, match=message):
        load_profile(
            _write_profile(tmp_path, "  cut_rotation: {}\n".format(value)), strict=True
        )


def test_cli_rotation_options_override_the_profile(tmp_path: Path) -> None:
    import argparse

    from audit_bootloader import _apply_cli_profile_overrides

    def override(profile, **values):
        args = argparse.Namespace(rotation_count=None, rotation_index=None)
        for key, value in values.items():
            setattr(args, key, value)
        _apply_cli_profile_overrides(profile, args, ROOT)
        return profile.fault_sweep.cut_rotation

    profile = load_profile(
        _write_profile(tmp_path, "  cut_rotation: { count: 4, index: 0 }\n"), strict=True
    )
    assert override(profile, rotation_index=3) == {"count": 4, "index": 3}
    assert override(profile, rotation_count=5, rotation_index=4) == {"count": 5, "index": 4}

    bare = load_profile(_write_profile(tmp_path), strict=True)
    assert override(bare) is None
    with pytest.raises(ProfileError, match="--rotation-index requires"):
        override(bare, rotation_index=1)
    with pytest.raises(ProfileError, match=r"must be in \[0, 4\)"):
        override(profile, rotation_count=4, rotation_index=4)
    assert override(bare, rotation_count=3) == {"count": 3, "index": 0}


# --- cumulative coverage -----------------------------------------------------


def _runtime_mode_recorder():
    """The sweep runtime's own recorder of a fault point's drawn mode."""
    import ast

    runtime = SCRIPTS / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime.read_text(encoding="utf-8"), filename=str(runtime))
    body = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_record_point_mram_torn_word"
    ]
    namespace: dict = {}
    exec(compile(ast.Module(body=body, type_ignores=[]), str(runtime), "exec"), namespace)
    return namespace["_record_point_mram_torn_word"]


def _report(
    tmp_path: Path,
    index: int,
    count: int = 4,
    *,
    outcomes=None,
    drop=(),
    row_fault_type=None,
    **plan_kwargs
):
    """An audit report of one rotation run, with rows finalized by the tool.

    The rows follow the planner's entries; the mode of each is recorded by
    the runtime's recorder, as a live run records it.
    """
    from audit_bootloader import _record_rotation_scalar_mode

    profile, plan, entries = _plan(tmp_path, count=count, index=index, **plan_kwargs)
    record_mode = _runtime_mode_recorder()
    outcomes = outcomes or {}
    rows = []
    for point, fault_type, mode in entries:
        if (fault_type, point) in drop:
            continue
        outcome = outcomes.get((fault_type, point), "success")
        row = {
            "fault_at": point,
            "fault_type": row_fault_type or fault_type,
            "fault_injected": True,
            "boot_outcome": outcome,
            "boot_slot": "exec" if outcome == "success" else None,
            # The cut state was rebuilt from the calibration trace.
            "signals": {"trace_replay_mode": "python"},
        }
        if outcome == "infra_error":
            row["infrastructure_error"] = True
        if outcome == "timeout":
            row["timeout"] = True
            row["initial_boot_timeout"] = True
        rows.append(record_mode(row, mode))
    # The audit's own step for a run without a mode list.
    _record_rotation_scalar_mode(rows, profile, plan.cut_rotation_summary)
    annotate_result_checks(rows, profile)
    return {
        "profile": profile.name,
        "summary": {"cut_rotation": plan.cut_rotation_summary},
        "runtime_sweep_results": rows,
    }


def test_merging_every_run_of_a_rotation_reports_complete_coverage(tmp_path: Path) -> None:
    reports = [("run{}".format(index), _report(tmp_path, index)) for index in range(4)]

    partial = merge_payloads(reports[:2])
    plan = partial["plans"][0]
    assert partial["complete"] is False
    assert plan["missing_runs"] == [2, 3]
    assert plan["kinds"]["program"]["cells"] == 3 * WRITES
    assert plan["kinds"]["program"]["judged"] + plan["kinds"]["program"]["missing"] == 3 * WRITES
    assert 0 < plan["kinds"]["program"]["judged"] < 3 * WRITES

    merged = merge_payloads(reports)
    plan = merged["plans"][0]
    assert merged["complete"] is True
    assert plan["missing_runs"] == []
    assert plan["missing_cells"] == 0
    assert plan["kinds"]["program"] == {
        "cuts": WRITES,
        "cells": 3 * WRITES,
        "judged": 3 * WRITES,
        "missing": 0,
        "findings": 0,
        "modes": {
            mode: {"judged": WRITES, "missing": 0, "findings": 0}
            for mode in ("half", "untouched", "programmed")
        },
    }
    assert plan["kinds"]["erase"]["judged"] == 3 * ERASES
    assert plan["judged"]["erase"]["half"] == list(range(ERASES))
    assert [run["index"] for run in plan["runs"]] == [0, 1, 2, 3]


def test_cumulative_summary_can_be_merged_again_with_later_runs(tmp_path: Path) -> None:
    first = merge_payloads(
        [("run0", _report(tmp_path, 0)), ("run1", _report(tmp_path, 1))]
    )
    assert first["kind"] == "cut_coverage"

    later = merge_payloads(
        [
            ("cumulative", json.loads(json.dumps(first))),
            ("run2", _report(tmp_path, 2)),
            ("run3", _report(tmp_path, 3)),
        ]
    )
    direct = merge_payloads(
        [("run{}".format(index), _report(tmp_path, index)) for index in range(4)]
    )

    assert later["complete"] is True
    for key in ("kinds", "judged", "findings", "unjudged", "missing_runs", "cuts", "runs"):
        assert later["plans"][0][key] == direct["plans"][0][key]


def test_unjudged_and_missing_rows_leave_their_cells_uncovered(tmp_path: Path) -> None:
    run0 = _report(
        tmp_path,
        0,
        outcomes={("w", 0): "infra_error", ("w", 4): "hard_fault"},
        drop={("e", 0)},
    )
    reports = [("run0", run0)] + [
        ("run{}".format(index), _report(tmp_path, index)) for index in range(1, 4)
    ]
    merged = merge_payloads(reports)
    plan = merged["plans"][0]

    assert merged["complete"] is False
    assert plan["missing_runs"] == []
    assert plan["missing_cells"] == 2
    assert plan["unjudged"] == {"program": {"half": [0]}}
    assert plan["findings"] == {"program": {"half": [4]}}
    assert plan["kinds"]["program"]["findings"] == 1
    assert plan["kinds"]["erase"]["missing"] == 1
    assert plan["runs"][0]["unjudged_cells"] == 1

    # Rerunning the slice fills the cells in.
    healed = merge_payloads(
        [("cumulative", merged), ("rerun0", _report(tmp_path, 0))]
    )
    assert healed["complete"] is True
    assert healed["plans"][0]["unjudged"] == {}
    assert healed["plans"][0]["findings"] == {"program": {"half": [4]}}


def test_runs_of_different_rotations_are_kept_apart(tmp_path: Path) -> None:
    merged = merge_payloads(
        [
            ("four", _report(tmp_path, 0, count=4)),
            ("five", _report(tmp_path, 0, count=5)),
        ]
    )
    assert sorted(plan["count"] for plan in merged["plans"]) == [4, 5]
    assert all(plan["missing_runs"][0] == 1 for plan in merged["plans"])
    assert merged["complete"] is False


def test_merge_refuses_inputs_that_are_not_rotation_runs(tmp_path: Path) -> None:
    report = _report(tmp_path, 0)

    without_rotation = dict(report, summary={})
    with pytest.raises(CutCoverageError, match="not made with a cut rotation"):
        merge_payloads([("plain", without_rotation)])

    tampered = json.loads(json.dumps(report))
    tampered["summary"]["cut_rotation"]["kinds"]["program"]["cuts"][-1] = 99
    with pytest.raises(CutCoverageError, match="plan_sha256 does not match"):
        merge_payloads([("tampered", tampered)])

    with pytest.raises(CutCoverageError, match="no rotation runs"):
        merge_payloads([])


def test_merge_command_writes_the_summary_and_reports_completeness(
    tmp_path: Path, capsys
) -> None:
    from tardigrade.cli import main

    paths = []
    for index in range(4):
        path = tmp_path / "run{}.json".format(index)
        path.write_text(json.dumps(_report(tmp_path, index)), encoding="utf-8")
        paths.append(path)
    output = tmp_path / "coverage.json"
    capsys.readouterr()

    def run(*arguments):
        status = main(["merge-cut-coverage", *map(str, arguments)])
        captured = capsys.readouterr()
        return status, captured.out, captured.err

    status, out, _err = run("--output", output, "--require-complete", *paths[:3])
    assert status == 1
    assert "missing runs: 3" in out
    assert json.loads(output.read_text(encoding="utf-8"))["complete"] is False

    status, out, _err = run("--output", output, "--require-complete", output, paths[3])
    assert status == 0
    assert "4 of 4 runs merged, complete" in out
    assert merge_files([output])["complete"] is True

    (tmp_path / "plain.json").write_text("{}", encoding="utf-8")
    status, _out, err = run("--output", tmp_path / "other.json", tmp_path / "plain.json")
    assert status == 2
    assert "not made with a cut rotation" in err


def test_single_mode_slices_of_different_modes_do_not_complete_one_rotation(
    tmp_path: Path, capsys
) -> None:
    from tardigrade.cli import main

    untouched = _report(tmp_path, 0, count=2, profile={"modes": "untouched"})
    uncorrectable = _report(tmp_path, 1, count=2, profile={"modes": "uncorrectable"})

    merged = merge_payloads([("run0", untouched), ("run1", uncorrectable)])
    assert merged["complete"] is False
    assert sorted(plan["scalar_mode"] for plan in merged["plans"]) == [
        "uncorrectable", "untouched",
    ]
    assert [plan["missing_runs"] for plan in merged["plans"]] == [[1], [0]] or [
        plan["missing_runs"] for plan in merged["plans"]
    ] == [[0], [1]]

    paths = []
    for name, report in (("run0", untouched), ("run1", uncorrectable)):
        path = tmp_path / "{}.json".format(name)
        path.write_text(json.dumps(report), encoding="utf-8")
        paths.append(str(path))
    capsys.readouterr()
    assert main(
        ["merge-cut-coverage", "--output", str(tmp_path / "c.json"), "--require-complete", *paths]
    ) == 1

    # Both slices of one single-mode rotation do complete it.
    same = merge_payloads(
        [
            ("run0", untouched),
            ("run1", _report(tmp_path, 1, count=2, profile={"modes": "untouched"})),
        ]
    )
    assert same["complete"] is True
    assert same["plans"][0]["judged"]["program"] == {"untouched": list(range(WRITES))}


def test_runs_of_other_firmware_do_not_complete_a_rotation(tmp_path: Path) -> None:
    reports = [("run0", _report(tmp_path, 0, count=3))] + [
        (
            "run{}".format(index),
            _report(tmp_path, index, count=3, profile={"firmware": b"firmware image B"}),
        )
        for index in (1, 2)
    ]
    merged = merge_payloads(reports)
    assert merged["complete"] is False
    assert len(merged["plans"]) == 2


def test_rows_of_another_fault_type_do_not_judge_a_cell(tmp_path: Path) -> None:
    # Every row cuts the planned operation, but by bit corruption.
    reports = [
        ("run{}".format(index), _report(tmp_path, index, count=3, row_fault_type="b"))
        for index in range(3)
    ]
    merged = merge_payloads(reports)
    plan = merged["plans"][0]

    assert merged["complete"] is False
    assert plan["missing_runs"] == []
    assert plan["kinds"]["program"]["judged"] == 0
    assert plan["kinds"]["erase"]["judged"] == 0
    assert all(run["judged_cells"] == 0 for run in plan["runs"])
    assert plan["runs"][0]["rows_outside_rotation"] == WRITES + ERASES


def test_summary_listing_a_cut_outside_the_rotation_is_refused(tmp_path: Path) -> None:
    reports = [
        ("run{}".format(index), _report(tmp_path, index, count=1, profile={"modes": "untouched"}))
        for index in range(1)
    ]
    summary = merge_payloads(reports)
    assert summary["complete"] is True

    tampered = json.loads(json.dumps(summary))
    judged = tampered["plans"][0]["judged"]["program"]["untouched"]
    judged[judged.index(2)] = 99
    with pytest.raises(CutCoverageError, match="not a cell of the rotation"):
        merge_payloads([("tampered", tampered)])

    # The same number of judged cuts with one of them removed is incomplete.
    short = json.loads(json.dumps(summary))
    short["plans"][0]["judged"]["program"]["untouched"].remove(2)
    remerged = merge_payloads([("short", short)])
    assert remerged["complete"] is False
    assert remerged["plans"][0]["missing"] == {"program": {"untouched": [2]}}


def test_complementary_retries_of_one_slice_add_up_in_its_run_counts(tmp_path: Path) -> None:
    kwargs = {"count": 1, "profile": {"modes": "untouched"}}
    first = _report(tmp_path, 0, outcomes={("w", 1): "timeout"}, **kwargs)
    second = _report(tmp_path, 0, outcomes={("w", 2): "timeout"}, **kwargs)

    merged = merge_payloads([("first", first), ("second", second)])
    plan = merged["plans"][0]
    assert merged["complete"] is True
    assert plan["unjudged"] == {}
    assert plan["runs"] == [
        {
            "index": 0,
            "reports": 2,
            "rows_outside_rotation": 0,
            "rows_cut_live": 0,
            "cells": WRITES + ERASES,
            "judged_cells": WRITES + ERASES,
            "unjudged_cells": 0,
        }
    ]
    assert merge_payloads([("again", json.loads(json.dumps(merged)))])["plans"][0][
        "runs"
    ] == plan["runs"]


def test_rotation_is_refused_for_a_multi_component_profile() -> None:
    import argparse

    from audit_bootloader import _apply_cli_profile_overrides

    profile = load_profile(
        ROOT / "profiles" / "examples" / "multi_component_dual_mcu.yaml", repo_root=ROOT
    )
    assert profile.is_multi_component
    args = argparse.Namespace(rotation_count=3, rotation_index=1)
    with pytest.raises(ProfileError, match="not supported for a multi-component profile"):
        _apply_cli_profile_overrides(profile, args, ROOT)


@pytest.mark.parametrize("rotation_in_profile", [True, False])
def test_debug_replays_a_rotated_cut_under_its_recorded_mode(
    tmp_path: Path, rotation_in_profile: bool
) -> None:
    import argparse

    import yaml

    from audit_bootloader import _apply_cli_profile_overrides
    from debug_point import build_debug_robot_vars, resolve_debug_target

    source = ROOT / "examples" / "mram_ecc_record_recovery" / "profile_handled.yaml"
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    for key in ("platform",):
        data[key] = str((ROOT / data[key]).resolve())
    data["bootloader"]["elf"] = str((ROOT / data["bootloader"]["elf"]).resolve())
    for name, rel in list((data.get("images") or {}).items()):
        data["images"][name] = str((ROOT / rel).resolve())
    for key in ("initial_image", "image"):
        if isinstance(data["memory"].get(key), str):
            data["memory"][key] = str((ROOT / data["memory"][key]).resolve())
    if rotation_in_profile:
        data["fault_sweep"]["mram_torn_word"] = ["untouched", "uncorrectable"]
        data["fault_sweep"]["cut_rotation"] = {"count": 2, "index": 0}
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    planned = load_profile(profile_path, repo_root=ROOT)
    if not rotation_in_profile:
        _apply_cli_profile_overrides(
            planned,
            argparse.Namespace(
                torn_word_mode=["untouched,uncorrectable"], rotation_count=2, rotation_index=0
            ),
            ROOT,
        )
    write_trace = tmp_path / "writes.csv"
    write_trace.write_text(
        "write_index,flash_offset,value\n"
        + "".join("{},{},0x1\n".format(i + 1, 0x200 + 8 * i) for i in range(4)),
        encoding="utf-8",
    )
    plan = build_fault_plan(
        planned,
        CalibrationInputs(max_writes=4, trace_file=str(write_trace)),
        repo_root=ROOT,
    )
    assert plan.fault_points[0] == 0 and plan.torn_word_modes[0] == "untouched"
    row = _runtime_mode_recorder()(
        {
            "fault_at": 0,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
        },
        plan.torn_word_modes[0],
    )
    report = tmp_path / "report.json"
    report.write_text(
        json.dumps(
            {
                "profile": planned.name,
                "profile_path": str(profile_path),
                "summary": {"cut_rotation": plan.cut_rotation_summary},
                "runtime_sweep_results": [row],
            }
        ),
        encoding="utf-8",
    )

    target = resolve_debug_target(report=report, point="0", repo_root=ROOT)
    robot_vars, _base = build_debug_robot_vars(
        target,
        repo_root=ROOT,
        stop_at="recovery-reset",
        port=3333,
        ready_file=tmp_path / "ready.json",
        timeout_s=30,
    )
    values = dict(item.split(":", 1) for item in robot_vars)
    # Reloading the profile alone gives the scalar or the list, not the slice's choice.
    assert values["MRAM_TORN_WORD"] == "untouched"
    assert not values.get("MRAM_TORN_WORD_CHOICES")
    assert target.profile.fault_sweep.mram_torn_word == "untouched"
    assert target.profile.fault_sweep.cut_rotation is None

    # The row's own reproduction block, passed with the report, is the row.
    from debug_point import DebugError
    from report_points import reproduction

    block = json.dumps(reproduction(row))
    by_block = resolve_debug_target(report=report, reproduction=block, repo_root=ROOT)
    assert by_block.row == target.row
    assert by_block.profile.fault_sweep.mram_torn_word == "untouched"
    assert by_block.profile.fault_sweep.cut_rotation is None
    # A block no row of the rotated report carries cannot name its mode.
    other = json.dumps({"FAULT_POINTS_CSV": "3", "FAULT_TYPE_CSV": "w"})
    with pytest.raises(DebugError, match="without its report row"):
        resolve_debug_target(report=report, reproduction=other, repo_root=ROOT)
    if rotation_in_profile:
        with pytest.raises(DebugError, match="without its report row"):
            resolve_debug_target(reproduction=block, profile=profile_path, repo_root=ROOT)
    else:
        # The profile alone shows no rotation and replays as it is written.
        plain = resolve_debug_target(reproduction=block, profile=profile_path, repo_root=ROOT)
        assert plain.row is None



def test_point_mode_map_of_a_large_rotation_travels_in_a_file(tmp_path: Path) -> None:
    import ast
    import base64
    import hashlib
    import os

    from renode_runner import externalize_large_runtime_payloads
    from sweep import _torn_word_point_modes_robot_var

    writes = 30000
    entries = [(point, "w") for point in range(writes)]
    kept, modes, _summary = rotate_operation_cuts(
        entries, count=3, index=1, modes=["untouched", "uncorrectable", "corrupted"]
    )
    point_modes = {
        "program:{}".format(point): mode for (point, _type), mode in zip(kept, modes)
    }
    inline = _torn_word_point_modes_robot_var(point_modes)
    assert len(inline) > os.sysconf("SC_ARG_MAX") // 4  # far past one safe argument

    prepared = externalize_large_runtime_payloads(["FAULT_AT:0", inline], tmp_path)

    assert all(len(item) < 4096 for item in prepared)
    variables = dict(item.split(":", 1) for item in prepared)
    assert "TORN_WORD_POINT_MODES_B64" not in variables
    assert Path(variables["TORN_WORD_POINT_MODES_FILE"]).is_file()

    # The sweep runtime reads the same map back from the file.
    runtime = SCRIPTS / "run_runtime_fault_sweep.py"
    wanted = {"_load_runtime_json_payload", "_parse_torn_word_point_modes"}
    tree = ast.parse(runtime.read_text(encoding="utf-8"), filename=str(runtime))
    body = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in body} == wanted
    namespace = {
        "base64": base64,
        "hashlib": hashlib,
        "json": json,
        "get_optional_var": lambda name, default="": variables.get(name.upper(), default),
    }
    exec(compile(ast.Module(body=body, type_ignores=[]), str(runtime), "exec"), namespace)
    loaded = namespace["_parse_torn_word_point_modes"](
        "",
        payload=namespace["_load_runtime_json_payload"](
            "torn_word_point_modes_b64", "torn_word_point_modes_file", "torn-word point modes"
        ),
    )
    assert loaded == {
        ("program", point): mode for (point, _type), mode in zip(kept, modes)
    }
    assert len(loaded) == writes


def _exact_program_trace(tmp_path: Path, name: str, shift: int = 0) -> str:
    """An exact program trace file written by the runtime's own row format."""
    path = tmp_path / "{}_programs.csv".format(name)
    path.write_text(
        "write_index,program_address,offset,width,intended_hex,"
        "pre_program_hex,post_program_hex,faulted\n"
        + "".join(
            "{},0x{:08X},{},8,{},{},{},false\n".format(
                index + 1,
                0x10000000 + 0x100 + 8 * index + shift,
                0x100 + 8 * index + shift,
                "11" * 8,
                "ff" * 8,
                "11" * 8,
            )
            for index in range(3)
        ),
        encoding="utf-8",
    )
    return str(path)


def test_rotation_identity_covers_an_exact_only_program_trace(tmp_path: Path) -> None:
    def digest(shift):
        calibration = CalibrationInputs(
            max_writes=3, program_trace_file=_exact_program_trace(tmp_path, "s%d" % shift, shift)
        )
        profile = load_profile(
            _write_profile(tmp_path, "  cut_rotation: { count: 3, index: 0 }\n"),
            strict=True,
        )
        profile.fault_sweep.include_erase_fault_points = False
        plan = build_fault_plan(profile, calibration, repo_root=tmp_path)
        assert len(plan.cut_rotation_summary["operations_sha256"]["program"]) == 64
        return plan.cut_rotation_summary["plan_sha256"]

    assert digest(0) == digest(0)
    assert digest(0) != digest(128)


def test_rotation_without_a_calibration_trace_is_refused(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(tmp_path, "  cut_rotation: { count: 3, index: 0 }\n"), strict=True
    )
    with pytest.raises(ProfileError, match="needs the calibration trace of the erase and program"):
        build_fault_plan(
            profile,
            CalibrationInputs(max_writes=WRITES, total_erases=ERASES),
            repo_root=tmp_path,
        )


def _effective_override_args(**values):
    import argparse

    args = argparse.Namespace(
        torn_word_mode=None, rotation_count=None, rotation_index=None,
        evaluation_mode=None, robot_var=[],
    )
    for key, value in values.items():
        setattr(args, key, value)
    return args


def test_rotation_is_refused_with_marginal_operations_after_overrides(tmp_path: Path) -> None:
    from audit_bootloader import _apply_cli_profile_overrides

    profile = load_profile(
        ROOT / "examples" / "marginal_verify" / "profile.yaml", repo_root=ROOT
    )
    assert profile.fault_sweep.marginal_operations.enabled
    # The profile is valid by itself; the command line adds the list and the rotation.
    _apply_cli_profile_overrides(
        profile,
        _effective_override_args(
            torn_word_mode=["programmed,untouched"], rotation_count=2, rotation_index=0
        ),
        ROOT,
    )
    with pytest.raises(ProfileError, match="not supported with fault_sweep.marginal_operations"):
        build_fault_plan(profile, _trace_calibration(tmp_path, "marginal"), repo_root=ROOT)


def test_marginal_operation_rows_do_not_judge_a_cell(tmp_path: Path) -> None:
    reports = []
    for index in range(2):
        report = _report(
            tmp_path, index, count=2, profile={"modes": "[programmed, untouched]"}
        )
        for row in report["runtime_sweep_results"]:
            row["signals"]["marginal_operation"] = {"decayed_at": "retention"}
        reports.append(("run{}".format(index), report))
    plan = merge_payloads(reports)["plans"][0]
    assert plan["complete"] is False
    assert plan["kinds"]["program"]["judged"] == 0
    assert plan["runs"][0]["rows_outside_rotation"] == WRITES + ERASES


@pytest.mark.parametrize(
    ("overrides", "eval_mode", "message"),
    [
        ({}, "state", "requires evaluation mode 'execute'"),
        ({"robot_var": ["ENABLE_MACHINE_SNAPSHOTS:true"]}, "execute", "cannot be combined with --robot-var"),
    ],
)
def test_rotation_is_refused_for_settings_outside_its_identity(
    tmp_path: Path, overrides, eval_mode, message
) -> None:
    from audit_bootloader import _validate_pre_calibration_profile

    profile = load_profile(
        _write_profile(tmp_path, "  cut_rotation: { count: 3, index: 0 }\n"), strict=True
    )
    with pytest.raises(ProfileError, match=message):
        _validate_pre_calibration_profile(
            profile,
            tmp_path,
            eval_mode=eval_mode,
            strict=False,
            args=_effective_override_args(**overrides),
        )


def test_single_mode_rotation_records_its_mode_for_debug(tmp_path: Path) -> None:
    import yaml

    from audit_bootloader import _apply_cli_profile_overrides, _record_rotation_scalar_mode
    from debug_point import build_debug_robot_vars, resolve_debug_target

    source = ROOT / "examples" / "mram_ecc_record_recovery" / "profile_handled.yaml"
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    data["platform"] = str((ROOT / data["platform"]).resolve())
    data["bootloader"]["elf"] = str((ROOT / data["bootloader"]["elf"]).resolve())
    for name, rel in list((data.get("images") or {}).items()):
        data["images"][name] = str((ROOT / rel).resolve())
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert data["fault_sweep"]["mram_torn_word"] == "uncorrectable"

    planned = load_profile(profile_path, repo_root=ROOT)
    _apply_cli_profile_overrides(
        planned,
        _effective_override_args(torn_word_mode=["untouched"], rotation_count=2, rotation_index=0),
        ROOT,
    )
    write_trace = tmp_path / "writes.csv"
    write_trace.write_text(
        "write_index,flash_offset,value\n"
        + "".join("{},{},0x1\n".format(i + 1, 0x200 + 8 * i) for i in range(4)),
        encoding="utf-8",
    )
    plan = build_fault_plan(
        planned, CalibrationInputs(max_writes=4, trace_file=str(write_trace)), repo_root=ROOT
    )
    assert plan.cut_rotation_summary["scalar_mode"] == "untouched"
    assert plan.torn_word_modes is None
    # The runtime draws nothing for a single mode and leaves the row unmarked.
    rows = [
        _runtime_mode_recorder()(
            {"fault_at": 0, "fault_type": "w", "fault_injected": True,
             "boot_outcome": "success", "boot_slot": "exec", "signals": {}},
            None,
        )
    ]
    assert "mram_torn_word" not in rows[0]
    _record_rotation_scalar_mode(rows, planned, plan.cut_rotation_summary)
    assert rows[0]["mram_torn_word"] == "untouched"

    report = tmp_path / "report.json"
    report.write_text(
        json.dumps(
            {
                "profile": planned.name,
                "profile_path": str(profile_path),
                "summary": {"cut_rotation": plan.cut_rotation_summary},
                "runtime_sweep_results": rows,
            }
        ),
        encoding="utf-8",
    )
    target = resolve_debug_target(report=report, point="0", repo_root=ROOT)
    robot_vars, _base = build_debug_robot_vars(
        target, repo_root=ROOT, stop_at="recovery-reset", port=3333,
        ready_file=tmp_path / "ready.json", timeout_s=30,
    )
    assert dict(item.split(":", 1) for item in robot_vars)["MRAM_TORN_WORD"] == "untouched"
    assert target.profile.fault_sweep.mram_torn_word == "untouched"


def test_summary_cell_without_its_owning_run_is_refused(tmp_path: Path) -> None:
    kwargs = {"count": 2, "profile": {"modes": "untouched"}}
    summary = merge_payloads(
        [("run{}".format(i), _report(tmp_path, i, **kwargs)) for i in range(2)]
    )
    assert summary["complete"] is True

    orphaned = json.loads(json.dumps(summary))
    orphaned["plans"][0]["runs"] = [
        run for run in orphaned["plans"][0]["runs"] if run["index"] != 1
    ]
    with pytest.raises(CutCoverageError, match="is not among the summary's runs"):
        merge_payloads([("orphaned", orphaned)])

    # A summary of one run that lists only that run's cells still merges.
    partial = merge_payloads([("run0", _report(tmp_path, 0, **kwargs))])
    again = merge_payloads([("partial", json.loads(json.dumps(partial)))])
    assert again["complete"] is False
    assert again["plans"][0]["missing_runs"] == [1]


def _program_only_plan(tmp_path: Path, name: str, erase_after_writes, index: int = 0):
    """A rotation over program cuts only, in a campaign that also erases once."""
    write_trace = tmp_path / "{}_writes.csv".format(name)
    write_trace.write_text(
        "write_index,flash_offset,value\n"
        + "".join("{},{},0x1\n".format(i + 1, 512 + 8 * i) for i in range(4)),
        encoding="utf-8",
    )
    calibration = CalibrationInputs(max_writes=4, total_erases=1, trace_file=str(write_trace))
    if erase_after_writes is not None:
        erase_trace = tmp_path / "{}_erases.csv".format(name)
        erase_trace.write_text(
            "erase_index,flash_offset,erase_size,writes_at_this_point\n"
            "0,8192,4096,{}\n".format(erase_after_writes),
            encoding="utf-8",
        )
        calibration.erase_trace_file = str(erase_trace)
    profile = load_profile(
        _write_profile(
            tmp_path,
            "  cut_rotation: {{ count: 2, index: {} }}\n".format(index),
            modes="[untouched, uncorrectable]",
        ),
        strict=True,
    )
    profile.fault_sweep.include_erase_fault_points = False
    return build_fault_plan(profile, calibration, repo_root=tmp_path)


def test_rotation_identity_covers_erases_the_plan_does_not_cut(tmp_path: Path) -> None:
    # The same four programs; the one erase lies before the first program in
    # one campaign and between the first and second in the other.
    before = _program_only_plan(tmp_path, "before", 0).cut_rotation_summary
    between = _program_only_plan(tmp_path, "between", 1, index=1).cut_rotation_summary
    assert list(before["kinds"]) == ["program"] == list(between["kinds"])
    assert before["operations_sha256"]["program"] == between["operations_sha256"]["program"]
    assert before["operations_sha256"]["erase"] != between["operations_sha256"]["erase"]
    assert before["plan_sha256"] != between["plan_sha256"]
    assert _program_only_plan(tmp_path, "again", 0, index=1).cut_rotation_summary[
        "plan_sha256"
    ] == before["plan_sha256"]

    def report(summary):
        record_mode = _runtime_mode_recorder()
        rows = [
            record_mode(
                {
                    "fault_at": cut, "fault_type": "w", "fault_injected": True,
                    "boot_outcome": "success", "boot_slot": "exec",
                    "signals": {"trace_replay_mode": "python"},
                    "status": "cut_and_judged",
                },
                ["untouched", "uncorrectable"][(summary["index"] - cut) % 2],
            )
            for cut in summary["kinds"]["program"]["selected"]
        ]
        return {"profile": "rotated", "summary": {"cut_rotation": summary}, "runtime_sweep_results": rows}

    merged = merge_payloads([("slice0", report(before)), ("slice1", report(between))])
    assert merged["complete"] is False and len(merged["plans"]) == 2


def test_rotation_refuses_a_trace_that_does_not_reach_its_cuts(tmp_path: Path) -> None:
    profile = load_profile(
        _write_profile(tmp_path, "  cut_rotation: { count: 3, index: 0 }\n"), strict=True
    )
    profile.fault_sweep.include_erase_fault_points = False
    header_only = tmp_path / "empty_writes.csv"
    header_only.write_text("write_index,flash_offset,value\n", encoding="utf-8")
    with pytest.raises(ProfileError, match="the calibration trace holds 0 program operation"):
        build_fault_plan(
            profile,
            CalibrationInputs(max_writes=4, trace_file=str(header_only)),
            repo_root=tmp_path,
        )

    # A campaign that erases, with no erase trace saved, has an unknown history.
    with pytest.raises(ProfileError, match="needs the calibration trace of the erase operations"):
        _program_only_plan(tmp_path, "untraced", None)


def _plan_with_erase_trace(tmp_path: Path, name: str, erase_csv, total_erases: int, index: int = 0):
    """A rotation over the cuts of four programs; ``erase_csv`` is the saved erase trace, if any."""
    write_trace = tmp_path / "{}_writes.csv".format(name)
    write_trace.write_text(
        "write_index,flash_offset,value\n"
        + "".join("{},{},0x1\n".format(i + 1, 512 + 8 * i) for i in range(4)),
        encoding="utf-8",
    )
    calibration = CalibrationInputs(
        max_writes=4, total_erases=total_erases, trace_file=str(write_trace)
    )
    if erase_csv is not None:
        erase_trace = tmp_path / "{}_erases.csv".format(name)
        erase_trace.write_text(erase_csv, encoding="utf-8")
        calibration.erase_trace_file = str(erase_trace)
    profile = load_profile(
        _write_profile(
            tmp_path,
            "  cut_rotation: {{ count: 2, index: {} }}\n".format(index),
            modes="[untouched, uncorrectable]",
        ),
        strict=True,
    )
    profile.fault_sweep.include_erase_fault_points = False
    return build_fault_plan(profile, calibration, repo_root=tmp_path)


def test_rotation_refuses_an_erase_trace_that_does_not_cover_the_counted_erases(
    tmp_path: Path,
) -> None:
    header = "erase_index,flash_offset,erase_size,writes_at_this_point\n"
    # A campaign without erases needs no erase trace.
    no_erases = _plan_with_erase_trace(tmp_path, "none", None, 0).cut_rotation_summary
    assert list(no_erases["kinds"]) == ["program"]

    # One erase counted, and the saved file holds a header only: it would
    # hash as the campaign without erases.
    with pytest.raises(ProfileError, match=r"holds 0 erase operation\(s\) and calibration counted 1"):
        _plan_with_erase_trace(tmp_path, "header_only", header, 1, index=1)
    with pytest.raises(ProfileError, match=r"holds 1 erase operation\(s\) and calibration counted 2"):
        _plan_with_erase_trace(tmp_path, "one_of_two", header + "0,8192,4096,0\n", 2)
    # Erases that are not placed among the writes cannot order the history.
    with pytest.raises(ProfileError, match="position of every traced erase among the writes"):
        _plan_with_erase_trace(
            tmp_path, "unplaced", "erase_index,flash_offset,erase_size\n0,8192,4096\n", 1
        )
    # An erase placed after more writes than the program trace holds.
    with pytest.raises(ProfileError, match=r"after 9 write\(s\).*holds 4 program operation"):
        _plan_with_erase_trace(tmp_path, "beyond", header + "0,8192,4096,9\n", 1)

    complete = _plan_with_erase_trace(
        tmp_path, "complete", header + "0,8192,4096,1\n", 1
    ).cut_rotation_summary
    assert complete["plan_sha256"] != no_erases["plan_sha256"]


def test_rotation_identity_tells_stated_zero_reset_contents_from_omitted_ones(
    tmp_path: Path,
) -> None:
    from fault_plan import cut_rotation_campaign_sha256

    def campaign(region_fields: str) -> str:
        profile = load_profile(
            _write_profile(
                tmp_path,
                "  cut_rotation: { count: 2, index: 0 }\n",
                memory_extra=(
                    "  volatile_regions:\n"
                    "    - {name: latch, base: 0x20010000, size: 4" + region_fields + "}\n"
                ),
            ),
            strict=True,
        )
        return cut_rotation_campaign_sha256(profile, tmp_path)

    omitted = campaign("")
    assert campaign("") == omitted
    # The same reset bytes, but only the second profile gets the marker checks.
    assert campaign(", fill: 0") != omitted
    assert campaign(", fill: 0x5A") not in (omitted, campaign(", fill: 0"))


@pytest.mark.parametrize(
    ("memory_extra", "overrides", "message"),
    [
        ("", {"no_trace_replay": True}, "--no-trace-replay"),
        (
            "  retained_regions:\n    - {name: kept, base: 0x20000800, size: 4}\n",
            {},
            "memory.retained_regions",
        ),
        ("  vbat_present: false\n", {}, "memory.vbat_present"),
    ],
)
def test_rotation_is_refused_when_its_cuts_would_run_live(
    tmp_path: Path, memory_extra, overrides, message
) -> None:
    from audit_bootloader import _validate_pre_calibration_profile

    profile = load_profile(
        _write_profile(
            tmp_path, "  cut_rotation: { count: 3, index: 0 }\n", memory_extra=memory_extra
        ),
        strict=True,
    )
    with pytest.raises(ProfileError, match="cut rotation.*" + message):
        _validate_pre_calibration_profile(
            profile,
            tmp_path,
            eval_mode="execute",
            strict=False,
            args=_effective_override_args(**overrides),
        )


def test_rows_cut_live_do_not_judge_a_cell(tmp_path: Path) -> None:
    def reports(replay_mode):
        made = []
        for index in range(2):
            report = _report(
                tmp_path, index, count=2, profile={"modes": "[programmed, untouched]"}
            )
            for row in report["runtime_sweep_results"]:
                row["signals"]["trace_replay_mode"] = replay_mode
            made.append(("run{}".format(index), report))
        return made

    # Both slices carry one plan and every row was cut and judged, but each
    # cut ran live: nothing shows its operations were the calibrated ones.
    live = merge_payloads(reports("execute"))
    plan = live["plans"][0]
    assert len(live["plans"]) == 1 and live["complete"] is False
    assert plan["kinds"]["program"]["judged"] == 0 and plan["kinds"]["erase"]["judged"] == 0
    assert plan["runs"][0]["rows_cut_live"] == plan["runs"][0]["cells"] > 0
    assert plan["runs"][0]["unjudged_cells"] == plan["runs"][0]["cells"]
    assert "cut live" in render_text(live)

    for mode in ("python", "native"):
        replayed = merge_payloads(reports(mode))
        assert replayed["complete"] is True
        assert replayed["plans"][0]["runs"][0]["rows_cut_live"] == 0


def test_merge_command_refuses_a_summary_that_does_not_say_how_its_cells_were_cut(
    tmp_path: Path, capsys
) -> None:
    from tardigrade.cli import main

    def slices(replay_mode):
        paths = []
        for index in range(2):
            report = _report(
                tmp_path, index, count=2, profile={"modes": "[programmed, untouched]"}
            )
            for row in report["runtime_sweep_results"]:
                row["signals"]["trace_replay_mode"] = replay_mode
            path = tmp_path / "{}{}.json".format(replay_mode, index)
            path.write_text(json.dumps(report), encoding="utf-8")
            paths.append(path)
        return paths

    def run(*arguments):
        status = main(
            ["merge-cut-coverage", "--require-complete", "--output", *map(str, arguments)]
        )
        captured = capsys.readouterr()
        return status, captured.out, captured.err

    capsys.readouterr()
    live = slices("execute")
    status, out, _err = run(tmp_path / "live.json", *live)
    assert status == 1 and "cut live, not credited" in out

    # The summary of those two reports as the command wrote it while it
    # credited every cut-and-judged row: version 2, every cell judged, no
    # count of rows cut live.
    replayed = slices("python")
    status, _out, _err = run(tmp_path / "current.json", *replayed)
    assert status == 0
    saved = json.loads((tmp_path / "current.json").read_text(encoding="utf-8"))
    assert saved["complete"] is True
    saved["version"] = 2
    for plan in saved["plans"]:
        for entry in plan["runs"]:
            del entry["rows_cut_live"]
    earlier = tmp_path / "earlier.json"
    earlier.write_text(json.dumps(saved), encoding="utf-8")

    status, _out, err = run(tmp_path / "from_earlier.json", earlier)
    assert status == 2
    assert "version 2" in err and "merge the audit reports" in err
    assert not (tmp_path / "from_earlier.json").exists()
    # Beside the reports it was made from it is refused as well, not outvoted.
    status, _out, _err = run(tmp_path / "from_earlier.json", earlier, *live)
    assert status == 2

    # A summary of this version carries on from run to run.
    status, _out, _err = run(tmp_path / "half.json", replayed[0])
    assert status == 1
    assert json.loads((tmp_path / "half.json").read_text(encoding="utf-8"))["version"] == 3
    status, out, _err = run(tmp_path / "whole.json", tmp_path / "half.json", replayed[1])
    assert status == 0 and "2 of 2 runs merged, complete" in out
    # Its runs have to state their live rows.
    unstated = json.loads((tmp_path / "whole.json").read_text(encoding="utf-8"))
    del unstated["plans"][0]["runs"][0]["rows_cut_live"]
    with pytest.raises(CutCoverageError, match="malformed cut-coverage plan"):
        merge_payloads([("unstated", unstated)])


def test_runtime_refuses_a_rotated_run_whose_cuts_would_run_live(tmp_path: Path) -> None:
    import textwrap

    source = (SCRIPTS / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    start = source.index("        # Select run function: trace replay eliminates Phase 1 emulation.\n")
    end = source.index("        for idx, fp in enumerate(fault_points):\n", start)
    trace = tmp_path / "writes.csv"
    trace.write_text("write_index,flash_offset,value\n", encoding="utf-8")

    def select(kind, require, trace_path=str(trace), retained=()):
        namespace = {
            "backend": {"kind": kind},
            "evaluation_mode": "execute",
            "trace_file_bin_path": "",
            "trace_file_path": trace_path,
            "program_trace_file_path": "",
            "erase_trace_file_bin_path": "",
            "erase_trace_file_path": "",
            "retained_regions": list(retained),
            "vbat_present_config": None,
            "get_optional_var": lambda name, default="": (
                require if name == "require_trace_replay" else default
            ),
            "writeback_active": lambda: False,
            "log": lambda message: None,
            "run_trace_replay_fault": "replay",
            "run_state_fault": "state",
            "run_execute_fault": "live",
        }
        exec(compile(textwrap.dedent(source[start:end]), "runtime", "exec"), namespace)
        return namespace["run_fn"]

    # A run that is not rotated picks its path as before.
    assert select("mram", "false") == "replay"
    assert select("slow", "false") == "live"
    assert select("mram", "true") == "replay"
    # A controller-backed memory runs its cuts live; so does a missing trace
    # or retained RAM. A rotated run stops there.
    for kwargs in (
        {"kind": "slow"},
        {"kind": "mram", "trace_path": ""},
        {"kind": "mram", "retained": [{"base": 0x20000000, "size": 4}]},
    ):
        with pytest.raises(RuntimeError, match="cut rotation requires every cut state"):
            select(require="true", **kwargs)
