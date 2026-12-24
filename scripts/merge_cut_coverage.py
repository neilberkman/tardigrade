#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Merge the cut coverage of rotated audit runs into one cumulative summary.

A run made with ``fault_sweep.cut_rotation`` (or ``--rotation-count`` /
``--rotation-index``) takes one slice of a rotation. Its report records the
rotation under ``summary.cut_rotation`` and one row per fault point. This
module reads such reports, and summaries it wrote earlier, and reports for
each rotation which cells (program or erase cut, torn-word mode) have been
judged, which have findings, and which runs are still missing.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from fault_classification import (
    result_has_initial_timeout,
    result_is_infrastructure_error,
)
from fault_plan import (
    CUT_ROTATION_FAULT_TYPES,
    cut_rotation_kind,
    cut_rotation_plan_digest,
)
from point_counts import _is_skipped, _result_torn_word_mode
from replay_cross_check import _REPLAYED_TRACE_MODES

SUMMARY_KIND = "cut_coverage"
# Version 3 credits a cell only for cuts rebuilt from the calibration trace
# and counts the rows cut live per run; an earlier summary does not say how
# its cells were cut.
SUMMARY_VERSION = 3
# The mode key of a rotation whose profile lists no torn-word modes.
SINGLE_MODE = "default"
_FINDING_CATEGORIES = frozenset({"fault_finding", "invariant_violation"})


class CutCoverageError(ValueError):
    """An input is not a rotated audit report or a cut-coverage summary."""


def _plan_modes(listed_modes: Sequence[str], scalar_mode: Optional[str]) -> List[str]:
    """Mode keys of a rotation: its list, else the single mode in force."""
    return list(listed_modes) or [scalar_mode or SINGLE_MODE]


def _validated_identity(entry: Mapping[str, Any], cuts_key: str) -> Dict[str, Any]:
    """Parse a rotation's identity fields and check them against its digest.

    ``entry`` is ``summary.cut_rotation`` of a report (``cuts_key='kinds'``)
    or a plan of a cut-coverage summary (``cuts_key='cuts'``).
    """
    count = int(entry["count"])
    listed_modes = [str(mode) for mode in entry.get("modes") or ()]
    scalar_mode = entry.get("scalar_mode")
    scalar_mode = None if scalar_mode is None else str(scalar_mode)
    campaign = entry.get("campaign_sha256")
    campaign = None if campaign is None else str(campaign)
    cuts: Dict[str, List[int]] = {}
    recorded_operations = dict(entry.get("operations_sha256") or {})
    if set(recorded_operations) - set(CUT_ROTATION_FAULT_TYPES):
        raise ValueError("unknown operation kind in operations_sha256")
    # Both kinds, whichever the rotation cuts.
    operations: Dict[str, Optional[str]] = {
        kind: (
            None
            if recorded_operations.get(kind) is None
            else str(recorded_operations[kind])
        )
        for kind in sorted(CUT_ROTATION_FAULT_TYPES)
    }
    for kind, value in dict(entry[cuts_key]).items():
        kind = str(kind)
        if kind not in CUT_ROTATION_FAULT_TYPES:
            raise ValueError("unknown operation kind {!r}".format(kind))
        points = value["cuts"] if cuts_key == "kinds" else value
        cuts[kind] = [int(point) for point in points]
        if sorted(set(cuts[kind])) != cuts[kind]:
            raise ValueError("{} cuts are not sorted and unique".format(kind))
    if not any(cuts.values()):
        raise ValueError("the rotation has no program or erase cut")
    if count < 1 or count < max(1, len(listed_modes)):
        raise ValueError("invalid run count")
    if len(set(listed_modes)) != len(listed_modes):
        raise ValueError("duplicate torn-word modes")
    recorded = str(entry["plan_sha256"])
    expected = cut_rotation_plan_digest(
        count,
        listed_modes,
        cuts,
        scalar_mode=scalar_mode,
        campaign_sha256=campaign,
        operations_by_kind=operations,
    )
    if expected != recorded:
        raise ValueError(
            "plan_sha256 does not match the campaign, cuts and modes recorded with it"
        )
    return {
        "plan_sha256": recorded,
        "count": count,
        "modes": listed_modes,
        "scalar_mode": None if listed_modes else scalar_mode,
        "campaign_sha256": campaign,
        "cuts": cuts,
        "operations_sha256": operations,
    }


def _validated_rotation(rotation: Any, source: str) -> Dict[str, Any]:
    if not isinstance(rotation, Mapping):
        raise CutCoverageError(
            "{}: no summary.cut_rotation; the run was not made with a cut "
            "rotation".format(source)
        )
    try:
        identity = _validated_identity(rotation, "kinds")
        index = int(rotation["index"])
        if not 0 <= index < identity["count"]:
            raise ValueError("index outside the run count")
    except (KeyError, TypeError, ValueError) as exc:
        raise CutCoverageError(
            "{}: malformed summary.cut_rotation: {}".format(source, exc)
        )
    identity["index"] = index
    return identity


def _plan_for(
    plans: Dict[str, Dict[str, Any]], identity: Mapping[str, Any], profile: Any
) -> Dict[str, Any]:
    plan = plans.get(identity["plan_sha256"])
    if plan is None:
        plan = {
            "plan_sha256": identity["plan_sha256"],
            "profile": profile,
            "count": int(identity["count"]),
            "modes": list(identity["modes"]),
            "scalar_mode": identity["scalar_mode"],
            "campaign_sha256": identity["campaign_sha256"],
            "cuts": {kind: list(points) for kind, points in identity["cuts"].items()},
            "operations_sha256": dict(identity["operations_sha256"]),
            "runs": {},
            "judged": set(),
            "findings": set(),
            "unjudged": set(),
        }
        plans[identity["plan_sha256"]] = plan
    return plan


def _run_cells(plan: Mapping[str, Any], index: int) -> set:
    """The (kind, cut, mode) cells that run ``index`` of the rotation takes."""
    count = int(plan["count"])
    modes = _plan_modes(plan["modes"], plan["scalar_mode"])
    cells = set()
    for kind, points in plan["cuts"].items():
        for position, point in enumerate(points):
            mode_position = (index - position) % count
            if mode_position < len(modes):
                cells.add((kind, int(point), modes[mode_position]))
    return cells


def _all_cells(plan: Mapping[str, Any]) -> set:
    modes = _plan_modes(plan["modes"], plan["scalar_mode"])
    return {
        (kind, int(point), mode)
        for kind, points in plan["cuts"].items()
        for point in points
        for mode in modes
    }


def _note_run(
    plan: Dict[str, Any], index: int, reports: int, outside: int, live: int
) -> None:
    run = plan["runs"].setdefault(
        int(index),
        {"index": int(index), "reports": 0, "rows_outside_rotation": 0, "rows_cut_live": 0},
    )
    run["reports"] += int(reports)
    run["rows_outside_rotation"] += int(outside)
    run["rows_cut_live"] += int(live)


def _add_report(
    plans: Dict[str, Dict[str, Any]], payload: Mapping[str, Any], source: str
) -> None:
    summary = payload.get("summary")
    rotation = _validated_rotation(
        summary.get("cut_rotation") if isinstance(summary, Mapping) else None, source
    )
    rows = payload.get("runtime_sweep_results")
    if not isinstance(rows, list):
        raise CutCoverageError("{}: no runtime_sweep_results rows".format(source))
    plan = _plan_for(plans, rotation, payload.get("profile"))
    index = rotation["index"]
    expected = _run_cells(plan, index)
    mode_of = {(kind, point): mode for kind, point, mode in expected}
    # A cell is judged in this run only when every row that cut it was judged.
    cell_rows: Dict[Tuple[str, int, str], List[bool]] = {}
    cell_findings: set = set()
    outside = 0
    live = 0
    for row in rows:
        if not isinstance(row, Mapping) or row.get("is_control"):
            continue
        # Only the mechanism the rotation divides credits a cell; another
        # fault type at the same operation index is a different experiment.
        kind = cut_rotation_kind(row.get("fault_type"))
        try:
            point = int(row.get("fault_at"))
        except (TypeError, ValueError):
            kind = None
            point = -1
        mode = mode_of.get((kind, point))
        signals = row.get("signals")
        if (
            mode is None
            # A rotated run records the mode that cut each row, also when the
            # profile lists none; a row without it was not made by one.
            or (plan["modes"] or plan["scalar_mode"]) and _result_torn_word_mode(row) != mode
            # A marginal operation completes and decays: not a torn cut.
            or isinstance(signals, Mapping) and signals.get("marginal_operation")
        ):
            outside += 1
            continue
        # The plan's identity is the calibrated operations. Only a cut state
        # rebuilt from the calibration trace is known to follow them; a cut
        # that ran live may have interrupted other operations.
        replayed = (
            isinstance(signals, Mapping)
            and str(signals.get("trace_replay_mode") or "").strip().lower()
            in _REPLAYED_TRACE_MODES
        )
        if not replayed:
            live += 1
        judged = bool(
            replayed
            and not result_is_infrastructure_error(dict(row))
            and not result_has_initial_timeout(dict(row))
            and not _is_skipped(row)
            and row.get("fault_injected") is True
            and str(row.get("status") or "cut_and_judged").strip().lower()
            == "cut_and_judged"
        )
        cell = (kind, point, mode)
        cell_rows.setdefault(cell, []).append(judged)
        if judged and row.get("failure_category") in _FINDING_CATEGORIES:
            cell_findings.add(cell)
    for cell, verdicts in cell_rows.items():
        if all(verdicts):
            plan["judged"].add(cell)
        elif cell not in plan["judged"]:
            plan["unjudged"].add(cell)
    plan["unjudged"] -= plan["judged"]
    plan["findings"] |= cell_findings
    _note_run(plan, index, 1, outside, live)


def _add_summary(
    plans: Dict[str, Dict[str, Any]], payload: Mapping[str, Any], source: str
) -> None:
    if payload.get("version") != SUMMARY_VERSION:
        raise CutCoverageError(
            "{}: cut-coverage summary version {!r} is not version {}, the only "
            "one whose cells are known to be judged on cuts rebuilt from the "
            "calibration trace; merge the audit reports it was made from "
            "again".format(source, payload.get("version"), SUMMARY_VERSION)
        )
    if not isinstance(payload.get("plans"), list):
        raise CutCoverageError("{}: unsupported cut-coverage summary".format(source))
    for entry in payload["plans"]:
        try:
            plan = _plan_for(
                plans, _validated_identity(entry, "cuts"), entry.get("profile")
            )
            cells = _all_cells(plan)
            for field in ("judged", "findings", "unjudged"):
                for kind, by_mode in dict(entry.get(field) or {}).items():
                    for mode, points in dict(by_mode).items():
                        for point in points:
                            cell = (str(kind), int(point), str(mode))
                            if cell not in cells:
                                raise ValueError(
                                    "{} lists {} cut {} under mode {!r}, which is "
                                    "not a cell of the rotation".format(
                                        field, kind, point, mode
                                    )
                                )
                            plan[field].add(cell)
            listed_runs = set()
            for run in entry.get("runs") or ():
                index = int(run["index"])
                if not 0 <= index < plan["count"]:
                    raise ValueError("run index {} outside the run count".format(index))
                listed_runs.add(index)
                _note_run(
                    plan,
                    index,
                    int(run.get("reports", 0)),
                    int(run.get("rows_outside_rotation", 0)),
                    int(run["rows_cut_live"]),
                )
            # Every cell the summary lists belongs to exactly one run, and
            # that run has to be among the ones the summary reports.
            owned = set()
            for index in listed_runs:
                owned |= _run_cells(plan, index)
            for field in ("judged", "findings", "unjudged"):
                for kind, by_mode in dict(entry.get(field) or {}).items():
                    for mode, points in dict(by_mode).items():
                        for point in points:
                            if (str(kind), int(point), str(mode)) not in owned:
                                raise ValueError(
                                    "{} lists {} cut {} under mode {!r}, but the "
                                    "run that takes it is not among the "
                                    "summary's runs".format(field, kind, point, mode)
                                )
            if not plan["findings"] <= plan["judged"]:
                raise ValueError("a finding is listed for a cell that was not judged")
            plan["unjudged"] -= plan["judged"]
        except (KeyError, TypeError, ValueError) as exc:
            raise CutCoverageError(
                "{}: malformed cut-coverage plan: {}".format(source, exc)
            )


def _render_plan(plan: Mapping[str, Any]) -> Dict[str, Any]:
    count = int(plan["count"])
    modes = _plan_modes(plan["modes"], plan["scalar_mode"])
    cells = _all_cells(plan)
    missing = cells - plan["judged"]

    def rendered(selected: set) -> Dict[str, Dict[str, List[int]]]:
        grouped: Dict[str, Dict[str, List[int]]] = {}
        for kind, point, mode in sorted(selected):
            grouped.setdefault(kind, {}).setdefault(mode, []).append(point)
        return grouped

    def tally(selected: set, kind: str, mode: Optional[str] = None) -> int:
        return sum(
            1
            for cell_kind, _point, cell_mode in selected
            if cell_kind == kind and (mode is None or cell_mode == mode)
        )

    kinds: Dict[str, Any] = {}
    for kind in sorted(plan["cuts"]):
        points = plan["cuts"][kind]
        kinds[kind] = {
            "cuts": len(points),
            "cells": len(points) * len(modes),
            "judged": tally(plan["judged"], kind),
            "missing": tally(missing, kind),
            "findings": tally(plan["findings"], kind),
            "modes": {
                mode: {
                    "judged": tally(plan["judged"], kind, mode),
                    "missing": tally(missing, kind, mode),
                    "findings": tally(plan["findings"], kind, mode),
                }
                for mode in modes
            },
        }
    runs = []
    for index in sorted(plan["runs"]):
        run_cells = _run_cells(plan, index)
        runs.append(
            dict(
                plan["runs"][index],
                cells=len(run_cells),
                # Counts follow the cumulative sets, so complementary retries
                # of one slice add up.
                judged_cells=len(run_cells & plan["judged"]),
                unjudged_cells=len(run_cells & plan["unjudged"]),
            )
        )
    return {
        "plan_sha256": plan["plan_sha256"],
        "profile": plan["profile"],
        "count": count,
        "modes": list(plan["modes"]),
        "scalar_mode": plan["scalar_mode"],
        "campaign_sha256": plan["campaign_sha256"],
        "complete": not missing,
        "missing_cells": len(missing),
        "missing_runs": [index for index in range(count) if index not in plan["runs"]],
        "runs": runs,
        "kinds": kinds,
        "cuts": {kind: list(points) for kind, points in sorted(plan["cuts"].items())},
        "operations_sha256": dict(sorted(plan["operations_sha256"].items())),
        "judged": rendered(plan["judged"]),
        "findings": rendered(plan["findings"]),
        "unjudged": rendered(plan["unjudged"]),
        "missing": rendered(missing),
    }


def merge_payloads(
    payloads: Iterable[Tuple[str, Mapping[str, Any]]]
) -> Dict[str, Any]:
    """Merge audit reports and cut-coverage summaries given as (source, payload)."""
    plans: Dict[str, Dict[str, Any]] = {}
    sources: List[str] = []
    for source, payload in payloads:
        if not isinstance(payload, Mapping):
            raise CutCoverageError("{}: expected a JSON object".format(source))
        if payload.get("kind") == SUMMARY_KIND:
            _add_summary(plans, payload, source)
        else:
            _add_report(plans, payload, source)
        sources.append(source)
    if not plans:
        raise CutCoverageError("no rotation runs to merge")
    rendered = [_render_plan(plans[digest]) for digest in sorted(plans)]
    return {
        "kind": SUMMARY_KIND,
        "version": SUMMARY_VERSION,
        "complete": all(plan["complete"] for plan in rendered),
        "inputs": len(sources),
        "plans": rendered,
    }


def merge_files(inputs: Sequence[Path], output: Optional[Path] = None) -> Dict[str, Any]:
    """Merge report and summary files; write the summary atomically when asked."""
    payloads = []
    for path in inputs:
        try:
            with Path(path).open(encoding="utf-8") as stream:
                payloads.append((str(path), json.load(stream)))
        except (OSError, ValueError) as exc:
            raise CutCoverageError("{}: cannot read JSON: {}".format(path, exc))
    merged = merge_payloads(payloads)
    if output is not None:
        output = Path(output)
        handle, temporary = tempfile.mkstemp(
            prefix=output.name + ".", suffix=".tmp", dir=str(output.parent)
        )
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                json.dump(merged, stream, indent=2, sort_keys=True)
                stream.write("\n")
            os.replace(temporary, str(output))
        except BaseException:
            if os.path.exists(temporary):
                os.unlink(temporary)
            raise
    return merged


def render_text(merged: Mapping[str, Any]) -> str:
    """One line per rotation and kind, for the command's standard output."""
    lines = []
    for plan in merged["plans"]:
        lines.append(
            "rotation {} ({}): {} of {} runs merged, {}".format(
                plan["plan_sha256"][:12],
                plan["profile"] or "unnamed profile",
                len(plan["runs"]),
                plan["count"],
                "complete"
                if plan["complete"]
                else "{} cell(s) not judged, missing runs: {}".format(
                    plan["missing_cells"],
                    ", ".join(str(index) for index in plan["missing_runs"]) or "none",
                ),
            )
        )
        for kind, row in plan["kinds"].items():
            lines.append(
                "  {}: {} of {} cells judged, {} with findings".format(
                    kind, row["judged"], row["cells"], row["findings"]
                )
            )
        for run in plan["runs"]:
            if run.get("rows_cut_live"):
                lines.append(
                    "  run {}: {} row(s) cut live, not credited".format(
                        run["index"], run["rows_cut_live"]
                    )
                )
    return "\n".join(lines)
