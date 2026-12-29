# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Pure helpers for sampled live validation of trace-replayed cuts."""

from __future__ import division

from recovery_state import RecoveryStateError, completed_writes_before_cut


class ReplayCrossCheckError(ValueError):
    pass


_TRACE_REPLAY_WRITE_BASE_CODES = frozenset(("w",))
_TRACE_REPLAY_ERASE_BASE_CODES = frozenset(("e", "a"))
_REPLAYED_TRACE_MODES = frozenset(("native", "python"))
TRACE_REPLAY_CROSS_CHECK_FIELD_TYPES = {
    "first": "bool",
    "last": "bool",
    "every_sampled": "int (>= 0)",
    "every": "int (>= 0)",
}


def _normalize_cut_kind(kind):
    if kind is None:
        return None
    text = str(kind).strip().lower()
    if text in ("erase", "e", "a"):
        return "erase"
    if text in ("program", "write", "w", "b", "s", "r", "d", "l", "g", "x"):
        return "program"
    return text or None


def replay_cross_check_selected(
    fault_at, every, cut_kind=None, selected_cuts=None
):
    """Select cuts independently of batch boundaries and worker ordering."""

    fault_at = int(fault_at)
    every = int(every)
    if every < 0:
        raise ReplayCrossCheckError("cross-check interval must be non-negative")
    if selected_cuts is not None:
        if fault_at < 0:
            return False
        if isinstance(selected_cuts, dict):
            normalized = _normalize_cut_kind(cut_kind) or "program"
            if normalized == "erase":
                candidates = selected_cuts.get("erase")
            else:
                candidates = selected_cuts.get("program")
                if candidates is None:
                    candidates = selected_cuts.get("write")
            if candidates is None:
                return False
            return fault_at in candidates
        return fault_at in selected_cuts
    return every > 0 and fault_at >= 0 and fault_at % every == 0


def _config_attr(config, key):
    if config is None:
        return None
    if isinstance(config, dict):
        return config.get(key)
    return getattr(config, key, None)


def _select_kind_cross_checks(
    cuts, effective_every, cfg_first, cfg_last, cfg_every_sampled, cfg_every
):
    position_mode = (
        cfg_first is not None
        or cfg_last is not None
        or cfg_every_sampled is not None
    )
    if not cuts:
        return [], [], False

    if position_mode:
        positions = set()
        if cfg_every_sampled is not None and int(cfg_every_sampled) > 0:
            step = int(cfg_every_sampled)
            for pos in range(0, len(cuts), step):
                positions.add(pos)
        if cfg_first is True:
            positions.add(0)
        if cfg_last is True:
            positions.add(len(cuts) - 1)
        if cfg_every is not None and int(cfg_every) > 0:
            every_val = int(cfg_every)
            for pos, cut_index in enumerate(cuts):
                if cut_index >= 0 and cut_index % every_val == 0:
                    positions.add(pos)
        if cfg_first is False:
            positions.discard(0)
        if cfg_last is False:
            positions.discard(len(cuts) - 1)
        ordered_positions = sorted(positions)
        return [cuts[pos] for pos in ordered_positions], ordered_positions, False

    if effective_every <= 0:
        return [], [], False

    ordered_positions = []
    for pos, cut_index in enumerate(cuts):
        if cut_index >= 0 and cut_index % effective_every == 0:
            ordered_positions.append(pos)
    ordered_indices = [cuts[pos] for pos in ordered_positions]

    fallback_added = False
    has_later_candidate = any(cut_index > 0 for cut_index in cuts)
    has_later_selected = any(cut_index > 0 for cut_index in ordered_indices)
    if has_later_candidate and not has_later_selected:
        for pos in range(len(cuts) - 1, -1, -1):
            if cuts[pos] > 0:
                ordered_positions.append(pos)
                ordered_positions = sorted(set(ordered_positions))
                ordered_indices = [cuts[p] for p in ordered_positions]
                fallback_added = True
                break
    return ordered_indices, ordered_positions, fallback_added


def select_replay_cross_check_cuts(
    fault_points, fault_types_list=None, every=100, config=None
):
    """Select trace-replay cross-check cuts per operation kind for a fault plan.

    Supports position-based selection via ``config`` (``first``, ``last``,
    ``every_sampled``, and optional ``every``) as well as interval-based
    selection (``every``). Under the default interval rule, whenever a kind
    contains planned cuts after index 0 and none of those later cuts matches
    ``index % every == 0`` (as commonly happens under ``--max-cuts`` sampling),
    the final planned cut with ``index > 0`` is added so live cross-checks
    always validate trace reconstruction after completed operations.
    """

    cfg_first = _config_attr(config, "first")
    cfg_last = _config_attr(config, "last")
    cfg_every_sampled = _config_attr(config, "every_sampled")
    cfg_every = _config_attr(config, "every")

    if cfg_first is not None and not isinstance(cfg_first, bool):
        raise ReplayCrossCheckError("cross-check 'first' must be a boolean")
    if cfg_last is not None and not isinstance(cfg_last, bool):
        raise ReplayCrossCheckError("cross-check 'last' must be a boolean")
    if cfg_every_sampled is not None:
        if isinstance(cfg_every_sampled, bool):
            raise ReplayCrossCheckError(
                "cross-check 'every_sampled' must be a non-negative integer"
            )
        cfg_every_sampled = int(cfg_every_sampled)
        if cfg_every_sampled < 0:
            raise ReplayCrossCheckError(
                "cross-check 'every_sampled' must be a non-negative integer"
            )
    if cfg_every is not None:
        if isinstance(cfg_every, bool):
            raise ReplayCrossCheckError(
                "cross-check 'every' must be a non-negative integer"
            )
        cfg_every = int(cfg_every)
        if cfg_every < 0:
            raise ReplayCrossCheckError(
                "cross-check 'every' must be a non-negative integer"
            )

    if isinstance(every, bool):
        raise ReplayCrossCheckError("cross-check interval must be non-negative")
    effective_every = int(cfg_every) if cfg_every is not None else int(every)
    if effective_every < 0:
        raise ReplayCrossCheckError("cross-check interval must be non-negative")

    if fault_types_list is None:
        effective_types = ["w"] * len(fault_points)
    else:
        effective_types = list(fault_types_list)

    program_cuts = []
    program_seen = set()
    erase_cuts = []
    erase_seen = set()
    for point, fault_type in zip(fault_points, effective_types):
        try:
            idx = int(point)
        except (TypeError, ValueError):
            continue
        if idx < 0:
            continue
        base_ft = str(fault_type or "w").split(":", 1)[0].strip().lower()
        if base_ft in _TRACE_REPLAY_ERASE_BASE_CODES:
            if idx not in erase_seen:
                erase_seen.add(idx)
                erase_cuts.append(idx)
        elif base_ft in _TRACE_REPLAY_WRITE_BASE_CODES:
            if idx not in program_seen:
                program_seen.add(idx)
                program_cuts.append(idx)

    prog_indices, prog_positions, prog_fallback = _select_kind_cross_checks(
        program_cuts,
        effective_every,
        cfg_first,
        cfg_last,
        cfg_every_sampled,
        cfg_every,
    )
    erase_indices, erase_positions, erase_fallback = _select_kind_cross_checks(
        erase_cuts,
        effective_every,
        cfg_first,
        cfg_last,
        cfg_every_sampled,
        cfg_every,
    )

    position_mode = (
        cfg_first is not None
        or cfg_last is not None
        or cfg_every_sampled is not None
    )
    if position_mode:
        mode = "position"
    elif effective_every <= 0:
        mode = "disabled"
    elif prog_fallback or erase_fallback:
        mode = "interval_with_later_cut_fallback"
    else:
        mode = "interval"

    return {
        "mode": mode,
        "fallback_added": bool(prog_fallback or erase_fallback),
        "program": prog_indices,
        "erase": erase_indices,
        "program_positions": prog_positions,
        "erase_positions": erase_positions,
        "config": {
            "every": effective_every,
            "first": cfg_first,
            "last": cfg_last,
            "every_sampled": cfg_every_sampled,
        },
    }


def summarize_checked_replay_cross_check_indices(results):
    """Return sorted checked and not-run cross-check cut indices per kind."""

    checked = {"program": [], "erase": []}
    not_run = {"program": [], "erase": []}
    seen_checked = {"program": set(), "erase": set()}
    seen_not_run = {"program": set(), "erase": set()}
    for result in results or ():
        if not isinstance(result, dict):
            continue
        check = result.get("trace_replay_cross_check")
        if not isinstance(check, dict):
            continue
        cut = check.get("cut") if isinstance(check.get("cut"), dict) else {}
        raw_kind = cut.get("kind") or result.get("operation_kind") or result.get("fault_type")
        kind = _normalize_cut_kind(raw_kind) or "program"
        if kind not in ("program", "erase"):
            kind = "program"
        raw_index = cut.get("index")
        if raw_index is None:
            raw_index = result.get("fault_at")
        try:
            idx = int(raw_index)
        except (TypeError, ValueError):
            continue
        if check.get("checked") is True:
            if idx not in seen_checked[kind]:
                seen_checked[kind].add(idx)
                checked[kind].append(idx)
        elif check.get("checked") is False:
            if idx not in seen_not_run[kind]:
                seen_not_run[kind].add(idx)
                not_run[kind].append(idx)
    checked["program"].sort()
    checked["erase"].sort()
    not_run["program"].sort()
    not_run["erase"].sort()
    return {"checked": checked, "not_run": not_run}


def _not_run_infrastructure_reason(row):
    """Return the not-run infrastructure reason for a synthetic unreached row, or None."""
    if not isinstance(row, dict):
        return None
    error_kind = str(row.get("error_kind") or "").strip()
    if error_kind == "sweep_deadline_exceeded":
        return "sweep_deadline_exceeded"
    signals = row.get("signals")
    has_exec_signals = isinstance(signals, dict) and bool(signals)
    if (
        row.get("fault_injected") is False
        and (
            row.get("infrastructure_error") is True
            or row.get("timeout") is True
            or str(row.get("boot_outcome") or "").strip().lower()
            in ("infra_error", "timeout")
        )
        and not has_exec_signals
    ):
        return error_kind or str(row.get("boot_outcome") or "infra_error").strip()
    return None


def _cross_check_cut_entry(record, reason=None):
    entry = {
        "kind": record["kind"],
        "index": record["index"],
        "fault_type": record["fault_type"],
    }
    if reason is not None:
        entry["reason"] = reason
    return entry


def _cross_check_cut_labels(entries):
    labels = []
    for item in entries:
        label = "{}:{}".format(item["kind"], item["index"])
        if label not in labels:
            labels.append(label)
    return ", ".join(labels)


def evaluate_replay_cross_check_summary(results, cross_check_plan=None):
    """Evaluate trace-replay cross-check counts and fail-closed completeness.

    When trace replay produced at least one replayed cut (``signals.trace_replay_mode``
    in ``('native', 'python')``), every cut selected by ``cross_check_plan`` must
    record ``trace_replay_cross_check.checked is True``. Missing cross-checks and
    cross-checks skipped because of an exceeded point budget are reported under
    distinct named reasons. When no cut was replayed, cross-checks are reported as
    ``not_applicable`` rather than missing.

    Rows are accounted for one by one. Two rows can share a cut (an
    ``interrupted_erase`` and a ``multi_sector_atomicity`` point at the same
    erase index are both cross-checked as ``erase:<index>``); each one lands in
    exactly one of matched, ``failed_cuts``, ``point_budget_skipped_cuts``,
    ``deadline_skipped_cuts`` or ``missing_cuts``, with its ``fault_type``, so
    ``selected`` equals ``checked`` plus the three not-checked lists and
    ``failed`` equals ``len(failed_cuts)``.
    """

    non_control = [
        row for row in (results or ())
        if isinstance(row, dict) and not row.get("is_control")
    ]
    selected_program = []
    selected_erase = []
    if isinstance(cross_check_plan, dict):
        selected_program = [int(i) for i in (cross_check_plan.get("program") or ())]
        selected_erase = [int(i) for i in (cross_check_plan.get("erase") or ())]
    selected_pairs = (
        [("program", idx) for idx in selected_program]
        + [("erase", idx) for idx in selected_erase]
    )
    selected_keys = set(selected_pairs)

    replayed_cuts = 0
    cross_check_results_present = False
    # One record per row that ran, skipped or owed a cross-check.
    records = []

    for row in non_control:
        signals = row.get("signals")
        replay_mode = (
            str(signals.get("trace_replay_mode") or "").strip().lower()
            if isinstance(signals, dict)
            else ""
        )
        if replay_mode in _REPLAYED_TRACE_MODES:
            replayed_cuts += 1

        try:
            row_idx = int(row.get("fault_at"))
        except (TypeError, ValueError):
            row_idx = None
        not_run_reason = _not_run_infrastructure_reason(row)

        check = row.get("trace_replay_cross_check")
        if isinstance(check, dict):
            cross_check_results_present = True
            raw_kind = row.get("operation_kind") or row.get("fault_type")
            row_kind = _normalize_cut_kind(raw_kind) or "program"
            if row_kind not in ("program", "erase"):
                row_kind = "program"
            cut = check.get("cut") if isinstance(check.get("cut"), dict) else {}
            check_kind = _normalize_cut_kind(cut.get("kind")) or row_kind
            if check_kind not in ("program", "erase"):
                check_kind = "program"
            check_idx = cut.get("index")
            if check_idx is None:
                check_idx = row_idx
            try:
                check_idx = int(check_idx)
            except (TypeError, ValueError):
                check_idx = None
            reason = None
            if check.get("checked") is True:
                outcome = "matched" if check.get("matched") is True else "failed"
            elif (
                check.get("checked") is False
                and str(check.get("skipped_reason") or "").strip()
                == "point_budget_exceeded"
            ):
                outcome = "point_budget_exceeded"
                reason = "point_budget_exceeded"
            elif not_run_reason:
                outcome = "not_run"
                reason = not_run_reason
            else:
                outcome = "missing"
            records.append({
                "kind": check_kind,
                "index": check_idx,
                "fault_type": cut.get("fault_type") or row.get("fault_type"),
                "outcome": outcome,
                "reason": reason,
            })
            continue

        # A row without a record owes a cross-check only when the plan
        # selected its cut, and the plan is built from these codes alone.
        base_code = str(row.get("fault_type") or "w").split(":", 1)[0].strip().lower()
        if base_code in _TRACE_REPLAY_ERASE_BASE_CODES:
            row_kind = "erase"
        elif base_code in _TRACE_REPLAY_WRITE_BASE_CODES:
            row_kind = "program"
        else:
            continue
        if row_idx is None or (row_kind, row_idx) not in selected_keys:
            continue
        reason = None
        if row.get("point_budget_exceeded") is True:
            outcome = "point_budget_exceeded"
            reason = "point_budget_exceeded"
        elif not_run_reason:
            outcome = "not_run"
            reason = not_run_reason
        else:
            outcome = "missing"
        records.append({
            "kind": row_kind,
            "index": row_idx,
            "fault_type": row.get("fault_type"),
            "outcome": outcome,
            "reason": reason,
        })

    observed_indices = summarize_checked_replay_cross_check_indices(non_control)

    has_not_run_selected = any(
        record["outcome"] == "not_run"
        and (record["kind"], record["index"]) in selected_keys
        for record in records
    )

    if (
        replayed_cuts == 0
        and not cross_check_results_present
        and not has_not_run_selected
    ):
        return {
            "applicable": False,
            "status": "not_applicable",
            "reason": "no_replayed_cuts",
            "replayed_cuts": 0,
            "selected": 0,
            "checked": 0,
            "matched": 0,
            "failed": 0,
            "selected_indices": {"program": [], "erase": []},
            "checked_indices": observed_indices["checked"],
            "not_run_indices": observed_indices["not_run"],
            "missing_cuts": [],
            "point_budget_skipped_cuts": [],
            "deadline_skipped_cuts": [],
            "failed_cuts": [],
            "error_kind": None,
            "error": None,
        }

    # Selected cuts first, in plan order, then cross-checks recorded for cuts
    # the plan did not name.  A selected cut with no row at all is missing.
    ordered = []
    for pair in selected_pairs:
        own = [
            record for record in records
            if (record["kind"], record["index"]) == pair
        ]
        if not own:
            own = [{
                "kind": pair[0],
                "index": pair[1],
                "fault_type": None,
                "outcome": "missing",
                "reason": None,
            }]
        ordered.extend(own)
    ordered.extend(
        record for record in records
        if (record["kind"], record["index"]) not in selected_keys
    )

    matched_total = 0
    failed_cuts = []
    missing_cuts = []
    point_budget_skipped_cuts = []
    deadline_skipped_cuts = []
    for record in ordered:
        if record["outcome"] == "matched":
            matched_total += 1
        elif record["outcome"] == "failed":
            failed_cuts.append(_cross_check_cut_entry(record))
        elif record["outcome"] == "point_budget_exceeded":
            point_budget_skipped_cuts.append(
                _cross_check_cut_entry(record, record["reason"])
            )
        elif record["outcome"] == "not_run":
            deadline_skipped_cuts.append(
                _cross_check_cut_entry(record, record["reason"])
            )
        else:
            missing_cuts.append(_cross_check_cut_entry(record))
    failed_total = len(failed_cuts)
    checked_total = matched_total + failed_total

    error_kind = None
    error = None
    if failed_cuts:
        status = "failed"
        error_kind = "trace_replay_cross_check_failed"
        error = (
            "trace_replay_cross_check_failed: trace-replay cross-check "
            "failed for selected cut(s): {}".format(
                _cross_check_cut_labels(failed_cuts)
            )
        )
    elif missing_cuts:
        status = "missing"
        error_kind = "trace_replay_cross_check_missing"
        error = (
            "trace_replay_cross_check_missing: configured trace-replay "
            "cross-check did not run for selected cut(s): {}".format(
                _cross_check_cut_labels(missing_cuts)
            )
        )
    elif point_budget_skipped_cuts:
        status = "point_budget_exceeded"
        error_kind = "trace_replay_cross_check_point_budget_exceeded"
        error = (
            "trace_replay_cross_check_point_budget_exceeded: configured "
            "trace-replay cross-check skipped due to exceeded point "
            "budget for cut(s): {}".format(
                _cross_check_cut_labels(point_budget_skipped_cuts)
            )
        )
    elif deadline_skipped_cuts:
        labels = _cross_check_cut_labels(deadline_skipped_cuts)
        if any(
            item.get("reason") == "sweep_deadline_exceeded"
            for item in deadline_skipped_cuts
        ):
            status = "sweep_deadline_exceeded"
            error_kind = "trace_replay_cross_check_sweep_deadline_exceeded"
            error = (
                "trace_replay_cross_check_sweep_deadline_exceeded: "
                "configured trace-replay cross-check did not run "
                "because the sweep deadline expired for cut(s): {}".format(
                    labels
                )
            )
        else:
            status = "not_run_infrastructure_error"
            error_kind = "trace_replay_cross_check_not_run"
            error = (
                "trace_replay_cross_check_not_run: configured "
                "trace-replay cross-check did not run due to "
                "infrastructure error for cut(s): {}".format(labels)
            )
    elif isinstance(cross_check_plan, dict):
        status = "passed" if selected_pairs else "disabled"
    else:
        status = "passed" if checked_total > 0 else "not_configured"

    return {
        "applicable": True,
        "status": status,
        "replayed_cuts": replayed_cuts,
        "selected": len(ordered),
        "checked": checked_total,
        "matched": matched_total,
        "failed": failed_total,
        "selected_indices": {
            "program": selected_program,
            "erase": selected_erase,
        },
        "checked_indices": observed_indices["checked"],
        "not_run_indices": observed_indices["not_run"],
        "missing_cuts": missing_cuts,
        "point_budget_skipped_cuts": point_budget_skipped_cuts,
        "deadline_skipped_cuts": deadline_skipped_cuts,
        "failed_cuts": failed_cuts,
        "error_kind": error_kind,
        "error": error,
    }


def _normalize_write(raw):
    if isinstance(raw, dict):
        return (
            int(raw.get("write_index", raw.get("index", 0))),
            int(raw.get("offset", raw.get("flash_offset", -1))),
            int(raw.get("value", 0)),
            int(raw.get("width", raw.get("write_width", 0))),
        )
    if len(raw) == 3:
        return (int(raw[0]), int(raw[1]), int(raw[2]), 4)
    return (int(raw[0]), int(raw[1]), int(raw[2]), int(raw[3]))


def _normalize_erase(raw, sequence):
    if isinstance(raw, dict):
        return (
            int(raw.get("erase_index", raw.get("index", sequence))),
            int(raw.get("offset", raw.get("flash_offset", -1))),
            int(raw.get("writes_at_this_point", raw.get("writes_at", 0))),
            int(raw.get("erase_size", raw.get("size", 0))),
        )
    return (int(sequence), int(raw[0]), int(raw[1]), int(raw[2]))


def _event_payload(event, operation):
    if event is None:
        return None
    if operation == "write":
        index, offset, value, width = event
        return {
            "write_index": index,
            "offset": "0x{:X}".format(offset),
            "value": "0x{:0{}X}".format(value, max(2, width * 2)),
            "width": width,
        }
    index, offset, writes_at, size = event
    return {
        "erase_index": index,
        "offset": "0x{:X}".format(offset),
        "writes_at_this_point": writes_at,
        "erase_size": size,
    }


def _first_sequence_difference(expected, observed, operation):
    common = min(len(expected), len(observed))
    for position in range(common):
        if expected[position] != observed[position]:
            return {
                "kind": "pre_cut_execution_diverged",
                "operation": operation,
                "sequence_position": position,
                "expected": _event_payload(expected[position], operation),
                "observed": _event_payload(observed[position], operation),
            }
    if len(expected) != len(observed):
        position = common
        return {
            "kind": "pre_cut_execution_diverged",
            "operation": operation,
            "sequence_position": position,
            "expected": _event_payload(
                expected[position] if position < len(expected) else None,
                operation,
            ),
            "observed": _event_payload(
                observed[position] if position < len(observed) else None,
                operation,
            ),
        }
    return None


def _program_trace(records):
    from writeback_reconstruction import PersistentStore
    return [record for record in records
            if not isinstance(record, PersistentStore)
            and not (isinstance(record, dict) and record.get('kind') == 'store')]


def first_interrupted_operation_difference(
    cut_kind,
    cut_index,
    expected_writes,
    observed_writes,
    expected_erases=(),
    observed_erases=(),
):
    """Compare the interrupted cut operation itself (1-based index cut_index + 1)."""

    expected_writes = _program_trace(expected_writes)
    observed_writes = _program_trace(observed_writes)
    cut_kind = str(cut_kind).strip().lower()
    cut_index = int(cut_index)
    if cut_kind not in ("write", "erase"):
        raise ReplayCrossCheckError("cut kind must be write or erase")
    if cut_index < 0:
        raise ReplayCrossCheckError("cut index must be non-negative")

    if cut_kind == "write":
        # The interrupted write is the one after the completed prefix.
        target_index = completed_writes_before_cut("write", cut_index) + 1
        wanted_writes = [_normalize_write(item) for item in expected_writes]
        actual_writes = [_normalize_write(item) for item in observed_writes]
        expected_matches = [
            item for item in wanted_writes if item[0] == target_index
        ]
        if len(expected_matches) != 1:
            raise ReplayCrossCheckError(
                "calibration has no unique write at zero-based index {}".format(
                    cut_index
                )
            )
        expected_target = expected_matches[0]
        observed_matches = [
            item for item in actual_writes if item[0] == target_index
        ]
        if len(observed_matches) != 1 or observed_matches[0] != expected_target:
            return {
                "kind": "interrupted_operation_diverged",
                "operation": "write",
                "cut_index": cut_index,
                "sequence_position": cut_index,
                "expected": _event_payload(expected_target, "write"),
                "observed": _event_payload(
                    observed_matches[0] if observed_matches else None,
                    "write",
                ),
            }
        return None

    target_index = cut_index + 1
    wanted_erases = [
        _normalize_erase(item, position)
        for position, item in enumerate(expected_erases, start=1)
    ]
    actual_erases = [
        _normalize_erase(item, position)
        for position, item in enumerate(observed_erases, start=1)
    ]
    expected_matches = [
        item for item in wanted_erases if item[0] == target_index
    ]
    if len(expected_matches) != 1:
        raise ReplayCrossCheckError(
            "calibration has no erase at zero-based index {}".format(cut_index)
        )
    expected_target = expected_matches[0]
    observed_matches = [
        item for item in actual_erases if item[0] == target_index
    ]
    if len(observed_matches) != 1 or observed_matches[0] != expected_target:
        return {
            "kind": "interrupted_operation_diverged",
            "operation": "erase",
            "cut_index": cut_index,
            "sequence_position": cut_index,
            "expected": _event_payload(expected_target, "erase"),
            "observed": _event_payload(
                observed_matches[0] if observed_matches else None,
                "erase",
            ),
        }
    return None


def first_pre_cut_trace_difference(
    cut_kind,
    cut_index,
    expected_writes,
    observed_writes,
    expected_erases=(),
    observed_erases=(),
    include_interrupted=True,
):
    """Return the first operation-prefix or interrupted-operation difference for a cut."""

    expected_writes = _program_trace(expected_writes)
    observed_writes = _program_trace(observed_writes)
    cut_kind = str(cut_kind).strip().lower()
    cut_index = int(cut_index)
    if cut_kind not in ("write", "erase"):
        raise ReplayCrossCheckError("cut kind must be write or erase")
    if cut_index < 0:
        raise ReplayCrossCheckError("cut index must be non-negative")

    wanted_writes = [_normalize_write(item) for item in expected_writes]
    actual_writes = [_normalize_write(item) for item in observed_writes]
    wanted_erases = [
        _normalize_erase(item, position)
        for position, item in enumerate(expected_erases, start=1)
    ]
    actual_erases = [
        _normalize_erase(item, position)
        for position, item in enumerate(observed_erases, start=1)
    ]

    try:
        completed_writes = completed_writes_before_cut(
            cut_kind,
            cut_index,
            dict((item[0], item[2]) for item in wanted_erases),
        )
    except RecoveryStateError as exc:
        raise ReplayCrossCheckError(str(exc))

    wanted_write_prefix = [item for item in wanted_writes if item[0] <= completed_writes]
    actual_write_prefix = [item for item in actual_writes if item[0] <= completed_writes]
    difference = _first_sequence_difference(
        wanted_write_prefix, actual_write_prefix, "write"
    )
    if difference is not None:
        return difference

    if cut_kind == "write":
        # An erase that began with at most the completed writes behind it
        # precedes the interrupted write.
        wanted_erase_prefix = [
            item for item in wanted_erases if item[2] <= completed_writes
        ]
        actual_erase_prefix = [
            item for item in actual_erases if item[2] <= completed_writes
        ]
    else:
        wanted_erase_prefix = [item for item in wanted_erases if item[0] <= cut_index]
        actual_erase_prefix = [item for item in actual_erases if item[0] <= cut_index]
    difference = _first_sequence_difference(
        wanted_erase_prefix, actual_erase_prefix, "erase"
    )
    if difference is not None or not include_interrupted:
        return difference

    return first_interrupted_operation_difference(
        cut_kind,
        cut_index,
        expected_writes,
        observed_writes,
        expected_erases,
        observed_erases,
    )


def format_replay_cross_check_error(cut_kind, cut_index, fault_type, difference):
    cut = "{} cut {} ({})".format(cut_kind, int(cut_index), fault_type)
    if difference.get("kind") == "pre_cut_execution_diverged":
        return (
            "trace replay cross-check failed for {}: live pre-cut execution "
            "diverged from calibration at {} sequence position {}; "
            "calibration={} live={}".format(
                cut,
                difference.get("operation", "operation"),
                difference.get("sequence_position", "unknown"),
                difference.get("expected"),
                difference.get("observed"),
            )
        )
    if difference.get("kind") == "interrupted_operation_diverged":
        return (
            "trace replay cross-check failed for {}: live interrupted {} "
            "diverged from calibration; calibration={} live={}".format(
                cut,
                difference.get("operation", "operation"),
                difference.get("expected"),
                difference.get("observed"),
            )
        )
    location = difference.get("address")
    if location is None:
        location = difference.get("name", difference.get("region", "unknown"))
    expected = difference.get("expected")
    observed = difference.get("observed")
    if difference.get("kind") == "uncorrectable_words":
        expected = "marked" if difference.get("expected_marked") else "unmarked"
        observed = "marked" if difference.get("observed_marked") else "unmarked"
    return (
        "trace replay cross-check failed for {}: first persistent difference "
        "at {} ({}); replay={} live={}".format(
            cut,
            location,
            difference.get("kind", "unknown"),
            expected,
            observed,
        )
    )
