# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""state_search order write_site: ranking, fallbacks, resume and sharding."""

import json
from pathlib import Path
import sys

import pytest


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import recovery_search  # noqa: E402
from profile_loader import ProfileError, RecoveryStateSearchConfig  # noqa: E402
from recovery_search import RecoverySearchError, RecoveryStateExplorer  # noqa: E402
from recovery_state import PersistentState, merge_operation_traces  # noqa: E402


APPEND = ("log_append", "store_put")
HEADER = ("sector_header_init", "log_rotate")
COMMIT = ("log_commit", "store_put")
SCAN = ("log_scan_fix", "store_mount")
RECLAIM = ("log_reclaim", "store_mount")
SEAL = ("sector_seal", "log_reclaim")


def _key(site, kind="write"):
    return (kind, "function", site[0], site[1])


def _write(index, offset, value, site=None, pc=None, context=None):
    operation = {"write_index": index, "offset": offset, "value": value, "width": 1}
    if site is not None:
        operation["write_site"] = list(site)
    if pc is not None:
        operation["pc"] = pc
    if context is not None:
        operation["call_context"] = context
    return operation


def _trace(sites, base_offset=0, value=0x10):
    return merge_operation_traces(
        [
            _write(index + 1, base_offset + index, value + index, site)
            for index, site in enumerate(sites)
        ],
        [],
    )


# A log-structured store. The update appends thirty records, rotates to a new
# sector (two header words), appends six more and commits. Recovery scans and
# fixes eight entries, then reclaims and seals a sector. What a doubly
# interrupted update does depends on which function each cut landed in.
CALIBRATION_SITES = [APPEND] * 30 + [HEADER] * 2 + [APPEND] * 6 + [COMMIT] * 2
RECOVERY_SITES = [SCAN] * 8 + [RECLAIM] * 2 + [SEAL] * 2
OUTCOMES = {
    (_key(HEADER), _key(RECLAIM)): "active_sector_erased",
    (_key(COMMIT), _key(SEAL)): "committed_record_lost",
    (_key(COMMIT),): "stale_commit",
}


def _store_fixture(recovery_sites=RECOVERY_SITES, coverage=False):
    baseline = PersistentState.from_bytes(b"\xff" * 128, base_address=0x8000)
    calibration = _trace(CALIBRATION_SITES)
    booted = []

    def boot_state(state, chain, generation):
        path = tuple(recovery_search.write_site_key(cut) for cut in chain)
        outcome = OUTCOMES.get(path, "success")
        booted.append((tuple(cut["trace_sequence"] for cut in chain), outcome))
        result = {"fault_injected": True, "boot_outcome": outcome, "signals": {}}
        if coverage:
            # Every recovery boot runs the same code: nothing to guide on.
            result["recovery_coverage"] = {"executed_pcs": [0x100, 0x104]}
        # Recovery rewrites an area whose content depends on the state it
        # started from, so no two recovery cuts share a persistent state.
        seed = sum(bytearray(state.materialize()["nvm"])) & 0x3F
        return result, _trace(recovery_sites, base_offset=64, value=0x40 + seed)

    return baseline, calibration, boot_state, booted


def _explorer(order, max_new_states=4000, max_cuts=2, fixture=None, first_cuts=None,
              **extra):
    baseline, calibration, boot_state, booted = fixture or _store_fixture(
        coverage=order == "coverage_guided"
    )
    explorer = RecoveryStateExplorer(
        baseline,
        calibration,
        first_cuts=first_cuts or tuple(range(len(calibration))),
        max_cuts=max_cuts,
        max_new_states=max_new_states,
        max_wall_time_s=30,
        clock=lambda: 0.0,
        boot_state=boot_state,
        flash_base=0x8000,
        order=order,
        **extra
    )
    return explorer, booted


def _first_boot_of_each_outcome(booted):
    first = {}
    for ordinal, (_chain, outcome) in enumerate(booted, start=1):
        first.setdefault(outcome, ordinal)
    return first


def test_site_key_prefers_names_then_addresses_then_one_shared_site():
    named = {"kind": "write", "write_site": ["fcb_append", "settings_save"], "pc": "0x100"}
    assert recovery_search.write_site_key(named) == (
        "write", "function", "fcb_append", "settings_save",
    )
    # Unwinding stopped at the writing function: the caller is empty.
    assert recovery_search.write_site_key(
        {"kind": "erase", "write_site": ["fcb_rotate", None]}
    ) == ("erase", "function", "fcb_rotate", "")
    # No symbol: the write instruction and the link register stand in.
    context = "0x00003D4A@0x00003DA7@0x20001850@0x20001890@0x00000008@0400"
    assert recovery_search.write_site_key(
        {"kind": "write", "pc": "0x00003D4A", "call_context": context}
    ) == ("write", "address", "0x00003D4A", "0x00003DA7")
    assert recovery_search.write_site_key({"kind": "write", "pc": "0x00003D4A"}) == (
        "write", "address", "0x00003D4A", "",
    )
    assert recovery_search.write_site_key({"kind": "write"}) == (
        "write", "unknown", "", "",
    )
    # A formatted cut identifies the same site as the operation it came from.
    cut = recovery_search.format_cut(
        dict(named, operation_index=3, offset=4), flash_base=0x8000
    )
    assert cut["write_site"] == ["fcb_append", "settings_save"]
    assert recovery_search.write_site_key(cut) == recovery_search.write_site_key(named)


def test_trace_normalization_keeps_the_write_site():
    operations = merge_operation_traces(
        [_write(1, 0, 1, APPEND), _write(2, 1, 2), _write(3, 2, 3, ("leaf", None))], []
    )
    assert [operation.get("write_site") for operation in operations] == [
        list(APPEND), None, ["leaf", None],
    ]


def test_first_cuts_take_each_new_site_before_a_site_already_cut():
    explorer, booted = _explorer("write_site", max_cuts=1)
    _results, summary = explorer.run()
    order = [chain[0] for chain, _outcome in booted]

    # Sites first appear at operations 0 (append), 30 (header) and 38
    # (commit). Each is cut once before any site is cut a second time, and
    # the second round again takes one cut per site in trace order.
    assert order[:3] == [0, 30, 38]
    assert order[3:6] == [1, 31, 39]
    # Sites with no cuts left drop out; the rest stay in trace order.
    assert order[6:] == list(range(2, 30)) + list(range(32, 38))
    assert summary["complete"] is True
    assert summary["order"] == "write_site"
    assert summary["write_site"] == {
        "cuts_taken": 40,
        "cuts_by_resolution": {"function": 40, "address": 0, "unknown": 0},
        "site_paths_cut": 3,
        "booted_as_first_cut": 0,
        "trace_reboots": 0,
    }


def test_later_cuts_take_each_new_site_pair_before_a_pair_already_cut():
    explorer, booted = _explorer("write_site", max_new_states=12)
    explorer.run()
    chains = [chain for chain, _outcome in booted]

    # Three first cuts, one per calibration site, then under each of them one
    # second cut per recovery site. Recovery operation 0 leaves the state its
    # boot started from, which costs no boot and does not count, so the scan
    # site's first boot is at operation 1; reclaim and seal start at 8 and 10.
    assert chains[:3] == [(0,), (30,), (38,)]
    assert chains[3:9] == [
        (first, second) for first in (0, 30, 38) for second in (8, 10)
    ]
    assert chains[9:12] == [(0, 1), (30, 1), (38, 1)]


def test_repeated_site_pairs_wait_until_every_new_pair_was_cut():
    explorer, booted = _explorer("write_site", max_new_states=30)
    explorer.run()
    seen = {}
    repeats_started = None
    for ordinal, (chain, _outcome) in enumerate(booted):
        path = tuple(
            (CALIBRATION_SITES if depth == 0 else RECOVERY_SITES)[sequence]
            for depth, sequence in enumerate(chain)
        )
        seen[path] = seen.get(path, 0) + 1
        if seen[path] == 2 and repeats_started is None:
            repeats_started = ordinal
    # 3 single-cut site paths and 3 x 3 two-cut site paths exist.
    assert repeats_started == 12
    assert len(seen) == 12
    # The cuts never get ahead of each other by more than one round.
    assert max(seen.values()) - min(seen.values()) <= 1


def test_write_site_reaches_late_outcome_classes_within_a_budget_other_orders_miss():
    budget = 40
    first = {}
    for order in ("breadth_first", "coverage_guided", "best_first", "write_site"):
        explorer, booted = _explorer(order, max_new_states=budget)
        _results, summary = explorer.run()
        assert summary["states_booted"] == budget
        first[order] = _first_boot_of_each_outcome(booted)

    assert first["write_site"] == {
        "success": 1,
        "stale_commit": 3,
        "active_sector_erased": 6,
        "committed_record_lost": 9,
    }
    for order in ("breadth_first", "coverage_guided"):
        assert first[order] == {"success": 1, "stale_commit": 39}, order
    # Region tiers happen to favor the end of the trace, not a change of site.
    assert "active_sector_erased" not in first["best_first"]

    # Unbounded, the other orders do reach both classes, hundreds of boots in.
    for order, erased, lost in (
        ("breadth_first", 378, 468),
        ("coverage_guided", 354, 440),
    ):
        explorer, booted = _explorer(order)
        explorer.run()
        unbounded = _first_boot_of_each_outcome(booted)
        assert unbounded["active_sector_erased"] == erased, order
        assert unbounded["committed_record_lost"] == lost, order


def test_unlimited_write_site_search_visits_the_states_breadth_first_visits():
    breadth, _ = _explorer("breadth_first")
    breadth_rows, breadth_summary = breadth.run()
    site, _ = _explorer("write_site")
    site_rows, site_summary = site.run()

    def outcomes(rows):
        return dict(
            (row["recovery_state_search"]["state_identity"], row["boot_outcome"])
            for row in rows
        )

    assert site_summary["complete"] is True
    assert outcomes(site_rows) == outcomes(breadth_rows)
    for field in (
        "states_booted", "states_computed", "states_reused", "unique_states_seen",
        "single_cut_states_booted", "deeper_cut_states_booted",
        "first_cut_states_computed", "recovery_operations_seen",
        "recovery_operations_considered", "recovery_operations_excluded_by_max_cuts",
    ):
        assert site_summary[field] == breadth_summary[field], field
    assert len(site_summary["first_cut_traces"]) == 40


def test_write_site_filters_and_depth_limit_count_like_breadth_first():
    def run(order):
        explorer, _booted = _explorer(
            order,
            max_cuts=3,
            fixture=_store_fixture(recovery_sites=[SCAN, RECLAIM, SCAN]),
            address_ranges=({"start": 0x8041, "end": 0x8042},),
            first_cuts=(0, 30, 31),
        )
        return explorer.run()

    breadth_rows, breadth_summary = run("breadth_first")
    site_rows, site_summary = run("write_site")
    assert site_summary["complete"] is True
    assert site_summary["first_cuts_selected"] == 3
    assert len(site_rows) == len(breadth_rows)
    for field in (
        "states_booted", "states_computed", "recovery_operations_seen",
        "recovery_operations_considered", "recovery_operations_excluded_by_address",
        "recovery_operations_excluded_by_max_cuts", "deeper_cut_states_booted",
    ):
        assert site_summary[field] == breadth_summary[field], field
    assert site_summary["recovery_operations_excluded_by_address"] > 0
    assert site_summary["recovery_operations_excluded_by_max_cuts"] > 0


def test_boot_limit_projects_the_frontier_without_disturbing_the_order():
    complete_rows, complete = _explorer("write_site")[0].run()

    limited_explorer, _ = _explorer("write_site", max_new_states=25)
    counts_before = None
    rows, limited = limited_explorer.run()
    counts_before = dict(limited_explorer._site_path_counts)
    assert limited["stopped_reason"] == "max_new_states"
    assert limited["complete"] is False
    assert len(rows) == limited["states_booted"] == 25
    # Seven first cuts and eighteen second cuts were booted. The projection
    # covers the other first cuts and every remaining cut of those seven
    # parents, each of which offers eleven new states.
    assert limited["single_cut_states_booted"] == 7
    assert limited["unique_states_seen"] == 40 + 7 * 11
    assert limited["states_excluded_by_max_new_states"] == 40 + 7 * 11 - 25

    # Resuming from that stop finishes with the uninterrupted search's result.
    checkpoint = json.loads(json.dumps(limited_explorer.checkpoint({})))
    assert dict(limited_explorer._site_path_counts) == counts_before
    resumed, _ = _explorer("write_site", max_new_states=4000)
    resumed.restore(checkpoint, {})
    resumed_rows, resumed_summary = resumed.run()
    for row in resumed_rows:
        row["recovery_state_search"].pop("resume_origin", None)
    assert resumed_rows == complete_rows
    assert resumed_summary == complete


def test_write_site_projection_does_not_persist_preview_snapshots(monkeypatch):
    monkeypatch.setattr(
        recovery_search, "_FRONTIER_PROJECTION_MAX_STEPS", 2, raising=False
    )
    explorer, _booted = _explorer("write_site", max_new_states=1)
    _rows, summary = explorer.run()

    assert summary["frontier_projection"] == {
        "complete": False,
        "stopped_reason": "step_limit",
        "expansion_steps": 2,
        "candidates_examined": 3,
    }
    checkpoint = explorer.checkpoint({})
    assert checkpoint["computed_frontier"] == []


@pytest.mark.parametrize("split_at", [2, 3, 11, 12, 13, 37])
def test_write_site_checkpoint_resume_matches_an_uninterrupted_search(split_at):
    total = 90
    full_rows, full_summary = _explorer("write_site", max_new_states=total)[0].run()

    first, _ = _explorer("write_site", max_new_states=split_at)
    first.run()
    checkpoint = json.loads(json.dumps(first.checkpoint({})))
    assert sorted(checkpoint["write_site_state"]) == ["path_counts", "taken"]

    second, _ = _explorer("write_site", max_new_states=total - split_at)
    second.restore(checkpoint, {})
    rows, summary = second.run()
    for row in rows:
        row["recovery_state_search"].pop("resume_origin", None)
    assert rows == full_rows
    assert summary == full_summary


def test_write_site_resume_refuses_a_checkpoint_without_its_order_state():
    first, _ = _explorer("write_site", max_new_states=5)
    first.run()
    checkpoint = json.loads(json.dumps(first.checkpoint({})))
    del checkpoint["write_site_state"]
    second, _ = _explorer("write_site", max_new_states=5)
    with pytest.raises(RecoverySearchError, match="no write_site order state"):
        second.restore(checkpoint, {})


def test_write_site_is_deterministic_and_plan_sizing_matches_breadth_first():
    one, booted_one = _explorer("write_site", max_new_states=60)
    one.run()
    two, booted_two = _explorer("write_site", max_new_states=60)
    two.run()
    assert booted_one == booted_two

    plans = {}
    for order in ("breadth_first", "write_site"):
        explorer, _ = _explorer(order, plan_only=True)
        _rows, summary = explorer.run()
        plan = dict(summary["generation_two_plan"])
        plans[order] = plan
    assert plans["write_site"] == plans["breadth_first"]


def test_without_symbols_sites_are_program_counter_and_link_register_pairs():
    baseline = PersistentState.from_bytes(b"\xff" * 16, base_address=0)
    # One driver instruction writes everything; only the return address tells
    # the three callers apart.
    callers = ["0x00000101"] * 5 + ["0x00000201"] * 2 + ["0x00000301"]
    calibration = merge_operation_traces(
        [
            _write(index + 1, index, 0x20 + index, pc="0x00000040",
                   context="0x00000040@{}@0x20000100@0x0@0x0@".format(caller))
            for index, caller in enumerate(callers)
        ],
        [],
    )
    booted = []

    def boot_state(state, chain, generation):
        booted.append(chain[0]["trace_sequence"])
        return {"fault_injected": True, "boot_outcome": "success", "signals": {}}, ()

    _rows, summary = RecoveryStateExplorer(
        baseline, calibration, first_cuts=tuple(range(8)), max_cuts=2,
        max_new_states=100, max_wall_time_s=30, clock=lambda: 0.0,
        boot_state=boot_state, order="write_site",
    ).run()
    assert booted == [0, 5, 7, 1, 6, 2, 3, 4]
    assert summary["write_site"]["cuts_by_resolution"] == {
        "function": 0, "address": 8, "unknown": 0,
    }


def test_without_any_site_information_cuts_follow_trace_order():
    baseline = PersistentState.from_bytes(b"\xff" * 32, base_address=0)
    calibration = merge_operation_traces(
        [_write(index + 1, index, 0x20 + index) for index in range(6)], []
    )
    booted = []

    def boot_state(state, chain, generation):
        booted.append(tuple(cut["trace_sequence"] for cut in chain))
        recovery = merge_operation_traces(
            [_write(1, 8 + len(booted), 0x55), _write(2, 20, 0x66)], []
        )
        return {"fault_injected": True, "boot_outcome": "success", "signals": {}}, recovery

    _rows, summary = RecoveryStateExplorer(
        baseline, calibration, first_cuts=tuple(range(6)), max_cuts=2,
        max_new_states=100, max_wall_time_s=30, clock=lambda: 0.0,
        boot_state=boot_state, order="write_site",
    ).run()
    # One shared site: the least-cut rule alternates between a first cut and
    # the one new state its recovery trace offers, each in trace order.
    assert booted == [
        (0,), (0, 1), (1,), (1, 1), (2,), (2, 1), (3,), (3, 1), (4,), (4, 1), (5,), (5, 1),
    ]
    assert summary["complete"] is True
    assert summary["write_site"]["cuts_by_resolution"] == {
        "function": 0, "address": 0, "unknown": 18,
    }


def _converging_fixture():
    # First cut 1 leaves 0x0F at offset 0. Its recovery finishes that word, so
    # cutting recovery write 1 reproduces the state of first cut 2 before the
    # search has taken first cut 2. With max_cuts 2 that state must still be
    # expanded as a single-cut parent.
    baseline = PersistentState.from_bytes(b"\xff" * 8, base_address=0)
    calibration = merge_operation_traces(
        [_write(1, 0, 0x0F, ("a", "x")), _write(2, 0, 0x0E, ("a", "x")),
         _write(3, 1, 0x33, ("a", "x")), _write(4, 2, 0x44, ("b", "x"))],
        [],
    )
    booted = []

    def boot_state(state, chain, generation):
        booted.append(tuple(cut["trace_sequence"] for cut in chain))
        data = bytearray(state.materialize()["nvm"])
        operations = (
            [_write(1, 0, 0x0E, ("r", "y")), _write(2, 5, 0x55, ("r", "y"))]
            if data[0] == 0x0F and data[1] == 0xFF
            else [_write(1, 3, 0x66, ("r", "y")), _write(2, 4, 0x77, ("s", "y"))]
        )
        # Like the live runner, record no operation trace at the last generation.
        return (
            {"fault_injected": True, "boot_outcome": "success", "signals": {}},
            merge_operation_traces(operations, []) if generation < 2 else (),
        )

    def run(order, first_cut_map=True, max_new_states=100):
        del booted[:]
        explorer = RecoveryStateExplorer(
            baseline, calibration, first_cuts=(0, 1, 2, 3), max_cuts=2,
            max_new_states=max_new_states, max_wall_time_s=30, clock=lambda: 0.0,
            boot_state=boot_state, order=order,
        )
        if not first_cut_map:
            explorer._SITE_FIRST_CUT_MAP_LIMIT = 0
        rows, summary = explorer.run()
        return rows, summary, list(booted)

    return run


def _generations(rows):
    return dict(
        (row["recovery_state_search"]["state_identity"],
         row["recovery_state_search"]["generation"])
        for row in rows
    )


def test_a_last_generation_state_of_a_pending_first_cut_boots_as_that_first_cut():
    run = _converging_fixture()
    breadth_rows, breadth_summary, _ = run("breadth_first")
    rows, summary, boots = run("write_site")

    # Chain (1, 1) came up first, but its state is first cut 2's: that cut is
    # booted in its place, with its trace, and (1, 1) becomes an equivalent.
    assert (1, 1) not in boots
    assert boots.index((2,)) == boots.index((1,)) + 1
    assert summary["write_site"]["booted_as_first_cut"] == 1
    assert summary["write_site"]["trace_reboots"] == 0
    assert len(boots) == summary["states_booted"] == breadth_summary["states_booted"]
    assert _generations(rows) == _generations(breadth_rows)
    equivalents = [
        chain["text"]
        for chain in rows[boots.index((2,))]["recovery_state_search"]["equivalent_chains"]
    ]
    assert "write[1]@0x00000000 -> write[1]@0x00000005" in equivalents
    for field in (
        "states_reused", "recovery_operations_considered",
        "single_cut_states_booted", "deeper_cut_states_booted",
    ):
        assert summary[field] == breadth_summary[field], field


def test_a_state_first_booted_at_the_last_generation_is_rebooted_for_its_trace():
    run = _converging_fixture()
    breadth_rows, breadth_summary, _ = run("breadth_first")
    # Without the first-cut lookup (as above 65536 first cuts, or for a state
    # shared with a deeper pending chain) the two-cut chain is booted first.
    rows, summary, boots = run("write_site", first_cut_map=False)

    assert (1, 1) in boots and boots.count((2,)) == 1
    assert boots.index((1, 1)) < boots.index((2,))
    assert summary["write_site"]["booted_as_first_cut"] == 0
    assert summary["write_site"]["trace_reboots"] == 1
    assert summary["states_booted"] == breadth_summary["states_booted"]
    assert len(boots) == summary["states_booted"] + 1

    # The extra boot adds no state, so the state limit is unaffected by it.
    limited_rows, limited, limited_boots = run(
        "write_site", first_cut_map=False, max_new_states=len(rows) - 1
    )
    assert limited["stopped_reason"] == "max_new_states"
    assert limited["states_booted"] == len(limited_rows) == len(rows) - 1
    promoted = [
        row for row in rows if "trace_reboot" in row["recovery_state_search"]
    ]
    assert len(promoted) == 1
    assert promoted[0]["recovery_state_search"]["generation"] == 1
    assert promoted[0]["recovery_state_search"]["trace_reboot"] == {
        "boot_outcome": "success", "matches_first_boot": True,
    }
    assert _generations(rows) == _generations(breadth_rows)
    for field in (
        "single_cut_states_booted", "deeper_cut_states_booted",
        "recovery_operations_considered",
    ):
        assert summary[field] == breadth_summary[field], field


def _redo_fixture():
    # Recovery redoes the interrupted update from where it stopped, as a
    # log-structured store does: every second cut leaves the state of a later
    # first cut. The last generation records no operation trace.
    baseline = PersistentState.from_bytes(b"\xff" * 64, base_address=0x8000)
    calibration = _trace(CALIBRATION_SITES)
    booted = []

    def boot_state(state, chain, generation):
        booted.append(tuple(cut["trace_sequence"] for cut in chain))
        data = bytearray(state.materialize()["nvm"])
        done = next(i for i in range(len(data)) if data[i] == 0xFF)
        remaining = [
            _write(position + 1, done + position, 0x10 + done + position, site)
            for position, site in enumerate(CALIBRATION_SITES[done:])
        ]
        return (
            {"fault_injected": True, "boot_outcome": "success", "signals": {}},
            merge_operation_traces(remaining, []) if generation < 2 else (),
        )

    return baseline, calibration, boot_state, booted


def test_redone_writes_boot_as_first_cuts_without_spending_boots_on_reboots():
    breadth_rows, breadth_summary = _explorer(
        "breadth_first", fixture=_redo_fixture()
    )[0].run()
    explorer, booted = _explorer("write_site", fixture=_redo_fixture())
    rows, summary = explorer.run()

    assert summary["complete"] is True
    assert summary["states_booted"] == breadth_summary["states_booted"] == 40
    assert len(booted) == 40
    assert all(len(chain) == 1 for chain in booted)
    assert summary["write_site"]["trace_reboots"] == 0
    assert summary["write_site"]["booted_as_first_cut"] > 0
    assert _generations(rows) == _generations(breadth_rows)
    for field in (
        "states_computed", "states_reused", "recovery_operations_seen",
        "recovery_operations_considered", "unique_states_seen",
    ):
        assert summary[field] == breadth_summary[field], field

    # Interrupted anywhere, the search resumes to the same rows and summary.
    for split_at in (1, 4, 5, 9, 17, 33):
        first, _ = _explorer(
            "write_site", max_new_states=split_at, fixture=_redo_fixture()
        )
        first.run()
        checkpoint = json.loads(json.dumps(first.checkpoint({})))
        second, _ = _explorer("write_site", fixture=_redo_fixture())
        second.restore(checkpoint, {})
        resumed_rows, resumed_summary = second.run()
        for row in resumed_rows:
            row["recovery_state_search"].pop("resume_origin", None)
        assert resumed_rows == rows, split_at
        assert resumed_summary == summary, split_at


def test_write_site_stops_on_a_coverage_plateau_and_resumes():
    # Every recovery boot reports the same coverage, so the plateau counter
    # runs from the second boot; the order itself needs no coverage.
    kwargs = dict(
        fixture=_store_fixture(coverage=True), max_boots_without_new_coverage=7,
    )
    explorer, booted = _explorer("write_site", **kwargs)
    rows, summary = explorer.run()
    assert summary["stopped_reason"] == "coverage_plateau"
    assert summary["states_booted"] == len(rows) == 8
    assert [chain for chain, _outcome in booted[:5]] == [
        (0,), (30,), (38,), (0, 8), (0, 10),
    ]
    assert summary["unexpanded_states_at_coverage_plateau"] > 0

    checkpoint = json.loads(json.dumps(explorer.checkpoint({})))
    assert "write_site_state" in checkpoint and "coverage_state" in checkpoint
    resumed, _ = _explorer("write_site", fixture=_store_fixture(coverage=True))
    resumed.restore(checkpoint, {})
    resumed_rows, resumed_summary = resumed.run()
    complete_rows, complete = _explorer(
        "write_site", fixture=_store_fixture(coverage=True)
    )[0].run()
    assert resumed_summary["complete"] is True
    assert len(resumed_rows) == len(complete_rows) == complete["states_booted"]
    assert [
        row["recovery_state_search"]["chain"]["text"] for row in resumed_rows
    ] == [row["recovery_state_search"]["chain"]["text"] for row in complete_rows]


@pytest.mark.parametrize("shard_count", [2, 4])
def test_write_site_profiles_accept_sharded_searches(shard_count):
    from recovery_search_shard import ShardedRecoveryStateExplorer

    baseline, calibration, boot_state, _booted = _store_fixture()
    explorer = ShardedRecoveryStateExplorer(
        baseline, calibration, first_cuts=(0,), max_cuts=2, max_new_states=4,
        max_wall_time_s=30, clock=lambda: 0.0, boot_state=boot_state,
        order="write_site", shard_count=shard_count, shard_index=0,
    )
    assert explorer.order == "write_site"
    config = RecoveryStateSearchConfig(
        enabled=True, order="write_site", shard_count=shard_count,
    )
    assert config.to_runtime_dict()["shard_count"] == shard_count
    assert RecoveryStateSearchConfig(enabled=True, order="write_site").order == "write_site"
    assert RecoveryStateSearchConfig(enabled=True).order == "breadth_first"
    with pytest.raises(ProfileError, match="best_first, or write_site"):
        RecoveryStateSearchConfig(enabled=True, order="by_site")


# Resolution from the executable ---------------------------------------------

FCB_ELF = ROOT / "targets/zephyr_fcb_settings/build/zephyr_settings_fcb_internal.elf"
# Recorded by the flash model for a header word written by fcb_sector_hdr_init
# in that build: pc@lr@sp@r7@r11@stack. The ELF has a symbol table and
# .ARM.exidx but no DWARF, and the code keeps no frame pointer.
FCB_HEADER_WRITE_PC = "0x00003D4A"


def test_site_from_frames_skips_the_driver_layer_and_tolerates_short_chains():
    from recovery_symbols import site_from_frames

    chain = [
        {"function": "nvmc_word_write", "driver": True},
        {"function": "flash_nrf_write", "driver": True},
        {"function": "fcb_flash_write.constprop.0", "driver": False},
        {"function": "fcb_sector_hdr_init", "driver": False},
        {"function": "fcb_append_to_scratch", "driver": False},
    ]
    assert site_from_frames(chain) == ["fcb_flash_write", "fcb_sector_hdr_init"]
    # Unwinding stopped inside the driver: the outermost driver frame stands in.
    assert site_from_frames(chain[:2]) == ["flash_nrf_write", None]
    assert site_from_frames(chain[:3]) == ["fcb_flash_write", None]
    # A frame without a name ends the chain.
    assert site_from_frames(chain[:3] + [{"pc": "0x1"}] + chain[3:]) == [
        "fcb_flash_write", None,
    ]
    assert site_from_frames([{"pc": "0x1"}]) is None
    assert site_from_frames([]) is None


def test_sites_resolve_from_a_symbol_table_without_dwarf_or_frame_pointers():
    from elftools.elf.elffile import ELFFile
    from chain_corpus_symbols import prepare_recovery_symbols
    from recovery_symbols import RecoverySymbols

    with FCB_ELF.open("rb") as stream:
        elf = ELFFile(stream)
        assert not elf.has_dwarf_info()
        assert elf.get_section_by_name(".symtab") is not None

    contexts = json.loads(
        (ROOT / "tests/fixtures/write_site_fcb_contexts.json").read_text()
    )
    sites = RecoverySymbols(prepare_recovery_symbols(FCB_ELF, require_sites=True))
    resolved = dict(
        (name, sites.resolve_site(FCB_HEADER_WRITE_PC, context))
        for name, context in sorted(contexts.items())
    )
    # Every write leaves through the same driver instruction; the unwound
    # callers tell the store's own functions apart.
    assert resolved == {
        "append_length": ["fcb_flash_write", "fcb_append"],
        "append_finish": ["fcb_flash_write", "fcb_append_finish"],
        "entry_copy": ["settings_line_entry_copy", "settings_fcb_save"],
        "sector_header": ["fcb_flash_write", "fcb_sector_hdr_init"],
    }
    # Without the captured stack only the driver's own frame is known.
    assert sites.resolve_site(FCB_HEADER_WRITE_PC, None) == ["nvmc_word_write", None]
    assert sites.resolve_site("0x7FFFFFF0", None) is None


def test_write_sites_resolve_with_process_start_disabled(tmp_path, monkeypatch):
    from profile_loader import load_profile
    from tests.test_chain_corpus import _runtime_function_lookups

    profile = load_profile(ROOT / "profiles/zephyr_settings_fcb_internal_two_cut_write_site.yaml")
    namespace = _runtime_function_lookups(profile, tmp_path, monkeypatch)
    contexts = json.loads((ROOT / "tests/fixtures/write_site_fcb_contexts.json").read_text())
    requests = [[FCB_HEADER_WRITE_PC, contexts[name]] for name in sorted(contexts)]
    assert namespace["_write_site_resolve"](requests) == [
        ["fcb_flash_write", "fcb_append_finish"],
        ["fcb_flash_write", "fcb_append"],
        ["settings_line_entry_copy", "settings_fcb_save"],
        ["fcb_flash_write", "fcb_sector_hdr_init"],
    ]


def test_write_site_search_refuses_missing_prepared_data(tmp_path, monkeypatch):
    from profile_loader import load_profile
    from tests.test_chain_corpus import _runtime_function_lookups

    profile = load_profile(ROOT / "profiles/zephyr_settings_fcb_internal_two_cut_write_site.yaml")
    namespace = _runtime_function_lookups(profile, tmp_path, monkeypatch, omit_symbols=True)
    operations = merge_operation_traces([
        _write(1, 0, 1, pc=FCB_HEADER_WRITE_PC),
    ], [])
    for _ in range(2):
        with pytest.raises(RuntimeError, match="function lookup"):
            namespace["_write_site_enrich_operations"](operations)


@pytest.mark.parametrize("strip_driver_functions", [True, False])
def test_write_site_driver_patterns_apply_independently_of_chain_key_stripping(
    tmp_path, monkeypatch, strip_driver_functions,
):
    from profile_loader import load_profile
    from tests.test_chain_corpus import _runtime_function_lookups

    profile = load_profile(ROOT / "profiles/zephyr_settings_fcb_internal_two_cut_write_site.yaml")
    profile.driver_functions = ["fcb_flash_write"]
    profile.fault_sweep.phase2_fault.state_search.strip_driver_functions = strip_driver_functions
    namespace = _runtime_function_lookups(profile, tmp_path, monkeypatch)
    contexts = json.loads((ROOT / "tests/fixtures/write_site_fcb_contexts.json").read_text())
    assert namespace["_write_site_resolve"]([
        [FCB_HEADER_WRITE_PC, contexts["sector_header"]],
    ]) == [["fcb_sector_hdr_init", "fcb_append_to_scratch"]]


@pytest.mark.parametrize("source", ["missing", "no_functions"])
def test_write_site_elf_is_refused_at_profile_load(tmp_path, source):
    import yaml
    from profile_loader import load_profile, load_profile_raw
    from tests.test_resolve_symbol import _write_minimal_elf32

    elf = tmp_path / "analysis.elf"
    if source == "no_functions":
        _write_minimal_elf32(elf, [])
    raw = load_profile_raw(ROOT / "profiles/zephyr_settings_fcb_internal_two_cut_write_site.yaml")
    raw["bootloader"]["elf"] = str(elf)
    raw["requires_build"] = "scripts/build_example.sh"
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(raw))
    with pytest.raises(ProfileError) as refused:
        load_profile(path)
    assert "state_search.order: write_site" in str(refused.value)
    assert str(elf) in str(refused.value)
    assert str(refused.value).endswith("; build required artifacts first: scripts/build_example.sh")


def test_profile_prepares_function_data_only_for_write_site(tmp_path):
    import base64
    import yaml
    from profile_loader import load_profile

    source = yaml.safe_load(
        (ROOT / "profiles/zephyr_settings_fcb_internal_state_search.yaml").read_text()
    )

    def payload(order):
        search = source["fault_sweep"]["phase2_fault"]["state_search"]
        search.pop("order", None)
        if order is not None:
            search["order"] = order
        path = tmp_path / "profile_{}.yaml".format(order)
        path.write_text(yaml.safe_dump(source))
        variables = load_profile(str(path)).robot_vars(ROOT)
        prefix = "PHASE2_STATE_SEARCH_B64:"
        raw = next(v[len(prefix):] for v in variables if v.startswith(prefix))
        return dict(v.split(":", 1) for v in variables)

    assert "RECOVERY_SYMBOLS_B64" not in payload(None)
    assert "RECOVERY_SYMBOLS_B64" not in payload("best_first")
    table = json.loads(base64.b64decode(payload("write_site")["RECOVERY_SYMBOLS_B64"]))
    assert table["functions"]
    assert table["dwarf"] is None


def test_tracked_two_cut_profiles_differ_only_in_order():
    from profile_loader import load_profile

    searches = {}
    for order in ("write_site", "breadth_first"):
        profile = load_profile(
            ROOT / "profiles" / "zephyr_settings_fcb_internal_two_cut_{}.yaml".format(order),
            strict=True,
        )
        search = profile.fault_sweep.phase2_fault.state_search.to_runtime_dict()
        assert search.pop("order") == order
        searches[order] = (
            search, profile.bootloader_elf, profile.invariants,
            profile.fault_sweep.phase2_fault.fault_types,
        )
    assert searches["write_site"] == searches["breadth_first"]
    search = searches["write_site"][0]
    assert search["first_cuts"]["mode"] == "all"
    assert search["address_ranges"] == []
    assert search["max_cuts"] == 2
    assert search["max_new_states"] == 100
