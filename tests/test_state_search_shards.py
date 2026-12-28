# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import base64
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from audit_report import summarize_runtime_sweep
from profile_loader import (
    ChainCorpusConfig, ProfileError, RecoveryStateSearchConfig, load_profile,
)
from recovery_search import RecoverySearchError, RecoveryStateExplorer
from recovery_state import PersistentState, merge_operation_traces
from tardigrade.cli import main


def operations(values):
    writes = [{"write_index": i + 1, "offset": offset, "value": value, "width": 1}
              for i, (offset, value) in enumerate(values)]
    return merge_operation_traces(writes, [])


def model(index=None, limit=100, expire_after=None, sample=1, *, count=4,
          explorer_only=False, plan_only=False, order="breadth_first", corpus_entries=(),
          shard_partition="state_identity", executable_byte=None,
          vary_convergent_trace_sequence=None):
    boots = []
    def traced_operations(values):
        trace = operations(values)
        if shard_partition != "call_context":
            return trace
        from chain_keys import cut_keys
        frames = [("write_image", "boot_go")] * len(trace)
        keys = cut_keys(trace, frames, 0, ())
        return tuple(dict(operation, corpus_key=key) for operation, key in zip(trace, keys))

    def boot(state, chain, generation):
        value = state.materialize()["nvm"][0]
        boots.append((generation, state.identity_hex()))
        # Both first cuts reach 6. Distinct second-cut roots converge again
        # one generation later. The last boot also returns a terminal trace.
        if value in (1, 2):
            values = range(3, 8) if value == 1 else range(6, 10)
        elif value < 10:
            values = (20, 21, 1)
        else:
            values = (42,)
        traced_values = [(1, 0xff), *((0, v) for v in values)]
        varied_parent = (
            3
            if vary_convergent_trace_sequence is True
            else vary_convergent_trace_sequence
        )
        if varied_parent is not None and value == varied_parent:
            traced_values = [traced_values[1], traced_values[0], *traced_values[2:]]
        ops = traced_operations(traced_values)
        return ({"fault_injected": True, "boot_outcome": "no_boot" if value == 20 else "success",
                 "boot_slot": "exec", "signals": {}}, ops)

    options = dict(
        initial_state=PersistentState.from_bytes(
            b"\xff\xff" if executable_byte is None else bytes((0xff, 0xff, executable_byte))
        ),
        calibration_operations=traced_operations([(0, 1), (0, 2)]),
        first_cuts=[0, 1], max_cuts=4, max_new_states=limit, max_wall_time_s=1,
        clock=lambda: int(expire_after is not None and len(boots) >= expire_after),
        boot_state=boot, backend_kind="mram", torn_word_mode="programmed",
        address_ranges=[{"start": 0, "end": 0}], cross_check_every=sample,
        cross_check=lambda *_: {"matched": True},
        order=order,
    )
    if corpus_entries:
        from chain_keys import cut_keys

        cal = options["calibration_operations"]
        keys = cut_keys(cal, [("write_image",)] * len(cal), 0, ())
        options.update(
            calibration_operations=[dict(op, corpus_key=key) for op, key in zip(cal, keys)],
            corpus_entries=corpus_entries, corpus_configured=True,
            corpus_replay_max_entries=4,
        )
    if index is None:
        explorer = RecoveryStateExplorer(**options)
    else:
        from recovery_search_shard import ShardedRecoveryStateExplorer
        explorer = ShardedRecoveryStateExplorer(shard_index=index, shard_count=count,
                                                shard_partition=shard_partition,
                                                plan_only=plan_only, **options)
    if explorer_only:
        return explorer
    rows, summary = explorer.run()
    runtime = summarize_runtime_sweep(rows, expected_fault_points=1, expected_control_points=0)
    if index is None:
        return rows, summary
    expect = {"control_outcome": "success", "should_find_issues": True, "mode": "regression"}
    return {"state_search_shard": {**explorer.partition, "firmware_sha256": "1" * 64,
                                   "profile_sha256": "2" * 64, "tardigrade_revision": "3" * 40,
                                   "renode_version": "1.17.0",
                                   "report_context": {"expect": expect, "page_size": 4096, "slots": {},
                                                      "planned_fault_types": ["rs"], "total_writes": 2,
                                                      "calibration_point_coverage": {}}},
            "summary": {"runtime_sweep": runtime}, "runtime_sweep_results": rows,
            "expect": expect, "profile": "model", "calibrated_writes": 2, "fault_points_tested": 1}


def corpus_shard_reports(tmp_path, replay_shard, order="breadth_first"):
    from audit_bootloader import _chain_corpus_context, _finish_chain_corpus
    from chain_corpus import empty_corpus, load_delta, write_corpus_atomic
    from chain_keys import cut_keys, entry_id

    keys = cut_keys(
        operations([(0, 1), (0, 2)]),
        [("write_image",), ("write_image",)],
        0,
        (),
    )[:1]
    entry = {"id": entry_id(keys), "keys": keys, "last_outcome": "pass", "ever_passed": True}
    path = tmp_path / "corpus.yaml"
    write_corpus_atomic(path, dict(empty_corpus(), entries=[entry]))
    reports = []
    errors = []
    deltas = []
    entries_by_shard = []
    for index in range(2):
        profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
        search = profile.fault_sweep.phase2_fault.state_search
        search.shard_count = 2
        search.shard_index = index
        search.corpus.replay_shard = replay_shard
        variables = []
        context = _chain_corpus_context(SimpleNamespace(corpus=path), profile, ROOT, variables)
        envelope = Path(dict(item.split(":", 1) for item in variables)["CHAIN_CORPUS_FILE"])
        entries = json.loads(envelope.read_text())["entries"]
        envelope.unlink()
        entries_by_shard.append(entries)
        report = model(index, count=2, corpus_entries=entries, order=order)
        for row in report["runtime_sweep_results"]:
            if row.get("corpus_replay"):
                row["boot_outcome"] = "no_boot"
        corpus, error = _finish_chain_corpus(context, profile, report["runtime_sweep_results"])
        report["summary"]["chain_corpus"] = corpus
        # `_main_single` finishes the corpus before rebuilding the runtime
        # summary. Mirror that ordering in this fixture so per-shard policy
        # checks see the committed-entry count and replay assignment.
        refreshed = next(
            row["recovery_state_search_summary"]["corpus"]
            for row in report["runtime_sweep_results"]
            if isinstance(row.get("recovery_state_search_summary"), dict)
        )
        report["summary"]["runtime_sweep"]["recovery_state_search"][
            "corpus"
        ] = json.loads(json.dumps(refreshed))
        reports.append(report)
        errors.append(error)
        deltas.append(load_delta(path.with_name(corpus["delta"])))
    return reports, errors, deltas, entries_by_shard


def test_generation_two_partition_covers_each_candidate_once():
    from recovery_search_shard import chain_key, state_owner

    reports = [model(i) for i in range(4)]
    assigned = {}
    for index, report in enumerate(reports):
        for row in report["runtime_sweep_results"]:
            m = row["recovery_state_search"]
            if m["generation"] == 1:
                for cut, identity in row["shard_expansion"]["edges"]:
                    chain = chain_key([*m["chain"]["cuts"], cut])
                    assert state_owner(identity, 4) == index
                    assert chain not in assigned
                    assigned[chain] = identity
    expected = {}
    for row in model()[0]:
        m = row["recovery_state_search"]
        for chain in [m["chain"], *m.get("equivalent_chains", [])]:
            if chain["cut_count"] == 2:
                expected[chain_key(chain["cuts"])] = m["state_identity"]
    assert len(expected) == 9
    assert assigned == expected
    assert model(2) == reports[2]


def call_context_partition_observations(reports):
    from chain_keys import entry_id

    owners = {}
    identities = {}
    partition_keys = {}
    owned = {}
    for shard_index, report in enumerate(reports):
        for row in report["runtime_sweep_results"]:
            metadata = row.get("recovery_state_search") or {}
            if metadata.get("generation") != 1:
                continue
            expansion = row["shard_expansion"]
            for is_owned, field in ((True, "edges"), (False, "peer_edges")):
                for cut, identity in expansion.get(field, ()):
                    cuts = [*metadata["chain"]["cuts"], cut]
                    chain_id = entry_id([item["corpus_key"] for item in cuts])
                    owner = cut["shard_partition_owner"]
                    assert (owner == shard_index) is is_owned
                    owners.setdefault(chain_id, owner)
                    identities.setdefault(chain_id, identity)
                    partition_keys.setdefault(identity, set()).add(
                        cut["shard_partition_key"]
                    )
                    if is_owned:
                        assert chain_id not in owned
                        owned[chain_id] = shard_index
    assert owners == owned
    assert all(len(keys) == 1 for keys in partition_keys.values())
    return owners, identities, partition_keys


def test_call_context_partition_survives_unrelated_executable_byte_changes():
    count = 4
    before = [
        model(index, count=count, shard_partition="call_context", executable_byte=0x11)
        for index in range(count)
    ]
    after = [
        model(index, count=count, shard_partition="call_context", executable_byte=0x22)
        for index in range(count)
    ]

    before_owners, before_identities, _ = call_context_partition_observations(before)
    after_owners, after_identities, _ = call_context_partition_observations(after)

    assert before_owners == after_owners
    assert set(before_identities) == set(after_identities)
    assert all(
        before_identities[chain_id] != after_identities[chain_id]
        for chain_id in before_identities
    )
    assert len(set(before_identities.values())) < len(before_identities)

    from merge_state_search import merge_reports

    merged = merge_reports(before)
    state_rows = [
        row for row in merged["runtime_sweep_results"]
        if "recovery_state_search" in row
    ]
    identities = [row["recovery_state_search"]["state_identity"] for row in state_rows]
    assert len(identities) == len(set(identities))


def test_shard_merge_preserves_known_findings_and_named_region_matching():
    from audit_report import summarize_known_findings
    from merge_state_search import merge_reports
    from profile_loader import _parse_known_findings

    classes = _parse_known_findings({
        "merged_failure": {
            "finding_codes": ["MERGED_FAILURE"],
            "cut_chain": {"positions": {0: {
                "target": {"range": "metadata", "offset": 0},
            }}},
        }
    })
    reports = [
        model(index, count=2, shard_partition="call_context")
        for index in range(2)
    ]
    for report in reports:
        context = report["state_search_shard"]["report_context"]
        context["known_findings"] = classes
        context["metadata_fault_regions"] = [
            {"name": "metadata", "start": 0, "end": 16, "parent": "nvm"}
        ]
        for row in report["runtime_sweep_results"]:
            if row.get("boot_outcome") == "no_boot":
                row["finding_codes"] = ["MERGED_FAILURE"]

    unsharded_rows, _summary = model(shard_partition="call_context")
    for row in unsharded_rows:
        if row.get("boot_outcome") == "no_boot":
            row["finding_codes"] = ["MERGED_FAILURE"]
    failures = [
        row for row in unsharded_rows if row.get("boot_outcome") == "no_boot"
    ]
    expected = summarize_known_findings(
        unsharded_rows,
        failures,
        classes,
        named_ranges={"metadata": 0},
    )
    merged = merge_reports(reports)
    sweep = merged["summary"]["runtime_sweep"]

    assert sweep["known_findings"] == expected
    assert sweep["known_finding_counts"] == {"merged_failure": 1}
    assert sweep["unclassified_findings"] == 0


def test_known_finding_report_context_is_portable_json():
    from audit_bootloader import _known_finding_report_context
    from fault_inject import MetadataFaultRegion
    from profile_loader import _parse_known_findings

    classes = _parse_known_findings({
        "record_loss": {"finding_codes": ["RECORD_LOSS"]}
    })
    profile = SimpleNamespace(
        known_findings=classes,
        metadata_fault_regions=[
            MetadataFaultRegion("journal", 0x1000, 0x1100, parent="update")
        ],
    )
    context = _known_finding_report_context(profile)

    assert json.loads(json.dumps(context)) == {
        "known_findings": classes,
        "metadata_fault_regions": [{
            "name": "journal", "start": 0x1000, "end": 0x1100,
            "parent": "update",
        }],
    }


@pytest.mark.parametrize("limit", [3, 4, 5])
def test_stopped_call_context_preview_keeps_durable_collapsed_state_owner(limit):
    from merge_state_search import merge_reports

    reports = [
        model(
            index,
            limit=limit,
            count=2,
            shard_partition="call_context",
            executable_byte=0x11,
        )
        for index in range(2)
    ]

    merged = merge_reports(reports)
    rows, summary = model(
        limit=limit,
        shard_partition="call_context",
        executable_byte=0x11,
    )

    assert merged["runtime_sweep_results"] == rows
    assert merged["summary"]["runtime_sweep"]["recovery_state_search"] == summary


@pytest.mark.parametrize("order", ["breadth_first", "write_site"])
def test_call_context_partition_matches_unsharded_state_set_for_static_orders(order):
    from merge_state_search import merge_reports

    merged = merge_reports([
        model(
            index,
            count=2,
            order=order,
            shard_partition="call_context",
            executable_byte=0x11,
        )
        for index in range(2)
    ])
    rows, summary = model(
        order=order,
        shard_partition="call_context",
        executable_byte=0x11,
    )

    assert merged["runtime_sweep_results"] == rows
    assert merged["summary"]["runtime_sweep"]["recovery_state_search"] == summary


@pytest.mark.parametrize("order", ["coverage_guided", "best_first"])
def test_call_context_partition_rejects_dynamic_orders(order):
    from merge_state_search import merge_reports

    with pytest.raises(ProfileError, match="requires.*breadth_first or write_site"):
        RecoveryStateSearchConfig(
            enabled=True,
            shard_count=2,
            shard_partition="call_context",
            order=order,
        )

    with pytest.raises(RecoverySearchError, match="requires breadth_first or write_site"):
        model(
            0,
            count=2,
            order=order,
            shard_partition="call_context",
            executable_byte=0x11,
        )

    config = RecoveryStateSearchConfig(
        enabled=True,
        shard_count=2,
        shard_partition="state_identity",
        order=order,
    )
    assert config.order == order
    assert model(0, count=2, order=order, explorer_only=True).order == order

    reports = json.loads(json.dumps([
        model(
            index,
            count=2,
            shard_partition="call_context",
            executable_byte=0x11,
        )
        for index in range(2)
    ]))
    for report in reports:
        report["summary"]["runtime_sweep"]["recovery_state_search"][
            "order"
        ] = order
    with pytest.raises(ValueError, match="requires breadth_first or write_site"):
        merge_reports(reports)


@pytest.mark.parametrize(
    "reported_order",
    ["BEST_FIRST", "Coverage_Guided", " best_first ", " coverage_guided "],
)
def test_merge_normalizes_dynamic_order_before_call_context_rejection(
    reported_order,
):
    from merge_state_search import merge_reports

    reports = json.loads(json.dumps([
        model(
            index,
            count=2,
            shard_partition="call_context",
            executable_byte=0x11,
        )
        for index in range(2)
    ]))
    for report in reports:
        report["summary"]["runtime_sweep"]["recovery_state_search"][
            "order"
        ] = reported_order

    with pytest.raises(ValueError, match="requires breadth_first or write_site"):
        merge_reports(reports)


def test_merge_compares_normalized_static_orders_across_shards():
    from merge_state_search import merge_reports

    reports = json.loads(json.dumps([
        model(
            index,
            count=2,
            shard_partition="call_context",
            executable_byte=0x11,
        )
        for index in range(2)
    ]))
    for report, reported_order in zip(
        reports, (" BREADTH_FIRST ", "Breadth_First"), strict=True
    ):
        report["summary"]["runtime_sweep"]["recovery_state_search"][
            "order"
        ] = reported_order

    merged = merge_reports(reports)
    assert merged["summary"]["runtime_sweep"]["recovery_state_search"][
        "order"
    ] == "breadth_first"


def test_call_context_partition_keeps_first_chain_key_for_collapsed_state():
    from chain_keys import cut_keys, entry_id

    explorer = model(
        0, count=2, explorer_only=True, shard_partition="call_context",
        executable_byte=0x11,
    )
    operations_one = operations([(0, 3), (0, 4)])
    operations_two = operations([(0, 5), (0, 6)])
    keys_one = cut_keys(operations_one, [("one",)] * 2, 0, ())
    keys_two = cut_keys(operations_two, [("two",)] * 2, 0, ())
    cuts_one = [dict(operation="write", corpus_key=key) for key in keys_one]
    cuts_two = [dict(operation="write", corpus_key=key) for key in keys_two]
    identity = "a" * 64

    first_key, first_owner = explorer._call_context_partition(identity, cuts_one)
    second_key, second_owner = explorer._call_context_partition(identity, cuts_two)

    assert first_key == entry_id(keys_one)
    assert second_key == first_key
    assert second_owner == first_owner
    assert entry_id(keys_two) != first_key


@pytest.mark.parametrize("tamper", ["key", "owner"])
def test_merge_refuses_tampered_call_context_partition_evidence(tamper):
    from merge_state_search import merge_reports

    reports = json.loads(json.dumps([
        model(index, count=2, shard_partition="call_context", executable_byte=0x11)
        for index in range(2)
    ]))
    cut = next(
        cut
        for row in reports[0]["runtime_sweep_results"]
        if (row.get("recovery_state_search") or {}).get("generation") == 1
        for field in ("edges", "peer_edges")
        for cut, _identity in row["shard_expansion"].get(field, ())
    )
    if tamper == "key":
        cut["shard_partition_key"] = "chain-1"
    else:
        cut["shard_partition_owner"] = 1 - cut["shard_partition_owner"]

    with pytest.raises(ValueError, match="partition"):
        merge_reports(reports)


def test_merge_refuses_mismatched_shard_partition_modes():
    from merge_state_search import merge_reports

    reports = [
        model(index, count=2, shard_partition="call_context", executable_byte=0x11)
        for index in range(2)
    ]
    reports[1]["state_search_shard"]["shard_partition"] = "state_identity"

    with pytest.raises(ValueError, match="mismatched shard_partition"):
        merge_reports(reports)


def test_stopped_call_context_owner_is_used_for_missing_generation_two_state():
    from merge_state_search import merge_reports

    complete = [
        model(index, count=2, shard_partition="call_context", executable_byte=0x11)
        for index in range(2)
    ]
    owners, _identities, _keys = call_context_partition_observations(complete)
    stopped_owner = next(iter(owners.values()))
    reports = [
        model(
            index,
            count=2,
            expire_after=1 if index == stopped_owner else None,
            shard_partition="call_context",
            executable_byte=0x11,
        )
        for index in range(2)
    ]

    merged = merge_reports(reports)

    assert merged["state_search_merge"]["stopped_shards"] == {
        stopped_owner: "max_wall_time_s"
    }
    assert merged["summary"]["runtime_sweep"]["recovery_state_search"][
        "stopped_reason"
    ] == "max_wall_time_s"


def test_call_context_partition_combines_with_write_site_order():
    from merge_state_search import merge_reports

    reports = [
        model(
            index, count=2, order="write_site", shard_partition="call_context",
            executable_byte=0x11,
        )
        for index in range(2)
    ]

    merged = merge_reports(reports)
    rows, summary = model(
        order="write_site", shard_partition="call_context", executable_byte=0x11
    )
    assert merged["runtime_sweep_results"] == rows
    assert merged["summary"]["runtime_sweep"]["recovery_state_search"] == summary


@pytest.mark.parametrize(
    "shard_partition,executable_byte",
    [("state_identity", None), ("call_context", 0x11)],
)
def test_budget_stopped_write_site_merge_counts_only_exact_cross_checks(
    shard_partition, executable_byte
):
    from merge_state_search import merge_reports

    reports = [
        model(
            index,
            limit=6,
            count=2,
            sample=1,
            order="write_site",
            shard_partition=shard_partition,
            executable_byte=executable_byte,
        )
        for index in range(2)
    ]

    merged = merge_reports(reports)
    summary = merged["summary"]["runtime_sweep"]["recovery_state_search"]
    assert merged["state_search_merge"]["stopped_shards"] == {
        0: "max_new_states",
        1: "max_new_states",
    }
    assert summary["stopped_reason"] == "max_new_states"
    assert summary["states_booted"] == 6
    assert summary["cross_checks_run"] == 4
    assert summary["cross_checks_passed"] == 4
    assert summary["cross_checks_skipped_by_budget"] == 2


@pytest.mark.parametrize(
    "order,checks_run,checks_skipped",
    [("best_first", 8, 0), ("write_site", 4, 2)],
)
def test_budget_stopped_dynamic_merge_counts_only_recorded_cross_checks(
    order, checks_run, checks_skipped
):
    from merge_state_search import merge_reports

    reports = [
        model(
            index,
            limit=6,
            count=2,
            sample=1,
            order=order,
            vary_convergent_trace_sequence=6,
        )
        for index in range(2)
    ]

    merged = merge_reports(reports)
    summary = merged["summary"]["runtime_sweep"]["recovery_state_search"]
    assert merged["state_search_merge"]["stopped_shards"] == {
        0: "max_new_states",
        1: "max_new_states",
    }
    assert summary["stopped_reason"] == "max_new_states"
    assert summary["states_booted"] == 6
    assert summary["cross_checks_run"] == checks_run
    assert summary["cross_checks_passed"] == checks_run
    assert summary.get("cross_checks_skipped_by_budget", 0) == checks_skipped


def _remove_chain_cross_check_evidence(reports, target_key):
    from recovery_search_shard import chain_key

    for report in reports:
        report["state_search_shard"]["cross_checks"] = [
            item
            for item in report["state_search_shard"]["cross_checks"]
            if tuple(item[0]) != target_key
        ]
        for row in report["runtime_sweep_results"]:
            metadata = row.get("recovery_state_search") or {}
            for chain in [metadata, *metadata.get("equivalent_chains", [])]:
                chain_data = chain.get("chain", chain)
                cuts = chain_data.get("cuts") or []
                if cuts and chain_key(cuts) == target_key:
                    chain.pop("cross_check", None)


def test_stopped_peer_does_not_excuse_completed_owner_cross_check():
    from merge_state_search import merge_reports
    from recovery_search_shard import chain_key

    reports = [
        model(index, count=2, limit=8, sample=1, executable_byte=1)
        for index in range(2)
    ]
    assert [
        report["summary"]["runtime_sweep"]["recovery_state_search"][
            "stopped_reason"
        ]
        for report in reports
    ] == ["complete", "max_new_states"]
    completed_row = next(
        row
        for row in reports[0]["runtime_sweep_results"]
        if row["recovery_state_search"]["generation"] == 2
    )
    target_key = chain_key(
        completed_row["recovery_state_search"]["chain"]["cuts"]
    )
    _remove_chain_cross_check_evidence(reports, target_key)

    with pytest.raises(ValueError, match="missing cross-check evidence"):
        merge_reports(reports)


def test_stopped_owner_may_skip_its_missing_cross_check():
    from merge_state_search import merge_reports
    from recovery_search_shard import chain_key

    reports = [
        model(index, count=2, limit=8, sample=1, executable_byte=1)
        for index in range(2)
    ]
    stopped_row = next(
        row
        for row in reports[1]["runtime_sweep_results"]
        if row["recovery_state_search"]["generation"] == 2
    )
    target_key = chain_key(stopped_row["recovery_state_search"]["chain"]["cuts"])
    _remove_chain_cross_check_evidence(reports, target_key)

    merged = merge_reports(reports)

    summary = merged["summary"]["runtime_sweep"]["recovery_state_search"]
    assert merged["state_search_merge"]["stopped_shards"] == {
        1: "max_new_states"
    }
    assert summary["cross_checks_skipped_by_budget"] == 1


def test_budget_stopped_chain_does_not_borrow_peer_at_same_state_and_position():
    from merge_state_search import RecordedSearch
    from recovery_search_shard import chain_key

    peer = (
        {"operation": "write", "operation_index": 0, "trace_sequence": 0},
        {"operation": "write", "operation_index": 3, "trace_sequence": 3},
    )
    chain = (
        {"operation": "write", "operation_index": 1, "trace_sequence": 1},
        {"operation": "write", "operation_index": 3, "trace_sequence": 3},
    )
    search = object.__new__(RecordedSearch)
    search.order = "breadth_first"
    search.stops = {1: "max_new_states"}
    search.chain_owners = {chain_key(chain): 1}
    search.cross_check_every = 1
    search.checks = {chain_key(peer): {"matched": True, "source": "peer"}}
    search.summary = {
        "states_booted": 1,
        "cross_checks_run": 0,
        "cross_checks_passed": 0,
    }

    assert search._maybe_cross_check(
        "same-state", chain, 2, None, selection_ordinal=1
    ) is None
    assert search.summary["cross_checks_run"] == 0
    assert search.summary["cross_checks_passed"] == 0
    assert search.summary["cross_checks_skipped_by_budget"] == 1


@pytest.mark.parametrize(
    "order,stopped_reason",
    [
        ("breadth_first", "coverage_plateau"),
        ("coverage_guided", "max_new_states"),
        ("best_first", "max_new_states"),
        ("write_site", "max_new_states"),
    ],
)
def test_budget_stopped_orders_do_not_borrow_peer_cross_check_for_deeper_state(
    order, stopped_reason
):
    from merge_state_search import RecordedSearch
    from recovery_search_shard import chain_key

    peer = (
        {"operation": "write", "operation_index": 0, "trace_sequence": 0},
        {"operation": "write", "operation_index": 2, "trace_sequence": 2},
        {"operation": "write", "operation_index": 1, "trace_sequence": 1},
    )
    search = object.__new__(RecordedSearch)
    search.order = order
    search.stops = {0: stopped_reason}
    search.cross_check_every = 1
    search.checks = {chain_key(peer): {"matched": True, "source": "peer"}}
    search.summary = {
        "states_booted": 2,
        "cross_checks_run": 0,
        "cross_checks_passed": 0,
    }
    chain = (
        {"operation": "write", "operation_index": 0, "trace_sequence": 0},
        {"operation": "write", "operation_index": 1, "trace_sequence": 1},
        {"operation": "write", "operation_index": 1, "trace_sequence": 1},
    )
    search.chain_owners = {chain_key(chain): 0}

    assert search._maybe_cross_check(
        "state", chain, 3, None, selection_ordinal=1
    ) is None
    assert search.summary["cross_checks_run"] == 0
    assert search.summary["cross_checks_passed"] == 0
    assert search.summary["cross_checks_skipped_by_budget"] == 1


def test_budget_stopped_merge_attaches_its_own_exact_cross_check():
    from merge_state_search import RecordedSearch
    from recovery_search_shard import chain_key

    check = {"matched": True, "source": "exact"}
    search = object.__new__(RecordedSearch)
    search.order = "write_site"
    search.stops = {0: "max_new_states"}
    search.cross_check_every = 1
    search.summary = {
        "states_booted": 2,
        "cross_checks_run": 0,
        "cross_checks_passed": 0,
    }
    chain = (
        {"operation": "write", "operation_index": 0, "trace_sequence": 0},
        {"operation": "write", "operation_index": 1, "trace_sequence": 1},
        {"operation": "write", "operation_index": 1, "trace_sequence": 1},
    )
    search.checks = {chain_key(chain): check}

    assert search._maybe_cross_check(
        "state", chain, 3, None, selection_ordinal=1
    ) == check
    assert search.summary["cross_checks_run"] == 1
    assert search.summary["cross_checks_passed"] == 1
    assert search.summary.get("cross_checks_skipped_by_budget", 0) == 0


@pytest.mark.parametrize(
    "order", ["breadth_first", "coverage_guided", "best_first", "write_site"]
)
def test_complete_merge_rejects_missing_exact_cross_check(order):
    from merge_state_search import RecordedSearch
    from recovery_search_shard import chain_key

    search = object.__new__(RecordedSearch)
    search.order = order
    search.stops = {}
    search.cross_check_every = 1
    search.summary = {
        "states_booted": 2,
        "cross_checks_run": 0,
        "cross_checks_passed": 0,
    }
    peer = (
        {"operation": "write", "operation_index": 0, "trace_sequence": 0},
        {"operation": "write", "operation_index": 2, "trace_sequence": 1},
    )
    chain = (
        {"operation": "write", "operation_index": 1, "trace_sequence": 2},
        {"operation": "write", "operation_index": 2, "trace_sequence": 1},
    )
    search.checks = {chain_key(peer): {"matched": True, "source": "peer"}}

    with pytest.raises(ValueError, match="missing cross-check evidence"):
        search._maybe_cross_check(
            "same-state", chain, 2, None, selection_ordinal=1
        )
    assert search.summary.get("cross_checks_skipped_by_budget", 0) == 0


@pytest.mark.parametrize("count", [2, 4])
def test_write_site_partition_is_ranked_deterministic_and_complete(count):
    from recovery_search_shard import chain_key

    reports = [model(i, count=count, order="write_site") for i in range(count)]
    observations = {}
    owned = {}
    for shard_index, report in enumerate(reports):
        local = {}
        for row in report["runtime_sweep_results"]:
            metadata = row["recovery_state_search"]
            if metadata["generation"] != 1:
                continue
            expansion = row["shard_expansion"]
            for is_owned, field in ((True, "edges"), (False, "peer_edges")):
                for cut, identity in expansion.get(field, ()):
                    key = chain_key([*metadata["chain"]["cuts"], cut])
                    local[key] = (
                        cut["write_site_partition_rank"],
                        cut["write_site_partition_owner"],
                        identity,
                        is_owned,
                    )
                    if is_owned:
                        assert key not in owned
                        owned[key] = shard_index
        observations[shard_index] = local

    reference = observations[0]
    assert reference
    assert all(
        {key: values[:3] for key, values in local.items()}
        == {key: values[:3] for key, values in reference.items()}
        for local in observations.values()
    )
    assert set(owned) == set(reference)
    assert owned == {key: values[1] for key, values in reference.items()}
    assert sorted(values[0] for values in reference.values()) == list(range(len(reference)))

    novel_owners = []
    seen_identities = set()
    for _key, (rank, owner, identity, _is_owned) in sorted(
        reference.items(), key=lambda item: item[1][0]
    ):
        if identity not in seen_identities:
            seen_identities.add(identity)
            novel_owners.append(owner)
    assert novel_owners[:count] == list(range(count))

    expected = {}
    for row in model(order="write_site")[0]:
        metadata = row["recovery_state_search"]
        for chain in [metadata["chain"], *metadata.get("equivalent_chains", ())]:
            if chain["cut_count"] == 2:
                expected[chain_key(chain["cuts"])] = metadata["state_identity"]
    assert {key: values[2] for key, values in reference.items()} == expected
    assert model(count - 1, count=count, order="write_site") == reports[-1]


def test_write_site_partition_keeps_a_convergent_peer_cut_in_common_ranking():
    explorer = model(1, count=2, explorer_only=True, order="write_site")
    state = PersistentState.from_bytes(b"\x01\xff")
    explorer._write_site_phase = "partition"
    explorer._foreign.add(state.identity_hex())

    assert explorer._needs_boot(0, state)


@pytest.mark.parametrize("count", [2, 4])
def test_merge_matches_single_write_site_search(count):
    from merge_state_search import merge_reports

    reports = [
        model(index, count=count, order="write_site", sample=3)
        for index in reversed(range(count))
    ]
    merged = merge_reports(reports)
    rows, summary = model(order="write_site", sample=3)
    assert merged["runtime_sweep_results"] == rows
    assert merged["summary"]["runtime_sweep"]["recovery_state_search"] == summary


def test_shard_report_context_omits_disposable_coverage_elf_paths():
    from audit_bootloader import _state_search_report_coverage_scope
    from merge_state_search import ordered_shards

    original_scope = {
        "enabled": True,
        "elf_path": "/tmp/shard-0/repo/firmware.elf",
        "probe_pcs": [4, 8],
    }
    profile = SimpleNamespace(
        fault_sweep=SimpleNamespace(
            recovery_coverage=SimpleNamespace(
                enabled=True,
                scope=original_scope,
            )
        )
    )
    assert _state_search_report_coverage_scope(profile) == {
        "enabled": True,
        "probe_pcs": [4, 8],
    }
    assert "elf_path" in original_scope

    reports = [model(index) for index in range(4)]
    for index, report in enumerate(reports):
        report["state_search_shard"]["report_context"][
            "recovery_coverage_scope"
        ] = {
            "enabled": False,
            "elf_path": f"/tmp/shard-{index}/repo/firmware.elf",
        }
    ordered, _ = ordered_shards(reports)
    for report in ordered:
        assert report["state_search_shard"]["report_context"][
            "recovery_coverage_scope"
        ] == {"enabled": False}


@pytest.mark.parametrize("limit", [100, 5, 1])
def test_merge_matches_single_breadth_first_search_including_limits(limit):
    from merge_state_search import merge_reports

    reports = [model(i, limit=limit, sample=1) for i in reversed(range(4))]
    merged = merge_reports(reports)
    rows, summary = model(limit=limit, sample=1)
    assert merged["runtime_sweep_results"] == rows
    assert merged["summary"]["runtime_sweep"]["recovery_state_search"] == summary
    complete = limit == 100
    assert merged["summary"]["runtime_sweep"]["campaign_complete"] is complete
    if complete:
        assert len(rows) < sum(r["summary"]["runtime_sweep"]["recovery_state_search"]["states_booted"]
                               for r in reports)
        assert any(r["boot_outcome"] == "no_boot" for r in rows)


def test_merge_generation_two_sample_ordinal_matches_single():
    from merge_state_search import merge_reports

    for limit in range(1, 16):
        for sample in range(0, 4):
            merged = merge_reports([model(i, limit=limit, sample=sample) for i in range(4)])
            rows, summary = model(limit=limit, sample=sample)
            assert merged["runtime_sweep_results"] == rows
            assert merged["summary"]["runtime_sweep"]["recovery_state_search"] == summary


def test_merge_preserves_partial_frontier_contract(monkeypatch):
    import recovery_search
    from merge_state_search import merge_reports

    monkeypatch.setattr(recovery_search, "_FRONTIER_PROJECTION_MAX_STEPS", 1, raising=False)
    reports = [model(i, limit=3) for i in range(4)]
    merged = merge_reports(reports)
    summary = merged["summary"]["runtime_sweep"]["recovery_state_search"]
    booted = [
        (
            row["recovery_state_search"]["generation"],
            row["recovery_state_search"]["state_identity"],
            row["boot_outcome"],
        )
        for row in merged["runtime_sweep_results"]
        if "recovery_state_search" in row
    ]

    # These are the booted rows produced by the same sharded search on the
    # unbounded merger.  Only preview-derived accounting becomes a lower bound.
    assert booted == [
        (
            1,
            "b9445fb8eedfa0df8384c07955cd8c41a8500aa9a267e198ff06b3063b062cae",
            "success",
        ),
        (
            1,
            "9a995cab65ca628de52a65144d12a6a55de5d5798c4326e0b4b0802e770d93d5",
            "success",
        ),
        (
            2,
            "24d1762ede4da51b8898ce9cbebf53d0872138f5a9830dfab05dcc4527b0443d",
            "success",
        ),
    ]
    assert {
        key: summary[key]
        for key in (
            "states_computed",
            "states_booted",
            "states_reused",
            "recovery_operations_seen",
            "recovery_operations_considered",
            "states_excluded_by_max_new_states",
            "unique_states_seen",
        )
    } == {
        "states_computed": 5,
        "states_booted": 3,
        "states_reused": 0,
        "recovery_operations_seen": 5,
        "recovery_operations_considered": 3,
        "states_excluded_by_max_new_states": 2,
        "unique_states_seen": 5,
    }
    assert summary["frontier_projection"] == {
        "complete": False,
        "stopped_reason": "step_limit",
        "expansion_steps": 1,
        "candidates_examined": 2,
    }


def test_one_runner_wall_limit_makes_union_incomplete():
    from merge_state_search import merge_reports

    reports = [model(i, expire_after=1 if i == 2 else None) for i in range(4)]
    merged = merge_reports(reports)
    sweep = merged["summary"]["runtime_sweep"]
    assert merged["state_search_merge"]["stopped_shards"] == {2: "max_wall_time_s"}
    assert sweep["recovery_state_search"]["stopped_reason"] == "max_wall_time_s"
    assert merged["verdict"].startswith("INCONCLUSIVE")
    assert not sweep["campaign_integrity"]["complete"]
    assert sweep["recovery_state_search"]["states_excluded_by_wall_time"] == 3


def test_shard_merge_preserves_planned_torn_word_modes():
    from merge_state_search import merge_reports

    reports = [model(i) for i in range(4)]
    for report in reports:
        context = report["state_search_shard"]["report_context"]
        context["mram_torn_word_choices"] = [
            ["untouched", 1],
            ["programmed", 1],
        ]
        context["planned_fault_types"] = ["w", "w"]
        context["planned_torn_word_modes"] = ["untouched", "programmed"]

    merged = merge_reports(reports)

    row = merged["summary"]["runtime_sweep"]["point_counts"]["kinds"][
        "single_cut_program"
    ]
    assert row["requested"] == 2
    assert row["modes"]["untouched"]["planned"] == 1
    assert row["modes"]["programmed"]["planned"] == 1


def test_incomplete_shard_merge_preserves_exact_cut_failure():
    from merge_state_search import merge_reports

    reports = [model(i, expire_after=1 if i == 2 else None) for i in range(4)]
    points = {
        "e[0]": {
            "status": "cut_and_judged",
            "matched_allowed_image": "exec",
        }
    }
    for report in reports:
        report["expect"]["points"] = points
        report["state_search_shard"]["report_context"]["expect"]["points"] = points

    merged = merge_reports(reports)

    assert merged["verdict"].startswith("FAIL")
    assert "e[0] field result is missing" in merged["verdict"]
    assert merged["summary"]["runtime_sweep"]["campaign_complete"] is False


def test_complete_search_policy_is_reapplied_to_merged_shards():
    from merge_state_search import merge_reports

    reports = [model(i, expire_after=1 if i == 2 else None) for i in range(4)]
    for report in reports:
        report["state_search_shard"]["report_context"][
            "require_complete_state_search"
        ] = True

    merged = merge_reports(reports)

    assert "complete state-search policy" in merged["verdict"]
    assert "recovery_state_search.stopped_reason" in merged["verdict"]


def test_complete_policy_accepts_unsharded_nonempty_corpus_accounting():
    from audit_report import complete_state_search_policy_reason

    rows, _summary = model(
        corpus_entries=[{"id": "seed", "point_ids": ["w[0]"]}],
        limit=100,
    )
    sweep = summarize_runtime_sweep(
        rows, expected_fault_points=1, expected_control_points=0
    )
    search = sweep["recovery_state_search"]
    for field in (
        "first_cuts_out_of_range",
        "first_cut_programs_out_of_range",
        "first_cut_erases_out_of_range",
    ):
        search[field] = 0
    sweep["unclassified_findings"] = 0

    assert search["corpus"]["configured"] is True
    assert search["corpus"]["entries_available"] == 1
    assert search["corpus"]["replay_boots_counted_in_states_booted"] is True
    assert complete_state_search_policy_reason(sweep) is None


@pytest.mark.parametrize("field,value", [("firmware_sha256", "a"*64), ("profile_sha256", "b"*64),
                                         ("tardigrade_revision", "c"*40), ("renode_version", "1.16.1"),
                                         ("shard_count", 5)])
def test_refuse_different_inputs(field, value):
    from merge_state_search import merge_reports

    reports = [model(0), model(1)]
    reports[1]["state_search_shard"][field] = value
    with pytest.raises(ValueError, match="shard 1 mismatched " + field):
        merge_reports(reports)


@pytest.mark.parametrize("indices,error", [([0, 2, 3], "missing shard 1"),
                                          ([2, 0, 1, 2, 3], "duplicate shard 2")])
def test_refuse_missing_or_repeated_shard(indices, error):
    from merge_state_search import merge_reports

    with pytest.raises(ValueError, match=error):
        merge_reports([model(i) for i in indices])


def test_refuse_conflicting_outcomes_for_the_same_first_cut():
    from merge_state_search import merge_reports

    reports = [model(i) for i in range(4)]
    row = reports[1]["runtime_sweep_results"][0]
    row["boot_outcome"] = "wrong_image"
    with pytest.raises(ValueError, match="conflicting outcomes for state " + row["recovery_state_search"]["state_identity"]):
        merge_reports(reports)


@pytest.mark.parametrize("field, value, difference", [
    ("boot_outcome", "wrong_image", "boot_outcome"),
    ("boot_slot", "staging", "boot_slot"),
    ("fault_class", "unrecoverable", "fault_class"),
    ("fault_injected", False, "fault_injected"),
    ("fault_injected", 1, "fault_injected"),
    ("marker_ok", False, "issue_reasons"),
])
def test_both_mergers_refuse_the_same_conflicting_first_cut(
    tmp_path, capsys, field, value, difference,
):
    from tests.test_merge_runtime_sweep_reports import _merge_cli

    # Stop at the shared first cut. Deeper states can reuse its fault index.
    reports = [model(i, count=2, limit=1) for i in range(2)]
    row = reports[1]["runtime_sweep_results"][0]
    target = row["signals"] if field == "marker_ok" else row
    target[field] = value
    identity = row["recovery_state_search"]["state_identity"]

    # Pass the same saved rows to both command lines.
    sweep = _merge_cli(tmp_path, *reports)
    paths = [str(tmp_path / f"slice-{i}.json") for i in range(len(reports))]
    with pytest.raises(SystemExit) as exc:
        main(["merge-state-search", "--output", str(tmp_path / "merged.json"), *paths])
    error = capsys.readouterr().err
    assert exc.value.code == 2
    assert identity in error
    assert difference in error
    assert sweep.returncode == 2
    assert "('fault', 'rs', 0)" in sweep.stderr
    assert difference in sweep.stderr


def test_refuse_a_missing_boot_record_from_a_complete_runner():
    from merge_state_search import merge_reports

    reports = [model(i) for i in range(4)]
    reports[3]["runtime_sweep_results"].pop()
    with pytest.raises(ValueError, match="shard 3 is missing boot records"):
        merge_reports(reports)


def test_cli_merges_saved_reports(tmp_path):
    paths = []
    for index in range(4):
        path = tmp_path / f"{index}.json"
        path.write_text(json.dumps(model(index)))
        paths.append(str(path))
    output = tmp_path / "merged.json"
    assert main(["merge-state-search", "--output", str(output), *paths]) == 0
    assert json.loads(output.read_text())["runtime_sweep_results"] == model()[0]


def test_shard_replay_fails_policy_locally_and_once_after_merge(tmp_path):
    from audit_bootloader import _chain_corpus_context, _finish_chain_corpus
    from chain_corpus import empty_corpus, write_corpus_atomic
    from chain_keys import cut_keys, entry_id

    keys = cut_keys(
        operations([(0, 1), (0, 2)]),
        [("write_image",), ("write_image",)],
        0,
        (),
    )[:1]
    entry = {"id": entry_id(keys), "keys": keys, "last_outcome": "pass", "ever_passed": True}
    path = tmp_path / "corpus.yaml"
    write_corpus_atomic(path, dict(empty_corpus(), entries=[entry]))
    paths = []
    for index in range(2):
        profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
        search = profile.fault_sweep.phase2_fault.state_search
        search.shard_count = 2
        search.shard_index = index
        variables = []
        context = _chain_corpus_context(SimpleNamespace(corpus=path), profile, ROOT, variables)
        envelope = Path(dict(item.split(":", 1) for item in variables)["CHAIN_CORPUS_FILE"])
        entries = json.loads(envelope.read_text())["entries"]
        envelope.unlink()
        report = model(index, count=2, corpus_entries=entries)
        for row in report["runtime_sweep_results"]:
            if row.get("corpus_replay"):
                row["boot_outcome"] = "no_boot"
        corpus, error = _finish_chain_corpus(context, profile, report["runtime_sweep_results"])
        assert corpus["summary"]["regressed"] == (1 if index == 0 else 0)
        assert error == ("fails again after passing" if index == 0 else None)
        report["summary"]["chain_corpus"] = corpus
        shard = tmp_path / f"shard-{index}.json"
        shard.write_text(json.dumps(report))
        paths.append(str(shard))

    output = tmp_path / "merged.json"
    assert main(["merge-state-search", "--output", str(output), *paths]) == 1
    merged = json.loads(output.read_text())
    assert merged["verdict"].startswith("FAIL — chain corpus fails again after passing")
    assert merged["summary"]["chain_corpus"]["summary"]["classifications"] == {
        "fails_again_after_passing": 1,
    }


def test_selected_replay_shard_enforces_policy_and_keeps_one_combined_delta(tmp_path):
    from merge_state_search import merge_reports

    reports, errors, deltas, entries = corpus_shard_reports(tmp_path, 1)

    assert [bool(value) for value in entries] == [False, True]
    assert errors == [None, "fails again after passing"]
    assert [part["summary"]["chain_corpus"]["replay_shard"] for part in reports] == [1, 1]
    assert [part["summary"]["chain_corpus"]["replayed_here"] for part in reports] == [False, True]
    assert deltas[0]["replay_records"] == []
    assert all(not row.get("corpus_replay_step") for row in deltas[0]["rows"])
    assert len(deltas[1]["replay_records"]) == 1
    assert any(row.get("corpus_replay_step") for row in deltas[1]["rows"])
    assert any(not row.get("corpus_replay_step") for row in deltas[1]["rows"])

    merged = merge_reports(reports)
    corpus = merged["summary"]["chain_corpus"]
    assert merged["verdict"].startswith("FAIL — chain corpus fails again after passing")
    assert corpus["summary"]["classifications"] == {"fails_again_after_passing": 1}
    assert len(corpus["summary"]["entries"]) == 1


@pytest.mark.parametrize(
    ("policy", "status", "resolutions", "expected"),
    [
        ("error_on_not_found", "not_found", [], "not found"),
        ("error_on_deferred", "deferred", [], "deferred"),
        (
            "error_on_approximate",
            "replayed",
            [{"status": "approximate"}],
            "approximate resolution",
        ),
    ],
)
def test_merged_shards_enforce_replay_record_policies(
    tmp_path, policy, status, resolutions, expected
):
    from merge_state_search import merge_reports

    reports, _errors, _deltas, _entries = corpus_shard_reports(tmp_path, 1)
    for report in reports:
        corpus = report["summary"]["chain_corpus"]
        corpus["policy"] = {
            "error_on_regression": False,
            "error_on_different_failure": False,
            "error_on_not_found": False,
            "error_on_deferred": False,
            "error_on_approximate": False,
            policy: True,
        }
    replay = reports[1]["summary"]["chain_corpus"]
    record = replay["records"][0]
    record["status"] = status
    record["resolutions"] = resolutions
    replay["entries_replayed"] = int(status == "replayed")
    replay["entries_not_found"] = int(status == "not_found")
    replay["entries_deferred"] = int(status == "deferred")

    merged = merge_reports(reports)

    assert merged["verdict"].startswith("FAIL — chain corpus")
    assert expected in merged["verdict"]
    assert record["entry_id"] in merged["verdict"]


def test_all_replay_shards_enforce_approximate_policy_from_every_shard(tmp_path):
    from merge_state_search import merge_reports

    reports, _errors, _deltas, _entries = corpus_shard_reports(tmp_path, "all")
    for report in reports:
        report["summary"]["chain_corpus"]["policy"] = {
            "error_on_regression": False,
            "error_on_different_failure": False,
            "error_on_not_found": False,
            "error_on_deferred": False,
            "error_on_approximate": True,
        }
    record = reports[1]["summary"]["chain_corpus"]["records"][0]
    record["resolutions"] = [{"status": "approximate"}]

    merged = merge_reports(reports)

    assert merged["verdict"].startswith("FAIL — chain corpus")
    assert "shard 1" in merged["verdict"]
    assert "approximate resolution" in merged["verdict"]


def test_complete_search_policy_uses_merged_corpus_replay_accounting(tmp_path):
    from merge_state_search import merge_reports

    reports, _errors, _deltas, _entries = corpus_shard_reports(tmp_path, 1)
    for report in reports:
        report["state_search_shard"]["report_context"][
            "require_complete_state_search"
        ] = True
        search = report["summary"]["runtime_sweep"]["recovery_state_search"]
        search.setdefault("first_cuts_out_of_range", 0)
        search.setdefault("first_cut_programs_out_of_range", 0)
        search.setdefault("first_cut_erases_out_of_range", 0)
        report["summary"]["chain_corpus"]["policy"] = {
            "error_on_regression": False,
            "error_on_different_failure": False,
            "error_on_not_found": False,
            "error_on_deferred": False,
            "error_on_approximate": False,
        }
    replay = reports[1]["summary"]["chain_corpus"]
    replay["entries_replayed"] = 0
    replay["entries_not_found"] = 0
    replay["entries_deferred"] = 0

    merged = merge_reports(reports)

    assert merged["verdict"].startswith("FAIL")
    assert "complete state-search policy" in merged["verdict"]
    assert "replay accounting must balance" in merged["verdict"]
    corpus = merged["summary"]["runtime_sweep"]["recovery_state_search"][
        "corpus"
    ]
    assert corpus["entries_available"] == 1
    assert corpus["entries_replayed"] == 0


def test_complete_policy_accepts_nonempty_corpus_per_shard_and_after_merge(
    tmp_path,
):
    from audit_report import complete_state_search_policy_reason
    from merge_state_search import merge_reports
    from profile_loader import _parse_known_findings

    reports, _errors, _deltas, _entries = corpus_shard_reports(tmp_path, 1)
    classes = _parse_known_findings({
        "merged_failure": {"finding_codes": ["MERGED_FAILURE"]},
    })
    policy = {
        "error_on_regression": False,
        "error_on_different_failure": False,
        "error_on_not_found": False,
        "error_on_deferred": False,
        "error_on_approximate": False,
    }
    for report in reports:
        context = report["state_search_shard"]["report_context"]
        context["require_complete_state_search"] = True
        context["known_findings"] = classes
        sweep = report["summary"]["runtime_sweep"]
        search = sweep["recovery_state_search"]
        for field in (
            "first_cuts_out_of_range",
            "first_cut_programs_out_of_range",
            "first_cut_erases_out_of_range",
        ):
            search[field] = 0
        sweep["unclassified_findings"] = 0
        report["summary"]["chain_corpus"]["policy"] = policy
        for row in report["runtime_sweep_results"]:
            if row.get("boot_outcome") == "no_boot":
                row["finding_codes"] = ["MERGED_FAILURE"]

        assert search["corpus"]["configured"] is True
        assert search["corpus"]["entries_available"] == 1
        assert search["corpus"][
            "replay_boots_counted_in_states_booted"
        ] is False
        assert complete_state_search_policy_reason(sweep) is None

    merged = merge_reports(reports)
    merged_search = merged["summary"]["runtime_sweep"][
        "recovery_state_search"
    ]
    assert merged["verdict"].startswith("PASS")
    assert merged_search["corpus"]["configured"] is True
    assert merged_search["corpus"][
        "replay_boots_counted_in_states_booted"
    ] is False


def test_write_site_selected_replay_shard_merges_with_exploration(tmp_path):
    from merge_state_search import merge_reports

    reports, errors, deltas, entries = corpus_shard_reports(
        tmp_path, 1, order="write_site"
    )
    assert [bool(value) for value in entries] == [False, True]
    assert errors == [None, "fails again after passing"]
    assert [len(delta["replay_records"]) for delta in deltas] == [0, 1]
    merged = merge_reports(reports)
    assert merged["summary"]["chain_corpus"]["replay_shard"] == 1
    assert merged["summary"]["runtime_sweep"]["recovery_state_search"][
        "stopped_reason"
    ] == "complete"


def test_all_replay_shards_report_once_and_disagreement_is_refused(tmp_path):
    import copy

    from merge_state_search import merge_reports

    reports, errors, _, entries = corpus_shard_reports(tmp_path, "all")
    assert [bool(value) for value in entries] == [True, True]
    assert errors == ["fails again after passing", "fails again after passing"]

    merged = merge_reports(reports)
    corpus = merged["summary"]["chain_corpus"]
    assert corpus["summary"]["classifications"] == {"fails_again_after_passing": 1}
    assert len(corpus["summary"]["entries"]) == 1

    disagreeing = copy.deepcopy(reports)
    entry = disagreeing[1]["summary"]["chain_corpus"]["summary"]["entries"][0]
    entry["classification"] = "still_passes"
    with pytest.raises(ValueError, match="replay shards disagree about entry"):
        merge_reports(disagreeing)


def test_input_digest_uses_inherited_profile_and_image_contents(tmp_path):
    from audit_bootloader import _state_search_shard_inputs

    profile = ROOT / "examples/phase2_mram_parity/profile_state_search_16_corrupted.yaml"
    image = tmp_path / "image.bin"
    image.write_bytes(b"one")
    def inputs(index, limit=32):
        path = tmp_path / f"shard-{index}.yaml"
        path.write_text(f"base_profile: {profile}\nimages:\n  exec: {image}\nfault_sweep:\n"
                        f"  phase2_fault:\n    state_search: {{shard_count: 4, shard_index: {index}, max_new_states: {limit}}}\n")
        parsed = load_profile(path, repo_root=ROOT)
        config = parsed.fault_sweep.phase2_fault.state_search.to_runtime_dict()
        assert (config["shard_index"], config["shard_count"]) == (index, 4)
        return _state_search_shard_inputs(parsed, ROOT)
    baseline = inputs(0)
    assert inputs(3) == baseline
    assert inputs(0, 40)["profile_sha256"] != baseline["profile_sha256"]
    image.write_bytes(b"two")
    assert inputs(0)["firmware_sha256"] != baseline["firmware_sha256"]


@pytest.mark.parametrize("count,index", [(0, 0), (2, -1), (2, 2), (True, 0), (4, 1.5)])
def test_invalid_shard_config(count, index):
    with pytest.raises(ProfileError, match="state_search.shard"):
        RecoveryStateSearchConfig(shard_count=count, shard_index=index)
    assert "shard_count" not in RecoveryStateSearchConfig().to_runtime_dict()


def test_call_context_shard_partition_profile_and_no_corpus_runtime_wiring(tmp_path):
    config = RecoveryStateSearchConfig(
        enabled=True, shard_count=4, shard_index=2,
        shard_partition="call_context",
    )
    assert config.to_runtime_dict()["shard_partition"] == "call_context"

    overlay = tmp_path / "call-context-shard.yaml"
    overlay.write_text(
        "base_profile: {}\n"
        "fault_sweep:\n"
        "  phase2_fault:\n"
        "    state_search:\n"
        "      shard_count: 4\n"
        "      shard_index: 2\n"
        "      shard_partition: call_context\n".format(
            ROOT / "tests/fixtures/chain_corpus/profile_host.yaml"
        )
    )
    profile = load_profile(overlay, repo_root=ROOT)
    search = profile.fault_sweep.phase2_fault.state_search
    assert isinstance(search.corpus, ChainCorpusConfig)
    encoded = next(
        value.split(":", 1)[1]
        for value in profile.robot_vars(ROOT)
        if value.startswith("PHASE2_STATE_SEARCH_B64:")
    )
    runtime = json.loads(base64.b64decode(encoded))

    assert runtime["shard_partition"] == "call_context"
    assert any(v.startswith("RECOVERY_SYMBOLS_B64:") for v in profile.robot_vars(ROOT))
    assert runtime["chain_key_ranges"]
    assert "corpus" not in runtime


def test_invalid_shard_partition_is_rejected():
    with pytest.raises(ProfileError, match="shard_partition"):
        RecoveryStateSearchConfig(
            shard_count=2, shard_partition="executable_bytes"
        )


@pytest.mark.parametrize("detached", [False, True])
def test_merge_refuses_cross_check_without_positive_evidence(detached):
    from merge_state_search import merge_reports

    reports = [model(i) for i in range(4)]
    if detached:
        reports[0]["state_search_shard"]["cross_checks"].append([[99, 99], {"matched": False}])
    else:
        meta = next(r["recovery_state_search"] for r in reports[0]["runtime_sweep_results"]
                    if "cross_check" in r["recovery_state_search"])
        meta["cross_check"]["matched"] = False
    with pytest.raises(ValueError, match="shard 0.*cross-check"):
        merge_reports(reports)

@pytest.mark.parametrize("limit", [1, 3, 6])
@pytest.mark.parametrize("index", range(4))
def test_shard_resume_preserves_evidence_and_counts(index, limit):
    first = model(index, limit, explorer_only=True)
    first.run()
    checkpoint = json.loads(json.dumps(first.checkpoint({})))
    expected = model(index, explorer_only=True)
    rows, summary = expected.run()
    if checkpoint is None:
        assert len(first.results) == len(rows)
        return
    resumed = model(index, 100 - limit, explorer_only=True)
    resumed.restore(checkpoint, {})
    actual, resumed_summary = resumed.run()
    for row in actual:
        row["recovery_state_search"].pop("resume_origin")
    assert actual == rows
    assert resumed_summary == summary
    assert resumed.partition == expected.partition


def test_call_context_shard_resume_preserves_partition_keys():
    first = model(
        1, limit=3, count=2, explorer_only=True,
        shard_partition="call_context", executable_byte=0x11,
    )
    first.run()
    checkpoint = json.loads(json.dumps(first.checkpoint({})))
    expected = model(
        1, count=2, explorer_only=True,
        shard_partition="call_context", executable_byte=0x11,
    )
    expected_rows, expected_summary = expected.run()
    resumed = model(
        1, limit=97, count=2, explorer_only=True,
        shard_partition="call_context", executable_byte=0x11,
    )
    resumed.restore(checkpoint, {})
    actual_rows, actual_summary = resumed.run()
    for row in actual_rows:
        row["recovery_state_search"].pop("resume_origin", None)

    assert actual_rows == expected_rows
    assert actual_summary == expected_summary
    assert resumed.partition == expected.partition


def test_checkpoint_rejects_different_shard_partition():
    first = model(
        1, limit=1, count=2, explorer_only=True,
        shard_partition="call_context", executable_byte=0x11,
    )
    first.run()
    checkpoint = first.checkpoint({})

    with pytest.raises(ValueError, match="shard_partition"):
        model(1, count=2, explorer_only=True).restore(checkpoint, {})


@pytest.mark.parametrize("index,count,field", [(0, 4, "shard_index"), (1, 3, "shard_count"),
                                               (None, 1, "shard_index")])
def test_cannot_move_checkpoint_to_another_shard(index, count, field):
    first = model(1, limit=1, explorer_only=True)
    first.run()
    with pytest.raises(ValueError, match=field):
        model(index, count=count, explorer_only=True).restore(first.checkpoint({}), {})


def test_nonzero_replay_shard_checkpoint_does_not_repeat_replay(tmp_path):
    from audit_bootloader import _chain_corpus_context, _finish_chain_corpus
    from chain_corpus import empty_corpus, load_delta, write_corpus_atomic
    from chain_keys import cut_keys, entry_id

    keys = cut_keys(
        operations([(0, 1), (0, 2)]),
        [("write_image",), ("write_image",)],
        0,
        (),
    )[:1]
    entry = {"id": entry_id(keys), "keys": keys, "last_outcome": "pass", "ever_passed": True}
    path = tmp_path / "corpus.yaml"
    write_corpus_atomic(path, dict(empty_corpus(), entries=[entry]))
    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.shard_count = 2
    search.shard_index = search.corpus.replay_shard = 1
    variables = []
    context = _chain_corpus_context(SimpleNamespace(corpus=path), profile, ROOT, variables)
    envelope = Path(dict(item.split(":", 1) for item in variables)["CHAIN_CORPUS_FILE"])
    corpus_entries = json.loads(envelope.read_text())["entries"]
    envelope.unlink()

    first = model(1, limit=1, count=2, explorer_only=True, corpus_entries=corpus_entries)
    first_rows, _ = first.run()
    checkpoint = json.loads(json.dumps(first.checkpoint({})))
    assert checkpoint is not None
    first_report, _ = _finish_chain_corpus(context, profile, first_rows)
    first_delta = load_delta(path.with_name(first_report["delta"]))
    assert len(first_delta["replay_records"]) == 1
    assert any(row.get("corpus_replay_step") for row in first_delta["rows"])
    assert any(not row.get("corpus_replay_step") for row in first_delta["rows"])

    expected = model(1, count=2, explorer_only=True, corpus_entries=corpus_entries)
    expected_rows, expected_summary = expected.run()
    resumed = model(1, limit=99, count=2, explorer_only=True, corpus_entries=corpus_entries)
    resumed.restore(checkpoint, {})
    actual, actual_summary = resumed.run()
    for row in actual:
        row["recovery_state_search"].pop("resume_origin", None)

    assert actual == expected_rows
    assert actual_summary == expected_summary
    assert sum(bool(row.get("corpus_replay_step")) for row in actual) == 1
    resumed_report, _ = _finish_chain_corpus(context, profile, actual)
    resumed_delta = load_delta(path.with_name(resumed_report["delta"]))
    assert len(resumed_delta["replay_records"]) == 1
    assert sum(bool(row.get("corpus_replay_step")) for row in resumed_delta["rows"]) == 1
    assert sum(not row.get("corpus_replay_step") for row in resumed_delta["rows"]) > 1


@pytest.mark.parametrize("index", range(4))
def test_shard_plan_predicts_owned_second_generation(index):
    explorer = model(index, explorer_only=True, plan_only=True)
    _, summary = explorer.run()
    assert explorer.checkpoint({}) is None
    full = model(index)
    rows = full["runtime_sweep_results"]
    actual = [row for row in rows if row["recovery_state_search"]["generation"] <= 2]
    plan = summary["generation_two_plan"]
    assert plan["recovery_boots_through_generation_two"] == len(actual)
    roots = [row for row in actual if row["recovery_state_search"]["generation"] == 1]
    counts = [len(row["shard_expansion"]["edges"]) for row in roots]
    traces = summary["first_cut_traces"]
    full_traces = full["summary"]["runtime_sweep"]["recovery_state_search"]["first_cut_traces"]
    for plan_row, full_row in zip(traces, full_traces, strict=True):
        assert {key: plan_row[key] for key in full_row} == full_row
    assert [r["owned_generation_two_candidates"] for r in traces] == counts
    assert plan["generation_two_candidates"] == sum(counts)


def test_best_first_unlimited_shard_merge_without_cross_checks_matches_single():
    from merge_state_search import merge_reports

    sample = 0
    reports = [model(i, limit=100, sample=sample, order="best_first") for i in reversed(range(4))]
    merged = merge_reports(reports)
    rows, summary = model(limit=100, sample=sample, order="best_first")
    assert merged["runtime_sweep_results"] == rows
    assert merged["summary"]["runtime_sweep"]["recovery_state_search"] == summary
    assert merged["summary"]["runtime_sweep"]["campaign_complete"] is True
    bfs_rows, _bfs_summary = model(limit=100, sample=sample, order="breadth_first")
    assert {
        r["recovery_state_search"]["state_identity"]: r["boot_outcome"] for r in rows
    } == {
        r["recovery_state_search"]["state_identity"]: r["boot_outcome"] for r in bfs_rows
    }


@pytest.mark.parametrize("sample", [1, 2, 3])
def test_complete_best_first_merge_rejects_unchecked_representative_chain(sample):
    from merge_state_search import merge_reports

    reports = [
        model(i, limit=100, sample=sample, order="best_first")
        for i in reversed(range(4))
    ]
    with pytest.raises(ValueError, match="missing cross-check evidence"):
        merge_reports(reports)


@pytest.mark.parametrize("limit", [1, 3, 6])
@pytest.mark.parametrize("index", range(4))
def test_best_first_shard_resume_preserves_evidence_and_counts(index, limit):
    first = model(index, limit, explorer_only=True, order="best_first")
    first.run()
    checkpoint = json.loads(json.dumps(first.checkpoint({})))
    expected = model(index, explorer_only=True, order="best_first")
    rows, summary = expected.run()
    if checkpoint is None:
        assert len(first.results) == len(rows)
        return
    resumed = model(index, 100 - limit, explorer_only=True, order="best_first")
    resumed.restore(checkpoint, {})
    actual, resumed_summary = resumed.run()
    for row in actual:
        row["recovery_state_search"].pop("resume_origin")
    assert actual == rows
    assert resumed_summary == summary
    assert resumed.partition == expected.partition


@pytest.mark.parametrize("limit", [1, 3, 6])
@pytest.mark.parametrize("index", range(4))
def test_write_site_shard_resume_preserves_ranking_evidence_and_counts(index, limit):
    first = model(index, limit, explorer_only=True, order="write_site")
    first.run()
    checkpoint = json.loads(json.dumps(first.checkpoint({})))
    expected = model(index, explorer_only=True, order="write_site")
    rows, summary = expected.run()
    if checkpoint is None:
        assert len(first.results) == len(rows)
        return
    resumed = model(index, 100 - limit, explorer_only=True, order="write_site")
    resumed.restore(checkpoint, {})
    actual, resumed_summary = resumed.run()
    for row in actual:
        row["recovery_state_search"].pop("resume_origin")
    assert actual == rows
    assert resumed_summary == summary
    assert resumed.partition == expected.partition


@pytest.mark.parametrize("index", range(4))
def test_write_site_shard_plan_predicts_ranked_second_generation(index):
    explorer = model(
        index, explorer_only=True, plan_only=True, order="write_site"
    )
    _, summary = explorer.run()
    assert explorer.checkpoint({}) is None
    full = model(index, order="write_site")
    actual = [
        row
        for row in full["runtime_sweep_results"]
        if row["recovery_state_search"]["generation"] <= 2
    ]
    plan = summary["generation_two_plan"]
    assert plan["recovery_boots_through_generation_two"] == len(actual)
    traces = summary["first_cut_traces"]
    full_traces = full["summary"]["runtime_sweep"]["recovery_state_search"][
        "first_cut_traces"
    ]
    for plan_row, full_row in zip(traces, full_traces, strict=True):
        assert {key: plan_row[key] for key in full_row} == full_row
    assert plan["generation_two_candidates"] == sum(
        row["owned_generation_two_candidates"] for row in traces
    )


def test_state_search_merge_carries_notice_texts_from_all_shards(tmp_path):
    from merge_state_search import merge_reports
    from script_notices import NoticeRecorder

    reports = [model(i) for i in range(4)]
    for i, report in enumerate(reports):
        recorder = NoticeRecorder(str(tmp_path))
        recorder.record('shared notice')
        recorder.record('shard {}'.format(i))
        report['notices'] = recorder.summary
    merged = merge_reports(reports)
    assert merged['notices'] == merge_reports(list(reversed(reports)))['notices']
    assert merged['notices']['entries'] == [
        {'text': 'shard {}'.format(i), 'calls': 1} for i in range(4)
    ] + [{'text': 'shared notice', 'calls': 4}]

    paths = []
    for i, report in enumerate(reports):
        path = tmp_path / 'shard-{}.json'.format(i)
        path.write_text(json.dumps(report))
        paths.append(str(path))
    output = tmp_path / 'merged.json'
    assert main(['merge-state-search', *paths, '--output', str(output)]) == 0
    assert json.loads(output.read_text())['notices'] == merged['notices']
