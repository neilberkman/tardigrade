# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path
import base64
import hashlib
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from chain_corpus import (  # noqa: E402
    ChainCorpusError,
    CorpusPublishRefused,
    CorpusSizeLimitError,
    corpus_history_refusals,
    corpus_policy_failure,
    corpus_summary,
    corpus_text,
    delta_payload_sha256,
    discovery_candidates,
    empty_corpus,
    load_corpus,
    load_delta,
    load_key_chain_spec,
    make_delta,
    merge_deltas,
    normalize_corpus,
    parse_point_chain,
    publish_deltas,
    replay_classification,
    replay_order,
    seed_entry,
    supersede_corpus_entry,
    update_corpus,
    write_corpus_atomic,
    write_delta_atomic,
)
from chain_keys import cut_keys, entry_id  # noqa: E402
from chain_keys import TraceKeys  # noqa: E402
from chain_corpus_symbols import DwarfFunctions, OperationNames  # noqa: E402
from profile_loader import (  # noqa: E402
    ChainCorpusConfig, ProfileError, RecoveryStateSearchConfig, load_profile,
)


_make_delta = make_delta


def make_delta(*args, **kwargs):
    """Build synthetic completed deltas with content-bound audit evidence."""
    delta = _make_delta(*args, **kwargs)
    provenance = delta.get("provenance")
    audit = provenance.get("audit") if isinstance(provenance, dict) else None
    if isinstance(audit, dict) and audit.get("status") == "passed":
        audit.setdefault("delta_sha256", delta_payload_sha256(delta))
    return delta


def test_corpus_supplies_prepared_function_data_with_external_asset_root(tmp_path):
    from audit_bootloader import _chain_corpus_context
    from chain_corpus_symbols import prepare_recovery_symbols

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    variables = []
    _chain_corpus_context(SimpleNamespace(corpus=tmp_path / "corpus.yaml"),
                          profile, tmp_path, variables)
    encoded = dict(item.split(":", 1) for item in variables)
    try:
        assert json.loads(base64.b64decode(encoded["RECOVERY_SYMBOLS_B64"])) == json.loads(
            json.dumps(prepare_recovery_symbols(profile.symbol_source_path(tmp_path), require_dwarf=True))
        )
    finally:
        Path(encoded["CHAIN_CORPUS_FILE"]).unlink(missing_ok=True)


def test_corpus_function_data_uses_symbols_elf(tmp_path):
    from audit_bootloader import _chain_corpus_context

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    symbols_elf = ROOT / "examples/recovery_coverage_parity/firmware.elf"
    profile.symbols_elf = str(symbols_elf)
    profile.fault_sweep.phase2_fault.state_search.shard_partition = "call_context"
    variables = []
    _chain_corpus_context(SimpleNamespace(corpus=tmp_path / "corpus.yaml"),
                          profile, ROOT, variables)
    encoded = dict(item.split(":", 1) for item in variables)
    try:
        table = json.loads(base64.b64decode(encoded["RECOVERY_SYMBOLS_B64"]))
        assert table["elf_sha256"] == hashlib.sha256(symbols_elf.read_bytes()).hexdigest()
        profile_table = next(v.split(":", 1)[1] for v in profile.robot_vars(ROOT)
                             if v.startswith("RECOVERY_SYMBOLS_B64:"))
        assert json.loads(base64.b64decode(profile_table)) == table
    finally:
        Path(encoded["CHAIN_CORPUS_FILE"]).unlink(missing_ok=True)


def test_profile_symbol_source_falls_back_to_bootloader(tmp_path):
    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    assert profile.symbol_source_path(tmp_path) == profile.resolve_path(
        tmp_path, profile.bootloader_elf
    )
    profile.symbols_elf = str(ROOT / "examples/recovery_coverage_parity/firmware.elf")
    assert profile.symbol_source_path(tmp_path) == profile.symbols_elf


def test_large_corpus_is_passed_by_file_and_mounted_for_docker(tmp_path):
    from audit_bootloader import _chain_corpus_context
    from renode_runner import prepare_renode_command

    entries = []
    for index in range(40):
        key = {
            "kind": "write",
            "function": "write_image",
            "call_chain": ["caller_{}_{}".format(index, "x" * 4000)],
            "target": {"address": 0x1000 + index},
            "occurrence": 1,
            "index_hint": index,
        }
        entries.append(corpus_entry([key]))
    path = tmp_path / "large-corpus.yaml"
    write_corpus_atomic(path, dict(empty_corpus(), entries=entries))
    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    variables = []

    _chain_corpus_context(SimpleNamespace(corpus=path), profile, ROOT, variables)

    values = dict(item.split(":", 1) for item in variables)
    envelope_path = Path(values["CHAIN_CORPUS_FILE"])
    try:
        assert envelope_path.stat().st_size > 128 * 1024
        assert len(json.loads(envelope_path.read_text())["entries"]) == len(entries)
        assert max(map(len, variables)) < 128 * 1024
        command = prepare_renode_command(
            "docker://renode:test",
            ["docker://renode:test", "--variable", "CHAIN_CORPUS_FILE:" + str(envelope_path)],
            ROOT,
            {},
        )
        assert max(map(len, command)) < 128 * 1024
        resolved = envelope_path.resolve()
        assert "CHAIN_CORPUS_FILE:" + str(resolved) in command
        mount = "{}:{}".format(resolved.parent, resolved.parent)
        assert mount in command
    finally:
        envelope_path.unlink(missing_ok=True)


def operation(index, offset=0, pc="0x1000"):
    return {
        "kind": "write", "operation_index": index, "offset": offset,
        "pc": pc, "sequence": index,
    }


def key_chain(function="copy_image", indices=(0,), offsets=None):
    offsets = list(offsets if offsets is not None else indices)
    operations = [operation(index, offset) for index, offset in zip(indices, offsets)]
    return cut_keys(operations, [(function, "boot_go")] * len(operations), 0x1000, ())


def row(keys, *, outcome="wrong_image", state="a" * 64, new_coverage=False,
        entry=None, index=None):
    cuts = []
    for position, key in enumerate(keys):
        cut_index = key["index_hint"] if index is None or position + 1 < len(keys) else index
        cuts.append({
            "operation": key["kind"], "operation_index": cut_index,
            "trace_sequence": cut_index, "address": "0x{:08X}".format(
                key["target"].get("address", 0x1000)
            ), "fault_type": "power_loss", "corpus_key": key,
        })
    result = {
        "boot_outcome": outcome,
        "fault_class": "unrecoverable" if outcome != "success" else "recoverable",
        "fault_injected": True,
        "signals": {},
        "recovery_state_search": {
            "generation": len(keys), "state_identity": state,
            "chain": {"cuts": cuts},
            "coverage": {"reached_new_coverage": new_coverage},
        },
    }
    if new_coverage:
        result["recovery_coverage"] = {"executed_pcs": [0x2000]}
    if entry:
        result["corpus_replay_step"] = True
        result["corpus_replay"] = {"entry_id": entry, "final": True}
    return result


def corpus_entry(keys, outcome="fail", ever_passed=False, purposes=None):
    return {
        "id": entry_id(keys), "keys": keys,
        "signature": {"outcome": "wrong_image", "issue_reasons": ["boot_outcome"]},
        "state_identity": "a" * 64, "purposes": purposes or ["failure"],
        "last_outcome": outcome, "last_classification": "new",
        "not_found_runs": 0, "ever_passed": ever_passed,
        "pass_streak": 1 if outcome == "pass" else 0,
        "failure_streak": 1 if outcome == "fail" else 0,
    }


def test_point_id_seed_import_is_one_step_and_deterministic(tmp_path):
    path = tmp_path / "nightly.yaml"
    corpus = load_corpus(path, seeds=["w[9] -> e[2]", ["w[1]", "w[3]"]])
    write_corpus_atomic(path, corpus)
    reloaded = load_corpus(path)

    assert parse_point_chain("w[9] -> e[2]") == [
        {"kind": "write", "index": 9}, {"kind": "erase", "index": 2}
    ]
    assert len(reloaded["entries"]) == 2
    assert corpus_text(reloaded) == path.read_text()
    assert "/" not in path.read_text()


@pytest.mark.parametrize(
    ("purposes", "expected"),
    [(None, ["seed"]), ([], ["seed"]), (["manual"], ["manual", "seed"])],
)
def test_point_id_entries_always_normalize_with_seed_purpose(purposes, expected):
    entry = {"point_ids": ["w[3]"], "not_found_runs": 0}
    if purposes is not None:
        entry["purposes"] = purposes

    normalized = normalize_corpus(dict(empty_corpus(), entries=[entry]))

    assert normalized["entries"][0]["purposes"] == expected


def test_empty_purpose_point_seed_cannot_age_out_of_published_history():
    raw = {
        "point_ids": ["w[3]"], "purposes": [], "not_found_runs": 0,
    }
    corpus = normalize_corpus(dict(empty_corpus(), entries=[raw]))
    seed_id = corpus["entries"][0]["id"]
    record = {"entry_id": seed_id, "status": "not_found"}

    for _ in range(3):
        corpus, _ = publish_deltas(
            corpus, [make_delta(corpus, [], [record])],
            retain_not_found_runs=3,
        )
    corpus, report = publish_deltas(
        corpus, [make_delta(corpus, [], [record])],
        retain_not_found_runs=3,
    )

    assert report["refused"] == []
    assert corpus["retired"] == []
    assert corpus["entries"][0]["id"] == seed_id
    assert corpus["entries"][0]["purposes"] == ["seed"]
    assert corpus["entries"][0]["not_found_runs"] == 4
    assert report["merge_summary"]["entries"][0]["protected"] is True

    dropped = dict(empty_corpus(), retired=[dict(corpus["entries"][0], retired_reason="not_found_for_4_runs")])
    assert corpus_history_refusals(corpus, dropped, [record]) == [{
        "rule": "protected_purpose_history",
        "entry_id": seed_id,
        "purposes": ["seed"],
        "reason": "merge would retire or remove a protected corpus chain",
    }]


def test_empty_purpose_keyed_entry_still_retires_after_not_found_limit():
    keyed = corpus_entry(key_chain(function="ordinary", indices=(3,)))
    keyed["purposes"] = []
    corpus = normalize_corpus(dict(empty_corpus(), entries=[keyed]))
    record = {"entry_id": keyed["id"], "status": "not_found"}

    for _ in range(4):
        corpus, _ = update_corpus(
            corpus, [], [record], retain_not_found_runs=3,
        )

    assert corpus["entries"] == []
    assert corpus["retired"][0]["id"] == keyed["id"]
    assert corpus["retired"][0]["not_found_runs"] == 4


@pytest.mark.parametrize("outcome", ["success", "wrong_image"])
def test_first_seed_outcome_is_neither_fixed_nor_regressed(tmp_path, outcome):
    base = load_corpus(tmp_path / "absent.yaml", seeds=["w[0] -> w[1]"])
    seed_id = base["entries"][0]["id"]
    keys = key_chain(indices=(0, 1))
    result = row(keys, entry=seed_id, outcome=outcome)
    records = [{
        "entry_id": seed_id,
        "status": "replayed",
        "resolved_keys": keys,
        "resolutions": [
            {"status": "exact", "observed_key": key} for key in keys
        ],
    }]

    _, summary = update_corpus(base, [result], records)

    assert summary["classifications"] == {"first_replay": 1}
    assert summary["fixed"] == summary["regressed"] == 0


def test_publish_compares_working_corpus_with_explicit_configured_seeds():
    working = empty_corpus()
    seeded = dict(empty_corpus(), entries=[seed_entry("w[4] -> e[1]")])
    seed_id = seeded["entries"][0]["id"]
    delta = make_delta(
        seeded, [], [{"entry_id": seed_id, "status": "not_found"}]
    )

    merged, report = publish_deltas(working, [delta], seeds=["w[4] -> e[1]"])

    assert [entry["id"] for entry in merged["entries"]] == [seed_id]
    assert report["status"] == "published"
    assert report["kept"] == [seed_id]


def test_publish_refuses_unconfigured_seed_injected_by_delta():
    seeded = dict(empty_corpus(), entries=[seed_entry("w[4] -> e[1]")])
    seed_id = seeded["entries"][0]["id"]
    delta = make_delta(
        seeded, [], [{"entry_id": seed_id, "status": "not_found"}]
    )

    with pytest.raises(CorpusPublishRefused) as refused:
        publish_deltas(empty_corpus(), [delta])

    assert refused.value.report["refused"] == [{
        "rule": "working_base",
        "delta": 0,
        "reason": "delta base does not match the complete working corpus",
    }]


@pytest.mark.parametrize("status", ["not_found", "budget_exhausted"])
def test_partial_replay_does_not_rekey_or_require_resolved_seed(status):
    seed = seed_entry("w[4] -> e[1]")
    base = dict(empty_corpus(), entries=[seed])
    replay = row(key_chain(indices=(4,)), entry=seed["id"])
    replay["corpus_replay_step"] = True
    replay["corpus_replay"]["final"] = True
    record = {
        "entry_id": seed["id"],
        "status": status,
        "resolved_keys": key_chain(indices=(4,)),
        "resolutions": [{"status": "exact"}, {"status": "not_found"}],
    }

    merged, report = publish_deltas(base, [make_delta(base, [replay], [record])])

    assert [entry["id"] for entry in merged["entries"]] == [seed["id"]]
    assert report["rekeyed_seeds"] == []
    assert report["retired"] == []


@pytest.mark.parametrize("purpose", ["seed", "boundary"])
def test_publish_refuses_to_retire_protected_purpose(purpose):
    if purpose == "seed":
        protected = seed_entry("w[2]")
    else:
        protected = corpus_entry(
            key_chain(function="boundary", indices=(2,)),
            ever_passed=False,
            purposes=["boundary"],
        )
    base = dict(empty_corpus(), entries=[protected])
    delta = make_delta(
        base, [], [{"entry_id": protected["id"], "status": "not_found"}]
    )

    published, report = publish_deltas(base, [delta], retain_not_found_runs=0)

    assert report["refused"] == []
    assert published["retired"] == []
    assert published["entries"][0]["id"] == protected["id"]
    assert published["entries"][0]["not_found_runs"] == 1
    assert report["merge_summary"]["entries"][0]["protected"] is True

    retired_candidate = dict(
        empty_corpus(),
        retired=[dict(protected, retired_reason="not_found_for_1_runs")],
    )
    assert corpus_history_refusals(
        base, retired_candidate, [{"entry_id": protected["id"], "status": "not_found"}]
    ) == [{
        "rule": "protected_purpose_history",
        "entry_id": protected["id"],
        "purposes": [purpose],
        "reason": "merge would retire or remove a protected corpus chain",
    }]


def _completed_point_seed_import(*, boundary=False):
    seed = seed_entry("w[0]")
    if boundary:
        seed["purposes"].append("boundary")
        seed["purposes"].sort()
    keys = key_chain(function="imported_seed", indices=(0,))
    replay = row(keys, entry=seed["id"], outcome="success")
    resolutions = [{"status": "exact", "observed_key": keys[0]}]
    record = {
        "entry_id": seed["id"], "status": "replayed",
        "resolved_keys": keys, "resolutions": resolutions,
    }
    return dict(empty_corpus(), entries=[seed]), seed, keys, replay, record


def test_boundary_seed_can_complete_keyed_import_without_losing_protection():
    base, seed, keys, replay, record = _completed_point_seed_import(boundary=True)

    updated, _ = update_corpus(base, [replay], [record])
    published, report = publish_deltas(
        base, [make_delta(base, [replay], [record])]
    )

    assert corpus_history_refusals(base, updated, [record]) == []
    assert published == updated
    assert report["refused"] == []
    assert [entry["id"] for entry in updated["entries"]] == [entry_id(keys)]
    imported = updated["entries"][0]
    assert imported["purposes"] == ["boundary", "seed"]
    assert imported["seed_ids"] == [seed["id"]]


def test_seed_only_point_entry_still_completes_keyed_import():
    base, seed, keys, replay, record = _completed_point_seed_import()

    updated, _ = update_corpus(base, [replay], [record])

    assert corpus_history_refusals(base, updated, [record]) == []
    assert updated["entries"][0]["id"] == entry_id(keys)
    assert updated["entries"][0]["seed_ids"] == [seed["id"]]


def test_boundary_seed_disappearance_without_completed_import_is_refused():
    seed = seed_entry("w[0]")
    seed["purposes"] = ["boundary", "seed"]
    seed["not_found_runs"] = 3
    base = dict(empty_corpus(), entries=[seed])
    record = {"entry_id": seed["id"], "status": "not_found"}

    updated, summary = update_corpus(
        base, [], [record], retain_not_found_runs=3,
    )

    assert updated["entries"][0]["id"] == seed["id"]
    assert updated["entries"][0]["not_found_runs"] == 4
    assert summary["entries"][0]["protected"] is True

    dropped = dict(empty_corpus(), retired=[dict(seed, retired_reason="not_found_for_4_runs")])
    assert corpus_history_refusals(base, dropped, [record]) == [{
        "rule": "protected_purpose_history",
        "entry_id": seed["id"],
        "purposes": ["boundary", "seed"],
        "reason": "merge would retire or remove a protected corpus chain",
    }]


@pytest.mark.parametrize("corruption", ["missing_alias", "dropped_purpose", "wrong_id"])
def test_boundary_seed_import_requires_exact_target_alias_and_purposes(corruption):
    base, seed, _keys, replay, record = _completed_point_seed_import(boundary=True)
    updated, _ = update_corpus(base, [replay], [record])
    imported = updated["entries"][0]
    if corruption == "missing_alias":
        imported.pop("seed_ids")
    elif corruption == "dropped_purpose":
        imported["purposes"].remove("boundary")
    else:
        wrong_keys = key_chain(function="wrong_target", indices=(0,))
        imported["keys"] = wrong_keys
        imported["id"] = entry_id(wrong_keys)

    refusals = corpus_history_refusals(base, updated, [record])

    assert {
        "rule": "protected_purpose_history",
        "entry_id": seed["id"],
        "purposes": ["boundary", "seed"],
        "reason": "merge would retire or remove a protected corpus chain",
    } in refusals


def test_keyed_seed_boundary_entry_cannot_rekey_through_import_exception():
    original_keys = key_chain(function="established", indices=(0,))
    original = corpus_entry(
        original_keys, purposes=["boundary", "seed"],
    )
    base = dict(empty_corpus(), entries=[original])
    moved_keys = key_chain(function="different_site", indices=(0,))
    replay = row(moved_keys, entry=original["id"])
    record = {
        "entry_id": original["id"], "status": "replayed",
        "resolved_keys": moved_keys,
        "resolutions": [{"status": "exact", "observed_key": moved_keys[0]}],
    }

    updated, _ = update_corpus(base, [replay], [record])

    assert corpus_history_refusals(base, updated, [record]) == [{
        "rule": "protected_purpose_history",
        "entry_id": original["id"],
        "purposes": ["boundary", "seed"],
        "reason": "merge would retire or remove a protected corpus chain",
    }]


def test_publish_reports_rekeyed_seed_apart_from_new_chains():
    seed = seed_entry("w[1]")
    base = dict(empty_corpus(), entries=[seed])
    resolved_keys = key_chain(function="resolved_seed", indices=(1,))
    discovered_keys = key_chain(function="new_chain", indices=(7,))
    replay = row(
        resolved_keys, outcome="wrong_image", state="1" * 64, entry=seed["id"]
    )
    discovered = row(discovered_keys, outcome="wrong_image", state="2" * 64)
    record = {
        "entry_id": seed["id"],
        "status": "replayed",
        "resolved_keys": resolved_keys,
        "resolutions": [{"status": "exact"}],
    }

    merged, report = publish_deltas(
        base, [make_delta(base, [replay, discovered], [record])]
    )

    resolved_id = entry_id(resolved_keys)
    new_id = entry_id(discovered_keys)
    assert {entry["id"] for entry in merged["entries"]} == {resolved_id, new_id}
    assert report["rekeyed_seeds"] == [{
        "seed_id": seed["id"], "entry_id": resolved_id,
    }]
    assert report["added"] == [new_id]
    assert report["retired"] == []


def test_corpus_merge_summary_reports_rekeyed_seed_without_working_corpus(
    tmp_path, capsys
):
    from tardigrade import cli

    seed = seed_entry("w[1]")
    base = dict(empty_corpus(), entries=[seed])
    resolved_keys = key_chain(function="resolved_seed", indices=(1,))
    discovered_keys = key_chain(function="new_chain", indices=(7,))
    resolutions = [{"status": "exact", "observed_key": resolved_keys[0]}]
    replay = row(
        resolved_keys, outcome="wrong_image", state="1" * 64, entry=seed["id"]
    )
    replay["corpus_replay"]["resolutions"] = resolutions
    discovered = row(discovered_keys, outcome="wrong_image", state="2" * 64)
    record = {
        "entry_id": seed["id"],
        "status": "replayed",
        "resolved_keys": resolved_keys,
        "resolutions": resolutions,
    }
    delta = tmp_path / "chains.yaml.shard-0.delta.yaml"
    write_delta_atomic(delta, make_delta(
        base,
        [replay, discovered],
        [record],
        provenance=_shard_delta_provenance(0, shard_count=2),
    ))
    working = tmp_path / "working.yaml"
    write_corpus_atomic(working, base)
    resolved_id = entry_id(resolved_keys)
    new_id = entry_id(discovered_keys)

    summaries = {}
    for form, arguments in (
        ("output_only", []),
        ("working", ["--working", str(working)]),
    ):
        output = tmp_path / (form + ".yaml")
        summary_path = tmp_path / (form + ".json")
        assert cli.main([
            "corpus", "merge", str(delta), *arguments,
            "--output", str(output), "--summary", str(summary_path),
        ]) == 0
        assert capsys.readouterr().out.splitlines() == [
            "published {}: added 1, kept 0, retired 0".format(output)
        ]
        assert {entry["id"] for entry in load_corpus(output)["entries"]} == {
            resolved_id, new_id,
        }
        summaries[form] = json.loads(summary_path.read_text())

    summary = summaries["output_only"]
    assert summary["rekeyed"] == [{
        "from_entry_id": seed["id"], "entry_id": resolved_id,
    }]
    assert summary["rekeyed_seeds"] == [{
        "seed_id": seed["id"], "entry_id": resolved_id,
    }]
    assert summary["added"] == [new_id]
    assert summary["discoveries"] == [new_id]
    assert summary["retired"] == []
    assert summary["retired_ids"] == []
    for field in (
        "status", "added", "discoveries", "rekeyed", "rekeyed_seeds",
        "retired", "retired_ids", "superseded", "kept", "refused",
    ):
        assert summary[field] == summaries["working"][field], field


def _seed_collision_fixture(*, retired=False):
    recorded_keys = key_chain(function="same_chain", indices=(196,))
    observed_keys = [dict(recorded_keys[0], index_hint=197)]
    existing = corpus_entry(recorded_keys, purposes=["failure"])
    existing["coverage_signature"] = "committed-coverage"
    seed = seed_entry("w[197]")
    base = dict(
        empty_corpus(),
        entries=[seed] if retired else [seed, existing],
        retired=[dict(existing, retired_reason="corpus_size_limit")] if retired else [],
    )
    replay = row(observed_keys, entry=seed["id"], outcome="wrong_image")
    replay["corpus_replay_step"] = True
    replay["corpus_replay"].update(
        final=True,
        resolutions=[{"status": "exact", "observed_key": observed_keys[0]}],
    )
    record = {
        "entry_id": seed["id"], "status": "replayed",
        "resolved_keys": observed_keys,
        "resolutions": replay["corpus_replay"]["resolutions"],
    }
    return base, existing, seed, replay, record, recorded_keys, observed_keys


def test_seed_collision_keeps_active_chain_recorded_keys():
    base, existing, seed, replay, record, recorded, observed = _seed_collision_fixture()

    updated, _ = update_corpus(base, [replay], [record])

    assert [entry["id"] for entry in updated["entries"]] == [existing["id"]]
    surviving = updated["entries"][0]
    assert surviving["keys"] == recorded
    assert surviving["last_resolution"] == [{
        "status": "exact", "observed_key": observed[0],
    }]
    assert seed["id"] in surviving["seed_ids"]
    assert surviving["purposes"] == ["failure", "seed"]
    assert corpus_history_refusals(base, updated, [record]) == []


def _colliding_replay_update(*, committed_outcome="fail", pass_streak=0):
    keys = key_chain(function="colliding_chain", indices=(4,))
    keyed = corpus_entry(
        keys,
        outcome=committed_outcome,
        ever_passed=committed_outcome == "pass",
    )
    keyed["pass_streak"] = pass_streak
    keyed["failure_streak"] = 1 if committed_outcome == "fail" else 0
    seed = seed_entry("w[4]")
    seed["purposes"] = ["boundary", "seed"]
    base = dict(empty_corpus(), entries=[keyed, seed])

    def replay(source, outcome):
        result = row(keys, entry=source["id"], outcome=outcome)
        result["corpus_replay_step"] = True
        result["corpus_replay"]["final"] = True
        record = {
            "entry_id": source["id"], "status": "replayed",
            "resolved_keys": keys,
            "resolutions": [{"status": "exact", "observed_key": keys[0]}],
        }
        return result, record

    return base, keyed, seed, replay


@pytest.mark.parametrize("reverse", [False, True])
def test_colliding_pass_replays_use_committed_failure_history(reverse):
    base, keyed, seed, replay = _colliding_replay_update()
    keyed_row, keyed_record = replay(keyed, "success")
    seed_row, seed_record = replay(seed, "success")
    observations = [(keyed_row, keyed_record), (seed_row, seed_record)]
    if reverse:
        observations.reverse()

    updated, summary = update_corpus(
        base,
        [result for result, _record in observations],
        [record for _result, record in observations],
    )

    assert [entry["id"] for entry in updated["entries"]] == [keyed["id"]]
    surviving = updated["entries"][0]
    assert surviving["last_outcome"] == "pass"
    assert surviving["last_classification"] == "now_passes"
    assert surviving["pass_streak"] == 1
    assert surviving["failure_streak"] == 0
    assert surviving["seed_ids"] == [seed["id"]]
    assert surviving["purposes"] == ["boundary", "failure", "seed"]
    assert summary["classifications"] == {"now_passes": 2}


@pytest.mark.parametrize("reverse", [False, True])
def test_colliding_pass_replays_increment_committed_pass_streak_once(reverse):
    base, keyed, seed, replay = _colliding_replay_update(
        committed_outcome="pass", pass_streak=3,
    )
    observations = [replay(keyed, "success"), replay(seed, "success")]
    if reverse:
        observations.reverse()

    updated, _ = update_corpus(
        base,
        [result for result, _record in observations],
        [record for _result, record in observations],
    )

    surviving = updated["entries"][0]
    assert surviving["last_outcome"] == "pass"
    assert surviving["last_classification"] == "still_passes"
    assert surviving["pass_streak"] == 4
    assert surviving["seed_ids"] == [seed["id"]]


@pytest.mark.parametrize("reverse", [False, True])
def test_failure_wins_colliding_replays_independent_of_record_order(reverse):
    base, keyed, seed, replay = _colliding_replay_update()
    observations = [replay(keyed, "success"), replay(seed, "wrong_image")]
    if reverse:
        observations.reverse()

    updated, _ = update_corpus(
        base,
        [result for result, _record in observations],
        [record for _result, record in observations],
    )

    surviving = updated["entries"][0]
    assert surviving["last_outcome"] == "fail"
    assert surviving["last_classification"] == "fails_differently"
    assert surviving["pass_streak"] == 0
    assert surviving["failure_streak"] == 2
    assert surviving["ever_passed"] is True
    assert surviving["seed_ids"] == [seed["id"]]


def test_single_point_seed_import_keeps_first_replay_behavior():
    seed = seed_entry("w[4]")
    keys = key_chain(function="single_import", indices=(4,))
    result = row(keys, entry=seed["id"], outcome="success")
    result["corpus_replay_step"] = True
    result["corpus_replay"]["final"] = True
    record = {
        "entry_id": seed["id"], "status": "replayed",
        "resolved_keys": keys,
        "resolutions": [{"status": "exact", "observed_key": keys[0]}],
    }

    updated, summary = update_corpus(
        dict(empty_corpus(), entries=[seed]), [result], [record]
    )

    surviving = updated["entries"][0]
    assert surviving["id"] == entry_id(keys)
    assert surviving["keys"] == keys
    assert surviving["last_outcome"] == "pass"
    assert surviving["last_classification"] == "first_replay"
    assert surviving["pass_streak"] == 1
    assert surviving["seed_ids"] == [seed["id"]]
    assert summary["classifications"] == {"first_replay": 1}


def test_seed_collision_keeps_recorded_keys_through_delta_publication():
    base, existing, seed, replay, record, recorded, observed = _seed_collision_fixture()
    records = [record, {
        "entry_id": existing["id"], "status": "deferred",
        "reason": "replay_entry_limit",
    }]
    delta = make_delta(base, [replay], records)

    merged, _ = merge_deltas([delta])
    published, report = publish_deltas(base, [delta])

    assert published == merged
    assert published["entries"][0]["keys"] == recorded
    assert published["entries"][0]["last_resolution"][0]["observed_key"] == observed[0]
    assert report["rekeyed_seeds"] == [{
        "seed_id": seed["id"], "entry_id": existing["id"],
    }]
    assert report["added"] == []


def test_seed_collision_revives_retired_chain_with_recorded_history():
    base, existing, seed, replay, record, recorded, observed = _seed_collision_fixture(
        retired=True
    )
    base["retired"][0]["ever_passed"] = True
    base["retired"][0]["pass_streak"] = 2

    updated, _ = update_corpus(base, [replay], [record])

    assert updated["retired"] == []
    surviving = updated["entries"][0]
    assert surviving["id"] == existing["id"]
    assert surviving["keys"] == recorded
    assert surviving["last_resolution"][0]["observed_key"] == observed[0]
    assert surviving["coverage_signature"] == "committed-coverage"
    assert surviving["ever_passed"] is True
    assert "retired_reason" not in surviving
    assert seed["id"] in surviving["seed_ids"]


def test_seed_resolution_to_new_chain_records_observed_keys():
    seed = seed_entry("w[197]")
    observed = key_chain(function="new_chain", indices=(197,))
    replay = row(observed, entry=seed["id"])
    record = {
        "entry_id": seed["id"], "status": "replayed",
        "resolved_keys": observed,
        "resolutions": [{"status": "exact", "observed_key": observed[0]}],
    }

    updated, _ = update_corpus(
        dict(empty_corpus(), entries=[seed]), [replay], [record]
    )

    assert updated["entries"][0]["keys"] == observed


def test_keyed_replay_at_shifted_ordinal_keeps_recorded_keys():
    recorded = key_chain(function="stable_chain", indices=(196,))
    observed = [dict(recorded[0], index_hint=197)]
    existing = corpus_entry(recorded)
    replay = row(observed, entry=existing["id"])
    record = {
        "entry_id": existing["id"], "status": "replayed",
        "resolved_keys": observed,
        "resolutions": [{"status": "exact", "observed_key": observed[0]}],
    }

    updated, _ = update_corpus(
        dict(empty_corpus(), entries=[existing]), [replay], [record]
    )

    assert updated["entries"][0]["keys"] == recorded
    assert updated["entries"][0]["last_resolution"][0]["observed_key"] == observed[0]


def test_history_guard_rejects_replacing_recorded_ordinals():
    recorded = key_chain(function="stable_chain", indices=(196,))
    existing = corpus_entry(recorded)
    base = dict(empty_corpus(), entries=[existing])
    changed = normalize_corpus(base)
    changed["entries"][0]["keys"][0]["index_hint"] = 197

    assert corpus_history_refusals(base, changed, []) == [{
        "rule": "recorded_key_history",
        "entry_id": existing["id"],
        "reason": "merge would replace a chain's recorded keys",
    }]


@pytest.mark.parametrize("purposes", [["seed"], ["seed", "boundary"]])
def test_publish_keeps_established_keyed_seed_on_approximate_replay(purposes):
    original = corpus_entry(
        key_chain(function="established_seed", indices=(1,)),
        purposes=purposes,
    )
    base = dict(empty_corpus(), entries=[original])
    resolved_keys = key_chain(function="different_callers", indices=(1,))
    replay = row(resolved_keys, entry=original["id"])
    record = {
        "entry_id": original["id"],
        "status": "replayed",
        "resolved_keys": resolved_keys,
        "resolutions": [{
            "status": "approximate",
            "observed_key": resolved_keys[0],
            "differences": ["call_chain"],
        }],
    }

    published, report = publish_deltas(
        base, [make_delta(base, [replay], [record])]
    )

    assert report["retired"] == []
    assert report["added"] == []
    assert report["refused"] == []
    assert published["entries"][0]["id"] == original["id"]
    assert published["entries"][0]["keys"] == original["keys"]
    assert published["entries"][0]["last_resolution"] == record["resolutions"]


def test_publish_preserves_explicitly_deferred_entries() -> None:
    entries = [
        corpus_entry(key_chain(function="first", indices=(1,))),
        corpus_entry(key_chain(function="second", indices=(2,))),
    ]
    entries[1]["signature"] = {
        "outcome": "hard_fault", "issue_reasons": ["fault_exception"]
    }
    base = dict(empty_corpus(), entries=entries)
    records = [
        {
            "entry_id": entries[0]["id"],
            "status": "budget_exhausted",
            "resolutions": [{"status": "exact"}],
        },
        {
            "entry_id": entries[1]["id"],
            "status": "deferred",
            "reason": "replay_entry_limit",
        },
    ]

    merged, report = publish_deltas(base, [make_delta(base, [], records)])

    assert {entry["id"]: entry for entry in merged["entries"]} == {
        entry["id"]: entry for entry in base["entries"]
    }
    assert merged["retired"] == base["retired"]
    assert report["status"] == "published"
    assert report["kept"] == sorted(entry["id"] for entry in entries)


@pytest.mark.parametrize(
    "superseded_status", ["deferred", "budget_exhausted", "not_found"]
)
@pytest.mark.parametrize("reverse", [False, True])
def test_completed_replay_supersedes_weaker_record_across_deltas(
    superseded_status, reverse
) -> None:
    seed = seed_entry("w[1]")
    base = dict(empty_corpus(), entries=[seed])
    resolved_keys = key_chain(function="resolved_seed", indices=(1,))
    replay = row(resolved_keys, entry=seed["id"])
    real_record = {
        "entry_id": seed["id"],
        "status": "replayed",
        "resolved_keys": resolved_keys,
        "resolutions": [{"status": "exact"}],
    }
    weaker_record = {
        "entry_id": seed["id"],
        "status": superseded_status,
    }
    if superseded_status == "deferred":
        weaker_record["reason"] = "replay_entry_limit"
    deltas = [
        make_delta(base, [], [weaker_record]),
        make_delta(base, [replay], [real_record]),
    ]
    if reverse:
        deltas.reverse()

    merged_directly, _ = merge_deltas(deltas)
    merged, report = publish_deltas(base, deltas)

    resolved_id = entry_id(resolved_keys)
    assert merged_directly == merged
    assert [entry["id"] for entry in merged["entries"]] == [resolved_id]
    assert report["status"] == "published"
    assert report["rekeyed_seeds"] == [{
        "seed_id": seed["id"], "entry_id": resolved_id,
    }]


def test_v1_delta_rejects_ambiguous_completed_seed_replay(tmp_path) -> None:
    seed = seed_entry("w[1] -> w[2]")
    base = dict(empty_corpus(), entries=[seed])
    resolved_keys = key_chain(function="resolved_seed", indices=(1, 2))
    replay = row(resolved_keys, outcome="success", entry=seed["id"])
    replay["corpus_replay_step"] = True
    replay["corpus_replay"].update(
        final=True,
        prefix_entry_id=entry_id(resolved_keys),
        resolutions=[
            {"status": "exact", "observed_key": key} for key in resolved_keys
        ],
    )
    record = {
        "entry_id": seed["id"],
        "status": "replayed",
        "resolved_keys": resolved_keys,
        "resolutions": replay["corpus_replay"]["resolutions"],
    }
    legacy = make_delta(base, [replay], [record])
    legacy["rows"][0]["corpus_replay"].pop("final")
    legacy["delta_schema_version"] = 1
    path = tmp_path / "legacy.delta.yaml"
    path.write_text(yaml.safe_dump(legacy))

    with pytest.raises(ChainCorpusError, match=r"schema version 1.+expected 2"):
        load_delta(path)
    with pytest.raises(ChainCorpusError, match=r"schema version 1.+expected 2"):
        merge_deltas([legacy])
    with pytest.raises(ChainCorpusError, match=r"schema version 1.+expected 2"):
        publish_deltas(base, [legacy])
    mislabeled = dict(legacy, delta_schema_version=2)
    with pytest.raises(ChainCorpusError, match="without boolean corpus_replay.final"):
        merge_deltas([mislabeled])


def test_v2_explicit_final_rekeys_completed_ordinal_seed() -> None:
    seed = seed_entry("w[1] -> w[2]")
    base = dict(empty_corpus(), entries=[seed])
    resolved_keys = key_chain(function="resolved_seed", indices=(1, 2))
    replay = row(resolved_keys, outcome="success", entry=seed["id"])
    replay["corpus_replay_step"] = True
    replay["corpus_replay"].update(
        final=True,
        prefix_entry_id=entry_id(resolved_keys),
        resolutions=[
            {"status": "exact", "observed_key": key} for key in resolved_keys
        ],
    )
    record = {
        "entry_id": seed["id"],
        "status": "replayed",
        "resolved_keys": resolved_keys,
        "resolutions": replay["corpus_replay"]["resolutions"],
    }
    delta = make_delta(base, [replay], [record])

    merged, report = publish_deltas(base, [delta])

    resolved_id = entry_id(resolved_keys)
    assert delta["delta_schema_version"] == 2
    assert [entry["id"] for entry in merged["entries"]] == [resolved_id]
    assert report["rekeyed_seeds"] == [{
        "seed_id": seed["id"], "entry_id": resolved_id,
    }]


def test_v2_delta_rejects_malformed_replay_resolutions_cleanly() -> None:
    keys = key_chain(indices=(1,))
    entry = corpus_entry(keys)
    base = dict(empty_corpus(), entries=[entry])
    replay = row(keys, entry=entry["id"])
    replay["corpus_replay_step"] = True
    replay["corpus_replay"].update(final=False, resolutions={"status": "exact"})
    with pytest.raises(ChainCorpusError, match="non-list corpus_replay.resolutions"):
        make_delta(base, [replay], [{
            "entry_id": entry["id"], "status": "not_found"
        }])


def test_v2_delta_requires_replay_mapping_for_every_replay_step() -> None:
    keys = key_chain(indices=(1,))
    entry = corpus_entry(keys)
    base = dict(empty_corpus(), entries=[entry])
    replay = row(keys)
    replay["corpus_replay_step"] = True
    with pytest.raises(ChainCorpusError, match="without a corpus_replay mapping"):
        make_delta(base, [replay], [{
            "entry_id": entry["id"], "status": "not_found"
        }])


@pytest.mark.parametrize("rows", [None, "", {}, 0])
def test_v2_delta_requires_rows_to_be_a_list(rows) -> None:
    delta = {
        "delta_schema_version": 2,
        "base": empty_corpus(),
        "expected_outcome": "success",
        "replay_records": [],
        "rows": rows,
    }

    with pytest.raises(ChainCorpusError, match="rows must be a list"):
        merge_deltas([delta])


@pytest.mark.parametrize("reverse", [False, True])
def test_delta_merge_rejects_conflicting_completed_replays(reverse) -> None:
    seed = seed_entry("w[1]")
    base = dict(empty_corpus(), entries=[seed])
    first_keys = key_chain(function="first_resolution", indices=(1,))
    second_keys = key_chain(function="second_resolution", indices=(1,))
    deltas = [
        make_delta(base, [], [{
            "entry_id": seed["id"],
            "status": "replayed",
            "resolved_keys": first_keys,
            "resolutions": [{"status": "exact"}],
        }]),
        make_delta(base, [], [{
            "entry_id": seed["id"],
            "status": "replayed",
            "resolved_keys": second_keys,
            "resolutions": [{"status": "exact"}],
        }]),
    ]
    if reverse:
        deltas.reverse()

    with pytest.raises(ChainCorpusError, match="conflicting completed replay"):
        merge_deltas(deltas)


def test_publish_refuses_completed_rekey_of_boundary_entry():
    boundary = corpus_entry(
        key_chain(function="old_boundary", indices=(1,)),
        purposes=["boundary"],
    )
    base = dict(empty_corpus(), entries=[boundary])
    resolved_keys = key_chain(function="new_boundary", indices=(1,))
    replay = row(resolved_keys, entry=boundary["id"])
    record = {
        "entry_id": boundary["id"],
        "status": "replayed",
        "resolved_keys": resolved_keys,
        "resolutions": [{"status": "exact"}],
    }

    with pytest.raises(CorpusPublishRefused) as refused:
        publish_deltas(base, [make_delta(base, [replay], [record])])

    assert refused.value.report["refused"] == [{
        "rule": "protected_purpose_history",
        "entry_id": boundary["id"],
        "purposes": ["boundary"],
        "reason": "merge would retire or remove a protected corpus chain",
    }]


def test_publish_refuses_deduplication_that_removes_protected_id():
    first = corpus_entry(
        key_chain(function="boundary_one", indices=(1,)),
        purposes=["boundary"],
    )
    second = corpus_entry(
        key_chain(function="boundary_two", indices=(2,)),
        purposes=["boundary"],
    )
    base = dict(empty_corpus(), entries=[first, second])
    records = [
        {"entry_id": entry["id"], "status": "not_found"}
        for entry in base["entries"]
    ]

    with pytest.raises(CorpusPublishRefused) as refused:
        publish_deltas(base, [make_delta(base, [], records)])

    kept_id = min(first["id"], second["id"])
    removed_id = max(first["id"], second["id"])
    assert refused.value.report["kept"] == [kept_id]
    assert refused.value.report["refused"] == [{
        "rule": "protected_purpose_history",
        "entry_id": removed_id,
        "purposes": ["boundary"],
        "reason": "merge would retire or remove a protected corpus chain",
    }]


def test_publish_preserves_ever_passed_history_from_retired_entries():
    keys = key_chain(function="revived", indices=(3,))
    retired = corpus_entry(keys, outcome="pass", ever_passed=True)
    retired["retired_reason"] = "corpus_size_limit"
    base = dict(empty_corpus(), retired=[retired])
    rediscovery = row(keys, outcome="wrong_image", state="a" * 64)

    published, report = publish_deltas(base, [make_delta(base, [rediscovery], [])])

    assert report["refused"] == []
    assert published["retired"] == []
    revived = published["entries"][0]
    assert revived["id"] == retired["id"]
    assert revived["ever_passed"] is True
    assert revived["last_outcome"] == "fail"
    assert revived["last_classification"] == "fails_again_after_passing"
    assert report["merge_summary"]["regressed"] == 1
    assert report["merge_summary"]["classifications"]["fails_again_after_passing"] == 1

    stripped = dict(published, entries=[dict(revived, ever_passed=False)])
    assert corpus_history_refusals(base, stripped, []) == [{
        "rule": "ever_passed_history",
        "entry_id": retired["id"],
        "reason": "merge would drop or re-key a chain that passed before",
    }]


def test_configured_seed_is_not_reimported_after_resolving_or_moving(tmp_path):
    path = tmp_path / "corpus.yaml"
    seeds = ["w[0] -> w[1]"]
    keys = key_chain(indices=(0, 1))
    legacy = dict(empty_corpus(), entries=[corpus_entry(keys, purposes=["seed"])])
    write_corpus_atomic(path, legacy)
    base = load_corpus(path, seeds)

    assert [entry["id"] for entry in base["entries"]] == [entry_id(keys)]
    moved = [dict(key, index_hint=key["index_hint"] + 3) for key in keys]
    result = row(moved, entry=entry_id(keys), outcome="success")
    records = [{"entry_id": entry_id(keys), "status": "replayed", "resolved_keys": moved}]
    updated, _ = update_corpus(base, [result], records)
    write_corpus_atomic(path, updated)

    assert load_corpus(path, seeds) == updated


def test_same_id_replay_preserves_recorded_ordinals_and_updates_last_resolution() -> None:
    original_keys = key_chain(indices=(3, 15))
    entry = corpus_entry(original_keys)
    base = dict(empty_corpus(), entries=[entry])

    current = base
    for indices in ((9, 40), (12, 44)):
        observed_keys = [
            dict(key, index_hint=index)
            for key, index in zip(original_keys, indices)
        ]
        replay = row(observed_keys, entry=entry["id"], outcome="success")
        resolutions = [
            {"status": "exact", "observed_key": key}
            for key in observed_keys
        ]
        record = {
            "entry_id": entry["id"], "status": "replayed",
            "resolved_keys": observed_keys, "resolutions": resolutions,
        }
        current, _summary = update_corpus(current, [replay], [record])
        stored = current["entries"][0]
        assert [key["index_hint"] for key in stored["keys"]] == [3, 15]
        assert [
            item["observed_key"]["index_hint"]
            for item in stored["last_resolution"]
        ] == list(indices)


def test_plan_resolves_only_the_first_cut_and_preserves_corpus_file(tmp_path):
    from audit_bootloader import _finish_chain_corpus
    from recovery_search import RecoveryStateExplorer
    from recovery_state import PersistentState

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.plan_only = True
    path = tmp_path / "corpus.yaml"
    path.write_text("# keep this comment\nschema_version: 1\nentries: []\n")
    original = path.read_bytes()
    base = load_corpus(path, ["w[0] -> w[1]"])
    key = key_chain()[0]
    explorer = RecoveryStateExplorer(
        initial_state=PersistentState.from_bytes(b"\x00"),
        calibration_operations=[dict(operation(0), write_index=1, value=1, width=1, corpus_key=key)],
        first_cuts=[0], max_cuts=2, max_new_states=4, max_wall_time_s=60,
        clock=lambda: 0,
        boot_state=lambda *_: pytest.fail("plan replay attempted a boot"),
        plan_only=True, corpus_entries=base["entries"], corpus_replay_max_entries=4,
    )
    explorer._replay_corpus()
    rows = [dict(row([key], outcome="success"), recovery_state_search_summary=explorer.summary)]

    report, error = _finish_chain_corpus(
        {"path": path, "base": base, "config": search.corpus}, profile, rows
    )

    assert [record["status"] for record in report["records"]] == ["plan_requires_recovery_trace"]
    assert report["entries_not_found"] == report["replay_boots"] == 0
    assert report["policy"]["error_on_regression"] is True
    assert report["policy"]["error_on_different_failure"] is True
    assert path.read_bytes() == original
    assert error is None


def test_finish_replay_only_refreshes_exact_legacy_keys_without_discovery(
    tmp_path,
):
    from audit_bootloader import _finish_chain_corpus

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.replay_only = True
    observed = key_chain(function="stable", indices=(4, 9, 15))
    legacy = [
        {
            field: value
            for field, value in key.items()
            if field not in {
                "group_size_hint", "call_chain_occurrence_hint"
            }
        }
        for key in observed
    ]
    source = corpus_entry(legacy)
    base = dict(empty_corpus(), entries=[source])
    path = tmp_path / "corpus.yaml"
    write_corpus_atomic(path, base)
    result = row(observed, entry=source["id"], outcome="success")
    result["corpus_replay_step"] = True
    result["corpus_replay"]["final"] = True
    resolutions = [
        {"status": "exact", "observed_key": key} for key in observed
    ]
    result["corpus_replay"]["resolutions"] = resolutions
    record = {
        "entry_id": source["id"],
        "status": "replayed",
        "resolved_keys": observed,
        "resolutions": resolutions,
    }
    result["recovery_state_search_summary"] = {
        "corpus": {
            "entries_available": 1,
            "entries_replayed": 1,
            "entries_not_found": 0,
            "entries_deferred": 0,
            "replay_boots": 3,
            "exploration_boots": 0,
            "replay_elapsed_s": 1.0,
            "records": [record],
        }
    }
    context = {
        "path": path,
        "base": base,
        "config": search.corpus,
        "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }

    report, error = _finish_chain_corpus(context, profile, [result])

    refreshed = load_corpus(path)
    assert error is None
    assert report["replay_only"] is True
    assert report["exploration_boots"] == 0
    assert len(refreshed["entries"]) == 1
    assert refreshed["entries"][0]["id"] == source["id"]
    assert all(
        "group_size_hint" in key and "call_chain_occurrence_hint" in key
        for key in refreshed["entries"][0]["keys"]
    )


@pytest.mark.parametrize("shard_count", [1, 2])
@pytest.mark.parametrize("match_by_position", [False, True])
def test_finish_preserves_failing_replay_prefix_for_known_findings(
    tmp_path, shard_count, match_by_position
) -> None:
    from audit_bootloader import _finish_chain_corpus
    from audit_report import summarize_known_findings, summarize_runtime_sweep
    from profile_loader import _parse_known_findings
    from recovery_search import RecoveryStateExplorer
    from recovery_state import PersistentState

    keys = key_chain(indices=(0, 1))
    entry = corpus_entry(keys)
    base = dict(empty_corpus(), entries=[entry])
    calibration = [dict(
        operation(0), write_index=1, value=1, width=1, corpus_key=keys[0]
    )]
    recovery = [dict(
        operation(1, offset=1), write_index=2, value=2, width=1,
        corpus_key=keys[1],
    )]

    def boot(_state, _chain, generation):
        return ({
            "fault_injected": True,
            "boot_outcome": "wrong_image" if generation == 1 else "success",
            "signals": {},
        }, recovery if generation == 1 else ())

    explorer = RecoveryStateExplorer(
        initial_state=PersistentState.from_bytes(b"\x00\x00", base_address=0x1000),
        calibration_operations=calibration,
        first_cuts=[],
        max_cuts=2,
        max_new_states=0,
        max_wall_time_s=60,
        clock=lambda: 0,
        boot_state=boot,
        flash_base=0x1000,
        backend_kind="mram",
        torn_word_mode="programmed",
        corpus_entries=[entry],
        corpus_replay_max_entries=1,
    )
    explorer._replay_corpus()
    rows = explorer.results
    rows[0]["recovery_state_search_summary"] = {
        "corpus": explorer.summary["corpus"]
    }
    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.shard_count = shard_count
    search.shard_index = 0
    path = tmp_path / "corpus.yaml"
    write_corpus_atomic(path, base)
    corpus_context = {
        "path": path,
        "base": base,
        "config": search.corpus,
        "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
    if shard_count > 1:
        producer_run_id = "1" * 32
        provenance = {
            "firmware_sha256": "0" * 64,
            "campaign_sha256": "0" * 64,
            "shard_index": search.shard_index,
            "shard_count": shard_count,
            "producer_run_id": producer_run_id,
            "audit": {"status": "pending"},
        }
        delta_path = path.with_name(path.name + ".shard-0.delta.yaml")
        pending = make_delta(base, [], [], provenance=provenance)
        write_delta_atomic(delta_path, pending)
        corpus_context.update({
            "delta": pending,
            "delta_path": delta_path,
            "provenance": provenance,
            "producer_run_id": producer_run_id,
            "delta_phase": "pending_claimed",
            "delta_file_sha256": hashlib.sha256(
                delta_path.read_bytes()
            ).hexdigest(),
        })

    report, error = _finish_chain_corpus(
        corpus_context,
        profile,
        rows,
    )
    runtime = summarize_runtime_sweep(
        rows,
        expected_fault_points=len(rows),
        expected_control_points=0,
    )
    prefix = rows[0]
    failures = [{
        "point_id": prefix["point_id"],
        "state_identity": prefix["recovery_state_search"]["state_identity"],
    }]
    cut_chain = (
        {"positions": [{"program": [0]}]}
        if match_by_position
        else {"stable_chain_ids": [entry_id(keys[:1])]}
    )
    classes = _parse_known_findings({
        "prefix_failure": {"cut_chain": cut_chain}
    })
    known = summarize_known_findings(rows, failures, classes)

    assert error is None
    assert report["summary"]["classifications"] == {"now_passes": 1}
    assert runtime["issue_points"] == 1
    assert prefix["corpus_replay"]["final"] is False
    assert len(prefix["corpus_replay"]["resolutions"]) == 1
    assert "current_outcome" not in prefix["corpus_replay"]
    assert rows[1]["corpus_replay"]["final"] is True
    assert rows[1]["corpus_replay"]["current_outcome"] == "pass"
    assert known["counts"] == {"prefix_failure": 1}, known
    assert known["unclassified"] == 0


def test_partial_search_can_resume_from_the_corpus_it_wrote(tmp_path):
    from audit_bootloader import _chain_corpus_context, _checkpoint_header, _finish_chain_corpus

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.corpus.seed_chains = ["w[0]"]
    path = tmp_path / "corpus.yaml"
    args = SimpleNamespace(corpus=path)
    variables = []
    context = _chain_corpus_context(args, profile, ROOT, variables)
    checkpoint = tmp_path / "first.checkpoint.json"
    context["checkpoint_path"] = checkpoint
    checkpoint.write_text(json.dumps({
        "version": 1, "inputs": {"chain_corpus_sha256": None},
        "limits": {}, "elapsed_s": 1,
    }))
    keys = key_chain()
    seed_id = context["base"]["entries"][0]["id"]
    result = row(keys, entry=seed_id, outcome="success")
    result["recovery_state_search_summary"] = {
        "checkpoint": checkpoint.name,
        "corpus": {"records": [{
            "entry_id": seed_id,
            "status": "replayed",
            "resolved_keys": keys,
            "resolutions": [{"status": "exact"} for _key in keys],
        }]},
    }

    _finish_chain_corpus(context, profile, [result])

    saved = _checkpoint_header(checkpoint)
    assert saved.get("chain_corpus_write", {}).get("after_sha256") == hashlib.sha256(path.read_bytes()).hexdigest()
    resumed_vars = []
    resumed = _chain_corpus_context(args, profile, ROOT, resumed_vars, saved)
    initial_values = dict(item.split(":", 1) for item in variables)
    resumed_values = dict(item.split(":", 1) for item in resumed_vars)
    initial_envelope = Path(initial_values.pop("CHAIN_CORPUS_FILE"))
    resumed_envelope = Path(resumed_values.pop("CHAIN_CORPUS_FILE"))
    try:
        assert initial_values == resumed_values
        assert initial_envelope.read_bytes() == resumed_envelope.read_bytes()
    finally:
        initial_envelope.unlink(missing_ok=True)
        resumed_envelope.unlink(missing_ok=True)
    result["recovery_state_search_summary"].pop("checkpoint")
    _finish_chain_corpus(resumed, profile, [result])
    assert [(entry["last_outcome"], entry["pass_streak"]) for entry in load_corpus(path)["entries"]] == [
        ("pass", 1),
    ]
    path.write_text(path.read_text() + "# external change\n")
    with pytest.raises(ValueError, match="checkpoint mismatch: chain corpus contents changed"):
        _chain_corpus_context(args, profile, ROOT, [], saved)


def test_corpus_validation_rejects_unknown_fields_and_silent_id_changes(tmp_path):
    keys = key_chain()
    payload = empty_corpus()
    payload["entries"] = [dict(corpus_entry(keys), mystery=True)]
    path = tmp_path / "bad.yaml"
    path.write_text(yaml.safe_dump(payload))
    with pytest.raises(ChainCorpusError, match="unknown keys: mystery"):
        load_corpus(path)

    payload["entries"] = [dict(corpus_entry(keys), id="chain-incorrect")]
    path.write_text(yaml.safe_dump(payload))
    with pytest.raises(ChainCorpusError, match="id does not match"):
        load_corpus(path)


def test_replay_order_prioritizes_previous_passes_then_failures_then_coverage():
    pass_entry = corpus_entry(key_chain(indices=(0,)), outcome="pass")
    fail_entry = corpus_entry(key_chain(indices=(1,)), outcome="fail")
    coverage_entry = corpus_entry(key_chain(indices=(2,)), outcome="", purposes=["new_coverage"])

    assert [item["id"] for item in replay_order([coverage_entry, fail_entry, pass_entry])] == [
        pass_entry["id"], fail_entry["id"], coverage_entry["id"]
    ]


@pytest.mark.parametrize(
    ("prior", "current", "signature", "expected"),
    [
        (corpus_entry(key_chain()), "fail", {"outcome": "wrong_image", "issue_reasons": ["boot_outcome"]},
         "fails_the_same_way"),
        (corpus_entry(key_chain()), "fail", {"outcome": "no_boot", "issue_reasons": ["boot_outcome"]},
         "fails_differently"),
        (corpus_entry(key_chain()), "pass", {"outcome": "success", "issue_reasons": []},
         "now_passes"),
        (corpus_entry(key_chain(), outcome="pass", ever_passed=True), "fail",
         {"outcome": "wrong_image", "issue_reasons": ["boot_outcome"]}, "fails_again_after_passing"),
    ],
)
def test_replay_classifications(prior, current, signature, expected):
    assert replay_classification(prior, current, signature) == expected


def test_update_keeps_passing_regression_and_retires_not_found_with_a_record():
    keys = key_chain()
    entry = corpus_entry(keys)
    corpus = {"schema_version": 1, "entries": [entry], "retired": []}
    current = row(keys, outcome="success", entry=entry["id"])
    replay = [{
        "entry_id": entry["id"], "status": "replayed", "previous_outcome": "fail",
        "resolutions": [{"status": "exact"}], "resolved_keys": keys,
    }]
    updated, summary = update_corpus(corpus, [current], replay)

    assert updated["entries"][0]["last_classification"] == "now_passes"
    assert updated["entries"][0]["ever_passed"] is True
    assert summary["fixed"] == 1

    missing = [{
        "entry_id": entry["id"], "status": "not_found", "key": keys[0],
        "resolutions": [{
            "status": "not_found",
            "reason": "The write this cut landed on no longer happens",
        }],
    }]
    once, _ = update_corpus(updated, [], missing, retain_not_found_runs=1)
    retired, summary = update_corpus(once, [], missing, retain_not_found_runs=1)
    assert retired["entries"] == []
    assert retired["retired"][0]["retired_reason"] == "not_found_for_2_runs"
    assert summary["not_found"] == 1


def test_discovery_selects_failure_coverage_and_both_band_boundaries():
    keys = [key_chain(indices=(index,), offsets=(index,))[0] for index in range(4)]
    rows = [
        row([key], outcome=("success" if index < 3 else "wrong_image"),
            state=(str(index) * 64), new_coverage=index == 1, index=index)
        for index, key in enumerate(keys)
    ]
    candidates = discovery_candidates(rows)
    by_hint = {item["keys"][-1]["index_hint"]: item for item in candidates}

    assert set(by_hint) == {0, 1, 2, 3}
    assert "boundary" in by_hint[0]["purposes"]
    assert "new_coverage" in by_hint[1]["purposes"]
    assert "boundary" in by_hint[2]["purposes"]
    assert "failure" in by_hint[3]["purposes"]


def test_size_bound_never_evicts_last_failure_signature_representative():
    first = corpus_entry(key_chain(function="a", indices=(0,)))
    second = corpus_entry(key_chain(function="b", indices=(1,)))
    second["signature"] = {"outcome": "no_boot", "issue_reasons": ["boot_outcome"]}
    corpus = {"schema_version": 1, "entries": [first, second], "retired": []}

    updated, _ = update_corpus(corpus, [], [], max_entries=2)
    assert len(updated["entries"]) == 2
    assert {item["signature"]["outcome"] for item in updated["entries"]} == {"wrong_image", "no_boot"}

    with pytest.raises(ChainCorpusError, match="2 protected entries exceed max_entries 1"):
        merge_deltas([make_delta(corpus, [], [])], max_entries=1)


def test_shard_deltas_merge_to_same_corpus_as_unsharded_rows():
    base = empty_corpus()
    keys = [key_chain(indices=(index,), offsets=(index,))[0] for index in range(4)]
    rows = [
        row([key], outcome=("success" if index < 2 else "wrong_image"), state=str(index) * 64, index=index)
        for index, key in enumerate(keys)
    ]
    whole, _ = update_corpus(base, rows, [])
    merged, _ = merge_deltas([
        make_delta(base, rows[::2], []),
        make_delta(base, rows[1::2], []),
    ])
    assert merged == whole


def test_summary_new_counts_only_ids_added_by_current_run():
    retained = corpus_entry(key_chain(function="retained", indices=(0,)))
    retained["last_classification"] = "new"
    base = dict(empty_corpus(), entries=[retained])
    added = row(
        key_chain(function="added", indices=(1,)),
        state="b" * 64,
    )

    _, added_summary = update_corpus(base, [added], [])
    _, retained_summary = update_corpus(base, [], [])

    assert added_summary["new"] == 1
    assert retained_summary["new"] == 0
    assert corpus_summary(base["entries"])["new"] == 0


def test_summary_new_counts_each_new_id_once():
    rows = [
        row(key_chain(function="new_{}".format(index), indices=(index,)),
            state=str(index) * 64)
        for index in (1, 2)
    ]

    _, summary = update_corpus(empty_corpus(), rows, [])

    assert summary["new"] == 2


def test_summary_new_distinguishes_existing_and_new_seed_resolutions():
    existing_base, _, _, replay, record, _, _ = _seed_collision_fixture()
    _, existing_summary = update_corpus(existing_base, [replay], [record])

    seed = seed_entry("w[9]")
    observed = key_chain(function="new_seed_resolution", indices=(9,))
    new_replay = row(observed, entry=seed["id"])
    new_record = {
        "entry_id": seed["id"], "status": "replayed",
        "resolved_keys": observed,
        "resolutions": [{"status": "exact", "observed_key": observed[0]}],
    }
    _, new_summary = update_corpus(
        dict(empty_corpus(), entries=[seed]), [new_replay], [new_record]
    )

    assert existing_summary["new"] == 0
    assert new_summary["new"] == 1


def test_unsharded_delta_and_published_summaries_agree_on_run_local_new_count():
    retained = corpus_entry(key_chain(function="retained", indices=(0,)))
    retained["last_classification"] = "new"
    base = dict(empty_corpus(), entries=[retained])
    added = row(
        key_chain(function="added", indices=(1,)),
        state="b" * 64,
    )
    records = [{
        "entry_id": retained["id"], "status": "deferred",
        "reason": "replay_entry_limit",
    }]
    delta = make_delta(base, [added], records)

    _, unsharded_summary = update_corpus(base, [added], records)
    merged, merged_summary = merge_deltas([delta])
    published, report = publish_deltas(base, [delta])

    assert published == merged
    assert unsharded_summary["new"] == merged_summary["new"] == 1
    assert report["merge_summary"]["new"] == 1


def test_shard_merge_deduplicates_replay_records_and_live_rows():
    keys = key_chain()
    entry = corpus_entry(keys)
    base = {"schema_version": 1, "entries": [entry], "retired": []}
    replay_row = row(keys, entry=entry["id"])
    replay_row["corpus_replay_step"] = True
    replay_row["corpus_replay"]["final"] = True
    discovered = row(
        key_chain(function="new_exploration", indices=(3,)),
        state=(replay_row["recovery_state_search"]["state_identity"]),
    )
    record = {
        "entry_id": entry["id"], "status": "replayed",
        "previous_outcome": "fail", "resolutions": [{"status": "exact"}],
        "resolved_keys": keys,
    }
    whole, _ = update_corpus(base, [replay_row, discovered], [record])
    merged, _ = merge_deltas([
        make_delta(base, [replay_row, discovered], [record]),
        make_delta(base, [replay_row], [record]),
    ])
    assert merged == whole


def test_merge_keeps_final_replay_when_prefix_has_same_state_identity() -> None:
    keys = key_chain(indices=(0, 1))
    entry = corpus_entry(keys)
    base = dict(empty_corpus(), entries=[entry])
    prefix = row(keys[:1], outcome="wrong_image", state="a" * 64, entry=entry["id"])
    prefix["corpus_replay_step"] = True
    prefix["corpus_replay"].update(
        final=False,
        prefix_entry_id=entry_id(keys[:1]),
        resolutions=[{"status": "exact", "observed_key": keys[0]}],
    )
    final = row(keys, outcome="success", state="a" * 64, entry=entry["id"])
    final["corpus_replay_step"] = True
    final["corpus_replay"].update(
        final=True,
        prefix_entry_id=entry["id"],
        resolutions=[
            {"status": "exact", "observed_key": key} for key in keys
        ],
    )
    record = {
        "entry_id": entry["id"],
        "status": "replayed",
        "resolved_keys": keys,
        "resolutions": final["corpus_replay"]["resolutions"],
    }

    merged, summary = merge_deltas([
        make_delta(base, [prefix, final], [record])
    ])

    assert merged["entries"][0]["last_outcome"] == "pass"
    assert summary["classifications"] == {"now_passes": 1}


@pytest.mark.parametrize("weaker_status", ["not_found", "budget_exhausted"])
@pytest.mark.parametrize("reverse", [False, True])
def test_prefix_from_weaker_delta_cannot_override_completed_final_row(
    weaker_status, reverse
) -> None:
    keys = key_chain(indices=(0, 1))
    entry = corpus_entry(keys)
    base = dict(empty_corpus(), entries=[entry])
    final = row(keys, outcome="success", state="f" * 64, entry=entry["id"])
    final["corpus_replay_step"] = True
    final["corpus_replay"].update(final=True, resolutions=[
        {"status": "exact", "observed_key": key} for key in keys
    ])
    prefix = row(keys[:1], outcome="wrong_image", state="e" * 64, entry=entry["id"])
    prefix["corpus_replay_step"] = True
    prefix["corpus_replay"].update(
        final=False,
        prefix_entry_id=entry_id(keys[:1]),
        resolutions=[{"status": "exact", "observed_key": keys[0]}],
    )
    complete = {
        "entry_id": entry["id"],
        "status": "replayed",
        "resolved_keys": keys,
        "resolutions": final["corpus_replay"]["resolutions"],
    }
    weaker = {"entry_id": entry["id"], "status": weaker_status}
    deltas = [
        make_delta(base, [final], [complete]),
        make_delta(base, [prefix], [weaker]),
    ]
    if reverse:
        deltas.reverse()

    merged, summary = merge_deltas(deltas)

    assert merged["entries"][0]["last_outcome"] == "pass"
    assert summary["classifications"] == {"now_passes": 1}


def test_update_deduplicates_signature_state_and_coverage_contributions():
    first = corpus_entry(key_chain(function="a", indices=(0,)))
    duplicate = corpus_entry(key_chain(function="b", indices=(1,)))
    coverage_a = corpus_entry(
        key_chain(function="c", indices=(2,)), outcome="pass", purposes=["new_coverage"]
    )
    coverage_b = corpus_entry(
        key_chain(function="d", indices=(3,)), outcome="pass", purposes=["new_coverage"]
    )
    coverage_a["state_identity"] = "b" * 64
    coverage_b["state_identity"] = "c" * 64
    coverage_a["coverage_signature"] = "coverage-one"
    coverage_b["coverage_signature"] = "coverage-one"
    corpus = {
        "schema_version": 1,
        "entries": [first, duplicate, coverage_a, coverage_b],
        "retired": [],
    }

    updated, _ = update_corpus(corpus, [], [])
    assert len(updated["entries"]) == 2
    assert {tuple(entry["purposes"]) for entry in updated["entries"]} == {
        ("failure",), ("new_coverage",)
    }


def test_rediscovered_chain_kept_active_is_revived():
    keys = key_chain()
    retired = dict(corpus_entry(keys), retired_reason="not_found_for_4_runs")
    corpus = {**empty_corpus(), "retired": [retired]}
    rows = [row(keys, outcome="success")]

    updated, summary = update_corpus(corpus, rows, [], max_entries=1)

    assert len(updated["entries"]) == 1
    revived = updated["entries"][0]
    assert revived["id"] == retired["id"]
    assert revived["purposes"] == ["boundary", "failure"]
    assert revived["last_outcome"] == "pass"
    assert revived["ever_passed"] is True
    assert revived["last_classification"] == "now_passes"
    assert summary["fixed"] == 1
    assert updated["retired"] == []
    assert "retired" not in summary
    assert yaml.safe_load(corpus_text(updated)) == updated


def test_profile_corpus_policy_validates_budgets_strict_modes_and_seeds():
    config = ChainCorpusConfig(
        path="results/nightly-chains.yaml",
        replay_max_entries=7,
        replay_max_wall_time_s=12.5,
        retain_not_found_runs=4,
        max_entries=30,
        error_on_regression=True,
        error_on_different_failure=True,
        error_on_not_found=True,
        error_on_deferred=True,
        error_on_approximate=True,
        seed_chains=["w[1] -> e[2]"],
    )
    assert config.enabled is True
    assert config.to_runtime_dict() == {
        "replay_max_entries": 7,
        "replay_max_wall_time_s": 12.5,
        "retain_not_found_runs": 4,
        "max_entries": 30,
        "error_on_regression": True,
        "error_on_different_failure": True,
        "error_on_not_found": True,
        "error_on_deferred": True,
        "error_on_approximate": True,
        "accept_group_size_change": False,
    }
    with pytest.raises(ProfileError, match="invalid point-id"):
        ChainCorpusConfig(seed_chains=["1,2"])
    with pytest.raises(ProfileError, match="replay_max_entries"):
        ChainCorpusConfig(replay_max_entries=-1)
    assert ChainCorpusConfig(replay_shard="all").to_runtime_dict()["replay_shard"] == "all"
    with pytest.raises(ProfileError, match="non-negative integer or 'all'"):
        ChainCorpusConfig(replay_shard="1")
    with pytest.raises(ProfileError, match=r"\[0, shard_count\).+got 2 with shard_count=2"):
        RecoveryStateSearchConfig(
            shard_count=2,
            corpus=ChainCorpusConfig(replay_shard=2),
        )


def test_replay_only_profile_requires_an_unsharded_corpus():
    config = RecoveryStateSearchConfig(
        enabled=True,
        replay_only=True,
        corpus=ChainCorpusConfig(path="results/nightly-chains.yaml"),
    )
    assert config.to_runtime_dict()["replay_only"] is True

    assert RecoveryStateSearchConfig(
        enabled=True, replay_only=True
    ).to_runtime_dict()["replay_only"] is True
    with pytest.raises(ProfileError, match="cannot enable both"):
        RecoveryStateSearchConfig(
            enabled=True,
            plan_only=True,
            replay_only=True,
            corpus=ChainCorpusConfig(path="records.yaml"),
        )
    with pytest.raises(ProfileError, match="requires shard_count 1"):
        RecoveryStateSearchConfig(
            enabled=True,
            replay_only=True,
            shard_count=2,
            corpus=ChainCorpusConfig(path="records.yaml"),
        )


def test_corpus_replay_completeness_policies_name_entry_ids() -> None:
    summary = corpus_summary([])
    records = [
        {"entry_id": "missing-b", "status": "not_found"},
        {"entry_id": "missing-a", "status": "not_found"},
        {"entry_id": "later", "status": "deferred"},
        {
            "entry_id": "moved",
            "status": "replayed",
            "resolutions": [{"status": "approximate"}],
        },
        {
            "entry_id": "exact",
            "status": "replayed",
            "resolutions": [{"status": "exact"}],
        },
    ]

    failure = corpus_policy_failure(
        summary,
        {
            "error_on_not_found": True,
            "error_on_deferred": True,
            "error_on_approximate": True,
        },
        records,
    )

    assert failure == (
        "not found: missing-a, missing-b, deferred: later, "
        "approximate resolution: moved"
    )
    assert corpus_policy_failure(summary, {}, records) is None


def test_deferred_policy_includes_budget_exhausted_entries() -> None:
    records = [
        {"entry_id": "deferred", "status": "deferred"},
        {"entry_id": "budget", "status": "budget_exhausted"},
    ]

    assert corpus_policy_failure(
        corpus_summary([]), {"error_on_deferred": True}, records
    ) == "deferred: budget, deferred"


def test_publish_deltas_enforces_replay_policy_before_publication() -> None:
    entry = corpus_entry(key_chain(function="limited", indices=(1,)))
    base = dict(empty_corpus(), entries=[entry])
    record = {
        "entry_id": entry["id"],
        "status": "budget_exhausted",
        "reason": "replay_wall_time_limit",
    }

    with pytest.raises(CorpusPublishRefused) as refused:
        publish_deltas(
            base,
            [make_delta(base, [], [record])],
            policy={"error_on_deferred": True},
        )

    assert refused.value.report["refused"] == [{
        "rule": "error_on_deferred",
        "entry_ids": [entry["id"]],
        "reason": "deferred: " + entry["id"],
    }]


@pytest.mark.parametrize(
    ("resolutions", "resolved_count"),
    [
        (None, 0),
        ([], 0),
        (({"status": "exact"},) * 3, 0),
        ([{"status": "exact"}], 1),
        ([{"status": "exact"}, "invalid", {"status": "exact"}], 2),
    ],
)
def test_approximate_policy_requires_complete_resolution_evidence(
    resolutions, resolved_count
) -> None:
    entry = {
        "id": "K",
        "keys": [{"function": name} for name in ("a", "b", "c")],
    }
    record = {"entry_id": "K", "status": "replayed"}
    if resolutions is not None:
        record["resolutions"] = resolutions

    failure = corpus_policy_failure(
        corpus_summary([]),
        {"error_on_approximate": True},
        [record],
        entries=[entry],
    )

    assert failure == (
        "incomplete resolution: K ({} of 3 cuts resolved)".format(
            resolved_count
        )
    )
    assert corpus_policy_failure(corpus_summary([]), {}, [record], entries=[entry]) is None


def test_approximate_policy_accepts_only_all_exact_resolutions() -> None:
    entry = {
        "id": "K",
        "point_ids": ["w[1]", "w[2]", "e[0]"],
    }
    exact = {
        "entry_id": "K",
        "status": "replayed",
        "resolutions": [{"status": "exact"}] * 3,
    }
    approximate = dict(
        exact,
        resolutions=[
            {"status": "exact"},
            {"status": "approximate"},
            {"status": "exact"},
        ],
    )

    assert corpus_policy_failure(
        corpus_summary([]), {"error_on_approximate": True}, [exact], entries=[entry]
    ) is None
    assert corpus_policy_failure(
        corpus_summary([]),
        {"error_on_approximate": True},
        [approximate],
        entries=[entry],
    ) == "approximate resolution: K"


def test_point_seed_without_resolutions_is_not_rekeyed() -> None:
    seed = seed_entry("w[4]")
    keys = key_chain(function="missing_evidence", indices=(4,))
    result = row(keys, entry=seed["id"], outcome="success")
    record = {
        "entry_id": seed["id"],
        "status": "replayed",
        "resolved_keys": keys,
    }

    updated, _summary = update_corpus(
        dict(empty_corpus(), entries=[seed]), [result], [record]
    )

    by_id = {entry["id"]: entry for entry in updated["entries"]}
    assert seed["id"] in by_id
    assert by_id[seed["id"]].get("point_ids") == ["w[4]"]
    assert entry_id(keys) not in by_id


def test_profile_loads_selected_corpus_replay_shard(tmp_path):
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        "base_profile: {}\n"
        "fault_sweep:\n"
        "  phase2_fault:\n"
        "    state_search:\n"
        "      shard_count: 2\n"
        "      shard_index: 1\n"
        "      corpus:\n"
        "        replay_shard: 1\n".format(
            ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml"
        )
    )

    corpus = load_profile(profile_path, repo_root=ROOT).fault_sweep.phase2_fault.state_search.corpus
    assert corpus.replay_shard == 1
    assert corpus.to_runtime_dict()["replay_shard"] == 1


def test_cut_key_uses_named_range_and_reports_call_chain_approximation():
    old_key = cut_keys(
        [operation(7, offset=0x24)],
        [("flash_write", "swap_run", "boot_go")],
        0x1000,
        [("primary_trailer", 0x1020, 0x1040)],
    )[0]
    new_key = cut_keys(
        [operation(19, offset=0x24)],
        [("flash_write", "swap_resume", "boot_go")],
        0x1000,
        [("primary_trailer", 0x1020, 0x1040)],
    )[0]

    resolution = TraceKeys([new_key]).resolve(old_key)
    assert old_key["target"] == {"range": "primary_trailer", "offset": 4}
    assert resolution["status"] == "approximate"
    assert resolution["differences"] == ["call_chain"]
    assert resolution["observed"]["index_hint"] == 19


def _same_target_keys(callers):
    operations = [operation(index, offset=0xF40) for index, _caller in enumerate(callers)]
    frames = [("fill", caller) for caller in callers]
    return cut_keys(operations, frames, 0x1000, (("store", 0x1000, 0x3000),))


def test_cut_key_does_not_move_to_another_caller_when_a_write_disappears():
    recorded = _same_target_keys(["make_entry", "append_tail"])[0]
    current = _same_target_keys(["append_tail"])

    resolution = TraceKeys(current).resolve(recorded)

    assert resolution["status"] == "not_found"
    assert "operation group changed from 2 to 1" in resolution["reason"]


def test_cut_key_follows_its_call_chain_when_earlier_writes_disappear():
    recorded = _same_target_keys(["append_tail", "make_entry"])[1]
    current = _same_target_keys(["make_entry"])

    resolution = TraceKeys(current).resolve(recorded)

    assert resolution["status"] == "approximate"
    assert resolution["differences"] == ["occurrence"]
    assert resolution["observed"] == current[0]

    recorded = _same_target_keys(
        ["open_entry", "make_entry", "append_tail", "close_entry"]
    )[2]
    current = _same_target_keys(["open_entry", "append_tail", "close_entry"])
    resolution = TraceKeys(current).resolve(recorded)
    assert resolution["status"] == "approximate"
    assert resolution["differences"] == ["occurrence"]
    assert resolution["observed"] == current[1]


def test_cut_key_uses_per_call_chain_occurrence_after_renumbering():
    recorded = _same_target_keys(
        ["append_tail", "make_entry", "make_entry", "make_entry"]
    )[2]
    current = _same_target_keys(["make_entry", "make_entry", "make_entry"])

    resolution = TraceKeys(current).resolve(recorded)

    assert resolution["status"] == "approximate"
    assert resolution["differences"] == ["occurrence"]
    assert resolution["observed"] == current[1]
    assert resolution["observed"] != current[2]


def test_cut_key_stability_hints_do_not_change_ids_or_legacy_resolution():
    current = _same_target_keys(["append_tail"])
    hinted_trace = _same_target_keys(["make_entry", "append_tail"])
    hinted = hinted_trace[0]
    legacy = {
        key: value
        for key, value in hinted.items()
        if key not in {"group_size_hint", "call_chain_occurrence_hint"}
    }

    assert entry_id([hinted]) == entry_id([legacy])
    assert TraceKeys(hinted_trace).resolve(hinted)["status"] == "exact"
    legacy_resolution = TraceKeys(current).resolve(legacy)
    assert legacy_resolution["status"] == "approximate"
    assert legacy_resolution["differences"] == ["call_chain"]


def test_exact_replay_adds_stability_hints_without_replacing_recorded_index():
    observed = key_chain(function="stable", indices=(19,))
    legacy = [{
        field: value
        for field, value in observed[0].items()
        if field not in {"group_size_hint", "call_chain_occurrence_hint"}
    }]
    legacy[0]["index_hint"] = 7
    existing = corpus_entry(legacy)
    base = dict(empty_corpus(), entries=[existing])
    replay = row(observed, outcome="success", entry=existing["id"])
    record = {
        "entry_id": existing["id"],
        "status": "replayed",
        "resolved_keys": observed,
        "resolutions": [{"status": "exact", "observed_key": observed[0]}],
    }

    updated, _summary = update_corpus(base, [replay], [record])

    stored = updated["entries"][0]["keys"][0]
    assert stored["index_hint"] == 7
    assert stored["group_size_hint"] == observed[0]["group_size_hint"]
    assert stored["call_chain_occurrence_hint"] == observed[0][
        "call_chain_occurrence_hint"
    ]
    assert corpus_history_refusals(base, updated, [record]) == []


def test_same_target_group_growth_prevents_exact_replay_and_hint_refresh():
    recorded_trace = _same_target_keys(["stable"] * 4)
    current_trace = _same_target_keys(["stable"] * 5)
    existing = corpus_entry([recorded_trace[1]])
    base = dict(empty_corpus(), entries=[existing])
    resolution = TraceKeys(current_trace).resolve(existing["keys"][0])
    assert resolution["status"] == "approximate"
    assert resolution["differences"] == ["group_size"]
    replay = row([current_trace[1]], outcome="success", entry=existing["id"])
    record = {
        "entry_id": existing["id"],
        "status": "replayed",
        "resolved_keys": [current_trace[1]],
        "resolutions": [dict(resolution, observed_key=current_trace[1])],
    }

    updated, summary = update_corpus(
        base, [replay], [record], exact_replay_keys_only=True
    )

    assert updated["entries"][0]["keys"][0]["group_size_hint"] == 5
    assert updated["entries"][0]["last_outcome"] == "pass"
    assert summary["group_size_refreshed"] == [{
        "entry_id": existing["id"],
        "cuts": [{"cut_index": 0, "old_group_size": 4, "new_group_size": 5}],
    }]
    assert corpus_history_refusals(
        base, updated, [record], exact_replay_keys_only=True
    ) == []
    assert "approximate resolution" in corpus_policy_failure(
        summary, {"error_on_approximate": True}, [record], entries=base["entries"]
    )
    assert corpus_policy_failure(
        summary,
        {"error_on_approximate": True, "accept_group_size_change": True},
        [record],
        entries=base["entries"],
    ) is None


def test_unrelated_target_group_keeps_exact_replay():
    recorded = _same_target_keys(["stable"])[0]
    unrelated = cut_keys(
        [operation(1, offset=0xF80)],
        [("fill", "other")],
        0x1000,
        (("store", 0x1000, 0x3000),),
    )[0]

    resolution = TraceKeys([recorded, unrelated]).resolve(recorded)

    assert resolution["status"] == "exact"


def test_approximate_protected_replay_does_not_poison_committed_history():
    original_keys = _same_target_keys(["stable"])
    substitute_keys = _same_target_keys(["inserted", "stable"])[1:]
    original = corpus_entry(
        original_keys, outcome="fail", purposes=["seed", "boundary"]
    )
    original["signature"]["fault_class"] = "unrecoverable"
    base = dict(empty_corpus(), entries=[original])
    replay = row(substitute_keys, outcome="success", entry=original["id"])
    record = {
        "entry_id": original["id"],
        "status": "replayed",
        "resolved_keys": substitute_keys,
        "resolutions": [{
            "status": "approximate",
            "differences": ["occurrence"],
            "observed_key": substitute_keys[0],
        }],
    }

    updated, summary = update_corpus(base, [replay], [record])

    stored = updated["entries"][0]
    assert stored["keys"] == original_keys
    for field in (
        "signature", "last_outcome", "last_classification", "ever_passed",
        "pass_streak", "failure_streak",
    ):
        assert stored[field] == original[field]
    assert summary["classifications"] == {"now_passes": 1}
    assert summary["entries"][0]["approximate"] is True

    exact_replay = row(original_keys, outcome="wrong_image", entry=original["id"])
    exact_record = {
        "entry_id": original["id"],
        "status": "replayed",
        "resolved_keys": original_keys,
        "resolutions": [{
            "status": "exact", "observed_key": original_keys[0]
        }],
    }
    exact, exact_summary = update_corpus(
        updated, [exact_replay], [exact_record]
    )
    assert exact_summary["classifications"] == {"fails_the_same_way": 1}
    assert exact["entries"][0]["last_classification"] == "fails_the_same_way"

    exact_replay["corpus_replay_step"] = True
    exact_replay["corpus_replay"].update(
        final=True, resolutions=exact_record["resolutions"]
    )
    published, report = publish_deltas(
        updated,
        [make_delta(updated, [exact_replay], [exact_record])],
        policy={
            "error_on_regression": True,
            "error_on_different_failure": True,
        },
    )
    assert report["status"] == "published"
    assert published["entries"][0]["last_classification"] == "fails_the_same_way"


def test_approximate_protected_replay_survives_bounded_corpus():
    original_keys = _same_target_keys(["stable"])
    substitute_keys = _same_target_keys(["inserted", "stable"])[1:]
    original = corpus_entry(
        original_keys, outcome="fail", purposes=["seed", "boundary"]
    )
    base = dict(empty_corpus(), entries=[original])
    replay = row(substitute_keys, outcome="success", entry=original["id"])
    record = {
        "entry_id": original["id"],
        "status": "replayed",
        "resolved_keys": substitute_keys,
        "resolutions": [{
            "status": "approximate",
            "differences": ["occurrence"],
            "observed_key": substitute_keys[0],
        }],
    }

    updated, _ = update_corpus(
        base,
        [replay],
        [record],
        max_entries=1,
        refuse_protected_overflow=False,
    )

    assert [entry["id"] for entry in updated["entries"]] == [original["id"]]
    assert updated["retired"] == []


def test_publish_refuses_completed_replay_without_final_row():
    keys = key_chain(function="boundary", indices=(2,))
    entry = corpus_entry(keys, outcome="pass", ever_passed=True)
    base = dict(empty_corpus(), entries=[entry])
    record = {
        "entry_id": entry["id"],
        "status": "replayed",
        "resolved_keys": keys,
        "resolutions": [{"status": "exact", "observed_key": keys[0]}],
    }
    orphan = make_delta(base, [], [record])

    for policy in ({}, {"error_on_regression": True, "error_on_deferred": False}):
        with pytest.raises(CorpusPublishRefused) as refused:
            publish_deltas(base, [orphan], policy=policy)
        assert refused.value.report["refused"] == [{
            "rule": "missing_final_replay_row",
            "entry_ids": [entry["id"]],
            "reason": "completed replay records require matching final replay rows",
        }]
        assert base["entries"][0]["last_outcome"] == "pass"

    discovered = row(
        key_chain(function="new_failure", indices=(8,)), state="8" * 64
    )
    exploration = make_delta(base, [discovered], [])
    for deltas in ([orphan, exploration], [exploration, orphan]):
        with pytest.raises(CorpusPublishRefused, match="matching final replay rows"):
            publish_deltas(base, deltas)


@pytest.mark.parametrize(
    ("resolution_count", "resolved_key_count", "include_prefix_row"),
    [
        (1, 1, True),
        (1, 2, True),
        (2, 1, True),
        (2, 0, False),
    ],
)
@pytest.mark.parametrize(
    "policy",
    [
        {
            "error_on_regression": True,
            "error_on_different_failure": True,
        },
        {
            "error_on_regression": True,
            "error_on_different_failure": True,
            "error_on_not_found": True,
            "error_on_deferred": True,
            "error_on_approximate": True,
        },
    ],
)
def test_publish_refuses_incomplete_replay_evidence_regardless_of_policy(
    resolution_count, resolved_key_count, include_prefix_row, policy
):
    keys = key_chain(function="pair", indices=(0, 40))
    entry = corpus_entry(keys)
    base = dict(empty_corpus(), entries=[entry])
    original = corpus_text(base)
    resolutions = [
        {"status": "exact", "observed_key": key}
        for key in keys[:resolution_count]
    ]
    record = {
        "entry_id": entry["id"],
        "status": "replayed",
        "resolved_keys": keys[:resolved_key_count],
        "resolutions": resolutions,
    }
    rows = (
        [row(keys[:1], outcome="success", entry=entry["id"])]
        if include_prefix_row
        else []
    )

    with pytest.raises(CorpusPublishRefused) as refused:
        publish_deltas(base, [make_delta(base, rows, [record])], policy=policy)

    assert refused.value.report["refused"] == [{
        "rule": "incomplete_replay_evidence",
        "entry_ids": [entry["id"]],
        "reason": (
            "completed replay records require one resolution and resolved "
            "key for every corpus cut"
        ),
    }]
    assert corpus_text(base) == original


def test_complete_replay_does_not_mask_incomplete_duplicate_record():
    keys = key_chain(function="pair", indices=(0, 40))
    entry = corpus_entry(keys)
    base = dict(empty_corpus(), entries=[entry])
    resolutions = [
        {"status": "exact", "observed_key": key} for key in keys
    ]
    complete = {
        "entry_id": entry["id"],
        "status": "replayed",
        "resolved_keys": keys,
        "resolutions": resolutions,
    }
    incomplete = dict(complete, resolved_keys=keys[:1])
    replay = row(keys, outcome="success", entry=entry["id"])

    with pytest.raises(CorpusPublishRefused) as refused:
        publish_deltas(base, [
            make_delta(base, [replay], [complete]),
            make_delta(base, [], [incomplete]),
        ])

    assert refused.value.report["refused"][0]["rule"] == (
        "incomplete_replay_evidence"
    )


def test_unsharded_update_ignores_nonmatching_row_for_completed_two_cut_replay():
    keys = key_chain(function="pair", indices=(0, 40))
    entry = corpus_entry(keys, outcome="fail", ever_passed=False)
    base = dict(empty_corpus(), entries=[entry])
    resolutions = [
        {"status": "exact", "observed_key": key} for key in keys
    ]
    record = {
        "entry_id": entry["id"],
        "status": "replayed",
        "resolved_keys": keys,
        "resolutions": resolutions,
    }
    for final_keys in (keys[:1], list(reversed(keys))):
        invalid_final = row(
            final_keys, outcome="success", entry=entry["id"]
        )

        updated, summary = update_corpus(base, [invalid_final], [record])

        assert summary["classifications"] == {}
        assert len(updated["entries"]) == 1
        assert updated["entries"][0]["id"] == entry["id"]
        assert updated["entries"][0]["last_outcome"] == "fail"
        assert updated["entries"][0]["ever_passed"] is False


def test_complete_matching_two_cut_replay_still_rekeys_and_publishes():
    seed = seed_entry("w[0] -> w[40]")
    base = dict(empty_corpus(), entries=[seed])
    keys = key_chain(function="pair", indices=(0, 40))
    resolutions = [
        {"status": "exact", "observed_key": key} for key in keys
    ]
    record = {
        "entry_id": seed["id"],
        "status": "replayed",
        "resolved_keys": keys,
        "resolutions": resolutions,
    }
    replay = row(keys, outcome="success", entry=seed["id"])

    updated, summary = update_corpus(base, [replay], [record])
    published, report = publish_deltas(
        base, [make_delta(base, [replay], [record])]
    )

    assert published == updated
    assert summary["classifications"] == {"first_replay": 1}
    assert report["status"] == "published"
    assert report["rekeyed_seeds"] == [{
        "seed_id": seed["id"],
        "entry_id": entry_id(keys),
    }]
    assert updated["entries"][0]["id"] == entry_id(keys)
    assert updated["entries"][0]["ever_passed"] is True


@pytest.mark.parametrize("path", ["update_corpus", "publish-shard"])
def test_approximate_replay_keeps_unprotected_entry_keys_and_history(tmp_path, path):
    from recovery_search import RecoveryStateExplorer
    from recovery_search_shard import ShardedRecoveryStateExplorer
    from recovery_state import PersistentState

    flash_base = 0x1000
    ranges = [("area", flash_base, flash_base + 4)]
    first = dict(operation(0), write_index=1, value=1, width=1)
    (first["corpus_key"],) = cut_keys(
        [first], [("put_word", "store_range", "store_write")], flash_base, ranges
    )

    def search(middle_caller, entries=()):
        # The middle failure in a contiguous band has only the failure purpose.
        recovery = [
            dict(operation(index, offset=index), write_index=index, value=2, width=1)
            for index in range(1, 4)
        ]
        frames = [
            ("put_word", "store_range", caller)
            for caller in ("store_write", middle_caller, "store_write")
        ]
        for item, key in zip(recovery, cut_keys(recovery, frames, flash_base, ranges)):
            item["corpus_key"] = key

        def boot(_state, _chain, generation):
            if generation == 1:
                return {"boot_outcome": "success", "fault_injected": True}, recovery
            return {"boot_outcome": "hard_fault", "fault_injected": True}, ()

        options = dict(
            initial_state=PersistentState.from_bytes(bytes(4), base_address=flash_base),
            calibration_operations=[first],
            first_cuts=() if entries else [("write", 0)],
            max_cuts=2,
            max_new_states=8,
            max_wall_time_s=60,
            clock=lambda: 0,
            boot_state=boot,
            flash_base=flash_base,
            backend_kind="mram",
            torn_word_mode="programmed",
            corpus_entries=entries,
            corpus_replay_max_entries=len(entries),
        )
        if entries:
            return ShardedRecoveryStateExplorer(
                **options, shard_count=3, shard_index=1,
            ).run()
        return RecoveryStateExplorer(**options).run()

    discovered_rows, _ = search("store_write")
    discovered, _ = update_corpus(empty_corpus(), discovered_rows, [])
    (committed,) = (
        entry for entry in discovered["entries"] if entry["purposes"] == ["failure"]
    )
    assert committed["ever_passed"] is False
    assert committed["failure_streak"] == 1
    assert committed["last_outcome"] == "fail"
    base = normalize_corpus(dict(discovered, entries=[committed]))

    rows, search_summary = search("store_compact", base["entries"])
    (record,) = search_summary["corpus"]["records"]
    assert record["status"] == "replayed"
    assert [resolution["status"] for resolution in record["resolutions"]] == [
        "exact", "approximate",
    ]
    assert record["resolutions"][1]["differences"] == ["call_chain"]
    assert entry_id(record["resolved_keys"]) != committed["id"]

    if path == "update_corpus":
        updated, summary = update_corpus(base, rows, [record])
        details = summary["entries"]
    else:
        from tardigrade import cli

        working = tmp_path / "chains.yaml"
        delta_path = tmp_path / "chains.yaml.shard-1.delta.yaml"
        summary_path = tmp_path / "publication.json"
        profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)
        write_corpus_atomic(working, base)
        delta = make_delta(
            base, rows, [record], provenance=_shard_delta_provenance(1),
        )
        write_delta_atomic(delta_path, delta)
        assert cli.main([
            "corpus", "publish-shard", str(delta_path),
            "--profile", str(profile), "--summary", str(summary_path),
        ]) == 0
        updated = load_corpus(working)
        summary = json.loads(summary_path.read_text())
        assert summary["status"] == "published"
        details = summary["merge_summary"]["entries"]

    (stored,) = updated["entries"]
    assert stored["id"] == committed["id"]
    assert stored["keys"] == committed["keys"]
    assert stored["failure_streak"] == committed["failure_streak"]
    assert stored["last_outcome"] == committed["last_outcome"]
    assert summary["rekeyed"] == []
    (detail,) = details
    assert detail["entry_id"] == committed["id"]
    assert detail["classification"] == "fails_the_same_way"
    assert detail["approximate"] is True


@pytest.mark.parametrize("counterfeit", ["prefix", "not_replay_step"])
def test_publish_does_not_accept_counterfeit_final_replay_row(counterfeit):
    keys = key_chain(function="boundary", indices=(2,))
    entry = corpus_entry(keys, outcome="pass", ever_passed=True)
    base = dict(empty_corpus(), entries=[entry])
    record = {
        "entry_id": entry["id"],
        "status": "replayed",
        "resolved_keys": keys,
        "resolutions": [{"status": "exact", "observed_key": keys[0]}],
    }
    replay = row(keys, outcome="success", entry=entry["id"])
    replay["corpus_replay"].update(
        final=counterfeit != "prefix",
        resolutions=record["resolutions"],
    )
    if counterfeit == "not_replay_step":
        replay.pop("corpus_replay_step")

    with pytest.raises(CorpusPublishRefused, match="matching final replay rows"):
        publish_deltas(base, [make_delta(base, [replay], [record])])


def test_publish_classifies_completed_replay_with_final_row():
    keys = key_chain(function="boundary", indices=(2,))
    entry = corpus_entry(keys, outcome="pass", ever_passed=True)
    base = dict(empty_corpus(), entries=[entry])
    record = {
        "entry_id": entry["id"],
        "status": "replayed",
        "resolved_keys": keys,
        "resolutions": [{"status": "exact", "observed_key": keys[0]}],
    }
    replay = row(keys, outcome="wrong_image", entry=entry["id"])
    replay["corpus_replay_step"] = True
    replay["corpus_replay"].update(
        final=True, resolutions=record["resolutions"]
    )
    delta = make_delta(base, [replay], [record])

    with pytest.raises(CorpusPublishRefused) as refused:
        publish_deltas(
            base, [delta], policy={"error_on_regression": True}
        )
    assert refused.value.report["refused"] == [{
        "rule": "error_on_regression",
        "entry_ids": [entry["id"]],
        "reason": "fails again after passing",
    }]

    published, report = publish_deltas(base, [delta])
    assert report["merge_summary"]["classifications"] == {
        "fails_again_after_passing": 1
    }
    assert published["entries"][0]["last_outcome"] == "fail"


def test_publish_does_not_pair_selected_replay_with_stale_final_row():
    original_keys = key_chain(function="boundary", indices=(2,))
    current_keys = key_chain(function="moved_boundary", indices=(2,))
    entry = corpus_entry(original_keys, outcome="pass", ever_passed=True)
    base = dict(empty_corpus(), entries=[entry])
    stale = row(original_keys, outcome="success", entry=entry["id"])
    stale["corpus_replay"]["resolutions"] = [{
        "status": "exact", "observed_key": original_keys[0],
    }]
    weak_record = {"entry_id": entry["id"], "status": "not_found"}
    selected_record = {
        "entry_id": entry["id"],
        "status": "replayed",
        "resolved_keys": current_keys,
        "resolutions": [{
            "status": "exact", "observed_key": current_keys[0],
        }],
    }

    with pytest.raises(CorpusPublishRefused) as refused:
        publish_deltas(base, [
            make_delta(base, [stale], [weak_record]),
            make_delta(base, [], [selected_record]),
        ])

    assert refused.value.report["refused"][0]["rule"] == (
        "missing_final_replay_row"
    )


def test_publish_refuses_conflicting_final_rows_for_one_entry():
    keys = key_chain(function="boundary", indices=(2,))
    entry = corpus_entry(keys, outcome="pass", ever_passed=True)
    base = dict(empty_corpus(), entries=[entry])
    resolutions = [{"status": "exact", "observed_key": keys[0]}]
    record = {
        "entry_id": entry["id"],
        "status": "replayed",
        "resolved_keys": keys,
        "resolutions": resolutions,
    }
    passing = row(keys, outcome="success", entry=entry["id"])
    passing["corpus_replay"]["resolutions"] = resolutions
    failing = row(keys, outcome="wrong_image", entry=entry["id"])
    failing["corpus_replay"]["resolutions"] = resolutions

    with pytest.raises(CorpusPublishRefused) as refused:
        publish_deltas(base, [
            make_delta(base, [passing], [record]),
            make_delta(base, [failing], [record]),
        ])

    assert refused.value.report["refused"] == [{
        "rule": "conflicting_final_replay_rows",
        "entry_ids": [entry["id"]],
        "reason": "completed replay rows disagree for the same corpus entry",
    }]


def test_replay_only_refreshes_all_exact_keys_without_changing_entry_id():
    observed = key_chain(function="stable", indices=(4, 9, 15))
    legacy = [
        {
            field: value
            for field, value in key.items()
            if field not in {
                "group_size_hint", "call_chain_occurrence_hint"
            }
        }
        for key in observed
    ]
    existing = corpus_entry(legacy)
    base = dict(empty_corpus(), entries=[existing])
    replay = row(observed, outcome="success", entry=existing["id"])
    record = {
        "entry_id": existing["id"],
        "status": "replayed",
        "resolved_keys": observed,
        "resolutions": [
            {"status": "exact", "observed_key": key} for key in observed
        ],
    }

    updated, summary = update_corpus(
        base, [replay], [record], exact_replay_keys_only=True
    )

    assert [entry["id"] for entry in updated["entries"]] == [existing["id"]]
    assert len(updated["entries"]) == len(base["entries"])
    for recorded, current in zip(updated["entries"][0]["keys"], observed):
        assert recorded["group_size_hint"] == current["group_size_hint"]
        assert recorded["call_chain_occurrence_hint"] == current[
            "call_chain_occurrence_hint"
        ]
    assert summary["entries"][0]["entry_id"] == existing["id"]
    assert corpus_history_refusals(base, updated, [record]) == []

    replay_again = row(
        observed, outcome="success", entry=updated["entries"][0]["id"]
    )
    updated_again, _ = update_corpus(
        updated,
        [replay_again],
        [record],
        exact_replay_keys_only=True,
    )
    assert updated_again["entries"][0]["keys"] == updated["entries"][0]["keys"]


def test_replay_only_keeps_non_exact_keys_and_reports_resolution():
    original = key_chain(function="old_caller", indices=(2,))
    observed = key_chain(function="new_caller", indices=(2,))
    existing = corpus_entry(original)
    base = dict(empty_corpus(), entries=[existing])
    replay = row(observed, outcome="success", entry=existing["id"])
    resolutions = [{
        "status": "approximate",
        "differences": ["call_chain"],
        "observed_key": observed[0],
    }]
    record = {
        "entry_id": existing["id"],
        "status": "replayed",
        "resolved_keys": observed,
        "resolutions": resolutions,
    }

    updated, summary = update_corpus(
        base, [replay], [record], exact_replay_keys_only=True
    )

    assert updated["entries"][0]["id"] == existing["id"]
    assert updated["entries"][0]["keys"] == original
    assert updated["entries"][0]["last_resolution"] == resolutions
    assert summary["entries"][0]["resolutions"] == resolutions


def test_replay_only_approximate_seed_does_not_require_resolved_identity():
    original = corpus_entry(
        key_chain(function="old_caller", indices=(2,)), purposes=["seed"]
    )
    observed = key_chain(function="new_caller", indices=(2,))
    base = dict(empty_corpus(), entries=[original])
    replay = row(observed, outcome="success", entry=original["id"])
    record = {
        "entry_id": original["id"],
        "status": "replayed",
        "resolved_keys": observed,
        "resolutions": [{
            "status": "approximate",
            "differences": ["call_chain"],
            "observed_key": observed[0],
        }],
    }

    updated, _ = update_corpus(
        base, [replay], [record], exact_replay_keys_only=True
    )

    assert corpus_history_refusals(
        base, updated, [record], exact_replay_keys_only=True
    ) == []


def test_refreshed_key_reports_removed_caller_not_found_and_can_be_superseded():
    recorded_trace = _same_target_keys(["removed_caller", "other_caller"])
    legacy_key = {
        field: value
        for field, value in recorded_trace[0].items()
        if field not in {"group_size_hint", "call_chain_occurrence_hint"}
    }
    source = corpus_entry([legacy_key], purposes=["seed"])
    base = dict(empty_corpus(), entries=[source])
    replay = row(recorded_trace[:1], outcome="success", entry=source["id"])
    exact_record = {
        "entry_id": source["id"],
        "status": "replayed",
        "resolved_keys": recorded_trace[:1],
        "resolutions": [{
            "status": "exact", "observed_key": recorded_trace[0]
        }],
    }
    refreshed, _ = update_corpus(
        base, [replay], [exact_record], exact_replay_keys_only=True
    )
    refreshed_key = refreshed["entries"][0]["keys"][0]

    current_trace = _same_target_keys(["other_caller"])
    resolution = TraceKeys(current_trace).resolve(refreshed_key)
    assert resolution["status"] == "not_found"
    missing_record = {
        "entry_id": source["id"],
        "status": "not_found",
        "key": refreshed_key,
        "resolutions": [{
            key: value for key, value in resolution.items() if key != "observed"
        }],
    }
    missing, _ = update_corpus(refreshed, [], [missing_record])
    replacement = key_chain(function="replacement", indices=(3,))

    superseded, _ = supersede_corpus_entry(
        missing,
        source["id"],
        replacement,
        reason="the recorded caller was removed",
    )

    assert superseded["entries"][0]["id"] == entry_id(replacement)
    assert superseded["retired"][0]["superseded_by"] == entry_id(replacement)


def test_supersede_without_hints_names_replay_only_refresh():
    legacy = key_chain(function="old", indices=(2,))
    for field in ("group_size_hint", "call_chain_occurrence_hint"):
        legacy[0].pop(field)
    source = corpus_entry(legacy, purposes=["seed"])

    with pytest.raises(ChainCorpusError, match=r"state_search\.replay_only: true"):
        supersede_corpus_entry(
            dict(empty_corpus(), entries=[source]),
            source["id"],
            key_chain(function="new", indices=(3,)),
            reason="manual replacement",
        )


def test_protected_keyed_entry_can_be_superseded_with_history_preserved():
    source = corpus_entry(
        key_chain(function="fill", indices=(2,)),
        outcome="pass",
        ever_passed=True,
        purposes=["seed", "boundary"],
    )
    seed_alias = seed_entry("w[2]")["id"]
    source["seed_ids"] = [seed_alias]
    source["last_resolution"] = [{
        "status": "approximate", "differences": ["occurrence"],
    }]
    base = dict(empty_corpus(), entries=[source])
    successor_keys = key_chain(function="fill_next", indices=(3,))

    updated, summary = supersede_corpus_entry(
        base,
        source["id"],
        successor_keys,
        reason="the original write was removed",
    )

    successor = updated["entries"][0]
    retired = updated["retired"][0]
    assert successor["id"] == entry_id(successor_keys)
    assert successor["purposes"] == ["boundary", "seed"]
    assert successor["seed_ids"] == [seed_alias]
    assert successor["ever_passed"] is False
    assert "last_outcome" not in successor
    assert retired["id"] == source["id"]
    assert retired["keys"] == source["keys"]
    assert retired["ever_passed"] is True
    assert retired["last_outcome"] == source["last_outcome"]
    assert retired["retired_reason"] == "superseded"
    assert retired["superseded_by"] == successor["id"]
    assert summary["superseded"] == [{
        "entry_id": source["id"],
        "successor_id": successor["id"],
        "reason": "the original write was removed",
        "forced": False,
    }]
    assert corpus_history_refusals(base, updated, []) == []


def test_supersede_revives_retired_successor_without_retirement_metadata():
    source = corpus_entry(
        key_chain(function="old", indices=(1,)), purposes=["seed"]
    )
    source["last_resolution"] = [{
        "status": "approximate", "differences": ["occurrence"]
    }]
    successor = corpus_entry(
        key_chain(function="new", indices=(2,)), outcome="pass",
        ever_passed=True,
    )
    retired_successor = dict(
        successor,
        retired_reason="displaced_by_failure",
        displaced_by=source["id"],
    )
    base = dict(
        empty_corpus(), entries=[source], retired=[retired_successor]
    )

    updated, _ = supersede_corpus_entry(
        base,
        source["id"],
        successor["keys"],
        reason="the old operation moved",
    )

    revived = updated["entries"][0]
    assert revived["id"] == successor["id"]
    assert revived["ever_passed"] is True
    assert not set(revived).intersection({
        "retired_reason", "displaced_by", "superseded_by",
        "supersession_reason", "supersession_forced",
    })


def test_long_inline_successor_keys_are_not_probed_as_a_path():
    keys = key_chain(function="f" * 300, indices=(1,))
    inline = yaml.safe_dump(keys, default_flow_style=True)

    assert len(inline) > 255
    assert load_key_chain_spec(inline) == keys


def test_corpus_supersede_command_writes_successor_and_audit_summary(
    tmp_path, capsys
):
    from tardigrade import cli

    source = corpus_entry(
        key_chain(function="old", indices=(2,)), purposes=["seed"]
    )
    source["last_resolution"] = [{"status": "not_found"}]
    seed_alias = seed_entry("w[2]")["id"]
    source["seed_ids"] = [seed_alias]
    working = tmp_path / "working.yaml"
    output = tmp_path / "published.yaml"
    summary_path = tmp_path / "summary.json"
    successor_path = tmp_path / "successor.yaml"
    successor_keys = key_chain(function="replacement", indices=(3,))
    write_corpus_atomic(working, dict(empty_corpus(), entries=[source]))
    successor_path.write_text(yaml.safe_dump(successor_keys), encoding="utf-8")

    assert cli.main([
        "corpus", "supersede",
        "--working", str(working),
        "--entry", source["id"],
        "--by-keys", str(successor_path),
        "--reason", "the original write no longer exists",
        "--output", str(output),
        "--summary", str(summary_path),
    ]) == 0

    successor_id = entry_id(successor_keys)
    assert capsys.readouterr().out.strip() == (
        "superseded {} by {}: the original write no longer exists".format(
            source["id"], successor_id
        )
    )
    published = load_corpus(output)
    assert published["entries"][0]["id"] == successor_id
    assert published["entries"][0]["seed_ids"] == [seed_alias]
    assert published["retired"][0]["superseded_by"] == successor_id
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["superseded"][0]["reason"] == (
        "the original write no longer exists"
    )


def test_supersession_guard_names_missing_aliases_and_protected_purposes():
    source = corpus_entry(
        key_chain(function="old", indices=(2,)),
        purposes=["seed", "boundary"],
    )
    seed_alias = seed_entry("w[2]")["id"]
    source["seed_ids"] = [seed_alias]
    successor = corpus_entry(
        key_chain(function="new", indices=(3,)), purposes=["failure"]
    )
    retired = dict(
        source,
        retired_reason="superseded",
        superseded_by=successor["id"],
        supersession_reason="manual transition",
    )
    base = dict(empty_corpus(), entries=[source])
    invalid = dict(empty_corpus(), entries=[successor], retired=[retired])

    refusals = corpus_history_refusals(base, invalid, [])

    assert refusals[0]["rule"] == "protected_purpose_history"
    assert refusals[0]["missing_purposes"] == ["boundary", "seed"]
    assert refusals[0]["missing_seed_ids"] == [seed_alias]
    assert "missing purposes boundary, seed" in refusals[0]["reason"]
    assert "missing seed aliases {}".format(seed_alias) in refusals[0]["reason"]


def test_protected_retirement_without_superseded_by_is_still_refused():
    source = corpus_entry(
        key_chain(function="old", indices=(2,)), purposes=["seed"]
    )
    retired = dict(source, retired_reason="superseded")
    base = dict(empty_corpus(), entries=[source])
    invalid = dict(empty_corpus(), retired=[retired])

    refusals = corpus_history_refusals(base, invalid, [])

    assert refusals == [{
        "rule": "protected_purpose_history",
        "entry_id": source["id"],
        "purposes": ["seed"],
        "reason": "merge would retire or remove a protected corpus chain",
    }]


def test_function_elf_preflight_does_not_read_a_request_stream():
    done = subprocess.run([
        sys.executable, str(ROOT / "scripts/chain_corpus_symbols.py"),
        str(ROOT / "examples/phase2_mram_parity/firmware.elf"),
    ], input="not a JSON request\n", capture_output=True, text=True, timeout=120)
    assert done.returncode == 0
    assert done.stdout == ""


def test_dwarf_symbol_resolver_returns_function_names_without_persisting_pcs():
    names = OperationNames(ROOT / "examples/phase2_mram_parity/firmware.elf")
    frames = names.resolve("0x10000024", None)
    assert frames[0] == "Reset_Handler"
    key = cut_keys([operation(0, pc="0x10000024")], [frames], 0x1000, ())[0]
    assert key["function"] == "Reset_Handler"
    assert "pc" not in key


def _answer_digest(value):
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":")
    ).encode()).hexdigest()


def _function_requests(functions):
    addresses = sorted({pc for start in functions.starts
                        for pc in (max(0, start - 2), start, start + 1)})
    requests = [[hex(pc), None] for pc in addresses]
    named = [pc for pc in addresses if functions.at(pc)]
    for pc, caller in zip(named[:16], reversed(named[-16:])):
        for stack in ("", (int(caller | 1).to_bytes(4, "little").hex() * 64)):
            requests.append([hex(pc), "{}@{}@0x20000000@0x20000010@0x20000020@{}".format(
                hex(pc), hex(caller | 1), stack)])
        requests.append([hex(pc), "unavailable"])
    requests.extend([[None, None], ["0xFFFFFFFF", None]])
    return requests


BASELINE_SYMBOL_ANSWERS = json.loads(
    (ROOT / "tests/fixtures/recovery_symbol_answers.json").read_text()
)


@pytest.mark.parametrize("elf_name", sorted(BASELINE_SYMBOL_ANSWERS))
def test_prepared_function_data_matches_recorded_helper_answers(elf_name, tmp_path):
    from chain_corpus_symbols import prepare_recovery_symbols
    from recovery_symbols import RecoverySymbols
    from renode_runner import externalize_large_runtime_payloads
    from tests.test_large_runtime_payload_transport import _runtime_payload_loader

    elf = ROOT / elf_name
    expected = BASELINE_SYMBOL_ANSWERS[elf_name]
    requests = _function_requests(DwarfFunctions(elf))
    assert hashlib.sha256(elf.read_bytes()).hexdigest() == expected["elf_sha256"]
    assert len(requests) == expected["requests"]
    assert _answer_digest(requests) == expected["request_sha256"]
    table = prepare_recovery_symbols(elf, require_dwarf=True, require_sites=True)
    encoded = base64.b64encode(json.dumps(table).encode()).decode()
    variables = dict(v.split(":", 1) for v in externalize_large_runtime_payloads(
        ["RECOVERY_SYMBOLS_B64:" + encoded], tmp_path))
    namespace = _runtime_payload_loader()
    namespace["get_optional_var"] = lambda key, default="": variables.get(key.upper(), default)
    loaded = namespace["_load_runtime_json_payload"](
        "recovery_symbols_b64", "recovery_symbols_file", "recovery symbols")
    resolver = RecoverySymbols(loaded)
    for key, method in (("frames", resolver.resolve_names), ("sites", resolver.resolve_site)):
        answers = [method(pc, context) for pc, context in requests]
        assert _answer_digest(answers) == expected[key + "_sha256"]


def _runtime_function_lookups(profile, tmp_path, monkeypatch, *, omit_symbols=False):
    import ast
    from types import ModuleType
    from recovery_symbols import RecoverySymbols
    from renode_runner import externalize_large_runtime_payloads
    from tests.test_large_runtime_payload_transport import _runtime_payload_loader

    class Process:
        def Start(self):
            pytest.fail("recovery function lookup started a helper process")

    diagnostics = ModuleType("System.Diagnostics")
    diagnostics.Process = Process
    diagnostics.ProcessStartInfo = SimpleNamespace
    monkeypatch.setitem(sys.modules, "System.Diagnostics", diagnostics)
    variables = dict(v.split(":", 1) for v in externalize_large_runtime_payloads(
        profile.robot_vars(ROOT), tmp_path))
    if omit_symbols:
        variables.pop("RECOVERY_SYMBOLS_B64", None)
        variables.pop("RECOVERY_SYMBOLS_FILE", None)
    namespace = _runtime_payload_loader()
    namespace.update({
        "RecoverySymbols": RecoverySymbols,
        "get_optional_var": lambda key, default="": variables.get(key.upper(), default),
        "chain_corpus": None, "_recovery_symbols": None,
    })
    load = namespace["_load_runtime_json_payload"]
    namespace["_recovery_symbol_table"] = load(
        "recovery_symbols_b64", "recovery_symbols_file", "recovery symbols")
    namespace["phase2_state_search"] = load(
        "phase2_state_search_b64", "phase2_state_search_file", "state search")
    path = ROOT / "scripts/run_runtime_fault_sweep.py"
    tree = ast.parse(path.read_text())
    names = {"_recovery_symbol_resolver", "_chain_corpus_enrich_operations", "_write_site_resolve",
             "_write_site_order_active", "_write_site_enrich_operations"}
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in names]
    nodes[:0] = [n for n in tree.body if isinstance(n, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id in ("_write_site_cache", "_write_site_status")
                         for t in n.targets)]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)
    return namespace


def test_chain_keys_resolve_with_process_start_disabled(tmp_path, monkeypatch):
    from recovery_state import merge_operation_traces

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    profile.fault_sweep.phase2_fault.state_search.shard_partition = "call_context"
    profile.fault_sweep.phase2_fault.state_search.shard_count = 2
    namespace = _runtime_function_lookups(profile, tmp_path, monkeypatch)
    operations = merge_operation_traces([{
        "write_index": 1, "offset": 0, "value": 1, "width": 8,
        "pc": "0x10000024",
    }], [])
    expected = cut_keys(operations, [["Reset_Handler"]], 0x10100000,
                        [("exec", 0x10100000, 0x10102000),
                         ("staging", 0x10102000, 0x10104000)])
    enriched = namespace["_chain_corpus_enrich_operations"](operations, 0x10100000)
    assert [op["corpus_key"] for op in enriched] == expected


@pytest.mark.parametrize("setting", ["corpus", "keys", "call_context", "known_finding"])
@pytest.mark.parametrize("source", ["missing", "no_dwarf"])
def test_profile_refuses_chain_key_elf_at_load(tmp_path, setting, source):
    from profile_loader import load_profile_raw

    raw = load_profile_raw(ROOT / "tests/fixtures/chain_corpus/profile_host.yaml")
    elf = (tmp_path / "missing.elf" if source == "missing" else
           ROOT / "targets/zephyr_fcb_settings/build/zephyr_settings_fcb_internal.elf")
    raw["bootloader"]["elf"] = str(elf)
    raw["requires_build"] = "scripts/build_example.sh"
    search = raw["fault_sweep"]["phase2_fault"]["state_search"]
    if setting == "corpus":
        search["corpus"] = {"path": str(tmp_path / "corpus.yaml")}
        label = "state_search.corpus"
    elif setting == "keys":
        search["first_cuts"] = {"mode": "keys", "keys": [cut_keys(
            [operation(0, pc="0x10000024")], [["Reset_Handler"]], 0x1000, ())[0]]}
        label = "state_search.first_cuts.mode"
    elif setting == "call_context":
        search.update(shard_partition="call_context", shard_count=2)
        label = "state_search.shard_partition"
    else:
        raw["known_findings"] = {"record_lost": {
            "finding_codes": ["acknowledged_record_lost_or_stale"],
            "cut_chain": {"positions": {0: {"function": "Reset_Handler"}}},
        }}
        label = "known_findings.cut_chain"
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(raw))
    with pytest.raises(ProfileError) as refused:
        load_profile(path)
    assert str(elf) in str(refused.value)
    assert label in str(refused.value)
    assert str(refused.value).endswith("; build required artifacts first: scripts/build_example.sh")


def test_check_only_refuses_hunt_function_data_before_runner_discovery():
    done = subprocess.run([
        sys.executable, str(ROOT / "scripts/audit_bootloader.py"), "--check-only",
        "--profile", str(ROOT / "profiles/zephyr_settings_fcb_spi_nor_head_write_site_hunt.yaml"),
    ], capture_output=True, text=True, timeout=120)
    assert done.returncode == 2
    assert "DWARF function information" in done.stderr
    assert "state_search.shard_partition" in done.stderr
    assert "zephyr_settings_fcb_spi_nor_head.elf" in done.stderr
    assert "build required artifacts first: ZEPHYR_FCB_BUILD_SCOPE=head-only ZEPHYR_FCB_RETAIN_DWARF=1" in done.stderr
    assert "targets/zephyr_fcb_settings/build_public_targets.sh" in done.stderr


def test_check_only_refuses_corpus_elf_without_dwarf(tmp_path):
    done = subprocess.run([
        sys.executable, str(ROOT / "scripts/audit_bootloader.py"), "--check-only",
        "--profile", str(ROOT / "profiles/zephyr_settings_fcb_internal_state_search.yaml"),
        "--corpus", str(tmp_path / "corpus.yaml"),
    ], capture_output=True, text=True, timeout=120)
    assert done.returncode == 2
    assert "--corpus requires function data" in done.stderr
    assert "DWARF function information" in done.stderr
    assert "zephyr_settings_fcb_internal.elf" in done.stderr


def test_runtime_function_lookup_modules_support_ironpython_syntax():
    import ast

    for name in ("call_unwind", "recovery_symbols"):
        tree = ast.parse((ROOT / "scripts" / (name + ".py")).read_text())
        for node in ast.walk(tree):
            assert not isinstance(node, (ast.AnnAssign, ast.JoinedStr, ast.NamedExpr))
            if isinstance(node, ast.FunctionDef):
                assert node.returns is None
                assert not node.args.kwonlyargs
                assert all(arg.annotation is None for arg in node.args.args)
            if isinstance(node, ast.Raise):
                assert node.cause is None


def test_live_fixture_profile_inherits_strict_corpus_policy():
    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    corpus = profile.fault_sweep.phase2_fault.state_search.corpus

    assert corpus.enabled is True
    assert corpus.error_on_regression is True
    assert corpus.error_on_different_failure is True
    assert profile.fault_sweep.phase2_fault.state_search.first_cut_ranges == [(4, 4)]


SUCCESS_SIGNATURE = {"outcome": "success", "issue_reasons": [], "fault_class": "recoverable"}


def passing_entry(keys, purposes, state):
    entry = corpus_entry(keys, outcome="pass", ever_passed=True, purposes=purposes)
    entry["signature"] = dict(SUCCESS_SIGNATURE)
    entry["state_identity"] = state
    entry["last_classification"] = "still_passes"
    return entry


def size_limit_fixture(protected_purposes=(("seed",), ("boundary",)), candidates=8):
    """Base entries chosen to sort after every candidate a search discovers."""
    pool = [
        key_chain(function="fn_{}".format(index), indices=(index * 2,))
        for index in range(candidates + len(protected_purposes))
    ]
    pool.sort(key=entry_id)
    discovered = pool[:candidates]
    kept = pool[candidates:]
    base_entries = [
        passing_entry(keys, list(purposes), "{:064x}".format(1000 + position))
        for position, (keys, purposes) in enumerate(zip(kept, protected_purposes))
    ]
    rows = [
        row(keys, outcome="success", state="{:064x}".format(position + 1))
        for position, keys in enumerate(discovered)
    ]
    base = {"schema_version": 1, "entries": base_entries, "retired": []}
    return base, rows


def test_size_limit_keeps_seed_and_boundary_entries_over_new_candidates():
    base, rows = size_limit_fixture()
    protected = {entry["id"] for entry in base["entries"]}
    candidates = discovery_candidates(rows)
    assert len(candidates) == 8
    # Every candidate sorts ahead of both protected entries in replay order.
    assert max(item["id"] for item in candidates) < min(protected)

    updated, summary = update_corpus(base, rows, [], max_entries=4)

    kept = {entry["id"] for entry in updated["entries"]}
    assert protected <= kept
    assert len(updated["entries"]) == 4
    assert not protected & {entry["id"] for entry in updated["retired"]}
    assert not protected & {item["entry_id"] for item in summary["retired"]}
    by_id = {entry["id"]: entry for entry in updated["entries"]}
    assert "seed" in by_id[base["entries"][0]["id"]]["purposes"]
    assert "boundary" in by_id[base["entries"][1]["id"]]["purposes"]
    assert all("_size_protected" not in entry for entry in updated["entries"] + updated["retired"])


def test_new_candidates_fill_only_slots_left_after_protected_entries():
    base, rows = size_limit_fixture()
    candidates = replay_order(discovery_candidates(rows))

    updated, _ = update_corpus(base, rows, [], max_entries=5)

    kept = [entry["id"] for entry in updated["entries"]]
    new_kept = [entry_id for entry_id in kept if entry_id not in {
        entry["id"] for entry in base["entries"]
    }]
    assert len(kept) == 5
    assert new_kept == [item["id"] for item in candidates[:3]]
    assert {entry["id"] for entry in updated["retired"]} == {
        item["id"] for item in candidates[3:]
    }


def test_new_failure_displaces_a_passing_boundary_when_corpus_is_full():
    boundaries = [
        passing_entry(
            key_chain(function="boundary_{}".format(index), indices=(index,)),
            ["boundary"],
            "{:064x}".format(index + 1),
        )
        for index in range(8)
    ]
    base = dict(empty_corpus(), entries=boundaries)
    failure_keys = key_chain(function="new_failure", indices=(20,))
    failure_row = row(failure_keys, outcome="wrong_image", state="f" * 64)

    updated, summary = update_corpus(
        base, [failure_row], [], max_entries=8
    )

    assert len(updated["entries"]) == 8
    failure_id = entry_id(failure_keys)
    assert failure_id in {entry["id"] for entry in updated["entries"]}
    displaced = [
        entry
        for entry in updated["retired"]
        if entry.get("retired_reason") == "displaced_by_failure"
    ]
    assert len(displaced) == 1
    assert displaced[0]["displaced_by"] == failure_id
    assert displaced[0]["last_outcome"] == "pass"
    assert summary["displaced_by_failure"] == [{
        "entry_id": displaced[0]["id"],
        "failure_entry_id": failure_id,
    }]
    assert corpus_history_refusals(base, updated, []) == []


def test_new_failure_can_displace_boundary_replayed_in_same_run():
    boundary = passing_entry(
        key_chain(function="boundary", indices=(0,)),
        ["boundary"],
        "1" * 64,
    )
    base = dict(empty_corpus(), entries=[boundary])
    replay = row(boundary["keys"], outcome="success", entry=boundary["id"])
    record = {
        "entry_id": boundary["id"],
        "status": "replayed",
        "resolved_keys": boundary["keys"],
        "resolutions": [
            {"status": "exact", "observed_key": boundary["keys"][0]}
        ],
    }
    failure = row(
        key_chain(function="new_failure", indices=(2,)),
        outcome="wrong_image",
        state="f" * 64,
    )

    updated, _ = update_corpus(
        base, [replay, failure], [record], max_entries=1
    )

    assert corpus_history_refusals(base, updated, [record]) == []
    assert updated["retired"][0]["id"] == boundary["id"]
    assert updated["retired"][0]["pass_streak"] == 2


def test_protected_overflow_reports_boundary_seed_and_failure_counts():
    base, rows = size_limit_fixture(
        protected_purposes=(["seed"], ["boundary"], ["failure"]),
        candidates=1,
    )
    base["entries"][2] = corpus_entry(
        base["entries"][2]["keys"], purposes=["failure"]
    )

    with pytest.raises(CorpusSizeLimitError) as refused:
        update_corpus(base, rows, [], max_entries=2)

    breakdown = refused.value.report["refused"][0]["protected_breakdown"]
    assert breakdown["seeds"] == 1
    assert breakdown["boundaries"] == 2
    assert breakdown["failure_owners"] >= 1
    assert "protected breakdown" in str(refused.value)


def test_shard_deltas_keep_protected_entries_like_unsharded_update():
    base, rows = size_limit_fixture()
    whole, whole_summary = update_corpus(base, rows, [], max_entries=4)
    merged, merged_summary = merge_deltas([
        make_delta(base, rows[::2], []),
        make_delta(base, rows[1::2], []),
    ], max_entries=4)
    assert merged == whole
    assert merged_summary["retired"] == whole_summary["retired"]
    assert {entry["id"] for entry in base["entries"]} <= {
        entry["id"] for entry in merged["entries"]
    }


def test_size_protection_follows_rekeyed_and_deduplicated_entries():
    base, rows = size_limit_fixture()
    candidates = discovery_candidates(rows)
    seed, boundary = base["entries"]
    boundary["state_identity"] = candidates[-1]["state_identity"]
    old_seed_id = seed["id"]
    resolved_keys = key_chain(function="moved", indices=(20,))
    replay = row(resolved_keys, outcome="success", entry=old_seed_id)
    replay["corpus_replay_step"] = True
    replay["corpus_replay"]["final"] = True
    record = {
        "entry_id": old_seed_id,
        "status": "replayed",
        "resolved_keys": resolved_keys,
        "resolutions": [{"status": "exact"} for _key in resolved_keys],
    }

    updated, _ = merge_deltas([make_delta(base, [*rows, replay], [record])], max_entries=3)

    by_id = {entry["id"]: entry for entry in updated["entries"]}
    assert set(by_id) == {candidates[0]["id"], candidates[-1]["id"], entry_id(resolved_keys)}
    assert "seed" in by_id[entry_id(resolved_keys)]["purposes"]
    assert "boundary" in by_id[candidates[-1]["id"]]["purposes"]


def test_merge_refuses_when_protected_entries_exceed_limit():
    base, rows = size_limit_fixture(
        protected_purposes=(["seed"], ["boundary"], ["boundary", "new_coverage"])
    )
    delta = make_delta(base, rows, [])

    with pytest.raises(CorpusSizeLimitError) as refused:
        merge_deltas([delta], max_entries=2)
    message = str(refused.value)
    assert "merge refused" in message
    # The lowest-ID candidate owns the passing signature and is protected too.
    assert "4 protected entries exceed max_entries 2" in message
    assert refused.value.summary["new"] == len(discovery_candidates(rows))
    assert base["retired"] == []


def test_merge_summary_lists_each_retired_entry_and_reason():
    base, rows = size_limit_fixture()
    missing = corpus_entry(key_chain(function="gone", indices=(40,)))
    missing["not_found_runs"] = 1
    base["entries"].append(missing)
    prior = corpus_entry(key_chain(function="previously_gone", indices=(42,)))
    prior["retired_reason"] = "not_found_for_2_runs"
    base["retired"].append(prior)
    records = [{"entry_id": missing["id"], "status": "not_found",
                "resolutions": [{"status": "not_found"}]}]
    candidates = {item["id"]: item for item in discovery_candidates(rows)}

    updated, summary = merge_deltas(
        [make_delta(base, rows, records)], retain_not_found_runs=1, max_entries=4,
    )

    retired = {item["entry_id"]: item for item in summary["retired"]}
    assert retired[missing["id"]]["reason"] == "not_found_for_2_runs"
    size_limited = {
        entry_id for entry_id, item in retired.items() if item["reason"] == "corpus_size_limit"
    }
    assert size_limited == set(candidates) - {entry["id"] for entry in updated["entries"]}
    assert len(size_limited) == 6
    for entry_id in size_limited:
        assert retired[entry_id]["purposes"] == candidates[entry_id]["purposes"]
    assert [item["entry_id"] for item in summary["retired"]] == sorted(retired)
    assert set(retired) | {prior["id"]} == {entry["id"] for entry in updated["retired"]}
    assert prior["id"] not in retired


@pytest.mark.parametrize("retirement", ["size_limit", "not_found", "both"])
def test_update_replaces_prior_retirement(retirement):
    base, rows = size_limit_fixture(candidates=2)
    rediscovered = discovery_candidates(rows)[-1]
    chain_id = rediscovered["id"]
    if retirement in ("not_found", "both"):
        active = dict(rediscovered, purposes=["failure"], not_found_runs=1)
        base["retired"] = [dict(active, retired_reason="not_found_for_1_runs")]
        # Older corpora could keep an active and retired record for the same ID.
        base["entries"].append(active)
        records = [{"entry_id": chain_id, "status": "not_found"}]
    else:
        active = dict(rediscovered, not_found_runs=1)
        base["retired"] = [dict(active, retired_reason="not_found_for_1_runs")]
        records = []

    updated, summary = update_corpus(
        base, [] if retirement == "not_found" else rows, records,
        retain_not_found_runs=1, max_entries=3,
    )

    if retirement == "not_found":
        expected = dict(active, not_found_runs=2, last_resolution=[],
                        retired_reason="not_found_for_2_runs")
    elif retirement == "both":
        expected = dict(
            rediscovered,
            purposes=["boundary", "failure"],
            retired_reason="corpus_size_limit",
        )
    else:
        expected = dict(rediscovered, retired_reason="corpus_size_limit")
    assert yaml.safe_load(corpus_text(updated))["retired"] == [expected]
    assert summary["retired"] == [{
        "entry_id": chain_id, "reason": expected["retired_reason"],
        "purposes": expected["purposes"],
    }]


def test_corpus_merge_command_retires_rediscovered_chains_once(tmp_path, capsys):
    from tardigrade import cli

    base, rows = size_limit_fixture(candidates=3)
    base, first_summary = update_corpus(base, rows, [], max_entries=3)
    deltas = [tmp_path / "one.delta.yaml", tmp_path / "two.delta.yaml"]
    for shard_index, (path, shard_rows) in enumerate(
        zip(deltas, (rows[::2], rows[1::2]))
    ):
        write_delta_atomic(path, make_delta(
            base,
            shard_rows,
            [],
            provenance=_shard_delta_provenance(
                shard_index, shard_count=2
            ),
        ))
    output = tmp_path / "chains.yaml"
    summary_path = tmp_path / "summary.json"

    assert cli.main([
        "corpus", "merge", *(str(path) for path in deltas), "--max-entries", "3",
        "--output", str(output), "--summary", str(summary_path),
    ]) == 0

    assert load_corpus(output) == base
    retired = first_summary["retired"]
    assert len(retired) == 2
    written_summary = json.loads(summary_path.read_text())
    assert written_summary["retired"] == retired
    assert capsys.readouterr().out.splitlines() == [
        *(
            "retired {} (boundary): corpus_size_limit".format(item["entry_id"])
            for item in retired
        ),
        "published {}: added {}, kept {}, retired {}".format(
            output,
            len(written_summary["added"]),
            len(written_summary["kept"]),
            len(retired),
        ),
    ]


def test_corpus_publish_command_prints_retirement_details(tmp_path, capsys):
    from tardigrade import cli

    entry = corpus_entry(key_chain(function="missing", indices=(5,)))
    base = dict(empty_corpus(), entries=[entry])
    working = tmp_path / "working.yaml"
    delta = tmp_path / "one.delta.yaml"
    output = working
    summary_path = tmp_path / "publish.json"
    write_corpus_atomic(working, base)
    write_delta_atomic(delta, make_delta(
        base,
        [],
        [{"entry_id": entry["id"], "status": "not_found"}],
        provenance=_shard_delta_provenance(0, shard_count=2),
    ))

    assert cli.main([
        "corpus", "merge", str(delta), "--working", str(working),
        "--retain-not-found-runs", "0", "--output", str(output),
        "--summary", str(summary_path),
    ]) == 0

    assert capsys.readouterr().out.splitlines() == [
        "retired {} (failure): not_found_for_1_runs".format(entry["id"]),
        "published {}: added 0, kept 0, retired 1".format(output),
    ]
    published_summary = json.loads(summary_path.read_text())
    assert published_summary["retired"] == [{
        "entry_id": entry["id"],
        "reason": "not_found_for_1_runs",
        "purposes": ["failure"],
    }]
    assert published_summary["retired_ids"] == [entry["id"]]
    assert load_corpus(output)["entries"] == []


def test_corpus_publish_command_accepts_repeatable_seed_chains(tmp_path):
    from tardigrade import cli

    seeds = ["w[4] -> e[1]", "e[2]"]
    seeded = dict(empty_corpus(), entries=[seed_entry(value) for value in seeds])
    delta = tmp_path / "one.delta.yaml"
    output = tmp_path / "published.yaml"
    working = tmp_path / "working.yaml"
    write_corpus_atomic(working, empty_corpus())
    write_delta_atomic(delta, make_delta(seeded, [], [
        {"entry_id": entry["id"], "status": "not_found"}
        for entry in seeded["entries"]
    ], provenance=_shard_delta_provenance(0, shard_count=2)))

    assert cli.main([
        "corpus", "merge", str(delta), "--working", str(working),
        "--seed-chain", seeds[0], "--seed-chain", seeds[1],
        "--output", str(output),
    ]) == 0

    assert {entry["id"] for entry in load_corpus(output)["entries"]} == {
        entry["id"] for entry in seeded["entries"]
    }


def test_corpus_merge_command_refuses_legacy_delta_atomically(tmp_path):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    delta = tmp_path / "legacy.delta.yaml"
    summary = tmp_path / "refusal.json"
    base = dict(empty_corpus(), entries=[corpus_entry(
        key_chain(function="preserved"), purposes=["boundary"]
    )])
    write_corpus_atomic(working, base)
    write_delta_atomic(delta, make_delta(base, [], []))
    original = working.read_bytes()

    assert cli.main([
        "corpus", "merge", str(delta),
        "--working", str(working), "--output", str(working),
        "--summary", str(summary),
    ]) == 1

    refusal = json.loads(summary.read_text())
    assert refusal["status"] == "refused"
    assert {item["rule"] for item in refusal["refused"]} == {
        "delta_provenance_missing"
    }
    assert working.read_bytes() == original


def test_corpus_merge_command_refuses_delta_modified_after_audit(tmp_path):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    delta_path = tmp_path / "modified.delta.yaml"
    summary = tmp_path / "refusal.json"
    base = empty_corpus()
    write_corpus_atomic(working, base)
    delta = make_delta(
        base,
        [],
        [],
        provenance=_shard_delta_provenance(0, shard_count=2),
    )
    delta["rows"].append(row(key_chain(function="post_audit_mutation")))
    write_delta_atomic(delta_path, delta)
    original = working.read_bytes()

    assert cli.main([
        "corpus", "merge", str(delta_path),
        "--working", str(working), "--output", str(working),
        "--summary", str(summary),
    ]) == 1

    refusal = json.loads(summary.read_text())
    assert refusal["status"] == "refused"
    assert any(
        item["rule"] in {
            "delta_digest_mismatch",
            "delta_integrity",
            "delta_payload_mismatch",
        }
        for item in refusal["refused"]
    )
    assert working.read_bytes() == original


def _corpus_merge_profile(
    path, corpus_path, *, replay_shard=1, seed_chains=(), max_entries=7,
    retain_not_found_runs=5,
):
    path.write_text(
        yaml.safe_dump({
            "base_profile": str(
                ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml"
            ),
            "fault_sweep": {
                "phase2_fault": {
                    "state_search": {
                        "shard_count": 3,
                        "shard_index": 0,
                        "corpus": {
                            "path": str(corpus_path),
                            "replay_shard": replay_shard,
                            "seed_chains": list(seed_chains),
                            "max_entries": max_entries,
                            "retain_not_found_runs": retain_not_found_runs,
                        },
                    }
                }
            },
        }),
        encoding="utf-8",
    )
    return path


def _shard_delta_provenance(
    shard_index,
    *,
    firmware_sha256="a" * 64,
    campaign_sha256="9" * 64,
    audit_status="passed",
    shard_count=3,
):
    audit = {"status": audit_status}
    if audit_status == "passed":
        audit["report_sha256"] = chr(ord("c") + shard_index) * 64
    return {
        "firmware_sha256": firmware_sha256,
        "campaign_sha256": campaign_sha256,
        "producer_run_id": "{:032x}".format(shard_index + 1),
        "shard_index": shard_index,
        "shard_count": shard_count,
        "audit": audit,
    }


@pytest.mark.parametrize(
    ("provenance", "rule"),
    [
        (None, "delta_provenance_missing"),
        (
            _shard_delta_provenance(1, audit_status="incomplete"),
            "audit_incomplete",
        ),
        (_shard_delta_provenance(1, audit_status="failed"), "audit_failed"),
    ],
)
def test_corpus_merge_profile_refuses_delta_without_passing_audit(
    tmp_path, provenance, rule
):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    delta_path = tmp_path / "chains.yaml.shard-1.delta.yaml"
    summary_path = tmp_path / "refusal.json"
    base = empty_corpus()
    write_corpus_atomic(working, base)
    write_delta_atomic(
        delta_path,
        make_delta(base, [], [], provenance=provenance),
    )
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)
    original = working.read_bytes()

    assert cli.main([
        "corpus", "merge", str(delta_path),
        "--profile", str(profile), "--summary", str(summary_path),
    ]) == 1

    refusal = json.loads(summary_path.read_text())
    assert refusal["status"] == "refused"
    assert {item["rule"] for item in refusal["refused"]} == {rule}
    assert working.read_bytes() == original


def test_corpus_merge_profile_accepts_completed_same_firmware_shards(tmp_path):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    base = empty_corpus()
    write_corpus_atomic(working, base)
    discovery_keys = key_chain(function="new_failure", indices=(7,))
    deltas = [
        tmp_path / "chains.yaml.shard-0.delta.yaml",
        tmp_path / "chains.yaml.shard-1.delta.yaml",
    ]
    write_delta_atomic(
        deltas[0],
        make_delta(
            base,
            [row(discovery_keys, outcome="wrong_image")],
            [],
            provenance=_shard_delta_provenance(0),
        ),
    )
    write_delta_atomic(
        deltas[1],
        make_delta(
            base,
            [],
            [],
            provenance=_shard_delta_provenance(1),
        ),
    )
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)

    assert cli.main([
        "corpus", "merge", *(str(path) for path in deltas),
        "--profile", str(profile),
    ]) == 0

    assert entry_id(discovery_keys) in {
        entry["id"] for entry in load_corpus(working)["entries"]
    }


def test_corpus_merge_profile_refuses_different_firmware_atomically(tmp_path):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    base = empty_corpus()
    write_corpus_atomic(working, base)
    discovery_keys = key_chain(function="different_build", indices=(8,))
    deltas = [
        tmp_path / "chains.yaml.shard-0.delta.yaml",
        tmp_path / "chains.yaml.shard-1.delta.yaml",
    ]
    write_delta_atomic(
        deltas[0],
        make_delta(
            base,
            [row(discovery_keys, outcome="wrong_image")],
            [],
            provenance=_shard_delta_provenance(
                0, firmware_sha256="a" * 64
            ),
        ),
    )
    write_delta_atomic(
        deltas[1],
        make_delta(
            base,
            [],
            [],
            provenance=_shard_delta_provenance(
                1, firmware_sha256="b" * 64
            ),
        ),
    )
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)
    summary_path = tmp_path / "refusal.json"
    original = working.read_bytes()

    assert cli.main([
        "corpus", "merge", *(str(path) for path in deltas),
        "--profile", str(profile), "--summary", str(summary_path),
    ]) == 1

    refusal = json.loads(summary_path.read_text())
    assert refusal["status"] == "refused"
    assert {item["rule"] for item in refusal["refused"]} == {
        "incompatible_firmware"
    }
    assert working.read_bytes() == original
    assert entry_id(discovery_keys) not in {
        entry["id"] for entry in load_corpus(working)["entries"]
    }


def test_corpus_merge_profile_refuses_failed_replay_with_valid_exploration(
    tmp_path,
):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    base = empty_corpus()
    write_corpus_atomic(working, base)
    discovery_keys = key_chain(function="blocked_discovery", indices=(11,))
    exploration = tmp_path / "chains.yaml.shard-0.delta.yaml"
    replay = tmp_path / "chains.yaml.shard-1.delta.yaml"
    write_delta_atomic(
        exploration,
        make_delta(
            base,
            [row(discovery_keys, outcome="wrong_image")],
            [],
            provenance=_shard_delta_provenance(0),
        ),
    )
    write_delta_atomic(
        replay,
        make_delta(
            base,
            [],
            [],
            provenance=_shard_delta_provenance(1, audit_status="failed"),
        ),
    )
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)
    summary_path = tmp_path / "refusal.json"
    original = working.read_bytes()

    assert cli.main([
        "corpus", "merge", str(exploration), str(replay),
        "--profile", str(profile), "--summary", str(summary_path),
    ]) == 1

    refusal = json.loads(summary_path.read_text())
    assert {item["rule"] for item in refusal["refused"]} == {"audit_failed"}
    assert working.read_bytes() == original


def test_corpus_merge_profile_refuses_different_campaigns(tmp_path):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    base = empty_corpus()
    write_corpus_atomic(working, base)
    paths = [
        tmp_path / "chains.yaml.shard-0.delta.yaml",
        tmp_path / "chains.yaml.shard-1.delta.yaml",
    ]
    for shard_index, (path, campaign) in enumerate(
        zip(paths, ("8" * 64, "9" * 64))
    ):
        write_delta_atomic(path, make_delta(
            base,
            [],
            [],
            provenance=_shard_delta_provenance(
                shard_index, campaign_sha256=campaign
            ),
        ))
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)
    summary_path = tmp_path / "refusal.json"
    original = working.read_bytes()

    assert cli.main([
        "corpus", "merge", *(str(path) for path in paths),
        "--profile", str(profile), "--summary", str(summary_path),
    ]) == 1

    refusal = json.loads(summary_path.read_text())
    assert {item["rule"] for item in refusal["refused"]} == {
        "incompatible_campaign"
    }
    assert working.read_bytes() == original


def test_corpus_merge_profile_refuses_duplicate_embedded_shard(tmp_path):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    base = empty_corpus()
    write_corpus_atomic(working, base)
    claimed_shards = (0, 0, 1)
    paths = [
        tmp_path / "chains.yaml.shard-0.delta.yaml",
        tmp_path / "chains.yaml.shard-2.delta.yaml",
        tmp_path / "chains.yaml.shard-1.delta.yaml",
    ]
    for path, shard_index in zip(paths, claimed_shards):
        write_delta_atomic(path, make_delta(
            base,
            [],
            [],
            provenance=_shard_delta_provenance(shard_index),
        ))
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)
    summary_path = tmp_path / "refusal.json"
    original = working.read_bytes()

    assert cli.main([
        "corpus", "merge", *(str(path) for path in paths),
        "--profile", str(profile), "--summary", str(summary_path),
    ]) == 1

    refusal = json.loads(summary_path.read_text())
    duplicate = next(
        item for item in refusal["refused"]
        if item["rule"] == "duplicate_shard_identity"
    )
    assert duplicate["shard"] == 0
    assert working.read_bytes() == original


def test_corpus_merge_profile_replay_all_requires_every_embedded_shard(tmp_path):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    base = empty_corpus()
    write_corpus_atomic(working, base)
    paths = [
        tmp_path / "chains.yaml.shard-0.delta.yaml",
        tmp_path / "chains.yaml.shard-2.delta.yaml",
    ]
    for path, shard_index in zip(paths, (0, 2)):
        write_delta_atomic(path, make_delta(
            base,
            [],
            [],
            provenance=_shard_delta_provenance(shard_index),
        ))
    profile = _corpus_merge_profile(
        tmp_path / "campaign.yaml", working, replay_shard="all"
    )
    summary_path = tmp_path / "refusal.json"
    original = working.read_bytes()

    assert cli.main([
        "corpus", "merge", *(str(path) for path in paths),
        "--profile", str(profile), "--summary", str(summary_path),
    ]) == 1

    refusal = json.loads(summary_path.read_text())
    missing = next(
        item for item in refusal["refused"]
        if item["rule"] == "missing_replay_shard"
    )
    assert missing.get("missing_shards", [missing.get("shard")]) == [1]
    assert working.read_bytes() == original


def test_corpus_merge_profile_matches_explicit_publication_options(tmp_path):
    from tardigrade import cli

    seed_text = "w[4]"
    seeded = dict(empty_corpus(), entries=[seed_entry(seed_text)])
    record = {"entry_id": seeded["entries"][0]["id"], "status": "not_found"}
    deltas = [
        tmp_path / "chains.yaml.shard-0.delta.yaml",
        tmp_path / "chains.yaml.shard-1.delta.yaml",
    ]
    write_delta_atomic(deltas[0], make_delta(
        seeded, [], [], provenance=_shard_delta_provenance(0)
    ))
    write_delta_atomic(deltas[1], make_delta(
        seeded, [], [record], provenance=_shard_delta_provenance(1)
    ))

    profile_working = tmp_path / "profile-working.yaml"
    explicit_working = tmp_path / "explicit-working.yaml"
    explicit_output = tmp_path / "explicit-output.yaml"
    write_corpus_atomic(profile_working, empty_corpus())
    write_corpus_atomic(explicit_working, empty_corpus())
    profile = _corpus_merge_profile(
        tmp_path / "campaign.yaml",
        profile_working,
        seed_chains=[seed_text],
    )

    assert cli.main([
        "corpus", "merge", *(str(path) for path in deltas),
        "--profile", str(profile),
    ]) == 0
    assert cli.main([
        "corpus", "merge", *(str(path) for path in deltas),
        "--working", str(explicit_working),
        "--seed-chain", seed_text,
        "--retain-not-found-runs", "5",
        "--max-entries", "7",
        "--output", str(explicit_output),
    ]) == 0

    assert load_corpus(profile_working) == load_corpus(explicit_output)


def test_corpus_merge_profile_forwards_all_replay_policy_guards(tmp_path):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)

    settings = cli._corpus_profile_settings(profile)
    corpus = load_profile(profile).fault_sweep.phase2_fault.state_search.corpus

    assert settings["policy"] == {
        "error_on_regression": corpus.error_on_regression,
        "error_on_different_failure": corpus.error_on_different_failure,
        "error_on_not_found": corpus.error_on_not_found,
        "error_on_deferred": corpus.error_on_deferred,
        "error_on_approximate": corpus.error_on_approximate,
        "accept_group_size_change": corpus.accept_group_size_change,
    }
    assert settings["policy"]["error_on_regression"] is True
    assert settings["policy"]["error_on_different_failure"] is True


@pytest.mark.parametrize(
    ("prior_outcome", "ever_passed", "replay_outcome", "rule"),
    [
        ("pass", True, "wrong_image", "error_on_regression"),
        ("fail", False, "hard_fault", "error_on_different_failure"),
    ],
)
def test_corpus_merge_profile_refuses_history_loss_before_joint_publication(
    tmp_path, prior_outcome, ever_passed, replay_outcome, rule
):
    from tardigrade import cli

    keys = key_chain(function="committed", indices=(3,))
    committed = corpus_entry(
        keys,
        outcome=prior_outcome,
        ever_passed=ever_passed,
        purposes=["boundary"],
    )
    if prior_outcome == "pass":
        committed["signature"] = {
            "outcome": "success", "issue_reasons": [], "fault_class": "recoverable"
        }
    base = dict(empty_corpus(), entries=[committed])
    working = tmp_path / "working.yaml"
    write_corpus_atomic(working, base)
    original = working.read_bytes()

    replay_row = row(
        keys, outcome=replay_outcome, entry=committed["id"]
    )
    replay_row["corpus_replay_step"] = True
    replay_row["corpus_replay"].update(
        final=True,
        resolutions=[{"status": "exact", "observed_key": keys[0]}],
    )
    replay_record = {
        "entry_id": committed["id"],
        "status": "replayed",
        "resolved_keys": keys,
        "resolutions": [{"status": "exact", "observed_key": keys[0]}],
    }
    replay_delta = tmp_path / "chains.yaml.shard-1.delta.yaml"
    write_delta_atomic(
        replay_delta,
        make_delta(
            base,
            [replay_row],
            [replay_record],
            provenance=_shard_delta_provenance(1),
        ),
    )
    new_keys = key_chain(function="new_finding", indices=(9,))
    exploration_delta = tmp_path / "chains.yaml.shard-0.delta.yaml"
    write_delta_atomic(
        exploration_delta,
        make_delta(
            base,
            [row(new_keys, outcome="wrong_image")],
            [],
            provenance=_shard_delta_provenance(0),
        ),
    )
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)
    summary = tmp_path / "publication.json"

    assert cli.main([
        "corpus", "merge", str(exploration_delta), str(replay_delta),
        "--profile", str(profile), "--summary", str(summary),
    ]) == 1

    publication = json.loads(summary.read_text())
    assert publication["status"] == "refused"
    assert {item["rule"] for item in publication["refused"]} == {rule}
    assert working.read_bytes() == original
    assert entry_id(new_keys) not in {
        entry["id"] for entry in load_corpus(working)["entries"]
    }


def test_corpus_merge_profile_can_stage_output_without_touching_working(tmp_path):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    staged = tmp_path / "staged" / "chains.yaml"
    summary = tmp_path / "staged" / "publish.json"
    delta = tmp_path / "chains.yaml.shard-1.delta.yaml"
    base = dict(empty_corpus(), entries=[corpus_entry(
        key_chain(function="old"), outcome="pass", ever_passed=True,
    )])
    write_corpus_atomic(working, base)
    replay = row(
        base["entries"][0]["keys"],
        entry=base["entries"][0]["id"],
        outcome="success",
    )
    resolutions = [{
        "status": "exact", "observed_key": base["entries"][0]["keys"][0],
    }]
    replay["corpus_replay"]["resolutions"] = resolutions
    write_delta_atomic(delta, make_delta(
        base,
        [replay],
        [{
            "entry_id": base["entries"][0]["id"],
            "status": "replayed",
            "resolved_keys": base["entries"][0]["keys"],
            "resolutions": resolutions,
        }],
        provenance=_shard_delta_provenance(1),
    ))
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)
    original = working.read_bytes()

    assert cli.main([
        "corpus", "merge", str(delta), "--profile", str(profile),
        "--output", str(staged), "--summary", str(summary),
    ]) == 0

    in_place = tmp_path / "in-place.yaml"
    write_corpus_atomic(in_place, base)
    in_place_profile = _corpus_merge_profile(
        tmp_path / "campaign-in-place.yaml", in_place
    )
    assert cli.main([
        "corpus", "merge", str(delta), "--profile", str(in_place_profile),
    ]) == 0

    assert working.read_bytes() == original
    assert load_corpus(staged) == load_corpus(in_place)
    assert json.loads(summary.read_text())["status"] == "published"


def test_corpus_merge_failed_corpus_replace_writes_refused_summary(
    tmp_path, capsys
):
    from tardigrade import cli

    # A file of this name can exist, but the corpus writer stages a longer
    # temporary name beside it that exceeds the file name limit, so replacing
    # the working corpus fails with OSError.
    working = tmp_path / ("c" * 240 + ".yaml")
    summary = tmp_path / "summary.json"
    delta = tmp_path / "chains.yaml.shard-1.delta.yaml"
    working.write_text(corpus_text(empty_corpus()), encoding="utf-8")
    discovered = row(key_chain(function="new_chain", indices=(7,)))
    write_delta_atomic(delta, make_delta(
        empty_corpus(), [discovered], [], provenance=_shard_delta_provenance(1)
    ))
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)
    original = working.read_bytes()

    assert cli.main([
        "corpus", "merge", str(delta), "--profile", str(profile),
        "--summary", str(summary),
    ]) == 1

    assert working.read_bytes() == original
    report = json.loads(summary.read_text())
    assert report["status"] == "refused"
    assert [item["rule"] for item in report["refused"]] == ["write_failed"]
    assert report["added"] == []
    assert capsys.readouterr().err.startswith("refused write_failed: ")


def test_corpus_merge_summary_write_failure_exits_2(tmp_path):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    delta = tmp_path / "chains.yaml.shard-1.delta.yaml"
    summary_dir = tmp_path / "summary-directory"
    summary_dir.mkdir()
    write_corpus_atomic(working, empty_corpus())
    write_delta_atomic(delta, make_delta(
        empty_corpus(), [], [], provenance=_shard_delta_provenance(1)
    ))
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)

    with pytest.raises(SystemExit, match="2"):
        cli.main([
            "corpus", "merge", str(delta), "--profile", str(profile),
            "--summary", str(summary_dir),
        ])
    assert list(summary_dir.iterdir()) == []


def test_corpus_merge_profile_places_new_relative_corpus_in_campaign_checkout(
    tmp_path, monkeypatch
):
    from tardigrade import cli

    checkout = tmp_path / "campaign"
    profiles = checkout / "profiles"
    profiles.mkdir(parents=True)
    profile = _corpus_merge_profile(
        profiles / "campaign.yaml",
        Path("results/new-chains.yaml"),
    )
    delta = tmp_path / "new-chains.yaml.shard-1.delta.yaml"
    write_delta_atomic(delta, make_delta(
        empty_corpus(), [], [], provenance=_shard_delta_provenance(1)
    ))
    monkeypatch.chdir(tmp_path)

    assert not (checkout / "results/new-chains.yaml").exists()
    assert cli.main([
        "corpus", "merge", str(delta), "--profile", str(profile)
    ]) == 0

    assert load_corpus(checkout / "results/new-chains.yaml") == empty_corpus()
    assert not (cli.RUNTIME / "results/new-chains.yaml").exists()


def test_corpus_merge_profile_refuses_disagreeing_explicit_limit(tmp_path, capsys):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    delta = tmp_path / "chains.yaml.shard-1.delta.yaml"
    write_corpus_atomic(working, empty_corpus())
    write_delta_atomic(delta, make_delta(empty_corpus(), [], []))
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)

    with pytest.raises(SystemExit, match="2"):
        cli.main([
            "corpus", "merge", str(delta), "--profile", str(profile),
            "--max-entries", "8",
        ])
    assert "--max-entries 8 disagrees with profile value 7" in capsys.readouterr().err


def test_corpus_merge_profile_refuses_missing_replay_shard(tmp_path, capsys):
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    summary = tmp_path / "refusal.json"
    write_corpus_atomic(working, empty_corpus())
    deltas = [
        tmp_path / "chains.yaml.shard-0.delta.yaml",
        tmp_path / "chains.yaml.shard-2.delta.yaml",
    ]
    for shard_index, delta in zip((0, 2), deltas):
        write_delta_atomic(delta, make_delta(
            empty_corpus(), [], [],
            provenance=_shard_delta_provenance(shard_index),
        ))
    profile = _corpus_merge_profile(tmp_path / "campaign.yaml", working)
    original = working.read_bytes()

    assert cli.main([
        "corpus", "merge", *(str(path) for path in deltas),
        "--profile", str(profile), "--summary", str(summary),
    ]) == 1

    error = capsys.readouterr().err
    assert "missing_replay_shard" in error
    refusal = json.loads(summary.read_text())["refused"][0]
    assert refusal["rule"] == "missing_replay_shard"
    assert refusal.get("missing_shards", [refusal.get("shard")]) == [1]
    assert working.read_bytes() == original


def test_corpus_publish_refusal_prints_rule_entry_and_reason(tmp_path, capsys):
    from tardigrade import cli

    boundary = corpus_entry(
        key_chain(function="boundary", indices=(3,)), purposes=["boundary"]
    )
    moved_keys = key_chain(function="moved_boundary", indices=(3,))
    base = dict(empty_corpus(), entries=[boundary])
    replay_row = row(moved_keys, entry=boundary["id"], outcome="success")
    record = {
        "entry_id": boundary["id"],
        "status": "replayed",
        "resolved_keys": moved_keys,
        "resolutions": [{"status": "exact", "observed_key": moved_keys[0]}],
    }
    working = tmp_path / "working.yaml"
    delta = tmp_path / "one.delta.yaml"
    output = tmp_path / "output.yaml"
    write_corpus_atomic(working, base)
    write_delta_atomic(delta, make_delta(
        base,
        [replay_row],
        [record],
        provenance=_shard_delta_provenance(0, shard_count=2),
    ))

    assert cli.main([
        "corpus", "merge", str(delta), "--working", str(working),
        "--retain-not-found-runs", "3", "--output", str(output),
    ]) == 1

    error = capsys.readouterr().err
    assert "protected_purpose_history" in error
    assert boundary["id"] in error
    assert "merge would retire or remove a protected corpus chain" in error


def test_corpus_merge_command_reports_retired_entries_and_refusal(tmp_path, capsys):
    from tardigrade import cli

    base, rows = size_limit_fixture()
    delta = tmp_path / "one.delta.yaml"
    write_delta_atomic(delta, make_delta(
        base,
        rows,
        [],
        provenance=_shard_delta_provenance(0, shard_count=2),
    ))
    output = tmp_path / "chains.yaml"
    summary_path = tmp_path / "summary.json"
    command = ["corpus", "merge", str(delta), "--output", str(output)]

    assert cli.main([*command, "--max-entries", "4"]) == 0
    printed = capsys.readouterr().out.splitlines()
    assert len(printed) == 7
    assert cli.main([*command, "--max-entries", "4", "--summary", str(summary_path)]) == 0
    assert capsys.readouterr().out.splitlines() == printed
    summary = json.loads(summary_path.read_text())
    assert len(summary["retired"]) == 6
    assert printed == [
        *(
            "retired {} ({}): corpus_size_limit".format(item["entry_id"], ", ".join(item["purposes"]))
            for item in summary["retired"]
        ),
        "published {}: added {}, kept {}, retired {}".format(
            output,
            len(summary["added"]),
            len(summary["kept"]),
            len(summary["retired"]),
        ),
    ]
    written = yaml.safe_load(output.read_text())
    assert {entry["id"] for entry in base["entries"]} <= {
        entry["id"] for entry in written["entries"]
    }

    refused_output = tmp_path / "refused.yaml"
    refused_summary = tmp_path / "refused.json"
    assert cli.main([
        "corpus", "merge", str(delta), "--output", str(refused_output),
        "--max-entries", "1", "--summary", str(refused_summary),
    ]) == 1
    assert "3 protected entries exceed max_entries 1" in capsys.readouterr().err
    assert not refused_output.exists()
    refusal = json.loads(refused_summary.read_text())
    assert refusal["status"] == "refused"
    assert refusal["refused"] == [{
        "rule": "protected_entries_exceed_max_entries",
        "protected_count": 3,
        "max_entries": 1,
        "protected_breakdown": {
            "boundaries": 2,
            "failure_owners": 0,
            "history": 0,
            "seeds": 1,
        },
        "reason": (
            "merge refused: 3 protected entries exceed max_entries 1; "
            "raise max_entries to at least 3; protected breakdown: "
            "boundaries 2, seeds 1, failure owners 0, history 0"
        ),
    }]

    with pytest.raises(SystemExit, match="2"):
        cli.main([*command, "--summary", str(output)])
    assert "must use different paths" in capsys.readouterr().err
    assert yaml.safe_load(output.read_text()) == written
    assert cli.main([*command, "--summary", str(summary_path)]) == 0
    clean_summary = json.loads(summary_path.read_text())
    assert capsys.readouterr().out == "published {}: added {}, kept {}, retired 0\n".format(
        output,
        len(clean_summary["added"]),
        len(clean_summary["kept"]),
    )
    assert clean_summary["status"] == "published"
    assert clean_summary["retired"] == []
    assert clean_summary["retired_ids"] == []


def test_unsharded_audit_refuses_corpus_update_and_leaves_file(tmp_path):
    from audit_bootloader import _chain_corpus_context, _finish_chain_corpus

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.corpus.max_entries = 2
    base, rows = size_limit_fixture()
    path = tmp_path / "corpus.yaml"
    write_corpus_atomic(path, base)
    original = path.read_bytes()
    rows[0]["recovery_state_search_summary"] = {"corpus": {"records": []}}

    variables = []
    context = _chain_corpus_context(SimpleNamespace(corpus=path), profile, ROOT, variables)
    try:
        report, error = _finish_chain_corpus(context, profile, rows)
    finally:
        Path(dict(item.split(":", 1) for item in variables)["CHAIN_CORPUS_FILE"]).unlink(
            missing_ok=True
        )

    assert error is not None
    assert error.startswith("merge refused: 3 protected entries exceed max_entries 2")
    assert isinstance(report["refused"], list) and len(report["refused"]) == 1
    assert report["refused"][0]["rule"] == "protected_entries_exceed_max_entries"
    assert report["refused"][0]["reason"] == error
    assert report["policy"]["error_on_regression"] is True
    assert report["policy"]["error_on_different_failure"] is True
    assert "retired" not in report["summary"]
    assert path.read_bytes() == original


def test_unsharded_audit_uses_publish_history_guard_for_boundary(tmp_path) -> None:
    from audit_bootloader import _finish_chain_corpus

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.corpus.retain_not_found_runs = 3
    boundary = corpus_entry(
        key_chain(function="boundary", indices=(3,)),
        purposes=["boundary"],
    )
    boundary["not_found_runs"] = 3
    base = dict(empty_corpus(), entries=[boundary])
    moved_keys = key_chain(function="moved_boundary", indices=(3,))
    replay_row = row(moved_keys, entry=boundary["id"], outcome="success")
    records = [{
        "entry_id": boundary["id"],
        "status": "replayed",
        "resolved_keys": moved_keys,
        "resolutions": [{"status": "exact", "observed_key": moved_keys[0]}],
    }]
    replay_row["recovery_state_search_summary"] = {"corpus": {"records": records}}
    rows = [replay_row]
    path = tmp_path / "boundary.yaml"
    write_corpus_atomic(path, base)
    original = path.read_bytes()
    context = {
        "path": path, "base": base, "config": search.corpus,
        "file_sha256": hashlib.sha256(original).hexdigest(),
    }

    report, error = _finish_chain_corpus(context, profile, rows)
    with pytest.raises(CorpusPublishRefused) as published:
        publish_deltas(
            base, [make_delta(base, rows, records)],
            retain_not_found_runs=3,
        )

    assert error is not None
    assert "corpus update refused" in error
    assert path.read_bytes() == original
    assert report["refused"] == published.value.report["refused"] == [{
        "rule": "protected_purpose_history",
        "entry_id": boundary["id"],
        "purposes": ["boundary"],
        "reason": "merge would retire or remove a protected corpus chain",
    }]


def test_unsharded_audit_preserves_empty_purpose_point_seed(tmp_path) -> None:
    from audit_bootloader import _finish_chain_corpus

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.corpus.retain_not_found_runs = 3
    search.corpus.error_on_not_found = False
    base = normalize_corpus(dict(empty_corpus(), entries=[{
        "point_ids": ["w[3]"], "purposes": [], "not_found_runs": 3,
    }]))
    seed = base["entries"][0]
    records = [{"entry_id": seed["id"], "status": "not_found"}]
    rows = [{
        "recovery_state_search_summary": {"corpus": {"records": records}}
    }]
    path = tmp_path / "seed.yaml"
    write_corpus_atomic(path, base)
    original = path.read_bytes()
    context = {
        "path": path, "base": base, "config": search.corpus,
        "file_sha256": hashlib.sha256(original).hexdigest(),
    }

    report, error = _finish_chain_corpus(context, profile, rows)

    assert error is None
    assert report.get("refused") in (None, [])
    updated = load_corpus(path)
    assert updated["retired"] == []
    assert updated["entries"][0]["id"] == seed["id"]
    assert updated["entries"][0]["purposes"] == ["seed"]
    assert updated["entries"][0]["not_found_runs"] == 4
    assert report["summary"]["entries"][0]["protected"] is True


def test_unsharded_audit_preserves_passing_history_on_seed_collision(tmp_path) -> None:
    from audit_bootloader import _finish_chain_corpus

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    seed = seed_entry("w[3] -> w[15]")
    keys = key_chain(function="resolved", indices=(3, 15))
    passing = corpus_entry(keys, outcome="pass", ever_passed=True)
    base = dict(empty_corpus(), entries=[seed, passing])
    resolutions = [
        {"status": "exact", "observed_key": key} for key in keys
    ]
    replay = row(keys, entry=seed["id"], outcome="wrong_image")
    replay["corpus_replay_step"] = True
    replay["corpus_replay"].update(final=True, resolutions=resolutions)
    records = [{
        "entry_id": seed["id"], "status": "replayed",
        "resolved_keys": keys, "resolutions": resolutions,
    }, {
        "entry_id": passing["id"], "status": "deferred",
        "reason": "replay_entry_limit",
    }]
    replay["recovery_state_search_summary"] = {"corpus": {"records": records}}
    rows = [replay]
    path = tmp_path / "passing.yaml"
    write_corpus_atomic(path, base)
    original = path.read_bytes()
    context = {
        "path": path, "base": base, "config": search.corpus,
        "file_sha256": hashlib.sha256(original).hexdigest(),
    }

    report, error = _finish_chain_corpus(context, profile, rows)
    published, publication = publish_deltas(
        base, [make_delta(base, rows, records)]
    )

    assert error == "fails again after passing"
    assert "refused" not in report
    assert path.read_bytes() == original
    rejected = path.with_name("passing.rejected.yaml")
    assert report["rejected_update"] == rejected.name
    assert report["policy_failure"] == error
    assert load_corpus(rejected) == published
    assert publication["refused"] == []
    assert published["entries"][0]["keys"] == keys
    assert published["entries"][0]["ever_passed"] is True
    assert report["summary"]["regressed"] == 1


def test_unsharded_audit_still_retires_unprotected_failure(tmp_path) -> None:
    from audit_bootloader import _finish_chain_corpus

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.corpus.retain_not_found_runs = 3
    failure = corpus_entry(
        key_chain(function="failure", indices=(3,)), purposes=["failure"]
    )
    failure["not_found_runs"] = 3
    base = dict(empty_corpus(), entries=[failure])
    records = [{"entry_id": failure["id"], "status": "not_found"}]
    rows = [{
        "recovery_state_search_summary": {"corpus": {"records": records}}
    }]
    path = tmp_path / "failure.yaml"
    write_corpus_atomic(path, base)
    original = path.read_bytes()
    context = {
        "path": path, "base": base, "config": search.corpus,
        "file_sha256": hashlib.sha256(original).hexdigest(),
    }

    report, error = _finish_chain_corpus(context, profile, rows)

    assert error is None
    assert "refused" not in report
    assert path.read_bytes() != original
    updated = load_corpus(path)
    assert updated["entries"] == []
    assert updated["retired"][0]["id"] == failure["id"]


def point_budget_stopped_boot(point_budget_s=0.1):
    """Result of a recovery boot that the point budget stopped.

    These are the fields the runtime's result builder sets on such a boot;
    ``test_point_budget_boot_fixture_has_the_fields_the_runtime_sets`` checks
    them against ``scripts/run_runtime_fault_sweep.py``.
    """
    return {
        "fault_injected": True,
        "boot_outcome": "timeout",
        "fault_class": "incomplete",
        "timeout": True,
        "point_budget_exceeded": True,
        "point_budget_s": point_budget_s,
        "point_elapsed_s": point_budget_s,
        "signals": {
            "phase2_stop_reason": "wall_timeout({:.1f}s;point_budget)".format(point_budget_s),
            "point_budget_exceeded": True,
            "point_budget_s": point_budget_s,
            "point_elapsed_s": point_budget_s,
        },
    }


def test_point_budget_boot_fixture_has_the_fields_the_runtime_sets():
    runtime = (ROOT / "scripts/run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    for statement in (
        "result['timeout'] = True",
        "result['point_budget_exceeded'] = True",
        "signals['point_budget_exceeded'] = True",
        "result['point_budget_s'] = float(_pb_cfg_s)",
        "signals['point_budget_s'] = float(_pb_cfg_s)",
        "result['point_elapsed_s'] = _pb_el_s",
        "signals['point_elapsed_s'] = _pb_el_s",
        "result['boot_outcome'] = 'timeout'",
        "result['fault_class'] = 'incomplete'",
        "signals[prefix + '_stop_reason'] = status.get('reason')",
        "return 'wall_timeout({:.1f}s;{})'.format(_point_budget_elapsed_s(), label)",
    ):
        assert statement in runtime, statement
    boot = point_budget_stopped_boot()
    assert boot["signals"]["phase2_stop_reason"] == "wall_timeout({:.1f}s;{})".format(
        0.1, "point_budget"
    )


def _replay_explorer(
    entries, boot, *, max_cuts=2, replay_only=False, first_cuts=(), sharded=False,
    max_new_states=10, unreplayed_first_keys=(),
):
    """Explorer whose calibration trace has one write per distinct first cut of ``entries``.

    ``unreplayed_first_keys`` adds calibration writes that no entry cuts.
    """
    from recovery_search import RecoveryStateExplorer
    from recovery_search_shard import ShardedRecoveryStateExplorer
    from recovery_state import PersistentState

    first_keys = []
    for key in [entry["keys"][0] for entry in entries] + list(unreplayed_first_keys):
        if key not in first_keys:
            first_keys.append(key)
    explorer_class = RecoveryStateExplorer
    shard_options = {}
    if sharded:
        explorer_class = ShardedRecoveryStateExplorer
        shard_options = {"shard_count": 2, "shard_index": 0}
    return explorer_class(
        initial_state=PersistentState.from_bytes(b"\x00" * 8, base_address=0x1000),
        calibration_operations=[
            dict(
                operation(key["index_hint"], offset=key["index_hint"]),
                write_index=key["index_hint"] + 1, value=1, width=1, corpus_key=key,
            )
            for key in first_keys
        ],
        first_cuts=list(first_cuts), max_cuts=max_cuts,
        max_new_states=0 if replay_only else max_new_states, max_wall_time_s=60,
        clock=lambda: 0,
        boot_state=boot, flash_base=0x1000, backend_kind="mram",
        torn_word_mode="programmed", corpus_entries=entries,
        corpus_replay_max_entries=len(entries), replay_only=replay_only,
        **shard_options
    )


def test_replay_boot_stopped_by_point_budget_is_not_expanded_by_exploration():
    keys = key_chain(indices=(0,))
    entry = corpus_entry(keys)
    seen_before_budget = [dict(operation(1, offset=1), write_index=2, value=2, width=1)]
    generations = []

    def boot(_state, _chain, generation):
        generations.append(generation)
        if generation == 1:
            return point_budget_stopped_boot(), list(seen_before_budget)
        return {"fault_injected": True, "boot_outcome": "success", "signals": {}}, ()

    explorer = _replay_explorer([entry], boot, first_cuts=[("write", 0)])
    rows, summary = explorer.run()

    # The part of the recovery trace seen before the budget ran out is not cut.
    assert generations == [1]
    assert [r["boot_outcome"] for r in rows] == ["timeout"]
    assert summary["complete"] is False
    assert summary["stopped_reason"] == "point_budget_exceeded"
    # The entry's only cut was replayed: its row is graded, as an incomplete replay.
    assert [r["status"] for r in summary["corpus"]["records"]] == ["replayed"]
    base = dict(empty_corpus(), entries=[entry])
    updated, update = update_corpus(base, rows, summary["corpus"]["records"])
    assert update["classifications"] == {"incomplete_replay": 1}
    assert updated["entries"][0]["not_found_runs"] == 0


@pytest.mark.parametrize(
    "replay_only,sharded", [(True, False), (False, False), (False, True)]
)
def test_replay_stopped_by_point_budget_before_last_cut_is_incomplete_not_not_found(
    tmp_path, capsys, replay_only, sharded
):
    from audit_bootloader import _finish_chain_corpus

    keys = key_chain(indices=(0, 4))
    stopped = corpus_entry(keys)
    other = corpus_entry(key_chain(function="other", indices=(1,)))
    recovery = [dict(operation(4, offset=4), write_index=1, value=2, width=1, corpus_key=keys[1])]
    boots = []

    def boot(_state, chain, generation):
        boots.append((generation, len(boots)))
        if len(boots) == 1:
            # The budget stopped the first-cut boot before the second cut's write.
            return point_budget_stopped_boot(), []
        outcome = "wrong_image" if generation == 2 else "success"
        return (
            {"fault_injected": True, "boot_outcome": outcome, "signals": {}},
            recovery if generation == 1 else (),
        )

    explorer = _replay_explorer(
        [stopped, other], boot, replay_only=replay_only, sharded=sharded
    )
    rows, summary = explorer.run()
    corpus = summary["corpus"]

    assert summary["complete"] is False
    assert summary["stopped_reason"] == "point_budget_exceeded"
    first, second = corpus["records"]
    assert (first["status"], first.get("reason")) == ("budget_exhausted", "point_budget_exceeded")
    assert first["resolved_keys"] == [keys[0]]
    # The next entry is still replayed; this budget is per boot.
    assert second["status"] == "replayed"
    assert (corpus["entries_replayed"], corpus["entries_not_found"], corpus["entries_deferred"]) == (
        1, 0, 1,
    )
    assert rows[0]["corpus_replay"]["final"] is False
    assert rows[0]["boot_outcome"] == "timeout"

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.replay_only = replay_only
    base = dict(empty_corpus(), entries=[stopped, other])
    path = tmp_path / "corpus.yaml"
    write_corpus_atomic(path, base)
    context = {
        "path": path, "base": base, "config": search.corpus,
        "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
    if sharded:
        search.shard_count, search.shard_index = 2, 0
    report, error = _finish_chain_corpus(context, profile, rows)

    assert error is None
    graded = {item["entry_id"]: item for item in report["summary"]["entries"]}
    assert graded[stopped["id"]]["classification"] == "incomplete_replay"
    assert graded[stopped["id"]]["reason"] == "point_budget_exceeded"
    assert report["summary"]["incomplete"] == 1
    assert report["summary"]["not_found"] == 0
    if sharded:
        # The shard's delta carries the record; merging grades it the same way.
        merged, merge_summary = merge_deltas([load_delta(tmp_path / report["delta"])])
        assert merge_summary["classifications"]["incomplete_replay"] == 1
        after = {entry["id"]: entry for entry in merged["entries"]}
    else:
        after = {entry["id"]: entry for entry in load_corpus(path)["entries"]}
    kept = after[stopped["id"]]
    assert (kept["not_found_runs"], kept["last_outcome"], kept["last_classification"]) == (
        0, "fail", "new",
    )
    warning = capsys.readouterr().err
    assert "cut off by the point budget" in warning
    assert "replay deferred" not in warning


def test_error_on_deferred_refuses_update_when_point_budget_stopped_a_replay():
    keys = key_chain(indices=(0, 4))
    entry = corpus_entry(keys)

    def boot(_state, _chain, _generation):
        return point_budget_stopped_boot(), []

    explorer = _replay_explorer([entry], boot, replay_only=True)
    rows, summary = explorer.run()
    records = summary["corpus"]["records"]
    base = dict(empty_corpus(), entries=[entry])
    _updated, update = update_corpus(base, rows, records)

    failure = corpus_policy_failure(
        update, {"error_on_deferred": True, "error_on_not_found": True}, records,
        entries=base["entries"],
    )
    assert failure == "deferred: " + entry["id"]


@pytest.mark.parametrize("flag_saved", [True, False])
def test_resume_after_point_budget_stopped_a_replay_reports_point_budget_exceeded(flag_saved):
    keys = key_chain(indices=(0, 4))
    stopped = corpus_entry(keys)
    unreplayed = key_chain(function="unreplayed", indices=(2,))
    inputs = {"profile_sha256": "profile"}

    def search(max_new_states, boots):
        def boot(_state, _chain, generation):
            boots.append(generation)
            if len(boots) == 1:
                return point_budget_stopped_boot(), []
            return {"fault_injected": True, "boot_outcome": "success", "signals": {}}, ()

        return _replay_explorer(
            [stopped], boot, first_cuts=[("write", 0), ("write", 2)],
            max_new_states=max_new_states, unreplayed_first_keys=unreplayed,
        )

    _, expected = search(10, []).run()
    assert (expected["complete"], expected["stopped_reason"]) == (False, "point_budget_exceeded")

    # The first leg replays the entry and stops before it may boot a new state.
    first_boots = []
    first = search(0, first_boots)
    _, first_summary = first.run()
    assert first_boots == [1]
    assert first_summary["stopped_reason"] == "max_new_states"
    checkpoint = json.loads(json.dumps(first.checkpoint(inputs)))
    assert checkpoint["results"][0]["corpus_replay"]["final"] is False
    if not flag_saved:
        checkpoint.pop("point_budget_truncated", None)

    resumed_boots = [1]
    resumed = search(10, resumed_boots)
    resumed.restore(checkpoint, inputs)
    _, summary = resumed.run()

    assert resumed_boots == [1, 1]
    assert (summary["complete"], summary["stopped_reason"]) == (False, "point_budget_exceeded")
    if flag_saved:
        assert checkpoint["point_budget_truncated"] is True


# ---------------------------------------------------------------------------
# The audit verdict for a corpus refusal or policy failure comes from the
# stored summary.chain_corpus block
# ---------------------------------------------------------------------------


def _regressed_replay_rows(tmp_path, profile):
    """One seed replay that fails where a passing entry is recorded."""
    seed = seed_entry("w[3] -> w[15]")
    keys = key_chain(function="resolved", indices=(3, 15))
    passing = corpus_entry(keys, outcome="pass", ever_passed=True)
    base = dict(empty_corpus(), entries=[seed, passing])
    resolutions = [{"status": "exact", "observed_key": key} for key in keys]
    replay = row(keys, entry=seed["id"], outcome="wrong_image")
    replay["corpus_replay"].update(final=True, resolutions=resolutions)
    records = [{
        "entry_id": seed["id"], "status": "replayed",
        "resolved_keys": keys, "resolutions": resolutions,
    }, {
        "entry_id": passing["id"], "status": "deferred",
        "reason": "replay_entry_limit",
    }]
    replay["recovery_state_search_summary"] = {"corpus": {"records": records}}
    path = tmp_path / "passing.yaml"
    write_corpus_atomic(path, base)
    context = {
        "path": path, "base": base,
        "config": profile.fault_sweep.phase2_fault.state_search.corpus,
        "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
    return context, [replay]


def _corpus_refusal_block(tmp_path):
    from audit_bootloader import _chain_corpus_context, _finish_chain_corpus

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    profile.fault_sweep.phase2_fault.state_search.corpus.max_entries = 2
    base, rows = size_limit_fixture()
    path = tmp_path / "corpus.yaml"
    write_corpus_atomic(path, base)
    rows[0]["recovery_state_search_summary"] = {"corpus": {"records": []}}
    variables = []
    context = _chain_corpus_context(SimpleNamespace(corpus=path), profile, ROOT, variables)
    try:
        return _finish_chain_corpus(context, profile, rows)
    finally:
        Path(dict(item.split(":", 1) for item in variables)["CHAIN_CORPUS_FILE"]).unlink(
            missing_ok=True
        )


def _corpus_policy_block(tmp_path, *, sharded):
    from audit_bootloader import _finish_chain_corpus

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    if sharded:
        search.shard_count = 2
        search.shard_index = 0
    context, rows = _regressed_replay_rows(tmp_path, profile)
    return _finish_chain_corpus(context, profile, rows)


def _rejudged_with_corpus_block(tmp_path, block, *, saved_by_current_audit=True):
    """Rejudge a clean saved audit report carrying *block* as its corpus summary.

    The block is stored and read back as JSON, so only what an audit report
    persists reaches the verdict.
    """
    from audit_report import summarize_runtime_sweep
    from rejudge_report import rejudge_report
    from result_checks import annotate_result_checks

    profile_path = tmp_path / "rejudge_profile.yaml"
    profile_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "name": "corpus_verdict",
                "platform": "platforms/cortex_m0_mram_tracked.repl",
                "flash_backend": "mramTracker",
                "bootloader": {
                    "elf": "examples/phase2_mram_parity/firmware.elf",
                    "entry": 0x10000000,
                },
                "memory": {
                    "sram": {"start": 0x20000000, "end": 0x20002000},
                    "write_granularity": 8,
                    "page_size": 0x1000,
                    "slots": {
                        "exec": {"base": 0x10100000, "size": 0x2000},
                        "staging": {"base": 0x10102000, "size": 0x2000},
                    },
                },
                "images": {"exec": "examples/phase2_mram_parity/slot.bin"},
                "success_criteria": {"vtor_in_slot": "exec"},
                "fault_sweep": {
                    "mode": "runtime",
                    "evaluation_mode": "execute",
                    "fault_types": ["power_loss"],
                    "max_writes": 4,
                },
                "expect": {"should_find_issues": False},
                "skip_self_test": True,
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    profile = load_profile(profile_path, repo_root=ROOT)

    def _signals():
        return {"vtor": "0x10100000", "vtor_ok": True, "expectations_met": True}

    rows = [{
        "is_control": True, "fault_at": -1, "fault_requested": -1,
        "fault_type": "control", "fault_injected": False,
        "boot_outcome": "success", "boot_slot": "exec", "signals": _signals(),
    }, {
        "is_control": False, "fault_at": 0, "fault_requested": 0,
        "fault_type": "w", "fault_injected": True,
        "boot_outcome": "success", "boot_slot": "exec", "signals": _signals(),
    }]
    annotate_result_checks(rows, profile, repo_root=ROOT)
    summary = {
        "runtime_sweep": summarize_runtime_sweep(
            rows, total_writes=4, profile=profile, expected_fault_points=1,
            expected_control_points=1, planned_fault_types=["w"], repo_root=ROOT,
        ),
        "chain_corpus": block,
    }
    if saved_by_current_audit:
        # Every audit that persists all verdict inputs writes this list.
        summary["verdict_causes"] = []
    saved = json.loads(json.dumps({
        "engine": "renode-test",
        "profile": profile.name,
        "profile_path": str(profile_path),
        "schema_version": 1,
        "calibrated_writes": 4,
        "fault_points_tested": 1,
        "runtime_sweep_plan": [
            {"fault_at": 0, "fault_type": "w", "torn_word_mode": None},
        ],
        "runtime_sweep_results": rows,
        "summary": summary,
    }))
    return rejudge_report(saved, profile, repo_root=ROOT)


def test_shard_audit_records_corpus_policy_failure_in_its_report(tmp_path) -> None:
    report, error = _corpus_policy_block(tmp_path, sharded=True)

    assert error == "fails again after passing"
    assert report["delta"] == "passing.yaml.shard-0.delta.yaml"
    assert report["replayed_here"] is True
    assert report["policy_failure"] == error


@pytest.mark.parametrize("sharded", [False, True])
def test_rejudge_reproduces_a_corpus_policy_failure_verdict(tmp_path, sharded) -> None:
    report, error = _corpus_policy_block(tmp_path, sharded=sharded)

    rejudged = _rejudged_with_corpus_block(tmp_path, report)

    assert rejudged["verdict"] == "FAIL \u2014 chain corpus " + error
    assert rejudged["summary"]["verdict_causes"] == [
        {"id": "chain_corpus_policy", "reason": error}
    ]


def test_rejudge_reproduces_a_corpus_refusal_verdict(tmp_path) -> None:
    report, error = _corpus_refusal_block(tmp_path)
    assert error.startswith("merge refused: 3 protected entries exceed max_entries 2")
    assert "policy_failure" not in report

    rejudged = _rejudged_with_corpus_block(tmp_path, report)

    assert rejudged["verdict"] == "FAIL \u2014 chain corpus " + error
    assert rejudged["summary"]["verdict_causes"] == [
        {
            "id": "chain_corpus_refusal",
            "reason": error,
            "rules": ["protected_entries_exceed_max_entries"],
        }
    ]


def test_rejudge_names_a_corpus_policy_outcome_an_older_report_did_not_record(
    tmp_path,
) -> None:
    """A shard report written before the policy failure was stored is not a PASS."""
    report, _error = _corpus_policy_block(tmp_path, sharded=True)
    older = {key: value for key, value in report.items() if key != "policy_failure"}

    rejudged = _rejudged_with_corpus_block(
        tmp_path, older, saved_by_current_audit=False
    )

    assert rejudged["verdict"].startswith(
        "INCONCLUSIVE \u2014 cannot re-evaluate summary.chain_corpus.policy_failure"
    )
    assert rejudged["summary"]["verdict_status"] == "error"
    causes = rejudged["summary"]["verdict_causes"]
    assert [cause["id"] for cause in causes] == ["verdict_input_missing"]
    assert causes[0]["inputs"] == ["summary.chain_corpus.policy_failure"]

    # Rejudging the rejudged report cannot turn the unknown into a PASS.
    from rejudge_report import rejudge_report

    profile = load_profile(Path(rejudged["profile_path"]), repo_root=ROOT)
    again = rejudge_report(json.loads(json.dumps(rejudged)), profile, repo_root=ROOT)
    assert again["verdict"] == rejudged["verdict"]
    assert again["summary"]["verdict_causes"] == causes


def test_rejudge_accepts_an_older_unsharded_report_whose_policy_passed(tmp_path) -> None:
    """The unsharded update with replay records always stored a policy failure."""
    from audit_bootloader import _finish_chain_corpus

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    failure = corpus_entry(
        key_chain(function="failure", indices=(3,)), purposes=["failure"]
    )
    failure["not_found_runs"] = 3
    base = dict(empty_corpus(), entries=[failure])
    records = [{"entry_id": failure["id"], "status": "not_found"}]
    rows = [{"recovery_state_search_summary": {"corpus": {"records": records}}}]
    path = tmp_path / "failure.yaml"
    write_corpus_atomic(path, base)
    context = {
        "path": path, "base": base, "config": search.corpus,
        "file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
    report, error = _finish_chain_corpus(context, profile, rows)
    assert error is None
    assert "delta" not in report and "records" in report

    rejudged = _rejudged_with_corpus_block(
        tmp_path, report, saved_by_current_audit=False
    )

    assert rejudged["verdict"] == "PASS \u2014 whole-device layout not assessed"
    assert rejudged["summary"]["verdict_causes"] == []
