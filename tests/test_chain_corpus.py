# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path
import base64
import json
import sys
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from chain_corpus import (  # noqa: E402
    ChainCorpusError,
    corpus_text,
    discovery_candidates,
    empty_corpus,
    load_corpus,
    make_delta,
    merge_deltas,
    parse_point_chain,
    replay_classification,
    replay_order,
    update_corpus,
    write_corpus_atomic,
)
from chain_keys import cut_keys, entry_id  # noqa: E402
from chain_keys import TraceKeys  # noqa: E402
from chain_corpus_symbols import OperationNames  # noqa: E402
from profile_loader import ChainCorpusConfig, ProfileError, load_profile  # noqa: E402


def test_corpus_uses_tool_helper_with_external_asset_root(tmp_path):
    from audit_bootloader import _chain_corpus_context

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_strict.yaml")
    variables = []
    _chain_corpus_context(SimpleNamespace(corpus=tmp_path / "corpus.yaml"),
                          profile, tmp_path, variables)
    encoded = dict(item.split(":", 1) for item in variables)
    command = json.loads(base64.b64decode(encoded["CHAIN_CORPUS_SYMBOL_COMMAND_B64"]))

    assert Path(command[1]) == ROOT / "scripts/chain_corpus_symbols.py"
    assert Path(command[2]) == Path(profile.resolve_path(tmp_path, profile.bootloader_elf))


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
        result["corpus_replay"] = {"entry_id": entry}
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

    updated, _ = update_corpus(corpus, [], [], max_entries=1)
    assert len(updated["entries"]) == 2
    assert {item["signature"]["outcome"] for item in updated["entries"]} == {"wrong_image", "no_boot"}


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


def test_shard_merge_deduplicates_replay_records_and_live_rows():
    keys = key_chain()
    entry = corpus_entry(keys)
    base = {"schema_version": 1, "entries": [entry], "retired": []}
    replay_row = row(keys, entry=entry["id"])
    replay_row["corpus_replay_step"] = True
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


def test_retired_key_can_be_rediscovered_without_losing_retirement_record():
    keys = key_chain()
    active = corpus_entry(keys)
    retired = dict(corpus_entry(keys), retired_reason="not_found_for_4_runs")
    corpus = {"schema_version": 1, "entries": [active], "retired": [retired]}

    text = corpus_text(corpus)
    assert text.count(active["id"]) == 2


def test_profile_corpus_policy_validates_budgets_strict_modes_and_seeds():
    config = ChainCorpusConfig(
        path="results/nightly-chains.yaml",
        replay_max_entries=7,
        replay_max_wall_time_s=12.5,
        retain_not_found_runs=4,
        max_entries=30,
        error_on_regression=True,
        error_on_different_failure=True,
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
    }
    with pytest.raises(ProfileError, match="invalid point-id"):
        ChainCorpusConfig(seed_chains=["1,2"])
    with pytest.raises(ProfileError, match="replay_max_entries"):
        ChainCorpusConfig(replay_max_entries=-1)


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


def test_dwarf_symbol_resolver_returns_function_names_without_persisting_pcs():
    names = OperationNames(ROOT / "examples/phase2_mram_parity/firmware.elf")
    frames = names.resolve("0x10000024", None)
    assert frames[0] == "Reset_Handler"
    key = cut_keys([operation(0, pc="0x10000024")], [frames], 0x1000, ())[0]
    assert key["function"] == "Reset_Handler"
    assert "pc" not in key


def test_live_fixture_profile_inherits_strict_corpus_policy():
    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_strict.yaml")
    corpus = profile.fault_sweep.phase2_fault.state_search.corpus

    assert corpus.enabled is True
    assert corpus.error_on_regression is True
    assert corpus.error_on_different_failure is True
    assert profile.fault_sweep.phase2_fault.state_search.first_cut_ranges == [(4, 4)]
