"""Acceptance tests for `tardigrade corpus ids` (Item 211)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from tardigrade import cli
import audit_bootloader
from audit_report import summarize_known_findings
from chain_corpus import load_corpus, update_corpus, write_corpus_atomic
from chain_keys import entry_id
from profile_loader import _parse_known_findings


def _key(
    *,
    function: str = "store_word",
    call_chain: list[str] | None = None,
    offset: int = 2048,
    occurrence: int = 1,
    index_hint: int | None = 0,
    group_size_hint: int | None = None,
    call_chain_occurrence_hint: int | None = None,
    kind: str = "write",
) -> dict:
    item = {
        "kind": kind,
        "function": function,
        "call_chain": list(call_chain if call_chain is not None else ["flush_block", "commit_index"]),
        "target": {"range": "journal", "offset": offset},
        "occurrence": occurrence,
    }
    if index_hint is not None:
        item["index_hint"] = index_hint
    if group_size_hint is not None:
        item["group_size_hint"] = group_size_hint
    if call_chain_occurrence_hint is not None:
        item["call_chain_occurrence_hint"] = call_chain_occurrence_hint
    return item


def _failure(point_id: str, state_identity: str) -> dict:
    return {
        "point_id": point_id,
        "state_identity": state_identity,
        "effective_outcome": "fail",
        "effective_failed_checks": ["journal_entry_preserved"],
        "failed_checks_detail": [
            {"check": "journal_entry_preserved", "finding_code": "RECORD_LOSS"}
        ],
    }


def _replay_row(
    point_id: str,
    state_identity: str,
    full_keys: list[dict],
    *,
    prefix: bool = False,
) -> dict:
    selected = full_keys[:1] if prefix else full_keys
    full_id = entry_id(full_keys)
    prefix_id = entry_id(full_keys[:1])
    return {
        "point_id": point_id,
        "state_identity": state_identity,
        "effective_outcome": "fail",
        "finding_codes": ["RECORD_LOSS"],
        "effective_failed_checks": ["journal_entry_preserved"],
        "failed_checks_detail": [
            {"check": "journal_entry_preserved", "finding_code": "RECORD_LOSS"}
        ],
        "recovery_state_search": {
            "chain": {
                "cuts": [
                    {
                        "operation": "write" if key["kind"] == "write" else "erase",
                        "operation_index": key["index_hint"],
                        "corpus_key": copy.deepcopy(key),
                        "address": hex(0x2000 + key["target"]["offset"]),
                    }
                    for key in selected
                ]
            }
        },
        "corpus_replay_step": True,
        "corpus_replay": {
            "entry_id": full_id,
            "prefix_entry_id": prefix_id if prefix else full_id,
            "final": not prefix,
            "resolutions": [
                {"status": "exact", "observed_key": copy.deepcopy(key)}
                for key in selected
            ],
            "recorded_keys": copy.deepcopy(selected),
        },
    }


def test_keys_prints_stored_id_for_audit_written_corpus(tmp_path: Path, capsys):
    """Acceptance test 1: --keys on a one-entry corpus's keys prints its stored id."""
    keys = [
        _key(offset=2048, index_hint=4, group_size_hint=2, call_chain_occurrence_hint=1),
        _key(
            function="write_header",
            call_chain=["flush_block"],
            offset=2560,
            occurrence=2,
            index_hint=9,
            group_size_hint=3,
            call_chain_occurrence_hint=2,
        ),
    ]
    row = {
        "point_id": "state-1",
        "state_identity": "state-1",
        "effective_outcome": "fail",
        "effective_failed_checks": ["invariant_a"],
        "recovery_state_search": {
            "chain": {
                "cuts": [
                    {
                        "operation": "write",
                        "operation_index": key["index_hint"],
                        "corpus_key": copy.deepcopy(key),
                    }
                    for key in keys
                ]
            }
        },
    }
    corpus, _ = update_corpus(
        load_corpus(tmp_path / "missing.yaml"),
        [row],
        [],
        expected_outcome="success",
    )
    corpus_path = tmp_path / "ledger.yaml"
    write_corpus_atomic(corpus_path, corpus)

    written = yaml.safe_load(corpus_path.read_text(encoding="utf-8"))
    assert len(written["entries"]) == 1
    stored_entry = written["entries"][0]

    keys_file = tmp_path / "entry-keys.yaml"
    keys_file.write_text(yaml.safe_dump(stored_entry["keys"]), encoding="utf-8")

    rc = cli.main(["corpus", "ids", "--keys", str(keys_file)])
    assert rc == 0
    assert capsys.readouterr().out.strip() == stored_entry["id"]

    # Also accepts a mapping with a `keys` list (e.g. a corpus entry directly) and --json.
    entry_file = tmp_path / "entry-mapping.yaml"
    entry_file.write_text(yaml.safe_dump(stored_entry), encoding="utf-8")
    rc = cli.main(["corpus", "ids", "--keys", str(entry_file), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"id": stored_entry["id"], "key_count": 2}


def test_keys_hints_do_not_change_id(tmp_path: Path, capsys):
    """Acceptance test 2: keys differing only in hint fields print the same ID."""
    key_a = _key(index_hint=1, group_size_hint=2, call_chain_occurrence_hint=1)
    key_b = _key(index_hint=42, group_size_hint=9, call_chain_occurrence_hint=5)
    key_no_hints = _key(index_hint=None)

    file_a = tmp_path / "a.yaml"
    file_b = tmp_path / "b.yaml"
    file_c = tmp_path / "c.yaml"
    file_a.write_text(yaml.safe_dump([key_a]), encoding="utf-8")
    file_b.write_text(yaml.safe_dump([key_b]), encoding="utf-8")
    file_c.write_text(yaml.safe_dump([key_no_hints]), encoding="utf-8")

    outputs = []
    for path in (file_a, file_b, file_c):
        assert cli.main(["corpus", "ids", "--keys", str(path)]) == 0
        outputs.append(capsys.readouterr().out.strip())

    assert outputs[0] == outputs[1] == outputs[2]
    assert outputs[0] == entry_id([key_a])


def test_corpus_prefix_ids_match_replays_of_both_entries(tmp_path: Path, capsys):
    """Acceptance test 3: reproduction ledger produces two prefix IDs matching replays."""
    entry1_keys = [
        _key(
            kind="write",
            function="store_word",
            call_chain=["flush_block", "commit_index"],
            offset=2048,
            occurrence=1,
            index_hint=3,
        ),
        _key(
            kind="write",
            function="store_word",
            call_chain=["flush_block", "commit_index"],
            offset=2064,
            occurrence=2,
            index_hint=7,
        ),
    ]
    entry2_keys = [
        _key(
            kind="write",
            function="store_word",
            call_chain=["flush_block", "compact_log"],
            offset=4096,
            occurrence=1,
            index_hint=11,
        ),
        _key(
            kind="write",
            function="store_word",
            call_chain=["flush_block", "compact_log"],
            offset=4112,
            occurrence=2,
            index_hint=15,
        ),
    ]
    ledger = {
        "schema_version": 1,
        "entries": [
            {"id": entry_id(entry1_keys), "keys": entry1_keys, "purposes": ["failure"]},
            {"id": entry_id(entry2_keys), "keys": entry2_keys, "purposes": ["failure"]},
        ],
        "retired": [],
    }
    ledger_path = tmp_path / "ledger.yaml"
    write_corpus_atomic(ledger_path, ledger)

    # JSON output
    rc = cli.main(["corpus", "ids", "--corpus", str(ledger_path), "--prefix", "1", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["entries_available"] == 2
    assert payload["prefix"] == 1
    assert len(payload["entries"]) == 2
    prefix_ids = [item["prefix_id"] for item in payload["entries"]]
    assert len(set(prefix_ids)) == 2
    assert set(prefix_ids) == {entry_id(entry1_keys[:1]), entry_id(entry2_keys[:1])}
    for item in payload["entries"]:
        assert item["key_count"] == 2

    # Plain-text output also contains both prefix IDs and entries_available
    rc = cli.main(["corpus", "ids", "--corpus", str(ledger_path), "--prefix", "1"])
    assert rc == 0
    text = capsys.readouterr().out
    assert "entries_available: 2" in text
    for pid in prefix_ids:
        assert pid in text

    # A known_findings class listing both prefix IDs matches replays of both entries.
    classes = _parse_known_findings({
        "either_first_cut": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "length": [1, 2],
                "positions": {
                    0: {"operation_kind": "program", "cut_ids": prefix_ids},
                },
                "replay_positions": "recorded",
            },
        }
    })
    rows = [
        _replay_row("replay-e1-p1", "state-e1-p1", entry1_keys, prefix=True),
        _replay_row("replay-e1-full", "state-e1-full", entry1_keys, prefix=False),
        _replay_row("replay-e2-p1", "state-e2-p1", entry2_keys, prefix=True),
        _replay_row("replay-e2-full", "state-e2-full", entry2_keys, prefix=False),
    ]
    summary = summarize_known_findings(
        rows,
        [_failure(row["point_id"], row["state_identity"]) for row in rows],
        classes,
        named_ranges={"journal": 0x2000},
    )
    assert summary["counts"] == {"either_first_cut": 4}
    assert summary["unclassified"] == 0


def test_corpus_seed_chain_entries_available_matches_replay(tmp_path: Path, capsys):
    """Acceptance test 4: --seed-chain entries_available equals audit replay report."""
    entry1_keys = [_key(offset=2048, index_hint=1)]
    ledger_path = tmp_path / "ledger.yaml"
    write_corpus_atomic(
        ledger_path,
        {
            "schema_version": 1,
            "entries": [
                {"id": entry_id(entry1_keys), "keys": entry1_keys, "purposes": ["failure"]},
            ],
            "retired": [],
        },
    )
    seed = "w[0] -> w[5]"

    rc = cli.main([
        "corpus", "ids",
        "--corpus", str(ledger_path),
        "--seed-chain", seed,
        "--prefix", "1",
        "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)

    # Compare against what _finish_chain_corpus reports for a replay of that corpus + seed.
    base = load_corpus(ledger_path, seeds=[seed])
    corpus_cfg = SimpleNamespace(
        replay_shard=0,
        retain_not_found_runs=3,
        max_entries=1000,
        error_on_regression=False,
        error_on_different_failure=False,
        error_on_not_found=False,
        error_on_deferred=False,
        error_on_approximate=False,
    )
    profile = SimpleNamespace(
        expect=SimpleNamespace(control_outcome="success"),
        fault_sweep=SimpleNamespace(
            phase2_fault=SimpleNamespace(
                state_search=SimpleNamespace(
                    plan_only=True,
                    shard_count=1,
                    shard_index=0,
                )
            )
        ),
    )
    report, _ = audit_bootloader._finish_chain_corpus(
        {"base": base, "config": corpus_cfg, "path": ledger_path},
        profile,
        rows=[],
    )

    assert payload["entries_available"] == report["entries_available"] == 2
    by_id = {item["id"]: item for item in payload["entries"]}
    seed_items = [item for eid, item in by_id.items() if eid.startswith("seed-")]
    assert len(seed_items) == 1
    assert seed_items[0]["key_count"] == 0
    assert seed_items[0]["prefix_id"] is None


@pytest.mark.parametrize(
    ("bad_content", "expected_field"),
    [
        (
            [{"kind": "write", "call_chain": ["a"], "target": {"address": 0}, "occurrence": 1}],
            "function",
        ),
        (
            [{"kind": "flush", "function": "f", "call_chain": [], "target": {"address": 0}, "occurrence": 1}],
            "kind",
        ),
        (
            [{"kind": "write", "function": "f", "call_chain": [], "target": {"address": 0}, "occurrence": 0}],
            "occurrence",
        ),
        (
            [{"kind": "write", "function": "f", "call_chain": [], "target": {"range": "journal", "offset": -1}, "occurrence": 1}],
            "offset",
        ),
        (
            [{"kind": "write", "function": "f", "call_chain": [], "target": {"address": 0}, "occurrence": 1, "bogus_field": 1}],
            "bogus_field",
        ),
    ],
)
def test_malformed_keys_file_exits_nonzero_and_names_field(
    tmp_path: Path, capsys, bad_content: list[dict], expected_field: str
):
    """Acceptance test 5: malformed key file exits non-zero and names the field."""
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text(yaml.safe_dump(bad_content), encoding="utf-8")

    with pytest.raises(SystemExit) as exc_info:
        cli.main(["corpus", "ids", "--keys", str(bad_file)])
    assert exc_info.value.code != 0
    err = capsys.readouterr().err
    assert expected_field in err


# ---------------------------------------------------------------------------
# Item 222: inline YAML/JSON and repeatable --keys on `tardigrade corpus ids`
# ---------------------------------------------------------------------------


def test_keys_inline_matches_file_and_repeatable_json_preserves_order(
    tmp_path: Path, capsys
):
    """Item 222 AT1 & AT2: inline YAML/JSON matches file; repeatable --keys --json emits ordered list."""
    key1 = _key(offset=2048, index_hint=None)
    key2 = _key(offset=4096, index_hint=None)

    file1 = tmp_path / "k1.yaml"
    file1.write_text(yaml.safe_dump([key1]), encoding="utf-8")
    file2 = tmp_path / "k2.yaml"
    file2.write_text(yaml.safe_dump([key2]), encoding="utf-8")

    # Single inline JSON matches file output.
    inline1 = json.dumps([key1])
    inline2 = yaml.safe_dump([key2])
    assert cli.main(["corpus", "ids", "--keys", str(file1)]) == 0
    id_from_file = capsys.readouterr().out.strip()
    assert cli.main(["corpus", "ids", "--keys", inline1]) == 0
    id_from_inline = capsys.readouterr().out.strip()
    assert id_from_inline == id_from_file == entry_id([key1])

    # Single inline with --json still emits a single object (backward compatible).
    assert cli.main(["corpus", "ids", "--keys", inline1, "--json"]) == 0
    single_json = json.loads(capsys.readouterr().out)
    assert single_json == {"id": entry_id([key1]), "key_count": 1}

    # Multiple --keys (mixing inline and file) with --json emits a list in argument order.
    assert cli.main(["corpus", "ids", "--keys", str(file2)]) == 0
    id2_separate = capsys.readouterr().out.strip()
    assert id2_separate == entry_id([key2])

    assert (
        cli.main(["corpus", "ids", "--keys", inline2, "--keys", str(file1), "--json"])
        == 0
    )
    multi_json = json.loads(capsys.readouterr().out)
    assert multi_json == [
        {"id": id2_separate, "key_count": 1},
        {"id": id_from_file, "key_count": 1},
    ]

    # Multiple --keys without --json prints one ID per line in argument order.
    assert cli.main(["corpus", "ids", "--keys", inline1, "--keys", inline2]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines == [id_from_file, id2_separate]


@pytest.mark.parametrize(
    "bad_arg",
    [
        "does-not-exist-anywhere.yaml",
        "[unterminated: yaml",
        "{}",
    ],
)
def test_keys_invalid_inline_or_missing_path_exits_nonzero_and_names_arg(
    capsys, bad_arg: str
):
    """Item 222 AT3: neither valid YAML key list nor existing path exits 2 and names the argument."""
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["corpus", "ids", "--keys", bad_arg])
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert bad_arg in err


# ---------------------------------------------------------------------------
# Item 229: standalone `--seed-chain` without `--corpus`
# ---------------------------------------------------------------------------


def test_seed_chain_without_corpus_matches_empty_corpus_and_audit(
    tmp_path: Path, capsys
):
    """Item 229 AT1 & AT2: standalone --seed-chain matches empty corpus and audit first-run count."""
    seed_a = "w[0] -> w[3]"
    seed_b = "w[1] -> w[7]"
    empty_path = tmp_path / "empty.yaml"
    write_corpus_atomic(
        empty_path,
        {"schema_version": 1, "entries": [], "retired": []},
    )

    assert (
        cli.main([
            "corpus", "ids",
            "--seed-chain", seed_a,
            "--seed-chain", seed_b,
            "--prefix", "1",
            "--json",
        ])
        == 0
    )
    standalone = json.loads(capsys.readouterr().out)

    assert (
        cli.main([
            "corpus", "ids",
            "--corpus", str(empty_path),
            "--seed-chain", seed_a,
            "--seed-chain", seed_b,
            "--prefix", "1",
            "--json",
        ])
        == 0
    )
    with_empty = json.loads(capsys.readouterr().out)
    assert standalone == with_empty
    assert standalone["entries_available"] == 2
    assert standalone["prefix"] == 1
    assert all(
        item["id"].startswith("seed-")
        and item["key_count"] == 0
        and item["prefix_id"] is None
        for item in standalone["entries"]
    )

    # Matches what audit_bootloader reports when corpus.path does not yet exist.
    missing_corpus = tmp_path / "first-run-missing.yaml"
    base = load_corpus(missing_corpus, seeds=[seed_a, seed_b])
    corpus_cfg = SimpleNamespace(
        replay_shard=0,
        retain_not_found_runs=3,
        max_entries=1000,
        error_on_regression=False,
        error_on_different_failure=False,
        error_on_not_found=False,
        error_on_deferred=False,
        error_on_approximate=False,
    )
    profile = SimpleNamespace(
        expect=SimpleNamespace(control_outcome="success"),
        fault_sweep=SimpleNamespace(
            phase2_fault=SimpleNamespace(
                state_search=SimpleNamespace(
                    plan_only=True,
                    shard_count=1,
                    shard_index=0,
                )
            )
        ),
    )
    report, _ = audit_bootloader._finish_chain_corpus(
        {"base": base, "config": corpus_cfg, "path": missing_corpus},
        profile,
        rows=[],
    )
    assert standalone["entries_available"] == report["entries_available"] == 2


def test_seed_chain_invalid_without_corpus_matches_with_corpus_and_refuses_keys(
    tmp_path: Path, capsys
):
    """Item 229 AT3 & AT4: invalid seed error matches --corpus form; --keys + --seed-chain refused."""
    empty_path = tmp_path / "empty.yaml"
    write_corpus_atomic(
        empty_path,
        {"schema_version": 1, "entries": [], "retired": []},
    )

    with pytest.raises(SystemExit) as exc_standalone:
        cli.main(["corpus", "ids", "--seed-chain", "w[0] -> bad"])
    err_standalone = capsys.readouterr().err

    with pytest.raises(SystemExit) as exc_with_corpus:
        cli.main([
            "corpus", "ids",
            "--corpus", str(empty_path),
            "--seed-chain", "w[0] -> bad",
        ])
    err_with_corpus = capsys.readouterr().err

    assert exc_standalone.value.code == exc_with_corpus.value.code == 2
    assert err_standalone == err_with_corpus

    keys_file = tmp_path / "k.yaml"
    keys_file.write_text(yaml.safe_dump([_key()]), encoding="utf-8")
    with pytest.raises(SystemExit) as exc_combo:
        cli.main([
            "corpus", "ids",
            "--keys", str(keys_file),
            "--seed-chain", "w[0] -> w[3]",
        ])
    assert exc_combo.value.code == 2
    assert "--keys" in capsys.readouterr().err
