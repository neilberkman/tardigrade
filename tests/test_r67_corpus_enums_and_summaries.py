#!/usr/bin/env python3
"""Acceptance tests for Round 67 items 309 and 310."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_bootloader  # noqa: E402
import chain_corpus  # noqa: E402
import merge_state_search  # noqa: E402
import profile_loader  # noqa: E402
import recovery_search  # noqa: E402
from tardigrade import cli as tardigrade_cli  # noqa: E402


def _key(fn: str, idx: int) -> Dict[str, Any]:
    return {
        "kind": "write",
        "function": fn,
        "call_chain": ["caller"],
        "target": {"range": "exec", "offset": idx * 4},
        "occurrence": 1,
        "index_hint": idx,
    }


def _signed_delta(
    base: Dict[str, Any],
    rows: List[Dict[str, Any]],
    replay_records: List[Dict[str, Any]],
    *,
    shard_index: int = 0,
    shard_count: int = 2,
) -> Dict[str, Any]:
    delta = chain_corpus.make_delta(base, rows, replay_records)
    delta["provenance"] = {
        "firmware_sha256": "1" * 64,
        "campaign_sha256": "2" * 64,
        "shard_index": shard_index,
        "shard_count": shard_count,
        "producer_run_id": f"run-{shard_index}",
        "audit": {
            "status": "passed",
            "report_sha256": "3" * 64,
        },
    }
    delta["provenance"]["audit"]["delta_sha256"] = chain_corpus.delta_payload_sha256(delta)
    return delta


# ---------------------------------------------------------------------------
# Item 309: canonical constants, AST scan, docs sync, and policy entry_ids
# ---------------------------------------------------------------------------


def test_item309_ast_scan_corpus_refusal_rules_and_reasons_in_constants() -> None:
    valid_rules = set(chain_corpus.CORPUS_REFUSAL_RULES)
    found_rules = set()
    for path in (SCRIPTS / "chain_corpus.py", ROOT / "tardigrade" / "cli.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                for k, v in zip(node.keys, node.values):
                    if (
                        isinstance(k, ast.Constant)
                        and k.value == "rule"
                        and isinstance(v, ast.Constant)
                        and isinstance(v.value, str)
                    ):
                        found_rules.add(v.value)
                        assert v.value in valid_rules, (
                            f"{path.name}:{node.lineno} unregistered refusal rule {v.value!r}"
                        )
    assert len(found_rules) >= 35
    assert set(merge_state_search.MERGEABLE_STOPPED_REASONS).issubset(
        set(recovery_search.STOPPED_REASONS)
    )
    assert set(chain_corpus.DEFERRED_REPLAY_REASONS) == set(recovery_search.DEFERRED_REPLAY_REASONS)


def test_item309_chain_corpus_doc_lists_every_constant_value() -> None:
    doc = (ROOT / "docs" / "chain-corpus.md").read_text(encoding="utf-8")
    for group_name, values in (
        ("REPLAY_CLASSIFICATIONS", chain_corpus.REPLAY_CLASSIFICATIONS),
        ("ENTRY_CLASSIFICATIONS", chain_corpus.ENTRY_CLASSIFICATIONS),
        ("UPDATE_SUMMARY_COUNTERS", chain_corpus.UPDATE_SUMMARY_COUNTERS),
        ("DEFERRED_REPLAY_REASONS", chain_corpus.DEFERRED_REPLAY_REASONS),
        ("SKIPPED_SIBLING_REASONS", chain_corpus.SKIPPED_SIBLING_REASONS),
        ("DELTA_AUDIT_STATUSES", chain_corpus.DELTA_AUDIT_STATUSES),
        ("RETIREMENT_REASONS", chain_corpus.RETIREMENT_REASONS),
        ("CORPUS_REFUSAL_RULES", chain_corpus.CORPUS_REFUSAL_RULES),
        ("CORPUS_REPLAY_ROW_KEYS", chain_corpus.CORPUS_REPLAY_ROW_KEYS),
        ("STOPPED_REASONS", recovery_search.STOPPED_REASONS),
        ("MERGEABLE_STOPPED_REASONS", merge_state_search.MERGEABLE_STOPPED_REASONS),
    ):
        for val in values:
            assert f"`{val}`" in doc, f"docs/chain-corpus.md missing {group_name} value {val!r}"
    assert "policy_failure" in doc
    assert "rejected_update" in doc


def test_item309_regression_and_different_failure_refusals_include_entry_ids() -> None:
    summary = {
        "classifications": {
            "fails_again_after_passing": 2,
            "fails_differently": 1,
        },
        "entries": [
            {"entry_id": "chain-bbbb", "classification": "fails_again_after_passing"},
            {"entry_id": "chain-aaaa", "classification": "fails_again_after_passing"},
            {"entry_id": "chain-cccc", "classification": "fails_differently"},
        ],
    }
    refusals = chain_corpus.corpus_policy_refusals(
        summary,
        {"error_on_regression": True, "error_on_different_failure": True},
    )
    by_rule = {item["rule"]: item for item in refusals}
    assert by_rule["error_on_regression"]["entry_ids"] == ["chain-aaaa", "chain-bbbb"]
    assert by_rule["error_on_different_failure"]["entry_ids"] == ["chain-cccc"]


# ---------------------------------------------------------------------------
# Item 310: unified refused list, retired objects, standalone merge, cleanup, supersede
# ---------------------------------------------------------------------------


def test_item310_audit_refused_is_always_structured_list(tmp_path: Path) -> None:
    profile = profile_loader.load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.corpus.max_entries = 1

    k1 = _key("fn_a", 1)
    k2 = _key("fn_b", 2)
    base = {
        "schema_version": 1,
        "entries": [
            {
                "id": chain_corpus.entry_id([k1]),
                "keys": [k1],
                "purposes": ["boundary"],
                "last_outcome": "pass",
            },
            {
                "id": chain_corpus.entry_id([k2]),
                "keys": [k2],
                "purposes": ["boundary"],
                "last_outcome": "pass",
            },
        ],
        "retired": [],
    }
    corpus_file = tmp_path / "corpus.yaml"
    chain_corpus.write_corpus_atomic(corpus_file, base)

    row = {
        "fault_at": 1,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": "success",
        "recovery_state_search": {
            "state_identity": "a" * 64,
            "chain": {"cuts": [{"operation": "write", "trace_sequence": 1, "corpus_key": k1}]},
        },
        "recovery_state_search_summary": {"corpus": {"records": []}},
    }
    variables: List[str] = []
    ctx = audit_bootloader._chain_corpus_context(SimpleNamespace(corpus=corpus_file), profile, ROOT, variables)
    try:
        report, err = audit_bootloader._finish_chain_corpus(ctx, profile, [row])
    finally:
        Path(dict(item.split(":", 1) for item in variables)["CHAIN_CORPUS_FILE"]).unlink(missing_ok=True)

    assert err is not None
    assert isinstance(report["refused"], list)
    assert len(report["refused"]) == 1
    assert report["refused"][0]["rule"] == "protected_entries_exceed_max_entries"
    assert report["refused"][0]["reason"] == err


def test_item310_publish_shard_exploration_stdout_and_rejected_cleanup_and_standalone_merge(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    k0 = _key("existing_fn", 0)
    k_disc = _key("discovered_fn", 1)
    id0 = chain_corpus.entry_id([k0])
    base = {
        "schema_version": 1,
        "entries": [
            {
                "id": id0,
                "keys": [k0],
                "purposes": ["failure"],
                "last_outcome": "fail",
                "signature": {"outcome": "no_boot", "issue_reasons": ["boot_outcome"]},
            }
        ],
        "retired": [],
    }
    working = tmp_path / "working.yaml"
    chain_corpus.write_corpus_atomic(working, base)

    disc_row = {
        "fault_at": 1,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": "no_boot",
        "recovery_state_search": {
            "state_identity": "b" * 64,
            "chain": {"cuts": [{"operation": "write", "trace_sequence": 1, "corpus_key": k_disc}]},
        },
    }
    replay_row = {
        "fault_at": 0,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": "no_boot",
        "corpus_replay_step": True,
        "corpus_replay": {
            "entry_id": id0,
            "final": True,
            "resolutions": [{"status": "exact", "observed_key": k0}],
        },
        "recovery_state_search": {
            "state_identity": "c" * 64,
            "chain": {"cuts": [{"operation": "write", "trace_sequence": 0, "corpus_key": k0}]},
        },
    }
    replay_rec = {
        "entry_id": id0,
        "status": "replayed",
        "resolved_keys": [k0],
        "resolutions": [{"status": "exact", "observed_key": k0}],
    }

    # 1) Exploration-only publish-shard names the validated delta & discovery count (not "added 0").
    d1_path = tmp_path / "working.yaml.shard-1.delta.yaml"
    chain_corpus.write_delta_atomic(
        d1_path, _signed_delta(base, [disc_row], [], shard_index=1, shard_count=2)
    )
    sum_exp = tmp_path / "exp_summary.json"
    rc_exp = tardigrade_cli.main([
        "corpus", "publish-shard", str(d1_path),
        "--working", str(working),
        "--exploration-only",
        "--summary", str(sum_exp),
    ])
    assert rc_exp == 0
    out_exp = capsys.readouterr().out
    assert str(d1_path) in out_exp
    assert "discoveries 1" in out_exp
    exp_json = json.loads(sum_exp.read_text(encoding="utf-8"))
    assert exp_json["status"] == "validated_exploration_shard"
    assert exp_json["retired"] == []
    assert exp_json["retired_ids"] == []

    # 2) Clean replay publish-shard removes stale .rejected.yaml beside --output.
    d0_path = tmp_path / "working.yaml.shard-0.delta.yaml"
    chain_corpus.write_delta_atomic(
        d0_path, _signed_delta(base, [replay_row], [replay_rec], shard_index=0, shard_count=2)
    )
    out_pub = tmp_path / "published.yaml"
    stale_rej = tmp_path / "published.rejected.yaml"
    stale_rej.write_text("stale\n", encoding="utf-8")
    sum_pub = tmp_path / "pub_summary.json"
    rc_pub = tardigrade_cli.main([
        "corpus", "publish-shard", str(d0_path),
        "--working", str(working),
        "--output", str(out_pub),
        "--summary", str(sum_pub),
    ])
    assert rc_pub == 0
    assert not stale_rej.exists()
    pub_json = json.loads(sum_pub.read_text(encoding="utf-8"))
    assert pub_json["status"] == "published"
    assert pub_json["retired"] == []
    assert pub_json["retired_ids"] == []

    # 3) Standalone corpus merge without --working or --profile writes the full summary shape.
    out_standalone = tmp_path / "standalone.yaml"
    sum_standalone = tmp_path / "standalone_summary.json"
    rc_merge = tardigrade_cli.main([
        "corpus", "merge", str(d0_path), str(d1_path),
        "--output", str(out_standalone),
        "--summary", str(sum_standalone),
    ])
    assert rc_merge == 0
    standalone_json = json.loads(sum_standalone.read_text(encoding="utf-8"))
    assert standalone_json["status"] == "published"
    assert "added" in standalone_json
    assert "kept" in standalone_json
    assert "retired" in standalone_json and isinstance(standalone_json["retired"], list)
    assert "retired_ids" in standalone_json and isinstance(standalone_json["retired_ids"], list)
    assert standalone_json["refused"] == []
    assert "merge_summary" in standalone_json


def test_item310_corpus_supersede_refusal_writes_summary_and_exits_1(tmp_path: Path) -> None:
    k0 = _key("fn_existing", 0)
    k_new = _key("fn_replacement", 1)
    id0 = chain_corpus.entry_id([k0])
    base = {
        "schema_version": 1,
        "entries": [
            {
                "id": id0,
                "keys": [k0],
                "purposes": ["failure"],
                "last_outcome": "fail",
                "last_classification": "fails_the_same_way",
            }
        ],
        "retired": [],
    }
    working = tmp_path / "working.yaml"
    output = tmp_path / "out.yaml"
    chain_corpus.write_corpus_atomic(working, base)
    keys_file = tmp_path / "keys.yaml"
    keys_file.write_text(yaml.safe_dump({"keys": [k_new]}), encoding="utf-8")
    summary_path = tmp_path / "supersede_refused.json"

    # Non-not_found entry without --force is refused by supersede_corpus_entry (ChainCorpusError).
    rc = tardigrade_cli.main([
        "corpus", "supersede",
        "--working", str(working),
        "--output", str(output),
        "--entry", id0,
        "--by-keys", str(keys_file),
        "--reason", "firmware refactored",
        "--summary", str(summary_path),
    ])
    assert rc == 1
    assert not output.exists()
    assert summary_path.is_file()
    refused = json.loads(summary_path.read_text(encoding="utf-8"))
    assert refused["status"] == "refused"
    assert len(refused["refused"]) == 1
    assert refused["refused"][0]["rule"] in chain_corpus.CORPUS_REFUSAL_RULES
    assert refused["refused"][0]["reason"]
