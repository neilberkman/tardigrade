"""Acceptance tests for libyaml C loader/dumper acceleration in chain_corpus (item 206)."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
for _p in (str(ROOT), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import chain_corpus
from tardigrade import cli as tardigrade_cli


def _key(function: str = "apply_update", index: int = 0, occurrence: int = 1) -> Dict[str, Any]:
    return {
        "kind": "write",
        "function": function,
        "call_chain": ["main", "ota_run", function],
        "target": {"range": "exec", "offset": index * 4},
        "occurrence": occurrence,
        "index_hint": index,
    }


def _discovery_row(
    keys: List[Dict[str, Any]],
    *,
    outcome: str = "no_boot",
    state_id: str = "1" * 64,
) -> Dict[str, Any]:
    return {
        "fault_at": keys[0]["index_hint"],
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": outcome,
        "recovery_state_search": {
            "state_identity": state_id,
            "chain": {
                "cuts": [
                    {"operation": "write", "trace_sequence": k["index_hint"], "corpus_key": k}
                    for k in keys
                ]
            },
        },
    }


def _replay_row(
    keys: List[Dict[str, Any]],
    *,
    entry_id_value: str,
    outcome: str = "no_boot",
    state_id: str = "2" * 64,
) -> Dict[str, Any]:
    return {
        "fault_at": keys[0]["index_hint"],
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": outcome,
        "corpus_replay_step": True,
        "corpus_replay": {
            "entry_id": entry_id_value,
            "final": True,
            "resolutions": [{"status": "exact", "observed_key": k} for k in keys],
        },
        "recovery_state_search": {
            "state_identity": state_id,
            "chain": {
                "cuts": [
                    {"operation": "write", "trace_sequence": k["index_hint"], "corpus_key": k}
                    for k in keys
                ]
            },
        },
    }


def _sample_corpus() -> Dict[str, Any]:
    base = chain_corpus.empty_corpus()
    base["entries"].append(chain_corpus.seed_entry("w[5] -> w[6]"))
    rows = [
        _discovery_row([_key("apply_update", 0), _key("commit_trailer", 1)], outcome="no_boot", state_id="a" * 64),
        _discovery_row([_key("erase_sector", 2)], outcome="success", state_id="b" * 64),
    ]
    updated, _ = chain_corpus.update_corpus(base, rows, [])
    return updated


def _sample_provenance(shard_index: int, shard_count: int = 2) -> Dict[str, Any]:
    return {
        "firmware_sha256": "a" * 64,
        "campaign_sha256": "b" * 64,
        "shard_index": shard_index,
        "shard_count": shard_count,
        "producer_run_id": f"{shard_index + 1}" * 32,
        "audit": {
            "status": "passed",
            "report_sha256": "c" * 64,
        },
    }


def _finalize_delta(delta: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(delta)
    out["provenance"]["audit"]["delta_sha256"] = chain_corpus.delta_payload_sha256(out)
    return out


def test_c_loader_and_pure_loader_return_equal_objects_for_corpora_and_deltas(
    tmp_path: Path, monkeypatch
):
    """Item 206 AT1: CSafeLoader and SafeLoader return equal objects for corpus and delta fixtures."""
    if getattr(yaml, "__with_libyaml__", False):
        assert chain_corpus._YAML_SAFE_LOADER is yaml.CSafeLoader
        assert chain_corpus._YAML_DELTA_DUMPER is yaml.CSafeDumper

    corpora = [chain_corpus.empty_corpus(), _sample_corpus()]
    for idx, corpus in enumerate(corpora):
        c_path = tmp_path / f"corpus_{idx}.yaml"
        c_path.write_text(chain_corpus.corpus_text(corpus), encoding="utf-8")

        monkeypatch.setattr(chain_corpus, "_YAML_SAFE_LOADER", yaml.SafeLoader)
        loaded_py = chain_corpus.load_corpus(c_path)

        if hasattr(yaml, "CSafeLoader"):
            monkeypatch.setattr(chain_corpus, "_YAML_SAFE_LOADER", yaml.CSafeLoader)
            loaded_c = chain_corpus.load_corpus(c_path)
            assert loaded_c == loaded_py

    base = _sample_corpus()
    delta_full = _finalize_delta(
        chain_corpus.make_delta(
            base,
            [_discovery_row([_key("write_header", 4)], outcome="no_boot", state_id="d" * 64)],
            [],
            provenance=_sample_provenance(1, 2),
        )
    )
    delta_pending = chain_corpus.make_delta(
        base,
        [],
        [],
        provenance={
            "firmware_sha256": "0" * 64,
            "campaign_sha256": "0" * 64,
            "shard_index": 1,
            "shard_count": 2,
            "producer_run_id": "9" * 32,
            "audit": {"status": "pending"},
        },
    )
    for idx, delta in enumerate((delta_full, delta_pending)):
        d_path = tmp_path / f"delta_{idx}.yaml"
        d_path.write_text(chain_corpus.delta_text(delta), encoding="utf-8")

        monkeypatch.setattr(chain_corpus, "_YAML_SAFE_LOADER", yaml.SafeLoader)
        loaded_py = chain_corpus.load_delta(d_path)

        if hasattr(yaml, "CSafeLoader"):
            monkeypatch.setattr(chain_corpus, "_YAML_SAFE_LOADER", yaml.CSafeLoader)
            loaded_c = chain_corpus.load_delta(d_path)
            assert loaded_c == loaded_py


def test_corpus_text_remains_byte_identical_for_committed_corpora():
    """Item 206 AT2: corpus_text() output is byte-identical to pure yaml.safe_dump for every corpus fixture."""
    for corpus in (chain_corpus.empty_corpus(), _sample_corpus()):
        normalized = chain_corpus.normalize_corpus(dict(corpus))
        expected = yaml.safe_dump(
            chain_corpus._plain(normalized),
            sort_keys=False,
            default_flow_style=False,
            allow_unicode=False,
            width=1000,
        )
        assert chain_corpus.corpus_text(corpus) == expected


def test_delta_writer_round_trip_through_publish_shard_matches_pure_dumper(
    tmp_path: Path, monkeypatch
):
    """Item 206 AT3: delta written by new writer publishes to the exact same corpus file and summary as pure SafeDumper."""
    base_init = chain_corpus.empty_corpus()
    base, _ = chain_corpus.update_corpus(
        base_init,
        [
            _discovery_row([_key("apply_update", 0), _key("commit_trailer", 1)], outcome="no_boot", state_id="a" * 64),
            _discovery_row([_key("erase_sector", 2)], outcome="success", state_id="b" * 64),
        ],
        [],
    )
    replay_rows = [
        _replay_row(
            entry["keys"],
            entry_id_value=entry["id"],
            outcome="no_boot",
            state_id=f"{idx + 1}" * 64,
        )
        for idx, entry in enumerate(base["entries"])
    ]
    replay_records = [
        {
            "entry_id": entry["id"],
            "status": "replayed",
            "resolved_keys": list(entry["keys"]),
            "resolutions": [{"status": "exact", "observed_key": k} for k in entry["keys"]],
        }
        for entry in base["entries"]
    ]
    delta_0 = _finalize_delta(
        chain_corpus.make_delta(
            base, replay_rows, replay_records, provenance=_sample_provenance(0, 2)
        )
    )
    delta_1 = _finalize_delta(
        chain_corpus.make_delta(
            base,
            [_discovery_row([_key("swap_move", 7)], outcome="no_boot", state_id="e" * 64)],
            [],
            provenance=_sample_provenance(1, 2),
        )
    )

    def _run_publish(tag: str, dumper) -> tuple[bytes, Dict[str, Any]]:
        run_dir = tmp_path / tag
        run_dir.mkdir()
        corpus_path = run_dir / "ledger.yaml"
        corpus_path.write_text(chain_corpus.corpus_text(base), encoding="utf-8")
        d0_path = run_dir / "ledger.yaml.shard-0.delta.yaml"
        d1_path = run_dir / "ledger.yaml.shard-1.delta.yaml"
        summary_path = run_dir / "summary.json"

        monkeypatch.setattr(chain_corpus, "_YAML_DELTA_DUMPER", dumper)
        chain_corpus.write_delta_atomic(d0_path, delta_0)
        chain_corpus.write_delta_atomic(d1_path, delta_1)

        rc = tardigrade_cli.main(
            [
                "corpus",
                "publish-shard",
                "--working",
                str(corpus_path),
                "--output",
                str(corpus_path),
                "--summary",
                str(summary_path),
                str(d0_path),
                str(d1_path),
            ]
        )
        assert rc == 0
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        summary.pop("output_path", None)
        summary.pop("working_path", None)
        summary.pop("delta_paths", None)
        return corpus_path.read_bytes(), summary

    pure_bytes, pure_summary = _run_publish("pure_dumper", yaml.SafeDumper)
    accel_dumper = (
        yaml.CSafeDumper
        if getattr(yaml, "__with_libyaml__", False) and hasattr(yaml, "CSafeDumper")
        else yaml.SafeDumper
    )
    accel_bytes, accel_summary = _run_publish("c_dumper", accel_dumper)

    assert accel_bytes == pure_bytes
    assert accel_summary == pure_summary
