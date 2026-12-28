# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
import sys
import textwrap
from pathlib import Path
from typing import Any, Dict, List

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from chain_corpus import (  # noqa: E402
    delta_payload_sha256,
    empty_corpus,
    entry_id,
    load_corpus,
    make_delta,
    write_corpus_atomic,
    write_delta_atomic,
)
from tardigrade import cli  # noqa: E402


def _key(function: str, index: int, occurrence: int = 1) -> Dict[str, Any]:
    return {
        "kind": "write",
        "function": function,
        "call_chain": ["caller"],
        "target": {"range": "exec", "offset": index * 4},
        "occurrence": occurrence,
        "index_hint": index,
    }


def _replay_row(
    keys: List[Dict[str, Any]],
    *,
    entry_id_value: str,
    outcome: str = "no_boot",
    state_id: str = "a" * 64,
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
                    {
                        "operation": "write",
                        "trace_sequence": k["index_hint"],
                        "corpus_key": k,
                    }
                    for k in keys
                ]
            },
        },
    }


def _discovery_row(
    keys: List[Dict[str, Any]],
    *,
    outcome: str = "no_boot",
    state_id: str,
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
                    {
                        "operation": "write",
                        "trace_sequence": k["index_hint"],
                        "corpus_key": k,
                    }
                    for k in keys
                ]
            },
        },
    }


def _signed_delta(
    base: Dict[str, Any],
    rows: List[Dict[str, Any]],
    replay_records: List[Dict[str, Any]],
    *,
    shard_index: int,
    shard_count: int = 3,
    firmware_sha: str = "1" * 64,
    campaign_sha: str = "2" * 64,
    audit_status: str = "passed",
) -> Dict[str, Any]:
    delta = make_delta(base, rows, replay_records)
    prov: Dict[str, Any] = {
        "firmware_sha256": firmware_sha,
        "campaign_sha256": campaign_sha,
        "shard_index": shard_index,
        "shard_count": shard_count,
        "producer_run_id": "run-{}".format(shard_index),
        "audit": {"status": audit_status},
    }
    if audit_status in ("passed", "failed"):
        prov["audit"]["report_sha256"] = "3" * 64
    delta["provenance"] = prov
    if audit_status == "passed":
        delta["provenance"]["audit"]["delta_sha256"] = delta_payload_sha256(delta)
    return delta


def _write_profile(tmp_path: Path, corpus_path: Path, *, shard_count: int = 3) -> Path:
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        textwrap.dedent(
            f"""
            schema_version: 1
            name: siblings_test
            description: test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: {{ start: 0x20000000, end: 0x20020000 }}
              write_granularity: 4
              slots:
                exec: {{ base: 0x10000000, size: 0x1000 }}
                staging: {{ base: 0x10001000, size: 0x1000 }}
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            fault_sweep:
              evaluation_mode: execute
              phase2_fault:
                enabled: true
                state_search:
                  enabled: true
                  shard_count: {shard_count}
                  corpus:
                    path: {corpus_path}
                    replay_shard: 0
            expect:
              should_find_issues: false
            """
        ).lstrip(),
        encoding="utf-8",
    )
    return profile_path


def _base_with_one_entry():
    orig_key = _key("store_write", 0)
    orig_id = entry_id([orig_key])
    base = {
        "schema_version": 1,
        "entries": [
            {
                "id": orig_id,
                "keys": [orig_key],
                "purposes": ["failure"],
                "last_outcome": "fail",
                "signature": {"outcome": "no_boot", "issue_reasons": ["boot_outcome"]},
            }
        ],
        "retired": [],
    }
    return base, orig_key, orig_id


def _replay_record(orig_id: str, orig_key: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "entry_id": orig_id,
        "status": "replayed",
        "resolved_keys": [orig_key],
        "resolutions": [{"status": "exact", "observed_key": orig_key}],
    }


def test_siblings_publishes_compatible_and_skips_firmware_mismatch(tmp_path: Path) -> None:
    """Acceptance test 1: reproduction publishes shards 0 and 1, skips shard 2 with firmware_mismatch."""
    corpus_path = tmp_path / "ledger.yaml"
    base, orig_key, orig_id = _base_with_one_entry()
    write_corpus_atomic(corpus_path, base)
    profile_path = _write_profile(tmp_path, corpus_path, shard_count=3)

    d1_key_a = _key("disc_a", 1)
    d1_key_b = _key("disc_b", 2)
    d1_id_a = entry_id([d1_key_a])
    d1_id_b = entry_id([d1_key_b])

    delta0 = _signed_delta(
        base,
        [_replay_row([orig_key], entry_id_value=orig_id)],
        [_replay_record(orig_id, orig_key)],
        shard_index=0,
        shard_count=3,
    )
    delta1 = _signed_delta(
        base,
        [
            _discovery_row([d1_key_a], state_id="b" * 64),
            _discovery_row([d1_key_b], state_id="c" * 64),
        ],
        [],
        shard_index=1,
        shard_count=3,
    )
    delta2_old_fw = _signed_delta(
        base,
        [_discovery_row([_key("stale_disc", 9)], state_id="d" * 64)],
        [],
        shard_index=2,
        shard_count=3,
        firmware_sha="9" * 64,
    )

    p0 = tmp_path / "ledger.yaml.shard-0.delta.yaml"
    p1 = tmp_path / "ledger.yaml.shard-1.delta.yaml"
    p2 = tmp_path / "ledger.yaml.shard-2.delta.yaml"
    write_delta_atomic(p0, delta0)
    write_delta_atomic(p1, delta1)
    write_delta_atomic(p2, delta2_old_fw)

    summary_path = tmp_path / "summary.json"
    rc = cli.main([
        "corpus", "publish-shard", str(p0),
        "--profile", str(profile_path),
        "--siblings",
        "--summary", str(summary_path),
    ])
    assert rc == 0

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["status"] == "published"
    assert summary["skipped_siblings"] == [
        {"path": str(p2), "reason": "firmware_mismatch"}
    ]
    published_ids = {entry["id"] for entry in load_corpus(corpus_path)["entries"]}
    assert {orig_id, d1_id_a, d1_id_b} == published_ids


def test_siblings_skips_pending_marker_as_audit_not_passed(tmp_path: Path) -> None:
    """Acceptance test 2: pending marker sibling (with 0*64 firmware/campaign) is skipped with audit_not_passed."""
    corpus_path = tmp_path / "ledger.yaml"
    base, orig_key, orig_id = _base_with_one_entry()
    write_corpus_atomic(corpus_path, base)
    profile_path = _write_profile(tmp_path, corpus_path, shard_count=2)

    delta0 = _signed_delta(
        base,
        [_replay_row([orig_key], entry_id_value=orig_id)],
        [_replay_record(orig_id, orig_key)],
        shard_index=0,
        shard_count=2,
    )
    pending1 = _signed_delta(
        base,
        [],
        [],
        shard_index=1,
        shard_count=2,
        firmware_sha="0" * 64,
        campaign_sha="0" * 64,
        audit_status="pending",
    )

    p0 = tmp_path / "ledger.yaml.shard-0.delta.yaml"
    p1 = tmp_path / "ledger.yaml.shard-1.delta.yaml"
    write_delta_atomic(p0, delta0)
    write_delta_atomic(p1, pending1)

    summary_path = tmp_path / "summary.json"
    rc = cli.main([
        "corpus", "publish-shard", str(p0),
        "--profile", str(profile_path),
        "--siblings",
        "--summary", str(summary_path),
    ])
    assert rc == 0

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["status"] == "published"
    assert summary["skipped_siblings"] == [
        {"path": str(p1), "reason": "audit_not_passed"}
    ]


def test_siblings_from_exploration_shard_pulls_in_passed_replay_shard(
    tmp_path: Path,
) -> None:
    """Acceptance test 3: exploration shard 1 with --siblings finds passed replay shard 0 and publishes both."""
    corpus_path = tmp_path / "ledger.yaml"
    base, orig_key, orig_id = _base_with_one_entry()
    write_corpus_atomic(corpus_path, base)
    profile_path = _write_profile(tmp_path, corpus_path, shard_count=2)

    disc_key = _key("explore_find", 3)
    disc_id = entry_id([disc_key])

    delta0 = _signed_delta(
        base,
        [_replay_row([orig_key], entry_id_value=orig_id)],
        [_replay_record(orig_id, orig_key)],
        shard_index=0,
        shard_count=2,
    )
    delta1 = _signed_delta(
        base,
        [_discovery_row([disc_key], state_id="e" * 64)],
        [],
        shard_index=1,
        shard_count=2,
    )

    p0 = tmp_path / "ledger.yaml.shard-0.delta.yaml"
    p1 = tmp_path / "ledger.yaml.shard-1.delta.yaml"
    write_delta_atomic(p0, delta0)
    write_delta_atomic(p1, delta1)

    summary_path = tmp_path / "summary.json"
    rc = cli.main([
        "corpus", "publish-shard", str(p1),
        "--profile", str(profile_path),
        "--siblings",
        "--summary", str(summary_path),
    ])
    assert rc == 0

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["status"] == "published"
    assert summary["skipped_siblings"] == []
    published_ids = {entry["id"] for entry in load_corpus(corpus_path)["entries"]}
    assert {orig_id, disc_id} == published_ids


def test_siblings_from_exploration_shard_without_replay_sibling_validates_only(
    tmp_path: Path,
) -> None:
    """Acceptance test 4: exploration shard 1 with --siblings and no replay sibling validates as exploration-only."""
    corpus_path = tmp_path / "ledger.yaml"
    base, orig_key, orig_id = _base_with_one_entry()
    write_corpus_atomic(corpus_path, base)
    original_bytes = corpus_path.read_bytes()
    profile_path = _write_profile(tmp_path, corpus_path, shard_count=2)

    disc_key = _key("explore_only", 4)
    delta1 = _signed_delta(
        base,
        [_discovery_row([disc_key], state_id="f" * 64)],
        [],
        shard_index=1,
        shard_count=2,
    )
    p1 = tmp_path / "ledger.yaml.shard-1.delta.yaml"
    write_delta_atomic(p1, delta1)

    summary_path = tmp_path / "summary.json"
    rc = cli.main([
        "corpus", "publish-shard", str(p1),
        "--profile", str(profile_path),
        "--siblings",
        "--summary", str(summary_path),
    ])
    assert rc == 0

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["status"] == "validated_exploration_shard"
    assert summary["skipped_siblings"] == []
    assert corpus_path.read_bytes() == original_bytes


def test_siblings_classifies_all_exclusion_reasons_and_without_flag_unchanged(
    tmp_path: Path,
) -> None:
    """Checks campaign_mismatch, base_mismatch, shard_count_mismatch, filename_shard_mismatch, and non---siblings parity."""
    corpus_path = tmp_path / "ledger.yaml"
    base, orig_key, orig_id = _base_with_one_entry()
    write_corpus_atomic(corpus_path, base)
    profile_path = _write_profile(tmp_path, corpus_path, shard_count=6)

    delta0 = _signed_delta(
        base,
        [_replay_row([orig_key], entry_id_value=orig_id)],
        [_replay_record(orig_id, orig_key)],
        shard_index=0,
        shard_count=6,
    )
    delta1_campaign = _signed_delta(
        base, [], [], shard_index=1, shard_count=6, campaign_sha="c" * 64
    )
    delta2_base = _signed_delta(
        empty_corpus(), [], [], shard_index=2, shard_count=6
    )
    delta3_count = _signed_delta(
        base, [], [], shard_index=3, shard_count=4
    )
    delta4_filename = _signed_delta(
        base, [], [], shard_index=5, shard_count=6
    )
    delta5_failed = _signed_delta(
        base, [], [], shard_index=5, shard_count=6, audit_status="failed"
    )

    p0 = tmp_path / "ledger.yaml.shard-0.delta.yaml"
    p1 = tmp_path / "ledger.yaml.shard-1.delta.yaml"
    p2 = tmp_path / "ledger.yaml.shard-2.delta.yaml"
    p3 = tmp_path / "ledger.yaml.shard-3.delta.yaml"
    p4 = tmp_path / "ledger.yaml.shard-4.delta.yaml"
    p5 = tmp_path / "ledger.yaml.shard-5.delta.yaml"
    # Unrelated corpus prefix in the same directory must be ignored completely.
    other = tmp_path / "other.yaml.shard-1.delta.yaml"
    for path, d in [
        (p0, delta0),
        (p1, delta1_campaign),
        (p2, delta2_base),
        (p3, delta3_count),
        (p4, delta4_filename),
        (p5, delta5_failed),
        (other, delta1_campaign),
    ]:
        write_delta_atomic(path, d)

    # Without --siblings: summary has no skipped_siblings key and publishes shard 0 alone.
    summary_plain = tmp_path / "summary_plain.json"
    out_plain = tmp_path / "out_plain.yaml"
    assert cli.main([
        "corpus", "publish-shard", str(p0),
        "--profile", str(profile_path),
        "--output", str(out_plain),
        "--summary", str(summary_plain),
    ]) == 0
    plain = json.loads(summary_plain.read_text(encoding="utf-8"))
    assert "skipped_siblings" not in plain

    # With --siblings: classifies every incompatible sibling cleanly.
    summary_sibs = tmp_path / "summary_sibs.json"
    assert cli.main([
        "corpus", "publish-shard", str(p0),
        "--profile", str(profile_path),
        "--siblings",
        "--summary", str(summary_sibs),
    ]) == 0
    sibs = json.loads(summary_sibs.read_text(encoding="utf-8"))
    assert sibs["status"] == "published"
    assert sibs["skipped_siblings"] == [
        {"path": str(p1), "reason": "campaign_mismatch"},
        {"path": str(p2), "reason": "base_mismatch"},
        {"path": str(p3), "reason": "shard_count_mismatch"},
        {"path": str(p4), "reason": "filename_shard_mismatch"},
        {"path": str(p5), "reason": "audit_not_passed"},
    ]

    # Passing multiple deltas with --siblings is rejected cleanly.
    with pytest.raises(SystemExit) as excinfo:
        cli.main([
            "corpus", "publish-shard", str(p0), str(p1),
            "--profile", str(profile_path),
            "--siblings",
        ])
    assert excinfo.value.code == 2


def _write_profile_with_output(
    tmp_path: Path, corpus_path: Path, output_path: Path, *, shard_count: int = 3
) -> Path:
    profile_path = tmp_path / "profile_out.yaml"
    profile_path.write_text(
        textwrap.dedent(
            f"""
            schema_version: 1
            name: siblings_output_test
            description: test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: {{ start: 0x20000000, end: 0x20020000 }}
              write_granularity: 4
              slots:
                exec: {{ base: 0x10000000, size: 0x1000 }}
                staging: {{ base: 0x10001000, size: 0x1000 }}
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            fault_sweep:
              evaluation_mode: execute
              phase2_fault:
                enabled: true
                state_search:
                  enabled: true
                  shard_count: {shard_count}
                  corpus:
                    path: {corpus_path}
                    output_path: {output_path}
                    replay_shard: 0
            expect:
              should_find_issues: false
            """
        ).lstrip(),
        encoding="utf-8",
    )
    return profile_path


def test_publish_shard_reports_output_before_new_in_output_and_siblings(
    tmp_path: Path,
) -> None:
    """Item 224 AT1, AT2, AT3: output_before, new_in_output, and per-sibling breakdown."""
    ledger_path = tmp_path / "ledger.yaml"
    out_path = tmp_path / "out.yaml"
    base, orig_key, orig_id = _base_with_one_entry()
    write_corpus_atomic(ledger_path, base)
    profile_path = _write_profile_with_output(
        tmp_path, ledger_path, out_path, shard_count=3
    )

    key_x = _key("find_x", 1)
    id_x = entry_id([key_x])
    key_y = _key("find_y", 2)
    id_y = entry_id([key_y])

    d0 = _signed_delta(
        base,
        [_replay_row([orig_key], entry_id_value=orig_id)],
        [_replay_record(orig_id, orig_key)],
        shard_index=0,
        shard_count=3,
    )
    d1 = _signed_delta(
        base,
        [_discovery_row([key_x], state_id="1" * 64)],
        [],
        shard_index=1,
        shard_count=3,
    )
    d2 = _signed_delta(
        base,
        [_discovery_row([key_y], state_id="2" * 64)],
        [],
        shard_index=2,
        shard_count=3,
    )

    p0 = tmp_path / "out.yaml.shard-0.delta.yaml"
    p1 = tmp_path / "out.yaml.shard-1.delta.yaml"
    p2 = tmp_path / "out.yaml.shard-2.delta.yaml"
    write_delta_atomic(p0, d0)

    # Step 1 (AT2): publish shard 0 into a fresh (absent) output.
    s0_path = tmp_path / "s0.json"
    assert cli.main([
        "corpus", "publish-shard", str(p0),
        "--siblings",
        "--profile", str(profile_path),
        "--summary", str(s0_path),
    ]) == 0
    s0 = json.loads(s0_path.read_text(encoding="utf-8"))
    assert s0["output_before"] == []
    assert s0["discoveries"] == []
    assert s0["new_in_output"] == s0["discoveries"] == []

    # Step 2: shard 1 finishes with discovery X and publishes with --siblings.
    write_delta_atomic(p1, d1)
    s1_path = tmp_path / "s1.json"
    assert cli.main([
        "corpus", "publish-shard", str(p1),
        "--siblings",
        "--profile", str(profile_path),
        "--summary", str(s1_path),
    ]) == 0
    s1 = json.loads(s1_path.read_text(encoding="utf-8"))
    assert s1["output_before"] == [orig_id]
    assert s1["discoveries"] == [id_x]
    assert s1["new_in_output"] == [id_x]

    # Step 3 (AT1): shard 2 finishes with discovery Y and publishes with --siblings.
    write_delta_atomic(p2, d2)
    s2_path = tmp_path / "s2.json"
    assert cli.main([
        "corpus", "publish-shard", str(p2),
        "--siblings",
        "--profile", str(profile_path),
        "--summary", str(s2_path),
    ]) == 0
    s2 = json.loads(s2_path.read_text(encoding="utf-8"))
    assert s2["discoveries"] == sorted([id_x, id_y])
    assert s2["output_before"] == sorted([orig_id, id_x])
    assert id_x in s2["output_before"]
    assert s2["new_in_output"] == [id_y]
    by_shard = {item["shard_index"]: item for item in s2["siblings"]}
    assert by_shard[0]["discoveries"] == []
    assert by_shard[1]["discoveries"] == [id_x]
    assert by_shard[1]["already_in_output"] == [id_x]
    assert by_shard[1]["new_in_output"] == []
    assert by_shard[2]["discoveries"] == [id_y]
    assert by_shard[2]["already_in_output"] == []
    assert by_shard[2]["new_in_output"] == [id_y]

    # AT2 (single shard with discovery into fresh output): new_in_output == discoveries.
    fresh_out = tmp_path / "fresh_out.yaml"
    fresh_s = tmp_path / "fresh_s.json"
    d_single = _signed_delta(
        base,
        [_replay_row([orig_key], entry_id_value=orig_id), _discovery_row([key_x], state_id="3" * 64)],
        [_replay_record(orig_id, orig_key)],
        shard_index=0,
        shard_count=2,
    )
    p_single = tmp_path / "single.shard-0.delta.yaml"
    write_delta_atomic(p_single, d_single)
    assert cli.main([
        "corpus", "publish-shard", str(p_single),
        "--working", str(ledger_path),
        "--output", str(fresh_out),
        "--summary", str(fresh_s),
    ]) == 0
    fresh_summary = json.loads(fresh_s.read_text(encoding="utf-8"))
    assert fresh_summary["output_before"] == []
    assert fresh_summary["discoveries"] == [id_x]
    assert fresh_summary["new_in_output"] == fresh_summary["discoveries"] == [id_x]
    assert "siblings" not in fresh_summary

    # AT3: publishing shard 2 alone (no siblings) into the output shard 1 wrote has new_in_output: [Y].
    alone_dir = tmp_path / "alone"
    alone_dir.mkdir()
    out_after_s1 = alone_dir / "out_after_s1.yaml"
    write_corpus_atomic(
        out_after_s1,
        {
            "schema_version": 1,
            "entries": [
                base["entries"][0],
                {"id": id_x, "keys": [key_x], "purposes": ["failure"]},
            ],
            "retired": [],
        },
    )
    p2_alone = alone_dir / "out_after_s1.yaml.shard-2.delta.yaml"
    write_delta_atomic(p2_alone, d2)
    s2_alone_path = alone_dir / "s2_alone.json"
    profile_alone = _write_profile_with_output(
        alone_dir, ledger_path, out_after_s1, shard_count=3
    )
    assert cli.main([
        "corpus", "publish-shard", str(p2_alone),
        "--profile", str(profile_alone),
        "--summary", str(s2_alone_path),
    ]) == 0
    s2_alone = json.loads(s2_alone_path.read_text(encoding="utf-8"))
    assert s2_alone["output_before"] == sorted([orig_id, id_x])
    assert s2_alone["new_in_output"] == [id_y]
    assert "siblings" not in s2_alone
