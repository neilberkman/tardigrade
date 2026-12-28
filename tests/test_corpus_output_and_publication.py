"""Tests for Item 134: non-mutating corpus output, publish-shard, filename-vs-provenance verification, strict replay_only defaults, and stale artifact cleanup."""

from __future__ import annotations

import json
import os
import stat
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

import audit_bootloader
from chain_corpus import (
    CorpusPublishRefused,
    corpus_text,
    delta_payload_sha256,
    empty_corpus,
    entry_id,
    load_corpus,
    make_delta,
    publish_deltas,
    write_corpus_atomic,
    write_delta_atomic,
)
from profile_loader import load_profile
from tardigrade import cli


def _write_profile(tmp_path: Path, body: str, name: str = "profile.yaml") -> Path:
    path = tmp_path / name
    path.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
    return path


def _key(function: str = "write_fn", index: int = 0, occurrence: int = 1) -> Dict[str, Any]:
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
                    {"operation": "write", "trace_sequence": k["index_hint"], "corpus_key": k}
                    for k in keys
                ]
            },
        },
    }


def _discovery_row(
    keys: List[Dict[str, Any]],
    *,
    outcome: str = "no_boot",
    state_id: str = "b" * 64,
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


def _signed_provenance(
    delta: Dict[str, Any],
    *,
    shard_index: int,
    shard_count: int = 2,
    firmware_sha: str = "1" * 64,
    campaign_sha: str = "2" * 64,
) -> Dict[str, Any]:
    prov = {
        "firmware_sha256": firmware_sha,
        "campaign_sha256": campaign_sha,
        "shard_index": shard_index,
        "shard_count": shard_count,
        "producer_run_id": "run-{}".format(shard_index),
        "audit": {
            "status": "passed",
            "report_sha256": "3" * 64,
        },
    }
    delta["provenance"] = prov
    delta["provenance"]["audit"]["delta_sha256"] = delta_payload_sha256(delta)
    return delta


def test_readonly_corpus_path_with_corpus_output_path_and_rejected_cleanup(tmp_path: Path) -> None:
    ro_dir = tmp_path / "readonly"
    ro_dir.mkdir()
    corpus_path = ro_dir / "committed.yaml"
    out_dir = tmp_path / "writable"
    out_corpus = out_dir / "updated.yaml"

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
    write_corpus_atomic(corpus_path, base)
    original_bytes = corpus_path.read_bytes()

    # Make corpus file read-only so any accidental write raises PermissionError.
    corpus_path.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    try:
        profile = load_profile(
            _write_profile(
                tmp_path,
                f"""
                schema_version: 1
                name: ro_corpus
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
                      corpus:
                        path: {corpus_path}
                        output_path: {out_corpus}
                        error_on_different_failure: true
                expect:
                  should_find_issues: false
                """,
            )
        )
        args = audit_bootloader.parse_args(
            ["--profile", str(tmp_path / "profile.yaml"), "--output", str(tmp_path / "report.json")]
        )
        robot_vars: List[str] = []
        ctx = audit_bootloader._chain_corpus_context(args, profile, REPO_ROOT, robot_vars)
        assert ctx is not None
        assert ctx["path"] == corpus_path.resolve()
        assert ctx["output_path"] == out_corpus.resolve()

        # First run triggers policy failure -> writes updated.rejected.yaml next to output_path.
        bad_row = _replay_row([orig_key], entry_id_value=orig_id, outcome="hard_fault")
        bad_row["recovery_state_search_summary"] = {
            "corpus": {
                "entries_available": 1,
                "entries_replayed": 1,
                "entries_not_found": 0,
                "entries_deferred": 0,
                "records": [
                    {
                        "entry_id": orig_id,
                        "status": "replayed",
                        "resolved_keys": [orig_key],
                        "resolutions": [{"status": "exact", "observed_key": orig_key}],
                    }
                ],
            }
        }
        report_fail, err_fail = audit_bootloader._finish_chain_corpus(ctx, profile, [bad_row])
        assert err_fail is not None
        rejected_file = out_corpus.with_name("updated.rejected.yaml")
        assert rejected_file.exists()
        assert not out_corpus.exists()
        assert corpus_path.read_bytes() == original_bytes

        # Second run passes cleanly -> writes output_path and cleans stale updated.rejected.yaml.
        new_key = _key("store_write_new", 3)
        good_replay = _replay_row([orig_key], entry_id_value=orig_id, outcome="no_boot")
        good_replay["recovery_state_search_summary"] = bad_row["recovery_state_search_summary"]
        disc = _discovery_row([new_key], outcome="no_boot", state_id="c" * 64)
        report_ok, err_ok = audit_bootloader._finish_chain_corpus(ctx, profile, [good_replay, disc])
        assert err_ok is None
        assert out_corpus.exists()
        assert not rejected_file.exists()
        assert corpus_path.read_bytes() == original_bytes
        updated = load_corpus(out_corpus)
        assert {e["id"] for e in updated["entries"]} == {orig_id, entry_id([new_key])}
        assert report_ok["output_file"] == "updated.yaml"
    finally:
        corpus_path.chmod(stat.S_IRUSR | stat.S_IWUSR)


def test_filename_vs_provenance_shard_mismatch_rejected(tmp_path: Path) -> None:
    k0 = _key("fn0", 0)
    e0 = entry_id([k0])
    base = {
        "schema_version": 1,
        "entries": [
            {
                "id": e0,
                "keys": [k0],
                "purposes": ["failure"],
                "last_outcome": "fail",
                "signature": {"outcome": "no_boot", "issue_reasons": ["boot_outcome"]},
            }
        ],
        "retired": [],
    }
    working = tmp_path / "store.yaml"
    write_corpus_atomic(working, base)

    # Create a valid shard-1 delta, but name it .shard-0.delta.yaml!
    r0 = _replay_row([k0], entry_id_value=e0, outcome="no_boot")
    rec0 = {
        "entry_id": e0,
        "status": "replayed",
        "resolved_keys": [k0],
        "resolutions": [{"status": "exact", "observed_key": k0}],
    }
    delta1 = _signed_provenance(make_delta(base, [r0], [rec0], "success"), shard_index=1, shard_count=2)
    misnamed = tmp_path / "store.yaml.shard-0.delta.yaml"
    write_delta_atomic(misnamed, delta1)

    summary_json = tmp_path / "merge_summary.json"
    out = tmp_path / "merged.yaml"
    rc = cli.main([
        "corpus", "merge", str(misnamed),
        "--working", str(working),
        "--output", str(out),
        "--summary", str(summary_json),
    ])
    assert rc == 1
    assert not out.exists()
    summary = json.loads(summary_json.read_text(encoding="utf-8"))
    assert summary["status"] == "refused"
    assert any(
        item["rule"] == "filename_shard_mismatch"
        and item["filename_shard"] == 0
        and item["provenance_shard"] == 1
        for item in summary["refused"]
    )


def test_replay_only_defaults_error_on_deferred_and_refuses_plan_requires_recovery_trace(
    tmp_path: Path,
) -> None:
    corpus_path = tmp_path / "corpus.yaml"
    k0 = _key("fn0", 0)
    e0 = entry_id([k0])
    base = {
        "schema_version": 1,
        "entries": [
            {
                "id": e0,
                "keys": [k0],
                "purposes": ["failure"],
                "last_outcome": "fail",
                "signature": {"outcome": "no_boot", "issue_reasons": ["boot_outcome"]},
            }
        ],
        "retired": [],
    }
    write_corpus_atomic(corpus_path, base)

    # Omitted error_on_deferred defaults to True under replay_only: true.
    profile = load_profile(
        _write_profile(
            tmp_path,
            f"""
            schema_version: 1
            name: replay_only_default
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
                  replay_only: true
                  corpus:
                    path: {corpus_path}
            expect:
              should_find_issues: false
            """,
        )
    )
    assert profile.fault_sweep.phase2_fault.state_search.corpus.error_on_deferred is True

    # Explicit error_on_deferred: false is still respected.
    profile_explicit_false = load_profile(
        _write_profile(
            tmp_path,
            f"""
            schema_version: 1
            name: replay_only_explicit_false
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
                  replay_only: true
                  corpus:
                    path: {corpus_path}
                    error_on_deferred: false
            expect:
              should_find_issues: false
            """,
            name="profile_false.yaml",
        )
    )
    assert profile_explicit_false.fault_sweep.phase2_fault.state_search.corpus.error_on_deferred is False

    # Both budget_exhausted and plan_requires_recovery_trace refuse publication under replay_only.
    for bad_status in ("budget_exhausted", "plan_requires_recovery_trace"):
        ctx = {
            "path": corpus_path,
            "output_path": tmp_path / f"out_{bad_status}.yaml",
            "base": base,
            "config": profile.fault_sweep.phase2_fault.state_search.corpus,
            "file_sha256": audit_bootloader._chain_corpus_file_sha256(corpus_path),
            "input_sha256": audit_bootloader._chain_corpus_file_sha256(corpus_path),
        }
        rows = [
            {
                "recovery_state_search_summary": {
                    "corpus": {
                        "entries_available": 1,
                        "entries_replayed": 0,
                        "entries_not_found": 0,
                        "entries_deferred": 1,
                        "records": [{"entry_id": e0, "status": bad_status}],
                    }
                }
            }
        ]
        _rep, err = audit_bootloader._finish_chain_corpus(ctx, profile, rows)
        assert err is not None
        assert not (tmp_path / f"out_{bad_status}.yaml").exists()

    # publish_deltas refuses plan_requires_recovery_trace even when policy is empty.
    delta_plan = make_delta(
        base, [], [{"entry_id": e0, "status": "plan_requires_recovery_trace"}], "success"
    )
    with pytest.raises(CorpusPublishRefused) as exc:
        publish_deltas(base, [delta_plan], policy={})
    assert any(item["rule"] == "plan_requires_recovery_trace" for item in exc.value.report["refused"])


def test_discoveries_excludes_rekeyed_entries_and_publish_shard_supports_exploration(
    tmp_path: Path,
) -> None:
    # Existing entry with an old key that gets rekeyed on exact resolution, plus one truly new discovery.
    old_key = _key("old_fn", 0)
    new_rekey = _key("renamed_fn", 0)
    disc_key = _key("brand_new_crash", 5)

    old_id = entry_id([old_key])
    rekey_id = entry_id([new_rekey])
    disc_id = entry_id([disc_key])

    base = {
        "schema_version": 1,
        "entries": [
            {
                "id": old_id,
                "keys": [old_key],
                "purposes": ["failure"],
                "last_outcome": "fail",
                "signature": {"outcome": "no_boot", "issue_reasons": ["boot_outcome"]},
            }
        ],
        "retired": [],
    }
    working = tmp_path / "working.yaml"
    write_corpus_atomic(working, base)

    rekey_row = _replay_row([new_rekey], entry_id_value=old_id, outcome="no_boot", state_id="d" * 64)
    rekey_rec = {
        "entry_id": old_id,
        "status": "replayed",
        "resolved_keys": [new_rekey],
        "resolutions": [{"status": "exact", "observed_key": new_rekey}],
    }
    disc_row = _discovery_row([disc_key], outcome="no_boot", state_id="e" * 64)

    delta0 = _signed_provenance(
        make_delta(base, [rekey_row], [rekey_rec], "success"),
        shard_index=0,
        shard_count=2,
    )
    delta1 = _signed_provenance(
        make_delta(base, [disc_row], [], "success"),
        shard_index=1,
        shard_count=2,
    )
    merged, report = publish_deltas(
        base,
        [delta0, delta1],
        require_provenance=True,
        expected_shard_count=2,
        expected_replay_shard=0,
    )
    assert report["discoveries"] == [disc_id]
    assert report["rekeyed"] == [{"from_entry_id": old_id, "entry_id": rekey_id}]
    assert rekey_id not in report["discoveries"]
    assert {e["id"] for e in merged["entries"]} == {rekey_id, disc_id}

    # Test tardigrade corpus publish-shard for exploration-only shard 1.
    out_corpus = tmp_path / "out" / "published.yaml"
    profile_path = _write_profile(
        tmp_path,
        f"""
        schema_version: 1
        name: sharded_publish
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
              shard_count: 2
              shard_index: 1
              corpus:
                path: {working}
                output_path: {out_corpus}
                replay_shard: 0
        expect:
          should_find_issues: false
        """,
    )
    d0_path = tmp_path / "working.yaml.shard-0.delta.yaml"
    d1_path = tmp_path / "working.yaml.shard-1.delta.yaml"
    write_delta_atomic(d0_path, delta0)
    write_delta_atomic(d1_path, delta1)

    expl_summary = tmp_path / "expl_summary.json"
    rc_expl = cli.main([
        "corpus", "publish-shard", str(d1_path),
        "--profile", str(profile_path),
        "--repo-root", str(REPO_ROOT),
        "--summary", str(expl_summary),
    ])
    assert rc_expl == 0
    expl_data = json.loads(expl_summary.read_text(encoding="utf-8"))
    assert expl_data["status"] == "validated_exploration_shard"
    assert expl_data["discoveries"] == [disc_id]

    pub_summary = tmp_path / "pub_summary.json"
    rc_pub = cli.main([
        "corpus", "publish-shard", str(d0_path), str(d1_path),
        "--profile", str(profile_path),
        "--repo-root", str(REPO_ROOT),
        "--summary", str(pub_summary),
    ])
    assert rc_pub == 0
    assert out_corpus.exists()
    pub_data = json.loads(pub_summary.read_text(encoding="utf-8"))
    assert pub_data["status"] == "published"
    assert pub_data["discoveries"] == [disc_id]
    assert pub_data["rekeyed"] == [{"from_entry_id": old_id, "entry_id": rekey_id}]


def test_clear_stale_output_report_removes_prior_report(tmp_path: Path) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text('{"verdict": "PASS"}\n', encoding="utf-8")
    audit_bootloader._clear_stale_output_report(report_path)
    assert not report_path.exists()
    # Calling again when missing is a no-op.
    audit_bootloader._clear_stale_output_report(report_path)


def test_publish_shard_failed_output_write_leaves_refused_summary(tmp_path: Path) -> None:
    """Item 168 AT1: failed output replacement exits non-zero and never writes status=published."""
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    write_corpus_atomic(working, empty_corpus())
    delta0 = _signed_provenance(
        make_delta(empty_corpus(), [], [], "success"),
        shard_index=0,
        shard_count=2,
    )
    delta1 = _signed_provenance(
        make_delta(empty_corpus(), [], [], "success"),
        shard_index=1,
        shard_count=2,
    )
    d0_path = tmp_path / "working.yaml.shard-0.delta.yaml"
    d1_path = tmp_path / "working.yaml.shard-1.delta.yaml"
    write_delta_atomic(d0_path, delta0)
    write_delta_atomic(d1_path, delta1)

    profile_path = _write_profile(
        tmp_path,
        f"""
        schema_version: 1
        name: publish_fail_dir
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
              shard_count: 2
              shard_index: 0
              corpus:
                path: {working}
                replay_shard: 0
        expect:
          should_find_issues: false
        """,
    )
    existing_dir = tmp_path / "output_is_a_directory"
    existing_dir.mkdir()
    summary_path = tmp_path / "summary.json"

    rc = cli.main([
        "corpus", "publish-shard", str(d0_path), str(d1_path),
        "--profile", str(profile_path),
        "--repo-root", str(REPO_ROOT),
        "--output", str(existing_dir),
        "--summary", str(summary_path),
    ])
    assert rc != 0
    assert summary_path.exists()
    summary_data = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary_data["status"] == "refused"
    assert summary_data["status"] != "published"
    assert summary_data["refused"][0]["rule"] == "write_failed"


@pytest.mark.parametrize(
    ("command", "form"),
    [
        ("merge", "output_only"),
        ("merge", "working_and_output"),
        ("merge", "in_place"),
        ("publish-shard", "working_and_output"),
        ("publish-shard", "in_place"),
    ],
)
def test_corpus_commands_write_refused_summary_when_output_write_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str, form: str
) -> None:
    # The corpus writer stages a temporary file beside its target, named after
    # it. A file of this name can exist, but the longer temporary name exceeds
    # the file name limit, so replacing the target fails with OSError.
    unwritable_name = "c" * 240 + ".yaml"
    base = empty_corpus()
    delta_path = tmp_path / "chains.yaml.shard-0.delta.yaml"
    write_delta_atomic(
        delta_path,
        _signed_provenance(
            make_delta(base, [_discovery_row([_key("new_fn", 3)])], [], "success"),
            shard_index=0,
        ),
    )
    working = tmp_path / (
        unwritable_name if form == "in_place" else "working.yaml"
    )
    working.write_text(corpus_text(base), encoding="utf-8")
    working_before = working.read_bytes()
    output = working if form == "in_place" else tmp_path / unwritable_name
    arguments = []
    if form != "output_only":
        arguments += ["--working", str(working)]
    if form != "in_place":
        arguments += ["--output", str(output)]
    summary_path = tmp_path / "summary.json"

    rc = cli.main([
        "corpus", command, str(delta_path), *arguments,
        "--summary", str(summary_path),
    ])

    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("refused write_failed: ")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["status"] == "refused"
    assert [item["rule"] for item in summary["refused"]] == ["write_failed"]
    assert summary["added"] == []
    assert summary["discoveries"] == []
    assert working.read_bytes() == working_before
    if form != "in_place":
        assert not output.exists()


def test_publish_shard_concurrent_working_change_writes_refused_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 168 AT2: concurrent working-corpus modification writes status=refused, never published."""
    import chain_corpus
    from tardigrade import cli

    working = tmp_path / "working.yaml"
    write_corpus_atomic(working, empty_corpus())
    delta0 = _signed_provenance(
        make_delta(empty_corpus(), [], [], "success"),
        shard_index=0,
        shard_count=2,
    )
    delta1 = _signed_provenance(
        make_delta(empty_corpus(), [], [], "success"),
        shard_index=1,
        shard_count=2,
    )
    d0_path = tmp_path / "working.yaml.shard-0.delta.yaml"
    d1_path = tmp_path / "working.yaml.shard-1.delta.yaml"
    write_delta_atomic(d0_path, delta0)
    write_delta_atomic(d1_path, delta1)

    profile_path = _write_profile(
        tmp_path,
        f"""
        schema_version: 1
        name: publish_concurrent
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
              shard_count: 2
              shard_index: 0
              corpus:
                path: {working}
                replay_shard: 0
        expect:
          should_find_issues: false
        """,
    )
    summary_path = tmp_path / "concurrent_summary.json"
    real_write = chain_corpus.write_corpus_atomic_if_unchanged

    def interleaved_write(path, corpus, expected_snapshot):
        # Simulate another process mutating working_path after load_corpus_snapshot.
        Path(path).write_text(
            Path(path).read_text(encoding="utf-8") + "# concurrent edit\n",
            encoding="utf-8",
        )
        return real_write(path, corpus, expected_snapshot)

    monkeypatch.setattr(
        chain_corpus, "write_corpus_atomic_if_unchanged", interleaved_write
    )
    rc = cli.main([
        "corpus", "publish-shard", str(d0_path), str(d1_path),
        "--profile", str(profile_path),
        "--repo-root", str(REPO_ROOT),
        "--summary", str(summary_path),
    ])
    assert rc != 0
    assert summary_path.exists()
    summary_data = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary_data["status"] == "refused"
    assert summary_data["refused"][0]["rule"] == "working_corpus_changed"
