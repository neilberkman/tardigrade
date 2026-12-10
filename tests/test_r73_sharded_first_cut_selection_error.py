# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 73 item 481: sharded first_cut_selection_error delta lifecycle."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import audit_bootloader  # noqa: E402
from chain_corpus import (  # noqa: E402
    delta_payload_sha256,
    empty_corpus,
    load_delta,
    write_corpus_atomic,
)
from chain_keys import entry_id  # noqa: E402
from recovery_search import build_first_cut_selection_error_result  # noqa: E402
from renode_runner import CalibrationResult  # noqa: E402
from tardigrade import cli  # noqa: E402


def _write_trace_files(tmp_path: Path) -> tuple[Path, Path]:
    trace_csv = tmp_path / "trace.csv"
    trace_csv.write_text(
        "write_index,flash_offset,value,width,pc\n"
        "1,0x21000,0x11223344,4,0x08000100\n",
        encoding="utf-8",
    )
    erase_csv = tmp_path / "erase.csv"
    erase_csv.write_text(
        "erase_index,flash_offset,writes_at_this_point,erase_size,pc\n",
        encoding="utf-8",
    )
    return trace_csv, erase_csv


def _corpus_key(function: str = "StoreWord") -> dict:
    return {
        "kind": "write",
        "function": function,
        "call_chain": ["StoreRange", "SaveBlock"],
        "target": {"range": "exec", "offset": 0x1000},
        "occurrence": 1,
        "index_hint": 0,
        "group_size_hint": 1,
        "call_chain_occurrence_hint": 1,
    }


def _write_corpus_with_one_entry(path: Path) -> tuple[dict, str]:
    key = _corpus_key("StoreWord")
    eid = entry_id([key])
    corpus = dict(
        empty_corpus(),
        entries=[
            {
                "id": eid,
                "keys": [key],
                "purposes": ["boundary"],
                "last_outcome": "pass",
                "last_classification": "still_passes",
                "ever_passed": True,
                "pass_streak": 1,
                "failure_streak": 0,
                "not_found_runs": 0,
                "signature": {"outcome": "success", "issue_reasons": []},
                "signature_version": 2,
            }
        ],
    )
    write_corpus_atomic(path, corpus)
    return corpus, eid


def _write_profile(
    path: Path,
    *,
    corpus_path: Path,
    corpus_output_path: Path,
    first_cut_function: str,
    shard_count: int | None = None,
    shard_index: int | None = None,
    replay_shard: int | None = None,
) -> Path:
    shard_lines = ""
    if shard_count is not None:
        shard_lines = (
            f"      shard_count: {shard_count}\n"
            f"      shard_index: {shard_index}\n"
            f"      shard_partition: call_context\n"
        )
    replay_shard_line = (
        f"        replay_shard: {replay_shard}\n" if replay_shard is not None else ""
    )
    path.write_text(
        f"""\
schema_version: 1
name: r73_sharded_first_cut_keys
description: item 481 sharded first_cut_selection_error test
platform: platforms/stm32f4_fast.repl
flash_backend: faultFlash
bootloader:
  elf: examples/vulnerable_ota/firmware.elf
  entry: 0x08000000
memory:
  sram: {{ start: 0x20000000, end: 0x20020000 }}
  slots:
    exec: {{ base: 0x08020000, size: 0x20000 }}
    staging: {{ base: 0x08040000, size: 0x20000 }}
fault_sweep:
  fault_types: [power_loss]
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      max_cuts: 2
      first_cuts:
        mode: keys
        keys:
          - kind: write
            function: {first_cut_function}
            call_chain: [StoreRange, SaveBlock]
            target: {{ range: exec, offset: 0x1000 }}
            occurrence: 1
            index_hint: 0
{shard_lines}      corpus:
        path: {corpus_path}
        output_path: {corpus_output_path}
{replay_shard_line}""",
        encoding="utf-8",
    )
    return path


def _run_audit_single(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    profile_path: Path,
    report_path: Path,
    sweep_rows: list[dict],
) -> int:
    trace_csv, erase_csv = _write_trace_files(tmp_path)
    cal = CalibrationResult(
        total_writes=1,
        total_erases=0,
        setup_writes=0,
        trace_file=str(trace_csv),
        erase_trace_file=str(erase_csv),
        trace_file_bin=None,
        erase_trace_file_bin=None,
    )

    def fake_run_runtime_sweep(*_args, **kwargs):
        rows = [dict(row) for row in sweep_rows]
        if kwargs.get("include_control"):
            rows.append(
                {
                    "fault_at": 1000000,
                    "fault_requested": 1000000,
                    "fault_type": "control",
                    "fault_injected": False,
                    "is_control": True,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "fault_class": "recovered",
                    "signals": {},
                }
            )
        return rows

    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda _arg: "renode-test")
    monkeypatch.setattr(audit_bootloader, "run_calibration", lambda **_kw: cal)
    monkeypatch.setattr(audit_bootloader, "run_runtime_sweep", fake_run_runtime_sweep)
    monkeypatch.setattr(
        audit_bootloader,
        "_should_reuse_single_worker_audit_session",
        lambda *_a, **_kw: False,
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--repo-root",
            str(ROOT),
            "--output",
            str(report_path),
            "--workers",
            "1",
            "--require-complete-state-search",
            "--fail-on-unclassified-findings",
        ],
    )
    return audit_bootloader._main_single()


# ---------------------------------------------------------------------------
# Proof Tests 1 & 2: Sharded stop names its cause, no infra error, and delta
# records audit.status == 'failed' (publish-shard refuses with audit_failed)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("shard_index", [0, 1])
def test_item481_sharded_first_cut_selection_error_reports_cause_and_marks_delta_failed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    shard_index: int,
) -> None:
    """Sharded audit stopping on unresolved first-cut key matches unsharded verdict and marks delta failed."""
    corpus_path = tmp_path / "chains.yaml"
    _corpus, _eid = _write_corpus_with_one_entry(corpus_path)

    error_message = (
        "first-cut key 0 resolved as not_found: "
        "The write this cut landed on no longer happens; "
        "exact call-context resolution is required"
    )
    unsharded_error_row = build_first_cut_selection_error_result(
        error_message,
        corpus_configured=True,
        corpus_entries_available=1,
    )
    sharded_error_row = build_first_cut_selection_error_result(
        error_message,
        corpus_configured=True,
        corpus_entries_available=1,
    )

    # 1. Baseline unsharded audit with unresolved first-cut key.
    unsharded_out_corpus = tmp_path / "out_unsharded" / "chains.yaml"
    unsharded_profile = _write_profile(
        tmp_path / "profile_unsharded.yaml",
        corpus_path=corpus_path,
        corpus_output_path=unsharded_out_corpus,
        first_cut_function="NoSuchFunction",
    )
    unsharded_report_path = tmp_path / "report_unsharded.json"
    rc_unsharded = _run_audit_single(
        tmp_path,
        monkeypatch,
        profile_path=unsharded_profile,
        report_path=unsharded_report_path,
        sweep_rows=[unsharded_error_row],
    )
    unsharded_err = capsys.readouterr().err
    assert rc_unsharded != 0
    assert "INFRASTRUCTURE FAILURE" not in unsharded_err
    unsharded_report = json.loads(unsharded_report_path.read_text(encoding="utf-8"))

    # 2. Sharded audit (shard_count=4, replay_shard=0, shard_index=0 or 1).
    sharded_out_corpus = tmp_path / f"out_sharded_{shard_index}" / "chains.yaml"
    sharded_profile = _write_profile(
        tmp_path / f"profile_sharded_{shard_index}.yaml",
        corpus_path=corpus_path,
        corpus_output_path=sharded_out_corpus,
        first_cut_function="NoSuchFunction",
        shard_count=4,
        shard_index=shard_index,
        replay_shard=0,
    )
    sharded_report_path = tmp_path / f"report_sharded_{shard_index}.json"
    rc_sharded = _run_audit_single(
        tmp_path,
        monkeypatch,
        profile_path=sharded_profile,
        report_path=sharded_report_path,
        sweep_rows=[sharded_error_row],
    )
    sharded_err = capsys.readouterr().err
    assert rc_unsharded == rc_sharded
    assert rc_sharded != 0
    assert "INFRASTRUCTURE FAILURE" not in sharded_err
    assert "invalid chain corpus delta transition" not in sharded_err

    sharded_report = json.loads(sharded_report_path.read_text(encoding="utf-8"))
    assert sharded_report["verdict"] == unsharded_report["verdict"]
    assert sharded_report["verdict"].startswith("FAIL — first-cut key 0 resolved as not_found")
    assert "stopped_reason must be complete, got 'first_cut_selection_error'" in sharded_report["verdict"]
    assert (
        sharded_report["summary"]["runtime_sweep"]["recovery_state_search"]["stopped_reason"]
        == "first_cut_selection_error"
    )
    cc = sharded_report["summary"]["chain_corpus"]
    assert cc["replayed_here"] is False
    assert cc["skipped_reason"] == "first_cut_selection_error"
    assert cc["replay_shard"] == 0
    assert cc["delta"] == f"chains.yaml.shard-{shard_index}.delta.yaml"

    # 3. Shard delta records provenance.audit.status == 'failed' and binds report_sha256.
    delta_path = sharded_out_corpus.with_name(f"chains.yaml.shard-{shard_index}.delta.yaml")
    assert delta_path.is_file()
    delta = load_delta(delta_path)
    assert delta["rows"] == []
    assert delta["replay_records"] == []
    expected_report_sha = hashlib.sha256(sharded_report_path.read_bytes()).hexdigest()
    assert delta["provenance"]["audit"] == {
        "status": "failed",
        "report_sha256": expected_report_sha,
        "verdict_cause_ids": [
            cause["id"] for cause in sharded_report["summary"]["verdict_causes"]
        ],
    }
    assert delta["provenance"]["firmware_sha256"] != "0" * 64
    assert delta["provenance"]["campaign_sha256"] != "0" * 64

    # 4. tardigrade corpus publish-shard refuses the delta with audit_failed, not audit_incomplete.
    pub_summary_path = tmp_path / f"publish_refusal_{shard_index}.json"
    pub_rc = cli.main(
        [
            "corpus",
            "publish-shard",
            str(delta_path),
            "--profile",
            str(sharded_profile),
            "--summary",
            str(pub_summary_path),
        ]
    )
    assert pub_rc == 1
    pub_summary = json.loads(pub_summary_path.read_text(encoding="utf-8"))
    assert pub_summary["status"] == "refused"
    rules = {item["rule"] for item in pub_summary["refused"]}
    assert "audit_failed" in rules
    assert "audit_incomplete" not in rules


# ---------------------------------------------------------------------------
# Proof Test 3: Sharded search whose keys resolve is unchanged
# ---------------------------------------------------------------------------


def test_item481_sharded_resolving_keys_produce_normal_passed_delta_and_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A sharded search whose first-cut keys resolve passes and publishes normally."""
    corpus_path = tmp_path / "chains.yaml"
    _corpus, eid = _write_corpus_with_one_entry(corpus_path)
    key = _corpus_key("StoreWord")
    out_corpus = tmp_path / "out_ok" / "chains.yaml"
    profile_path = _write_profile(
        tmp_path / "profile_ok.yaml",
        corpus_path=corpus_path,
        corpus_output_path=out_corpus,
        first_cut_function="StoreWord",
        shard_count=4,
        shard_index=0,
        replay_shard=0,
    )
    report_path = tmp_path / "report_ok.json"

    resolutions = [{"status": "exact", "observed_key": key}]
    replay_record = {
        "entry_id": eid,
        "status": "replayed",
        "previous_outcome": "pass",
        "resolved_keys": [key],
        "resolutions": resolutions,
    }
    replay_row = {
        "fault_at": 0,
        "fault_requested": 0,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "recovered",
        "signals": {},
        "corpus_replay_step": True,
        "corpus_replay": {
            "entry_id": eid,
            "final": True,
            "resolutions": resolutions,
        },
        "recovery_state_search": {
            "chain": {
                "cuts": [
                    {
                        "operation": "write",
                        "operation_index": 0,
                        "trace_sequence": 0,
                        "corpus_key": key,
                    }
                ]
            },
            "state_identity": "b" * 64,
        },
        "recovery_state_search_summary": {
            "enabled": True,
            "stopped_reason": "complete",
            "first_cut_mode": "keys",
            "first_cuts_selected": 1,
            "states_computed": 0,
            "states_booted": 1,
            "states_reused": 0,
            "max_depth_reached": 1,
            "first_cut_states_computed": 1,
            "first_cut_states_distinct": 1,
            "first_cut_states_reused": 0,
            "first_cuts_out_of_range": 0,
            "first_cut_programs_out_of_range": 0,
            "first_cut_erases_out_of_range": 0,
            "cross_checks_run": 0,
            "cross_checks_passed": 0,
            "corpus": {
                "configured": True,
                "entries_available": 1,
                "entries_replayed": 1,
                "entries_approximate": 0,
                "entries_not_found": 0,
                "entries_deferred": 0,
                "replay_boots": 1,
                "replay_boots_counted_in_states_booted": True,
                "exploration_boots": 0,
                "replay_elapsed_s": 0.1,
                "records": [replay_record],
            },
        },
    }

    rc = _run_audit_single(
        tmp_path,
        monkeypatch,
        profile_path=profile_path,
        report_path=report_path,
        sweep_rows=[replay_row],
    )
    assert rc == 0

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["verdict"].startswith("PASS")
    assert (
        report["summary"]["runtime_sweep"]["recovery_state_search"]["stopped_reason"]
        == "complete"
    )
    cc = report["summary"]["chain_corpus"]
    assert cc["replayed_here"] is True
    assert "skipped_reason" not in cc
    assert cc["delta"] == "chains.yaml.shard-0.delta.yaml"

    delta_path = out_corpus.with_name("chains.yaml.shard-0.delta.yaml")
    delta = load_delta(delta_path)
    audit_meta = delta["provenance"]["audit"]
    assert audit_meta["status"] == "passed"
    assert audit_meta["report_sha256"] == hashlib.sha256(
        report_path.read_bytes()
    ).hexdigest()
    assert audit_meta["delta_sha256"] == delta_payload_sha256(delta)

    pub_summary_path = tmp_path / "publish_ok.json"
    pub_rc = cli.main(
        [
            "corpus",
            "publish-shard",
            str(delta_path),
            "--profile",
            str(profile_path),
            "--summary",
            str(pub_summary_path),
        ]
    )
    assert pub_rc == 0
    pub_summary = json.loads(pub_summary_path.read_text(encoding="utf-8"))
    assert pub_summary["status"] == "published"
