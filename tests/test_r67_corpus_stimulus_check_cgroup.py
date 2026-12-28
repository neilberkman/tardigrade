#!/usr/bin/env python3
"""Acceptance tests for Round 67 items 235, 236, 237, 238, and the item 233 check-corpus note."""

from __future__ import annotations

import json
import sys
from pathlib import Path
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
import memory_telemetry  # noqa: E402
import profile_loader  # noqa: E402
import stimulus as stimulus_mod  # noqa: E402
from tardigrade import cli as tardigrade_cli  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_minimal_state_search_profile(
    tmp_path: Path,
    *,
    name: str = "r67_search",
    shard_count: int = 2,
    shard_index: int = 0,
    corpus_path: Path,
    corpus_output_path: Path,
    max_entries: int = 1000,
    replay_only: bool = False,
    seed_chains: List[str] | None = None,
    filename: str | None = None,
) -> Path:
    repl = tmp_path / "board.repl"
    if not repl.exists():
        repl.write_text(
            'cpu: CPU.CortexM @ sysbus\n    cpuType: "cortex-m4"\n'
            "flash: Memory.MappedMemory @ sysbus 0x00000000\n    size: 0x20000\n",
            encoding="utf-8",
        )
    elf = tmp_path / "boot.elf"
    if not elf.exists():
        elf.write_bytes((ROOT / "examples/phase2_mram_parity/firmware.elf").read_bytes())
    app = tmp_path / "app.bin"
    if not app.exists():
        app.write_bytes(b"\x00" * 64)
    corpus_cfg: Dict[str, Any] = {
        "path": str(corpus_path),
        "output_path": str(corpus_output_path),
        "max_entries": max_entries,
    }
    if seed_chains:
        corpus_cfg["seed_chains"] = list(seed_chains)
    data = {
        "schema_version": 1,
        "name": name,
        "platform": str(repl.name),
        "bootloader": {"elf": str(elf.name), "entry": 0x0},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20010000},
            "write_granularity": 4,
            "page_size": 0x400,
            "persistent_ranges": [{"name": "data", "base": 0x4000, "size": 0x8000}],
            "slots": {
                "exec": {"base": 0x4000, "size": 0x8000},
                "staging": {"base": 0xC000, "size": 0x8000},
            },
        },
        "images": {"exec": str(app.name), "staging": str(app.name)},
        "success_criteria": {"marker_address": 0x20000100, "marker_value": 1},
        "fault_sweep": {
            "mode": "runtime",
            "evaluation_mode": "execute",
            "phase2_fault": {
                "enabled": True,
                "state_search": {
                    "enabled": True,
                    "replay_only": replay_only,
                    "shard_count": shard_count,
                    "shard_index": shard_index,
                    "corpus": corpus_cfg,
                },
            },
        },
    }
    path = tmp_path / (filename or f"{name}_shard{shard_index}.yaml")
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _make_passed_shard_delta(
    *,
    base_corpus: Dict[str, Any],
    profile: profile_loader.ProfileConfig,
    repo_root: Path,
    shard_index: int,
    shard_count: int,
    rows: List[Dict[str, Any]],
    replay_records: List[Dict[str, Any]],
) -> Dict[str, Any]:
    shard_inputs = audit_bootloader._state_search_shard_inputs(profile, repo_root)
    firmware_sha = shard_inputs["firmware_sha256"]
    campaign_inputs = {
        key: value
        for key, value in shard_inputs.items()
        if key != "firmware_sha256"
    }
    campaign_inputs["chain_corpus_sha256"] = audit_bootloader.json_digest(base_corpus)
    campaign_sha = audit_bootloader.json_digest(campaign_inputs)
    delta = chain_corpus.make_delta(base_corpus, rows, replay_records)
    delta["provenance"] = {
        "firmware_sha256": firmware_sha,
        "campaign_sha256": campaign_sha,
        "shard_index": shard_index,
        "shard_count": shard_count,
        "producer_run_id": f"run-{shard_index}",
        "audit": {
            "status": "passed",
            "report_sha256": "a" * 64,
        },
    }
    delta["provenance"]["audit"]["delta_sha256"] = chain_corpus.delta_payload_sha256(delta)
    return delta


# ---------------------------------------------------------------------------
# Item 235: corpus.output_path excluded from shard campaign identity
# ---------------------------------------------------------------------------


def test_item235_output_path_excluded_from_campaign_sha_and_siblings_publish(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger.yaml"
    key0 = {
        "kind": "write",
        "function": "store_put",
        "call_chain": ["store_put", "main"],
        "target": {"range": "data", "offset": 0},
        "occurrence": 1,
        "index_hint": 1,
    }
    key1 = {
        "kind": "write",
        "function": "store_commit",
        "call_chain": ["store_commit", "main"],
        "target": {"range": "data", "offset": 4},
        "occurrence": 1,
        "index_hint": 2,
    }
    entry0_id = chain_corpus.entry_id([key0])
    base = {
        "schema_version": 1,
        "entries": [
            {
                "id": entry0_id,
                "keys": [key0],
                "purposes": ["finding"],
                "last_outcome": "pass",
                "signature": {"boot_outcome": "success", "failed_checks": [], "invariant_violations": []},
                "last_classification": "still_passes",
                "ever_passed": True,
                "not_found_runs": 0,
            }
        ],
        "retired": [],
    }
    chain_corpus.write_corpus_atomic(ledger, base)

    out_a = tmp_path / "runs" / "a" / "out.yaml"
    out_b = tmp_path / "runs" / "b" / "nested" / "out.yaml"
    out_a.parent.mkdir(parents=True, exist_ok=True)
    out_b.parent.mkdir(parents=True, exist_ok=True)

    p_path = _write_minimal_state_search_profile(
        tmp_path,
        name="search_one",
        shard_count=2,
        shard_index=0,
        corpus_path=ledger,
        corpus_output_path=out_a,
    )
    q_path = _write_minimal_state_search_profile(
        tmp_path,
        name="search_one",
        shard_count=2,
        shard_index=1,
        corpus_path=ledger,
        corpus_output_path=out_b,
    )
    different_path = _write_minimal_state_search_profile(
        tmp_path,
        name="search_one",
        shard_count=2,
        shard_index=1,
        corpus_path=ledger,
        corpus_output_path=out_b,
        max_entries=500,
        filename="search_one_different.yaml",
    )

    prof_p = profile_loader.load_profile(p_path, repo_root=tmp_path)
    prof_q = profile_loader.load_profile(q_path, repo_root=tmp_path)
    prof_diff = profile_loader.load_profile(different_path, repo_root=tmp_path)

    replay_row = {
        "fault_at": 1,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": "success",
        "effective_outcome": "success",
        "failed_checks": [],
        "invariant_violations": [],
        "corpus_replay_step": True,
        "corpus_replay": {
            "entry_id": entry0_id,
            "final": True,
            "resolutions": [{"status": "exact", "observed_key": key0}],
        },
        "recovery_state_search": {
            "state_identity": "1" * 64,
            "chain": {
                "cuts": [{"operation": "write", "trace_sequence": 1, "corpus_key": key0}]
            },
        },
    }
    discovery_row = {
        "fault_at": 2,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": "hard_fault",
        "effective_outcome": "hard_fault",
        "failed_checks": ["marker"],
        "invariant_violations": [],
        "recovery_state_search": {
            "state_identity": "2" * 64,
            "chain": {
                "cuts": [{"operation": "write", "trace_sequence": 2, "corpus_key": key1}]
            },
        },
    }

    delta_0 = _make_passed_shard_delta(
        base_corpus=base,
        profile=prof_p,
        repo_root=tmp_path,
        shard_index=0,
        shard_count=2,
        rows=[replay_row],
        replay_records=[
            {
                "entry_id": entry0_id,
                "status": "replayed",
                "resolved_keys": [key0],
                "resolutions": [{"status": "exact", "observed_key": key0}],
            }
        ],
    )
    delta_1 = _make_passed_shard_delta(
        base_corpus=base,
        profile=prof_q,
        repo_root=tmp_path,
        shard_index=1,
        shard_count=2,
        rows=[discovery_row],
        replay_records=[],
    )
    delta_diff = _make_passed_shard_delta(
        base_corpus=base,
        profile=prof_diff,
        repo_root=tmp_path,
        shard_index=1,
        shard_count=2,
        rows=[discovery_row],
        replay_records=[],
    )

    # 1) Same campaign_sha256 despite differing corpus.output_path.
    assert delta_0["provenance"]["campaign_sha256"] == delta_1["provenance"]["campaign_sha256"]
    # 3) Different search/corpus setting still produces a different campaign_sha256.
    assert delta_0["provenance"]["campaign_sha256"] != delta_diff["provenance"]["campaign_sha256"]

    d0_file = out_a.parent / "out.yaml.shard-0.delta.yaml"
    d1_file = out_a.parent / "out.yaml.shard-1.delta.yaml"
    d0_file.write_text(yaml.safe_dump(delta_0, sort_keys=False), encoding="utf-8")
    d1_file.write_text(yaml.safe_dump(delta_1, sort_keys=False), encoding="utf-8")

    # 2) Publishing with --siblings gathers shard 1 and publishes its discovery.
    summary_path = tmp_path / "publish_summary.json"
    rc = tardigrade_cli.main(
        [
            "corpus",
            "publish-shard",
            str(d0_file),
            "--siblings",
            "--profile",
            str(p_path),
            "--repo-root",
            str(tmp_path),
            "--summary",
            str(summary_path),
        ]
    )
    assert rc == 0
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["skipped_siblings"] == []
    discovered_id = chain_corpus.entry_id([key1])
    published = chain_corpus.load_corpus(out_a)
    published_ids = {entry["id"] for entry in published["entries"]}
    assert discovered_id in published_ids

    # 3b) Sibling with different corpus.max_entries is still skipped as campaign_mismatch.
    d1_file.write_text(yaml.safe_dump(delta_diff, sort_keys=False), encoding="utf-8")
    summary_mismatch = tmp_path / "publish_mismatch.json"
    rc2 = tardigrade_cli.main(
        [
            "corpus",
            "publish-shard",
            str(d0_file),
            "--siblings",
            "--working",
            str(ledger),
            "--output",
            str(tmp_path / "out_mismatch.yaml"),
            "--summary",
            str(summary_mismatch),
        ]
    )
    assert rc2 == 0
    s2 = json.loads(summary_mismatch.read_text(encoding="utf-8"))
    assert len(s2["skipped_siblings"]) == 1
    assert s2["skipped_siblings"][0]["reason"] == "campaign_mismatch"


# ---------------------------------------------------------------------------
# Item 236: owner-scoped StimulusAPI.cancel_pending()
# ---------------------------------------------------------------------------


def _make_stimulus_api():
    boot = {"idx": 0}
    reset_kind = {"value": "power_on"}
    delivered: List[tuple[int, bytes]] = []

    class FakeUart:
        Name = "usart1"

        def __init__(self):
            self._buf = bytearray()

        def WriteChar(self, byte_val):
            b = int(byte_val) & 0xFF
            self._buf.append(b)
            if b == ord("\n"):
                delivered.append((boot["idx"], bytes(self._buf)))
                self._buf.clear()

    uart = FakeUart()
    api = stimulus_mod.StimulusAPI(
        peripheral_resolver=lambda spec: uart if spec == "usart1" else spec,
        hook_installer=lambda symbol, cb: ("hook", symbol),
        hook_remover=lambda handle: None,
        boot_index_provider=lambda: boot["idx"],
        reset_kind_provider=lambda: reset_kind["value"],
    )
    return api, boot, reset_kind, delivered


def test_item236_owner_scoped_cancel_pending_and_snapshot() -> None:
    api, boot, reset_kind, delivered = _make_stimulus_api()

    # 1) Reproduction: owner="batch" supersedes boot 0 + boot 1 exchanges without touching owner="other".
    api.queue_exchange("usart1", [b"batch_b0\n"], boot_index=0, idle_symbol="idle", label="b0", owner="batch")
    api.queue_exchange("usart1", [lambda: b"batch_b1\n"], boot_index=1, idle_symbol="idle", label="b1", owner="batch")
    api.queue_frame("usart1", b"other_b1\n", boot_index=1, idle_symbol="idle", label="other_b1", owner="other")

    cancelled_ids = api.cancel_pending(owner="batch", reason="superseded", intentional=True)
    assert len(cancelled_ids) == 2

    # Check status() records owner on exchanges and intentional cancellation on boot 1.
    st_b1 = api.status(boot_index=1)
    assert st_b1["intentionally_cancelled"] == 1
    assert st_b1["pending"] == 1
    assert st_b1["exchanges"][0]["owner"] == "batch"
    assert st_b1["exchanges"][0]["status"] == "reset_cancelled"

    # Reset into boot 1: only "other" frame is delivered, "batch" boot-1 exchange is NOT delivered.
    api.begin_machine_reset("firmware_requested")
    reset_kind["value"] = "firmware_requested"
    boot["idx"] = 1
    api.after_machine_reset()
    api.pump("idle")
    api.pump("idle")
    assert delivered == [(1, b"other_b1\n")]


def test_item236_owner_with_boot_index_and_snapshot_restore_and_default_cancel() -> None:
    api, boot, _reset_kind, delivered = _make_stimulus_api()

    api.queue_frame("usart1", b"batch_b0\n", boot_index=0, idle_symbol="idle", owner="batch")
    api.queue_frame("usart1", b"batch_b1\n", boot_index=1, idle_symbol="idle", owner="batch")
    api.queue_frame("usart1", b"other_b1\n", boot_index=1, idle_symbol="idle", owner="other")

    # Save snapshot before cancelling so we verify snapshot/restore keeps each frame's owner.
    snap = api.snapshot_state()

    # 2) cancel_pending(owner="batch", boot_index=1) cancels ONLY batch's boot-1 frame.
    cancelled = api.cancel_pending(owner="batch", boot_index=1, reason="drop_b1", intentional=True)
    assert len(cancelled) == 1
    assert api.status(boot_index=0)["pending"] == 1
    assert api.status(boot_index=1)["pending"] == 1
    assert api.status(boot_index=1)["intentionally_cancelled"] == 1

    # 3) Restore snapshot and verify owner metadata survived intact.
    api.restore_state(snap)
    cancelled_after_restore = api.cancel_pending(owner="other", reason="drop_other", intentional=True)
    assert len(cancelled_after_restore) == 1
    assert api.status(boot_index=0)["pending"] == 1
    assert api.status(boot_index=1)["pending"] == 1

    # 4) cancel_pending() without owner cancels all remaining pending frames across boots.
    cancelled_all = api.cancel_pending(reason="cancel_all", intentional=False)
    assert len(cancelled_all) == 2
    assert api.status(boot_index=0)["pending"] == 0
    assert api.status(boot_index=1)["pending"] == 0

    # Unhashable owner is refused cleanly.
    with pytest.raises(stimulus_mod.StimulusError, match="hashable"):
        api.queue_frame("usart1", b"x", owner=["unhashable"])


# ---------------------------------------------------------------------------
# Item 237: undecodable delta skipped as invalid_delta / refused with summary
# ---------------------------------------------------------------------------


def test_item237_undecodable_delta_sibling_and_primary_and_merge(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger.yaml"
    key0 = {
        "kind": "write",
        "function": "store_put",
        "call_chain": ["store_put", "main"],
        "target": {"range": "data", "offset": 0},
        "occurrence": 1,
        "index_hint": 1,
    }
    entry0_id = chain_corpus.entry_id([key0])
    base = {
        "schema_version": 1,
        "entries": [
            {
                "id": entry0_id,
                "keys": [key0],
                "purposes": ["finding"],
                "last_outcome": "pass",
                "signature": {"boot_outcome": "success", "failed_checks": [], "invariant_violations": []},
                "last_classification": "still_passes",
                "ever_passed": True,
                "not_found_runs": 0,
            }
        ],
        "retired": [],
    }
    chain_corpus.write_corpus_atomic(ledger, base)

    out_path = tmp_path / "out.yaml"
    p_path = _write_minimal_state_search_profile(
        tmp_path,
        name="undecodable_test",
        shard_count=2,
        shard_index=1,
        corpus_path=ledger,
        corpus_output_path=out_path,
    )
    prof = profile_loader.load_profile(p_path, repo_root=tmp_path)

    replay_row = {
        "fault_at": 1,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": "success",
        "effective_outcome": "success",
        "failed_checks": [],
        "invariant_violations": [],
        "corpus_replay_step": True,
        "corpus_replay": {
            "entry_id": entry0_id,
            "final": True,
            "resolutions": [{"status": "exact", "observed_key": key0}],
        },
        "recovery_state_search": {
            "state_identity": "1" * 64,
            "chain": {
                "cuts": [{"operation": "write", "trace_sequence": 1, "corpus_key": key0}]
            },
        },
    }
    delta_1 = _make_passed_shard_delta(
        base_corpus=base,
        profile=prof,
        repo_root=tmp_path,
        shard_index=1,
        shard_count=2,
        rows=[replay_row],
        replay_records=[
            {
                "entry_id": entry0_id,
                "status": "replayed",
                "resolved_keys": [key0],
                "resolutions": [{"status": "exact", "observed_key": key0}],
            }
        ],
    )

    d1_file = tmp_path / "out.yaml.shard-1.delta.yaml"
    d0_file = tmp_path / "out.yaml.shard-0.delta.yaml"
    d1_file.write_text(yaml.safe_dump(delta_1, sort_keys=False), encoding="utf-8")
    d0_file.write_bytes(b"schema_version: 2\n# \xff\xfe\n")

    # 1) publish-shard --siblings skips undecodable shard 0 as invalid_delta and publishes shard 1.
    summary_sib = tmp_path / "summary_sib.json"
    rc = tardigrade_cli.main(
        [
            "corpus",
            "publish-shard",
            str(d1_file),
            "--siblings",
            "--working",
            str(ledger),
            "--output",
            str(out_path),
            "--summary",
            str(summary_sib),
        ]
    )
    assert rc == 0
    s_sib = json.loads(summary_sib.read_text(encoding="utf-8"))
    assert s_sib["status"] == "published"
    assert len(s_sib["skipped_siblings"]) == 1
    assert s_sib["skipped_siblings"][0]["reason"] == "invalid_delta"
    assert Path(s_sib["skipped_siblings"][0]["path"]).resolve() == d0_file.resolve()

    # 2) Publishing the undecodable delta directly exits 1 and writes refused summary with rule invalid_delta.
    summary_bad = tmp_path / "summary_bad.json"
    rc_bad = tardigrade_cli.main(
        [
            "corpus",
            "publish-shard",
            str(d0_file),
            "--working",
            str(ledger),
            "--output",
            str(tmp_path / "out_bad.yaml"),
            "--summary",
            str(summary_bad),
        ]
    )
    assert rc_bad == 1
    s_bad = json.loads(summary_bad.read_text(encoding="utf-8"))
    assert s_bad["status"] == "refused"
    assert s_bad["refused"][0]["rule"] == "invalid_delta"

    # 3) corpus merge given an undecodable delta exits 1 and writes refused summary with rule invalid_delta.
    summary_merge = tmp_path / "summary_merge.json"
    rc_merge = tardigrade_cli.main(
        [
            "corpus",
            "merge",
            str(d0_file),
            "--working",
            str(ledger),
            "--output",
            str(tmp_path / "out_merge.yaml"),
            "--summary",
            str(summary_merge),
        ]
    )
    assert rc_merge == 1
    s_merge = json.loads(summary_merge.read_text(encoding="utf-8"))
    assert s_merge["status"] == "refused"
    assert s_merge["refused"][0]["rule"] == "invalid_delta"


# ---------------------------------------------------------------------------
# Note to item 233: tardigrade check enforces audit-start corpus refusals
# ---------------------------------------------------------------------------


def test_item233_note_check_enforces_empty_corpus_refusal_without_modifying_deltas(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    empty_ledger = tmp_path / "ledger.yaml"
    empty_ledger.write_text("schema_version: 1\nentries: []\nretired: []\n", encoding="utf-8")
    out_path = tmp_path / "out.yaml"
    prior_delta = tmp_path / "out.yaml.shard-1.delta.yaml"
    prior_delta.write_text("schema_version: 2\n# prior shard evidence\n", encoding="utf-8")

    prof_path = _write_minimal_state_search_profile(
        tmp_path,
        name="empty_corpus_check",
        shard_count=2,
        shard_index=1,
        corpus_path=empty_ledger,
        corpus_output_path=out_path,
    )

    # Without --require-complete-state-search, check passes.
    assert tardigrade_cli.main(["check", "--profile", str(prof_path), "--repo-root", str(tmp_path)]) == 0
    capsys.readouterr()

    # With --require-complete-state-search, check exits 3 with the audit's exact message and leaves prior delta intact.
    rc = tardigrade_cli.main(
        [
            "check",
            "--profile",
            str(prof_path),
            "--repo-root",
            str(tmp_path),
            "--require-complete-state-search",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 3
    assert "entries_available must be nonzero" in captured.err
    assert prior_delta.read_text(encoding="utf-8") == "schema_version: 2\n# prior shard evidence\n"

    # With --allow-empty-corpus, check passes again.
    rc_allow = tardigrade_cli.main(
        [
            "check",
            "--profile",
            str(prof_path),
            "--repo-root",
            str(tmp_path),
            "--require-complete-state-search",
            "--allow-empty-corpus",
        ]
    )
    assert rc_allow == 0

    # replay_only with empty corpus is refused even without --require-complete-state-search, unless --allow-empty-corpus.
    replay_only_prof = _write_minimal_state_search_profile(
        tmp_path,
        name="replay_only_empty",
        shard_count=1,
        shard_index=0,
        corpus_path=empty_ledger,
        corpus_output_path=out_path,
        replay_only=True,
    )
    rc_ro = tardigrade_cli.main(["check", "--profile", str(replay_only_prof), "--repo-root", str(tmp_path)])
    assert rc_ro == 3
    rc_ro_allow = tardigrade_cli.main(
        [
            "check",
            "--profile",
            str(replay_only_prof),
            "--repo-root",
            str(tmp_path),
            "--allow-empty-corpus",
        ]
    )
    assert rc_ro_allow == 0


# ---------------------------------------------------------------------------
# Item 238: ancestor cgroup v2 memory.max walk
# ---------------------------------------------------------------------------


GIB = 1024 ** 3


def test_item238_cgroup_ancestor_memory_max_walk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cg_root = tmp_path / "cgroup"
    parent = cg_root / "parent"
    child = parent / "child"
    child.mkdir(parents=True)

    monkeypatch.delenv(memory_telemetry.CGROUP_DIR_ENV, raising=False)
    monkeypatch.setattr(memory_telemetry, "DEFAULT_CGROUP_ROOT", cg_root)
    monkeypatch.setattr(memory_telemetry, "_proc_self_cgroup_v2_relpath", lambda: "parent/child")

    # 1) Parent 4 GiB, child max -> limit is 4 GiB from ancestor, decision is 2 workers.
    (cg_root / "memory.max").write_text("max\n", encoding="utf-8")
    (parent / "memory.max").write_text(f"{4 * GIB}\n", encoding="utf-8")
    (child / "memory.max").write_text("max\n", encoding="utf-8")

    limit, source = memory_telemetry.resolve_memory_limit(available_memory_bytes=60 * GIB)
    assert limit == 4 * GIB
    assert source == "cgroup_memory_max_ancestor:parent"
    decision = memory_telemetry.resolve_worker_count(
        mode="auto",
        requested_workers=None,
        cpu_count=8,
        per_worker_peak_bytes=1 * GIB,
        max_workers=4,
        growth_factor=1.5,
        headroom=0.85,
        available_memory_bytes=60 * GIB,
    )
    assert decision.effective_workers == 2
    assert decision.memory_limit_bytes == 4 * GIB
    assert decision.memory_limit_source == "cgroup_memory_max_ancestor:parent"

    # 2) Parent max, child 3 GiB -> limit is 3 GiB, source is cgroup_memory_max.
    (parent / "memory.max").write_text("max\n", encoding="utf-8")
    (child / "memory.max").write_text(f"{3 * GIB}\n", encoding="utf-8")
    limit2, source2 = memory_telemetry.resolve_memory_limit(available_memory_bytes=60 * GIB)
    assert limit2 == 3 * GIB
    assert source2 == "cgroup_memory_max"

    # 3) Parent 4 GiB, child 6 GiB -> tightest bound wins (4 GiB from parent).
    (parent / "memory.max").write_text(f"{4 * GIB}\n", encoding="utf-8")
    (child / "memory.max").write_text(f"{6 * GIB}\n", encoding="utf-8")
    limit3, source3 = memory_telemetry.resolve_memory_limit(available_memory_bytes=60 * GIB)
    assert limit3 == 4 * GIB
    assert source3 == "cgroup_memory_max_ancestor:parent"

    # 4) Every cgroup max -> falls back to host_available (including item 220 reused-worker adjustment).
    (parent / "memory.max").write_text("max\n", encoding="utf-8")
    (child / "memory.max").write_text("max\n", encoding="utf-8")
    limit4, source4 = memory_telemetry.resolve_memory_limit(available_memory_bytes=60 * GIB)
    assert limit4 == 60 * GIB
    assert source4 == "host_available"
    decision4 = memory_telemetry.resolve_worker_count(
        mode="auto",
        requested_workers=None,
        cpu_count=8,
        per_worker_peak_bytes=2 * GIB,
        max_workers=4,
        available_memory_bytes=3 * GIB,
        reused_worker_resident_bytes=2 * GIB,
    )
    assert decision4.memory_limit_source == "host_available"
    assert decision4.memory_limit_bytes == 5 * GIB
    assert decision4.effective_workers == 2

    # 5) Explicit TARDIGRADE_CGROUP_DIR reads ONLY that directory (does not walk parent).
    (parent / "memory.max").write_text(f"{4 * GIB}\n", encoding="utf-8")
    (child / "memory.max").write_text("max\n", encoding="utf-8")
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(child))
    limit5, source5 = memory_telemetry.resolve_memory_limit(available_memory_bytes=60 * GIB)
    assert limit5 == 60 * GIB
    assert source5 == "host_available"
