"""Acceptance tests for Round 68 items 320, 321, 322, 360, and 361."""
from __future__ import annotations

import copy
import json
import os
import stat
import sys
from pathlib import Path
from unittest import mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_bootloader as ab  # noqa: E402
import chain_corpus as cc  # noqa: E402
import merge_state_search as mss  # noqa: E402
from profile_loader import ProfileError  # noqa: E402
from tardigrade import cli  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_minimal_runnable_profile(
    tmp_path: Path,
    *,
    name: str = "r68_corpus_profile",
    state_search: dict | None = None,
    extra_top: dict | None = None,
) -> Path:
    """Create a minimal execute-mode profile inheriting from the tracked demo profile."""
    data: dict = {
        "schema_version": 1,
        "base_profile": str(ROOT / "profiles/demo_mcuboot_offset_upgrade.yaml"),
        "symbols_elf": str(ROOT / "examples/phase2_mram_parity/firmware.elf"),
        "name": name,
        "fault_sweep": {
            "evaluation_mode": "execute",
            "fault_types": ["power_loss"],
            "phase2_fault": {
                "enabled": True,
                "state_search": state_search
                if state_search is not None
                else {"enabled": True},
            },
        },
    }
    if extra_top:
        data.update(extra_top)
    profile_path = tmp_path / f"{name}.yaml"
    profile_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return profile_path


def _write_empty_corpus(path: Path) -> Path:
    path.write_text("schema_version: 1\nentries: []\nretired: []\n", encoding="utf-8")
    return path


def _make_passed_shard_delta(
    base: dict,
    *,
    shard_index: int = 0,
    shard_count: int = 2,
    replay_records: list | None = None,
    rows: list | None = None,
) -> dict:
    prov = {
        "firmware_sha256": "a" * 64,
        "campaign_sha256": "b" * 64,
        "shard_index": shard_index,
        "shard_count": shard_count,
        "producer_run_id": f"run-shard-{shard_index}",
        "audit": {
            "status": "passed",
            "report_sha256": "c" * 64,
        },
    }
    delta = cc.make_delta(
        base,
        rows or [],
        replay_records or [],
        expected_outcome="success",
        provenance=prov,
    )
    delta["provenance"]["audit"]["delta_sha256"] = cc.delta_payload_sha256(delta)
    return delta


def _make_keyed_entry(func: str = "store_word", idx: int = 1) -> dict:
    key = {
        "kind": "write",
        "function": func,
        "call_chain": [func],
        "target": {"range": "exec", "offset": idx * 4},
        "occurrence": 1,
        "index_hint": idx,
    }
    eid = cc.entry_id([key])
    return {
        "id": eid,
        "keys": [key],
        "purposes": ["failure"],
        "last_outcome": "success",
        "ever_passed": True,
        "not_found_runs": 0,
    }


# ---------------------------------------------------------------------------
# Item 320 & Item 322: check_profile() parity and single-line diagnostics
# ---------------------------------------------------------------------------


def test_item320_and_322_replay_only_empty_corpus_refused_identically_by_check_and_audit(
    tmp_path: Path, capsys
) -> None:
    """Item 320 AT #1 + Item 322 AT #1: replay_only + empty corpus exits 3 with matching message and 1 stderr line."""
    empty_corpus = _write_empty_corpus(tmp_path / "empty.yaml")
    profile_path = _write_minimal_runnable_profile(
        tmp_path,
        name="replay_only_empty",
        state_search={
            "enabled": True,
            "replay_only": True,
            "corpus": {"path": str(empty_corpus)},
        },
    )
    output_json = tmp_path / "report.json"

    with mock.patch.object(ab, "ensure_tool", side_effect=AssertionError("must not look up or start emulator")):
        check_rc = cli.main(["check", "--profile", str(profile_path), "--repo-root", str(ROOT)])
        check_io = capsys.readouterr()

        with mock.patch.object(
            sys,
            "argv",
            [
                "audit_bootloader.py",
                "--profile",
                str(profile_path),
                "--output",
                str(output_json),
                "--repo-root",
                str(ROOT),
            ],
        ):
            audit_rc = ab.main()
        audit_io = capsys.readouterr()

    assert check_rc == 3
    assert audit_rc == 3
    assert not output_json.exists()

    expected_fragment = (
        "recovery_state_search.corpus.entries_available must be nonzero "
        f"when corpus.configured is true (corpus: {empty_corpus.resolve()})"
    )
    assert expected_fragment in check_io.err
    assert expected_fragment in audit_io.err

    # Item 322 AT #1: audit emits exactly ONE stderr line starting INFRASTRUCTURE FAILURE:, no --keep-run-artifacts
    audit_err_lines = [line for line in audit_io.err.splitlines() if line.strip()]
    assert len(audit_err_lines) == 1, f"Expected single stderr line, got: {audit_err_lines!r}"
    assert audit_err_lines[0].startswith("INFRASTRUCTURE FAILURE:")
    assert str(empty_corpus.resolve()) in audit_err_lines[0]
    assert "--keep-run-artifacts" not in audit_io.err
    assert "PROFILE ERROR" not in audit_io.err


def test_item320_sharded_empty_corpus_respects_require_complete_and_allow_empty(
    tmp_path: Path, capsys
) -> None:
    """Item 320 AT #2: sharded empty corpus refuses with --require-complete-state-search and passes without or with --allow-empty-corpus."""
    empty_corpus = _write_empty_corpus(tmp_path / "empty.yaml")
    out_corpus = tmp_path / "out.yaml"
    profile_path = _write_minimal_runnable_profile(
        tmp_path,
        name="sharded_empty",
        state_search={
            "enabled": True,
            "shard_count": 3,
            "shard_index": 1,
            "corpus": {"path": str(empty_corpus), "output_path": str(out_corpus)},
        },
    )

    # With --require-complete-state-search -> exit 3 matching audit message
    rc_req = cli.main([
        "check",
        "--profile",
        str(profile_path),
        "--repo-root",
        str(ROOT),
        "--require-complete-state-search",
    ])
    io_req = capsys.readouterr()
    assert rc_req == 3
    assert "recovery_state_search.corpus.entries_available must be nonzero" in io_req.err

    # Without --require-complete-state-search -> exit 0
    rc_plain = cli.main(["check", "--profile", str(profile_path), "--repo-root", str(ROOT)])
    io_plain = capsys.readouterr()
    assert rc_plain == 0
    assert "OK sharded_empty" in io_plain.out

    # With --require-complete-state-search AND --allow-empty-corpus -> exit 0
    rc_allow = cli.main([
        "check",
        "--profile",
        str(profile_path),
        "--repo-root",
        str(ROOT),
        "--require-complete-state-search",
        "--allow-empty-corpus",
    ])
    io_allow = capsys.readouterr()
    assert rc_allow == 0
    assert "OK sharded_empty" in io_allow.out


def test_item320_replay_only_empty_corpus_with_seed_chain_passes(tmp_path: Path, capsys) -> None:
    """Item 320 AT #3: replay-only profile with empty corpus file + one configured seed_chain exits 0."""
    empty_corpus = _write_empty_corpus(tmp_path / "empty.yaml")
    profile_path = _write_minimal_runnable_profile(
        tmp_path,
        name="replay_only_seeded",
        state_search={
            "enabled": True,
            "replay_only": True,
            "corpus": {
                "path": str(empty_corpus),
                "seed_chains": ["w[0]"],
            },
        },
    )

    rc = cli.main(["check", "--profile", str(profile_path), "--repo-root", str(ROOT)])
    io = capsys.readouterr()
    assert rc == 0
    assert "OK replay_only_seeded" in io.out


@pytest.mark.parametrize(
    "case_name,build_case,extra_flags,expected_substring",
    [
        (
            "replay_only_empty_corpus",
            lambda p: {
                "state_search": {
                    "enabled": True,
                    "replay_only": True,
                    "corpus": {"path": str(_write_empty_corpus(p / "empty.yaml"))},
                }
            },
            [],
            "entries_available must be nonzero",
        ),
        (
            "require_complete_empty_corpus",
            lambda p: {
                "state_search": {
                    "enabled": True,
                    "corpus": {"path": str(_write_empty_corpus(p / "empty2.yaml"))},
                }
            },
            ["--require-complete-state-search"],
            "entries_available must be nonzero",
        ),
        (
            "malformed_corpus_file",
            lambda p: {
                "state_search": {
                    "enabled": True,
                    "corpus": {
                        "path": str(
                            (p / "bad.yaml").write_text(
                                "schema_version: 1\nentries: {}\nretired: []\n",
                                encoding="utf-8",
                            )
                            and (p / "bad.yaml")
                        )
                    },
                }
            },
            [],
            "chain corpus entries must be a list",
        ),
        (
            "corpus_with_state_search_disabled",
            lambda p: {
                "state_search": {
                    "enabled": False,
                    "corpus": {"path": str(_write_empty_corpus(p / "disabled.yaml"))},
                }
            },
            [],
            "requires an enabled phase2_fault.state_search",
        ),
        (
            "replay_only_without_corpus_path",
            lambda _p: {
                "state_search": {
                    "enabled": True,
                    "replay_only": True,
                }
            },
            [],
            "replay_only requires corpus.path or --corpus",
        ),
        (
            "missing_bootloader_runtime_input",
            lambda _p: {
                "extra_top": {"bootloader": {"elf": "does/not/exist.elf"}},
            },
            [],
            "does/not/exist.elf",
        ),
    ],
)
def test_item320_every_pre_calibration_audit_refusal_matches_check_profile(
    tmp_path: Path,
    capsys,
    case_name: str,
    build_case,
    extra_flags: list[str],
    expected_substring: str,
) -> None:
    """Item 320 AT #4: every refusal the audit makes before calibration is also made by check_profile()."""
    spec = build_case(tmp_path)
    profile_path = _write_minimal_runnable_profile(
        tmp_path,
        name=f"parity_{case_name}",
        state_search=spec.get("state_search"),
        extra_top=spec.get("extra_top"),
    )
    out_report = tmp_path / f"{case_name}.report.json"

    with mock.patch.object(ab, "ensure_tool", side_effect=AssertionError("must not start emulator")):
        # 1. check_profile()
        corpus_failure = case_name in {
            "replay_only_empty_corpus", "require_complete_empty_corpus", "malformed_corpus_file"
        }
        with pytest.raises(cc.ChainCorpusError if corpus_failure else ProfileError) as check_exc:
            ab.check_profile(
                profile_path,
                repo_root=ROOT,
                require_complete_state_search="--require-complete-state-search" in extra_flags,
                allow_empty_corpus="--allow-empty-corpus" in extra_flags,
            )

        # 2. audit_bootloader.main()
        argv = [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--output",
            str(out_report),
            "--repo-root",
            str(ROOT),
            *extra_flags,
        ]
        with mock.patch.object(sys, "argv", argv):
            audit_rc = ab.main()
        audit_io = capsys.readouterr()

    assert audit_rc == (3 if corpus_failure else 2)
    assert expected_substring in str(check_exc.value)
    label = "INFRASTRUCTURE FAILURE" if corpus_failure else "PROFILE ERROR"
    assert f"{label}: {check_exc.value}" in audit_io.err
    assert "--keep-run-artifacts" not in audit_io.err


def test_item322_runner_failure_after_calibration_still_prints_infra_failure_and_hint(
    tmp_path: Path, capsys
) -> None:
    """Item 322 AT #2: a runner failure after calibration still prints INFRASTRUCTURE FAILURE and --keep-run-artifacts."""
    profile_path = _write_minimal_runnable_profile(
        tmp_path,
        name="post_cal_infra_fail",
        state_search={"enabled": False},
        extra_top={"update_trigger": None},
    )
    out_report = tmp_path / "infra.json"
    with (
        mock.patch.object(ab, "ensure_tool", return_value="renode-test"),
        mock.patch.object(
            ab,
            "calibrate_flash_timing",
            side_effect=RuntimeError("Renode subprocess died mid-calibration"),
        ),
        mock.patch.object(
            sys,
            "argv",
            [
                "audit_bootloader.py",
                "--profile",
                str(profile_path),
                "--output",
                str(out_report),
                "--repo-root",
                str(ROOT),
            ],
        ),
    ):
        rc = ab.main()
    io = capsys.readouterr()

    assert rc == 3
    assert "INFRASTRUCTURE FAILURE:" in io.err
    assert "--keep-run-artifacts" in io.err


# ---------------------------------------------------------------------------
# Item 321: publish-shard invalid_output refusal rule
# ---------------------------------------------------------------------------


def test_item321_publish_shard_unreadable_output_refused_as_invalid_output(
    tmp_path: Path, capsys
) -> None:
    """Item 321 AT #1 & #2: malformed --output refused as invalid_output naming path; bad delta stays invalid_delta."""
    entry = _make_keyed_entry("store_word", 1)
    ledger_corpus = dict(cc.empty_corpus(), entries=[entry])
    ledger_path = tmp_path / "ledger.yaml"
    cc.write_corpus_atomic(ledger_path, ledger_corpus)

    delta_path = tmp_path / "out.yaml.shard-0.delta.yaml"
    delta = _make_passed_shard_delta(
        ledger_corpus,
        shard_index=0,
        shard_count=2,
        replay_records=[{"entry_id": entry["id"], "status": "replayed", "resolved_keys": entry["keys"]}],
    )
    cc.write_delta_atomic(delta_path, delta)

    bad_output = tmp_path / "out.yaml"
    bad_output_bytes = b"schema_version: 1\nentries: {}\nretired: []\n"
    bad_output.write_bytes(bad_output_bytes)
    summary_path = tmp_path / "s.json"

    rc = cli.main([
        "corpus",
        "publish-shard",
        str(delta_path),
        "--siblings",
        "--working",
        str(ledger_path),
        "--output",
        str(bad_output),
        "--summary",
        str(summary_path),
    ])
    io = capsys.readouterr()

    assert rc == 1
    assert bad_output.read_bytes() == bad_output_bytes
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["status"] == "refused"
    assert len(summary["refused"]) == 1
    assert summary["refused"][0]["rule"] == "invalid_output"
    assert "out.yaml" in summary["refused"][0]["reason"]
    assert "entries must be a list" in summary["refused"][0]["reason"]
    assert "invalid_output" in io.err
    assert "invalid_output" in cc.CORPUS_REFUSAL_RULES

    # AT #2: an undecodable/unparsable delta is still refused as invalid_delta
    bad_delta = tmp_path / "bad.yaml.shard-0.delta.yaml"
    bad_delta.write_text("schema_version: [\n", encoding="utf-8")
    summary_bad_delta = tmp_path / "s_bad_delta.json"
    rc_bad_delta = cli.main([
        "corpus",
        "publish-shard",
        str(bad_delta),
        "--working",
        str(ledger_path),
        "--output",
        str(tmp_path / "fresh_out.yaml"),
        "--summary",
        str(summary_bad_delta),
    ])
    capsys.readouterr()
    assert rc_bad_delta == 1
    bad_delta_summary = json.loads(summary_bad_delta.read_text(encoding="utf-8"))
    assert bad_delta_summary["refused"][0]["rule"] == "invalid_delta"


# ---------------------------------------------------------------------------
# Item 360: umask-honoring mode for merged reports & checkpoints + no .lock sidecars
# ---------------------------------------------------------------------------


def test_item360_merged_report_and_kept_checkpoint_honor_umask(tmp_path: Path) -> None:
    """Item 360 AT #1: merged state-search report and rewritten checkpoint honor umask (not 0600)."""
    old_umask = os.umask(0o022)
    try:
        # 1. Merged report via merge_state_search.merge_files()
        fake_merged = {"verdict": "PASS", "summary": {}}
        shard0 = tmp_path / "shard0.json"
        shard1 = tmp_path / "shard1.json"
        shard0.write_text(json.dumps({"shard": 0}), encoding="utf-8")
        shard1.write_text(json.dumps({"shard": 1}), encoding="utf-8")
        merged_out = tmp_path / "merged.json"
        with mock.patch.object(mss, "merge_reports", return_value=fake_merged):
            mss.merge_files([shard0, shard1], merged_out)
        merged_mode = stat.S_IMODE(merged_out.stat().st_mode)
        assert merged_mode == 0o644, f"Expected 0644 under umask 0022, got {oct(merged_mode)}"

        # 2. Kept checkpoint rewritten by _write_chain_corpus()
        corpus_path = tmp_path / "chains.yaml"
        base_corpus = cc.empty_corpus()
        cc.write_corpus_atomic(corpus_path, base_corpus)
        ckpt_path = tmp_path / "run.checkpoint.json"
        ckpt_path.write_text(json.dumps({"version": 1, "counters": {}}), encoding="utf-8")
        updated_corpus = dict(cc.empty_corpus(), entries=[_make_keyed_entry("f", 2)])
        context = {
            "path": corpus_path,
            "output_path": corpus_path,
            "base": base_corpus,
            "file_sha256": ab._chain_corpus_file_sha256(corpus_path),
            "checkpoint_path": ckpt_path,
        }
        ab._write_chain_corpus(context, updated_corpus, ckpt_path.name)
        ckpt_mode = stat.S_IMODE(ckpt_path.stat().st_mode)
        assert ckpt_mode == 0o644, f"Expected 0644 under umask 0022, got {oct(ckpt_mode)}"
    finally:
        os.umask(old_umask)


def test_item360_and_361_no_lock_sidecars_and_corpus_merge_prints_summary(
    tmp_path: Path, capsys
) -> None:
    """Item 360 AT #2 & Item 361 AT: no .lock files left after publish-shard/corpus merge; both merge forms print summary."""
    chains_dir = tmp_path / "chains"
    chains_dir.mkdir()
    entry = _make_keyed_entry("write_header", 3)
    base_corpus = dict(cc.empty_corpus(), entries=[entry])

    working = chains_dir / "working.yaml"
    cc.write_corpus_atomic(working, base_corpus)

    d0_path = chains_dir / "working.yaml.shard-0.delta.yaml"
    d1_path = chains_dir / "working.yaml.shard-1.delta.yaml"
    replay_row = {
        "fault_type": "rs",
        "fault_requested": 1,
        "fault_at": 1,
        "fault_injected": True,
        "boot_outcome": "success",
        "fault_class": "recoverable",
        "signals": {},
        "recovery_state_search": {
            "generation": 1,
            "state_identity": "a" * 64,
            "chain": {
                "cuts": [
                    {
                        "operation": "write",
                        "operation_index": 3,
                        "trace_sequence": 3,
                        "address": "0x0801000C",
                        "fault_type": "power_loss",
                        "corpus_key": entry["keys"][0],
                    }
                ]
            },
            "coverage": {"reached_new_coverage": False},
        },
        "corpus_replay_step": True,
        "corpus_replay": {
            "entry_id": entry["id"],
            "final": True,
        },
    }
    d0 = _make_passed_shard_delta(
        base_corpus,
        shard_index=0,
        shard_count=2,
        rows=[replay_row],
        replay_records=[
            {
                "entry_id": entry["id"],
                "status": "replayed",
                "resolved_keys": entry["keys"],
                "resolutions": [{"status": "exact", "observed_key": entry["keys"][0]}],
            }
        ],
    )
    d1 = _make_passed_shard_delta(
        base_corpus,
        shard_index=1,
        shard_count=2,
    )
    cc.write_delta_atomic(d0_path, d0)
    cc.write_delta_atomic(d1_path, d1)

    # 1. publish-shard leaves no .lock files
    pub_out = chains_dir / "published.yaml"
    rc_pub = cli.main([
        "corpus",
        "publish-shard",
        str(d0_path),
        "--siblings",
        "--working",
        str(working),
        "--output",
        str(pub_out),
    ])
    pub_io = capsys.readouterr()
    assert rc_pub == 0
    assert pub_io.out.strip() == f"published {pub_out.resolve()}: added 0, kept 1, retired 0"

    # 2. corpus merge form 1: --working (in-place default output)
    rc_m1 = cli.main([
        "corpus",
        "merge",
        str(d0_path),
        str(d1_path),
        "--working",
        str(working),
    ])
    m1_io = capsys.readouterr()
    assert rc_m1 == 0
    assert m1_io.out.strip() == f"published {working.resolve()}: added 0, kept 1, retired 0"

    # 3. corpus merge form 2: --output without --working (and --summary)
    merged_out = chains_dir / "merged.yaml"
    merge_summary = chains_dir / "merge.json"
    rc_m2 = cli.main([
        "corpus",
        "merge",
        str(d0_path),
        str(d1_path),
        "--output",
        str(merged_out),
        "--summary",
        str(merge_summary),
    ])
    m2_io = capsys.readouterr()
    assert rc_m2 == 0
    assert m2_io.out.strip() == f"published {merged_out}: added 0, kept 1, retired 0"

    # Item 360: zero hidden *.lock files remain in chains_dir
    leftover_locks = [p.name for p in chains_dir.iterdir() if p.name.endswith(".lock")]
    assert leftover_locks == [], f"Unexpected leftover lock files: {leftover_locks}"
