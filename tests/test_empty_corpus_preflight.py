"""Acceptance tests for fast-fail empty configured corpus preflight (Item 212)."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import audit_bootloader
from audit_report import complete_state_search_policy_reason
from chain_corpus import write_corpus_atomic
from chain_keys import entry_id


class _CalibrationReached(RuntimeError):
    """Sentinel raised by a stubbed run_calibration to prove preflight passed."""


def _write_profile(
    tmp_path: Path,
    corpus_path: Path,
    *,
    seed_chains: list[str] | None = None,
) -> Path:
    base = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    corpus_block: dict = {"path": str(corpus_path)}
    if seed_chains is not None:
        corpus_block["seed_chains"] = list(seed_chains)
    profile_data = {
        "base_profile": str(base),
        "fault_sweep": {
            "phase2_fault": {
                "state_search": {
                    "enabled": True,
                    "max_wall_time_s": 3600,
                    "corpus": corpus_block,
                }
            }
        },
    }
    profile_path = tmp_path / "p.yaml"
    profile_path.write_text(yaml.safe_dump(profile_data), encoding="utf-8")
    return profile_path


def _write_empty_ledger(path: Path) -> Path:
    path.write_text(
        yaml.safe_dump({"schema_version": 1, "entries": [], "retired": []}),
        encoding="utf-8",
    )
    return path


def _one_active_entry_ledger(path: Path) -> Path:
    key = {
        "kind": "write",
        "function": "store_word",
        "call_chain": ["flush_block"],
        "target": {"range": "exec", "offset": 0x100},
        "occurrence": 1,
        "index_hint": 0,
    }
    write_corpus_atomic(
        path,
        {
            "schema_version": 1,
            "entries": [{"id": entry_id([key]), "keys": [key], "purposes": ["failure"]}],
            "retired": [],
        },
    )
    return path


def test_empty_corpus_refused_before_calibration(
    tmp_path: Path, monkeypatch, capsys
):
    """Acceptance test 1: reproduction fails before calibration naming the corpus path."""
    ledger = _write_empty_ledger(tmp_path / "ledger.yaml")
    profile = _write_profile(tmp_path, ledger)
    output = tmp_path / "report.json"

    calibration_calls = []

    def fail_if_calibrated(*_args, **_kwargs):
        calibration_calls.append(True)
        raise AssertionError("calibration must not run for an empty required corpus")

    monkeypatch.setattr(audit_bootloader, "run_calibration", fail_if_calibrated)
    monkeypatch.setattr(
        audit_bootloader,
        "ensure_tool",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("ensure_tool must not run before empty-corpus preflight")
        ),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile),
            "--repo-root",
            str(ROOT),
            "--output",
            str(output),
            "--require-complete-state-search",
        ],
    )

    rc = audit_bootloader.main()
    err = capsys.readouterr().err

    assert rc != 0
    assert calibration_calls == []
    assert not output.exists()
    assert (
        "recovery_state_search.corpus.entries_available must be nonzero "
        "when corpus.configured is true"
    ) in err
    assert str(ledger.resolve()) in err


def test_empty_corpus_with_allow_empty_corpus_proceeds_to_calibration(
    tmp_path: Path, monkeypatch
):
    """Acceptance test 2: the same profile with --allow-empty-corpus runs as before."""
    ledger = _write_empty_ledger(tmp_path / "ledger.yaml")
    profile = _write_profile(tmp_path, ledger)
    output = tmp_path / "report.json"

    calibration_calls = []

    def fake_calibration(*_args, **_kwargs):
        calibration_calls.append(True)
        raise _CalibrationReached("reached calibration")

    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda name: name)
    monkeypatch.setattr(audit_bootloader, "run_calibration", fake_calibration)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile),
            "--repo-root",
            str(ROOT),
            "--output",
            str(output),
            "--require-complete-state-search",
            "--allow-empty-corpus",
        ],
    )

    rc = audit_bootloader.main()
    assert rc == audit_bootloader.EXIT_INFRA_FAILURE
    assert calibration_calls == [True]


def test_empty_corpus_with_seed_chain_counts_as_nonempty(
    tmp_path: Path, monkeypatch
):
    """Acceptance test 3: empty corpus with one seed_chain counts as nonempty and runs."""
    ledger = _write_empty_ledger(tmp_path / "ledger.yaml")
    profile = _write_profile(tmp_path, ledger, seed_chains=["w[0] -> w[5]"])
    output = tmp_path / "report.json"

    calibration_calls = []

    def fake_calibration(*_args, **_kwargs):
        calibration_calls.append(True)
        raise _CalibrationReached("reached calibration")

    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda name: name)
    monkeypatch.setattr(audit_bootloader, "run_calibration", fake_calibration)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile),
            "--repo-root",
            str(ROOT),
            "--output",
            str(output),
            "--require-complete-state-search",
        ],
    )

    rc = audit_bootloader.main()
    assert rc == audit_bootloader.EXIT_INFRA_FAILURE
    assert calibration_calls == [True]


def test_corpus_with_one_active_entry_proceeds_to_calibration(
    tmp_path: Path, monkeypatch
):
    """Acceptance test 4: corpus with one active entry runs as before."""
    ledger = _one_active_entry_ledger(tmp_path / "ledger.yaml")
    profile = _write_profile(tmp_path, ledger)
    output = tmp_path / "report.json"

    calibration_calls = []

    def fake_calibration(*_args, **_kwargs):
        calibration_calls.append(True)
        raise _CalibrationReached("reached calibration")

    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda name: name)
    monkeypatch.setattr(audit_bootloader, "run_calibration", fake_calibration)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile),
            "--repo-root",
            str(ROOT),
            "--output",
            str(output),
            "--require-complete-state-search",
        ],
    )

    rc = audit_bootloader.main()
    assert rc == audit_bootloader.EXIT_INFRA_FAILURE
    assert calibration_calls == [True]


def test_post_run_complete_search_policy_still_refuses_empty_corpus():
    """Post-run complete_state_search_policy_reason() remains unchanged."""
    sweep_summary = {
        "campaign_integrity": {"complete": True},
        "unclassified_findings": 0,
        "recovery_state_search": {
            "stopped_reason": "complete",
            "first_cut_states_computed": 1,
            "first_cuts_selected": 1,
            "states_computed": 1,
            "states_booted": 1,
            "states_reused": 0,
            "first_cuts_out_of_range": 0,
            "first_cut_programs_out_of_range": 0,
            "first_cut_erases_out_of_range": 0,
            "cross_checks_run": 0,
            "cross_checks_passed": 0,
            "corpus": {
                "configured": True,
                "entries_available": 0,
                "entries_replayed": 0,
                "entries_not_found": 0,
                "entries_deferred": 0,
                "entries_approximate": 0,
                "replay_boots": 0,
                "replay_boots_counted_in_states_booted": False,
            },
        },
    }
    reason = complete_state_search_policy_reason(sweep_summary, allow_empty_corpus=False)
    assert reason == (
        "recovery_state_search.corpus.entries_available must be nonzero "
        "when corpus.configured is true"
    )
    assert complete_state_search_policy_reason(sweep_summary, allow_empty_corpus=True) is None
