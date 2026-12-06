# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from audit_bootloader import (  # noqa: E402
    _bind_chain_corpus_delta_campaign,
    _chain_corpus_context,
    _finish_chain_corpus,
    _record_chain_corpus_delta_audit,
    _state_search_shard_inputs,
)
from chain_corpus import (  # noqa: E402
    ChainCorpusError,
    delta_payload_sha256,
    delta_provenance_refusals,
    empty_corpus,
    load_delta,
    make_delta,
    seed_entry,
    write_corpus_atomic,
    write_delta_atomic,
)
from profile_loader import load_profile  # noqa: E402
from recovery_checkpoint import json_digest  # noqa: E402


def _completed_provenance(shard_index, shard_count):
    return {
        "firmware_sha256": "a" * 64,
        "campaign_sha256": "b" * 64,
        "shard_index": shard_index,
        "shard_count": shard_count,
        "audit": {"status": "passed", "report_sha256": "c" * 64},
    }


def _campaign_profile(path, corpus_path, firmware_path, shard_index, *, order=None):
    lines = [
        "base_profile: {}".format(
            ROOT / "tests/fixtures/chain_corpus/profile_strict.yaml"
        ),
        "bootloader:",
        "  elf: {}".format(firmware_path),
        "fault_sweep:",
        "  phase2_fault:",
        "    state_search:",
        "      shard_count: 2",
        "      shard_index: {}".format(shard_index),
    ]
    if order is not None:
        lines.append("      order: {}".format(order))
    lines.extend([
        "      corpus:",
        "        path: {}".format(corpus_path),
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")
    return load_profile(path, repo_root=ROOT)


def _complete_campaign_delta(profile, report_path):
    variables = []
    context = _chain_corpus_context(
        SimpleNamespace(corpus=None), profile, ROOT, variables
    )
    envelope = Path(
        dict(item.split(":", 1) for item in variables)["CHAIN_CORPUS_FILE"]
    )
    try:
        inputs = _state_search_shard_inputs(profile, ROOT)
        _bind_chain_corpus_delta_campaign(context, profile, inputs)
        _finish_chain_corpus(context, profile, [])
        report_path.write_text('{"verdict":"FAIL"}\n', encoding="utf-8")
        _record_chain_corpus_delta_audit(context, report_path, "failed")
        report_path.write_text('{"verdict":"PASS"}\n', encoding="utf-8")
        _record_chain_corpus_delta_audit(context, report_path, "passed")
        return inputs, load_delta(context["delta_path"]), Path(context["delta_path"])
    finally:
        envelope.unlink(missing_ok=True)


def test_campaign_identity_uses_corpus_bytes_not_runner_local_path_and_cli_merges(
    tmp_path,
):
    from tardigrade import cli

    firmware = tmp_path / "firmware.elf"
    firmware.write_bytes(b"same firmware")
    base = empty_corpus()
    profiles = []
    completed = []
    for shard_index, runner in enumerate(("runner-a", "runner-b")):
        directory = tmp_path / runner
        directory.mkdir()
        corpus_path = directory / "corpus.yaml"
        write_corpus_atomic(corpus_path, base)
        profile = _campaign_profile(
            directory / "profile.yaml",
            corpus_path,
            firmware,
            shard_index,
        )
        profiles.append(profile)
        completed.append(_complete_campaign_delta(profile, directory / "audit.json"))

    assert completed[0][0] == completed[1][0]
    first_campaign = completed[0][1]["provenance"]["campaign_sha256"]
    assert completed[1][1]["provenance"]["campaign_sha256"] == first_campaign
    assert cli.main([
        "corpus", "merge",
        *(str(item[2]) for item in completed),
        "--profile", str(profiles[0].profile_path),
    ]) == 0


def test_campaign_identity_retains_semantic_search_settings_and_cli_refuses(
    tmp_path,
):
    from tardigrade import cli

    firmware = tmp_path / "firmware.elf"
    firmware.write_bytes(b"same firmware")
    corpus_path = tmp_path / "corpus.yaml"
    write_corpus_atomic(corpus_path, empty_corpus())
    profiles = [
        _campaign_profile(
            tmp_path / "profile-{}.yaml".format(index),
            corpus_path,
            firmware,
            index,
            order=order,
        )
        for index, order in enumerate(("breadth_first", "write_site"))
    ]
    completed = [
        _complete_campaign_delta(
            profile, tmp_path / "audit-{}.json".format(index)
        )
        for index, profile in enumerate(profiles)
    ]

    assert completed[0][0]["profile_sha256"] != completed[1][0]["profile_sha256"]
    assert (
        completed[0][1]["provenance"]["campaign_sha256"]
        != completed[1][1]["provenance"]["campaign_sha256"]
    )
    summary = tmp_path / "refusal.json"
    assert cli.main([
        "corpus", "merge",
        *(str(item[2]) for item in completed),
        "--profile", str(profiles[0].profile_path),
        "--summary", str(summary),
    ]) == 1
    assert {item["rule"] for item in json.loads(summary.read_text())["refused"]} == {
        "incompatible_campaign"
    }


def test_campaign_identity_binds_base_corpus_bytes_and_cli_refuses(tmp_path):
    from tardigrade import cli

    firmware = tmp_path / "firmware.elf"
    firmware.write_bytes(b"same firmware")
    corpora = [empty_corpus(), empty_corpus()]
    corpora[1]["entries"].append(seed_entry("w[0]"))
    profiles = []
    completed = []
    for shard_index, corpus in enumerate(corpora):
        directory = tmp_path / "runner-{}".format(shard_index)
        directory.mkdir()
        corpus_path = directory / "corpus.yaml"
        write_corpus_atomic(corpus_path, corpus)
        profile = _campaign_profile(
            directory / "profile.yaml", corpus_path, firmware, shard_index
        )
        profiles.append(profile)
        completed.append(_complete_campaign_delta(profile, directory / "audit.json"))

    assert completed[0][0] == completed[1][0]
    assert (
        completed[0][1]["provenance"]["campaign_sha256"]
        != completed[1][1]["provenance"]["campaign_sha256"]
    )
    summary = tmp_path / "refusal.json"
    assert cli.main([
        "corpus", "merge",
        *(str(item[2]) for item in completed),
        "--profile", str(profiles[0].profile_path),
        "--summary", str(summary),
    ]) == 1
    rules = {item["rule"] for item in json.loads(summary.read_text())["refused"]}
    assert rules == {"incompatible_campaign", "working_base"}


def test_effective_campaign_inputs_ignore_profile_shard_assignment(tmp_path):
    firmware = tmp_path / "firmware.elf"
    firmware.write_bytes(b"same firmware")
    profiles = []
    for shard_index in (0, 1):
        path = tmp_path / "shard-{}.yaml".format(shard_index)
        path.write_text(
            "\n".join([
                "base_profile: {}".format(
                    ROOT / "tests/fixtures/chain_corpus/profile_strict.yaml"
                ),
                "bootloader:",
                "  elf: {}".format(firmware),
                "fault_sweep:",
                "  phase2_fault:",
                "    state_search:",
                "      shard_count: 2",
                "      shard_index: {}".format(shard_index),
                "",
            ]),
            encoding="utf-8",
        )
        profiles.append(load_profile(path, repo_root=ROOT))

    first = _state_search_shard_inputs(profiles[0], ROOT)
    second = _state_search_shard_inputs(profiles[1], ROOT)

    assert first == second


def test_shard_delta_lifecycle_invalidates_stale_evidence_and_finishes_after_report(
    tmp_path,
):
    corpus_path = tmp_path / "corpus.yaml"
    base = empty_corpus()
    write_corpus_atomic(corpus_path, base)

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.shard_count = 2
    search.shard_index = 1
    delta_path = corpus_path.with_name(corpus_path.name + ".shard-1.delta.yaml")
    write_delta_atomic(
        delta_path,
        make_delta(
            base,
            [],
            [],
            provenance=_completed_provenance(1, 2),
        ),
    )

    robot_vars = []
    context = _chain_corpus_context(
        SimpleNamespace(corpus=corpus_path),
        profile,
        ROOT,
        robot_vars,
    )
    envelope = Path(dict(item.split(":", 1) for item in robot_vars)["CHAIN_CORPUS_FILE"])
    try:
        pending = load_delta(delta_path)
        assert pending["provenance"]["audit"] == {"status": "pending"}
        assert pending["provenance"]["firmware_sha256"] == "0" * 64
        assert pending["rows"] == []
        assert {
            item["rule"]
            for item in delta_provenance_refusals([pending], required=True)
        } == {"audit_incomplete"}

        shard_inputs = {
            "firmware_sha256": "d" * 64,
            "profile_sha256": "e" * 64,
            "tardigrade_revision": "f" * 40,
        }
        _bind_chain_corpus_delta_campaign(context, profile, shard_inputs)
        _finish_chain_corpus(context, profile, [])
        completed = load_delta(delta_path)
        assert completed["provenance"]["firmware_sha256"] == "d" * 64
        assert completed["provenance"]["campaign_sha256"] == json_digest({
            "chain_corpus_sha256": context["input_sha256"],
            "profile_sha256": "e" * 64,
            "tardigrade_revision": "f" * 40,
        })
        assert {
            item["rule"]
            for item in delta_provenance_refusals([completed], required=True)
        } == {"audit_incomplete"}

        report_path = tmp_path / "audit.json"
        report_path.write_bytes(b'{"verdict":"FAIL -- assertion"}\n')
        failed_report_sha256 = hashlib.sha256(report_path.read_bytes()).hexdigest()

        _record_chain_corpus_delta_audit(context, report_path, "failed")
        failed = load_delta(delta_path)
        assert failed["provenance"]["audit"] == {
            "status": "failed",
            "report_sha256": failed_report_sha256,
        }
        assert {
            item["rule"]
            for item in delta_provenance_refusals([failed], required=True)
        } == {"audit_failed"}

        with pytest.raises(ValueError, match="passing verdict"):
            _record_chain_corpus_delta_audit(context, report_path, "passed")
        assert load_delta(delta_path) == failed

        report_path.write_bytes(b'{"verdict":"PASS"}\n')
        passed_report_sha256 = hashlib.sha256(report_path.read_bytes()).hexdigest()
        _record_chain_corpus_delta_audit(context, report_path, "passed")
        passed = load_delta(delta_path)
        audit = passed["provenance"]["audit"]
        assert audit["status"] == "passed"
        assert audit["report_sha256"] == passed_report_sha256
        assert audit["delta_sha256"] == delta_payload_sha256(passed)
        assert delta_provenance_refusals([passed], required=True) == []
    finally:
        envelope.unlink(missing_ok=True)


def test_new_shard_run_owns_all_later_delta_transitions(tmp_path):
    corpus_path = tmp_path / "corpus.yaml"
    write_corpus_atomic(corpus_path, empty_corpus())
    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.shard_count = 2
    search.shard_index = 1

    envelopes = []

    def start_run():
        robot_vars = []
        context = _chain_corpus_context(
            SimpleNamespace(corpus=corpus_path), profile, ROOT, robot_vars
        )
        envelopes.append(Path(
            dict(item.split(":", 1) for item in robot_vars)["CHAIN_CORPUS_FILE"]
        ))
        return context

    try:
        first = start_run()
        second = start_run()
        second_marker = Path(second["delta_path"]).read_bytes()
        with pytest.raises(ChainCorpusError, match="superseded"):
            _bind_chain_corpus_delta_campaign(
                first,
                profile,
                {"firmware_sha256": "d" * 64, "profile_sha256": "e" * 64},
            )
        assert Path(second["delta_path"]).read_bytes() == second_marker

        owner = start_run()
        inputs = {"firmware_sha256": "d" * 64, "profile_sha256": "e" * 64}
        _bind_chain_corpus_delta_campaign(owner, profile, inputs)
        _finish_chain_corpus(owner, profile, [])
        report_path = tmp_path / "audit.json"
        report_path.write_text('{"verdict":"FAIL"}\n', encoding="utf-8")
        _record_chain_corpus_delta_audit(owner, report_path, "failed")

        replacement = start_run()
        replacement_marker = Path(replacement["delta_path"]).read_bytes()
        report_path.write_text('{"verdict":"PASS"}\n', encoding="utf-8")
        with pytest.raises(ChainCorpusError, match="superseded"):
            _record_chain_corpus_delta_audit(owner, report_path, "passed")
        assert Path(replacement["delta_path"]).read_bytes() == replacement_marker
    finally:
        for envelope in envelopes:
            envelope.unlink(missing_ok=True)
