# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import copy
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import chain_corpus  # noqa: E402
from audit_bootloader import (  # noqa: E402
    _bind_chain_corpus_delta_campaign,
    _chain_corpus_context,
    _finish_chain_corpus,
    _record_chain_corpus_delta_audit,
    _state_search_shard_inputs,
)
from chain_corpus import (  # noqa: E402
    ChainCorpusError,
    delta_text,
    empty_corpus,
    load_delta,
    make_delta,
    seed_entry,
    write_corpus_atomic,
    write_delta_atomic,
    write_delta_atomic_if_unchanged,
)
from profile_loader import load_profile  # noqa: E402


def _sharded_profile(tmp_path, corpus_path, firmware_path, shard_index=0):
    profile_path = tmp_path / "profile-shard-{}.yaml".format(shard_index)
    profile_path.write_text(
        "\n".join([
            "base_profile: {}".format(
                ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml"
            ),
            "bootloader:",
            "  elf: {}".format(firmware_path),
            "fault_sweep:",
            "  phase2_fault:",
            "    state_search:",
            "      shard_count: 2",
            "      shard_index: {}".format(shard_index),
            "      corpus:",
            "        path: {}".format(corpus_path),
            "",
        ]),
        encoding="utf-8",
    )
    return load_profile(profile_path, repo_root=ROOT)


def _sample_rows(entry_id):
    return [
        {
            "fault_type": "rs",
            "boot_outcome": "success",
            "fault_class": "clean",
            "recovery_state_search_summary": {
                "complete": True,
                "stopped_reason": "complete",
                "corpus": {
                    "entries_available": 1,
                    "entries_replayed": 1,
                    "entries_approximate": 0,
                    "entries_not_found": 0,
                    "entries_deferred": 0,
                    "replay_boots": 1,
                    "exploration_boots": 1,
                    "replay_elapsed_s": 0.05,
                    "records": [
                        {
                            "id": entry_id,
                            "status": "replayed",
                            "resolved_keys": ["w[0]"],
                            "resolved_point_ids": ["p_0"],
                            "resolutions": ["exact"],
                            "boot_outcome": "success",
                            "fault_class": "clean",
                        }
                    ],
                },
            },
            "corpus_replay": {
                "entry_id": entry_id,
                "final": True,
            },
        },
        {
            "fault_type": "rs",
            "boot_outcome": "no_boot",
            "fault_class": "brick",
            "recovery_state_search": {
                "state_id": "s1",
                "depth": 1,
                "cut_keys": ["w[1]"],
                "point_ids": ["p_1"],
            },
            "finding_codes": ["NO_BOOT"],
        },
    ]


def _start_context(profile):
    variables = []
    context = _chain_corpus_context(
        SimpleNamespace(corpus=None), profile, ROOT, variables
    )
    envelope = Path(
        dict(item.split(":", 1) for item in variables)["CHAIN_CORPUS_FILE"]
    )
    return context, envelope


def test_passing_sharded_audit_renders_delta_once_per_write_and_bytes_match(
    tmp_path, monkeypatch
):
    firmware = tmp_path / "firmware.elf"
    firmware.write_bytes((ROOT / "examples/phase2_mram_parity/firmware.elf").read_bytes())
    corpus_path = tmp_path / "corpus.yaml"
    base = empty_corpus()
    entry = seed_entry("w[0]")
    base["entries"].append(entry)
    write_corpus_atomic(corpus_path, base)
    profile = _sharded_profile(tmp_path, corpus_path, firmware, shard_index=0)
    rows = _sample_rows(entry["id"])

    real_delta_text = chain_corpus.delta_text
    calls = []

    def counting_delta_text(delta):
        rendered = real_delta_text(delta)
        calls.append(
            (
                (delta.get("provenance") or {}).get("audit", {}).get("status"),
                len(delta.get("rows") or ()),
                len(delta.get("replay_records") or ()),
            )
        )
        return rendered

    monkeypatch.setattr(chain_corpus, "delta_text", counting_delta_text)

    context, envelope = _start_context(profile)
    try:
        assert len(calls) == 1
        assert Path(context["delta_path"]).read_bytes() == real_delta_text(
            context["delta"]
        ).encode("utf-8")

        inputs = _state_search_shard_inputs(profile, ROOT)
        _bind_chain_corpus_delta_campaign(context, profile, inputs)
        assert len(calls) == 2
        assert Path(context["delta_path"]).read_bytes() == real_delta_text(
            context["delta"]
        ).encode("utf-8")

        calls_before_post_search = len(calls)
        _finish_chain_corpus(context, profile, rows)
        assert len(calls) - calls_before_post_search == 1
        assert Path(context["delta_path"]).read_bytes() == real_delta_text(
            context["delta"]
        ).encode("utf-8")

        report_path = tmp_path / "audit.json"
        report_path.write_text('{"verdict":"FAIL"}\n', encoding="utf-8")
        _record_chain_corpus_delta_audit(context, report_path, "failed")
        assert len(calls) - calls_before_post_search == 2
        assert Path(context["delta_path"]).read_bytes() == real_delta_text(
            context["delta"]
        ).encode("utf-8")

        report_path.write_text('{"verdict":"PASS"}\n', encoding="utf-8")
        _record_chain_corpus_delta_audit(context, report_path, "passed")
        assert len(calls) - calls_before_post_search == 3
        assert Path(context["delta_path"]).read_bytes() == real_delta_text(
            context["delta"]
        ).encode("utf-8")

        # Across the three post-search delta writes (finish, failed, passed),
        # the full delta is rendered once per write (3 total, not 5).
        post_search_calls = calls[calls_before_post_search:]
        assert post_search_calls == [
            ("pending", 1, 1),
            ("failed", 1, 1),
            ("passed", 1, 1),
        ]
        assert len(calls) == 5
    finally:
        envelope.unlink(missing_ok=True)


def test_delta_ownership_still_enforced_when_superseded_between_writes(
    tmp_path, monkeypatch
):
    firmware = tmp_path / "firmware.elf"
    firmware.write_bytes((ROOT / "examples/phase2_mram_parity/firmware.elf").read_bytes())
    corpus_path = tmp_path / "corpus.yaml"
    base = empty_corpus()
    entry = seed_entry("w[0]")
    base["entries"].append(entry)
    write_corpus_atomic(corpus_path, base)
    profile = _sharded_profile(tmp_path, corpus_path, firmware, shard_index=0)
    rows = _sample_rows(entry["id"])

    context, envelope = _start_context(profile)
    try:
        inputs = _state_search_shard_inputs(profile, ROOT)
        _bind_chain_corpus_delta_campaign(context, profile, inputs)
        _finish_chain_corpus(context, profile, rows)

        delta_path = Path(context["delta_path"])
        rival = copy.deepcopy(load_delta(delta_path))
        rival["provenance"]["producer_run_id"] = "f" * 32
        rival_bytes = write_delta_atomic(delta_path, rival)

        real_delta_text = chain_corpus.delta_text
        superseded_renders = []

        def spy_delta_text(delta):
            superseded_renders.append(delta)
            return real_delta_text(delta)

        monkeypatch.setattr(chain_corpus, "delta_text", spy_delta_text)

        report_path = tmp_path / "audit.json"
        report_path.write_text('{"verdict":"FAIL"}\n', encoding="utf-8")
        with pytest.raises(ChainCorpusError, match="superseded by another run"):
            _record_chain_corpus_delta_audit(context, report_path, "failed")

        assert delta_path.read_bytes() == rival_bytes
        assert load_delta(delta_path) == rival
        # Ownership check fails before rendering the new delta.
        assert superseded_renders == []
    finally:
        envelope.unlink(missing_ok=True)


def test_write_delta_atomic_if_unchanged_expected_bytes_and_legacy_mapping(
    tmp_path, monkeypatch
):
    path = tmp_path / "corpus.yaml.shard-0.delta.yaml"
    first = make_delta(
        empty_corpus(),
        [],
        [],
        provenance={
            "firmware_sha256": "0" * 64,
            "campaign_sha256": "0" * 64,
            "producer_run_id": "1" * 32,
            "shard_index": 0,
            "shard_count": 2,
            "audit": {"status": "pending"},
        },
    )
    second = copy.deepcopy(first)
    second["provenance"]["firmware_sha256"] = "a" * 64
    third = copy.deepcopy(second)
    third["provenance"]["audit"] = {"status": "failed", "report_sha256": "b" * 64}

    real_delta_text = chain_corpus.delta_text
    count = [0]

    def counting(delta):
        count[0] += 1
        return real_delta_text(delta)

    monkeypatch.setattr(chain_corpus, "delta_text", counting)

    first_bytes = write_delta_atomic(path, first)
    assert count[0] == 1
    assert first_bytes == real_delta_text(first).encode("utf-8")
    count[0] = 0

    second_bytes = write_delta_atomic_if_unchanged(
        path, second, expected_bytes=first_bytes
    )
    assert count[0] == 1
    assert path.read_bytes() == second_bytes

    # Passing expected_delta as a legacy Mapping still works.
    third_bytes = write_delta_atomic_if_unchanged(path, third, second)
    assert path.read_bytes() == third_bytes
    assert load_delta(path) == third
