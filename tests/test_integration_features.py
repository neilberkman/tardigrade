# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import summarize_known_findings  # noqa: E402
from chain_corpus import (  # noqa: E402
    CorpusPublishRefused,
    make_delta,
    publish_deltas,
    seed_entry,
)
from fault_plan import sample_operation_cuts  # noqa: E402
from profile_loader import ProfileError  # noqa: E402
from result_checks import _finalize_result_status  # noqa: E402
from stimulus import StimulusAPI  # noqa: E402


def test_max_cuts_is_even_and_keeps_program_and_erase_edges() -> None:
    entries = [(index, "w") for index in range(10)] + [
        (index, "e") for index in range(6)
    ]

    sampled = sample_operation_cuts(entries, max_cuts=8)

    programs = [point for point, kind in sampled if kind == "w"]
    erases = [point for point, kind in sampled if kind == "e"]
    assert programs[0] == 0 and programs[-1] == 9
    assert erases[0] == 0 and erases[-1] == 5
    assert len(sampled) == 8


def test_max_cuts_keeps_interior_torn_word_override_pins() -> None:
    entries = [(index, "w") for index in range(12)] + [
        (index, "e") for index in range(8)
    ]

    sampled = sample_operation_cuts(
        entries,
        max_cuts=8,
        pinned_cuts={("program", 7), ("erase", 3)},
    )

    assert (7, "w") in sampled
    assert (3, "e") in sampled
    assert (0, "w") in sampled and (11, "w") in sampled
    assert (0, "e") in sampled and (7, "e") in sampled


def test_max_cuts_rejects_budget_smaller_than_edges_and_pins() -> None:
    entries = [(index, "w") for index in range(10)]

    with pytest.raises(ProfileError, match="pinned torn-word overrides"):
        sample_operation_cuts(
            entries,
            max_cuts=2,
            pinned_cuts={("program", 4)},
        )


def test_effective_status_and_cut_word_finding_are_reported_per_cycle() -> None:
    address = "0x10100208"
    result = {
        "fault_type": "w",
        "fault_address": address,
        "fault_injected": True,
        "boot_outcome": "success",
        "signals": {"uncorrectable_words_at_fault": [address]},
        "invariant_violations": [{"name": "journal_consistent"}],
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success", "signals": {}},
            {
                "cycle": 1,
                "boot_outcome": "hard_fault",
                "signals": {
                    "uncorrectable_read": {
                        "read_observed": True,
                        "word_addresses": [address],
                    }
                },
            },
        ],
    }

    _finalize_result_status(result)

    assert result["boot_outcome"] == "success"
    assert result["effective_outcome"] == "checks_failed"
    assert result["effective_failed_checks"] == [
        {"kind": "invariant", "name": "journal_consistent"}
    ]
    assert result["operation_kind"] == "program"
    assert result["status"] == "cut_and_judged"
    assert "finding_class" not in result
    assert result["uncorrectable_cut_word_cycles"] == [1]
    assert result["boot_cycles"][1]["finding_address"] == address


def test_known_findings_count_distinct_states_and_reject_overlap() -> None:
    rows = [
        {"point_id": "one", "finding_codes": ["A"]},
        {"point_id": "one", "finding_codes": ["A"]},
        {"point_id": "two", "finding_codes": ["A", "B"]},
    ]
    failures = [{"point_id": "one"}, {"point_id": "two"}]
    classes = [
        {"name": "alpha", "finding_codes": ["A"], "failed_checks": []},
        {"name": "beta", "finding_codes": ["B"], "failed_checks": []},
    ]

    summary = summarize_known_findings(rows, failures, classes)

    assert summary["counts"] == {"alpha": 1, "beta": 0}
    assert summary["unclassified"] == 1
    assert summary["unclassified_states"][0]["reason"] == "multiple_matching_classes"


def test_known_finding_without_failure_is_unclassified() -> None:
    summary = summarize_known_findings(
        [{"point_id": "one", "finding_class": "expected_code"}],
        [],
        [
            {
                "name": "expected",
                "finding_codes": ["expected_code"],
                "failed_checks": [],
            }
        ],
    )

    assert summary["counts"] == {"expected": 0}
    assert summary["unclassified"] == 1
    assert summary["unclassified_states"][0]["reason"] == "finding_without_failure"


def test_timeout_has_infrastructure_status_and_requested_operation_kind() -> None:
    result = {
        "fault_requested_type": "e",
        "fault_injected": False,
        "boot_outcome": "timeout",
        "timeout": True,
    }

    _finalize_result_status(result)

    assert result["operation_kind"] == "erase"
    assert result["status"] == "infrastructure_failure"
    assert result["error_kind"] == "timeout"
    assert result["effective_outcome"] == "timeout"


def test_publish_refuses_working_entries_missing_from_replay_listing() -> None:
    working = {
        "schema_version": 1,
        "entries": [seed_entry("w[0]")],
        "retired": [],
    }
    delta = make_delta(working, [], [])

    with pytest.raises(CorpusPublishRefused) as error:
        publish_deltas(working, [delta])

    refusal = error.value.report["refused"][0]
    assert refusal["rule"] == "complete_replay_listing"
    assert refusal["entry_ids"] == [working["entries"][0]["id"]]


def test_stimulus_queues_by_boot_and_reinstalls_idle_hook_after_reset() -> None:
    current = {"boot": 0, "reset": "power_on"}
    delivered: list[int] = []
    installed: list[tuple[str, object]] = []
    removed: list[object] = []

    class Peripheral:
        def WriteChar(self, value: int) -> None:
            delivered.append(value)

    def install(symbol: str, callback):
        token = (symbol, callback, len(installed))
        installed.append((symbol, callback))
        return token

    api = StimulusAPI(
        peripheral_resolver=lambda _name: Peripheral(),
        hook_installer=install,
        hook_remover=removed.append,
        boot_index_provider=lambda: current["boot"],
        reset_kind_provider=lambda: current["reset"],
    )
    frame_id = api.queue_frame(
        "sysbus.uart0",
        b"ok",
        boot_index=1,
        idle_symbol="host_idle",
        quiet_gap=2,
        response_predicate=lambda value: value == b"ack",
    )
    assert installed == []  # Future-boot hooks are not left active.

    current.update(boot=1, reset="firmware_requested")
    api.after_machine_reset()
    callback = installed[-1][1]
    callback()
    assert delivered == []
    callback()
    assert delivered == [ord("o"), ord("k")]
    assert api.observe_response(b"ack") == [frame_id]
    assert len(removed) == 1
    assert [event["status"] for event in api.report()] == [
        "delivered",
        "response_matched",
    ]

    api.before_machine_reset()
    assert len(removed) == 1
    api.after_machine_reset()
    assert len(installed) == 1  # No pending frames require another idle hook.


def test_stimulus_defers_unpaced_frames_until_the_target_boot() -> None:
    current_boot = {"value": 0}
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: current_boot["value"],
        reset_kind_provider=lambda: "power_loss",
    )

    api.queue_frame("uart", b"later", boot_index=1)
    assert delivered == []

    current_boot["value"] = 1
    api.after_machine_reset()
    assert delivered == [b"later"]
