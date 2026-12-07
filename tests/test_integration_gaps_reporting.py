# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import (  # noqa: E402
    apply_unclassified_finding_policy,
    summarize_runtime_sweep,
    summarize_known_findings,
)
from fault_classification import result_is_timeout  # noqa: E402
from profile_loader import _parse_known_findings  # noqa: E402
from result_checks import _finalize_result_status  # noqa: E402


def test_unclassified_policy_never_weakens_a_verdict() -> None:
    assert apply_unclassified_finding_policy("FAIL -- control failed", 0) == (
        "FAIL -- control failed"
    )
    assert apply_unclassified_finding_policy("FAIL -- control failed", 2) == (
        "FAIL -- control failed"
    )
    assert apply_unclassified_finding_policy("INCONCLUSIVE -- incomplete", 0) == (
        "INCONCLUSIVE -- incomplete"
    )
    assert apply_unclassified_finding_policy("INCONCLUSIVE -- incomplete", 2) == (
        "INCONCLUSIVE -- incomplete"
    )
    assert apply_unclassified_finding_policy("PASS", 0) == "PASS"
    assert apply_unclassified_finding_policy("PASS", 2) == (
        "FAIL -- 2 unclassified finding state(s)"
    )


def test_followup_timeout_fails_by_default_and_tolerates_with_opt_in() -> None:
    base = {
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "success",
        "final_boot_outcome": "timeout",
        "timeout": True,
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success"},
            {"cycle": 1, "boot_outcome": "timeout", "stop_reason": "wall_timeout"},
        ],
    }

    # Default: fail closed (counts as timeout, unverified, campaign incomplete).
    default_result = copy.deepcopy(base)
    _finalize_result_status(default_result)

    assert default_result["status"] == "infrastructure_failure"
    assert default_result["verified"] is False
    assert default_result["followup_timeout"] is True
    assert default_result["followup_timeout_cycles"] == [1]
    assert default_result["error_kind"] == "followup_timeout"
    assert default_result["effective_outcome"] == "timeout"
    assert result_is_timeout(default_result) is True

    default_summary = summarize_runtime_sweep([default_result], expected_fault_points=1)
    assert default_summary["timeout_points"] == 1
    assert default_summary["campaign_complete"] is False
    assert default_summary["campaign_integrity"]["timeouts"] == 1

    # Explicit opt-in: tolerated follow-up timeout keeps cut_and_judged and is named in summary.
    tolerated = copy.deepcopy(base)
    _finalize_result_status(tolerated, allow_followup_timeout=True)

    assert tolerated["status"] == "cut_and_judged"
    assert tolerated["followup_timeout"] is True
    assert tolerated["followup_timeout_tolerated"] is True
    assert tolerated["followup_timeout_cycles"] == [1]
    assert "error_kind" not in tolerated
    assert tolerated["effective_outcome"] == "success"
    assert result_is_timeout(tolerated) is False

    tolerated_summary = summarize_runtime_sweep([tolerated], expected_fault_points=1)
    assert tolerated_summary["timeout_points"] == 0
    assert tolerated_summary["issue_points"] == 0
    assert tolerated_summary["campaign_integrity"]["timeouts"] == 0
    assert tolerated_summary["tolerated_followup_timeouts"]["count"] == 1
    assert tolerated_summary["tolerated_followup_timeouts"]["points"][0][
        "followup_timeout_cycles"
    ] == [1]


def test_followup_budget_timeout_is_recorded_but_terminal_failure_is_not() -> None:
    result = {
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success"},
            {"cycle": 1, "boot_outcome": "no_boot", "stop_reason": "budget"},
            {
                "cycle": 2,
                "boot_outcome": "hard_fault",
                "stop_reason": "wall_timeout(10s)",
            },
        ],
    }

    _finalize_result_status(result)

    assert result["status"] == "infrastructure_failure"
    assert result["verified"] is False
    assert result["error_kind"] == "followup_timeout"
    assert result["followup_timeout_cycles"] == [1]

    tolerated = copy.deepcopy(result)
    tolerated.pop("status", None)
    tolerated.pop("error_kind", None)
    _finalize_result_status(tolerated, allow_followup_timeout=True)
    assert tolerated["status"] == "cut_and_judged"
    assert tolerated["followup_timeout_tolerated"] is True
    assert tolerated["followup_timeout_cycles"] == [1]


def test_initial_budget_timeout_and_infrastructure_error_are_not_masked() -> None:
    initial_timeout = {
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "no_boot",
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "no_boot", "stop_reason": "budget"},
            {"cycle": 1, "boot_outcome": "timeout"},
        ],
    }
    infrastructure_error = {
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "success",
        "infrastructure_error": True,
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success"},
            {"cycle": 1, "boot_outcome": "timeout"},
        ],
    }

    _finalize_result_status(initial_timeout)
    _finalize_result_status(infrastructure_error)

    assert initial_timeout["status"] == "infrastructure_failure"
    assert "followup_timeout" not in initial_timeout
    assert infrastructure_error["status"] == "infrastructure_failure"
    assert "followup_timeout" not in infrastructure_error


def test_initial_unresolved_budget_sets_timeout_labels_and_aggregate() -> None:
    result = {
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "no_boot",
        "infrastructure_error": True,
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "no_boot", "stop_reason": "budget"},
            {"cycle": 1, "boot_outcome": "timeout", "stop_reason": "wall_timeout"},
        ],
    }

    _finalize_result_status(result)
    summary = summarize_runtime_sweep([result], expected_fault_points=1)

    assert result["status"] == "infrastructure_failure"
    assert result["effective_outcome"] == "timeout"
    assert result["error_kind"] == "timeout"
    assert result["infrastructure_error"] is True
    assert summary["campaign_integrity"]["timeouts"] == 1


def test_finalized_timeout_preserves_specific_wall_timeout_kind() -> None:
    result = {
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "timeout",
        "timeout": True,
        "error_kind": "wall_timeout",
        "boot_cycles": [{"cycle": 0, "boot_outcome": "timeout"}],
    }

    _finalize_result_status(result)

    assert result["status"] == "infrastructure_failure"
    assert result["effective_outcome"] == "timeout"
    assert result["error_kind"] == "wall_timeout"


@pytest.mark.parametrize(
    ("error_kind", "expected_kind"),
    [
        ("invariant_evaluation_error", "invariant_evaluation_error"),
        (None, "runner_error"),
    ],
)
def test_followup_timeout_does_not_replace_independent_infrastructure_error(
    error_kind, expected_kind
) -> None:
    result = {
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "success",
        "infrastructure_error": True,
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success"},
            {"cycle": 1, "boot_outcome": "timeout", "stop_reason": "wall_timeout"},
        ],
    }
    if error_kind is not None:
        result["error_kind"] = error_kind

    _finalize_result_status(result)

    assert result["status"] == "infrastructure_failure"
    assert result["effective_outcome"] == "infra_error"
    assert result["error_kind"] == expected_kind
    assert "followup_timeout" not in result


@pytest.mark.parametrize("initial", [None, "unknown"])
def test_followup_timeout_requires_a_concrete_initial_observation(initial) -> None:
    initial_cycle = {"cycle": 0}
    if initial is not None:
        initial_cycle["boot_outcome"] = initial
    result = {
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": initial or "unknown",
        "boot_cycles": [
            initial_cycle,
            {"cycle": 1, "boot_outcome": "timeout", "stop_reason": "wall_timeout"},
        ],
    }

    _finalize_result_status(result)

    assert result["status"] == "infrastructure_failure"
    assert result["effective_outcome"] == "timeout"
    assert result["error_kind"] == "timeout"
    assert "followup_timeout" not in result


def test_followup_timeout_exemption_accepts_a_terminal_initial_observation() -> None:
    result = {
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "success",
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "success"},
            {"cycle": 1, "boot_outcome": "timeout", "stop_reason": "wall_timeout"},
        ],
    }

    _finalize_result_status(result, allow_followup_timeout=True)

    assert result["status"] == "cut_and_judged"
    assert result["effective_outcome"] == "success"
    assert result["followup_timeout"] is True
    assert result["followup_timeout_tolerated"] is True
    assert "error_kind" not in result


def test_initial_timeout_remains_infrastructure_failure_and_skip_is_distinct() -> None:
    timed_out = {
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "timeout",
        "timeout": True,
        "boot_cycles": [
            {"cycle": 0, "boot_outcome": "timeout"},
            {"cycle": 1, "boot_outcome": "timeout"},
        ],
    }
    skipped = {
        "fault_requested_type": "e",
        "fault_injected": False,
        "boot_outcome": "skipped",
        "skip_reason": "outside selected range",
    }

    _finalize_result_status(timed_out)
    _finalize_result_status(skipped)

    assert timed_out["status"] == "infrastructure_failure"
    assert skipped["status"] == "skipped"


def test_uncorrectable_cut_word_requires_every_executed_cycle() -> None:
    address = "0x10100208"
    partial = {
        "fault_type": "w",
        "fault_address": address,
        "fault_injected": True,
        "signals": {"uncorrectable_words_at_fault": [address]},
        "boot_outcome": "success",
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
    complete = {
        **partial,
        "boot_outcome": "hard_fault",
        "boot_cycles": [
            {
                "cycle": cycle,
                "boot_outcome": "hard_fault",
                "signals": {
                    "uncorrectable_read": {
                        "read_observed": True,
                        "word_addresses": [address],
                    }
                },
            }
            for cycle in (0, 1)
        ],
    }

    _finalize_result_status(partial)
    _finalize_result_status(complete)

    assert "finding_class" not in partial
    assert partial["uncorrectable_cut_word_cycles"] == [1]
    assert complete["finding_class"] == "uncorrectable_read_of_cut_word"
    assert complete["uncorrectable_cut_word_cycles"] == [0, 1]


def test_uncorrectable_cut_word_rejects_conflicting_or_malformed_addresses() -> None:
    address = 0x10100208
    base = {
        "fault_type": "w",
        "fault_address": address,
        "fault_injected": True,
        "mram_fault_evidence": {"uncorrectable_word_address": address},
        "recovery_state_search": {"chain": {"cuts": [
            {"operation": "write", "operation_index": 3, "address": address}
        ]}},
        "signals": {"uncorrectable_words_at_fault": [address]},
        "boot_outcome": "hard_fault",
        "boot_cycles": [
            {
                "cycle": cycle,
                "boot_outcome": "hard_fault",
                "signals": {"uncorrectable_read": {
                    "read_observed": True, "word_addresses": [address],
                }},
            }
            for cycle in (0, 1)
        ],
    }
    valid = copy.deepcopy(base)
    _finalize_result_status(valid)
    assert valid["finding_class"] == "uncorrectable_read_of_cut_word"

    mutations = [
        lambda row: row["mram_fault_evidence"].update(
            uncorrectable_word_address=address + 16
        ),
        lambda row: row.update(fault_address=address + 16),
        lambda row: row["recovery_state_search"]["chain"]["cuts"][-1].update(
            address=address + 16
        ),
        lambda row: row.update(fault_address=1.5),
        lambda row: row.update(mram_fault_evidence="invalid"),
        lambda row: row.update(recovery_state_search="invalid"),
        lambda row: row["recovery_state_search"].update(chain="invalid"),
        lambda row: row["recovery_state_search"]["chain"].update(cuts="invalid"),
        lambda row: row["recovery_state_search"]["chain"].update(cuts=["invalid"]),
    ]
    for mutate in mutations:
        result = copy.deepcopy(base)
        mutate(result)
        _finalize_result_status(result)
        assert "finding_class" not in result


def test_invariant_finding_code_is_promoted_to_result_codes() -> None:
    result = {
        "fault_type": "w",
        "fault_injected": True,
        "boot_outcome": "success",
        "invariant_violations": [
            {
                "name": "records_survive",
                "details": {"finding_code": "RECORD_LOSS"},
            }
        ],
    }

    _finalize_result_status(result)

    assert result["finding_codes"] == ["RECORD_LOSS"]


def test_known_finding_profile_parses_precise_matchers() -> None:
    parsed = _parse_known_findings(
        {
            "lost_first_record": {
                "finding_codes": ["RECORD_LOSS"],
                "failed_checks_exact": ["records_survive"],
                "failed_checks_none": ["header_survives"],
                "cut_index_ranges": {"program": [2, 8]},
                "paths": {
                    "after_cut": {"unchanged": ["head"], "lost": ["record[0]"]},
                    "after_repeat": {"unchanged": ["head"], "lost": ["record[0]"]},
                },
                "written_values": [17, {"value": 34}],
                "cycle_boot_outcomes": ["hard_fault", "success"],
            }
        }
    )

    item = parsed[0]
    assert item["exactly_failed_checks"] == ["records_survive"]
    assert item["none_failed_checks"] == ["header_survives"]
    assert item["cut_index_ranges"] == {
        "program": [{"start": 2, "end": 8}]
    }
    assert item["boot_outcomes"] == ["hard_fault", "success"]


def test_known_findings_use_precise_evidence_and_state_identity() -> None:
    def row(point: str, cut: int, state: str, lost: str, value: int) -> dict:
        return {
            "point_id": point,
            "fault_at": cut,
            "operation_kind": "program",
            "state_identity": state,
            "finding_codes": ["RECORD_LOSS"],
            "effective_failed_checks": [
                {"kind": "invariant", "name": "records_survive"}
            ],
            "boot_cycles": [
                {
                    "cycle": 0,
                    "boot_outcome": "hard_fault",
                    "semantic_state": {
                        "unchanged_paths": ["head"],
                        "lost_paths": [lost],
                        "written_values": [value],
                    },
                },
                {
                    "cycle": 1,
                    "boot_outcome": "success",
                    "semantic_state": {
                        "unchanged_paths": ["head"],
                        "lost_paths": [lost],
                    },
                },
            ],
        }

    rows = [
        row("w[3]", 3, "state-a", "record[0]", 17),
        row("w[4]", 4, "state-a", "record[0]", 17),
        row("w[18]", 18, "state-b", "record[1]", 34),
    ]
    failures = [
        {"point_id": "w[3]", "state_identity": "state-a"},
        {"point_id": "w[4]", "state_identity": "state-a"},
        {"point_id": "w[18]", "state_identity": "state-b"},
    ]
    classes = _parse_known_findings(
        {
            "first": {
                "finding_codes": ["RECORD_LOSS"],
                "exactly_failed_checks": ["records_survive"],
                "cut_index_ranges": {"program": [0, 10]},
                "paths_after_cut": {"unchanged": ["head"], "lost": ["record[0]"]},
                "paths_after_repeat": {"unchanged": ["head"], "lost": ["record[0]"]},
                "written_values": [17],
                "boot_outcomes": ["hard_fault", "success"],
            },
            "second": {
                "finding_codes": ["RECORD_LOSS"],
                "exactly_failed_checks": ["records_survive"],
                "cut_index_ranges": {"program": [11, 30]},
                "paths_after_cut": {"unchanged": ["head"], "lost": ["record[1]"]},
                "paths_after_repeat": {"unchanged": ["head"], "lost": ["record[1]"]},
                "written_values": [34],
                "boot_outcomes": ["hard_fault", "success"],
            },
        }
    )

    summary = summarize_known_findings(rows, failures, classes)

    assert summary["counts"] == {"first": 1, "second": 1}
    assert summary["unclassified"] == 0


def test_unrelated_failed_check_prevents_exact_match() -> None:
    rows = [
        {
            "point_id": "w[3]",
            "state_identity": "state-a",
            "finding_codes": ["RECORD_LOSS"],
            "effective_failed_checks": [
                {"name": "records_survive"},
                {"name": "header_survives"},
            ],
        }
    ]
    classes = _parse_known_findings(
        {
            "record_loss": {
                "finding_codes": ["RECORD_LOSS"],
                "exactly_failed_checks": ["records_survive"],
            }
        }
    )

    summary = summarize_known_findings(
        rows, [{"point_id": "w[3]", "state_identity": "state-a"}], classes
    )

    assert summary["counts"] == {"record_loss": 0}
    assert summary["unclassified_states"][0]["reason"] == "no_matching_class"


def test_stage_path_matchers_do_not_mix_top_level_final_state_into_first_cycle() -> None:
    row = {
        "point_id": "w[3]",
        "state_identity": "state-a",
        "finding_codes": ["RECORD_LOSS"],
        # Runtime results commonly repeat the final cycle state at top level.
        "semantic_state": {
            "unchanged_paths": ["head"],
            "lost_paths": ["record[1]"],
        },
        "boot_cycles": [
            {
                "cycle": 0,
                "boot_outcome": "hard_fault",
                "semantic_state": {
                    "unchanged_paths": ["head"],
                    "lost_paths": ["record[0]"],
                },
            },
            {
                "cycle": 1,
                "boot_outcome": "success",
                "semantic_state": {
                    "unchanged_paths": ["head"],
                    "lost_paths": ["record[1]"],
                },
            },
        ],
    }
    classes = _parse_known_findings(
        {
            "record_loss": {
                "finding_codes": ["RECORD_LOSS"],
                "paths_after_cut": {
                    "unchanged": ["head"],
                    "lost": ["record[0]"],
                },
                "paths_after_repeat": {
                    "unchanged": ["head"],
                    "lost": ["record[1]"],
                },
            }
        }
    )

    summary = summarize_known_findings(
        [row], [{"point_id": "w[3]", "state_identity": "state-a"}], classes
    )

    assert summary["counts"] == {"record_loss": 1}
    assert summary["unclassified"] == 0
