"""Security and behavior tests for the composite Action helpers."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml
from packaging.requirements import Requirement


ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from action_helpers import (  # noqa: E402
    download_verified,
    parse_bool,
    parse_positive_int,
    parse_workers,
    publish_report,
    require_bounded_state_search_report,
    require_conclusive_runtime_report,
    require_no_skipped_tests,
    resolve_workspace_path,
    select_github_release_asset,
    validate_git_ref,
    validate_https_url,
    validate_runner,
    validate_sha256,
)
from audit_report import _campaign_integrity_gate, _verdict_cause  # noqa: E402


def _bounded_report() -> dict:
    zero_integrity = {
        key: 0
        for key in (
            "incomplete missing_results extra_results protocol_errors runner_errors "
            "malformed_results malformed_controls infrastructure_errors "
            "control_infrastructure_errors timeouts control_timeouts skipped_results "
            "control_skipped not_injected faulted_controls intentionally_skipped"
        ).split()
    }
    zero_runtime = {
        key: 0
        for key in (
            "infrastructure_error_points timeout_points protocol_error_points "
            "runner_error_points malformed_result_points malformed_control_points "
            "missing_result_points extra_result_points incomplete_fault_points "
            "skipped_fault_points control_infrastructure_error_points "
            "control_timeout_points control_skipped_points faulted_control_points "
            "intentionally_skipped_fault_points discarded_no_fault_fired"
        ).split()
    }
    kind_zero = {
        "infrastructure_error": 0, "timeout": 0, "missing": 0,
        "issues": 0, "skipped": 0, "skip_reasons": {},
    }
    report = {
        "verdict": "FAIL — campaign result coverage is incomplete",
        "state_search_shard": {"max_new_states": 192},
        "summary": {
            "runtime_sweep": {
                **zero_runtime,
                "campaign_complete": False,
                "total_fault_points": 192,
                "campaign_integrity": {
                    **zero_integrity,
                    "complete": False,
                    "planner_count_supplied": True,
                    "intentional_control_only": False,
                    "requested": 192, "returned": 192, "injected": 192,
                    "control_points": 1, "expected_control_points": 1,
                },
                "recovery_state_search": {
                    "complete": False,
                    "stopped_reason": "max_new_states",
                    "states_booted": 192,
                    "deeper_cut_states_booted": 127,
                    "states_excluded_by_max_new_states": 9,
                    "states_excluded_by_wall_time": 0,
                    "states_excluded_by_coverage_plateau": 0,
                    "unexpanded_states_at_wall_time": 0,
                    "unexpanded_states_at_coverage_plateau": 0,
                    "first_cuts_out_of_range": 0,
                    "first_cut_programs_out_of_range": 0,
                    "first_cut_erases_out_of_range": 0,
                    "recovery_operations_excluded_by_address": 0,
                    "recovery_operations_excluded_by_fault_type": 0,
                    "recovery_operations_excluded_by_max_cuts": 0,
                    "recovery_operations_seen": 10,
                    "recovery_operations_considered": 10,
                    "cross_checks_run": 127,
                    "cross_checks_passed": 127,
                    "corpus": {
                        "entries_available": 0,
                        "entries_replayed": 0,
                        "entries_not_found": 0,
                        "entries_deferred": 0,
                        "replay_boots": 0,
                        "replay_boots_counted_in_states_booted": True,
                    },
                },
                "point_counts": {
                    "first_cut_states": {
                        "available": True,
                        "tested_states": 67, "planned_states": 67,
                        "distinct_states": 67, "capped_states": 0,
                        "program": {
                            "tested_states": 67, "planned_states": 67,
                            "distinct_states": 67, "capped_states": 0,
                        },
                        "erase": {
                            "tested_states": 0, "planned_states": 0,
                            "distinct_states": 0, "capped_states": 0,
                        },
                    },
                    "kinds": {
                        "control": {
                            **kind_zero, "requested": 1, "run": 1,
                            "evaluated": 1, "issues": 0,
                        },
                        "state_search_single_cut": {**kind_zero},
                        "two_cut_state_search": {
                            **kind_zero, "skipped": 9,
                            "skip_reasons": {"max_new_states": 9},
                        },
                    },
                    "totals": {
                        "skipped": 9, "infrastructure_error": 0,
                        "timeout": 0, "missing": 0, "issues": 0,
                    },
                },
                "control": {
                    "boot_outcome": "success", "effective_outcome": "success",
                    "issue_count": 0, "signals": {"expectations_met": True},
                },
                "unclassified_findings": 0,
                "known_findings": {
                    "unclassified": 0, "unclassified_states": [],
                },
            },
            "chain_corpus": {
                "policy": {"error_on_regression": True},
                "entries_available": 0, "entries_replayed": 0,
                "entries_deferred": 0, "entries_not_found": 0,
                "summary": {"regressed": 0, "not_found": 0},
            },
        },
    }
    # The cause the verdict assembly records for this sweep summary.
    report["summary"]["verdict_causes"] = [
        _campaign_integrity_gate(report["summary"]["runtime_sweep"])
    ]
    return report


class TestBoundedStateSearchPolicy(unittest.TestCase):
    def _check(self, report: dict) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            require_bounded_state_search_report(
                path,
                expected_max_new_states=192,
                expected_replay_max_entries=32,
            )

    def _check_best_first(self, report: dict) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            require_bounded_state_search_report(
                path,
                expected_max_new_states=192,
                expected_replay_max_entries=32,
                evidence_policy="best-first-zero-issue",
            )

    def _check_complete(
        self, report: dict, *, allow_empty_corpus: bool = False
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            require_bounded_state_search_report(
                path,
                expected_max_new_states=None,
                evidence_policy="complete",
                allow_empty_corpus=allow_empty_corpus,
            )

    @staticmethod
    def _complete_report() -> dict:
        report = _bounded_report()
        report["verdict"] = "PASS"
        runtime = report["summary"]["runtime_sweep"]
        runtime.update({
            "campaign_complete": True,
            "issue_points": 4,
            "bricks": 0,
        })
        runtime["campaign_integrity"]["complete"] = True
        search = runtime["recovery_state_search"]
        search.update({
            "complete": True,
            "stopped_reason": "complete",
            "first_cuts_selected": 67,
            "first_cut_states_computed": 67,
            "states_computed": 192,
            "states_reused": 0,
            "states_excluded_by_max_new_states": 0,
        })
        search["corpus"].update({
            "configured": False,
            "replay_boots": 0,
            "replay_boots_counted_in_states_booted": False,
        })
        return report

    @staticmethod
    def _best_first_report() -> dict:
        report = _bounded_report()
        report.pop("state_search_shard")
        runtime = report["summary"]["runtime_sweep"]
        search = runtime["recovery_state_search"]
        search["order"] = "best_first"
        first = runtime["point_counts"]["first_cut_states"]
        first.update({"tested_states": 66, "planned_states": 100, "distinct_states": 100})
        first["program"].update(
            {"tested_states": 65, "planned_states": 99, "distinct_states": 99}
        )
        first["erase"].update(
            {"tested_states": 1, "planned_states": 1, "distinct_states": 1}
        )
        kinds = runtime["point_counts"]["kinds"]
        kinds["state_search_single_cut"].update(
            {"skipped": 9, "skip_reasons": {"max_new_states": 9}}
        )
        kinds["two_cut_state_search"].update({"skipped": 0, "skip_reasons": {}})
        runtime["point_counts"]["totals"]["skipped"] = 9
        runtime.update({"issue_points": 0, "bricks": 0})
        runtime.pop("unclassified_findings")
        runtime.pop("known_findings")
        return report

    def test_accepts_clean_max_new_states_stop(self):
        self._check(_bounded_report())

    def test_accepts_clean_bounded_best_first_frontier(self):
        self._check_best_first(self._best_first_report())

    def test_verdict_causes_decide_whether_the_verdict_is_the_bounded_one(self):
        report = _bounded_report()
        causes = report["summary"]["verdict_causes"]
        self.assertEqual(
            [(cause["id"], cause["stopped_reason"]) for cause in causes],
            [("coverage_incomplete", "max_new_states")],
        )
        # The verdict text is not read.
        report["verdict"] = "FAIL"
        self._check(report)
        # Classified findings may accompany the bound.
        causes.append(_verdict_cause("sweep_findings", "found 2 issue points"))
        self._check(report)

        for name, other in (
            ("another_source", _verdict_cause("control_checks", "control checks failed")),
            ("unknown_cause", {"id": "not_a_declared_cause", "reason": "x"}),
            (
                "other_stop",
                _verdict_cause(
                    "coverage_incomplete",
                    "campaign result coverage is incomplete",
                    kind="stopped",
                    stopped_reason="max_wall_time_s",
                ),
            ),
        ):
            report = _bounded_report()
            report["summary"]["verdict_causes"].append(other)
            with self.subTest(name=name), self.assertRaisesRegex(
                ValueError, "bounded incomplete-coverage verdict"
            ):
                self._check(report)

        for name, causes in (("empty", []), ("findings_only", [causes[-1]])):
            report = _bounded_report()
            report["summary"]["verdict_causes"] = causes
            with self.subTest(name=name), self.assertRaisesRegex(
                ValueError, "bounded incomplete-coverage verdict"
            ):
                self._check(report)

    def test_complete_policy_accepts_classified_findings(self):
        self._check_complete(self._complete_report())

    def test_search_policies_refuse_independent_failure_counts(self):
        from audit_report import summarize_runtime_sweep

        saved = json.loads((ROOT / "tests/fixtures/report_formats_mram.json").read_text())
        sweep = summarize_runtime_sweep(saved["runtime_sweep_results"])
        for policy, report in (
            ("complete", self._complete_report()),
            ("complete-first-cuts", _bounded_report()),
        ):
            runtime = report["summary"]["runtime_sweep"]
            field = "point_budget_timeout_points"
            runtime[field] = sweep[field]
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "report.json"
                command = [
                    sys.executable, str(SCRIPTS_DIR / "action_helpers.py"),
                    "require-bounded-state-search-report", "--report", str(path),
                    "--policy", policy,
                    "--max-new-states", str(report["state_search_shard"]["max_new_states"]),
                ]
                path.write_text(json.dumps(report))
                subprocess.run(command, check=True)
                runtime[field] = 1
                path.write_text(json.dumps(report))
                result = subprocess.run(command, capture_output=True, text=True)
                self.assertEqual(result.returncode, 2)
                self.assertIn(field, result.stderr)

    def test_complete_policy_uses_issue_count_without_known_finding_classes(self):
        report = self._complete_report()
        runtime = report["summary"]["runtime_sweep"]
        runtime.pop("unclassified_findings")
        runtime.pop("known_findings")
        runtime["issue_points"] = 0

        self._check_complete(report)

        runtime["issue_points"] = 2
        with self.assertRaisesRegex(
            ValueError, "unclassified_findings must be zero, got 2"
        ):
            self._check_complete(report)

    def test_complete_policy_names_each_failed_requirement(self):
        cases = (
            ("stopped_reason", "recovery_state_search.stopped_reason"),
            ("first_cuts", "first_cut_states_computed"),
            ("out_of_range", "first_cuts_out_of_range"),
            ("cross_checks", "cross_checks_passed"),
            ("corpus", "replay accounting"),
            ("integrity", "campaign_integrity.complete"),
            ("unclassified", "unclassified_findings"),
            ("empty_search", "first_cuts_selected must be nonzero"),
            ("zero_boots", "states_booted must be nonzero"),
            ("state_balance", "states_computed must equal"),
        )
        for name, expected in cases:
            report = self._complete_report()
            runtime = report["summary"]["runtime_sweep"]
            search = runtime["recovery_state_search"]
            if name == "stopped_reason":
                search["stopped_reason"] = "max_wall_time_s"
            elif name == "first_cuts":
                search["first_cut_states_computed"] = 66
            elif name == "out_of_range":
                search["first_cuts_out_of_range"] = 1
            elif name == "cross_checks":
                search["cross_checks_passed"] -= 1
            elif name == "corpus":
                search["corpus"].update({
                    "entries_available": 2,
                    "entries_replayed": 1,
                })
            elif name == "integrity":
                runtime["campaign_integrity"]["complete"] = False
            elif name == "empty_search":
                search["first_cuts_selected"] = 0
                search["first_cut_states_computed"] = 0
            elif name == "zero_boots":
                search["states_booted"] = 0
                search["states_computed"] = 0
            elif name == "state_balance":
                search["states_computed"] -= 1
            else:
                runtime["unclassified_findings"] = 1
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, expected):
                self._check_complete(report)

    def test_complete_policy_requires_nonempty_configured_corpus_unless_allowed(self):
        report = self._complete_report()
        corpus = report["summary"]["runtime_sweep"]["recovery_state_search"][
            "corpus"
        ]
        corpus["configured"] = True

        with self.assertRaisesRegex(ValueError, "entries_available must be nonzero"):
            self._check_complete(report)
        self._check_complete(report, allow_empty_corpus=True)

    def test_complete_policy_subtracts_only_recorded_included_replay_boots(self):
        report = self._complete_report()
        search = report["summary"]["runtime_sweep"]["recovery_state_search"]
        search["states_booted"] = 34
        search["states_reused"] = 10
        search["states_computed"] = 40
        search["corpus"].update({
            "configured": True,
            "entries_available": 1,
            "entries_replayed": 1,
            "replay_boots": 4,
            "replay_boots_counted_in_states_booted": True,
        })

        self._check_complete(report)
        search["states_computed"] = 39
        with self.assertRaisesRegex(ValueError, "40|states_computed"):
            self._check_complete(report)

    def test_bounded_policies_compare_exploration_boots_with_the_state_bound(self):
        for build, check in (
            (_bounded_report, self._check),
            (self._best_first_report, self._check_best_first),
        ):
            for booted, counted, accepted in (
                (192 + 65, True, True),
                (192, False, True),
                (192, True, False),
                (192 + 65, False, False),
                (92, True, False),
            ):
                report = build()
                summary = report["summary"]
                search = summary["runtime_sweep"]["recovery_state_search"]
                search["states_booted"] = booted
                for corpus in (search["corpus"], summary["chain_corpus"]):
                    corpus.update({
                        "entries_available": 3,
                        "entries_replayed": 3,
                        "replay_boots": 65,
                        "replay_boots_counted_in_states_booted": counted,
                    })
                with self.subTest(
                    check=check.__name__, booted=booted, counted=counted
                ):
                    if accepted:
                        check(report)
                    else:
                        with self.assertRaisesRegex(
                            ValueError, "exploration boots must equal max_new_states"
                        ):
                            check(report)

    def test_rejects_bad_best_first_order_issue_or_skip_reason(self):
        for name in ("order", "issue", "skip_reason", "operation_accounting"):
            report = self._best_first_report()
            runtime = report["summary"]["runtime_sweep"]
            if name == "order":
                runtime["recovery_state_search"]["order"] = "breadth_first"
            elif name == "issue":
                runtime["issue_points"] = 1
            elif name == "skip_reason":
                row = runtime["point_counts"]["kinds"]["state_search_single_cut"]
                row["skip_reasons"] = {"max_wall_time_s": row["skipped"]}
            else:
                runtime["recovery_state_search"][
                    "recovery_operations_excluded_by_address"
                ] = 1
            with self.subTest(name=name), self.assertRaises(ValueError):
                self._check_best_first(report)

    def test_accepts_complete_replay_of_capped_corpus_subset(self):
        report = _bounded_report()
        corpora = (
            report["summary"]["runtime_sweep"]["recovery_state_search"]["corpus"],
            report["summary"]["chain_corpus"],
        )
        for corpus in corpora:
            corpus.update({
                "entries_available": 167,
                "entries_replayed": 32,
                "entries_deferred": 135,
                "replay_max_entries": 32,
                "deferred_reason": "replay_entry_limit",
            })
        self._check(report)

    def test_bounded_corpus_replay_requires_consistent_recorded_stop_reason(self):
        # These fragments retain the evidence reports' values. Replay metadata
        # beside the counts comes from the replay producer with the profile's
        # entry and wall-time caps; older reports recorded only per-entry reasons.
        fixtures = ROOT / "tests" / "fixtures" / "bounded_corpus_replay"

        def check(report, *, cap=128, policy="best-first-zero-issue", bound=48):
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "report.json"
                path.write_text(json.dumps(report), encoding="utf-8")
                return subprocess.run(
                    [
                        sys.executable, str(SCRIPTS_DIR / "action_helpers.py"),
                        "require-bounded-state-search-report", "--report", str(path),
                        "--max-new-states", str(bound),
                        "--corpus-replay-max-entries", str(cap),
                        "--evidence-policy", policy,
                    ],
                    capture_output=True, text=True,
                )

        deferred = json.loads((fixtures / "report_deferred.json").read_text())
        complete = json.loads((fixtures / "report_complete.json").read_text())
        for report in (deferred, complete):
            result = check(report)
            self.assertEqual(result.returncode, 0, result.stderr)

        entry_limited = json.loads(json.dumps(deferred))
        for corpus in (
            entry_limited["summary"]["runtime_sweep"]["recovery_state_search"]["corpus"],
            entry_limited["summary"]["chain_corpus"],
        ):
            corpus.update({"replay_max_entries": 69, "deferred_reason": "replay_entry_limit"})
        result = check(entry_limited, cap=69)
        self.assertEqual(result.returncode, 0, result.stderr)

        # Apply each contradiction independently to both accounting locations.
        for location in ("search", "chain"):
            for name, changes, field in (
                ("missing_reason", {"deferred_reason": None}, "deferred_reason"),
                ("entry_missing_reason", {"deferred_reason": None}, "deferred_reason"),
                ("unknown_reason", {"deferred_reason": "other"}, "deferred_reason"),
                ("entry_below_cap", {"deferred_reason": "replay_entry_limit"}, "entries_replayed"),
                ("wall_zero_replayed", {"entries_replayed": 0, "entries_deferred": 73}, "entries_replayed"),
                ("unbalanced", {"entries_deferred": 3}, "replay accounting"),
                ("wall_at_cap", {"replay_max_entries": 69, "deferred_reason": "replay_wall_time_limit"}, "entries_replayed"),
                ("wall_at_available", {"entries_replayed": 73, "entries_deferred": 0}, "deferred_reason"),
                ("wrong_entry_cap", {"replay_max_entries": 127}, "replay_max_entries"),
                ("missing_wall_cap", {"replay_max_wall_time_s": None}, "replay_max_wall_time_s"),
                ("invalid_wall_cap", {"replay_max_wall_time_s": True}, "replay_max_wall_time_s"),
            ):
                report = json.loads(json.dumps(deferred))
                summary = report["summary"]
                corpora = {
                    "search": summary["runtime_sweep"]["recovery_state_search"]["corpus"],
                    "chain": summary["chain_corpus"],
                }
                cap = 69 if name in ("wall_at_cap", "entry_missing_reason") else 128
                if cap == 69:
                    for corpus in corpora.values():
                        corpus.update({"replay_max_entries": cap, "deferred_reason": "replay_entry_limit"})
                corpus = corpora[location]
                corpus.update(changes)
                if name in ("missing_reason", "entry_missing_reason"):
                    corpus.pop("deferred_reason")
                with self.subTest(location=location, case=name):
                    result = check(report, cap=cap)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(field, result.stderr)
                    self.assertIn(
                        "recovery_state_search.corpus" if location == "search" else "chain_corpus",
                        result.stderr,
                    )

    def test_accepts_corpus_assigned_to_another_shard(self):
        report = _bounded_report()
        report["summary"]["chain_corpus"].update({
            "entries_available": 167,
            "entries_replayed": 0,
            "entries_deferred": 0,
            "replayed_here": False,
        })
        self._check(report)

    def test_rejects_incomplete_or_inconsistent_capped_corpus_replay(self):
        for name, replayed, deferred in (
            ("below_cap", 31, 136),
            ("missing_entry", 32, 134),
        ):
            report = _bounded_report()
            corpus = report["summary"]["runtime_sweep"]["recovery_state_search"][
                "corpus"
            ]
            corpus.update({
                "entries_available": 167,
                "entries_replayed": replayed,
                "entries_deferred": deferred,
            })
            with self.subTest(name=name), self.assertRaises(ValueError):
                self._check(report)

    def test_rejects_incomplete_coverage_and_failed_cross_check(self):
        for name in ("coverage", "cross_check"):
            report = _bounded_report()
            runtime = report["summary"]["runtime_sweep"]
            if name == "coverage":
                runtime["point_counts"]["first_cut_states"]["tested_states"] = 66
            else:
                runtime["recovery_state_search"]["cross_checks_passed"] = 126
            with self.subTest(name=name), self.assertRaises(ValueError):
                self._check(report)

    def test_rejects_wrong_types_errors_unclassified_and_regression(self):
        for name in ("wrong_type", "infra", "unclassified", "regression"):
            report = _bounded_report()
            runtime = report["summary"]["runtime_sweep"]
            if name == "wrong_type":
                runtime["timeout_points"] = False
            elif name == "infra":
                runtime["infrastructure_error_points"] = 1
            elif name == "unclassified":
                runtime["known_findings"]["unclassified_states"] = [{"state": "x"}]
            else:
                report["summary"]["chain_corpus"]["summary"]["regressed"] = 1
            with self.subTest(name=name), self.assertRaises(ValueError):
                self._check(report)

    def test_rejects_absent_required_evidence(self):
        paths = (
            ("summary", "verdict_causes"),
            ("state_search_shard", "max_new_states"),
            ("summary", "runtime_sweep", "campaign_integrity"),
            ("summary", "runtime_sweep", "recovery_state_search", "cross_checks_run"),
            (
                "summary", "runtime_sweep", "recovery_state_search", "corpus",
                "entries_available",
            ),
            ("summary", "runtime_sweep", "point_counts", "first_cut_states", "tested_states"),
            ("summary", "runtime_sweep", "control", "signals", "expectations_met"),
            ("summary", "chain_corpus", "entries_replayed"),
            ("summary", "chain_corpus", "entries_not_found"),
        )
        for path in paths:
            report = _bounded_report()
            parent = report
            for key in path[:-1]:
                parent = parent[key]
            parent.pop(path[-1])
            with self.subTest(path=path), self.assertRaises(ValueError):
                self._check(report)

    def test_rejects_other_stop_skip_or_bad_control(self):
        for name in ("wall_stop", "other_skip", "bad_control"):
            report = _bounded_report()
            runtime = report["summary"]["runtime_sweep"]
            if name == "wall_stop":
                runtime["recovery_state_search"]["stopped_reason"] = "max_wall_time_s"
            elif name == "other_skip":
                row = runtime["point_counts"]["kinds"]["two_cut_state_search"]
                row["skip_reasons"] = {"max_wall_time_s": row["skipped"]}
            else:
                runtime["control"]["effective_outcome"] = "hard_fault"
            with self.subTest(name=name), self.assertRaises(ValueError):
                self._check(report)


class _Response(io.BytesIO):
    def __init__(self, data: bytes, url: str = "https://example.test/renode.tar.gz"):
        super().__init__(data)
        self._url = url

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()
        return False


class TestActionInputValidation(unittest.TestCase):
    def test_https_url_and_digest_validation(self):
        self.assertEqual(validate_https_url("https://builds.renode.io/a.tgz"),
                         "https://builds.renode.io/a.tgz")
        self.assertEqual(validate_sha256("A" * 64), "a" * 64)
        for invalid in (
            "http://builds.renode.io/a.tgz",
            "file:///tmp/a.tgz",
            "https://user:secret@example.test/a.tgz",
            "not-a-url",
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_https_url(invalid)
        for invalid in ("", "a" * 63, "g" * 64):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_sha256(invalid)

    def test_strict_boolean_and_bounded_workers(self):
        self.assertTrue(parse_bool("TRUE", name="quick"))
        self.assertFalse(parse_bool("false", name="quick"))
        self.assertEqual(parse_workers("4"), 4)
        for invalid in ("yes", "1; id", "on"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                parse_bool(invalid, name="quick")
        for invalid in ("0", "65", "2; id", "-1", ""):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                parse_workers(invalid)

    def test_positive_integer_and_public_git_ref_validation(self):
        self.assertEqual(parse_positive_int(" 32 ", name="fault_budget", maximum=4096), 32)
        for invalid in ("0", "4097", "-1", "1+1", "1; id", ""):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                parse_positive_int(invalid, name="fault_budget", maximum=4096)

        for ref in ("master", "releases/12.0", "a" * 40, "refs/pull/123/head"):
            with self.subTest(ref=ref):
                self.assertEqual(validate_git_ref(ref, name="nuttx_ref"), ref)
        for invalid in ("--upload-pack=bad", "main;id", "../main", "a//b", ""):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_git_ref(invalid, name="nuttx_ref")

    def test_action_runner_is_linux_x64_only(self):
        self.assertEqual(validate_runner("Linux", "X64"), ("Linux", "X64"))
        self.assertEqual(validate_runner("linux", "amd64"), ("Linux", "X64"))
        for os_name, arch in (("Windows", "X64"), ("macOS", "ARM64"), ("Linux", "ARM64")):
            with self.subTest(os_name=os_name, arch=arch), self.assertRaises(ValueError):
                validate_runner(os_name, arch)

    def test_workspace_resolution_rejects_escape_and_symlink_escape(self):
        with tempfile.TemporaryDirectory() as workspace, tempfile.TemporaryDirectory() as outside:
            root = Path(workspace)
            profile = root / "profile.yaml"
            profile.write_text("name: public-test\n", encoding="utf-8")
            self.assertEqual(
                resolve_workspace_path(workspace, "profile.yaml", kind="file"),
                profile.resolve(),
            )
            with self.assertRaises(ValueError):
                resolve_workspace_path(workspace, outside, kind="directory")
            link = root / "outside"
            link.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                resolve_workspace_path(workspace, "outside", kind="directory")


class TestVerifiedDownload(unittest.TestCase):
    def test_verified_download_is_published(self):
        data = b"public Renode archive fixture"
        digest = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "renode.tar.gz"
            with mock.patch("action_helpers.urllib.request.urlopen", return_value=_Response(data)):
                download_verified("https://example.test/renode.tar.gz", digest, output)
            self.assertEqual(output.read_bytes(), data)

    def test_digest_mismatch_preserves_existing_file(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "renode.tar.gz"
            output.write_bytes(b"existing")
            with mock.patch(
                "action_helpers.urllib.request.urlopen",
                return_value=_Response(b"different"),
            ), self.assertRaises(ValueError):
                download_verified(
                    "https://example.test/renode.tar.gz",
                    hashlib.sha256(b"expected").hexdigest(),
                    output,
                )
            self.assertEqual(output.read_bytes(), b"existing")
            self.assertEqual(list(Path(td).glob("*.download")), [])

    def test_redirect_must_remain_https(self):
        data = b"archive"
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "renode.tar.gz"
            with mock.patch(
                "action_helpers.urllib.request.urlopen",
                return_value=_Response(data, url="http://example.test/renode.tar.gz"),
            ), self.assertRaisesRegex(ValueError, "HTTPS"):
                download_verified(
                    "https://example.test/renode.tar.gz",
                    hashlib.sha256(data).hexdigest(),
                    output,
                )
            self.assertFalse(output.exists())

    def test_selects_asset_with_publisher_digest(self):
        digest = "a" * 64
        payload = {
            "assets": [
                {
                    "name": "renode-1.16.1.linux-portable.tar.gz",
                    "browser_download_url": (
                        "https://github.com/renode/renode/releases/download/"
                        "v1.16.1/renode-1.16.1.linux-portable.tar.gz"
                    ),
                    "digest": "sha256:{}".format(digest),
                },
                {
                    "name": "renode-1.16.1.linux-dotnet.tar.gz",
                    "browser_download_url": "https://example.test/dotnet.tar.gz",
                    "digest": "sha256:{}".format("b" * 64),
                },
            ]
        }
        name, url, selected_digest = select_github_release_asset(
            payload,
            asset_suffix=".linux-portable.tar.gz",
        )
        self.assertEqual(name, "renode-1.16.1.linux-portable.tar.gz")
        self.assertTrue(url.startswith("https://github.com/renode/renode/"))
        self.assertEqual(selected_digest, digest)

    def test_latest_asset_requires_unique_match_and_published_digest(self):
        with self.assertRaisesRegex(ValueError, "found 0"):
            select_github_release_asset(
                {"assets": []},
                asset_suffix=".linux-portable.tar.gz",
            )
        with self.assertRaisesRegex(ValueError, "does not publish"):
            select_github_release_asset(
                {"assets": [{
                    "name": "renode.linux-portable.tar.gz",
                    "browser_download_url": "https://example.test/renode.tar.gz",
                }]},
                asset_suffix=".linux-portable.tar.gz",
            )


class TestReportPublishing(unittest.TestCase):
    def test_only_well_formed_pass_verdict_is_accepted(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for index, verdict in enumerate(
                (
                    "PASSFAIL",
                    "PASS\nFAIL",
                    "PASS \nFAIL",
                    "PASS \rFAIL",
                    "PASS \tFAIL",
                    "PASS\x00FAIL",
                    "FAIL",
                )
            ):
                with self.subTest(verdict=verdict):
                    report = root / "report-{}.json".format(index)
                    outputs = root / "outputs-{}".format(index)
                    report.write_text(json.dumps({
                        "verdict": verdict,
                        "expect": {"should_find_issues": False},
                        "summary": {"runtime_sweep": {
                            "brick_rate": 0.0,
                            "issue_points": 0,
                        }},
                    }), encoding="utf-8")
                    self.assertFalse(publish_report(report, outputs, audit_exit=0))
                    self.assertIn("verdict=FAIL\n", outputs.read_text(encoding="utf-8"))

            for index, verdict in enumerate((None, 1, True, ""), start=10):
                with self.subTest(verdict=verdict):
                    report = root / "report-{}.json".format(index)
                    outputs = root / "outputs-{}".format(index)
                    report.write_text(json.dumps({
                        "verdict": verdict,
                        "expect": {"should_find_issues": False},
                        "summary": {"runtime_sweep": {
                            "brick_rate": 0.0,
                            "issue_points": 0,
                        }},
                    }), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "non-empty string"):
                        publish_report(report, outputs, audit_exit=0)
                    self.assertFalse(outputs.exists())

            report = root / "pass-report.json"
            outputs = root / "pass-outputs"
            report.write_text(json.dumps({
                "verdict": "  PASS with complete coverage  ",
                "expect": {"should_find_issues": False},
                "summary": {"runtime_sweep": {
                    "brick_rate": 0.0,
                    "issue_points": 0,
                }},
            }), encoding="utf-8")
            self.assertTrue(publish_report(report, outputs, audit_exit=0))
            self.assertIn("verdict=PASS\n", outputs.read_text(encoding="utf-8"))

    def test_nonzero_audit_exit_forces_fail_output(self):
        with tempfile.TemporaryDirectory() as td:
            report = Path(td) / "report.json"
            outputs = Path(td) / "outputs"
            report.write_text(json.dumps({
                "verdict": "PASS",
                "expect": {"should_find_issues": False},
                "summary": {"runtime_sweep": {
                    "brick_rate": 0.0,
                    "issue_points": 0,
                }},
            }), encoding="utf-8")
            self.assertFalse(publish_report(report, outputs, audit_exit=2))
            written = outputs.read_text(encoding="utf-8")
            self.assertIn("verdict=FAIL\n", written)
            self.assertIn("brick_rate=0.0\n", written)

    def test_expected_findings_fail_safe_unless_regression_mode_is_explicit(self):
        with tempfile.TemporaryDirectory() as td:
            report = Path(td) / "report.json"
            report.write_text(json.dumps({
                "verdict": "PASS",
                "expect": {"should_find_issues": True},
                "summary": {"runtime_sweep": {
                    "brick_rate": 0.25,
                    "issue_points": 3,
                    "security_bypass_points": 1,
                }},
            }), encoding="utf-8")

            safe_outputs = Path(td) / "safe-outputs"
            self.assertFalse(publish_report(report, safe_outputs, audit_exit=0))
            written = safe_outputs.read_text(encoding="utf-8")
            self.assertIn("verdict=FAIL\n", written)
            self.assertIn("assertion_status=PASS\n", written)
            self.assertIn("security_status=FINDINGS\n", written)
            self.assertIn("issue_points=3\n", written)
            self.assertIn("security_bypass_points=1\n", written)

            regression_outputs = Path(td) / "regression-outputs"
            self.assertTrue(publish_report(
                report,
                regression_outputs,
                audit_exit=0,
                regression_mode=True,
            ))
            self.assertIn(
                "verdict=PASS\n",
                regression_outputs.read_text(encoding="utf-8"),
            )

    def test_missing_security_expectation_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            report = Path(td) / "report.json"
            outputs = Path(td) / "outputs"
            report.write_text(json.dumps({
                "verdict": "PASS",
                "summary": {"runtime_sweep": {"brick_rate": 0.0}},
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "should_find_issues"):
                publish_report(report, outputs, audit_exit=0)
            self.assertFalse(outputs.exists())

    def test_unused_bricks_fallback_is_not_evaluated(self):
        with tempfile.TemporaryDirectory() as td:
            report = Path(td) / "report.json"
            outputs = Path(td) / "outputs"
            report.write_text(json.dumps({
                "verdict": "PASS",
                "expect": {"should_find_issues": False},
                "summary": {"runtime_sweep": {
                    "brick_rate": 0.0,
                    "issue_points": 0,
                    "bricks": -1,
                }},
            }), encoding="utf-8")

            self.assertTrue(publish_report(report, outputs, audit_exit=0))
            self.assertIn("issue_points=0\n", outputs.read_text(encoding="utf-8"))

    def test_malformed_bricks_is_rejected_when_used_as_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            report = Path(td) / "report.json"
            outputs = Path(td) / "outputs"
            report.write_text(json.dumps({
                "verdict": "PASS",
                "expect": {"should_find_issues": False},
                "summary": {"runtime_sweep": {
                    "brick_rate": 0.0,
                    "bricks": -1,
                }},
            }), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "bricks"):
                publish_report(report, outputs, audit_exit=0)
            self.assertFalse(outputs.exists())


class TestConclusiveRuntimeGate(unittest.TestCase):
    def _write_report(self, root: Path, **overrides) -> Path:
        payload = {
            "verdict": "PASS — whole-device layout not assessed",
            "summary": {
                "runtime_sweep": {
                    "campaign_complete": True,
                    "total_fault_points": 3,
                    "campaign_integrity": {"complete": True},
                }
            },
        }
        payload.update(overrides)
        path = root / "report.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_accepts_complete_clean_or_finding_runtime_report(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            report = self._write_report(root)
            require_conclusive_runtime_report(report)
            report = self._write_report(root, verdict="FAIL — found 2 issue points")
            require_conclusive_runtime_report(report)

    def test_rejects_inconclusive_or_missing_runtime_campaign(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cases = (
                {
                    "verdict": "INCONCLUSIVE -- could not trigger firmware update",
                    "summary": {"trigger_discovery": {}},
                },
                {"verdict": "PASS", "summary": {}},
                {
                    "verdict": "PASS",
                    "summary": {"runtime_sweep": {"campaign_complete": False}},
                },
            )
            for index, payload in enumerate(cases):
                with self.subTest(index=index):
                    report = self._write_report(root, **payload)
                    with self.assertRaises(ValueError):
                        require_conclusive_runtime_report(report)

    def test_rejects_zero_points_or_integrity_failures(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runtimes = (
                {
                    "campaign_complete": True,
                    "total_fault_points": 0,
                    "campaign_integrity": {"complete": True},
                },
                {
                    "campaign_complete": True,
                    "total_fault_points": 1,
                    "campaign_integrity": {"complete": False},
                },
                {
                    "campaign_complete": True,
                    "total_fault_points": 1,
                    "campaign_integrity": {"complete": True, "timeouts": 1},
                },
            )
            for index, runtime in enumerate(runtimes):
                with self.subTest(index=index):
                    report = self._write_report(
                        root,
                        summary={"runtime_sweep": runtime},
                    )
                    with self.assertRaises(ValueError):
                        require_conclusive_runtime_report(report)


class TestActionSourceBoundaries(unittest.TestCase):
    def test_caller_inputs_are_not_embedded_in_run_source(self):
        payload = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
        for step in payload["runs"]["steps"]:
            self.assertNotIn("${{ inputs.", step.get("run", ""), step.get("name"))

    def test_action_passes_explicit_asset_and_robot_roots(self):
        source = (ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn('--repo-root "${ASSET_ROOT}"', source)
        self.assertIn('--robot-suite "${TARDIGRADE}/tests/ota_fault_point.robot"', source)
        self.assertIn("--strict-profile", source)

    def test_action_uses_isolated_verified_portable_runtime(self):
        source = (ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn("renode-1.17.1.linux-portable.tar.gz", source)
        self.assertIn(
            "ac94177678f0ad8f76f0a95bb1b8ad666b448d9a71545b1a06c80b3a847f8d9c",
            source,
        )
        self.assertIn('python3 -m venv "${venv_dir}"', source)
        self.assertIn('"${TARDIGRADE_VENV_PYTHON}"', source)
        self.assertNotIn('>> "${GITHUB_PATH}"', source)
        self.assertIn('export PATH="$(dirname "${TARDIGRADE_VENV_PYTHON}")', source)
        self.assertIn("validate-runner", source)
        self.assertIn("build-audit-args", source)
        self.assertNotIn('if [ "${QUICK_INPUT,,}" = "true" ]', source)

    def test_action_smoke_uses_caller_only_asset_names(self):
        source = (
            ROOT / ".github" / "workflows" / "action-validation.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("consumer-platforms/caller-only.repl", source)
        self.assertIn("consumer-assets/caller-only.elf", source)
        self.assertIn("test ! -e tardigrade-action/consumer-assets/caller-only.elf", source)

    def test_pr2100_workflow_requires_completed_wrong_image_reproduction(self):
        source = (
            ROOT / ".github" / "workflows" / "action-validation.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("issues <= 0", source)
        self.assertIn("wrong_image <= 0", source)
        self.assertIn("not complete", source)
        self.assertIn("infrastructure_errors != 0", source)
        self.assertIn("expected_points = {3, 4, 5}", source)
        self.assertIn("expected_points.issubset(wrong_points)", source)
        self.assertNotIn("bricks <= 0", source)

    def test_latest_renode_canary_uses_cross_version_results_option(self):
        for name, job in (("ci", "renode-tests"), ("renode-latest-canary", "canary")):
            workflow = yaml.safe_load(
                (ROOT / ".github/workflows" / (name + ".yml")).read_text()
            )
            calls = [
                step for step in workflow["jobs"][job]["steps"]
                if step.get("uses") == "./.github/actions/check-nativeaot-probe"
            ]
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0]["with"]["suite"], "${{ steps.suites.outputs.suites }}")
        source = (
            ROOT / ".github" / "actions" / "check-nativeaot-probe" / "action.yml"
        ).read_text(encoding="utf-8")
        # Running from the report directory also supports older launchers
        # that override the requested results location with the working directory.
        self.assertIn('cd "${report_dir}" &&', source)
        self.assertIn('scripts/renode_test.py" renode-test', source)
        self.assertIn('-r "${report_dir}"', source)
        self.assertIn('"${GITHUB_WORKSPACE}/${ROBOT_SUITE}"', source)
        self.assertIn('"${report_dir}/robot_output.xml"', source)
        self.assertIn('"${report_dir}/output.xml"', source)
        self.assertIn('cp -R "${report_dir}/." "${ARTIFACT_DIR}/"', source)
        self.assertNotIn("--outputdir", source)

    def test_linux_renode_jobs_share_the_verified_install(self):
        target = "./.github/actions/setup-renode"
        action = yaml.safe_load((ROOT / target / "action.yml").read_text())
        self.assertEqual(action["runs"]["using"], "composite")
        dotnet, install, dependencies = action["runs"]["steps"]
        self.assertTrue(dotnet["uses"].startswith("actions/setup-dotnet@"))
        self.assertEqual(dotnet["with"]["dotnet-version"], "10.0.x")
        self.assertEqual(install["env"], {
            "RENODE_URL": "${{ inputs.renode-url }}",
            "RENODE_SHA256": "${{ inputs.renode-sha256 }}",
        })
        self.assertIn("action_helpers.py download-renode", install["run"])
        self.assertIn('--url "${RENODE_URL}" --sha256 "${RENODE_SHA256}"', install["run"])
        self.assertIn("-c requirements-renode-constraints.txt", install["run"])
        self.assertIn('-r "${RUNNER_TEMP}/renode/tests/requirements.txt"', install["run"])
        self.assertIn('echo "${RUNNER_TEMP}/renode" >> "${GITHUB_PATH}"', install["run"])
        self.assertEqual(dependencies["run"], "python3 -m pip install --user -r requirements.txt")

        workflows = ROOT / ".github" / "workflows"
        for name, job_id in (
            ("mcuboot-head-exploratory", "exploratory"),
            ("mcuboot-head-zero-day", "sweep"),
            ("mcuboot-head-zero-day", "deep-state-search"),
            ("nuttx-nxboot-multi-fault-canary", "sweep"),
            ("nuttx-nxboot-real-exploratory", "exploratory"),
            ("nuttx-nxboot-revert-canary", "canary"),
            ("profile-sweep", "sweep"),
            ("zephyr-fcb-head-hunt", "search"),
        ):
            with self.subTest(workflow=name, job=job_id):
                source = (workflows / f"{name}.yml").read_text()
                workflow = yaml.load(source, Loader=yaml.BaseLoader)
                job = workflow["jobs"][job_id]
                calls = [s["with"] for s in job["steps"] if s.get("uses") == target]
                self.assertEqual(calls, [{
                    "renode-url": "${{ env.RENODE_URL }}",
                    "renode-sha256": "${{ env.RENODE_SHA256 }}",
                }])
                events = workflow["on"]
                inputs = events["workflow_dispatch"]["inputs"]
                for key, pin in (
                    ("renode_url", "renode-1.17.1.linux.tar.gz"),
                    ("renode_sha256", "d47db2dbdea8f1c47cd6a2b6cfe08c19939d5429fad9a7939e87280387867bbe"),
                ):
                    value = job["env"][key.upper()]
                    if key in inputs:
                        self.assertTrue(inputs[key]["default"].endswith(pin))
                        self.assertIn(f"inputs.{key}", value)
                    if key not in inputs or "schedule" in events:
                        self.assertIn(pin, value)

    def test_portable_renode_jobs_share_the_digest_cache(self):
        target = "./.github/actions/setup-oss-validation"
        action = yaml.safe_load((ROOT / target / "action.yml").read_text())
        sources = "\n".join(p.read_text() for p in (ROOT / ".github").rglob("*.yml"))
        self.assertNotIn("actions/setup-dotnet", str(action))
        self.assertNotIn("renode-1.17.1.linux.tar.gz", (ROOT / ".github/workflows/ci.yml").read_text())
        url = action["inputs"]["renode-url"]["default"]
        digest = action["inputs"]["renode-sha256"]["default"]
        self.assertTrue(url.endswith("/v1.17.1/renode-1.17.1.linux-portable.tar.gz"))
        self.assertEqual(digest, "ac94177678f0ad8f76f0a95bb1b8ad666b448d9a71545b1a06c80b3a847f8d9c")
        for pin in (url, digest, "renode-portable-${{ runner.os }}-"):
            self.assertEqual(sources.count(pin), 1, pin)
        for key in ("renode-url", "renode-sha256"):
            self.assertEqual(action["outputs"][key]["value"], "${{ inputs." + key + " }}")
        steps = action["runs"]["steps"]
        (cache,) = [
            s for s in steps if s.get("with", {}).get("key", "").startswith("renode-portable-")
        ]
        self.assertTrue(cache["uses"].startswith("actions/cache@"))
        self.assertIn("inputs.install-renode == 'cache-only'", cache["if"])
        self.assertEqual(cache["with"], {
            "path": "~/.cache/tardigrade-ci/renode-${{ inputs.renode-sha256 }}",
            "key": "renode-portable-${{ runner.os }}-${{ inputs.renode-sha256 }}",
        })
        installer = (ROOT / target / "install-renode.sh").read_text()
        self.assertIn("action_helpers.py download-renode", installer)
        self.assertIn('--url "${RENODE_URL}" --sha256 "${RENODE_SHA256}"', installer)
        self.assertIn("requirements-renode-constraints.txt", installer)
        self.assertTrue(any("install-renode.sh" in s.get("run", "") for s in steps))

        workflows = ROOT / ".github" / "workflows"
        for name, job_id in (
            ("ci", "installed-cli"),
            ("ci", "self-test"),
            ("ci", "runtime-self-update-e2e"),
            ("tracked-profiles-sweep", "sweep"),
        ):
            with self.subTest(workflow=name, job=job_id):
                workflow = yaml.safe_load((workflows / f"{name}.yml").read_text())
                steps = workflow["jobs"][job_id]["steps"]
                (call,) = [s for s in steps if s.get("uses") == target]
                self.assertEqual(call["with"], {
                    "install-renode": "cache-only",
                    "python-requirements": "",
                })
                (install,) = [s for s in steps if "install-renode.sh" in s.get("run", "")]
                self.assertLess(steps.index(call), steps.index(install))
                outputs = "steps." + call["id"] + ".outputs."
                self.assertEqual(install["env"], {
                    "RENODE_URL": "${{ " + outputs + "renode-url }}",
                    "RENODE_SHA256": "${{ " + outputs + "renode-sha256 }}",
                })
                self.assertEqual("--archive-only" in install["run"], job_id == "installed-cli")

        for name in ("action-validation.yml", "oss-validation.yml"):
            self.assertIn(target, (workflows / name).read_text())

    def test_workflows_delegate_pinned_installs_to_checked_out_actions(self):
        for path in (ROOT / ".github" / "workflows").glob("*.yml"):
            workflow = yaml.safe_load(path.read_text())
            for job_id, job in workflow["jobs"].items():
                with self.subTest(workflow=path.name, job=job_id):
                    checkout = None
                    for step in job["steps"]:
                        target = step.get("uses", "")
                        self.assertNotIn("download-renode", step.get("run", ""))
                        self.assertFalse(target.startswith("actions/setup-dotnet@"))
                        if target.startswith("actions/checkout@"):
                            checkout = step["with"].get("path", ".")
                        if target.startswith("./"):
                            self.assertIsNotNone(checkout)
                            relative = Path(target).relative_to(checkout)
                            action = yaml.safe_load((ROOT / relative / "action.yml").read_text())
                            self.assertLessEqual(step.get("with", {}).keys(), action["inputs"].keys())

    def test_external_workflow_actions_use_full_commit_ids(self):
        uses_pattern = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.MULTILINE)
        commit_pattern = re.compile(r"^[^@]+@[0-9a-f]{40}$")
        for path in (ROOT / ".github").rglob("*.yml"):
            source = path.read_text(encoding="utf-8")
            for target in uses_pattern.findall(source):
                if target.startswith("./"):
                    continue
                with self.subTest(workflow=path.name, target=target):
                    self.assertRegex(target, commit_pattern)

    def test_workflows_use_read_only_tokens_and_nonpersistent_checkouts(self):
        workflows = ROOT / ".github" / "workflows"
        for path in workflows.glob("*.yml"):
            source = path.read_text(encoding="utf-8")
            with self.subTest(workflow=path.name):
                self.assertRegex(
                    source,
                    r"(?m)^permissions:\n(?:  actions: read\n)?  contents: read$",
                )
                checkout_count = source.count("uses: actions/checkout@")
                self.assertGreater(checkout_count, 0)
                self.assertEqual(
                    source.count("persist-credentials: false"),
                    checkout_count,
                )

    def test_nuttx_workflows_pin_dependencies_and_validate_dispatch_inputs(self):
        workflows = ROOT / ".github" / "workflows"
        for name in (
            "nuttx-nxboot-multi-fault-canary.yml",
            "nuttx-nxboot-real-exploratory.yml",
            "nuttx-nxboot-revert-canary.yml",
        ):
            source = (workflows / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertIn("requirements-nuttx-build.txt", source)
                self.assertIn("normalize-positive-int", source)
                self.assertIn("--maximum 4096", source)
                self.assertIn("normalize-git-ref", source)
                self.assertIn("checkout --quiet --detach FETCH_HEAD", source)
                self.assertNotIn("pip install kconfiglib", source)
                self.assertNotIn("git clone --depth 1 --branch", source)

    def test_nuttx_workflows_bound_calibrated_operations_and_retain_evidence(self):
        workflows = ROOT / ".github" / "workflows"
        names = (
            "nuttx-nxboot-multi-fault-canary.yml",
            "nuttx-nxboot-real-exploratory.yml",
            "nuttx-nxboot-revert-canary.yml",
        )
        sources = {
            name: (workflows / name).read_text(encoding="utf-8")
            for name in names
        }
        retained_upload_paths = {
            "nuttx-nxboot-multi-fault-canary.yml": (
                "results/nuttx_nxboot_${{ matrix.fault_type }}_artifacts/"
            ),
            "nuttx-nxboot-real-exploratory.yml": (
                "results/nuttx_nxboot_real_exploratory_artifacts/"
            ),
            "nuttx-nxboot-revert-canary.yml": (
                "results/nuttx_nxboot_revert_canary_artifacts/"
            ),
        }
        for name, source in sources.items():
            with self.subTest(workflow=name):
                self.assertIn("--point-budget-s 900", source)
                self.assertIn("--target-revision", source)
                self.assertIn("--results-dir", source)
                self.assertEqual(source.count("--keep-run-artifacts"), 1)
                self.assertEqual(
                    source.count("--keep-run-artifacts"),
                    source.count("--results-dir"),
                )
                self.assertLess(
                    source.index("--keep-run-artifacts"),
                    source.index("--results-dir"),
                )
                upload_step = source.split("- name: Upload results", 1)[1]
                self.assertIn(retained_upload_paths[name], upload_step)
                self.assertNotIn("OTA_RENODE_POINT_TIMEOUT_S", source)

        for name in (
            "nuttx-nxboot-real-exploratory.yml",
            "nuttx-nxboot-revert-canary.yml",
        ):
            with self.subTest(operation_campaign=name):
                source = sources[name]
                self.assertIn('--max-cuts "${budget}"', source)
                self.assertNotIn("estimated_writes=196608", source)
                self.assertNotIn("--fault-step", source)

        multi = sources["nuttx-nxboot-multi-fault-canary.yml"]
        self.assertIn('case "${FAULT_TYPE}" in', multi)
        self.assertIn("bit_corruption|instruction_skip)", multi)
        self.assertIn('sampling_args+=(--max-cuts "${budget}")', multi)
        self.assertIn('sampling_args+=(--fault-step "${step}")', multi)

    def test_nuttx_exploratory_workflow_wires_all_real_campaigns(self):
        source = (
            ROOT / ".github" / "workflows" / "nuttx-nxboot-real-exploratory.yml"
        ).read_text(encoding="utf-8")
        for campaign in (
            "baseline",
            "sector_boundary_resume",
            "metadata_erase_resume",
            "sector_boundary_writeback",
        ):
            with self.subTest(campaign=campaign):
                self.assertIn(f"          - {campaign}\n", source)
        self.assertIn("github.event.inputs.campaign", source)
        self.assertIn('--campaign "${NXBOOT_CAMPAIGN}"', source)
        self.assertIn("--image-layout \"${image_layout}\"", source)

    def test_mcuboot_zero_day_workflow_builds_current_public_ref(self):
        source = (
            ROOT / ".github" / "workflows" / "mcuboot-head-zero-day.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("normalize-git-ref", source)
        self.assertIn('MCUBOOT_REF="${ref}"', source)
        self.assertIn('ZEPHYR_REF="${zephyr_ref}"', source)
        self.assertIn("MCUBOOT_BOOTSTRAP_SCOPE=head", source)
        self.assertIn('python-version: "3.12"', source)
        self.assertIn("build_mcuboot_head_matrix.sh", source)
        for profile in (
            "mcuboot_head_move_nrf52_revert_power_and_controller_faults.yaml",
            "mcuboot_head_move_nrf52_revert_full_fault_coverage_nohashbypass.yaml",
            "mcuboot_head_move_nrf52_upgrade_extended.yaml",
            "mcuboot_head_offset_nrf52_revert_extended.yaml",
            "mcuboot_head_offset_nrf52_upgrade_multifault.yaml",
            "mcuboot_head_scratch_nrf52_revert_extended.yaml",
            "mcuboot_head_scratch_nrf52_upgrade_extended.yaml",
            "mcuboot_head_scratch_stm32f4_writeback.yaml",
        ):
            with self.subTest(profile=profile):
                self.assertIn(profile, source)
        self.assertIn("--quick", source)
        self.assertIn("--no-assert-verdict", source)
        self.assertIn("require-conclusive-runtime-report", source)
        self.assertIn("mcuboot-zero-day-${{ matrix.slug }}", source)
        self.assertIn(
            "            results/oss_validation/assets/zephyr_head_commit.txt\n",
            source.split("Upload sweep result", 1)[1],
        )
        self.assertIn('cron: "0 9 * * 1"', source)
        self.assertIn("inputs.mcuboot_ref || 'main'", source)
        self.assertIn("inputs.zephyr_ref || 'main'", source)

    def test_dependency_files_use_exact_public_versions(self):
        requirement_files = (
            "requirements.txt",
            "requirements-test.txt",
            "requirements-renode-constraints.txt",
            "requirements-nuttx-build.txt",
            "requirements-oss-build.txt",
        )
        for name in requirement_files:
            for line in (ROOT / name).read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "-r ")):
                    continue
                with self.subTest(file=name, requirement=stripped):
                    requirement = Requirement(stripped)
                    specifiers = list(requirement.specifier)
                    self.assertEqual(len(specifiers), 1)
                    self.assertEqual(specifiers[0].operator, "==")
                    self.assertNotIn("*", specifiers[0].version)
                    self.assertIsNone(requirement.url)


class RequireNoSkippedTestsTests(unittest.TestCase):
    def _junit_from_pytest(self, root: Path, body: str) -> Path:
        """Run pytest on a small module and return the JUnit file it wrote."""
        (root / "test_sample.py").write_text(body, encoding="utf-8")
        junit = root / "junit.xml"
        subprocess.run(
            [
                sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                "--junitxml={}".format(junit), "test_sample.py",
            ],
            cwd=str(root),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        self.assertTrue(junit.is_file())
        return junit

    def _run_command(self, junit: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                sys.executable, str(SCRIPTS_DIR / "action_helpers.py"),
                "require-no-skipped-tests", "--junit", str(junit),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )

    def test_accepts_a_run_where_every_case_ran(self):
        with tempfile.TemporaryDirectory() as td:
            junit = self._junit_from_pytest(
                Path(td), "def test_a():\n    pass\n\ndef test_b():\n    pass\n"
            )
            self.assertEqual(require_no_skipped_tests(junit), 2)
            done = self._run_command(junit)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("2 test case(s) ran, none skipped", done.stdout)

    def test_refuses_a_skipped_case_and_names_it_with_its_reason(self):
        body = (
            "import pytest\n\n"
            "def test_ran():\n    pass\n\n"
            "@pytest.mark.skipif(True, reason='emulator is not installed')\n"
            "def test_gated():\n    pass\n\n"
            "def test_skips_inside():\n    pytest.skip('toolchain is not installed')\n"
        )
        with tempfile.TemporaryDirectory() as td:
            junit = self._junit_from_pytest(Path(td), body)
            with self.assertRaises(ValueError) as refused:
                require_no_skipped_tests(junit)
            message = str(refused.exception)
            self.assertIn("2 test case(s) were skipped", message)
            self.assertIn("test_sample::test_gated (emulator is not installed)", message)
            self.assertIn("test_sample::test_skips_inside (toolchain is not installed)", message)
            self.assertNotIn("test_ran", message)
            done = self._run_command(junit)
            self.assertEqual(done.returncode, 2)
            self.assertIn("ERROR: 2 test case(s) were skipped", done.stderr)

    def test_refuses_a_run_that_collected_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            junit = self._junit_from_pytest(Path(td), "VALUE = 1\n")
            with self.assertRaisesRegex(ValueError, "contains no test cases"):
                require_no_skipped_tests(junit)

    def test_refuses_a_file_that_is_not_junit_xml(self):
        with tempfile.TemporaryDirectory() as td:
            junit = Path(td) / "junit.xml"
            junit.write_text("<testsuites><testsuite>", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "is not valid JUnit XML"):
                require_no_skipped_tests(junit)
            self.assertEqual(self._run_command(junit).returncode, 2)
            self.assertEqual(self._run_command(Path(td) / "missing.xml").returncode, 2)


if __name__ == "__main__":
    unittest.main()
