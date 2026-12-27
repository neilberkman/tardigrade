from __future__ import annotations

import shutil
import sys
import textwrap
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from audit_bootloader import (  # noqa: E402
    DEFAULT_ROBOT_SUITE,
    _build_fuzz_audit_command,
    _compute_calibration_cache_key,
    _initial_state_child_command,
    _is_pass_verdict,
    _multi_component_campaign_robot_vars,
    _multi_component_verdict,
    assemble_multi_component_verdict,
    _renode_cache_identity,
    _retained_audit_runs_dir,
    _run_initial_state_matrix,
    _validate_profile_asset_containment,
    parse_args,
)
import yaml  # noqa: E402

from audit_report import (  # noqa: E402
    assemble_audit_verdict,
    ownership_plan_for_report,
    summarize_runtime_sweep,
)
from fault_inject import FaultResult, classify_multi_component_outcome  # noqa: E402
from fault_classification import (  # noqa: E402
    _effective_boot_result,
    result_issue_reasons,
)
from invariants import run_invariants  # noqa: E402
from profile_loader import ExpectConfig, ProfileError, load_profile  # noqa: E402
from result_checks import annotate_result_checks  # noqa: E402
from sweep import (  # noqa: E402
    _multi_component_issue_annotation,
    _multi_component_security_counts,
)


def test_retained_audit_runs_dir_resolves_relative_results_before_renode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    monkeypatch.chdir(checkout)

    relative = _retained_audit_runs_dir(Path("campaign/results"), ROOT)
    default = _retained_audit_runs_dir(None, ROOT)

    assert relative == checkout / "campaign/results/audit_runs"
    assert relative.is_absolute()
    assert default == (ROOT / "results/audit_runs").resolve()


class _Component:
    def __init__(self, name: str, expected: str = "success") -> None:
        self.name = name
        self.expected = expected

    def to_profile_config(self, _parent):
        return SimpleNamespace(
            expect=SimpleNamespace(control_outcome=self.expected)
        )


def _profile(*, should_find_issues: bool = False):
    return SimpleNamespace(
        expect=SimpleNamespace(should_find_issues=should_find_issues),
        multi_component=SimpleNamespace(
            components=[_Component("app"), _Component("radio")]
        ),
    )


def _component_data(
    *,
    issue_points: int = 0,
    timeout_points: int = 0,
    infrastructure_error_points: int = 0,
    planned: int = 1,
    campaign_complete: bool = True,
):
    return {
        "fault_points_tested": planned,
        "summary": {
            "campaign_complete": campaign_complete,
            "issue_points": issue_points,
            "bricks": issue_points,
            "timeout_points": timeout_points,
            "infrastructure_error_points": infrastructure_error_points,
            "control": {
                "effective_outcome": "success",
                "issue_count": 0,
            },
        },
    }


def test_multi_component_all_failed_is_not_ignored() -> None:
    result = {
        "per_component": {
            "app": _component_data(),
            "radio": _component_data(),
        },
        "combined_summary": {
            "split_brain": 0,
            "all_failed": 1,
            "degraded": 0,
        },
    }
    assert _multi_component_verdict(result, _profile()).startswith("FAIL")


def test_multi_component_verdict_uses_exact_union_count() -> None:
    result = {
        "per_component": {
            "app": _component_data(issue_points=1),
            "radio": _component_data(),
        },
        "combined_summary": {
            "security_issue_points": 1,
            "control_security_issue_points": 0,
            "split_brain": 1,
            "all_failed": 0,
            "degraded": 0,
            "state_relation_violations": 1,
        },
    }
    assert _multi_component_verdict(result, _profile()) == (
        "FAIL \u2014 found 1 component issues"
    )


def test_multi_component_verdict_keeps_control_relation_finding() -> None:
    result = {
        "per_component": {
            "app": _component_data(),
            "radio": _component_data(),
        },
        "combined_summary": {
            "security_issue_points": 0,
            "control_security_issue_points": 1,
        },
        "control_invariant_violations": [
            {"name": "state_relations"},
            {"name": "state_relations"},
        ],
    }
    assert _multi_component_verdict(result, _profile()) == (
        "FAIL \u2014 component control state relation checks failed"
    )


def test_multi_component_timeout_is_inconclusive() -> None:
    result = {
        "per_component": {
            "app": _component_data(timeout_points=1),
            "radio": _component_data(),
        },
        "combined_summary": {},
    }
    assert _multi_component_verdict(result, _profile()).startswith("INCONCLUSIVE")


def test_multi_component_infrastructure_error_is_inconclusive() -> None:
    result = {
        "per_component": {
            "app": _component_data(infrastructure_error_points=1),
            "radio": _component_data(),
        },
        "combined_summary": {},
    }
    assert _multi_component_verdict(result, _profile()).startswith("INCONCLUSIVE")


def test_each_multi_component_must_plan_faults() -> None:
    result = {
        "per_component": {
            "app": _component_data(planned=0),
            "radio": _component_data(),
        },
        "combined_summary": {},
    }
    verdict = _multi_component_verdict(result, _profile())
    assert verdict == "INCONCLUSIVE \u2014 component 'app' planned no fault points"


def test_multi_component_incomplete_campaign_is_inconclusive() -> None:
    result = {
        "per_component": {
            "app": _component_data(campaign_complete=False),
            "radio": _component_data(),
        },
        "combined_summary": {},
    }

    verdict = _multi_component_verdict(result, _profile())
    assert verdict == "INCONCLUSIVE \u2014 component 'app' campaign was incomplete"


@pytest.mark.parametrize("malformed", [["not", "a", "mapping"], "broken"])
def test_multi_component_malformed_summary_is_inconclusive(malformed) -> None:
    result = {
        "per_component": {
            "app": {"fault_points_tested": 1, "summary": malformed},
            "radio": _component_data(),
        },
        "combined_summary": {},
    }

    verdict = _multi_component_verdict(result, _profile())
    assert verdict == "INCONCLUSIVE \u2014 component 'app' summary was malformed"


def test_multi_component_missing_configured_component_is_inconclusive() -> None:
    result = {
        "per_component": {"app": _component_data()},
        "combined_summary": {},
    }

    verdict = _multi_component_verdict(result, _profile())
    assert verdict.startswith("INCONCLUSIVE")
    assert "missing radio" in verdict


def test_multi_component_unexpected_component_is_inconclusive() -> None:
    result = {
        "per_component": {
            "app": _component_data(),
            "radio": _component_data(),
            "extra": _component_data(),
        },
        "combined_summary": {},
    }

    verdict = _multi_component_verdict(result, _profile())
    assert verdict.startswith("INCONCLUSIVE")
    assert "unexpected extra" in verdict


def _load_multi_component_profile(tmp_path: Path, expect: dict):
    data = yaml.safe_load(
        (ROOT / "profiles/examples/multi_component_app_radio.yaml").read_text(
            encoding="utf-8"
        )
    )
    data["expect"] = expect
    path = tmp_path / "multi_component.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return load_profile(path, repo_root=ROOT)


def _component_rows(outcomes_by_fault_type: list) -> list:
    rows = [
        {
            "is_control": True,
            "fault_at": -1,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
        }
    ]
    for index, (fault_type, outcome, extra) in enumerate(outcomes_by_fault_type):
        row = {
            "is_control": False,
            "fault_at": index,
            "fault_requested": index,
            "fault_type": fault_type,
            "fault_injected": True,
            "boot_outcome": outcome,
            "boot_slot": "exec" if outcome == "success" else None,
        }
        row.update(extra)
        rows.append(row)
    return rows


def _multi_component_result(profile, rows_by_component: dict) -> dict:
    """Combine component rows with the calls ``run_multi_component_sweep`` makes.

    Component summaries come from ``summarize_runtime_sweep``; each combined
    record and the union counts come from the sweep's own annotation helpers.
    """
    component_profiles = {
        component.name: component.to_profile_config(profile)
        for component in profile.multi_component.components
    }
    per_component = {}
    for name, rows in rows_by_component.items():
        annotate_result_checks(rows, component_profiles[name], repo_root=ROOT)
        faulted = [row for row in rows if not row.get("is_control")]
        per_component[name] = {
            "fault_points_tested": len(faulted),
            "results": rows,
            "summary": summarize_runtime_sweep(
                rows,
                total_writes=len(faulted),
                profile=component_profiles[name],
                expected_fault_points=len(faulted),
                calibration_coverage={"status": "slot_activity", "reason": "ok"},
            ),
        }
    observed_controls = {}
    for name, data in per_component.items():
        control = next(row for row in data["results"] if row.get("is_control"))
        outcome, slot = _effective_boot_result(control)
        observed_controls[name] = {
            **_multi_component_issue_annotation(
                control,
                expected_outcome=component_profiles[name].expect.control_outcome,
                combined_outcome="success",
                combined_expected_outcome="success",
                relation_violations=[],
                require_fault=False,
            ),
            "boot_outcome": outcome,
            "boot_slot": slot,
            "faulted": False,
            "observed_control": True,
        }
    control_record = {
        "fault_injected": False,
        "component_reliable": True,
        "reliable": True,
        "component_issue": False,
        "security_issue": False,
        "issue_sources": [],
    }
    combined_results = []
    for name, data in per_component.items():
        for row in data["results"]:
            if row.get("is_control") or row.get("fault_injected") is not True:
                continue
            outcome, slot = _effective_boot_result(row)
            per_component_outcomes = {
                other: dict(control) for other, control in observed_controls.items()
            }
            per_component_outcomes[name] = {
                "boot_outcome": outcome,
                "boot_slot": slot,
                "fault_at": row.get("fault_at"),
                "faulted": True,
                "observed_control": False,
            }
            record = {
                "faulted_component": name,
                "fault_at": row.get("fault_at"),
                "fault_type": row.get("fault_type"),
                "combined_outcome": classify_multi_component_outcome(
                    per_component_outcomes
                ),
                "per_component": per_component_outcomes,
                "is_control": False,
            }
            record.update(
                _multi_component_issue_annotation(
                    row,
                    expected_outcome=component_profiles[name].expect.control_outcome,
                    combined_outcome=record["combined_outcome"],
                    relation_violations=[],
                    require_fault=True,
                )
            )
            combined_results.append(record)
    return {
        "multi_component": True,
        "per_component": per_component,
        "combined_results": combined_results,
        "control_combined_result": control_record,
        "combined_summary": {
            "total_fault_points": len(combined_results),
            **_multi_component_security_counts(combined_results, control_record),
        },
    }


_INVARIANT_FINDING = {
    "invariant_violations": [
        {"name": "records_survive", "description": "record lost", "details": {}}
    ]
}


def test_multi_component_verdict_enforces_required_issue_reasons(tmp_path: Path) -> None:
    profile = _load_multi_component_profile(
        tmp_path,
        {"should_find_issues": True, "required_issue_reasons": ["boot_outcome"]},
    )
    result = _multi_component_result(
        profile,
        {
            "app_mcu": _component_rows(
                [
                    ("w", "success", dict(_INVARIANT_FINDING)),
                    ("w", "success", dict(_INVARIANT_FINDING)),
                    ("w", "success", {}),
                ]
            ),
            "radio_coprocessor": _component_rows([("w", "success", {})]),
        },
    )
    assert result["combined_summary"]["security_issue_points"] == 2
    assert result["per_component"]["app_mcu"]["summary"]["issue_reasons"] == {
        "invariant": 2
    }
    assert _multi_component_verdict(result, profile) == (
        "FAIL \u2014 required issue reason boot_outcome not found"
    )

    satisfied = _load_multi_component_profile(
        tmp_path,
        {"should_find_issues": True, "required_issue_reasons": ["invariant"]},
    )
    assert _multi_component_verdict(result, satisfied) == "PASS"


def test_multi_component_verdict_excludes_ignored_fault_types(tmp_path: Path) -> None:
    expect = {
        "should_find_issues": False,
        "ignored_issue_fault_types": ["power_loss"],
    }
    profile = _load_multi_component_profile(tmp_path, expect)
    ignored_only = _multi_component_result(
        profile,
        {
            "app_mcu": _component_rows(
                [("w", "no_boot", {}), ("w", "no_boot", {}), ("w", "success", {})]
            ),
            "radio_coprocessor": _component_rows([("w", "success", {})]),
        },
    )
    assert ignored_only["combined_summary"]["security_issue_points"] == 2
    assert _multi_component_verdict(ignored_only, profile) == (
        "PASS \u2014 0 non-ignored issue points (2 power_loss ignored)"
    )

    mixed = _multi_component_result(
        profile,
        {
            "app_mcu": _component_rows(
                [("w", "no_boot", {}), ("w", "no_boot", {}), ("w", "success", {})]
            ),
            "radio_coprocessor": _component_rows(
                [("b", "no_boot", {}), ("b", "success", {})]
            ),
        },
    )
    assert mixed["combined_summary"]["security_issue_points"] == 3
    assert _multi_component_verdict(mixed, profile) == (
        "FAIL \u2014 found 1 component issues"
    )

    # An ignored type cannot satisfy an expectation or a required reason.
    expecting = _load_multi_component_profile(
        tmp_path,
        {
            "should_find_issues": True,
            "ignored_issue_fault_types": ["power_loss"],
        },
    )
    assert _multi_component_verdict(ignored_only, expecting) == (
        "FAIL \u2014 expected to find multi-component issues but found none"
    )
    requiring = _load_multi_component_profile(
        tmp_path,
        {
            "should_find_issues": True,
            "ignored_issue_fault_types": ["bit_corruption"],
            "required_issue_reasons": ["boot_outcome"],
        },
    )
    semantic_only = _multi_component_result(
        requiring,
        {
            "app_mcu": _component_rows(
                [("w", "success", dict(_INVARIANT_FINDING)), ("w", "success", {})]
            ),
            "radio_coprocessor": _component_rows(
                [("b", "no_boot", {}), ("b", "success", {})]
            ),
        },
    )
    assert _multi_component_verdict(semantic_only, requiring) == (
        "FAIL \u2014 required issue reason boot_outcome not found"
    )


def test_multi_component_assembly_records_causes_and_applies_policies(tmp_path: Path) -> None:
    profile = _load_multi_component_profile(tmp_path, {"should_find_issues": False})
    plan = ownership_plan_for_report(getattr(profile, "ownership_plan", None))
    clean = _multi_component_result(
        profile,
        {
            "app_mcu": _component_rows([("w", "success", {})]),
            "radio_coprocessor": _component_rows([("w", "success", {})]),
        },
    )
    assert assemble_multi_component_verdict(clean, profile, ownership_plan=plan) == (
        "PASS \u2014 whole-device layout not assessed",
        [],
    )
    verdict, causes = assemble_multi_component_verdict(
        clean, profile, require_complete_state_search=True, ownership_plan=plan
    )
    assert verdict == (
        "FAIL \u2014 complete state-search policy: recovery_state_search is missing"
        " (component app_mcu)"
    )
    assert causes == [
        {
            "id": "complete_state_search_policy",
            "reason": "recovery_state_search is missing",
            "component": "app_mcu",
        }
    ]

    failing = _multi_component_result(
        profile,
        {
            "app_mcu": _component_rows([("w", "no_boot", {}), ("w", "success", {})]),
            "radio_coprocessor": _component_rows([("w", "success", {})]),
        },
    )
    verdict, causes = assemble_multi_component_verdict(
        failing,
        profile,
        fail_on_unclassified_findings=True,
        authorization_review_analysis={"verdict": "INCONCLUSIVE", "findings": []},
        ownership_plan=plan,
    )
    assert verdict == (
        "FAIL \u2014 found 1 component issues"
        "; authorization review evidence incomplete"
    )
    assert [cause["id"] for cause in causes] == [
        "sweep_findings",
        "unclassified_findings",
        "authorization_review_incomplete",
    ]

    expecting = _load_multi_component_profile(tmp_path, {"should_find_issues": True})
    verdict, causes = assemble_multi_component_verdict(
        clean,
        expecting,
        authorization_review_analysis={"verdict": "INCONCLUSIVE", "findings": []},
        ownership_plan=plan,
    )
    assert verdict == "INCONCLUSIVE \u2014 authorization review evidence incomplete"
    assert [cause["id"] for cause in causes] == [
        "expected_findings_missing",
        "authorization_review_incomplete",
    ]


def _assembled_verdict(expect: ExpectConfig, *, bricks: int = 0, **inputs):
    """Assemble a verdict the way the audit does, from a real sweep summary."""
    rows = _component_rows(
        [("w", "no_boot", {})] * bricks + [("w", "success", {})] * 2
    )
    summary = summarize_runtime_sweep(
        rows,
        total_writes=len(rows) - 1,
        expected_fault_points=len(rows) - 1,
        calibration_coverage={"status": "slot_activity", "reason": "ok"},
    )
    return assemble_audit_verdict(
        summary,
        expect,
        ownership_plan=ownership_plan_for_report(None),
        **inputs,
    )


_ONE_STATE_FUZZ_FINDING = {
    "state_fuzz_results": [{"boot_outcome": "success", "finding": True}],
    "state_fuzz_summary": {
        "iterations_requested": 1,
        "iterations_completed": 1,
        "findings": 1,
    },
}


def test_state_fuzz_findings_affect_clean_profile_verdict() -> None:
    verdict, causes = _assembled_verdict(
        ExpectConfig(should_find_issues=False), **_ONE_STATE_FUZZ_FINDING
    )
    assert verdict == "FAIL \u2014 auxiliary campaigns found 1 issues"
    assert [cause["id"] for cause in causes] == ["auxiliary_findings"]
    assert causes[0]["count"] == 1
    assert causes[0]["campaigns"] == {"state_fuzz": 1}


def test_state_fuzz_can_satisfy_expected_finding_policy() -> None:
    expect = ExpectConfig(should_find_issues=True)
    assert _assembled_verdict(expect) == (
        "FAIL \u2014 expected to find issues but found none",
        [
            {
                "id": "expected_findings_missing",
                "reason": "expected to find issues but found none",
            }
        ],
    )
    verdict, causes = _assembled_verdict(expect, **_ONE_STATE_FUZZ_FINDING)
    assert verdict == "PASS \u2014 whole-device layout not assessed"
    assert causes == []


def test_state_fuzz_infrastructure_error_cannot_satisfy_expected_findings() -> None:
    verdict, causes = _assembled_verdict(
        ExpectConfig(should_find_issues=True),
        state_fuzz_results=[{
            "boot_outcome": "success",
            "infrastructure_error": True,
            "error_kind": "invariant_evaluation_error",
            "finding": False,
        }],
        state_fuzz_summary={
            "iterations_requested": 1,
            "iterations_completed": 1,
            "findings": 0,
            "infrastructure_errors": 1,
        },
    )
    assert verdict == "INCONCLUSIVE \u2014 state-fuzz produced infrastructure errors"
    assert [cause["id"] for cause in causes] == [
        "expected_findings_missing",
        "auxiliary_infrastructure",
    ]
    assert causes[1]["campaign"] == "state_fuzz"
    assert causes[1]["kind"] == "infrastructure_errors"


def test_fuzz_crash_requires_at_least_one_generated_regression() -> None:
    verdict, causes = _assembled_verdict(
        ExpectConfig(should_find_issues=False),
        fuzz_crash_results=[],
        fuzz_crash_summary={
            "generated_profiles": 0,
            "results": 0,
            "security_findings": 0,
        },
    )
    assert verdict == "INCONCLUSIVE \u2014 fuzz-crash campaign generated no regressions"
    assert [cause["id"] for cause in causes] == ["auxiliary_infrastructure"]
    assert causes[0]["campaign"] == "fuzz_crash"


def test_fuzz_crash_requires_successful_child_exit() -> None:
    verdict, causes = _assembled_verdict(
        ExpectConfig(should_find_issues=False),
        fuzz_crash_results=[{
            "returncode": 2,
            "verdict": "PASS",
            "security_finding": True,
        }],
        fuzz_crash_summary={
            "generated_profiles": 1,
            "results": 1,
            "security_findings": 1,
        },
    )
    assert verdict == "INCONCLUSIVE \u2014 fuzz-crash child exited with status 2"
    assert [cause["id"] for cause in causes] == ["auxiliary_infrastructure"]


def test_fuzz_crash_regression_that_does_not_pass_fails_the_verdict() -> None:
    verdict, causes = _assembled_verdict(
        ExpectConfig(should_find_issues=False),
        fuzz_crash_results=[{
            "returncode": 0,
            "verdict": "FAIL \u2014 found 1 issue points",
        }],
        fuzz_crash_summary={
            "generated_profiles": 1,
            "results": 1,
            "security_findings": 0,
        },
    )
    assert verdict == (
        "FAIL \u2014 fuzz-crash regression failed: FAIL \u2014 found 1 issue points"
    )
    assert [cause["id"] for cause in causes] == ["fuzz_crash_regression"]


def test_geometry_mismatch_is_inconclusive() -> None:
    verdict, causes = _assembled_verdict(
        ExpectConfig(should_find_issues=False),
        geometry_preflight={"status": "mismatch", "reason": "slot differs"},
    )
    assert verdict == "INCONCLUSIVE \u2014 geometry preflight mismatch: slot differs"
    assert causes == [
        {
            "id": "geometry_preflight",
            "reason": "geometry preflight mismatch: slot differs",
        }
    ]


def test_incomplete_check_keeps_later_campaign_causes_without_changing_the_text() -> None:
    """The first incomplete check heads the verdict; every other source is still listed."""
    verdict, causes = _assembled_verdict(
        ExpectConfig(should_find_issues=False),
        geometry_preflight={"status": "mismatch", "reason": "slot differs"},
        **_ONE_STATE_FUZZ_FINDING,
    )
    assert verdict == "INCONCLUSIVE \u2014 geometry preflight mismatch: slot differs"
    assert [cause["id"] for cause in causes] == [
        "geometry_preflight",
        "auxiliary_findings",
    ]


def test_sweep_findings_keep_the_verdict_and_gain_each_auxiliary_note() -> None:
    verdict, causes = _assembled_verdict(
        ExpectConfig(should_find_issues=False),
        bricks=3,
        geometry_preflight={"status": "mismatch", "reason": "slot differs"},
        terminal_error_summary={
            "candidates": 1,
            "unresolved_candidates": [],
            "infrastructure_errors": [],
            "results": [{"finding": "TERMINAL_ERROR_PATH_ESCAPED"}],
            "findings": [{"finding": "TERMINAL_ERROR_PATH_ESCAPED"}],
        },
        **_ONE_STATE_FUZZ_FINDING,
    )
    assert verdict == (
        "FAIL \u2014 found 3 issue points (3 boot mismatches, 0 semantic, 0 invariant)"
        "; geometry preflight mismatch: slot differs"
        "; auxiliary campaigns found 1 issues"
        "; terminal-error path escaped"
    )
    assert [cause["id"] for cause in causes] == [
        "sweep_findings",
        "geometry_preflight",
        "auxiliary_findings",
        "terminal_error",
    ]
    assert causes[0]["issue_points"] == 3


def test_initial_state_child_command_replaces_parent_output(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            "profile.yaml",
            "--output",
            "parent.json",
            "--quick",
        ],
    )
    child_output = tmp_path / "child.json"
    command = _initial_state_child_command("damaged_copy", child_output)
    assert "parent.json" not in command
    assert command[command.index("--output") + 1] == str(child_output)
    assert command[command.index("--initial-state") + 1] == "damaged_copy"
    assert "--no-assert-verdict" in command
    assert "--no-assert-control-boots" in command


@pytest.mark.parametrize(
    ("verdict", "accepted"),
    [
        ("PASS", True),
        (" PASS — details ", True),
        ("PASS details", True),
        ("PASSFAIL", False),
        ("PASS\nFAIL", False),
        ("PASS \nFAIL", False),
        ("PASS \rFAIL", False),
        ("PASS \tFAIL", False),
        ("PASS\x00FAIL", False),
        ("", False),
        (None, False),
        (1, False),
    ],
)
def test_initial_state_pass_verdict_protocol(verdict, accepted) -> None:
    assert _is_pass_verdict(verdict) is accepted


def test_initial_state_matrix_rejects_pass_prefix_garbage(
    monkeypatch, tmp_path
) -> None:
    output = tmp_path / "matrix.json"
    args = SimpleNamespace(
        repo_root=str(ROOT),
        output=str(output),
        no_assert_verdict=False,
    )
    profile = SimpleNamespace(
        name="matrix_fixture",
        profile_path=tmp_path / "profile.yaml",
        schema_version=1,
        initial_states=[
            SimpleNamespace(name="state_a", description="fixture state")
        ],
    )

    def fake_run(command, **_kwargs):
        if command and command[0] == "git":
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        child_output = Path(command[command.index("--output") + 1])
        child_output.write_text(
            '{"verdict":"PASSFAIL","summary":{}}',
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("audit_bootloader.subprocess.run", fake_run)
    assert _run_initial_state_matrix(args, profile) == 1
    payload = __import__("json").loads(output.read_text(encoding="utf-8"))
    assert payload["verdict"].startswith("FAIL")
    assert payload["summary"]["initial_states"]["passed"] == 0


def test_multi_component_base_vars_exclude_parent_profile_contracts() -> None:
    variables = _multi_component_campaign_robot_vars(
        ["CALLER_FLAG:enabled"],
        12.5,
    )
    assert variables == [
        "CALLER_FLAG:enabled",
        "PROGRESS_STALL_TIMEOUT_S:12.500000",
    ]
    assert not any(value.startswith("SUCCESS_") for value in variables)


def test_invariant_evaluation_error_is_recorded() -> None:
    result = FaultResult(
        fault_at=1,
        boot_outcome="success",
        boot_slot="exec",
        nvm_state={},
        raw_log="",
    )

    def broken_invariant(_result, **_context):
        raise ValueError("unparseable observation")

    violations = run_invariants(result, invariants=[broken_invariant])
    assert len(violations) == 1
    assert violations[0].invariant_name == "invariant_evaluation_error"


def test_structured_success_check_reasons_are_reported() -> None:
    reasons = result_issue_reasons(
        {
            "boot_outcome": "wrong_image",
            "signals": {
                "memory_checks_ok": False,
                "config_checks_ok": False,
                "bootloader_integrity_ok": False,
            },
        },
        expected_outcome="success",
    )
    assert "memory_check" in reasons
    assert "config_check" in reasons
    assert "bootloader_integrity" in reasons


def test_calibration_key_includes_success_criteria() -> None:
    profile = load_profile(ROOT / "profiles" / "naive_bare_copy.yaml")
    before = _compute_calibration_cache_key(profile, ROOT)
    profile.success_criteria.marker_value = 0xA5A5A5A5
    after = _compute_calibration_cache_key(profile, ROOT)
    assert before != after


def test_calibration_key_is_shared_only_across_state_search_shard_owners() -> None:
    profile = load_profile(
        ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    )
    search = profile.fault_sweep.phase2_fault.state_search
    search.shard_count = 4
    search.shard_index = 0
    first = _compute_calibration_cache_key(
        profile,
        ROOT,
        robot_vars=profile.robot_vars(ROOT),
    )

    search.shard_index = 3
    last = _compute_calibration_cache_key(
        profile,
        ROOT,
        robot_vars=profile.robot_vars(ROOT),
    )
    assert last == first

    profile.fault_sweep.run_duration = "0.125"
    changed_runtime = _compute_calibration_cache_key(
        profile,
        ROOT,
        robot_vars=profile.robot_vars(ROOT),
    )
    assert changed_runtime != first


def test_calibration_key_uses_suite_contents_and_survives_checkout_move(tmp_path, monkeypatch):
    relative_suite = Path("tests/ota_fault_point.robot")
    profile_path = Path("examples/phase2_mram_parity/profile_state_search.yaml")
    checkouts = [tmp_path / name for name in ("first-checkout", "second-checkout")]
    for checkout in checkouts:
        for directory in ("scripts", "tests"):
            (checkout / directory).mkdir(parents=True)
        shutil.copyfile(ROOT / relative_suite, checkout / relative_suite)
        shutil.copyfile(ROOT / "scripts/run_runtime_fault_sweep.py",
                        checkout / "scripts/run_runtime_fault_sweep.py")
        shutil.copytree(ROOT / profile_path.parent, checkout / profile_path.parent)
        shutil.copytree(ROOT / "platforms", checkout / "platforms")

    def key(checkout, suite, with_runtime_vars=False, **kwargs):
        monkeypatch.setattr("audit_bootloader.REPO_ROOT", checkout)
        profile = load_profile(checkout / profile_path)
        return _compute_calibration_cache_key(
            profile, checkout, robot_suite=str(suite),
            robot_vars=profile.robot_vars(checkout) if with_runtime_vars else None,
            **kwargs,
        )

    first, second = checkouts
    first_suite = first / relative_suite
    second_suite = second / relative_suite
    # The old bundled identifier, with the same bytes and no path-valued
    # overrides, still produces the same digest.
    assert key(first, first_suite) == key(first, relative_suite)
    assert key(first, first_suite) == key(first, relative_suite, legacy=True)
    assert key(first, first_suite, True) == key(second, second_suite, True)
    moved_suite = tmp_path / "renamed.robot"
    shutil.copyfile(second_suite, moved_suite)
    assert key(second, moved_suite, True) == key(second, second_suite, True)
    moved_suite.write_bytes(moved_suite.read_bytes() + b"\n# changed\n")
    assert key(second, moved_suite, True) != key(second, second_suite, True)


def test_fuzz_child_does_not_persist_an_implicit_suite_path(tmp_path, monkeypatch):
    argv = ["audit_bootloader.py", "--profile", "source.yaml", "--output", "parent.json"]
    monkeypatch.setattr(sys, "argv", argv)
    args = parse_args()
    child = _build_fuzz_audit_command(
        Path("audit_bootloader.py"), tmp_path / "generated.yaml", tmp_path / "result.json", args,
    )
    assert "--robot-suite" not in child
    assert DEFAULT_ROBOT_SUITE not in child

    explicit = str(tmp_path / "custom.robot")
    monkeypatch.setattr(sys, "argv", [*argv, "--robot-suite", explicit])
    child = _build_fuzz_audit_command(
        Path("audit_bootloader.py"), tmp_path / "generated.yaml", tmp_path / "result.json",
        parse_args(),
    )
    assert child[child.index("--robot-suite") + 1] == explicit


def test_calibration_key_includes_effective_robot_overrides() -> None:
    profile = load_profile(ROOT / "profiles" / "naive_bare_copy.yaml")
    first = _compute_calibration_cache_key(
        profile,
        ROOT,
        robot_vars=["CALLER_OVERRIDE:first"],
    )
    second = _compute_calibration_cache_key(
        profile,
        ROOT,
        robot_vars=["CALLER_OVERRIDE:second"],
    )
    assert first != second


def test_calibration_key_hashes_file_valued_robot_override(tmp_path) -> None:
    profile = load_profile(ROOT / "profiles" / "naive_bare_copy.yaml")
    external_input = tmp_path / "input.bin"
    external_input.write_bytes(b"first")
    robot_vars = ["CALLER_FILE:{}".format(external_input)]
    first = _compute_calibration_cache_key(
        profile,
        ROOT,
        robot_vars=robot_vars,
    )
    external_input.write_bytes(b"second")
    second = _compute_calibration_cache_key(
        profile,
        ROOT,
        robot_vars=robot_vars,
    )
    assert first != second


def test_calibration_key_hashes_secondary_profile_inputs(tmp_path) -> None:
    profile = load_profile(ROOT / "profiles" / "naive_bare_copy.yaml")
    firmware = tmp_path / "firmware.elf"
    nvs_snapshot = tmp_path / "nvs.bin"
    prior_image = tmp_path / "prior.bin"
    firmware.write_bytes(b"firmware-one")
    nvs_snapshot.write_bytes(b"nvs-one")
    prior_image.write_bytes(b"prior-one")
    profile.firmware_elf = str(firmware)
    profile.nvs_region = SimpleNamespace(
        address=0x10000000,
        size=0x100,
        snapshot=str(nvs_snapshot),
    )
    profile.residual_image = SimpleNamespace(
        slot="staging",
        prior_image=str(prior_image),
        fill_pattern=None,
    )
    baseline = _compute_calibration_cache_key(profile, ROOT)
    for path, replacement in (
        (firmware, b"firmware-two"),
        (nvs_snapshot, b"nvs-two"),
        (prior_image, b"prior-two"),
    ):
        original = path.read_bytes()
        path.write_bytes(replacement)
        try:
            assert _compute_calibration_cache_key(profile, ROOT) != baseline
        finally:
            path.write_bytes(original)


def test_failed_renode_version_probe_is_not_tool_identity(tmp_path) -> None:
    runner = tmp_path / "renode-test"
    runner.write_text("#!/bin/sh\n", encoding="utf-8")

    with mock.patch(
        "audit_bootloader.subprocess.run",
        return_value=SimpleNamespace(returncode=2, stdout="usage: first", stderr=""),
    ):
        first = _renode_cache_identity(str(runner))
    with mock.patch(
        "audit_bootloader.subprocess.run",
        return_value=SimpleNamespace(returncode=2, stdout="usage: changed", stderr=""),
    ):
        second = _renode_cache_identity(str(runner))
    assert first == second


def test_mutable_docker_cache_identity_requires_local_image_digest() -> None:
    with mock.patch(
        "audit_bootloader.subprocess.run",
        return_value=SimpleNamespace(returncode=1, stdout="", stderr="missing"),
    ), pytest.raises(RuntimeError, match="inspectable image ID"):
        _renode_cache_identity("docker://renode-patched:test")

    with mock.patch(
        "audit_bootloader.subprocess.run",
        return_value=SimpleNamespace(
            returncode=0,
            stdout="sha256:" + ("a" * 64) + "\n",
            stderr="",
        ),
    ):
        identity = _renode_cache_identity("docker://renode-patched:test")
    assert "sha256:" + ("a" * 64) in identity


def test_calibration_key_hashes_transitive_platform_surface(tmp_path) -> None:
    platforms = tmp_path / "platforms"
    platforms.mkdir()
    (platforms / "main.repl").write_text(
        'using "included.repl"\n', encoding="utf-8"
    )
    included = platforms / "included.repl"
    included.write_text("first revision\n", encoding="utf-8")
    (tmp_path / "boot.elf").write_bytes(b"ELF")
    (tmp_path / "image.bin").write_bytes(b"image")
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        textwrap.dedent(
            """
            schema_version: 1
            name: cache_transitive_platform
            platform: platforms/main.repl
            bootloader: { elf: boot.elf, entry: 0x10000000 }
            memory:
              sram: { start: 0x20000000, end: 0x20010000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images: { staging: image.bin }
            success_criteria: { vtor_in_slot: exec }
            fault_sweep: { mode: runtime, max_writes: 1, fault_types: [power_loss] }
            expect: { should_find_issues: false }
            """
        ),
        encoding="utf-8",
    )
    profile = load_profile(profile_path)
    first = _compute_calibration_cache_key(profile, tmp_path)
    included.write_text("second revision\n", encoding="utf-8")
    second = _compute_calibration_cache_key(profile, tmp_path)
    assert first != second


def test_strict_runtime_containment_rejects_asset_symlink(tmp_path) -> None:
    root = tmp_path / "workspace"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "platform.repl").write_text("mach create\n", encoding="utf-8")
    (root / "platform.repl").symlink_to(outside / "platform.repl")
    (root / "firmware.elf").write_bytes(b"ELF")
    (root / "image.bin").write_bytes(b"image")
    profile_path = root / "profile.yaml"
    profile_path.write_text(
        textwrap.dedent(
            """
            schema_version: 1
            name: containment
            platform: platform.repl
            bootloader: { elf: firmware.elf, entry: 0x10000000 }
            memory:
              sram: { start: 0x20000000, end: 0x20010000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images: { staging: image.bin }
            success_criteria: { vtor_in_slot: exec }
            fault_sweep: { mode: runtime, max_writes: 1, fault_types: [power_loss] }
            expect: { should_find_issues: false }
            """
        ),
        encoding="utf-8",
    )
    profile = load_profile(profile_path, strict=True)
    with pytest.raises(ProfileError, match="escapes repository root"):
        _validate_profile_asset_containment(profile, root)


def test_strict_runtime_containment_rejects_partial_staging_symlink(
    tmp_path,
) -> None:
    root = tmp_path / "workspace"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (root / "platform.repl").write_text("mach create\n", encoding="utf-8")
    (root / "firmware.elf").write_bytes(b"ELF")
    (root / "image.bin").write_bytes(b"image")
    (outside / "partial.bin").write_bytes(b"partial")
    (root / "partial.bin").symlink_to(outside / "partial.bin")
    profile_path = root / "profile.yaml"
    profile_path.write_text(
        textwrap.dedent(
            """
            schema_version: 1
            name: partial_staging_containment
            platform: platform.repl
            bootloader: { elf: firmware.elf, entry: 0x10000000 }
            memory:
              sram: { start: 0x20000000, end: 0x20010000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images: { staging: image.bin }
            success_criteria: { vtor_in_slot: exec }
            fault_sweep:
              mode: runtime
              max_writes: 1
              fault_types: [power_loss]
              partial_staging: { staging_image: partial.bin }
            expect: { should_find_issues: false }
            """
        ),
        encoding="utf-8",
    )
    profile = load_profile(profile_path, strict=True)
    with pytest.raises(ProfileError, match="escapes repository root"):
        _validate_profile_asset_containment(profile, root)


def test_calibration_key_ignores_torn_word_mode_and_workers() -> None:
    """Item 163 acceptance test 1: torn-word mode and workers do not split cache keys."""
    untouched = load_profile(ROOT / "examples/phase2_mram_parity/profile_state_search.yaml")
    untouched.fault_sweep.mram_torn_word = "untouched"
    untouched.fault_sweep.torn_word = "untouched"
    untouched.fault_sweep.torn_word_explicit = True
    untouched.fault_sweep.workers = 1

    programmed = load_profile(ROOT / "examples/phase2_mram_parity/profile_state_search.yaml")
    programmed.fault_sweep.mram_torn_word = "programmed"
    programmed.fault_sweep.torn_word = "programmed"
    programmed.fault_sweep.torn_word_explicit = True
    programmed.fault_sweep.torn_word_overrides = {("program", 0): "half"}
    programmed.fault_sweep.workers = 2

    assert _compute_calibration_cache_key(untouched, ROOT) == _compute_calibration_cache_key(
        programmed, ROOT
    )
    assert _compute_calibration_cache_key(
        untouched, ROOT, robot_vars=untouched.robot_vars(ROOT)
    ) == _compute_calibration_cache_key(
        programmed, ROOT, robot_vars=programmed.robot_vars(ROOT)
    )


def test_calibration_key_shared_between_single_cut_and_state_search() -> None:
    """Item 163 acceptance test 2: single-cut and state-search share keys when calibration matches."""
    single_cut = load_profile(ROOT / "examples/phase2_mram_parity/profile_state_search.yaml")
    single_cut.fault_sweep.phase2_fault.enabled = False
    single_cut.fault_sweep.phase2_fault.state_search.enabled = False
    single_cut.fault_sweep.sweep_strategy = "heuristic"
    single_cut.fault_sweep.sweep_strategy_explicit = True
    single_cut.fault_sweep.tracking_start_symbol = "apply_update"
    single_cut.fault_sweep.tracking_start_address = 0x10000100
    single_cut.fault_sweep.calibration_stop.address = 0x10000200
    single_cut.fault_sweep.calibration_time_slice = "0.01"
    single_cut.fault_sweep.fault_handler_early_stop = {"mode": "off"}
    single_cut.fault_sweep.skip_followup_on_terminal_fault = False
    single_cut.invariants = []
    single_cut.expect.should_find_issues = False

    state_search = load_profile(ROOT / "examples/phase2_mram_parity/profile_state_search.yaml")
    state_search.fault_sweep.phase2_fault.enabled = True
    state_search.fault_sweep.phase2_fault.state_search.enabled = True
    state_search.fault_sweep.phase2_fault.state_search.max_new_states = 512
    state_search.fault_sweep.phase2_fault.state_search.workers = 2
    state_search.fault_sweep.sweep_strategy = "exhaustive"
    state_search.fault_sweep.sweep_strategy_explicit = False
    state_search.fault_sweep.tracking_start_symbol = "apply_update"
    state_search.fault_sweep.tracking_start_address = 0x10000100
    state_search.fault_sweep.calibration_stop.address = 0x10000200
    state_search.fault_sweep.calibration_time_slice = "0.01"
    state_search.fault_sweep.fault_handler_early_stop = {"mode": "lockup"}
    state_search.fault_sweep.skip_followup_on_terminal_fault = True
    state_search.invariants = ["no_unauthenticated_boot"]
    state_search.invariant_config = {"strict": True}
    state_search.semantic_assertions = {"boot": {"require": "valid"}}
    state_search.expect.should_find_issues = True
    state_search.expect.control_outcome = "rollback"

    single_key = _compute_calibration_cache_key(single_cut, ROOT)
    search_key = _compute_calibration_cache_key(state_search, ROOT)
    assert single_key == search_key
    assert _compute_calibration_cache_key(
        single_cut, ROOT, robot_vars=single_cut.robot_vars(ROOT) + ["FAULT_TYPES:both"]
    ) == _compute_calibration_cache_key(
        state_search, ROOT, robot_vars=state_search.robot_vars(ROOT)
    )

    # Changing calibration-affecting boundaries still produces a distinct key.
    changed_tracking = load_profile(ROOT / "examples/phase2_mram_parity/profile_state_search.yaml")
    changed_tracking.fault_sweep.phase2_fault.enabled = False
    changed_tracking.fault_sweep.phase2_fault.state_search.enabled = False
    changed_tracking.fault_sweep.tracking_start_symbol = "other_entry"
    changed_tracking.fault_sweep.tracking_start_address = 0x10000100
    changed_tracking.fault_sweep.calibration_stop.address = 0x10000200
    changed_tracking.fault_sweep.calibration_time_slice = "0.01"
    assert _compute_calibration_cache_key(changed_tracking, ROOT) != single_key

    changed_stop = load_profile(ROOT / "examples/phase2_mram_parity/profile_state_search.yaml")
    changed_stop.fault_sweep.phase2_fault.enabled = False
    changed_stop.fault_sweep.phase2_fault.state_search.enabled = False
    changed_stop.fault_sweep.tracking_start_symbol = "apply_update"
    changed_stop.fault_sweep.tracking_start_address = 0x10000100
    changed_stop.fault_sweep.calibration_stop.address = 0x10000300
    changed_stop.fault_sweep.calibration_time_slice = "0.01"
    assert _compute_calibration_cache_key(changed_stop, ROOT) != single_key

    changed_props = load_profile(ROOT / "examples/phase2_mram_parity/profile_state_search.yaml")
    changed_props.fault_sweep.phase2_fault.enabled = False
    changed_props.fault_sweep.phase2_fault.state_search.enabled = False
    changed_props.fault_sweep.tracking_start_symbol = "apply_update"
    changed_props.fault_sweep.tracking_start_address = 0x10000100
    changed_props.fault_sweep.calibration_stop.address = 0x10000200
    changed_props.fault_sweep.calibration_time_slice = "0.01"
    changed_props.machine_properties = {"sysbus.cpu": {"PerformanceInMips": 64}}
    assert _compute_calibration_cache_key(changed_props, ROOT) != single_key
