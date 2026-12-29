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


@pytest.mark.parametrize("writes", [4, 8])
def test_auto_cache_distinguishes_completed_and_capped_calibrations(tmp_path, writes):
    from calibration_cache import save_calibration
    from audit_bootloader import _load_calibration_cache
    from trigger_discovery import _calibration_from_raw_data
    from test_runtime_fault_sweep_calibration import RuntimeFaultSweepCalibrationTests

    raw, _ = RuntimeFaultSweepCalibrationTests()._run_dispatch_calibration_update_sequence(
        on_run_phase=lambda *_: (writes, 0), backend_kind="fast",
        trace_write_indices=(), max_writes_cap=16,
    )
    profile_path = ROOT / "examples/recovery_vector_fault/profile.yaml"
    profile = load_profile(profile_path)
    profile.fault_sweep.max_writes = 4
    calibration = _calibration_from_raw_data(profile, raw)
    profile.fault_sweep.max_writes = "auto"
    cache = tmp_path / "calibration.json"
    args = parse_args([
        "--profile", str(profile_path), "--reuse-calibration", str(cache),
        "--trust-unsigned-calibration-cache", "--output", str(tmp_path / "report.json"),
    ])
    key = _compute_calibration_cache_key(
        profile, ROOT, None, args.robot_suite or DEFAULT_ROBOT_SUITE, [],
        args.renode_remote_server_dir,
    )
    save_calibration(str(cache), calibration, key)
    if writes == 4:
        _, loaded = _load_calibration_cache(args, profile, ROOT, None, [], tmp_path)
        assert loaded.total_writes == 4
    else:
        with pytest.raises(RuntimeError, match=r"max_writes_cap=4"):
            _load_calibration_cache(args, profile, ROOT, None, [], tmp_path)


def test_automatic_bound_does_not_reuse_a_fixed_bound_calibration() -> None:
    profile = load_profile(ROOT / "profiles/mcuboot_head_offset_stm32f4_upgrade.yaml")
    automatic = _compute_calibration_cache_key(profile, ROOT)
    profile.fault_sweep.max_writes = 8
    fixed = _compute_calibration_cache_key(profile, ROOT)
    assert fixed != automatic
    profile.fault_sweep.max_writes = 16
    assert _compute_calibration_cache_key(profile, ROOT) == fixed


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
        for name in ("run_runtime_fault_sweep.py", "run_runtime_fault_sweep.resc", "load_peripherals.py"):
            shutil.copyfile(ROOT / "scripts" / name, checkout / "scripts" / name)
        shutil.copytree(ROOT / profile_path.parent, checkout / profile_path.parent)
        shutil.copytree(ROOT / "platforms", checkout / "platforms")

    def key(checkout, suite, with_runtime_vars=False):
        monkeypatch.setattr("audit_bootloader.REPO_ROOT", checkout)
        profile = load_profile(checkout / profile_path)
        return _compute_calibration_cache_key(
            profile, checkout, robot_suite=str(suite),
            robot_vars=profile.robot_vars(checkout) if with_runtime_vars else None,
        )

    first, second = checkouts
    first_suite = first / relative_suite
    second_suite = second / relative_suite
    assert key(first, first_suite) == key(first, relative_suite)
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
    included.write_text('using "platforms/cortex_m4_flash_fast.repl"\n// first revision\n', encoding="utf-8")
    (tmp_path / "boot.elf").write_bytes(b"ELF")
    (tmp_path / "image.bin").write_bytes(b"image")
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        textwrap.dedent(
            """
            schema_version: 1
            name: cache_transitive_platform
            platform: platforms/main.repl
            flash_backend: faultFlash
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


@pytest.fixture
def cache_profile(tmp_path):
    example = Path("examples/phase2_mram_parity")
    shutil.copytree(ROOT / example, tmp_path / example)
    (tmp_path / "platforms").mkdir()
    board = Path("platforms/cortex_m0_mram.repl")
    shutil.copyfile(ROOT / board, tmp_path / board)
    return load_profile(tmp_path / example / "profile_followup.yaml", repo_root=tmp_path)


def _check_file_digest(profile, root, target, *, included=True, **kwargs):
    def key():
        return _compute_calibration_cache_key(profile, root, **kwargs)

    original = target.read_bytes()
    first = key()
    target.write_bytes(original + b"\n")
    changed = key()
    target.write_bytes(original)
    assert (changed != first) == included
    assert key() == first


@pytest.mark.parametrize("nested,cycle", [(False, False), (True, False), (True, True)])
def test_calibration_key_follows_external_descriptions(tmp_path, cache_profile, nested, cycle):
    main = Path(cache_profile.resolve_path(tmp_path, cache_profile.platform))
    external = tmp_path / "boards"
    external.mkdir()
    leaf = external / "board.repl"
    main.write_text('using "../boards/board.repl"\n')
    if nested:
        leaf.write_text('using"memory.repl"\n')
        leaf = external / "memory.repl"
    leaf.write_text('using "board.repl"\n' if cycle else '// memory\n')
    _check_file_digest(cache_profile, tmp_path, leaf)


@pytest.mark.parametrize("relative", ["platforms/unrelated.repl", "scripts/unrelated.resc"])
def test_calibration_key_ignores_unrelated_files(tmp_path, cache_profile, relative):
    before = _compute_calibration_cache_key(cache_profile, tmp_path)
    path = tmp_path / relative
    path.parent.mkdir(exist_ok=True)
    path.write_text("unused\n")
    assert _compute_calibration_cache_key(cache_profile, tmp_path) == before


@pytest.mark.parametrize("name", ["hook.py", "state_probe.py"])
def test_calibration_key_ignores_fault_only_scripts(tmp_path, cache_profile, name):
    _check_file_digest(
        cache_profile, tmp_path, tmp_path / "examples/phase2_mram_parity" / name,
        robot_vars=cache_profile.robot_vars(tmp_path, materialize=False), included=False,
    )


@pytest.mark.parametrize("source", ["setup", "hook", "probe"])
def test_calibration_key_follows_local_imports(tmp_path, cache_profile, source):
    script = tmp_path / "script.py"
    script.write_text("from helpers import initialize\n")
    (tmp_path / "helpers.py").write_text("import constants\n")
    target = tmp_path / "constants.py"
    target.write_text("VALUE = 1\n")
    if source == "setup":
        cache_profile.setup_script = str(script)
    elif source == "hook":
        cache_profile.fault_sweep.boot_cycle_hook = str(script)
    else:
        cache_profile.state_probe.script = str(script)
    _check_file_digest(cache_profile, tmp_path, target, included=source == "setup")


def test_calibration_key_follows_literal_import_module(tmp_path, cache_profile):
    setup = tmp_path / "setup.py"
    setup.write_text("from importlib import import_module\nimport_module('board_helpers')\n")
    cache_profile.setup_script = str(setup)
    target = tmp_path / "board_helpers.py"
    target.write_text("VALUE = 1\n")
    _check_file_digest(cache_profile, tmp_path, target)


@pytest.mark.parametrize("source", ["setup", "hook", "platform", "suite"])
def test_calibration_key_follows_monitor_includes(tmp_path, cache_profile, source):
    script = tmp_path / "start.resc"
    script.write_text('include @' + str(tmp_path / "load.resc") + '\n')
    (tmp_path / "load.resc").write_text(
        'machine LoadPlatformDescription "' + str(tmp_path / "device.repl") + '"\n'
    )
    (tmp_path / "device.repl").write_text('using "memory.repl"\n')
    leaf = tmp_path / "memory.repl"
    leaf.write_text("// memory\n")
    suite = ""
    if source == "setup":
        cache_profile.setup_script = str(script)
    elif source == "hook":
        cache_profile.fault_sweep.boot_cycle_hook = str(script)
    elif source == "platform":
        Path(cache_profile.resolve_path(tmp_path, cache_profile.platform)).write_text(
            'sysbus:\n    init:\n        include @' + str(script) + '\n'
        )
    else:
        suite = tmp_path / "run.robot"
        suite.write_text("*** Test Cases ***\nLoad\n    Execute Script    ${CURDIR}/start.resc\n")
    _check_file_digest(
        cache_profile, tmp_path, leaf, robot_suite=str(suite), included=source != "hook",
    )


@pytest.mark.parametrize("command", ["i", "sysbus LoadBinary", "sysbus LoadELF"])
def test_calibration_key_covers_monitor_file_arguments(tmp_path, cache_profile, command):
    target = tmp_path / ("seed.resc" if command == "i" else "data.bin")
    target.write_bytes(b"")
    script = tmp_path / "setup.resc"
    script.write_text(f"{command} @{target}" + (" 0x20000000" if command.endswith("Binary") else "") + "\n")
    cache_profile.setup_script = str(script)
    _check_file_digest(cache_profile, tmp_path, target)


def test_calibration_key_covers_platform_compiled_source(tmp_path, cache_profile):
    main = Path(cache_profile.resolve_path(tmp_path, cache_profile.platform))
    main.write_text("sysbus:\n    preinit add:\n        include @../model.cs\n")
    source = tmp_path / "model.cs"
    source.write_text("class Model {}\n")
    _check_file_digest(cache_profile, tmp_path, source)


def test_calibration_key_covers_platform_svd(tmp_path, cache_profile):
    main = Path(cache_profile.resolve_path(tmp_path, cache_profile.platform))
    main.write_text("sysbus:\n    init:\n        ApplySVD @../registers.svd\n")
    source = tmp_path / "registers.svd"
    source.write_text("<device/>\n")
    _check_file_digest(cache_profile, tmp_path, source)


def test_calibration_key_covers_resolved_local_peripheral(tmp_path, cache_profile):
    from renode_runner import attach_peripheral_compile_vars

    local = tmp_path / "peripherals"
    local.mkdir()
    source = local / "PowerResetDomain.cs"
    shutil.copyfile(ROOT / "peripherals" / source.name, source)
    variables = attach_peripheral_compile_vars(
        cache_profile.robot_vars(tmp_path, materialize=False), cache_profile, tmp_path,
        tmp_path, env={"TARDIGRADE_DISABLE_PERIPHERAL_CACHE": "1"},
    )
    assert str(source) in dict(v.split(":", 1) for v in variables)["PERIPHERAL_SOURCES"].split(",")
    _check_file_digest(cache_profile, tmp_path, source, robot_vars=variables)


@pytest.mark.parametrize("variable", ["PLATFORM_REPL", "SETUP_SCRIPT"])
def test_calibration_key_follows_robot_file_overrides(tmp_path, cache_profile, variable):
    leaf = tmp_path / "child.repl"
    leaf.write_text("// child\n")
    override = tmp_path / ("board.repl" if variable == "PLATFORM_REPL" else "setup.resc")
    override.write_text('using "child.repl"\n' if variable == "PLATFORM_REPL"
                        else f"machine LoadPlatformDescription @{leaf}\n")
    _check_file_digest(cache_profile, tmp_path, leaf, robot_vars=[f"{variable}:{override}"])


def test_calibration_key_hashes_relative_symbol_override(tmp_path, cache_profile):
    from tests.test_resolve_symbol import _write_minimal_elf32

    selected = _write_minimal_elf32(tmp_path / 'analysis_override.elf', [('hook', 0x10000101, 0x12)])
    variables = ['Bootloader Elf:analysis_override.elf']
    before = _compute_calibration_cache_key(cache_profile, tmp_path, robot_vars=variables)
    _write_minimal_elf32(selected, [('hook', 0x10000201, 0x12)])
    assert _compute_calibration_cache_key(cache_profile, tmp_path, robot_vars=variables) != before


def test_calibration_key_tracks_prepared_symbols_without_transport_paths(tmp_path, cache_profile):
    from renode_runner import externalize_large_runtime_payloads
    from tests.test_resolve_symbol import _write_minimal_elf32

    selected = _write_minimal_elf32(tmp_path / 'analysis.elf', [('hook', 0x10000101, 0x12)])
    variables = ['BOOTLOADER_ELF:' + str(selected)]
    first = externalize_large_runtime_payloads(variables, tmp_path / 'first')
    second = externalize_large_runtime_payloads(variables, tmp_path / 'second')
    key = _compute_calibration_cache_key(cache_profile, tmp_path, robot_vars=first)
    assert _compute_calibration_cache_key(cache_profile, tmp_path, robot_vars=second) == key
    _write_minimal_elf32(selected, [('hook', 0x10000201, 0x12)])
    changed = externalize_large_runtime_payloads(variables, tmp_path / 'changed')
    # Isolate the prepared input from the declared ELF input, which also hashes.
    first = [v for v in first if v.startswith('ELF_SYMBOLS_FILE:')]
    changed = [v for v in changed if v.startswith('ELF_SYMBOLS_FILE:')]
    assert _compute_calibration_cache_key(cache_profile, tmp_path, robot_vars=changed) != _compute_calibration_cache_key(cache_profile, tmp_path, robot_vars=first)


@pytest.mark.parametrize("externalized", [False, True])
def test_calibration_inputs_are_shared_with_write_site_and_corpus(tmp_path, monkeypatch, externalized):
    import copy
    import json
    import renode_runner
    from profile_loader import load_profile_raw

    raw = load_profile_raw(ROOT / "tests/fixtures/chain_corpus/profile_host.yaml")
    source = tmp_path / "profile.yaml"
    delivered = []

    def run_emulator(command, **kwargs):
        variables = dict(command[index + 1].split(":", 1)
                         for index, value in enumerate(command) if value == "--variable")
        # Result contents are immaterial here: the launch path returns the JSON
        # object verbatim, before calibration-result interpretation.
        Path(variables["RESULT_FILE"]).write_text("{}")
        delivered.append(variables)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(renode_runner, "run_renode_subprocess", run_emulator)
    keys = []
    for mode in ("plain", "write_site", "corpus"):
        document = copy.deepcopy(raw)
        search = document["fault_sweep"]["phase2_fault"]["state_search"]
        if mode == "write_site":
            search["order"] = "write_site"
        elif mode == "corpus":
            search["corpus"] = {"path": str(tmp_path / "corpus.yaml")}
        source.write_text(yaml.safe_dump(document))
        profile = load_profile(source, repo_root=ROOT)
        variables = profile.robot_vars(ROOT, materialize=False)
        if externalized:
            variables = renode_runner.externalize_large_runtime_payloads(variables, tmp_path / mode)
        keys.append(_compute_calibration_cache_key(profile, ROOT, robot_vars=variables))
        renode_runner.run_single_point(
            repo_root=ROOT, renode_test="renode-test", robot_suite=DEFAULT_ROBOT_SUITE,
            profile=profile, fault_at=0, robot_vars=variables, work_dir=tmp_path / "run",
            renode_remote_server_dir="", calibration=True,
        )
    assert keys[0] == keys[1] == keys[2]
    # Transport files for ordinary symbols can differ across launches; their
    # content, rather than their path, is part of calibration identity.
    for variables in delivered:
        assert not {"RECOVERY_SYMBOLS_B64", "RECOVERY_SYMBOLS_FILE"} & variables.keys()
        variables.pop("HOST_LAUNCH_EPOCH_S")
        envelope = json.loads(Path(variables.pop("ELF_SYMBOLS_FILE")).read_text())
        variables["ELF_SYMBOLS"] = envelope["payload_b64"]
    assert delivered[0] == delivered[1] == delivered[2]


def _update_profile(cache_profile, tmp_path, *, clean_cycles=2, phase=0, **fields):
    profile_path = Path(cache_profile.profile_path)
    raw = yaml.safe_load(profile_path.read_text())
    sweep = raw["fault_sweep"]
    del sweep["phase2_fault"], sweep["boot_cycle_hook"]
    raw["update_sequence"] = [
        dict(name=name, images={"staging": raw["images"]["exec"]},
             fault_injection=fault, boot_cycles=2)
        for name, fault in (("prepare", False), ("upgrade", True))
    ]
    raw["update_sequence"][0]["success_criteria"] = {
        "vtor_in_slot": "exec", "image_hash": True, "expected_image": "staging",
    }
    raw["update_sequence"][0]["boot_cycles"] = clean_cycles
    raw["update_sequence"][phase].update(fields)
    profile_path.write_text(yaml.safe_dump(raw))
    return load_profile(profile_path, repo_root=tmp_path)


@pytest.mark.parametrize("phase,field", [
    (0, "setup_script"), (0, "boot_cycle_hook"),
    (1, "setup_script"), (1, "boot_cycle_hook"),
])
def test_calibration_key_follows_phase_scripts(tmp_path, cache_profile, phase, field):
    source = tmp_path / "phase.resc"
    child = tmp_path / "child.resc"
    source.write_text(f"include @{child}\n")
    child.write_text("# child\n")
    profile = _update_profile(cache_profile, tmp_path, phase=phase, **{field: str(source)})
    included = phase == 0 or field == "setup_script"
    _check_file_digest(profile, tmp_path, child, included=included)
    manifest = Path(profile.generate_update_sequence_file(tmp_path))
    try:
        variables = [f"UPDATE_SEQUENCE_FILE:{manifest}"]
        for target in (source, child):
            _check_file_digest(
                profile, tmp_path, target, robot_vars=variables, included=included,
            )
        # A Robot override can introduce a sequence absent from the profile.
        _check_file_digest(
            cache_profile, tmp_path, child, robot_vars=variables, included=included,
        )
    finally:
        manifest.unlink()


def test_calibration_key_covers_clean_phase_probe_and_imports(tmp_path, cache_profile):
    profile = _update_profile(cache_profile, tmp_path, clean_cycles=1)
    probe = Path(profile.resolve_path(tmp_path, profile.state_probe.script))
    probe.write_text("import probe_helpers\n" + probe.read_text())
    helper = probe.with_name("probe_helpers.py")
    helper.write_text("VALUE = 1\n")
    for target in (probe, helper):
        _check_file_digest(profile, tmp_path, target)


@pytest.mark.parametrize("cycles", [1, 2])
def test_calibration_key_covers_clean_followup_analysis(tmp_path, cache_profile, cycles):
    profile = _update_profile(cache_profile, tmp_path, clean_cycles=cycles)
    target = tmp_path / "scripts/boot_cycle_analysis.py"
    target.parent.mkdir()
    shutil.copyfile(ROOT / "scripts/boot_cycle_analysis.py", target)
    _check_file_digest(
        profile, tmp_path, target, robot_vars=[f"ROOT:{tmp_path}"], included=cycles > 1,
    )


@pytest.mark.parametrize("suffix", [".py", ".resc"])
def test_calibration_key_follows_python_file_loads(tmp_path, cache_profile, suffix):
    target = tmp_path / "seed.bin"
    target.write_bytes(b"seed")
    script = tmp_path / ("setup" + suffix)
    if suffix == ".py":
        script.write_text(f"data = open({str(target)!r}, 'rb').read()\n")
    else:
        script.write_text('python """\nbus.LoadBinary(repo_root + "/seed.bin", 0x20000000)\n"""\n')
    cache_profile.setup_script = str(script)
    _check_file_digest(cache_profile, tmp_path, target, robot_vars=[f"ROOT:{tmp_path}"])


@pytest.mark.parametrize("name,included", [
    ("PHASE2_STATE_SEARCH", False), ("RECOVERY_COVERAGE", False),
    ("STATE_PROBE_CONFIG", False), ("TORN_WORD_POINT_MODES", False),
    ("SETUP_ARGS", True), ("STIMULUS_FRAMES", True),
])
def test_calibration_key_covers_only_boot_payload_files(tmp_path, cache_profile, name, included):
    import base64
    from profile_loader import _parse_stimulus_frames
    from renode_runner import LARGE_RUNTIME_PAYLOAD_THRESHOLD, externalize_large_runtime_payloads
    from sweep import _planned_torn_word_point_modes, _torn_word_point_modes_robot_var

    if name == "TORN_WORD_POINT_MODES":
        modes = _planned_torn_word_point_modes([1], ["power_loss"], ["uncorrectable"])
        inline = _torn_word_point_modes_robot_var(modes)
    else:
        profile = cache_profile
        if name == "STATE_PROBE_CONFIG":
            profile.state_probe.config = {"slot": "exec"}
        elif name == "SETUP_ARGS":
            profile.setup_args = {"slot": "exec"}
        elif name == "STIMULUS_FRAMES":
            profile.stimulus_frames = _parse_stimulus_frames(
                {"peripheral": "uart", "frames": [[1]]}, "stimulus_frames",
            )
        else:
            profile = load_profile(ROOT / "examples/recovery_coverage_parity/profile.yaml")
        inline = next(v for v in profile.robot_vars(ROOT, materialize=False)
                      if v.startswith(name + "_B64:"))
    prefix, encoded = inline.split(":", 1)
    data = base64.b64decode(encoded) + b" " * LARGE_RUNTIME_PAYLOAD_THRESHOLD
    variables = externalize_large_runtime_payloads(
        [prefix + ":" + base64.b64encode(data).decode()], tmp_path,
    )
    target = Path(dict(v.split(":", 1) for v in variables)[name + "_FILE"])
    _check_file_digest(cache_profile, tmp_path, target, robot_vars=variables, included=included)
    if not included:
        assert _compute_calibration_cache_key(
            cache_profile, tmp_path, robot_vars=variables,
        ) == _compute_calibration_cache_key(cache_profile, tmp_path, robot_vars=[inline])


def test_calibration_key_ignores_success_criteria_overrides_file(tmp_path, cache_profile):
    import base64

    example = ROOT / "profiles/esp_idf_ota_upgrade_copy_guard.yaml"
    cache_profile.success_criteria_overrides = yaml.safe_load(example.read_text())[
        "success_criteria_overrides"
    ]
    encoded = next(v.split(":", 1)[1] for v in cache_profile.robot_vars(tmp_path, materialize=False)
                   if v.startswith("SUCCESS_CRITERIA_OVERRIDES:"))
    target = tmp_path / "overrides.json"
    target.write_bytes(base64.b64decode(encoded + "=" * (-len(encoded) % 4)))
    _check_file_digest(
        cache_profile, tmp_path, target, included=False,
        robot_vars=[f"SUCCESS_CRITERIA_OVERRIDES_FILE:{target}"],
    )


def test_calibration_key_ignores_resume_checkpoint(tmp_path):
    import json
    from recovery_search import RecoveryStateExplorer
    from recovery_state import PersistentState, merge_operation_traces
    from trace_utils import load_clean_write_trace

    profile = load_profile(ROOT / "examples/phase2_mram_parity/profile_state_search.yaml")
    trace = tmp_path / "writes.csv"
    trace.write_text("write_index,flash_offset,value,width,pc\n1,256,6075997274826165297,8,0x10000044\n")
    search = RecoveryStateExplorer(
        PersistentState.from_bytes(b"\xff" * 4096),
        merge_operation_traces(load_clean_write_trace(str(trace)), []),
        first_cuts=(0,), max_cuts=2, max_new_states=1, max_wall_time_s=120,
        clock=lambda: 0, boot_state=None,
    )
    checkpoint = search.checkpoint({}, elapsed_s=0)
    assert checkpoint is not None
    target = tmp_path / "resume.json"
    target.write_text(json.dumps(checkpoint))
    variables = [f"STATE_SEARCH_RESUME:{target}"]
    _check_file_digest(profile, ROOT, target, robot_vars=variables, included=False)
    other = tmp_path / "next.json"
    other.write_text(json.dumps(search.checkpoint({}, elapsed_s=1)))
    assert _compute_calibration_cache_key(
        profile, ROOT, robot_vars=variables,
    ) == _compute_calibration_cache_key(profile, ROOT, robot_vars=[f"STATE_SEARCH_RESUME:{other}"])


def test_calibration_key_ignores_corpus_file(tmp_path):
    from audit_bootloader import _chain_corpus_context
    from chain_corpus import seed_only_corpus, write_corpus_atomic

    profile = load_profile(ROOT / "examples/phase2_mram_parity/profile_state_search.yaml")
    path = tmp_path / "corpus.yaml"

    def key_and_payload():
        variables = []
        _chain_corpus_context(SimpleNamespace(corpus=path), profile, ROOT, variables)
        target = Path(dict(v.split(":", 1) for v in variables)["CHAIN_CORPUS_FILE"])
        try:
            return _compute_calibration_cache_key(profile, ROOT, robot_vars=variables), target.read_bytes()
        finally:
            target.unlink()

    before, empty = key_and_payload()
    write_corpus_atomic(path, seed_only_corpus(["w[1]"]))
    after, populated = key_and_payload()
    assert empty != populated
    assert before == after


@pytest.mark.parametrize("relative", [
    "scripts/load_peripherals.py",
    "scripts/run_runtime_fault_sweep.resc", "platforms/reset/generic.repl",
])
def test_calibration_key_covers_suite_runtime_files(tmp_path, cache_profile, relative):
    runtime = tmp_path / "runtime"
    target = runtime / relative
    for path in (relative, "scripts/run_runtime_fault_sweep.resc", "scripts/load_peripherals.py"):
        (runtime / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, runtime / path)
    suite = runtime / "tests/ota_fault_point.robot"
    suite.parent.mkdir()
    shutil.copyfile(ROOT / "tests/ota_fault_point.robot", suite)
    _check_file_digest(cache_profile, tmp_path, target, robot_suite=str(suite))


def test_calibration_key_ignores_partial_staging_input(tmp_path, cache_profile):
    image = tmp_path / "partial.bin"
    image.write_bytes(b"image")
    cache_profile.fault_sweep.partial_staging = {"staging_image": str(image)}
    _check_file_digest(cache_profile, tmp_path, image, included=False)


def test_calibration_key_covers_installed_platform_and_local_override(tmp_path, cache_profile):
    import hashlib
    from audit_bootloader import _load_calibration_cache
    from calibration_cache import save_calibration
    from renode_runner import CalibrationResult

    main = tmp_path / "boards" / "main.repl"
    main.parent.mkdir()
    shutil.copyfile(ROOT / "platforms/nrf52840_nvmc_psel.repl", main)
    cache_profile.platform = str(main)
    variables = cache_profile.robot_vars(tmp_path, materialize=False)
    cache = tmp_path / "cache.json"
    args = SimpleNamespace(
        robot_suite="", renode_remote_server_dir="", reuse_calibration=str(cache),
        reuse_calibration_sha256="", trust_unsigned_calibration_cache=True,
    )

    def load():
        return _load_calibration_cache(args, cache_profile, tmp_path, "", variables, tmp_path)

    key, cold = load()
    assert key and cold is None
    calibration = CalibrationResult(0, 0, None, None, None, None)
    save_calibration(str(cache), calibration, key)
    warm_key, warm = load()
    assert warm_key == key and warm is not None
    args.reuse_calibration_sha256 = hashlib.sha256(cache.read_bytes()).hexdigest()
    assert load() == (key, warm)

    # A local copy takes precedence over the runner's file, even with a pin.
    shadow = main.parent / "platforms/cpus/nrf52840.repl"
    shadow.parent.mkdir(parents=True)
    shadow.write_text("// local CPU\n")
    with pytest.raises(ValueError, match="pinned calibration cache key"):
        load()
    args.reuse_calibration_sha256 = ""
    overridden, cached = load()
    assert overridden and overridden != key and cached is None


@pytest.mark.parametrize("command", [
    "include", "i", "machine LoadPlatformDescription", "sysbus LoadELF",
    "sysbus LoadBinary", "sysbus LoadHEX", "sysbus LoadSRecord",
    "sysbus LoadSymbolsFrom", "sysbus ApplySVD",
])
def test_calibration_key_follows_monitor_search_path(tmp_path, cache_profile, command):
    setup = tmp_path / "board" / "setup.resc"
    setup.parent.mkdir()
    suffix = " 0x20000000" if command.endswith("Binary") else ""
    setup.write_text(f"{command} @input{suffix}\n")
    cache_profile.setup_script = str(setup)
    installed = _compute_calibration_cache_key(cache_profile, tmp_path)
    beside = setup.parent / "input"
    beside.write_text("# beside\n")
    assert _compute_calibration_cache_key(cache_profile, tmp_path) == installed
    working = tmp_path / "input"
    working.write_text("# working directory\n")
    selected = _compute_calibration_cache_key(cache_profile, tmp_path)
    assert selected != installed
    beside.write_text("# unrelated\n")
    assert _compute_calibration_cache_key(cache_profile, tmp_path) == selected
    _check_file_digest(cache_profile, tmp_path, working)


def test_calibration_key_follows_using_before_working_directory(tmp_path, cache_profile):
    main = tmp_path / "board" / "main.repl"
    main.parent.mkdir()
    main.write_text('using "device.repl"\n')
    cache_profile.platform = str(main)
    working = tmp_path / "device.repl"
    working.write_text("// fallback\n")
    _check_file_digest(cache_profile, tmp_path, working)
    beside = main.parent / working.name
    beside.write_text("// selected\n")
    _check_file_digest(cache_profile, tmp_path, beside)
    selected = _compute_calibration_cache_key(cache_profile, tmp_path)
    working.write_text("// shadowed\n")
    assert _compute_calibration_cache_key(cache_profile, tmp_path) == selected


def test_calibration_key_follows_platform_init_search_path(tmp_path, cache_profile):
    main = Path(cache_profile.resolve_path(tmp_path, cache_profile.platform))
    main.write_text("sysbus:\n    init:\n        LoadBinary @seed.bin 0x20000000\n")
    beside = main.parent / "seed.bin"
    beside.write_bytes(b"beside")
    _check_file_digest(cache_profile, tmp_path, beside)
    working = tmp_path / "seed.bin"
    working.write_bytes(b"working")
    _check_file_digest(cache_profile, tmp_path, working)
    selected = _compute_calibration_cache_key(cache_profile, tmp_path)
    beside.write_bytes(b"shadowed")
    assert _compute_calibration_cache_key(cache_profile, tmp_path) == selected


@pytest.mark.parametrize("binding", [
    "include $profile_repo_root/child.resc",
    "$file = @child.resc\ninclude $file",
    "$file?=@child.resc\ni $file",
    "$file = @child.resc\npython \"monitor.Parse('include $file')\"",
    "include $ORIGIN/child.resc",
])
def test_calibration_key_follows_monitor_variables(tmp_path, cache_profile, binding):
    setup = tmp_path / "setup.resc"
    setup.write_text(f"sysbus LoadELF $elf\nsysbus LoadELF $bootloader_elf\n{binding}\n")
    child = tmp_path / "child.resc"
    child.write_text("# setup\n")
    cache_profile.setup_script = str(setup)
    _check_file_digest(
        cache_profile, tmp_path, child, robot_suite=DEFAULT_ROBOT_SUITE,
        robot_vars=cache_profile.robot_vars(tmp_path, materialize=False),
    )


def test_calibration_key_follows_robot_monitor_assignment(tmp_path, cache_profile):
    suite = tmp_path / "load.robot"
    suite.write_text(
        '*** Test Cases ***\nLoad\n    Execute Command    $elf="${CURDIR}/firmware.elf"\n'
        '    Execute Command    sysbus LoadELF $elf\n'
    )
    elf = tmp_path / "firmware.elf"
    shutil.copyfile(cache_profile.resolve_path(tmp_path, cache_profile.bootloader_elf), elf)
    _check_file_digest(cache_profile, tmp_path, elf, robot_suite=str(suite))


@pytest.mark.parametrize("suffix,source,construct", [
    (".resc", "include $other", "$other"),
    (".resc", "i @$unknown/board.resc", "$unknown"),
    (".resc", "sysbus LoadELF $other", "$other"),
    (".resc", "include `get_path`", "get_path"),
    (".resc", "python $runtime_code", "$runtime_code"),
    (".resc", r'python "\xZZ"', "Python command"),
    (".resc", "sysbus ApplySVD @https://example.invalid/registers.svd.gz", "registers.svd.gz"),
    (".py", "open(get_path(), 'rb')", "get_path()"),
    (".py", "monitor.Parse('include @' + path)", "include @"),
    (".py", "__import__(module_name)", "module_name"),
    (".py", "print 'IronPython'", "print 'IronPython'"),
    (".py", "# coding: unknown_encoding", "unknown_encoding"),
])
def test_unresolved_include_disables_calibration_cache(
    tmp_path, cache_profile, capsys, suffix, source, construct,
):
    from audit_bootloader import _load_calibration_cache

    setup = tmp_path / ("setup" + suffix)
    setup.write_text(source + "\n")
    cache_profile.setup_script = str(setup)
    args = SimpleNamespace(
        robot_suite="", renode_remote_server_dir="", reuse_calibration=str(tmp_path / "cache.json"),
        reuse_calibration_sha256="", trust_unsigned_calibration_cache=False,
    )
    key, calibration = _load_calibration_cache(args, cache_profile, tmp_path, "", [], tmp_path)
    assert not key and calibration is None
    message = capsys.readouterr().err
    assert str(setup) in message and construct in message


def test_unresolved_include_refuses_pinned_calibration(tmp_path, cache_profile):
    import hashlib
    import subprocess
    from calibration_cache import save_calibration
    from renode_runner import CalibrationResult

    setup = tmp_path / "setup.resc"
    setup.write_text("include $user_script\n")
    cache = tmp_path / "calibration.json"
    save_calibration(str(cache), CalibrationResult(0, 0, None, None, None, None), "other")
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/audit_bootloader.py"),
         "--profile", str(cache_profile.profile_path), "--repo-root", str(tmp_path),
         "--output", str(tmp_path / "report.json"), "--renode-test", "false",
         "--robot-var", f"SETUP_SCRIPT:{setup}", "--reuse-calibration", str(cache),
         "--reuse-calibration-sha256", hashlib.sha256(cache.read_bytes()).hexdigest()],
        text=True, capture_output=True,
    )
    assert result.returncode != 0
    assert "--reuse-calibration-sha256" in result.stderr
    assert "$user_script" in result.stderr


def test_strict_runtime_containment_rejects_asset_symlink(tmp_path) -> None:
    root = tmp_path / "workspace"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "platform.repl").write_text('using "platforms/cortex_m4_flash_fast.repl"\n', encoding="utf-8")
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
            flash_backend: faultFlash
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
    (root / "platform.repl").write_text('using "platforms/cortex_m4_flash_fast.repl"\n', encoding="utf-8")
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
            flash_backend: faultFlash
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
