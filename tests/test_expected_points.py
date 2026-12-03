from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_bootloader import (  # noqa: E402
    _expected_points_outside_requested_range,
    _multi_component_verdict,
)
from audit_report import compute_verdict, summarize_runtime_sweep  # noqa: E402
from profile_loader import ExpectConfig, ProfileError, _parse_expect, load_profile  # noqa: E402


EXPECTED = {
    "e[0]": {
        "status": "cut_and_judged",
        "effective_outcome": "success",
        "matched_allowed_image": "exec",
        "memory_checks_ok": True,
    }
}


def _profile():
    profile = load_profile(ROOT / "profiles/naive_bare_copy.yaml")
    profile.expect = ExpectConfig(points=EXPECTED)
    return profile


def _result(
    *,
    index: int = 0,
    fault_type: str = "e",
    operation: str = "erase",
    image: str = "exec",
    outcome: str = "success",
    status: str = "cut_and_judged",
    **extra,
):
    return {
        "fault_at": index,
        "fault_requested": index,
        "fault_type": fault_type,
        "operation_kind": operation,
        "fault_injected": True,
        "boot_outcome": outcome,
        "boot_slot": image,
        "status": status,
        "effective_outcome": outcome,
        "signals": {
            "matched_allowed_image": image,
            "memory_checks_ok": True,
        },
        **extra,
    }


def _summary(profile, results, **kwargs):
    return summarize_runtime_sweep(
        results,
        profile=profile,
        expected_fault_points=len(results),
        expected_control_points=0,
        planned_fault_types=[row["fault_type"] for row in results],
        **kwargs,
    )


def test_expect_points_parser_normalizes_and_rejects_bad_fields() -> None:
    parsed = _parse_expect({"points": EXPECTED})
    assert parsed.points == EXPECTED

    for value, message in (
        ({"program[0]": {"status": "cut_and_judged"}}, "invalid exact cut"),
        ({"e[0]": {"unknown": True}}, "unknown field"),
        ({"e[0]": {"memory_checks_ok": "true"}}, "expected boolean"),
    ):
        try:
            _parse_expect({"points": value})
        except ProfileError as exc:
            assert message in str(exc)
        else:
            raise AssertionError("invalid expect.points value was accepted")


def test_exact_cut_field_mismatch_names_cut_and_field() -> None:
    profile = _profile()
    summary = _summary(profile, [_result(image="staging")])

    assert summary["expected_points"]["records"][0]["status"] == "mismatch"
    verdict = compute_verdict(summary, profile.expect)
    assert "e[0]" in verdict
    assert "matched_allowed_image" in verdict
    assert "staging" in verdict


def test_exact_cut_infrastructure_failure_names_status() -> None:
    profile = _profile()
    summary = _summary(
        profile,
        [
            _result(
                outcome="infra_error",
                status="infrastructure_failure",
                infrastructure_error=True,
                error_kind="invariant_evaluation_error",
            )
        ],
    )

    verdict = compute_verdict(summary, profile.expect)
    assert "e[0]" in verdict
    assert "status" in verdict
    assert "infrastructure_failure" in verdict


def test_missing_expected_cut_names_cut_and_result_field() -> None:
    profile = _profile()
    summary = _summary(
        profile,
        [_result(index=1, fault_type="w", operation="program")],
    )

    verdict = compute_verdict(summary, profile.expect)
    assert "e[0]" in verdict
    assert "field result is missing" in verdict


def test_expected_cut_outside_cli_range_is_reported_and_optionally_required() -> None:
    profile = _profile()
    other = _result(index=1, fault_type="w", operation="program")
    excluded = _expected_points_outside_requested_range(
        profile, 1, None, planned_point_ids={"e[0]"}
    )
    assert excluded == ["e[0]"]

    summary = _summary(
        profile,
        [other],
        not_requested_expected_points=excluded,
    )
    assert summary["expected_points"]["records"][0]["status"] == "not_requested"
    assert "expected_points_error" not in summary
    assert compute_verdict(summary, profile.expect).startswith("PASS")

    strict = _summary(
        profile,
        [other],
        not_requested_expected_points=excluded,
        require_expected_points=True,
    )
    strict_verdict = compute_verdict(strict, profile.expect)
    assert "e[0]" in strict_verdict
    assert "not_requested" in strict_verdict


def test_unplanned_cut_is_missing_even_when_numeric_index_is_outside_range() -> None:
    profile = _profile()
    excluded = _expected_points_outside_requested_range(
        profile, 1, None, planned_point_ids={"w[0]"}
    )
    assert excluded == []

    summary = _summary(
        profile,
        [_result(index=1, fault_type="w", operation="program")],
        not_requested_expected_points=excluded,
    )
    verdict = compute_verdict(summary, profile.expect)
    assert "e[0] field result is missing" in verdict


def test_allowed_image_expectation_does_not_accept_disallowed_configured_image() -> None:
    profile = _profile()
    row = _result()
    row["signals"].pop("matched_allowed_image")
    row["signals"]["matched_image"] = "exec"
    summary = _summary(profile, [row])

    verdict = compute_verdict(summary, profile.expect)
    assert "matched_allowed_image" in verdict
    assert "got None" in verdict


def test_matching_exact_cut_and_profile_without_points_keep_verdicts() -> None:
    profile = _profile()
    summary = _summary(profile, [_result()])
    assert summary["expected_points"]["matched"] == 1
    assert compute_verdict(summary, profile.expect).startswith("PASS")

    profile.expect = ExpectConfig()
    unchanged = _summary(profile, [_result()])
    assert "expected_points" not in unchanged
    assert compute_verdict(unchanged, profile.expect).startswith("PASS")


def test_multi_component_verdict_preserves_exact_cut_failure() -> None:
    component = SimpleNamespace(
        name="app",
        to_profile_config=lambda _profile: SimpleNamespace(
            expect=SimpleNamespace(control_outcome="success")
        ),
    )
    profile = SimpleNamespace(
        expect=SimpleNamespace(should_find_issues=False),
        multi_component=SimpleNamespace(components=[component]),
    )
    result = {
        "per_component": {
            "app": {
                "fault_points_tested": 1,
                "summary": {
                    "campaign_complete": True,
                    "expected_points_error": (
                        "e[0] field matched_allowed_image expected 'exec', "
                        "got 'staging'"
                    ),
                },
            }
        },
        "combined_summary": {},
    }

    verdict = _multi_component_verdict(result, profile)
    assert verdict.startswith("FAIL")
    assert "app" in verdict
    assert "e[0]" in verdict
    assert "matched_allowed_image" in verdict
