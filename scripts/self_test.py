#!/usr/bin/env python3
"""Self-test: validate the audit tool against known bootloader profiles.

Runs audit_bootloader.py against every profile in profiles/ and checks
that the verdict matches the profile's expect section.

Usage::

    python3 scripts/self_test.py
    python3 scripts/self_test.py --quick
    python3 scripts/self_test.py --profile profiles/naive_bare_copy.yaml
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
import datetime as dt
from typing import Any, Dict, List, Optional, Tuple

from report_formats import add_report_options, child_report_args, collect_child_reports, validate_report_paths
from profile_loader import load_profile_raw
from audit_report import control_exhibits_finding
from fault_types import TRACE_COVERAGE_FAULT_TYPES, _fault_type_label
from verdicts import expectation_requires_findings, is_exploratory_expectation

DEFAULT_SELF_TEST_RUNTIME_MANIFEST = "scripts/self_test_runtime_manifest.json"
DEFAULT_SELF_TEST_PROFILE_COST_S = 60.0
# A clean control that reaches Robot's short default timeout can be a transient
# Renode startup/host-load failure. Give one retry a bounded, larger Robot
# budget, while keeping the original attempt fail-closed for every other error.
SELF_TEST_CONTROL_TIMEOUT_RETRIES = 1
SELF_TEST_CONTROL_TIMEOUT_RETRY_MINUTES = 5

def _normalized_fault_types(profile_raw: Dict[str, Any]) -> set[str]:
    raw_fault_types = (profile_raw.get("fault_sweep") or {}).get("fault_types", [])
    if not isinstance(raw_fault_types, list):
        return set()
    return {
        _fault_type_label(value).strip().lower()
        for value in raw_fault_types
        if isinstance(value, str) and value.strip()
    }


def _normalize_expect_fault_type(name: str) -> str:
    value = str(name or "").strip().lower()
    aliases = {
        "phase2_fault": "phase2",
        "phase2": "phase2",
        "power_loss": "power_loss",
    }
    return aliases.get(value, value)


def _report_integrity_failure_reason(report: Dict[str, Any]) -> Optional[str]:
    """Return a fail-closed reason when an audit report is not complete.

    ``check_verdict`` must not treat matching counters in a partial report as
    a valid self-test result.  Current audit reports expose this through the
    runtime campaign-integrity block and the security aggregate; the explicit
    checks for the top-level verdict and ``campaign_complete`` also protect
    imported/older report variants that lack one of those blocks.
    """
    verdict = str(report.get("verdict") or "").strip()
    verdict_lower = verdict.lower()
    if verdict_lower.startswith("inconclusive") or any(
        marker in verdict_lower
        for marker in (
            "campaign incomplete",
            "infrastructure failure",
            "infrastructure error",
        )
    ):
        return "Audit report is incomplete or infrastructure-invalid: {}".format(
            verdict or "missing verdict"
        )

    aggregate = report.get("security_aggregate")
    if isinstance(aggregate, dict):
        status = str(aggregate.get("status") or "").strip().upper()
        if status == "INCONCLUSIVE":
            reasons = aggregate.get("inconclusive_reasons")
            normalized_reasons = (
                [str(reason).strip() for reason in reasons if str(reason).strip()]
                if isinstance(reasons, list)
                else []
            )
            ownership_only = bool(normalized_reasons) and all(
                " whole-device ownership was not assessed:" in reason
                for reason in normalized_reasons
            )
            # The self-test harness verifies expected campaign behavior, not
            # whole-device ownership coverage. Preserve that limitation in
            # the result text below, while the public aggregate remains
            # INCONCLUSIVE and mixed/other limitations still fail here.
            if not ownership_only:
                detail = "; ".join(normalized_reasons)
                suffix = ": {}".format(detail) if detail else ""
                return "Audit report security aggregate is inconclusive{}".format(
                    suffix
                )

    summary = report.get("summary")
    if not isinstance(summary, dict):
        return None

    runtime_sweeps = []
    runtime = summary.get("runtime_sweep")
    if isinstance(runtime, dict):
        runtime_sweeps.append(("runtime sweep", runtime))
    multi_fault = summary.get("multi_fault_runtime_sweep")
    if isinstance(multi_fault, dict):
        runtime_sweeps.append(("multi-fault sweep", multi_fault))

    integrity_count_fields = (
        "incomplete",
        "missing_results",
        "extra_results",
        "protocol_errors",
        "runner_errors",
        "malformed_results",
        "malformed_controls",
        "infrastructure_errors",
        "control_infrastructure_errors",
        "timeouts",
        "control_timeouts",
        "skipped_results",
        "control_skipped",
        "not_injected",
        "faulted_controls",
    )
    runtime_failure_counter_fields = (
        "infrastructure_error_points",
        "timeout_points",
        "missing_result_points",
        "extra_result_points",
        "protocol_error_points",
        "runner_error_points",
        "malformed_result_points",
        "malformed_control_points",
        "control_infrastructure_error_points",
        "control_timeout_points",
        "control_skipped_points",
        "faulted_control_points",
        "skipped_fault_points",
        "incomplete_fault_points",
        "terminal_error_unresolved_points",
    )
    for label, sweep in runtime_sweeps:
        if sweep.get("campaign_complete") is False:
            return "{} campaign is incomplete".format(label.capitalize())
        for field in runtime_failure_counter_fields:
            count = sweep.get(field, 0)
            if (
                not isinstance(count, int)
                or isinstance(count, bool)
                or count < 0
            ):
                return "{} has invalid {}".format(label.capitalize(), field)
            if count > 0:
                return "{} reports {}".format(label.capitalize(), field)
        integrity = sweep.get("campaign_integrity")
        if not isinstance(integrity, dict):
            continue
        if integrity.get("complete") is False:
            return "{} campaign integrity is incomplete".format(label.capitalize())
        for field in integrity_count_fields:
            count = integrity.get(field, 0)
            if (
                not isinstance(count, int)
                or isinstance(count, bool)
                or count < 0
            ):
                return "{} campaign integrity has invalid {}".format(label.capitalize(), field)
            if count > 0:
                return "{} campaign integrity reports {}".format(label.capitalize(), field)

    return None


def _ownership_not_assessed(report: Dict[str, Any]) -> bool:
    """Return whether the report explicitly disclaims ownership coverage."""
    aggregate = report.get("security_aggregate")
    if not isinstance(aggregate, dict):
        return False
    reasons = aggregate.get("inconclusive_reasons")
    return bool(
        isinstance(reasons, list)
        and reasons
        and all(
            " whole-device ownership was not assessed:" in str(reason)
            for reason in reasons
        )
    )


def load_runtime_manifest(
    repo_root: Path,
    manifest_path: Optional[str] = None,
) -> Tuple[float, Dict[str, float]]:
    """Load per-profile runtime estimates used for self-test sharding."""
    path = Path(manifest_path or DEFAULT_SELF_TEST_RUNTIME_MANIFEST)
    if not path.is_absolute():
        path = (repo_root / path).resolve()
    if not path.exists():
        return DEFAULT_SELF_TEST_PROFILE_COST_S, {}

    payload = json.loads(path.read_text(encoding="utf-8"))
    default_cost_s = float(payload.get("default_cost_s", DEFAULT_SELF_TEST_PROFILE_COST_S))
    if default_cost_s <= 0:
        raise ValueError("self-test runtime manifest default_cost_s must be > 0")

    raw_profiles = payload.get("profiles", {})
    if not isinstance(raw_profiles, dict):
        raise ValueError("self-test runtime manifest profiles must be an object")

    profile_costs: Dict[str, float] = {}
    for profile_name, raw_cost in raw_profiles.items():
        if isinstance(raw_cost, dict):
            raw_cost = raw_cost.get("estimated_runtime_s")
        cost_s = float(raw_cost)
        if cost_s <= 0:
            raise ValueError(
                "self-test runtime manifest cost for {} must be > 0".format(profile_name)
            )
        profile_costs[str(profile_name)] = cost_s
    return default_cost_s, profile_costs


def load_self_test_profile_names(
    repo_root: Path,
    manifest_path: Optional[str] = None,
) -> Optional[set[str]]:
    """Load the optional explicit self-test profile allowlist.

    Older manifests did not contain this field; in that case discovery keeps
    the legacy behavior of running every profile that is not marked
    ``skip_self_test``.  When present, the allowlist is authoritative for the
    default self-test corpus while per-profile runtime costs may remain a
    historical superset.
    """
    path = Path(manifest_path or DEFAULT_SELF_TEST_RUNTIME_MANIFEST)
    if not path.is_absolute():
        path = (repo_root / path).resolve()
    if not path.exists():
        return None

    payload = json.loads(path.read_text(encoding="utf-8"))
    raw_names = payload.get("self_test_profiles")
    if raw_names is None:
        return None
    if not isinstance(raw_names, list):
        raise ValueError("self-test runtime manifest self_test_profiles must be a list")

    names: set[str] = set()
    for idx, raw_name in enumerate(raw_names):
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ValueError(
                "self-test runtime manifest self_test_profiles[{}] must be a non-empty string".format(
                    idx
                )
            )
        name = raw_name.strip()
        if "/" in name or "\\" in name or not name.endswith(".yaml"):
            raise ValueError(
                "self-test runtime manifest self_test_profiles[{}] must be a profile filename".format(
                    idx
                )
            )
        if name in names:
            raise ValueError(
                "self-test runtime manifest self_test_profiles contains duplicate {}".format(
                    name
                )
            )
        names.add(name)
    return names


def load_ci_shard_profile_names(
    repo_root: Path,
    manifest_path: Optional[str] = None,
) -> Optional[List[List[str]]]:
    """Load an optional explicit partition for the default CI shard count."""
    path = Path(manifest_path or DEFAULT_SELF_TEST_RUNTIME_MANIFEST)
    if not path.is_absolute():
        path = (repo_root / path).resolve()
    if not path.exists():
        return None

    payload = json.loads(path.read_text(encoding="utf-8"))
    raw_shards = payload.get("ci_shards")
    if raw_shards is None:
        return None
    if not isinstance(raw_shards, list) or not raw_shards:
        raise ValueError("self-test runtime manifest ci_shards must be a non-empty list")

    shards: List[List[str]] = []
    seen: set[str] = set()
    for shard_idx, raw_shard in enumerate(raw_shards):
        if not isinstance(raw_shard, list) or not raw_shard:
            raise ValueError(
                "self-test runtime manifest ci_shards[{}] must be a non-empty list".format(
                    shard_idx
                )
            )
        shard: List[str] = []
        for profile_idx, raw_name in enumerate(raw_shard):
            if not isinstance(raw_name, str) or not raw_name.strip():
                raise ValueError(
                    "self-test runtime manifest ci_shards[{}][{}] must be a non-empty string".format(
                        shard_idx, profile_idx
                    )
                )
            name = raw_name.strip()
            if "/" in name or "\\" in name or not name.endswith(".yaml"):
                raise ValueError(
                    "self-test runtime manifest ci_shards[{}][{}] must be a profile filename".format(
                        shard_idx, profile_idx
                    )
                )
            if name in seen:
                raise ValueError(
                    "self-test runtime manifest ci_shards contains duplicate {}".format(name)
                )
            seen.add(name)
            shard.append(name)
        shards.append(shard)

    expected = load_self_test_profile_names(repo_root, str(path))
    if expected is not None and seen != expected:
        missing = sorted(expected - seen)
        extra = sorted(seen - expected)
        raise ValueError(
            "self-test runtime manifest ci_shards must partition self_test_profiles "
            "exactly (missing: {}; extra: {})".format(missing, extra)
        )
    return shards


def partition_profiles_by_name(
    profiles: List[Path],
    shard_profile_names: List[List[str]],
) -> List[List[Path]]:
    """Resolve an explicit shard partition against discovered profiles."""
    profiles_by_name = {profile.name: profile for profile in profiles}
    flattened_names = [name for shard in shard_profile_names for name in shard]
    if (
        len(profiles_by_name) != len(profiles)
        or len(flattened_names) != len(profiles)
        or set(flattened_names) != set(profiles_by_name)
    ):
        raise ValueError("CI shard partition must include every discovered profile exactly once")
    return [
        [profiles_by_name[name] for name in shard]
        for shard in shard_profile_names
    ]


def estimate_profile_cost(
    profile_path: Path,
    profile_costs: Dict[str, float],
    default_cost_s: float,
) -> float:
    """Return the estimated runtime cost for a self-test profile."""
    return float(profile_costs.get(profile_path.name, default_cost_s))


def partition_profiles_round_robin(
    profiles: List[Path],
    shard_total: int,
) -> List[List[Path]]:
    """Partition profiles using the legacy round-robin strategy."""
    if shard_total < 1:
        raise ValueError("shard_total must be >= 1")
    return [profiles[idx::shard_total] for idx in range(shard_total)]


def partition_profiles_by_estimated_cost(
    profiles: List[Path],
    shard_total: int,
    profile_costs: Dict[str, float],
    default_cost_s: float,
) -> List[List[Path]]:
    """Partition profiles into shards by estimated runtime cost.

    Uses a longest-processing-time-first greedy assignment so the heaviest
    profiles spread across shards instead of clustering by filename order.
    """
    if shard_total < 1:
        raise ValueError("shard_total must be >= 1")
    if shard_total == 1:
        return [list(profiles)]

    original_order = {profile.name: idx for idx, profile in enumerate(profiles)}
    sorted_profiles = sorted(
        profiles,
        key=lambda profile: (
            -estimate_profile_cost(profile, profile_costs, default_cost_s),
            original_order[profile.name],
            profile.name,
        ),
    )
    shard_profiles: List[List[Path]] = [[] for _ in range(shard_total)]
    shard_costs = [0.0] * shard_total
    for profile in sorted_profiles:
        target_idx = min(
            range(shard_total),
            key=lambda idx: (shard_costs[idx], len(shard_profiles[idx]), idx),
        )
        shard_profiles[target_idx].append(profile)
        shard_costs[target_idx] += estimate_profile_cost(
            profile, profile_costs, default_cost_s
        )

    for idx, items in enumerate(shard_profiles):
        shard_profiles[idx] = sorted(items, key=lambda profile: original_order[profile.name])
    return shard_profiles


def shard_costs_s(
    shards: List[List[Path]],
    profile_costs: Dict[str, float],
    default_cost_s: float,
) -> List[float]:
    """Compute the estimated cost of each shard."""
    return [
        sum(estimate_profile_cost(profile, profile_costs, default_cost_s) for profile in shard)
        for shard in shards
    ]


def discover_profiles(repo_root: Path) -> List[Path]:
    """Find default self-test profiles."""
    profiles_dir = repo_root / "profiles"
    if not profiles_dir.is_dir():
        return []
    allowlist = load_self_test_profile_names(repo_root)
    profiles = []
    for p in sorted(profiles_dir.glob("*.yaml")):
        try:
            raw = load_profile_raw(p)
        except Exception:
            if allowlist is None or p.name in allowlist:
                profiles.append(p)  # let main loop handle load errors
            continue
        if raw.get("skip_self_test", False) is not True:
            if allowlist is not None and p.name not in allowlist:
                continue
            profiles.append(p)
    return profiles


def write_summary(output_path: Optional[str], total: int, detailed_results: List[Dict[str, Any]]) -> None:
    """Persist a partial or final self-test summary, if requested."""
    if not output_path:
        return
    passed_count = sum(1 for item in detailed_results if item.get("passed"))
    failed_count = len(detailed_results) - passed_count
    payload = {
        "run_utc": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "total_profiles": total,
        "completed_profiles": len(detailed_results),
        "passed": passed_count,
        "failed": failed_count,
        "results": detailed_results,
    }
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


def build_detailed_result(
    profile: str,
    passed: bool,
    reason: str,
    exit_code: Optional[int],
    report: Optional[Dict[str, Any]] = None,
    elapsed_s: Optional[float] = None,
) -> Dict[str, Any]:
    """Build a normalized self-test result entry.

    `verdict` reflects the self-test outcome, while `audit_verdict` preserves the
    raw audit report verdict for debugging.
    """
    report = report or {}
    sweep = report.get("summary", {}).get("runtime_sweep", {})
    result = {
        "profile": profile,
        "passed": passed,
        "reason": reason,
        "exit_code": exit_code,
        "verdict": "PASS" if passed else "FAIL",
        "audit_verdict": report.get("verdict"),
        "bricks": sweep.get("bricks"),
        "brick_rate": sweep.get("brick_rate"),
        "point_counts": sweep.get("point_counts"),
    }
    if elapsed_s is not None:
        result["elapsed_s"] = round(max(0.0, elapsed_s), 3)
    # Self-test summaries wrap audit reports. Preserve explicit target source
    # provenance when present, without deriving it from the profile path.
    if report.get("target_source") is not None:
        result["target_source"] = report["target_source"]
    return result


def run_audit(
    repo_root: Path,
    profile_path: Path,
    output_path: Path,
    quick: bool,
    renode_test: str,
    extra_args: List[str],
) -> Tuple[int, Dict[str, Any], str]:
    """Run audit_bootloader.py and return (exit_code, report, stderr)."""
    cmd = [
        sys.executable,
        str(repo_root / "scripts" / "audit_bootloader.py"),
        "--profile", str(profile_path),
        "--output", str(output_path),
    ]
    if quick:
        cmd.append("--quick")
    if renode_test:
        cmd.extend(["--renode-test", renode_test])
    cmd.extend(extra_args)

    for attempt in range(SELF_TEST_CONTROL_TIMEOUT_RETRIES + 1):
        env = None
        if attempt:
            # Preserve a caller's larger budget, but never let the retry fall
            # back to the two-minute suite default that triggered it.
            env = os.environ.copy()
            raw_existing = str(
                env.get("OTA_RENODE_ROBOT_TIMEOUT_MINUTES", "") or ""
            ).strip()
            try:
                existing_minutes = float(raw_existing) if raw_existing else 0.0
            except ValueError:
                existing_minutes = 0.0
            env["OTA_RENODE_ROBOT_TIMEOUT_MINUTES"] = str(
                max(existing_minutes, float(SELF_TEST_CONTROL_TIMEOUT_RETRY_MINUTES))
            )

        proc = subprocess.run(
            cmd, cwd=str(repo_root),
            capture_output=True, text=True, check=False,
            **({"env": env} if env is not None else {}),
        )

        report: Dict[str, Any] = {}
        if output_path.exists():
            try:
                report = json.loads(output_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass

        # Only retry a missing-report infrastructure timeout from the clean
        # control. A report, a target assertion failure, or a fault-point
        # timeout is authoritative and must not be hidden by a rerun.
        stderr = proc.stderr or ""
        stderr_lower = stderr.lower()
        pre_record_error_report = bool(
            isinstance(report, dict)
            and isinstance(report.get("error"), dict)
            and not any(
                k in report
                for k in (
                    "runtime_sweep_results",
                    "combined_results",
                    "multi_fault_results",
                    "terminal_error_results",
                )
            )
        )
        control_timeout = (
            proc.returncode >= 2
            and (not report or pre_record_error_report)
            and "infrastructure failure" in stderr_lower
            and "timeout" in stderr_lower
            and ("clean control" in stderr_lower or "for control" in stderr_lower)
        )
        if attempt < SELF_TEST_CONTROL_TIMEOUT_RETRIES and control_timeout:
            try:
                output_path.unlink()
            except FileNotFoundError:
                pass
            print(
                "  infrastructure clean-control timeout; retrying once with "
                "a {} minute Robot budget".format(
                    SELF_TEST_CONTROL_TIMEOUT_RETRY_MINUTES
                ),
                file=sys.stderr,
            )
            continue

        return proc.returncode, report, stderr

    raise AssertionError("unreachable self-test audit retry loop")


def check_verdict(
    profile_path: Path,
    profile_raw: Dict[str, Any],
    report: Dict[str, Any],
    exit_code: int,
) -> Tuple[bool, str]:
    """Check whether the audit result matches the profile's expectations.

    Returns (passed, reason).
    """
    # audit_bootloader uses 1 for an assertion/verdict mismatch, which some
    # known-defect self-test profiles intentionally reinterpret below.  Any
    # other non-zero status is an infrastructure/process failure and must not
    # be accepted merely because a partial report happens to contain matching
    # counters.
    if exit_code < 0 or exit_code >= 2:
        return False, "Audit infrastructure failure (exit code {})".format(
            exit_code
        )

    integrity_reason = _report_integrity_failure_reason(report)
    if integrity_reason:
        return False, integrity_reason
    ownership_note = (
        " (whole-device ownership not assessed)"
        if _ownership_not_assessed(report)
        else ""
    )

    def accepted(reason: str) -> Tuple[bool, str]:
        return True, reason + ownership_note

    expect = profile_raw.get("expect", {})
    brick_rate_min = float(expect.get("brick_rate_min", 0.0))
    allow_semantic_only_issues = bool(expect.get("allow_semantic_only_issues", False))
    allow_control_only_issues = bool(expect.get("allow_control_only_issues", False))
    expected_control_outcome = str(expect.get("control_outcome", "success") or "success")
    required_issue_reasons = {
        str(reason).strip()
        for reason in expect.get("required_issue_reasons", [])
        if str(reason).strip()
    }
    ignored_issue_fault_types = {
        _normalize_expect_fault_type(fault_type)
        for fault_type in expect.get("ignored_issue_fault_types", [])
        if str(fault_type).strip()
    }

    verdict = report.get("verdict", "")
    summary = report.get("summary", {})
    sweep = summary.get("runtime_sweep", {})
    brick_rate = float(sweep.get("brick_rate", 0.0))
    bricks = int(sweep.get("bricks", 0))
    issue_points = int(sweep.get("issue_points", bricks))
    fault_type_issue_points = (
        sweep.get("fault_type_issue_points", {})
        if isinstance(sweep.get("fault_type_issue_points"), dict)
        else {}
    )
    issue_reasons = sweep.get("issue_reasons", {}) if isinstance(sweep.get("issue_reasons"), dict) else {}
    control = sweep.get("control", {}) if isinstance(sweep.get("control"), dict) else {}
    control_outcome = str(
        control.get("effective_outcome")
        or control.get("final_boot_outcome")
        or control.get("boot_outcome")
        or ""
    )
    coverage = sweep.get("calibration_coverage", {})
    if not isinstance(coverage, dict):
        coverage = {}
    coverage_status = str(coverage.get("status", "") or "")
    coverage_reason = str(coverage.get("reason", "") or "")
    configured_fault_types = _normalized_fault_types(profile_raw)
    fault_sweep_declared = isinstance(profile_raw.get("fault_sweep"), dict)
    campaign_integrity = sweep.get("campaign_integrity")
    intentional_control_only = bool(
        isinstance(campaign_integrity, dict)
        and campaign_integrity.get("intentional_control_only") is True
    )
    calibration_required = (
        bool(configured_fault_types & TRACE_COVERAGE_FAULT_TYPES)
        or (not fault_sweep_declared and bool(coverage))
    ) and not intentional_control_only
    coverage_blocks_clean = coverage_status in {
        "unavailable",
        "metadata_only",
        "outside_slots_only",
        "no_nvm_activity",
    } and calibration_required
    swap_progress_required = (
        "swap_progress" in configured_fault_types
        and not intentional_control_only
    )
    swap_progress = summary.get("swap_progress_inference")
    control_only_issue = (
        (allow_control_only_issues or intentional_control_only)
        and control_outcome == expected_control_outcome
        and control_exhibits_finding(control, expected_control_outcome)
    )

    # A fault finding cannot compensate for a missing or bad clean baseline.
    # Require the reported control to match before evaluating issue counters;
    # otherwise unrelated fault points can hide an invalid campaign baseline.
    if not control:
        return False, "Clean control result is missing"
    if control_outcome != expected_control_outcome:
        return False, "Control outcome '{}' != expected '{}'".format(
            control_outcome or "missing",
            expected_control_outcome,
        )
    if calibration_required and not coverage:
        return False, "Calibration coverage is missing"
    if swap_progress_required and (
        not isinstance(swap_progress, dict)
        or swap_progress.get("status") != "inferred"
    ):
        return False, "Swap-progress coverage is unavailable"
    if coverage_blocks_clean:
        return False, coverage_reason or "Calibration did not exercise slot data movement"

    ignored_issue_points = 0
    if ignored_issue_fault_types and fault_type_issue_points:
        ignored_issue_points = sum(
            int(count)
            for fault_type, count in fault_type_issue_points.items()
            if _normalize_expect_fault_type(fault_type) in ignored_issue_fault_types
        )
    effective_issue_points = max(0, issue_points - ignored_issue_points)

    if expectation_requires_findings(expect):
        if issue_points == 0:
            if control_only_issue:
                return accepted(
                    "Control exhibits expected {}, as intended".format(
                        control_outcome
                    )
                )
            return False, "Expected issues but found none"
        if brick_rate_min > 0 and brick_rate < brick_rate_min:
            return False, "Brick rate {:.1%} below minimum {:.1%}".format(
                brick_rate, brick_rate_min
            )
        if required_issue_reasons:
            missing = sorted(
                reason for reason in required_issue_reasons if int(issue_reasons.get(reason, 0)) <= 0
            )
            if missing:
                return False, "Missing expected issue reason(s): {}".format(", ".join(missing))
        if bricks > 0:
            return accepted(
                "Found {} bricks ({:.1%}), as expected".format(bricks, brick_rate)
            )
        if not allow_semantic_only_issues:
            return False, (
                "Expected boot-visible issues but only found semantic/invariant issue points; "
                "set expect.allow_semantic_only_issues=true if that is intentional"
            )
        return accepted(
            "Found {} semantic/invariant issue points, as expected".format(
                issue_points
            )
        )
    elif not is_exploratory_expectation(expect):
        if effective_issue_points > 0:
            return False, "Expected no issues but found {} point(s)".format(effective_issue_points)
        return accepted("No issues found, as expected")
    else:
        return accepted(
            "Exploratory campaign completed ({} issue point(s))".format(
                effective_issue_points
            )
        )


def _ordered_dispatch_indices(
    profiles: List[Path],
    profile_costs: Dict[str, float],
    default_cost_s: float,
) -> List[int]:
    """Return profile indices sorted longest-estimated-cost-first (LPT)."""
    return sorted(
        range(len(profiles)),
        key=lambda idx: (-estimate_profile_cost(profiles[idx], profile_costs, default_cost_s), idx),
    )


def _evaluate_one_profile(
    *,
    repo_root: Path,
    profile_path: Path,
    tmp_path: Path,
    args: argparse.Namespace,
) -> Tuple[Tuple[str, bool, str], Dict[str, Any], List[str]]:
    """Run and evaluate a single self-test profile; return (summary_tuple, detailed, log_lines)."""
    profile_started = time.monotonic()
    name = profile_path.stem
    output_path = tmp_path / "{}_result.json".format(name)
    log_lines: List[str] = ["\n--- {} ---".format(name)]

    try:
        profile_raw = load_profile_raw(profile_path)
    except Exception as exc:
        log_lines.append("  SKIP: failed to load profile: {}".format(exc))
        reason = "profile load error: {}".format(exc)
        return (
            (name, False, reason),
            build_detailed_result(
                profile=name,
                passed=False,
                reason=reason,
                exit_code=None,
                elapsed_s=time.monotonic() - profile_started,
            ),
            log_lines,
        )

    extra_args = child_report_args(args, output_path)
    if args.renode_remote_server_dir:
        extra_args.extend(["--renode-remote-server-dir", args.renode_remote_server_dir])
    if args.fault_step is not None:
        extra_args.extend(["--fault-step", str(args.fault_step)])
    if args.workers is not None:
        extra_args.extend(["--workers", str(args.workers)])

    try:
        exit_code, report, audit_stderr = run_audit(
            repo_root=repo_root,
            profile_path=profile_path,
            output_path=output_path,
            quick=args.quick,
            renode_test=args.renode_test,
            extra_args=extra_args,
        )
    except Exception as exc:
        log_lines.append("  FAIL: audit crashed: {}".format(exc))
        reason = "audit crash: {}".format(exc)
        return (
            (name, False, reason),
            build_detailed_result(
                profile=name,
                passed=False,
                reason=reason,
                exit_code=None,
                elapsed_s=time.monotonic() - profile_started,
            ),
            log_lines,
        )

    if not report:
        log_lines.append("  FAIL: no report produced (exit={})".format(exit_code))
        if audit_stderr:
            for line in audit_stderr.strip().splitlines()[-80:]:
                log_lines.append("    stderr: {}".format(line))
        reason = "no report (exit={})".format(exit_code)
        return (
            (name, False, reason),
            build_detailed_result(
                profile=name,
                passed=False,
                reason=reason,
                exit_code=exit_code,
                elapsed_s=time.monotonic() - profile_started,
            ),
            log_lines,
        )

    passed, reason = check_verdict(profile_path, profile_raw, report, exit_code)
    status = "PASS" if passed else "FAIL"
    elapsed_s = time.monotonic() - profile_started
    log_lines.append("  {}: {} ({:.1f}s)".format(status, reason, elapsed_s))
    return (
        (name, passed, reason),
        build_detailed_result(
            profile=name,
            passed=passed,
            reason=reason,
            exit_code=exit_code,
            report=report,
            elapsed_s=elapsed_s,
        ),
        log_lines,
    )


def _parse_workers_option(value: str) -> str:
    raw = str(value).strip().lower()
    if raw in ("auto", "profile"):
        return raw
    try:
        parsed = int(raw, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "--workers must be an integer between 1 and 64, or 'auto'/'profile'"
        ) from exc
    if parsed < 1 or parsed > 64:
        raise argparse.ArgumentTypeError(
            "--workers must be between 1 and 64, or 'auto'/'profile'"
        )
    return str(parsed)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Self-test for audit_bootloader.py",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--quick", action="store_true",
        help="Pass --quick to each audit run.",
    )
    parser.add_argument(
        "--profile", action="append", default=[],
        help="Test specific profile(s) instead of all.",
    )
    parser.add_argument(
        "--renode-test",
        default=os.environ.get("RENODE_TEST", "renode-test"),
        help="renode-test executable path or docker://IMAGE (default: $RENODE_TEST or renode-test).",
    )
    parser.add_argument(
        "--renode-remote-server-dir", default=os.environ.get("RENODE_REMOTE_SERVER_DIR"),
        help="Path to Renode remote server directory.",
    )
    parser.add_argument(
        "--fault-step", type=int, default=None,
        help="Pass --fault-step to audit runs.",
    )
    parser.add_argument(
        "--workers",
        type=_parse_workers_option,
        default=None,
        help="Pass --workers (1-64, 'auto', or 'profile') to each audit run.",
    )
    parser.add_argument(
        "--jobs", type=int, default=1,
        help="Maximum number of profiles to evaluate concurrently (default: 1).",
    )
    parser.add_argument(
        "--output", default=None,
        help="Optional JSON summary output path.",
    )
    parser.add_argument(
        "--shard", default=None,
        help="Run shard N of M total (e.g. '1/4' runs the first quarter).",
    )
    parser.add_argument(
        "--runtime-manifest",
        default=DEFAULT_SELF_TEST_RUNTIME_MANIFEST,
        help="Path to the self-test runtime cost manifest used for weighted sharding.",
    )
    add_report_options(parser)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be >= 1")
    validate_report_paths(parser, args, args.profile)

    repo_root = Path(__file__).resolve().parent.parent
    default_cost_s, profile_costs = load_runtime_manifest(repo_root, args.runtime_manifest)

    # Discover profiles.
    if args.profile:
        profiles = [Path(p) for p in args.profile]
    else:
        profiles = discover_profiles(repo_root)

    shard_estimate_s: Optional[float] = None
    if args.shard:
        shard_idx, shard_total = (int(x) for x in args.shard.split("/"))
        ci_shard_profile_names = (
            None
            if args.profile
            else load_ci_shard_profile_names(repo_root, args.runtime_manifest)
        )
        if (
            ci_shard_profile_names is not None
            and len(ci_shard_profile_names) == shard_total
        ):
            shards = partition_profiles_by_name(profiles, ci_shard_profile_names)
        else:
            shards = partition_profiles_by_estimated_cost(
                profiles, shard_total, profile_costs, default_cost_s
            )
        profiles = shards[shard_idx - 1]
        shard_estimate_s = shard_costs_s(shards, profile_costs, default_cost_s)[shard_idx - 1]

    if not profiles:
        print("No profiles found.", file=sys.stderr)
        return 1

    effective_jobs = min(args.jobs, len(profiles))
    print(
        "Self-test: {} profiles{}".format(
            len(profiles),
            " (jobs={})".format(effective_jobs) if effective_jobs > 1 else "",
        )
    )
    if shard_estimate_s is not None:
        print(
            "Shard {} estimated runtime: {:.1f}m".format(
                args.shard, shard_estimate_s / 60.0
            )
        )
    print("=" * 60)

    ordered_results: List[Optional[Tuple[str, bool, str]]] = [None] * len(profiles)
    ordered_detailed: List[Optional[Dict[str, Any]]] = [None] * len(profiles)

    with tempfile.TemporaryDirectory(prefix="self_test_") as tmp:
        tmp_path = Path(tmp)
        current_profile_path = tmp_path / "current_profile.txt"
        if effective_jobs == 1:
            for idx, profile_path in enumerate(profiles):
                current_profile_path.write_text(str(profile_path), encoding="utf-8")
                summary_tuple, detailed, log_lines = _evaluate_one_profile(
                    repo_root=repo_root,
                    profile_path=profile_path,
                    tmp_path=tmp_path,
                    args=args,
                )
                for line in log_lines:
                    print(line)
                ordered_results[idx] = summary_tuple
                ordered_detailed[idx] = detailed
                write_summary(
                    args.output,
                    len(profiles),
                    [item for item in ordered_detailed if item is not None],
                )
        else:
            state_lock = threading.Lock()
            active_profiles: set[str] = set()
            dispatch_indices = _ordered_dispatch_indices(
                profiles, profile_costs, default_cost_s
            )

            def _worker(idx: int) -> Tuple[int, Tuple[str, bool, str], Dict[str, Any], List[str]]:
                profile_path = profiles[idx]
                with state_lock:
                    active_profiles.add(str(profile_path))
                    current_profile_path.write_text(
                        "\n".join(sorted(active_profiles)) + "\n", encoding="utf-8"
                    )
                    print("[start] {}".format(profile_path.stem), flush=True)
                try:
                    summary_tuple, detailed, log_lines = _evaluate_one_profile(
                        repo_root=repo_root,
                        profile_path=profile_path,
                        tmp_path=tmp_path,
                        args=args,
                    )
                finally:
                    with state_lock:
                        active_profiles.discard(str(profile_path))
                        current_profile_path.write_text(
                            ("\n".join(sorted(active_profiles)) + "\n") if active_profiles else "",
                            encoding="utf-8",
                        )
                return idx, summary_tuple, detailed, log_lines

            with ThreadPoolExecutor(max_workers=effective_jobs) as pool:
                futures = [pool.submit(_worker, idx) for idx in dispatch_indices]
                for fut in as_completed(futures):
                    idx, summary_tuple, detailed, log_lines = fut.result()
                    with state_lock:
                        for line in log_lines:
                            print(line)
                        ordered_results[idx] = summary_tuple
                        ordered_detailed[idx] = detailed
                        write_summary(
                            args.output,
                            len(profiles),
                            [item for item in ordered_detailed if item is not None],
                        )

        results: List[Tuple[str, bool, str]] = [
            item for item in ordered_results if item is not None
        ]
        detailed_results: List[Dict[str, Any]] = [
            item for item in ordered_detailed if item is not None
        ]

        if args.junit or args.sarif:
            collect_child_reports(args, [
                (path.stem, tmp_path / (path.stem + "_result.json"), path, result["reason"])
                for path, result in zip(profiles, detailed_results)
            ])
        if args.html:
            from render_results_html import load_json, write_html
            summary_path = tmp_path / "summary.json"
            write_summary(str(summary_path), len(profiles), detailed_results)
            write_html([(Path(args.output or "self-test.json"), load_json(summary_path))], args.html)

        try:
            current_profile_path.unlink()
        except FileNotFoundError:
            pass

    # Summary.
    print("\n" + "=" * 60)
    total = len(results)
    passed_count = sum(1 for _, p, _ in results if p)
    failed_count = total - passed_count

    for name, passed, reason in results:
        mark = "PASS" if passed else "FAIL"
        print("  [{}] {}: {}".format(mark, name, reason))

    print("\n{}/{} passed, {} failed".format(passed_count, total, failed_count))

    if args.output:
        write_summary(args.output, total, detailed_results)
        print("wrote {}".format(Path(args.output)))

    return 0 if failed_count == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
