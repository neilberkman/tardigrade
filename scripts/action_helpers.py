#!/usr/bin/env python3
"""Small, testable helpers used by the Tardigrade composite action.

GitHub Action inputs are data, never Python or shell source.  Keeping input
validation and report parsing here lets ``action.yml`` pass every caller value
through an argv boundary.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Mapping, TextIO

from verdicts import is_pass_verdict
from report_security_status import (
    build_security_aggregate,
    validate_security_aggregate,
)
from audit_report import complete_state_search_policy_reason


SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
GITHUB_REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$")
RUNTIME_INTEGRITY_COUNT_FIELDS = (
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


def validate_https_url(value: str) -> str:
    """Return *value* when it is an absolute HTTPS URL without credentials."""
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("Renode URL must be an absolute HTTPS URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Renode URL must not contain credentials")
    return value


def validate_sha256(value: str) -> str:
    """Validate and normalize a hexadecimal SHA-256 digest."""
    digest = value.strip().lower()
    if not SHA256_RE.fullmatch(digest):
        raise ValueError("Renode SHA-256 must contain exactly 64 hexadecimal characters")
    return digest


def parse_bool(value: str, *, name: str) -> bool:
    """Parse a strict Action boolean input."""
    normalized = value.strip().lower()
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    raise ValueError("{} must be 'true' or 'false'".format(name))


def parse_workers(value: str, *, maximum: int = 64) -> int:
    """Parse a bounded integer worker count."""
    if not re.fullmatch(r"[0-9]+", value.strip()):
        raise ValueError("workers must be an integer")
    workers = int(value)
    if workers < 1 or workers > maximum:
        raise ValueError("workers must be between 1 and {}".format(maximum))
    return workers


def normalize_workers_input(value: str, *, maximum: int = 64) -> str:
    """Validate the GitHub Action ``workers`` input.

    Accepts ``""`` (defer to profile), ``"profile"`` (defer to profile),
    ``"auto"`` (memory-aware auto worker sizing), or a positive decimal integer
    in ``1..maximum`` (including ``"1"`` to force serial execution).
    Returns ``""`` when the profile setting should be used, otherwise the
    normalized ``--workers`` argument value.
    """
    normalized = str(value or "").strip().lower()
    if normalized in ("", "profile"):
        return ""
    if normalized == "auto":
        return "auto"
    if not re.fullmatch(r"[0-9]+", normalized):
        raise ValueError(
            "workers must be empty, 'profile', 'auto', or a positive integer between 1 and {}".format(
                maximum
            )
        )
    parsed = int(normalized)
    if parsed < 1 or parsed > maximum:
        raise ValueError("workers must be between 1 and {}".format(maximum))
    return str(parsed)


def build_audit_args(
    *,
    profile: str,
    output: str,
    renode_test: str,
    repo_root: str,
    robot_suite: str,
    strict_profile: bool = True,
    quick: str = "false",
    workers: str = "",
    junit: str = "false",
    sarif: str = "false",
    html: str = "false",
    formats_dir: str = "",
    max_workers: int = 64,
) -> list[str]:
    """Build validated ``audit_bootloader.py`` CLI arguments for the GitHub Action."""
    quick_enabled = parse_bool(quick, name="quick")
    workers_value = normalize_workers_input(workers, maximum=max_workers)
    args: list[str] = [
        "--profile",
        profile,
        "--output",
        output,
        "--renode-test",
        renode_test,
        "--repo-root",
        repo_root,
        "--robot-suite",
        robot_suite,
    ]
    if strict_profile:
        args.append("--strict-profile")
    for fmt, raw_flag, ext in (
        ("junit", junit, "xml"),
        ("sarif", sarif, "sarif"),
        ("html", html, "html"),
    ):
        if parse_bool(raw_flag, name=fmt):
            if not formats_dir:
                raise ValueError("--formats-dir is required when {} is true".format(fmt))
            args.extend(["--" + fmt, str(Path(formats_dir) / ("report." + ext))])
    if quick_enabled:
        args.append("--quick")
    if workers_value:
        args.extend(["--workers", workers_value])
    return args


NO_REPORT_OUTPUT_FALLBACKS: dict[str, str] = {
    "verdict": "`FAIL`",
    "assertion-status": "`FAIL`",
    "security-status": "`INCONCLUSIVE`",
    "issue-points": "`0`",
    "security-bypass-points": "`0`",
    "brick-rate": "`-1`",
    "point-counts-json": "`{}`",
    "junit-path": "unset (empty)",
    "sarif-path": "unset (empty)",
    "html-path": "unset (empty)",
    "report-path": "empty string (`\"\"`)",
}


def render_action_reference_markdown(action_path: Path) -> str:
    """Render Markdown tables for all inputs and outputs declared in ``action.yml``."""
    import yaml

    data = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    inputs = data.get("inputs") or {}
    outputs = data.get("outputs") or {}

    lines: list[str] = [
        "### Inputs",
        "",
        "| Input | Required | Default | Description |",
        "| --- | --- | --- | --- |",
    ]
    for name, spec in inputs.items():
        req = "yes" if spec.get("required") else "no"
        default = spec.get("default")
        if default is None:
            default_cell = "—"
        elif default == "":
            default_cell = '`""` (use profile)'
        else:
            default_cell = f"`{default}`"
        desc = " ".join(str(spec.get("description") or "").split())
        lines.append(f"| `{name}` | {req} | {default_cell} | {desc} |")

    lines.extend([
        "",
        "### Outputs",
        "",
        "| Output | Description | When no report is written |",
        "| --- | --- | --- |",
    ])
    for name, spec in outputs.items():
        desc = " ".join(str(spec.get("description") or "").split())
        fallback = NO_REPORT_OUTPUT_FALLBACKS.get(name, "unset")
        lines.append(f"| `{name}` | {desc} | {fallback} |")

    return "\n".join(lines) + "\n"


def parse_positive_int(value: str, *, name: str, maximum: int) -> int:
    """Parse a strictly positive, bounded decimal integer."""
    normalized = value.strip()
    if not re.fullmatch(r"[0-9]+", normalized):
        raise ValueError("{} must be a positive decimal integer".format(name))
    parsed = int(normalized)
    if parsed < 1 or parsed > maximum:
        raise ValueError("{} must be between 1 and {}".format(name, maximum))
    return parsed


def validate_git_ref(value: str, *, name: str) -> str:
    """Return a conservative public Git ref or full commit identifier."""
    ref = value.strip()
    if not GIT_REF_RE.fullmatch(ref):
        raise ValueError("{} contains unsupported characters".format(name))
    if ".." in ref or "//" in ref or ref.endswith(("/", ".")):
        raise ValueError("{} is not a valid Git ref".format(name))
    return ref


def validate_runner(os_name: str, arch: str) -> tuple[str, str]:
    """Require the platform supported by the bundled Renode archive."""
    normalized_os = os_name.strip().lower()
    normalized_arch = arch.strip().lower()
    if normalized_os != "linux" or normalized_arch not in {"x64", "amd64", "x86_64"}:
        raise ValueError(
            "Tardigrade Action supports Linux x86-64 runners; got {}/{}".format(
                os_name,
                arch,
            )
        )
    return "Linux", "X64"


def resolve_workspace_path(
    workspace: str,
    value: str,
    *,
    kind: str,
) -> Path:
    """Resolve a caller path and require it to remain inside the workspace."""
    root = Path(workspace).resolve(strict=True)
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError("path escapes the GitHub workspace: {}".format(value)) from exc

    if kind == "file" and not resolved.is_file():
        raise ValueError("expected a file: {}".format(value))
    if kind == "directory" and not resolved.is_dir():
        raise ValueError("expected a directory: {}".format(value))
    return resolved


def download_verified(url: str, expected_sha256: str, output: Path) -> None:
    """Download *url* to *output* and atomically publish it after verification."""
    url = validate_https_url(url)
    expected_sha256 = validate_sha256(expected_sha256)
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)

    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            prefix=".{}-".format(output.name),
            suffix=".download",
            dir=str(output.parent),
            delete=False,
        ) as temp_file:
            temp_name = temp_file.name
            digest = hashlib.sha256()
            request = urllib.request.Request(
                url,
                headers={"User-Agent": "tardigrade-github-action"},
            )
            with urllib.request.urlopen(request, timeout=60) as response:
                validate_https_url(response.geturl())
                while True:
                    chunk = response.read(1 << 20)
                    if not chunk:
                        break
                    temp_file.write(chunk)
                    digest.update(chunk)
            temp_file.flush()
            os.fsync(temp_file.fileno())

        actual = digest.hexdigest()
        if actual != expected_sha256:
            raise ValueError(
                "Renode archive SHA-256 mismatch: expected {}, got {}".format(
                    expected_sha256,
                    actual,
                )
            )
        os.replace(temp_name, output)
        temp_name = None
    finally:
        if temp_name:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass


def select_github_release_asset(
    payload: Any,
    *,
    asset_suffix: str,
) -> tuple[str, str, str]:
    """Return ``(name, URL, digest)`` for one GitHub release asset."""
    if not isinstance(payload, dict) or not isinstance(payload.get("assets"), list):
        raise ValueError("GitHub release response does not contain an asset list")
    matches = [
        asset
        for asset in payload["assets"]
        if isinstance(asset, dict)
        and str(asset.get("name", "")).endswith(asset_suffix)
    ]
    if len(matches) != 1:
        raise ValueError(
            "expected one GitHub release asset ending in {!r}, found {}".format(
                asset_suffix,
                len(matches),
            )
        )
    asset = matches[0]
    name = str(asset.get("name", ""))
    url = validate_https_url(str(asset.get("browser_download_url", "")))
    published_digest = str(asset.get("digest", ""))
    if not published_digest.startswith("sha256:"):
        raise ValueError("GitHub release asset does not publish a SHA-256 digest")
    digest = validate_sha256(published_digest.split(":", 1)[1])
    return name, url, digest


def download_latest_github_release(
    repository: str,
    asset_suffix: str,
    output: Path,
) -> str:
    """Download and verify one asset from an open GitHub project's latest release."""
    if not GITHUB_REPOSITORY_RE.fullmatch(repository):
        raise ValueError("GitHub repository must use the owner/name form")
    api_url = "https://api.github.com/repos/{}/releases/latest".format(repository)
    request = urllib.request.Request(
        api_url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "tardigrade-github-action",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        validate_https_url(response.geturl())
        payload = json.loads(response.read())
    name, url, digest = select_github_release_asset(
        payload,
        asset_suffix=asset_suffix,
    )
    download_verified(url, digest, output)
    return name


def _github_output_line(stream: TextIO, name: str, value: Any) -> None:
    text = str(value)
    if "\n" in text or "\r" in text:
        raise ValueError("GitHub output '{}' contains a newline".format(name))
    stream.write("{}={}\n".format(name, text))


def publish_report(
    report_path: Path,
    output_path: Path,
    audit_exit: int,
    *,
    regression_mode: bool = False,
) -> bool:
    """Publish sanitized Action outputs and return whether its gate passed.

    The CLI verdict checks a profile assertion, so a vulnerable regression
    profile can legitimately report PASS.  The Action defaults to a security
    gate and permits that result only when regression mode is explicit.
    """
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("report must contain a JSON object")
    verdict_value = payload.get("verdict")
    if not isinstance(verdict_value, str) or not verdict_value.strip():
        raise ValueError("report verdict must be a non-empty string")
    report_passed = is_pass_verdict(verdict_value)
    assertion_passed = report_passed and audit_exit == 0

    expect = payload.get("expect")
    if not isinstance(expect, dict) or not isinstance(
        expect.get("should_find_issues"), bool
    ):
        raise ValueError("report expect.should_find_issues must be boolean")
    computed_aggregate = build_security_aggregate(payload)
    emitted_aggregate = payload.get("security_aggregate")
    if emitted_aggregate is not None:
        emitted_aggregate = validate_security_aggregate(emitted_aggregate)
        if emitted_aggregate != computed_aggregate:
            raise ValueError("report security_aggregate does not match report evidence")
        aggregate = emitted_aggregate
    else:
        # Compatibility for reports produced before the normalized aggregate
        # was added.  All new audit reports emit and verify it.
        aggregate = computed_aggregate

    security_status = aggregate["status"]
    issue_points = aggregate["issue_points"]
    security_bypass_points = aggregate["security_bypass_points"]
    brick_rate = aggregate["brick_rate"]
    summary = payload.get("summary") or {}
    runtime_sweep = summary.get("runtime_sweep") or {}
    point_counts = runtime_sweep.get("point_counts")
    if not isinstance(point_counts, dict):
        # Compatibility for reports created before canonical point accounting.
        # Current audit reports always provide the full block.
        point_counts = {}
    point_counts_json = json.dumps(
        point_counts,
        sort_keys=True,
        separators=(",", ":"),
    )
    security_clean = security_status == "CLEAN"
    security_reliable = not aggregate["inconclusive_reasons"]
    passed = assertion_passed and (
        security_clean
        or (
            regression_mode
            and security_status == "FINDINGS"
            and security_reliable
        )
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("a", encoding="utf-8") as stream:
        _github_output_line(stream, "verdict", "PASS" if passed else "FAIL")
        _github_output_line(
            stream,
            "assertion_status",
            "PASS" if assertion_passed else "FAIL",
        )
        _github_output_line(stream, "security_status", security_status)
        _github_output_line(stream, "issue_points", issue_points)
        _github_output_line(
            stream,
            "security_bypass_points",
            security_bypass_points,
        )
        _github_output_line(stream, "brick_rate", brick_rate)
        _github_output_line(stream, "point_counts_json", point_counts_json)
        _github_output_line(stream, "report_path", report_path)
    return passed


def require_conclusive_runtime_report(report_path: Path) -> None:
    """Reject a runtime report that did not execute a complete campaign.

    Exploratory workflows may intentionally accept either findings or a clean
    result, but they must never turn missing trigger/coverage evidence into a
    successful job.
    """
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("report must contain a JSON object")
    verdict = payload.get("verdict")
    if not isinstance(verdict, str) or not verdict.strip():
        raise ValueError("report verdict must be a non-empty string")
    if verdict.strip().lower().startswith("inconclusive"):
        raise ValueError("runtime report is inconclusive: {}".format(verdict.strip()))

    summary = payload.get("summary")
    if not isinstance(summary, dict):
        raise ValueError("runtime report summary must be an object")
    runtime = summary.get("runtime_sweep")
    if not isinstance(runtime, dict):
        raise ValueError("runtime report is missing summary.runtime_sweep")
    if runtime.get("campaign_complete") is not True:
        raise ValueError("runtime campaign_complete must be true")

    total_points = runtime.get("total_fault_points")
    if (
        not isinstance(total_points, int)
        or isinstance(total_points, bool)
        or total_points < 1
    ):
        raise ValueError("runtime total_fault_points must be a positive integer")

    integrity = runtime.get("campaign_integrity")
    if not isinstance(integrity, dict) or integrity.get("complete") is not True:
        raise ValueError("runtime campaign_integrity.complete must be true")
    for field in RUNTIME_INTEGRITY_COUNT_FIELDS:
        count = integrity.get(field, 0)
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ValueError("runtime campaign_integrity.{} is invalid".format(field))
        if count:
            raise ValueError(
                "runtime campaign_integrity.{} must be zero, got {}".format(
                    field, count
                )
            )


def require_no_skipped_tests(junit_path: Path) -> int:
    """Accept a JUnit XML file only when it has test cases and none was skipped.

    A CI job that installs what a gated test needs uses this to turn a skip
    back into a failure. Returns the number of test cases checked.
    """
    import xml.etree.ElementTree as ET

    try:
        root = ET.parse(str(junit_path)).getroot()
    except ET.ParseError as exc:
        raise ValueError("{} is not valid JUnit XML: {}".format(junit_path, exc))
    cases = list(root.iter("testcase"))
    if not cases:
        raise ValueError("{} contains no test cases".format(junit_path))
    skipped = []
    for case in cases:
        marker = case.find("skipped")
        if marker is None:
            continue
        name = "{}::{}".format(case.get("classname", ""), case.get("name", ""))
        reason = (marker.get("message") or "").strip()
        skipped.append("{} ({})".format(name, reason) if reason else name)
    if skipped:
        raise ValueError(
            "{} test case(s) were skipped: {}".format(len(skipped), "; ".join(skipped))
        )
    return len(cases)


def _required_object(parent: Mapping[str, Any], key: str, path: str) -> Mapping[str, Any]:
    value = parent.get(key)
    if not isinstance(value, dict):
        raise ValueError("{}.{} must be an object".format(path, key))
    return value


def _required_int(
    parent: Mapping[str, Any], key: str, path: str, *, minimum: int = 0
) -> int:
    value = parent.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ValueError(
            "{}.{} must be an integer >= {}".format(path, key, minimum)
        )
    return value


def _require_zero(parent: Mapping[str, Any], key: str, path: str) -> None:
    value = _required_int(parent, key, path)
    if value != 0:
        raise ValueError("{}.{} must be zero, got {}".format(path, key, value))


def _require_corpus_replay_accounting(
    corpus: Mapping[str, Any],
    path: str,
    *,
    expected_replay_max_entries: int | None,
) -> None:
    _require_zero(corpus, "entries_not_found", path)
    replayed_here = corpus.get("replayed_here")
    if replayed_here is not None and not isinstance(replayed_here, bool):
        raise ValueError("{}.replayed_here must be a boolean".format(path))
    if replayed_here is False:
        _required_int(corpus, "entries_available", path)
        _require_zero(corpus, "entries_replayed", path)
        _require_zero(corpus, "entries_deferred", path)
        return
    if expected_replay_max_entries is None:
        _require_zero(corpus, "entries_deferred", path)
        return

    available = _required_int(corpus, "entries_available", path)
    replayed = _required_int(corpus, "entries_replayed", path)
    deferred = _required_int(corpus, "entries_deferred", path)
    expected_replayed = min(available, expected_replay_max_entries)
    if replayed != expected_replayed:
        raise ValueError(
            "{}.entries_replayed must equal min(entries_available, replay cap), "
            "expected {}, got {}".format(path, expected_replayed, replayed)
        )
    if replayed + deferred != available:
        raise ValueError(
            "{} replay accounting must cover entries_available".format(path)
        )


def require_bounded_state_search_report(
    report_path: Path,
    *,
    expected_max_new_states: int | None,
    expected_replay_max_entries: int | None = None,
    evidence_policy: str = "complete-first-cuts",
    allow_empty_corpus: bool = False,
    allow_deferred_corpus_replay: bool = False,
) -> None:
    """Accept only a clean search stopped solely by its new-state bound."""
    if evidence_policy != "complete" and (
        not isinstance(expected_max_new_states, int)
        or isinstance(expected_max_new_states, bool)
        or expected_max_new_states < 1
    ):
        raise ValueError("expected max_new_states must be a positive integer")
    if (
        expected_replay_max_entries is not None
        and (
            not isinstance(expected_replay_max_entries, int)
            or isinstance(expected_replay_max_entries, bool)
            or expected_replay_max_entries < 1
        )
    ):
        raise ValueError("expected corpus replay cap must be a positive integer")
    if evidence_policy not in (
        "complete-first-cuts", "best-first-zero-issue", "complete"
    ):
        raise ValueError("unsupported bounded state-search evidence policy")
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("report must contain a JSON object")
    if evidence_policy == "complete":
        summary = _required_object(payload, "summary", "report")
        runtime = _required_object(summary, "runtime_sweep", "summary")
        runtime_view = dict(runtime)
        if "chain_corpus" not in runtime_view and isinstance(
            summary.get("chain_corpus"), dict
        ):
            runtime_view["chain_corpus"] = summary["chain_corpus"]
        reason = complete_state_search_policy_reason(
            runtime_view,
            allow_empty_corpus=allow_empty_corpus,
            allow_deferred_corpus_replay=allow_deferred_corpus_replay,
        )
        if reason is not None:
            raise ValueError(reason)
        return
    if not str(payload.get("verdict") or "").startswith(
        "FAIL — campaign result coverage is incomplete"
    ):
        raise ValueError("report must have the bounded incomplete-coverage verdict")

    if evidence_policy == "complete-first-cuts":
        shard = _required_object(payload, "state_search_shard", "report")
        shard_limit = _required_int(
            shard, "max_new_states", "state_search_shard", minimum=1
        )
        if shard_limit != expected_max_new_states:
            raise ValueError("state_search_shard.max_new_states does not match policy")
    else:
        shard_limit = expected_max_new_states

    summary = _required_object(payload, "summary", "report")
    runtime = _required_object(summary, "runtime_sweep", "summary")
    if runtime.get("campaign_complete") is not False:
        raise ValueError("runtime_sweep.campaign_complete must be false")
    total_fault_points = _required_int(
        runtime, "total_fault_points", "runtime_sweep", minimum=1
    )

    integrity = _required_object(runtime, "campaign_integrity", "runtime_sweep")
    if integrity.get("complete") is not False:
        raise ValueError("campaign_integrity.complete must be false")
    if integrity.get("planner_count_supplied") is not True:
        raise ValueError("campaign_integrity.planner_count_supplied must be true")
    if integrity.get("intentional_control_only") is not False:
        raise ValueError("campaign_integrity.intentional_control_only must be false")
    requested = _required_int(integrity, "requested", "campaign_integrity", minimum=1)
    returned = _required_int(integrity, "returned", "campaign_integrity", minimum=1)
    injected = _required_int(integrity, "injected", "campaign_integrity", minimum=1)
    if requested != returned or returned != injected or injected != total_fault_points:
        raise ValueError("campaign integrity counts must equal total_fault_points")
    for field in ("control_points", "expected_control_points"):
        if _required_int(integrity, field, "campaign_integrity") != 1:
            raise ValueError("campaign_integrity.{} must equal one".format(field))
    for field in RUNTIME_INTEGRITY_COUNT_FIELDS + ("intentionally_skipped",):
        _require_zero(integrity, field, "campaign_integrity")

    runtime_zero_fields = (
        "infrastructure_error_points", "timeout_points", "protocol_error_points",
        "runner_error_points", "malformed_result_points", "malformed_control_points",
        "missing_result_points", "extra_result_points", "incomplete_fault_points",
        "skipped_fault_points", "control_infrastructure_error_points",
        "control_timeout_points", "control_skipped_points", "faulted_control_points",
        "intentionally_skipped_fault_points", "discarded_no_fault_fired",
    )
    for field in runtime_zero_fields:
        _require_zero(runtime, field, "runtime_sweep")

    search = _required_object(runtime, "recovery_state_search", "runtime_sweep")
    if evidence_policy == "best-first-zero-issue" and search.get("order") != "best_first":
        raise ValueError("recovery_state_search.order must be best_first")
    if search.get("complete") is not False:
        raise ValueError("recovery_state_search.complete must be false")
    if search.get("stopped_reason") != "max_new_states":
        raise ValueError("recovery_state_search must stop at max_new_states")
    if _required_int(search, "states_booted", "recovery_state_search", minimum=1) != shard_limit:
        raise ValueError("recovery_state_search.states_booted must equal max_new_states")
    _required_int(search, "deeper_cut_states_booted", "recovery_state_search", minimum=1)
    _required_int(
        search, "states_excluded_by_max_new_states", "recovery_state_search", minimum=1
    )
    for field in (
        "states_excluded_by_wall_time", "states_excluded_by_coverage_plateau",
        "unexpanded_states_at_wall_time", "unexpanded_states_at_coverage_plateau",
        "first_cuts_out_of_range", "first_cut_programs_out_of_range",
        "first_cut_erases_out_of_range",
    ):
        _require_zero(search, field, "recovery_state_search")
    if evidence_policy == "complete-first-cuts":
        for field in (
            "recovery_operations_excluded_by_address",
            "recovery_operations_excluded_by_fault_type",
            "recovery_operations_excluded_by_max_cuts",
        ):
            _require_zero(search, field, "recovery_state_search")
    else:
        operations_seen = _required_int(
            search, "recovery_operations_seen", "recovery_state_search", minimum=1
        )
        operations_considered = _required_int(
            search, "recovery_operations_considered", "recovery_state_search", minimum=1
        )
        excluded_by_address = _required_int(
            search, "recovery_operations_excluded_by_address", "recovery_state_search"
        )
        excluded_by_fault_type = _required_int(
            search, "recovery_operations_excluded_by_fault_type", "recovery_state_search"
        )
        _required_int(
            search, "recovery_operations_excluded_by_max_cuts", "recovery_state_search"
        )
        if operations_considered + excluded_by_address + excluded_by_fault_type != operations_seen:
            raise ValueError("recovery operation filter accounting does not balance")
    if "cross_checks_skipped_by_budget" in search:
        _require_zero(search, "cross_checks_skipped_by_budget", "recovery_state_search")
    cross_checks = _required_int(
        search, "cross_checks_run", "recovery_state_search", minimum=1
    )
    if _required_int(search, "cross_checks_passed", "recovery_state_search") != cross_checks:
        raise ValueError("all recovery state-search cross-checks must pass")
    search_corpus = _required_object(search, "corpus", "recovery_state_search")
    _require_corpus_replay_accounting(
        search_corpus,
        "recovery_state_search.corpus",
        expected_replay_max_entries=expected_replay_max_entries,
    )

    point_counts = _required_object(runtime, "point_counts", "runtime_sweep")
    first_cuts = _required_object(point_counts, "first_cut_states", "point_counts")
    if first_cuts.get("available") is not True:
        raise ValueError("first_cut_states.available must be true")
    for name in (None, "program", "erase"):
        counts = first_cuts if name is None else _required_object(
            first_cuts, name, "first_cut_states"
        )
        path = "first_cut_states" if name is None else "first_cut_states." + name
        tested = _required_int(counts, "tested_states", path)
        planned = _required_int(counts, "planned_states", path)
        distinct = _required_int(counts, "distinct_states", path)
        _require_zero(counts, "capped_states", path)
        if planned != distinct:
            raise ValueError("{} planned and distinct counts must match".format(path))
        if evidence_policy == "complete-first-cuts" and tested != planned:
            raise ValueError("{} coverage must be complete".format(path))
        if evidence_policy == "best-first-zero-issue" and tested > planned:
            raise ValueError("{} tested states exceed the planned frontier".format(path))
        if name in (None, "program") and tested < 1:
            raise ValueError("{} must contain tested states".format(path))

    kinds = _required_object(point_counts, "kinds", "point_counts")
    two_cut_skipped = None
    bounded_skipped = 0
    for name, raw_counts in kinds.items():
        if not isinstance(name, str) or not isinstance(raw_counts, dict):
            raise ValueError("point_counts.kinds entries must be objects")
        path = "point_counts.kinds." + name
        for field in ("infrastructure_error", "timeout", "missing"):
            _require_zero(raw_counts, field, path)
        skipped = _required_int(raw_counts, "skipped", path)
        reasons = _required_object(raw_counts, "skip_reasons", path)
        if evidence_policy == "best-first-zero-issue":
            _require_zero(raw_counts, "issues", path)
            if skipped:
                if set(reasons) != {"max_new_states"}:
                    raise ValueError("{} must skip only max_new_states".format(path))
                if _required_int(reasons, "max_new_states", path + ".skip_reasons") != skipped:
                    raise ValueError("{} max_new_states count must match skipped".format(path))
            elif reasons:
                raise ValueError("{} has skip reasons without skipped points".format(path))
            bounded_skipped += skipped
        elif name == "two_cut_state_search":
            if skipped < 1 or set(reasons) != {"max_new_states"}:
                raise ValueError("two_cut_state_search must skip only max_new_states")
            if _required_int(reasons, "max_new_states", path + ".skip_reasons") != skipped:
                raise ValueError("two-cut skip reason count must match skipped")
            two_cut_skipped = skipped
        elif skipped != 0 or reasons:
            raise ValueError("{} must not contain skipped points".format(path))
    totals = _required_object(point_counts, "totals", "point_counts")
    if evidence_policy == "complete-first-cuts" and two_cut_skipped is None:
        raise ValueError("point_counts.kinds.two_cut_state_search is required")
    expected_skipped = (
        two_cut_skipped
        if evidence_policy == "complete-first-cuts"
        else bounded_skipped
    )
    if _required_int(totals, "skipped", "point_counts.totals") != expected_skipped:
        raise ValueError("point_counts skipped totals do not match")
    for field in ("infrastructure_error", "timeout", "missing"):
        _require_zero(totals, field, "point_counts.totals")
    control = _required_object(kinds, "control", "point_counts.kinds")
    for field in ("requested", "run", "evaluated"):
        if _required_int(control, field, "point_counts.kinds.control") != 1:
            raise ValueError("clean control {} must equal one".format(field))
    for field in ("issues", "infrastructure_error", "timeout", "missing", "skipped"):
        _require_zero(control, field, "point_counts.kinds.control")

    control_result = _required_object(runtime, "control", "runtime_sweep")
    for field in ("boot_outcome", "effective_outcome"):
        if control_result.get(field) != "success":
            raise ValueError("runtime_sweep.control.{} must be success".format(field))
    _require_zero(control_result, "issue_count", "runtime_sweep.control")
    control_signals = _required_object(control_result, "signals", "runtime_sweep.control")
    if control_signals.get("expectations_met") is not True:
        raise ValueError("runtime_sweep.control.signals.expectations_met must be true")

    if evidence_policy == "best-first-zero-issue":
        for field in ("issue_points", "bricks"):
            _require_zero(runtime, field, "runtime_sweep")
        _require_zero(totals, "issues", "point_counts.totals")
        if "unclassified_findings" in runtime:
            _require_zero(runtime, "unclassified_findings", "runtime_sweep")
        if "known_findings" in runtime:
            known = _required_object(runtime, "known_findings", "runtime_sweep")
            _require_zero(known, "unclassified", "runtime_sweep.known_findings")
            states = known.get("unclassified_states")
            if not isinstance(states, list) or states:
                raise ValueError("known_findings.unclassified_states must be an empty list")
    else:
        _require_zero(runtime, "unclassified_findings", "runtime_sweep")
        known = _required_object(runtime, "known_findings", "runtime_sweep")
        _require_zero(known, "unclassified", "runtime_sweep.known_findings")
        states = known.get("unclassified_states")
        if not isinstance(states, list) or states:
            raise ValueError("known_findings.unclassified_states must be an empty list")

    corpus = _required_object(summary, "chain_corpus", "summary")
    policy = _required_object(corpus, "policy", "chain_corpus")
    if policy.get("error_on_regression") is not True:
        raise ValueError("chain corpus regression policy must be enabled")
    _require_corpus_replay_accounting(
        corpus,
        "chain_corpus",
        expected_replay_max_entries=expected_replay_max_entries,
    )
    corpus_summary = _required_object(corpus, "summary", "chain_corpus")
    for field in ("regressed", "not_found"):
        _require_zero(corpus_summary, field, "chain_corpus.summary")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    subparsers = parser.add_subparsers(dest="command", required=True)

    download = subparsers.add_parser("download-renode", allow_abbrev=False)
    download.add_argument("--url", required=True)
    download.add_argument("--sha256", required=True)
    download.add_argument("--output", required=True)

    latest = subparsers.add_parser("download-latest-github-release", allow_abbrev=False)
    latest.add_argument("--repository", required=True)
    latest.add_argument("--asset-suffix", required=True)
    latest.add_argument("--output", required=True)

    resolve = subparsers.add_parser("resolve", allow_abbrev=False)
    resolve.add_argument("--workspace", required=True)
    resolve.add_argument("--path", required=True)
    resolve.add_argument("--kind", choices=("file", "directory"), required=True)

    validate = subparsers.add_parser("validate-run-inputs", allow_abbrev=False)
    validate.add_argument("--quick", required=True)
    validate.add_argument("--workers", required=True)

    normalize_bool = subparsers.add_parser("normalize-bool", allow_abbrev=False)
    normalize_bool.add_argument("--name", required=True)
    normalize_bool.add_argument("--value", required=True)

    normalize_int = subparsers.add_parser("normalize-positive-int", allow_abbrev=False)
    normalize_int.add_argument("--name", required=True)
    normalize_int.add_argument("--value", required=True)
    normalize_int.add_argument("--maximum", required=True, type=int)

    normalize_workers = subparsers.add_parser("normalize-workers", allow_abbrev=False)
    normalize_workers.add_argument("--value", required=True)
    normalize_workers.add_argument("--maximum", default=64, type=int)

    build_args = subparsers.add_parser("build-audit-args", allow_abbrev=False)
    build_args.add_argument("--profile", required=True)
    build_args.add_argument("--output", required=True)
    build_args.add_argument("--renode-test", required=True)
    build_args.add_argument("--repo-root", required=True)
    build_args.add_argument("--robot-suite", required=True)
    build_args.add_argument("--strict-profile", action="store_true")
    build_args.add_argument("--quick", default="false")
    build_args.add_argument("--workers", default="")
    build_args.add_argument("--junit", default="false")
    build_args.add_argument("--sarif", default="false")
    build_args.add_argument("--html", default="false")
    build_args.add_argument("--formats-dir", default="")

    normalize_ref = subparsers.add_parser("normalize-git-ref", allow_abbrev=False)
    normalize_ref.add_argument("--name", required=True)
    normalize_ref.add_argument("--value", required=True)

    runner = subparsers.add_parser("validate-runner", allow_abbrev=False)
    runner.add_argument("--os", required=True)
    runner.add_argument("--arch", required=True)

    report = subparsers.add_parser("publish-report", allow_abbrev=False)
    report.add_argument("--report", required=True)
    report.add_argument("--github-output", required=True)
    report.add_argument("--audit-exit", required=True, type=int)
    report.add_argument("--regression-mode", action="store_true")

    conclusive = subparsers.add_parser("require-conclusive-runtime-report", allow_abbrev=False)
    conclusive.add_argument("--report", required=True)

    bounded = subparsers.add_parser("require-bounded-state-search-report", allow_abbrev=False)
    bounded.add_argument("--report", required=True)
    bounded.add_argument("--max-new-states", type=int)
    bounded.add_argument("--corpus-replay-max-entries", type=int)
    bounded.add_argument(
        "--evidence-policy", "--policy", dest="evidence_policy",
        choices=("complete-first-cuts", "best-first-zero-issue", "complete"),
        default="complete-first-cuts",
    )
    bounded.add_argument("--allow-empty-corpus", action="store_true")
    bounded.add_argument("--allow-deferred-corpus-replay", action="store_true")

    no_skips = subparsers.add_parser("require-no-skipped-tests", allow_abbrev=False)
    no_skips.add_argument("--junit", required=True)
    return parser


def main() -> int:
    args = _build_parser().parse_args()
    try:
        if args.command == "download-renode":
            download_verified(args.url, args.sha256, Path(args.output))
        elif args.command == "download-latest-github-release":
            name = download_latest_github_release(
                args.repository,
                args.asset_suffix,
                Path(args.output),
            )
            print("verified GitHub release asset: {}".format(name))
        elif args.command == "resolve":
            print(resolve_workspace_path(args.workspace, args.path, kind=args.kind))
        elif args.command == "validate-run-inputs":
            quick = parse_bool(args.quick, name="quick")
            workers = parse_workers(args.workers)
            print(json.dumps({"quick": quick, "workers": workers}, sort_keys=True))
        elif args.command == "normalize-bool":
            print("true" if parse_bool(args.value, name=args.name) else "false")
        elif args.command == "normalize-positive-int":
            print(parse_positive_int(args.value, name=args.name, maximum=args.maximum))
        elif args.command == "normalize-workers":
            print(normalize_workers_input(args.value, maximum=args.maximum))
        elif args.command == "build-audit-args":
            argv = build_audit_args(
                profile=args.profile,
                output=args.output,
                renode_test=args.renode_test,
                repo_root=args.repo_root,
                robot_suite=args.robot_suite,
                strict_profile=bool(args.strict_profile),
                quick=args.quick,
                workers=args.workers,
                junit=args.junit,
                sarif=args.sarif,
                html=args.html,
                formats_dir=args.formats_dir,
            )
            sys.stdout.buffer.write(b"".join(arg.encode("utf-8") + b"\x00" for arg in argv))
        elif args.command == "normalize-git-ref":
            print(validate_git_ref(args.value, name=args.name))
        elif args.command == "validate-runner":
            os_name, arch = validate_runner(args.os, args.arch)
            print("{}/{}".format(os_name, arch))
        elif args.command == "publish-report":
            passed = publish_report(
                Path(args.report),
                Path(args.github_output),
                args.audit_exit,
                regression_mode=args.regression_mode,
            )
            return 0 if passed else 1
        elif args.command == "require-conclusive-runtime-report":
            require_conclusive_runtime_report(Path(args.report))
        elif args.command == "require-bounded-state-search-report":
            require_bounded_state_search_report(
                Path(args.report),
                expected_max_new_states=args.max_new_states,
                expected_replay_max_entries=args.corpus_replay_max_entries,
                evidence_policy=args.evidence_policy,
                allow_empty_corpus=bool(args.allow_empty_corpus),
                allow_deferred_corpus_replay=bool(args.allow_deferred_corpus_replay),
            )
        elif args.command == "require-no-skipped-tests":
            checked = require_no_skipped_tests(Path(args.junit))
            print("{} test case(s) ran, none skipped".format(checked))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print("ERROR: {}".format(exc), file=os.sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
