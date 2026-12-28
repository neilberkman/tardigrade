#!/usr/bin/env python3
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Run the tracked profiles and compare each outcome with its expectation.

A tracked profile is a YAML file under ``profiles/`` or ``examples/`` that git
tracks and that declares ``platform``, ``base_profile`` or
``multi_component``.  Profiles marked ``requires_build`` are not run.  Every
other one is audited with ``--quick`` and is expected to exit 0 with a PASS
verdict, unless ``scripts/tracked_profile_sweep_manifest.json`` records what
it does instead: the mode it runs in (``quick``, or ``full`` for no
``--quick``), its exit status, its ``summary.verdict_status`` and the
identifiers of its ``summary.verdict_causes``.

The run exits 1 when any profile differs from its expectation in either
direction: a profile without a manifest entry that does not pass, a listed
profile that now passes, or a listed profile whose outcome changed.

Usage::

    python3 scripts/run_tracked_profiles.py --shard 1/4 --renode-test PATH
    python3 scripts/run_tracked_profiles.py --profile profiles/naive_bare_copy.yaml
    python3 scripts/run_tracked_profiles.py --write-manifest results/summary-*.json
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

from audit_report import STATE_SEARCH_STOPPED_REASON_OPTIONS  # noqa: E402
from process_cleanup import (  # noqa: E402
    PGID_REGISTRY_ENV,
    terminate_registered_process_groups,
)
from pytest_shards import parse_shard_spec, partition_test_files  # noqa: E402
from report_enums import VERDICT_CAUSES, VERDICT_STATUSES  # noqa: E402
from verdicts import is_pass_verdict  # noqa: E402

DEFAULT_MANIFEST = "scripts/tracked_profile_sweep_manifest.json"
DEFAULT_RESULTS_DIR = "results/tracked_sweep"
DEFAULT_TIME_LIMIT_S = 3600.0
DEFAULT_PROFILE_SECONDS = 30.0
DEFAULT_WORKERS = 2
MANIFEST_VERSION = 1
SUMMARY_VERSION = 1
MODES = ("quick", "full")

TRACKED_PROFILE_PATHSPECS = ("profiles/*.yaml", "examples/**/*.yaml", "examples/*.yaml")
PROFILE_MARKER_KEYS = ("platform", "base_profile", "multi_component")

# How long a process that passed its time limit gets to stop after SIGTERM.
_TERMINATE_GRACE_S = 20.0
# A regenerated manifest keeps a recorded runtime that a new measurement
# confirms to within this fraction (or this many seconds).
_SECONDS_KEEP_FRACTION = 0.25
_SECONDS_KEEP_ABSOLUTE = 5.0


class ManifestError(ValueError):
    """The sweep manifest, or a summary it is written from, is not valid."""


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------


def tracked_profile_documents(repo_root: Path) -> List[Tuple[str, Dict[str, Any]]]:
    """Return ``(path, document)`` for every tracked YAML file that is a profile.

    A profile is a mapping that declares ``platform``, ``base_profile`` or
    ``multi_component``.  Other tracked YAML under ``profiles/`` and
    ``examples/`` (address maps, campaign configuration) is not one.
    """
    tracked = subprocess.check_output(
        ["git", "ls-files", *TRACKED_PROFILE_PATHSPECS],
        cwd=str(repo_root),
        text=True,
    ).splitlines()
    documents: List[Tuple[str, Dict[str, Any]]] = []
    for rel in sorted(tracked):
        raw = yaml.safe_load((Path(repo_root) / rel).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            continue
        if not any(key in raw for key in PROFILE_MARKER_KEYS):
            continue
        documents.append((rel, raw))
    return documents


def discover_runnable_profiles(repo_root: Path) -> List[str]:
    """Return the tracked profiles the sweep runs: those not marked ``requires_build``."""
    return [
        rel
        for rel, raw in tracked_profile_documents(repo_root)
        if not raw.get("requires_build")
    ]


# ---------------------------------------------------------------------------
# Outcomes
# ---------------------------------------------------------------------------


def render_cause_identifier(cause: Any) -> str:
    """Render one ``summary.verdict_causes`` entry as ``id[:kind[:stopped_reason]]``.

    ``kind`` and ``stopped_reason`` are appended where the cause carries them,
    so ``coverage_incomplete`` from a state search that stopped on a bound
    reads ``coverage_incomplete:stopped:max_new_states``.
    """
    if not isinstance(cause, dict) or not str(cause.get("id") or "").strip():
        return "unidentified"
    parts = [str(cause["id"]).strip()]
    kind = str(cause.get("kind") or "").strip()
    stopped_reason = str(cause.get("stopped_reason") or "").strip()
    if kind or stopped_reason:
        parts.append(kind)
    if stopped_reason:
        parts.append(stopped_reason)
    return ":".join(parts)


def render_cause_identifiers(causes: Any) -> List[str]:
    """Return the sorted identifiers of a report's ``summary.verdict_causes``."""
    if not isinstance(causes, list):
        return []
    return sorted(render_cause_identifier(cause) for cause in causes)


@dataclass(frozen=True)
class Outcome:
    """What one audit run did, in the terms the manifest compares.

    ``exit_status`` is ``None`` only when the run passed its time limit and
    was stopped; ``verdict_status`` is ``None`` when the run left no readable
    report or the report records no status.
    """

    exit_status: Optional[int]
    verdict_status: Optional[str]
    verdict_causes: Tuple[str, ...] = ()
    time_limit_expired: bool = False

    @property
    def is_pass(self) -> bool:
        return (
            not self.time_limit_expired
            and self.exit_status == 0
            and self.verdict_status == "pass"
            and not self.verdict_causes
        )

    def sort_key(self) -> Tuple[Any, ...]:
        return (
            self.time_limit_expired,
            -1 if self.exit_status is None else self.exit_status,
            self.verdict_status or "",
            self.verdict_causes,
        )

    def to_json(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "exit_status": self.exit_status,
            "verdict_status": self.verdict_status,
            "verdict_causes": list(self.verdict_causes),
        }
        if self.time_limit_expired:
            payload["time_limit_expired"] = True
        return payload

    def describe(self) -> str:
        if self.time_limit_expired:
            return "time limit expired"
        return "exit status {}, verdict status {}, {}".format(
            self.exit_status,
            self.verdict_status or "none",
            "causes " + ", ".join(self.verdict_causes)
            if self.verdict_causes
            else "no causes",
        )


PASS_OUTCOME = Outcome(exit_status=0, verdict_status="pass")
TIME_LIMIT_OUTCOME = Outcome(exit_status=None, verdict_status=None, time_limit_expired=True)


def read_report(path: Path) -> Optional[Dict[str, Any]]:
    """Return the audit report at ``path``, or ``None`` when there is no readable one."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def _report_summary(report: Optional[Mapping[str, Any]]) -> Mapping[str, Any]:
    summary = report.get("summary") if isinstance(report, Mapping) else None
    return summary if isinstance(summary, Mapping) else {}


def outcome_of_run(
    exit_status: Optional[int],
    report: Optional[Mapping[str, Any]],
) -> Outcome:
    """Return the outcome of a run from its exit status and the report it wrote.

    An exit status of ``None`` is a run that was stopped at its time limit.
    """
    if exit_status is None:
        return TIME_LIMIT_OUTCOME
    summary = _report_summary(report)
    status = summary.get("verdict_status")
    if status == "pass" and not is_pass_verdict(report.get("verdict")):
        status = "error"
    return Outcome(
        exit_status=int(exit_status),
        verdict_status=status if isinstance(status, str) and status else None,
        verdict_causes=tuple(render_cause_identifiers(summary.get("verdict_causes"))),
    )


# What a cause identifier says about the run.  An identifier without an entry
# is described by the reason text its cause carries in the report.
_CAUSE_TEXT = {
    "authorization_review_incomplete": "authorization review evidence is incomplete",
    "control_checks": "clean control fails its checks",
    "coverage_incomplete:not_injected": "some requested faults do not fire",
    "coverage_incomplete:skipped_points": "some fault points are skipped",
    "expected_findings_missing": "no findings where the profile expects some",
    "geometry_preflight": "compiled flash map differs from the declared slot layout",
    "infrastructure:infrastructure_errors": "some fault points end in an infrastructure error",
    "infrastructure:timeouts": "some fault points time out",
    "no_points_executed:none_requested": "campaign executes no fault points",
    "sweep_findings": "findings where the profile expects none",
}


def _cause_text(cause: Any, report: Optional[Mapping[str, Any]]) -> str:
    identifier = render_cause_identifier(cause)
    cause = cause if isinstance(cause, dict) else {}
    if identifier == "clean_control":
        sweep = _report_summary(report).get("runtime_sweep")
        control_error = sweep.get("control_error") if isinstance(sweep, Mapping) else None
        if isinstance(control_error, Mapping):
            if control_error.get("is_timeout"):
                return "clean control times out"
            observed = control_error.get("observed_outcome")
            expected = control_error.get("expected_outcome")
            if observed and expected:
                return "clean control ends in {} where {} is expected".format(
                    observed, expected
                )
    stopped_reason = str(cause.get("stopped_reason") or "").strip()
    bound_option = STATE_SEARCH_STOPPED_REASON_OPTIONS.get(stopped_reason)
    if cause.get("id") == "coverage_incomplete" and bound_option:
        text = "state search stops at its configured {} bound".format(
            bound_option.rsplit(".", 1)[-1]
        )
    elif cause.get("id") == "coverage_incomplete" and stopped_reason:
        text = "state search stops early ({})".format(stopped_reason)
    else:
        text = _CAUSE_TEXT.get(identifier) or " ".join(
            str(cause.get("reason") or identifier).split()
        )
    campaign = str(cause.get("campaign") or "").strip()
    return "{} campaign: {}".format(campaign, text) if campaign else text


def describe_run(
    outcome: Outcome,
    report: Optional[Mapping[str, Any]],
) -> str:
    """Return one line saying what the run reports, for the manifest's ``observed``."""
    if outcome.time_limit_expired:
        return "does not finish within the time limit"
    if report is None:
        return "exits {} without a readable report".format(outcome.exit_status)
    if outcome.is_pass:
        return "passes"
    causes = _report_summary(report).get("verdict_causes")
    if isinstance(causes, list) and causes:
        ordered = sorted(causes, key=render_cause_identifier)
        return "; ".join(_cause_text(cause, report) for cause in ordered)
    verdict = " ".join(str(report.get("verdict") or "").split())
    if verdict:
        return "verdict {!r} with no recorded causes".format(verdict)
    return "exits {} with a report that has no verdict".format(outcome.exit_status)


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Expectation:
    """What a profile's run is compared with.

    ``outcomes`` holds the recorded outcome first, then any other outcome an
    unstable profile has been seen to produce.  ``listed`` is false for the
    default expectation of a profile without a manifest entry.
    """

    mode: str
    outcomes: Tuple[Outcome, ...]
    listed: bool
    observed: str = ""


@dataclass(frozen=True)
class Manifest:
    entries: Dict[str, Expectation]
    seconds: Dict[str, float]
    default_seconds: float = DEFAULT_PROFILE_SECONDS
    traces: Dict[str, Tuple[str, ...]] = field(default_factory=dict)


EMPTY_MANIFEST = Manifest(entries={}, seconds={})


def _parse_outcome(raw: Any, where: str) -> Outcome:
    if not isinstance(raw, dict):
        raise ManifestError("{} must be an object".format(where))
    time_limit_expired = raw.get("time_limit_expired", False)
    if not isinstance(time_limit_expired, bool):
        raise ManifestError("{}: time_limit_expired must be true or false".format(where))
    exit_status = raw.get("exit_status")
    if time_limit_expired:
        if exit_status is not None or raw.get("verdict_status") is not None or raw.get(
            "verdict_causes"
        ):
            raise ManifestError(
                "{}: an expired time limit has no exit status, verdict status or "
                "causes".format(where)
            )
        return TIME_LIMIT_OUTCOME
    if isinstance(exit_status, bool) or not isinstance(exit_status, int):
        raise ManifestError("{}: exit_status must be an integer".format(where))
    verdict_status = raw.get("verdict_status")
    if verdict_status is not None and verdict_status not in VERDICT_STATUSES:
        raise ManifestError(
            "{}: verdict_status must be null or one of {}".format(
                where, ", ".join(VERDICT_STATUSES)
            )
        )
    causes = raw.get("verdict_causes")
    if not isinstance(causes, list) or not all(isinstance(c, str) and c for c in causes):
        raise ManifestError("{}: verdict_causes must be a list of strings".format(where))
    if causes != sorted(causes):
        raise ManifestError("{}: verdict_causes must be sorted".format(where))
    for cause in causes:
        if cause.split(":", 1)[0] not in VERDICT_CAUSES:
            raise ManifestError(
                "{}: {!r} does not start with a verdict cause id".format(where, cause)
            )
    return Outcome(
        exit_status=exit_status,
        verdict_status=verdict_status,
        verdict_causes=tuple(causes),
    )


_OUTCOME_KEYS = {"exit_status", "verdict_status", "verdict_causes", "time_limit_expired"}
_ENTRY_KEYS = _OUTCOME_KEYS | {"mode", "observed", "unstable_outcomes"}


def _parse_entry(profile: str, raw: Any) -> Expectation:
    where = "manifest entry {}".format(profile)
    if not isinstance(raw, dict):
        raise ManifestError("{} must be an object".format(where))
    unknown = sorted(set(raw) - _ENTRY_KEYS)
    if unknown:
        raise ManifestError("{}: unknown key(s) {}".format(where, ", ".join(unknown)))
    mode = raw.get("mode")
    if mode not in MODES:
        raise ManifestError("{}: mode must be one of {}".format(where, ", ".join(MODES)))
    observed = raw.get("observed")
    if not isinstance(observed, str) or not observed.strip() or "\n" in observed:
        raise ManifestError("{}: observed must be one non-empty line".format(where))
    recorded = _parse_outcome({k: v for k, v in raw.items() if k in _OUTCOME_KEYS}, where)
    if recorded.is_pass and mode == "quick":
        raise ManifestError(
            "{}: a profile that passes with --quick has no manifest entry".format(where)
        )
    outcomes = [recorded]
    if "unstable_outcomes" in raw:
        others = raw["unstable_outcomes"]
        if not isinstance(others, list) or not others:
            raise ManifestError(
                "{}: unstable_outcomes must be a non-empty list".format(where)
            )
        for index, other in enumerate(others):
            other_where = "{} unstable_outcomes[{}]".format(where, index)
            if isinstance(other, dict) and set(other) - _OUTCOME_KEYS:
                raise ManifestError(
                    "{}: unknown key(s) {}".format(
                        other_where, ", ".join(sorted(set(other) - _OUTCOME_KEYS))
                    )
                )
            parsed = _parse_outcome(other, other_where)
            if parsed in outcomes:
                raise ManifestError("{} repeats an outcome".format(other_where))
            outcomes.append(parsed)
    return Expectation(mode=mode, outcomes=tuple(outcomes), listed=True, observed=observed)


def _parse_seconds(value: Any, where: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ManifestError("{} must be a number".format(where))
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise ManifestError("{} must be greater than 0".format(where))
    return seconds


def parse_manifest(payload: Any) -> Manifest:
    """Validate a manifest document and return its expectations and runtimes."""
    if not isinstance(payload, dict):
        raise ManifestError("manifest must be a JSON object")
    if payload.get("version") != MANIFEST_VERSION:
        raise ManifestError("manifest version must be {}".format(MANIFEST_VERSION))
    raw_profiles = payload.get("profiles", {})
    raw_seconds = payload.get("seconds", {})
    raw_traces = payload.get("traces", {})
    for name, section in (("profiles", raw_profiles), ("seconds", raw_seconds), ("traces", raw_traces)):
        if not isinstance(section, dict):
            raise ManifestError("manifest {} must be an object".format(name))
        if list(section) != sorted(section):
            raise ManifestError("manifest {} must be sorted by profile path".format(name))
    entries = {
        str(profile): _parse_entry(str(profile), raw)
        for profile, raw in raw_profiles.items()
    }
    seconds = {
        str(profile): _parse_seconds(raw, "manifest seconds for {}".format(profile))
        for profile, raw in raw_seconds.items()
    }
    default_seconds = _parse_seconds(
        payload.get("default_seconds", DEFAULT_PROFILE_SECONDS),
        "manifest default_seconds",
    )
    traces = {}
    for profile, paths in raw_traces.items():
        if not isinstance(paths, list) or not paths or not all(
            isinstance(path, str) and path.strip() and not Path(path).is_absolute()
            and ".." not in Path(path).parts for path in paths
        ):
            raise ManifestError(
                "manifest traces for {} must be a non-empty list of checkout-relative paths without '..'".format(profile)
            )
        traces[profile] = tuple(paths)
    return Manifest(entries=entries, seconds=seconds, default_seconds=default_seconds, traces=traces)


def load_manifest(path: Path) -> Manifest:
    """Load and validate the manifest at ``path``."""
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError("manifest {} is not valid JSON: {}".format(path, exc)) from exc
    return parse_manifest(payload)


def expectation_for(
    manifest: Manifest,
    profile: str,
    force_mode: Optional[str] = None,
) -> Expectation:
    """Return what ``profile`` is expected to do in the mode it will run in.

    Without a manifest entry a profile runs with ``--quick`` and passes.  A
    forced mode other than the entry's own has no recorded outcome, so the
    run is compared with a pass.
    """
    entry = manifest.entries.get(profile)
    mode = force_mode or (entry.mode if entry is not None else "quick")
    if entry is not None and entry.mode == mode:
        return entry
    return Expectation(mode=mode, outcomes=(PASS_OUTCOME,), listed=False)


def compare_outcome(outcome: Outcome, expectation: Expectation) -> Optional[str]:
    """Return why ``outcome`` differs from ``expectation``, or ``None`` when it matches."""
    if outcome in expectation.outcomes:
        return None
    flag = "with --quick" if expectation.mode == "quick" else "without --quick"
    if not expectation.listed:
        if outcome.time_limit_expired:
            return "does not finish {} within the time limit".format(flag)
        return "does not pass {} and has no manifest entry for that mode: {}".format(
            flag, outcome.describe()
        )
    if outcome.is_pass and expectation.mode == "quick":
        return "passes with --quick: remove its manifest entry"
    return "differs from its manifest entry: {}; expected {}".format(
        outcome.describe(),
        " or ".join(expected.describe() for expected in expectation.outcomes),
    )


# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AuditRequest:
    """One profile run: what to audit, how, and where the report goes."""

    repo_root: Path
    profile: str
    mode: str
    report_path: Path
    renode_test: Optional[str]
    workers: int
    time_limit_s: float
    traces: Tuple[str, ...] = ()


def audit_command(request: AuditRequest) -> List[str]:
    command = [
        sys.executable,
        str(Path(request.repo_root) / "scripts" / "audit_bootloader.py"),
        "--profile",
        request.profile,
        "--output",
        str(request.report_path),
        "--workers",
        str(request.workers),
    ]
    if request.renode_test:
        command.extend(["--renode-test", request.renode_test])
    if request.mode == "quick":
        command.append("--quick")
    for trace in request.traces:
        command.extend(["--trace", str(request.repo_root / trace)])
    return command


def run_audit(request: AuditRequest) -> Optional[int]:
    """Audit one profile and return its exit status, or ``None`` past the time limit.

    The audit starts in its own session.  Past the limit it is sent SIGTERM,
    which the audit answers by stopping its Renode processes, then killed with
    whatever process groups it registered.
    """
    env = os.environ.copy()
    registry_dir = Path(tempfile.mkdtemp(prefix="tardigrade_pgids_"))
    env[PGID_REGISTRY_ENV] = str(registry_dir)
    process = subprocess.Popen(
        audit_command(request),
        cwd=str(request.repo_root),
        env=env,
        start_new_session=True,
    )
    try:
        try:
            return process.wait(timeout=request.time_limit_s)
        except subprocess.TimeoutExpired:
            pass
        _signal_process_group(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=_TERMINATE_GRACE_S)
        except subprocess.TimeoutExpired:
            _signal_process_group(process.pid, signal.SIGKILL)
            process.wait()
        return None
    finally:
        if process.poll() is None:
            # Interrupted while waiting: do not leave the audit running.
            _signal_process_group(process.pid, signal.SIGKILL)
            process.wait()
        terminate_registered_process_groups(registry_dir, grace_s=2.0)
        shutil.rmtree(registry_dir, ignore_errors=True)


def _signal_process_group(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def report_path_for(results_dir: Path, profile: str) -> Path:
    return Path(results_dir) / (profile.replace("/", "__") + ".json")


def select_profiles(
    discovered: Sequence[str],
    manifest: Manifest,
    *,
    only: Sequence[str] = (),
    shard: Optional[Tuple[int, int]] = None,
    max_profiles: int = 0,
) -> List[str]:
    """Return the profiles this invocation runs, in discovery order.

    Shards are balanced by the runtimes the manifest records, so each of the
    ``N`` shards of ``K/N`` carries about the same measured seconds.
    """
    selected = list(discovered)
    if only:
        unknown = sorted(set(only) - set(discovered))
        if unknown:
            raise ValueError(
                "not a tracked runnable profile: {}".format(", ".join(unknown))
            )
        wanted = set(only)
        selected = [profile for profile in selected if profile in wanted]
    if shard is not None:
        shard_index, shard_total = shard
        selected = partition_test_files(
            selected,
            shard_total,
            file_costs=manifest.seconds,
            default_cost_s=manifest.default_seconds,
        )[shard_index - 1]
    if max_profiles > 0:
        selected = selected[:max_profiles]
    return selected


def run_sweep(
    *,
    repo_root: Path,
    profiles: Sequence[str],
    manifest: Manifest,
    results_dir: Path,
    renode_test: Optional[str] = None,
    workers: int = DEFAULT_WORKERS,
    time_limit_s: float = DEFAULT_TIME_LIMIT_S,
    force_mode: Optional[str] = None,
    stale_entries: Sequence[str] = (),
    github_groups: bool = False,
    summary_path: Optional[Path] = None,
    provenance: Optional[Mapping[str, Any]] = None,
    audit: Optional[Callable[[AuditRequest], Optional[int]]] = None,
    clock: Callable[[], float] = time.monotonic,
    emit: Callable[[str], None] = print,
) -> Dict[str, Any]:
    """Run ``profiles`` and return the summary of what each did.

    ``stale_entries`` names manifest entries that no tracked runnable profile
    carries; each counts as a mismatch.  ``github_groups`` folds each audit's
    own output into a GitHub Actions log group.  The summary, with the
    ``provenance`` fields added, is written to ``summary_path`` after every
    profile, so a run that is cut short leaves what it measured.  ``audit``
    runs one profile and returns its exit status, or ``None`` when it passed
    the time limit; it is :func:`run_audit` unless given.
    """
    audit = audit or run_audit
    results_dir = Path(results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    rows: List[Dict[str, Any]] = []

    def _summarize() -> Dict[str, Any]:
        summary = {
            "version": SUMMARY_VERSION,
            **dict(provenance or {}),
            "time_limit_s": time_limit_s,
            "workers": workers,
            "force_mode": force_mode,
            "selected": len(profiles),
            "profiles": rows,
            "stale_manifest_entries": sorted(stale_entries),
            "mismatches": sum(1 for row in rows if not row["matched"])
            + len(stale_entries),
        }
        if summary_path is not None:
            write_summary(summary_path, summary)
        return summary

    for index, profile in enumerate(profiles, start=1):
        expectation = expectation_for(manifest, profile, force_mode)
        report_path = report_path_for(results_dir, profile)
        try:
            report_path.unlink()
        except FileNotFoundError:
            pass
        request = AuditRequest(
            repo_root=Path(repo_root),
            profile=profile,
            mode=expectation.mode,
            report_path=report_path,
            renode_test=renode_test,
            workers=workers,
            time_limit_s=time_limit_s,
            traces=manifest.traces.get(profile, ()),
        )
        if github_groups:
            emit("::group::{}".format(profile))
        started = clock()
        exit_status = audit(request)
        seconds = round(clock() - started, 1)
        if github_groups:
            emit("::endgroup::")
        # A run stopped at its time limit has no outcome but that.
        report = None if exit_status is None else read_report(report_path)
        outcome = outcome_of_run(exit_status, report)
        why = compare_outcome(outcome, expectation)
        row = {
            "profile": profile,
            "mode": expectation.mode,
            "seconds": seconds,
            **outcome.to_json(),
            "time_limit_expired": outcome.time_limit_expired,
            "verdict": report.get("verdict") if report is not None else None,
            "observed": describe_run(outcome, report),
            "listed": expectation.listed,
            "expected": [expected.to_json() for expected in expectation.outcomes],
            "matched": why is None,
            "why": why or "",
        }
        rows.append(row)
        emit(
            "[{}/{}] {} {} {:.0f}s {}: {}".format(
                index,
                len(profiles),
                "ok" if why is None else "MISMATCH",
                expectation.mode,
                seconds,
                profile,
                why or _matched_text(outcome, expectation),
            )
        )
        _summarize()
    summary = _summarize()
    _emit_mismatch_table(summary, emit)
    return summary


def _matched_text(outcome: Outcome, expectation: Expectation) -> str:
    if outcome.is_pass:
        return "passes"
    return "{} as listed ({})".format(outcome.describe(), expectation.observed)


def _emit_mismatch_table(summary: Mapping[str, Any], emit: Callable[[str], None]) -> None:
    rows = [row for row in summary["profiles"] if not row["matched"]]
    stale = list(summary["stale_manifest_entries"])
    total = len(summary["profiles"])
    if not rows and not stale:
        emit("All {} profile(s) match their expectation.".format(total))
        return
    emit("")
    emit(
        "{} of {} profile(s) differ from their expectation:".format(len(rows), total)
    )
    width = max((len(row["profile"]) for row in rows), default=0)
    for row in rows:
        emit(
            "  {}  {:<5}  {}".format(row["profile"].ljust(width), row["mode"], row["why"])
        )
        if row.get("verdict"):
            emit("  {}         verdict: {}".format(" " * width, row["verdict"]))
    for profile in stale:
        emit(
            "  {}: manifest entry names no tracked runnable profile: remove it".format(
                profile
            )
        )


def write_summary(path: Path, summary: Mapping[str, Any]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


# ---------------------------------------------------------------------------
# Writing the manifest from summaries
# ---------------------------------------------------------------------------


def _summary_rows(path: Path) -> List[Dict[str, Any]]:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError("summary {} is not valid JSON: {}".format(path, exc)) from exc
    if not isinstance(payload, dict) or payload.get("version") != SUMMARY_VERSION:
        raise ManifestError(
            "{} is not a version {} sweep summary".format(path, SUMMARY_VERSION)
        )
    rows = payload.get("profiles")
    if not isinstance(rows, list):
        raise ManifestError("summary {} has no profiles list".format(path))
    for row in rows:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("profile"), str)
            or row.get("mode") not in MODES
            or not isinstance(row.get("observed"), str)
        ):
            raise ManifestError("summary {} has a malformed profile row".format(path))
        seconds = row.get("seconds")
        if (
            isinstance(seconds, bool)
            or not isinstance(seconds, (int, float))
            or not math.isfinite(seconds)
            or seconds < 0
        ):
            raise ManifestError(
                "summary {} row {} has no measured seconds".format(path, row["profile"])
            )
    return rows


def _entry_json(mode: str, outcomes: Sequence[Outcome], observed: str) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"mode": mode, **outcomes[0].to_json()}
    if len(outcomes) > 1:
        entry["unstable_outcomes"] = [other.to_json() for other in outcomes[1:]]
    entry["observed"] = observed
    return entry


def _expectation_json(expectation: Expectation) -> Dict[str, Any]:
    return _entry_json(expectation.mode, expectation.outcomes, expectation.observed)


def build_manifest(
    summary_rows: Sequence[Mapping[str, Any]],
    existing: Manifest,
    discovered: Sequence[str],
) -> Dict[str, Any]:
    """Return the manifest document for the measured runs in ``summary_rows``.

    For each tracked runnable profile the rows hold what it did, per mode:

    - it passes every ``--quick`` run: no entry;
    - otherwise it passes every run without ``--quick``: ``mode: full``;
    - otherwise its ``--quick`` outcome is recorded, and when the runs
      disagree every outcome seen is kept under ``unstable_outcomes``.

    A profile the rows do not cover keeps the entry it has.  Runtimes come
    from the rows of the mode the profile will run in.
    """
    seen: Dict[str, Dict[str, List[Tuple[Outcome, str, float]]]] = {}
    for row in summary_rows:
        outcome = _parse_outcome(
            {key: value for key, value in row.items() if key in _OUTCOME_KEYS},
            "summary row {}".format(row["profile"]),
        )
        seen.setdefault(row["profile"], {}).setdefault(row["mode"], []).append(
            (outcome, row["observed"], float(row["seconds"]))
        )

    profiles: Dict[str, Any] = {}
    seconds: Dict[str, Any] = {}
    for profile in sorted(discovered):
        current = existing.entries.get(profile)
        runs = seen.get(profile, {})
        quick = _distinct_outcomes(runs.get("quick", []))
        full = _distinct_outcomes(runs.get("full", []))
        quick_passes = bool(quick) and all(outcome.is_pass for outcome, _ in quick)
        full_passes = bool(full) and all(outcome.is_pass for outcome, _ in full)
        entry: Optional[Dict[str, Any]]
        if quick_passes:
            entry = None
        elif full_passes and (quick or current is not None):
            entry = _entry_json("full", [PASS_OUTCOME], "passes only without --quick")
        elif quick:
            entry = _unstable_entry("quick", quick)
        elif full and current is not None and current.mode == "full":
            raise ManifestError(
                "{} no longer passes without --quick and the summaries hold no "
                "--quick run of it: run it with --force-mode quick".format(profile)
            )
        else:
            entry = _expectation_json(current) if current is not None else None
        if entry is not None:
            profiles[profile] = entry
        mode = entry["mode"] if entry is not None else "quick"
        measured = [run[2] for run in runs.get(mode, [])]
        recorded = existing.seconds.get(profile)
        if measured:
            seconds[profile] = _settled_seconds(max(measured), recorded)
        elif recorded is not None:
            seconds[profile] = _plain_number(recorded)
    document = {
        "version": MANIFEST_VERSION,
        "default_seconds": _plain_number(existing.default_seconds),
        "profiles": profiles,
        "seconds": seconds,
    }
    if existing.traces:
        document["traces"] = {
            profile: list(existing.traces[profile])
            for profile in sorted(set(discovered) & set(existing.traces))
        }
    return document


def _distinct_outcomes(
    runs: Sequence[Tuple[Outcome, str, float]],
) -> List[Tuple[Outcome, str]]:
    """Return each distinct outcome with its text, non-passing outcomes first."""
    distinct: Dict[Outcome, str] = {}
    for outcome, observed, _seconds in runs:
        distinct.setdefault(outcome, observed)
    return sorted(
        distinct.items(), key=lambda item: (item[0].is_pass, item[0].sort_key())
    )


def _unstable_entry(mode: str, outcomes: Sequence[Tuple[Outcome, str]]) -> Dict[str, Any]:
    texts: List[str] = []
    for _outcome, observed in outcomes:
        if observed not in texts:
            texts.append(observed)
    return _entry_json(mode, [outcome for outcome, _ in outcomes], " or ".join(texts))


def _plain_number(value: float) -> Any:
    return int(value) if float(value).is_integer() else value


def _settled_seconds(measured: float, recorded: Optional[float]) -> Any:
    """Return the runtime to record: the old one when the new one confirms it."""
    if recorded is not None and abs(measured - recorded) <= max(
        _SECONDS_KEEP_ABSOLUTE, _SECONDS_KEEP_FRACTION * recorded
    ):
        return _plain_number(recorded)
    return max(1, int(round(measured)))


def write_manifest(path: Path, document: Mapping[str, Any]) -> None:
    parse_manifest(json.loads(json.dumps(document)))
    Path(path).write_text(
        json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def sweep_counts(discovered: Sequence[str], manifest: Manifest) -> Dict[str, int]:
    """Return how many profiles the sweep runs and how they divide.

    ``quick_pass`` profiles pass as shipped with ``--quick``; ``full_pass``
    ones are listed as passing without it; ``other`` ones are listed with
    what they report instead.
    """
    listed = [profile for profile in discovered if profile in manifest.entries]
    full_pass = sum(
        1
        for profile in listed
        if manifest.entries[profile].mode == "full"
        and manifest.entries[profile].outcomes == (PASS_OUTCOME,)
    )
    return {
        "run": len(discovered),
        "quick_pass": len(discovered) - len(listed),
        "full_pass": full_pass,
        "other": len(listed) - full_pass,
    }


def _positive_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number of seconds") from exc
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return seconds


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run the tracked profiles and compare each outcome with the sweep manifest."
        ),
    )
    parser.add_argument(
        "--manifest",
        default=DEFAULT_MANIFEST,
        help="Sweep manifest, relative to the repository root (default: %(default)s).",
    )
    parser.add_argument(
        "--shard",
        default=None,
        metavar="K/N",
        help="Run shard K of N; shards are balanced by the manifest's runtimes.",
    )
    parser.add_argument(
        "--profile",
        action="append",
        default=[],
        metavar="PATH",
        help="Run only this tracked profile (repeatable; repository-relative path).",
    )
    parser.add_argument(
        "--max-profiles",
        type=int,
        default=0,
        help="Run at most this many of the selected profiles (0 = all).",
    )
    parser.add_argument(
        "--force-mode",
        choices=MODES,
        default=None,
        help=(
            "Run every selected profile in this mode instead of its manifest mode, "
            "to measure it; a profile listed in the other mode is compared with a pass."
        ),
    )
    parser.add_argument("--renode-test", default=None, help="Path to renode-test.")
    parser.add_argument(
        "--results-dir",
        default=DEFAULT_RESULTS_DIR,
        help="Directory for the audit reports and the summary (default: %(default)s).",
    )
    parser.add_argument(
        "--summary",
        default=None,
        help="Summary path (default: summary.json or summary-shard-K-of-N.json in --results-dir).",
    )
    parser.add_argument(
        "--time-limit-s",
        type=_positive_seconds,
        default=DEFAULT_TIME_LIMIT_S,
        help="Wall-clock limit for one profile, in seconds (default: %(default)s).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help="Value passed to each audit's --workers (default: %(default)s).",
    )
    parser.add_argument(
        "--github-groups",
        action="store_true",
        help="Fold each audit's output into a GitHub Actions log group.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="Print the selected profiles with their mode and exit.",
    )
    parser.add_argument(
        "--write-manifest",
        nargs="+",
        default=None,
        metavar="SUMMARY",
        help=(
            "Write --manifest from the summaries of earlier runs instead of running "
            "profiles; profiles the summaries do not cover keep their entry."
        ),
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    manifest_path = Path(args.manifest)
    if not manifest_path.is_absolute():
        manifest_path = REPO_ROOT / manifest_path
    try:
        manifest = load_manifest(manifest_path) if manifest_path.exists() else EMPTY_MANIFEST
        discovered = discover_runnable_profiles(REPO_ROOT)

        if args.write_manifest is not None:
            rows: List[Dict[str, Any]] = []
            for summary_path in args.write_manifest:
                rows.extend(_summary_rows(Path(summary_path)))
            unknown = sorted({row["profile"] for row in rows} - set(discovered))
            if unknown:
                print(
                    "ignoring summary rows for profiles the sweep does not run: {}".format(
                        ", ".join(unknown)
                    ),
                    file=sys.stderr,
                )
            document = build_manifest(rows, manifest, discovered)
            write_manifest(manifest_path, document)
            counts = sweep_counts(discovered, parse_manifest(document))
            print(
                "Wrote {}: {} profiles run, {} pass with --quick, {} pass only "
                "without it, {} listed with another outcome.".format(
                    manifest_path,
                    counts["run"],
                    counts["quick_pass"],
                    counts["full_pass"],
                    counts["other"],
                )
            )
            return 0

        unknown_traces = sorted(set(manifest.traces) - set(discovered))
        if unknown_traces:
            raise ManifestError(
                "manifest traces for {} require a tracked runnable profile".format(
                    ", ".join(unknown_traces)
                )
            )
        shard = parse_shard_spec(args.shard) if args.shard else None
        selected = select_profiles(
            discovered,
            manifest,
            only=args.profile,
            shard=shard,
            max_profiles=args.max_profiles,
        )
    except (ManifestError, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2

    if args.list:
        for profile in selected:
            print("{} {}".format(expectation_for(manifest, profile, args.force_mode).mode, profile))
        return 0

    results_dir = Path(args.results_dir)
    if not results_dir.is_absolute():
        results_dir = REPO_ROOT / results_dir
    if args.summary:
        summary_path = Path(args.summary)
    elif shard is not None:
        summary_path = results_dir / "summary-shard-{}-of-{}.json".format(*shard)
    else:
        summary_path = results_dir / "summary.json"

    summary = run_sweep(
        repo_root=REPO_ROOT,
        profiles=selected,
        manifest=manifest,
        results_dir=results_dir,
        renode_test=args.renode_test,
        workers=args.workers,
        time_limit_s=args.time_limit_s,
        force_mode=args.force_mode,
        stale_entries=sorted((set(manifest.entries) | set(manifest.traces)) - set(discovered)),
        github_groups=args.github_groups,
        summary_path=summary_path,
        provenance={
            "shard": args.shard,
            "commit": subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=str(REPO_ROOT), text=True
            ).strip(),
        },
        emit=lambda line: print(line, flush=True),
    )
    print("Summary written to {}".format(summary_path), flush=True)
    return 1 if summary["mismatches"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
