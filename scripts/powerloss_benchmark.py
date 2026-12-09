#!/usr/bin/env python3
# Copyright (c) 2026
# SPDX-License-Identifier: Apache-2.0
"""Benchmark of known power-loss bugs across open-source firmware bootloaders.

Loads declarative benchmark entries under ``benchmark/<entry_id>/entry.yaml``,
validates their schema and profile references (refusing any per-entry fault
windows, quick subsets, hand-picked multi-cut pairs, or non-uniform search
limits), executes broken and fixed builds under the default single-cut
fault search and recovery-state search, and scores each entry:

- whether the bug was found (broken build fails at a point where fixed passes,
  with the expected failure class and boot outcome),
- boots to first failing point and total search boots,
- wall-clock execution time,
- whether the uniform search limit stopped the run,
- unreproducible entries listed explicitly with their documented root cause.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import datetime as dt
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    import yaml
except ImportError:
    yaml = None  # type: ignore[assignment]

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from fault_classification import (  # noqa: E402
    _effective_boot_result,
    classify_failure_class,
    result_is_infrastructure_error,
    result_is_timeout,
    result_issue_reasons,
)
from profile_loader import ProfileConfig, ProfileError, load_profile  # noqa: E402


BENCHMARK_SCHEMA_VERSION = 1
ENTRY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

STANDARD_SEARCH_MODES: Tuple[str, ...] = (
    "default",
    "recovery_state_search",
    "coverage_guided",
    "best_first",
)
# Benchmark state-search mode -> required phase2_fault.state_search.order.
STATE_SEARCH_MODE_ORDERS: Dict[str, str] = {
    "recovery_state_search": "breadth_first",
    "coverage_guided": "coverage_guided",
    "best_first": "best_first",
}
ALL_SEARCH_MODES: Tuple[str, ...] = STANDARD_SEARCH_MODES

# Uniform search limits applied identically across all benchmark entries and
# all state-search modes. Each build's search is split into
# UNIFORM_STATE_SEARCH_SHARD_COUNT shards that run concurrently, giving every
# build the same 30-minute wall budget while using four host cores. NuttX state
# search is excluded from the scoring round because each of its shards can
# consume roughly 40 GiB. The per-shard state cap bounds retained recovery
# snapshots as well as work; either limit may stop a search.
UNIFORM_DEFAULT_MAX_SEARCH_BOOTS = 1000
UNIFORM_STATE_SEARCH_MAX_CUTS = 2
UNIFORM_STATE_SEARCH_MAX_NEW_STATES = 64
UNIFORM_STATE_SEARCH_MAX_WALL_TIME_S = 1800.0
UNIFORM_STATE_SEARCH_SHARD_COUNT = 4
UNIFORM_STATE_SEARCH_MAX_PARALLEL_SHARDS = 4
UNIFORM_STATE_SEARCH_FAULT_TYPES: Tuple[str, ...] = (
    "power_loss",
    "interrupted_erase",
)
UNIFORM_PROFILE_TIMEOUT_S = 3600

VALID_REFERENCE_KINDS = frozenset({"issue", "pr", "commit"})
VALID_FAILURE_CLASSES = frozenset(
    {
        "unrecoverable",
        "wrong_image",
        "semantic_assertion",
        "invariant_violation",
        "silent_corruption",
        "rollback_accepted",
        "toctou_corruption",
        "recovered_after_failure",
    }
)
VALID_BOOT_OUTCOMES = frozenset(
    {
        "no_boot",
        "hard_fault",
        "wrong_image",
        "success",
        "wrong_pc",
        "misaligned_vtor",
        "config_crash",
        "config_lost",
        "memory_checks_unmet",
        "rollback_accepted",
        "toctou_corruption",
    }
)
VALID_MATCH_KEYS = frozenset(
    {
        "cut_chain",
        "cut_index",
        "cut_address",
        "control",
    }
)

TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "id",
        "project",
        "bug",
        "commits",
        "build",
        "profiles",
        "oracle",
        "notes",
    }
)
PROJECT_KEYS = frozenset({"name", "repository", "component", "target_board"})
BUG_KEYS = frozenset({"title", "summary", "references"})
REFERENCE_KEYS = frozenset({"kind", "id", "url"})
COMMITS_KEYS = frozenset({"broken", "fixed", "environment"})
ENV_COMMIT_KEYS = frozenset({"name", "repository", "commit"})
BUILD_KEYS = frozenset(
    {
        "reproducible",
        "script",
        "command",
        "broken_assets",
        "fixed_assets",
        "unreproducible_reason",
    }
)
PROFILE_MODE_KEYS = frozenset({"broken", "fixed", "quick", "description"})
ORACLE_KEYS = frozenset(
    {
        "expected_failure_class",
        "expected_boot_outcomes",
        "expected_issue_reasons",
        "match_on",
        "description",
    }
)


class BenchmarkError(ValueError):
    """Raised when a benchmark entry manifest or report is invalid."""


@dataclasses.dataclass(frozen=True)
class BugReference:
    kind: str
    id: str
    url: str

    def to_dict(self) -> Dict[str, str]:
        return {"kind": self.kind, "id": self.id, "url": self.url}


@dataclasses.dataclass(frozen=True)
class EnvironmentCommit:
    name: str
    repository: str
    commit: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "name": self.name,
            "repository": self.repository,
            "commit": self.commit,
        }


@dataclasses.dataclass(frozen=True)
class ModeProfiles:
    mode: str
    broken: str
    fixed: str
    quick: bool = False
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "broken": self.broken,
            "fixed": self.fixed,
            "quick": self.quick,
            "description": self.description,
        }


@dataclasses.dataclass(frozen=True)
class BenchmarkOracle:
    expected_failure_class: str
    expected_boot_outcomes: Tuple[str, ...]
    expected_issue_reasons: Tuple[str, ...]
    match_on: Tuple[str, ...]
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "expected_failure_class": self.expected_failure_class,
            "expected_boot_outcomes": list(self.expected_boot_outcomes),
            "expected_issue_reasons": list(self.expected_issue_reasons),
            "match_on": list(self.match_on),
            "description": self.description,
        }


@dataclasses.dataclass(frozen=True)
class BenchmarkEntry:
    schema_version: int
    id: str
    manifest_path: Path
    project_name: str
    project_repository: str
    project_component: str
    target_board: str
    bug_title: str
    bug_summary: str
    references: Tuple[BugReference, ...]
    broken_commit: str
    fixed_commit: str
    environment_commits: Tuple[EnvironmentCommit, ...]
    reproducible: bool
    build_script: str
    build_command: str
    broken_assets: Tuple[str, ...]
    fixed_assets: Tuple[str, ...]
    unreproducible_reason: Optional[str]
    profiles: Dict[str, ModeProfiles]
    oracle: BenchmarkOracle
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "id": self.id,
            "manifest_path": str(self.manifest_path),
            "project": {
                "name": self.project_name,
                "repository": self.project_repository,
                "component": self.project_component,
                "target_board": self.target_board,
            },
            "bug": {
                "title": self.bug_title,
                "summary": self.bug_summary,
                "references": [ref.to_dict() for ref in self.references],
            },
            "commits": {
                "broken": self.broken_commit,
                "fixed": self.fixed_commit,
                "environment": [
                    env.to_dict() for env in self.environment_commits
                ],
            },
            "build": {
                "reproducible": self.reproducible,
                "script": self.build_script,
                "command": self.build_command,
                "broken_assets": list(self.broken_assets),
                "fixed_assets": list(self.fixed_assets),
                "unreproducible_reason": self.unreproducible_reason,
            },
            "profiles": {
                mode: cfg.to_dict() for mode, cfg in self.profiles.items()
            },
            "oracle": self.oracle.to_dict(),
            "notes": self.notes,
        }


def uniform_limits_dict() -> Dict[str, Any]:
    """Return the uniform search limit rule applied identically to all entries."""
    state_search_common = {
        "first_cut_mode": "all",
        "first_fault_types": list(UNIFORM_STATE_SEARCH_FAULT_TYPES),
        "fault_types": list(UNIFORM_STATE_SEARCH_FAULT_TYPES),
        "max_cuts": UNIFORM_STATE_SEARCH_MAX_CUTS,
        "max_new_states_per_shard": UNIFORM_STATE_SEARCH_MAX_NEW_STATES,
        "max_new_states_per_build": (
            UNIFORM_STATE_SEARCH_MAX_NEW_STATES * UNIFORM_STATE_SEARCH_SHARD_COUNT
        ),
        "max_wall_time_s_per_shard": UNIFORM_STATE_SEARCH_MAX_WALL_TIME_S,
        "max_wall_time_s_per_build": round(
            math.ceil(
                UNIFORM_STATE_SEARCH_SHARD_COUNT
                / UNIFORM_STATE_SEARCH_MAX_PARALLEL_SHARDS
            )
            * UNIFORM_STATE_SEARCH_MAX_WALL_TIME_S,
            3,
        ),
        "shard_count": UNIFORM_STATE_SEARCH_SHARD_COUNT,
        "max_parallel_shards": UNIFORM_STATE_SEARCH_MAX_PARALLEL_SHARDS,
        "max_wall_time_s_per_entry_mode": round(
            2.0
            * math.ceil(
                UNIFORM_STATE_SEARCH_SHARD_COUNT
                / UNIFORM_STATE_SEARCH_MAX_PARALLEL_SHARDS
            )
            * UNIFORM_STATE_SEARCH_MAX_WALL_TIME_S,
            3,
        ),
        "address_ranges": [],
    }
    return {
        "default": {
            "max_search_boots_per_build": UNIFORM_DEFAULT_MAX_SEARCH_BOOTS,
            "max_wall_time_s_per_build": UNIFORM_PROFILE_TIMEOUT_S,
        },
        "recovery_state_search": {
            **state_search_common,
            "order": "breadth_first",
        },
        "coverage_guided": {
            **state_search_common,
            "order": "coverage_guided",
            "recovery_coverage_enabled": True,
            "determinism_preflight": 1,
        },
        "best_first": {
            **state_search_common,
            "order": "best_first",
            "recovery_coverage_enabled": False,
        },
    }


def _reject_unknown_keys(
    mapping: Mapping[str, Any],
    allowed: frozenset[str],
    context: str,
) -> None:
    unknown = sorted(set(mapping.keys()) - allowed)
    if unknown:
        raise BenchmarkError(
            "{}: unknown field(s): {}".format(context, ", ".join(unknown))
        )


def _require_mapping(value: Any, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise BenchmarkError("{}: expected mapping".format(context))
    return value


def _require_nonempty_str(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BenchmarkError("{}: expected non-empty string".format(context))
    return value.strip()


def _require_bool(value: Any, context: str) -> bool:
    if not isinstance(value, bool):
        raise BenchmarkError("{}: expected boolean".format(context))
    return value


def _require_commit_sha(value: Any, context: str) -> str:
    sha = _require_nonempty_str(value, context).lower()
    if not COMMIT_SHA_RE.fullmatch(sha):
        raise BenchmarkError(
            "{}: expected 40-character lowercase hexadecimal commit SHA, got {!r}".format(
                context, value
            )
        )
    return sha


def _validate_repo_relative_path(
    raw_path: Any,
    repo_root: Path,
    context: str,
    *,
    must_exist: bool = True,
) -> str:
    rel = _require_nonempty_str(raw_path, context)
    path_obj = Path(rel)
    if path_obj.is_absolute() or ".." in path_obj.parts:
        raise BenchmarkError(
            "{}: path {!r} must be relative to the repository root without '..'".format(
                context, rel
            )
        )
    resolved = (repo_root / path_obj).resolve()
    try:
        resolved.relative_to(repo_root.resolve())
    except ValueError as exc:
        raise BenchmarkError(
            "{}: path {!r} escapes repository root".format(context, rel)
        ) from exc
    if must_exist and not resolved.is_file():
        raise BenchmarkError(
            "{}: referenced file does not exist: {}".format(context, rel)
        )
    return rel


def _validate_mode_profile_semantics(
    mode: str,
    role: str,
    profile_rel: str,
    repo_root: Path,
    context: str,
) -> ProfileConfig:
    full_path = repo_root / profile_rel
    try:
        profile = load_profile(
            full_path,
            strict=True,
            strict_root=repo_root,
            repo_root=repo_root,
        )
    except (ProfileError, FileNotFoundError, OSError) as exc:
        raise BenchmarkError(
            "{} ({}): failed to load profile {!r}: {}".format(
                context, role, profile_rel, exc
            )
        ) from exc

    fs = profile.fault_sweep
    max_writes = fs.max_writes
    if not (isinstance(max_writes, str) and max_writes.strip().lower() == "auto"):
        raise BenchmarkError(
            "{} ({}): profile {!r} must set fault_sweep.max_writes to 'auto' "
            "so the search covers the whole calibration trace (got {!r})".format(
                context, role, profile_rel, max_writes
            )
        )
    if fs.calibration_stop and fs.calibration_stop.address is not None:
        raise BenchmarkError(
            "{} ({}): profile {!r} must not set fault_sweep.calibration_stop.address".format(
                context, role, profile_rel
            )
        )

    p2 = fs.phase2_fault
    state_search_enabled = bool(p2 and p2.state_search and p2.state_search.enabled)
    has_pairs_or_chains = bool(p2 and p2.enabled and (p2.pairs or p2.chains))

    if has_pairs_or_chains:
        raise BenchmarkError(
            "{} ({}): benchmark profile {!r} must not declare explicit "
            "phase2_fault.pairs or phase2_fault.chains".format(
                context, role, profile_rel
            )
        )

    if mode == "default":
        if state_search_enabled:
            raise BenchmarkError(
                "{} ({}): default search profile {!r} must not enable "
                "phase2_fault.state_search".format(context, role, profile_rel)
            )
        if getattr(fs, "heuristic_config", None) is not None:
            raise BenchmarkError(
                "{} ({}): default search profile {!r} must not override "
                "per-entry heuristic_config windows".format(
                    context, role, profile_rel
                )
            )
    elif mode in STATE_SEARCH_MODE_ORDERS:
        if not state_search_enabled:
            raise BenchmarkError(
                "{} ({}): {} profile {!r} must enable "
                "fault_sweep.phase2_fault.state_search.enabled".format(
                    context, role, mode, profile_rel
                )
            )
        ss = p2.state_search
        expected_order = STATE_SEARCH_MODE_ORDERS[mode]
        actual_order = getattr(ss, "order", "breadth_first")
        if actual_order != expected_order:
            raise BenchmarkError(
                "{} ({}): {} profile {!r} must set "
                "phase2_fault.state_search.order to {!r} (got {!r})".format(
                    context,
                    role,
                    mode,
                    profile_rel,
                    expected_order,
                    actual_order,
                )
            )
        if mode == "coverage_guided":
            rcov = getattr(fs, "recovery_coverage", None)
            if not (rcov is not None and bool(getattr(rcov, "enabled", False))):
                raise BenchmarkError(
                    "{} ({}): coverage_guided profile {!r} must enable "
                    "fault_sweep.recovery_coverage.enabled".format(
                        context, role, profile_rel
                    )
                )
        if mode == "best_first":
            rcov = getattr(fs, "recovery_coverage", None)
            if rcov is not None and bool(getattr(rcov, "enabled", False)):
                raise BenchmarkError(
                    "{} ({}): best_first profile {!r} must not enable "
                    "fault_sweep.recovery_coverage (coverage_guided is the "
                    "coverage-assisted mode)".format(context, role, profile_rel)
                )
            hints = []
            if getattr(profile, "metadata_fault_regions", None):
                hints.append("metadata_fault_regions")
            heuristic = getattr(fs, "heuristic_config", None)
            if heuristic is not None and getattr(heuristic, "critical_regions", None):
                hints.append("fault_sweep.heuristic.critical_regions")
            if hints:
                raise BenchmarkError(
                    "{} ({}): best_first profile {!r} must not add per-entry "
                    "region hints ({})".format(
                        context, role, profile_rel, ", ".join(hints)
                    )
                )
        # Make the coverage mode's mandatory recording-parity sample explicit
        # and uniform; the other state-search modes run without a preflight.
        expected_preflight = 1 if mode == "coverage_guided" else 0
        observed_preflight = getattr(ss, "determinism_preflight", 0)
        if (
            mode == "coverage_guided"
            and not getattr(ss, "determinism_preflight_explicit", True)
        ) or observed_preflight != expected_preflight:
            raise BenchmarkError(
                "{} ({}): {} profile {!r} must set "
                "phase2_fault.state_search.determinism_preflight to {} "
                "(got {})".format(
                    context,
                    role,
                    mode,
                    profile_rel,
                    expected_preflight,
                    "omitted"
                    if (
                        mode == "coverage_guided"
                        and not getattr(ss, "determinism_preflight_explicit", True)
                    )
                    else observed_preflight,
                )
            )
        if ss.first_cut_mode != "all" or ss.first_cut_ranges:
            raise BenchmarkError(
                "{} ({}): {} profile {!r} must set "
                "phase2_fault.state_search.first_cuts.mode to 'all' without "
                "per-entry ranges (got mode={!r}, ranges={!r})".format(
                    context,
                    role,
                    mode,
                    profile_rel,
                    ss.first_cut_mode,
                    ss.first_cut_ranges,
                )
            )
        if ss.address_ranges:
            raise BenchmarkError(
                "{} ({}): {} profile {!r} must not restrict "
                "phase2_fault.state_search.address_ranges (got {!r})".format(
                    context, role, mode, profile_rel, ss.address_ranges
                )
            )
        if getattr(ss, "plan_only", False):
            raise BenchmarkError(
                "{} ({}): {} profile {!r} must not set plan_only".format(
                    context, role, mode, profile_rel
                )
            )
        shard_count = getattr(ss, "shard_count", 1)
        shard_index = getattr(ss, "shard_index", 0)
        if shard_count != UNIFORM_STATE_SEARCH_SHARD_COUNT or shard_index != 0:
            raise BenchmarkError(
                "{} ({}): {} profile {!r} must set uniform "
                "phase2_fault.state_search.shard_count={} and leave shard_index "
                "at 0; the runner assigns shard indexes (got shard_count={}, "
                "shard_index={})".format(
                    context,
                    role,
                    mode,
                    profile_rel,
                    UNIFORM_STATE_SEARCH_SHARD_COUNT,
                    shard_count,
                    shard_index,
                )
            )
        if tuple(p2.first_fault_types) != UNIFORM_STATE_SEARCH_FAULT_TYPES or tuple(
            p2.fault_types
        ) != UNIFORM_STATE_SEARCH_FAULT_TYPES:
            raise BenchmarkError(
                "{} ({}): {} profile {!r} must use uniform "
                "first_fault_types and fault_types {} (got first_fault_types={!r}, "
                "fault_types={!r})".format(
                    context,
                    role,
                    mode,
                    profile_rel,
                    list(UNIFORM_STATE_SEARCH_FAULT_TYPES),
                    p2.first_fault_types,
                    p2.fault_types,
                )
            )
        if (
            ss.max_cuts != UNIFORM_STATE_SEARCH_MAX_CUTS
            or ss.max_new_states != UNIFORM_STATE_SEARCH_MAX_NEW_STATES
            or float(ss.max_wall_time_s) != float(UNIFORM_STATE_SEARCH_MAX_WALL_TIME_S)
        ):
            raise BenchmarkError(
                "{} ({}): {} profile {!r} must use uniform "
                "limits max_cuts={}, max_new_states={}, max_wall_time_s={:g} "
                "(got max_cuts={}, max_new_states={}, max_wall_time_s={:g})".format(
                    context,
                    role,
                    mode,
                    profile_rel,
                    UNIFORM_STATE_SEARCH_MAX_CUTS,
                    UNIFORM_STATE_SEARCH_MAX_NEW_STATES,
                    UNIFORM_STATE_SEARCH_MAX_WALL_TIME_S,
                    ss.max_cuts,
                    ss.max_new_states,
                    ss.max_wall_time_s,
                )
            )
    return profile


def load_benchmark_entry(
    manifest_path: str | Path,
    *,
    repo_root: Path = REPO_ROOT,
    validate_profiles: bool = True,
) -> BenchmarkEntry:
    """Load and validate a single ``benchmark/<entry_id>/entry.yaml`` file."""
    if yaml is None:
        raise BenchmarkError("PyYAML is required to load benchmark entries")
    path = Path(manifest_path).resolve()
    if not path.is_file():
        raise FileNotFoundError("Benchmark entry manifest not found: {}".format(path))

    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise BenchmarkError(
            "{}: failed to parse YAML: {}".format(path, exc)
        ) from exc

    data = _require_mapping(raw, str(path))
    _reject_unknown_keys(data, TOP_LEVEL_KEYS, str(path))

    schema_version = data.get("schema_version")
    if isinstance(schema_version, bool) or not isinstance(schema_version, int):
        raise BenchmarkError("{}: schema_version must be an integer".format(path))
    if schema_version != BENCHMARK_SCHEMA_VERSION:
        raise BenchmarkError(
            "{}: unsupported schema_version {} (expected {})".format(
                path, schema_version, BENCHMARK_SCHEMA_VERSION
            )
        )

    entry_id = _require_nonempty_str(data.get("id"), "{}.id".format(path))
    if not ENTRY_ID_RE.fullmatch(entry_id):
        raise BenchmarkError(
            "{}.id: invalid identifier {!r} (must match {})".format(
                path, entry_id, ENTRY_ID_RE.pattern
            )
        )
    if path.parent.name != entry_id:
        raise BenchmarkError(
            "{}.id: entry id {!r} must match directory name {!r}".format(
                path, entry_id, path.parent.name
            )
        )

    project = _require_mapping(data.get("project"), "{}.project".format(entry_id))
    _reject_unknown_keys(project, PROJECT_KEYS, "{}.project".format(entry_id))
    project_name = _require_nonempty_str(
        project.get("name"), "{}.project.name".format(entry_id)
    )
    project_repository = _require_nonempty_str(
        project.get("repository"), "{}.project.repository".format(entry_id)
    )
    project_component = _require_nonempty_str(
        project.get("component"), "{}.project.component".format(entry_id)
    )
    target_board = _require_nonempty_str(
        project.get("target_board"), "{}.project.target_board".format(entry_id)
    )

    bug = _require_mapping(data.get("bug"), "{}.bug".format(entry_id))
    _reject_unknown_keys(bug, BUG_KEYS, "{}.bug".format(entry_id))
    bug_title = _require_nonempty_str(
        bug.get("title"), "{}.bug.title".format(entry_id)
    )
    bug_summary = _require_nonempty_str(
        bug.get("summary"), "{}.bug.summary".format(entry_id)
    )
    refs_raw = bug.get("references")
    if not isinstance(refs_raw, list) or not refs_raw:
        raise BenchmarkError(
            "{}.bug.references: expected non-empty list".format(entry_id)
        )
    references: List[BugReference] = []
    for idx, ref_item in enumerate(refs_raw):
        ref_ctx = "{}.bug.references[{}]".format(entry_id, idx)
        ref_map = _require_mapping(ref_item, ref_ctx)
        _reject_unknown_keys(ref_map, REFERENCE_KEYS, ref_ctx)
        kind = _require_nonempty_str(ref_map.get("kind"), "{}.kind".format(ref_ctx))
        if kind not in VALID_REFERENCE_KINDS:
            raise BenchmarkError(
                "{}.kind: expected one of {}, got {!r}".format(
                    ref_ctx, sorted(VALID_REFERENCE_KINDS), kind
                )
            )
        ref_id = _require_nonempty_str(ref_map.get("id"), "{}.id".format(ref_ctx))
        ref_url = _require_nonempty_str(ref_map.get("url"), "{}.url".format(ref_ctx))
        references.append(BugReference(kind=kind, id=ref_id, url=ref_url))

    commits = _require_mapping(data.get("commits"), "{}.commits".format(entry_id))
    _reject_unknown_keys(commits, COMMITS_KEYS, "{}.commits".format(entry_id))
    broken_commit = _require_commit_sha(
        commits.get("broken"), "{}.commits.broken".format(entry_id)
    )
    fixed_commit = _require_commit_sha(
        commits.get("fixed"), "{}.commits.fixed".format(entry_id)
    )
    if broken_commit == fixed_commit:
        raise BenchmarkError(
            "{}.commits: broken and fixed commits must differ".format(entry_id)
        )
    env_raw = commits.get("environment") or []
    if not isinstance(env_raw, list):
        raise BenchmarkError(
            "{}.commits.environment: expected list".format(entry_id)
        )
    env_commits: List[EnvironmentCommit] = []
    for idx, env_item in enumerate(env_raw):
        env_ctx = "{}.commits.environment[{}]".format(entry_id, idx)
        env_map = _require_mapping(env_item, env_ctx)
        _reject_unknown_keys(env_map, ENV_COMMIT_KEYS, env_ctx)
        env_commits.append(
            EnvironmentCommit(
                name=_require_nonempty_str(
                    env_map.get("name"), "{}.name".format(env_ctx)
                ),
                repository=_require_nonempty_str(
                    env_map.get("repository"), "{}.repository".format(env_ctx)
                ),
                commit=_require_commit_sha(
                    env_map.get("commit"), "{}.commit".format(env_ctx)
                ),
            )
        )

    build = _require_mapping(data.get("build"), "{}.build".format(entry_id))
    _reject_unknown_keys(build, BUILD_KEYS, "{}.build".format(entry_id))
    reproducible = _require_bool(
        build.get("reproducible"), "{}.build.reproducible".format(entry_id)
    )
    build_script = _validate_repo_relative_path(
        build.get("script"),
        repo_root,
        "{}.build.script".format(entry_id),
        must_exist=True,
    )
    build_command = _require_nonempty_str(
        build.get("command"), "{}.build.command".format(entry_id)
    )

    broken_assets_raw = build.get("broken_assets") or []
    fixed_assets_raw = build.get("fixed_assets") or []
    if not isinstance(broken_assets_raw, list):
        raise BenchmarkError(
            "{}.build.broken_assets: expected list".format(entry_id)
        )
    if not isinstance(fixed_assets_raw, list):
        raise BenchmarkError(
            "{}.build.fixed_assets: expected list".format(entry_id)
        )
    if reproducible and (not broken_assets_raw or not fixed_assets_raw):
        raise BenchmarkError(
            "{}.build: reproducible entries must list non-empty broken_assets and fixed_assets".format(
                entry_id
            )
        )
    broken_assets = tuple(
        _validate_repo_relative_path(
            item,
            repo_root,
            "{}.build.broken_assets[{}]".format(entry_id, i),
            must_exist=reproducible,
        )
        for i, item in enumerate(broken_assets_raw)
    )
    fixed_assets = tuple(
        _validate_repo_relative_path(
            item,
            repo_root,
            "{}.build.fixed_assets[{}]".format(entry_id, i),
            must_exist=reproducible,
        )
        for i, item in enumerate(fixed_assets_raw)
    )

    unreproducible_reason_raw = build.get("unreproducible_reason")
    if not reproducible:
        unreproducible_reason = _require_nonempty_str(
            unreproducible_reason_raw,
            "{}.build.unreproducible_reason".format(entry_id),
        )
    else:
        if unreproducible_reason_raw is not None:
            raise BenchmarkError(
                "{}.build.unreproducible_reason must not be set when build.reproducible is true".format(
                    entry_id
                )
            )
        unreproducible_reason = None

    profiles_raw = data.get("profiles")
    if profiles_raw is None:
        profiles_raw = {}
    profiles_map = _require_mapping(profiles_raw, "{}.profiles".format(entry_id))
    if "explicit_pairs" in profiles_map:
        raise BenchmarkError(
            "{}.profiles.explicit_pairs: hand-picked pair profiles are not allowed in benchmark entries".format(
                entry_id
            )
        )
    _reject_unknown_keys(
        profiles_map,
        frozenset(ALL_SEARCH_MODES),
        "{}.profiles".format(entry_id),
    )
    if reproducible:
        missing_modes = [
            mode for mode in STANDARD_SEARCH_MODES if mode not in profiles_map
        ]
        if missing_modes:
            raise BenchmarkError(
                "{}.profiles: reproducible entry is missing required search mode(s): {}".format(
                    entry_id, ", ".join(missing_modes)
                )
            )
    parsed_profiles: Dict[str, ModeProfiles] = {}
    for mode in ALL_SEARCH_MODES:
        if mode not in profiles_map:
            continue
        mode_ctx = "{}.profiles.{}".format(entry_id, mode)
        mode_map = _require_mapping(profiles_map[mode], mode_ctx)
        if "fault_start" in mode_map or "fault_end" in mode_map:
            raise BenchmarkError(
                "{}: per-entry fault_start/fault_end windows are not allowed; "
                "benchmark searches must run over the whole update".format(
                    mode_ctx
                )
            )
        _reject_unknown_keys(mode_map, PROFILE_MODE_KEYS, mode_ctx)
        broken_prof = _validate_repo_relative_path(
            mode_map.get("broken"),
            repo_root,
            "{}.broken".format(mode_ctx),
            must_exist=reproducible,
        )
        fixed_prof = _validate_repo_relative_path(
            mode_map.get("fixed"),
            repo_root,
            "{}.fixed".format(mode_ctx),
            must_exist=reproducible,
        )
        if broken_prof == fixed_prof:
            raise BenchmarkError(
                "{}: broken and fixed profile paths must differ".format(mode_ctx)
            )
        quick_val = mode_map.get("quick", False)
        quick = _require_bool(quick_val, "{}.quick".format(mode_ctx))
        if quick:
            raise BenchmarkError(
                "{}.quick: quick subset sampling is not allowed; benchmark "
                "searches must run over the whole update".format(mode_ctx)
            )
        desc = str(mode_map.get("description") or "").strip()
        if reproducible and validate_profiles:
            _validate_mode_profile_semantics(
                mode, "broken", broken_prof, repo_root, mode_ctx
            )
            _validate_mode_profile_semantics(
                mode, "fixed", fixed_prof, repo_root, mode_ctx
            )
        parsed_profiles[mode] = ModeProfiles(
            mode=mode,
            broken=broken_prof,
            fixed=fixed_prof,
            quick=False,
            description=desc,
        )

    oracle_raw = _require_mapping(data.get("oracle"), "{}.oracle".format(entry_id))
    _reject_unknown_keys(oracle_raw, ORACLE_KEYS, "{}.oracle".format(entry_id))
    expected_failure_class = _require_nonempty_str(
        oracle_raw.get("expected_failure_class"),
        "{}.oracle.expected_failure_class".format(entry_id),
    )
    if expected_failure_class not in VALID_FAILURE_CLASSES:
        raise BenchmarkError(
            "{}.oracle.expected_failure_class: expected one of {}, got {!r}".format(
                entry_id, sorted(VALID_FAILURE_CLASSES), expected_failure_class
            )
        )
    outcomes_raw = oracle_raw.get("expected_boot_outcomes")
    if not isinstance(outcomes_raw, list) or not outcomes_raw:
        raise BenchmarkError(
            "{}.oracle.expected_boot_outcomes: expected non-empty list".format(
                entry_id
            )
        )
    expected_boot_outcomes: List[str] = []
    for i, item in enumerate(outcomes_raw):
        outcome = _require_nonempty_str(
            item, "{}.oracle.expected_boot_outcomes[{}]".format(entry_id, i)
        )
        if outcome not in VALID_BOOT_OUTCOMES:
            raise BenchmarkError(
                "{}.oracle.expected_boot_outcomes[{}]: invalid boot outcome {!r}".format(
                    entry_id, i, outcome
                )
            )
        expected_boot_outcomes.append(outcome)

    reasons_raw = oracle_raw.get("expected_issue_reasons")
    if not isinstance(reasons_raw, list) or not reasons_raw:
        raise BenchmarkError(
            "{}.oracle.expected_issue_reasons: expected non-empty list".format(
                entry_id
            )
        )
    expected_issue_reasons = tuple(
        _require_nonempty_str(
            item, "{}.oracle.expected_issue_reasons[{}]".format(entry_id, i)
        )
        for i, item in enumerate(reasons_raw)
    )

    match_on_raw = oracle_raw.get("match_on")
    if not isinstance(match_on_raw, list) or not match_on_raw:
        raise BenchmarkError(
            "{}.oracle.match_on: expected non-empty list".format(entry_id)
        )
    match_on: List[str] = []
    for i, item in enumerate(match_on_raw):
        key = _require_nonempty_str(
            item, "{}.oracle.match_on[{}]".format(entry_id, i)
        )
        if key not in VALID_MATCH_KEYS:
            raise BenchmarkError(
                "{}.oracle.match_on[{}]: expected one of {}, got {!r}".format(
                    entry_id, i, sorted(VALID_MATCH_KEYS), key
                )
            )
        match_on.append(key)

    oracle = BenchmarkOracle(
        expected_failure_class=expected_failure_class,
        expected_boot_outcomes=tuple(expected_boot_outcomes),
        expected_issue_reasons=expected_issue_reasons,
        match_on=tuple(match_on),
        description=_require_nonempty_str(
            oracle_raw.get("description"),
            "{}.oracle.description".format(entry_id),
        ),
    )

    notes = str(data.get("notes") or "").strip()

    return BenchmarkEntry(
        schema_version=schema_version,
        id=entry_id,
        manifest_path=path,
        project_name=project_name,
        project_repository=project_repository,
        project_component=project_component,
        target_board=target_board,
        bug_title=bug_title,
        bug_summary=bug_summary,
        references=tuple(references),
        broken_commit=broken_commit,
        fixed_commit=fixed_commit,
        environment_commits=tuple(env_commits),
        reproducible=reproducible,
        build_script=build_script,
        build_command=build_command,
        broken_assets=broken_assets,
        fixed_assets=fixed_assets,
        unreproducible_reason=unreproducible_reason,
        profiles=parsed_profiles,
        oracle=oracle,
        notes=notes,
    )


def discover_benchmark_entries(
    benchmark_dir: str | Path | None = None,
    *,
    repo_root: Path = REPO_ROOT,
    validate_profiles: bool = True,
) -> List[BenchmarkEntry]:
    """Discover and validate all ``benchmark/*/entry.yaml`` manifests."""
    root_dir = (
        Path(benchmark_dir).resolve()
        if benchmark_dir is not None
        else (repo_root / "benchmark").resolve()
    )
    if not root_dir.is_dir():
        raise BenchmarkError("Benchmark directory does not exist: {}".format(root_dir))
    manifest_paths = sorted(root_dir.glob("*/entry.yaml"))
    if not manifest_paths:
        raise BenchmarkError(
            "No benchmark entries found under {}".format(root_dir)
        )
    entries: List[BenchmarkEntry] = []
    seen_ids: set[str] = set()
    for manifest_path in manifest_paths:
        entry = load_benchmark_entry(
            manifest_path,
            repo_root=repo_root,
            validate_profiles=validate_profiles,
        )
        if entry.id in seen_ids:
            raise BenchmarkError("Duplicate benchmark entry id: {}".format(entry.id))
        seen_ids.add(entry.id)
        entries.append(entry)
    return entries


def normalize_hex_address(raw_address: Any) -> Optional[str]:
    if raw_address is None:
        return None
    if isinstance(raw_address, int) and not isinstance(raw_address, bool):
        return "0x{:08X}".format(raw_address & 0xFFFFFFFF)
    text = str(raw_address).strip()
    if not text:
        return None
    try:
        value = int(text, 0)
    except ValueError:
        return text
    return "0x{:08X}".format(value & 0xFFFFFFFF)


def _normalize_operation_kind(raw_kind: Any, fault_type: Any = None) -> str:
    token = str(raw_kind or "").strip().lower()
    if token in {"erase", "e", "a", "interrupted_erase", "multi_sector_atomicity"}:
        return "erase"
    if token in {"write", "program", "w", "power_loss"}:
        return "program"
    ft = str(fault_type or "").strip().lower()
    if ft.startswith(("e", "a")) or ":e" in ft or ":a" in ft:
        return "erase"
    return "program"


def _extract_chain_keys(cuts: Sequence[Mapping[str, Any]]) -> List[Tuple[Any, ...]]:
    normalized_cuts: List[Tuple[str, int, Optional[str]]] = []
    for cut in cuts:
        op = _normalize_operation_kind(cut.get("operation"), cut.get("fault_type"))
        idx = int(cut.get("operation_index", 0))
        addr = normalize_hex_address(cut.get("address"))
        normalized_cuts.append((op, idx, addr))
    if not normalized_cuts:
        return []
    keys: List[Tuple[Any, ...]] = [
        ("cut_chain_full", tuple(normalized_cuts)),
        (
            "cut_chain_idx",
            tuple((op, idx) for op, idx, _addr in normalized_cuts),
        ),
    ]
    if len(normalized_cuts) == 2 and normalized_cuts[1][2] is not None:
        keys.append(
            (
                "cut_chain_idx_addr",
                (
                    (normalized_cuts[0][0], normalized_cuts[0][1]),
                    (normalized_cuts[1][0], normalized_cuts[1][2]),
                ),
            )
        )
    if all(addr is not None for _op, _idx, addr in normalized_cuts):
        keys.append(
            (
                "cut_chain_addr",
                tuple((op, addr) for op, _idx, addr in normalized_cuts),
            )
        )
    return keys


def result_match_keys_and_label(
    result: Mapping[str, Any],
) -> Tuple[Dict[str, List[Tuple[Any, ...]]], str]:
    """Return match-key buckets (by match_on category) and a canonical label."""
    buckets: Dict[str, List[Tuple[Any, ...]]] = {
        "cut_chain": [],
        "cut_index": [],
        "cut_address": [],
        "control": [],
    }
    if bool(result.get("is_control")):
        buckets["control"].append(("control",))
        return buckets, "control"

    rs_meta = result.get("recovery_state_search")
    if isinstance(rs_meta, Mapping):
        chain = rs_meta.get("chain")
        cuts = chain.get("cuts") if isinstance(chain, Mapping) else None
        if isinstance(cuts, list) and cuts:
            buckets["cut_chain"].extend(_extract_chain_keys(cuts))
            if len(cuts) == 1:
                op = _normalize_operation_kind(
                    cuts[0].get("operation"), cuts[0].get("fault_type")
                )
                idx = int(cuts[0].get("operation_index", 0))
                addr = normalize_hex_address(
                    cuts[0].get("address") or result.get("fault_address")
                )
                buckets["cut_index"].append(("cut_index", op, idx))
                if addr is not None:
                    buckets["cut_address"].append(("cut_address", op, addr))
            for eq in rs_meta.get("equivalent_chains") or ():
                if isinstance(eq, Mapping) and isinstance(eq.get("cuts"), list):
                    eq_cuts = eq["cuts"]
                    buckets["cut_chain"].extend(_extract_chain_keys(eq_cuts))
                    if len(eq_cuts) == 1:
                        op = _normalize_operation_kind(
                            eq_cuts[0].get("operation"),
                            eq_cuts[0].get("fault_type"),
                        )
                        idx = int(eq_cuts[0].get("operation_index", 0))
                        addr = normalize_hex_address(eq_cuts[0].get("address"))
                        buckets["cut_index"].append(("cut_index", op, idx))
                        if addr is not None:
                            buckets["cut_address"].append(("cut_address", op, addr))
            label = str(chain.get("text") or "").strip()
            if label:
                return buckets, label

    fault_type = str(result.get("fault_type") or "").strip()
    if fault_type.startswith("p2:"):
        parts = fault_type.split(":")
        if len(parts) >= 5:
            idx0 = int(parts[1])
            idx1 = int(parts[2])
            op0 = _normalize_operation_kind(parts[3])
            op1 = _normalize_operation_kind(parts[4])
            addr1 = normalize_hex_address(result.get("fault_address"))
            buckets["cut_chain"].append(
                ("cut_chain_idx", ((op0, idx0), (op1, idx1)))
            )
            if addr1 is not None:
                buckets["cut_chain"].append(
                    ("cut_chain_idx_addr", ((op0, idx0), (op1, addr1)))
                )
            op0_name = "erase" if op0 == "erase" else "write"
            op1_name = "erase" if op1 == "erase" else "write"
            label = (
                "{}[{}] -> {}[{}]@{}".format(op0_name, idx0, op1_name, idx1, addr1)
                if addr1
                else "{}[{}] -> {}[{}]".format(op0_name, idx0, op1_name, idx1)
            )
            return buckets, label

    op = _normalize_operation_kind(result.get("operation_kind"), fault_type)
    idx = int(result.get("fault_at", 0))
    addr = normalize_hex_address(result.get("fault_address"))
    buckets["cut_index"].append(("cut_index", op, idx))
    buckets["cut_chain"].append(("cut_chain_idx", ((op, idx),)))
    if addr is not None:
        buckets["cut_address"].append(("cut_address", op, addr))
        buckets["cut_chain"].append(("cut_chain_addr", ((op, addr),)))
    op_name = "erase" if op == "erase" else "write"
    label = "{}[{}]@{}".format(op_name, idx, addr) if addr else "{}[{}]".format(op_name, idx)
    return buckets, label


def effective_benchmark_boot_outcome(result: Mapping[str, Any]) -> str:
    outcome, _slot = _effective_boot_result(dict(result))
    return str(outcome or "unknown").strip().lower()


def effective_benchmark_issue_reasons(
    result: Mapping[str, Any],
    *,
    expected_outcome: str = "success",
) -> List[str]:
    reasons: List[str] = []
    seen: set[str] = set()
    raw_reasons = result.get("issue_reasons")
    if isinstance(raw_reasons, list):
        for item in raw_reasons:
            token = str(item or "").strip()
            if token and token not in seen:
                seen.add(token)
                reasons.append(token)
    for item in result_issue_reasons(dict(result), expected_outcome):
        token = str(item or "").strip()
        if token and token not in seen:
            seen.add(token)
            reasons.append(token)
    return reasons


def effective_benchmark_failure_class(
    result: Mapping[str, Any],
    *,
    expected_outcome: str = "success",
) -> str:
    reasons = effective_benchmark_issue_reasons(
        result, expected_outcome=expected_outcome
    )
    raw_class = classify_failure_class(dict(result))
    if raw_class == "recoverable":
        if "semantic_assertion" in reasons or result.get(
            "semantic_assertion_failures"
        ):
            return "semantic_assertion"
        if "invariant" in reasons or result.get("invariant_violations"):
            return "invariant_violation"
        if "recovered_after_failure" in reasons:
            return "recovered_after_failure"
    return raw_class


def _result_matches_oracle_failure(
    result: Mapping[str, Any],
    oracle: BenchmarkOracle,
) -> Tuple[bool, str, str, List[str]]:
    boot_outcome = effective_benchmark_boot_outcome(result)
    issue_reasons = effective_benchmark_issue_reasons(
        result, expected_outcome="success"
    )
    failure_class = effective_benchmark_failure_class(
        result, expected_outcome="success"
    )
    if not issue_reasons:
        return False, failure_class, boot_outcome, issue_reasons
    if failure_class != oracle.expected_failure_class:
        return False, failure_class, boot_outcome, issue_reasons
    if boot_outcome not in oracle.expected_boot_outcomes:
        return False, failure_class, boot_outcome, issue_reasons
    if not all(req in issue_reasons for req in oracle.expected_issue_reasons):
        return False, failure_class, boot_outcome, issue_reasons
    return True, failure_class, boot_outcome, issue_reasons


def _result_passes_fixed_oracle(result: Mapping[str, Any]) -> bool:
    if result_is_infrastructure_error(dict(result)) or result_is_timeout(
        dict(result)
    ):
        return False
    boot_outcome = effective_benchmark_boot_outcome(result)
    if boot_outcome != "success":
        return False
    issue_reasons = effective_benchmark_issue_reasons(
        result, expected_outcome="success"
    )
    if issue_reasons or bool(result.get("is_issue")):
        return False
    return True


def _result_boot_cycles_count(result: Mapping[str, Any]) -> int:
    cycles = result.get("boot_cycles")
    if isinstance(cycles, list) and cycles:
        return len(cycles)
    signals = result.get("signals")
    if isinstance(signals, Mapping):
        mb = signals.get("multiboot_cycles_run")
        if isinstance(mb, int) and not isinstance(mb, bool) and mb > 0:
            return mb
    return 1


def extract_report_wall_time_s(
    report: Mapping[str, Any],
    *,
    external_wall_time_s: Optional[float] = None,
) -> float:
    if (
        external_wall_time_s is not None
        and isinstance(external_wall_time_s, (int, float))
        and not isinstance(external_wall_time_s, bool)
        and math.isfinite(float(external_wall_time_s))
        and float(external_wall_time_s) >= 0.0
    ):
        return round(float(external_wall_time_s), 3)

    bench_exec = report.get("benchmark_execution")
    if isinstance(bench_exec, Mapping):
        recorded = bench_exec.get("wall_time_s")
        if (
            isinstance(recorded, (int, float))
            and not isinstance(recorded, bool)
            and math.isfinite(float(recorded))
            and float(recorded) >= 0.0
        ):
            return round(float(recorded), 3)

    total_s = 0.0
    cal = report.get("calibration")
    if isinstance(cal, Mapping):
        cal_elapsed = cal.get("elapsed_s")
        if (
            isinstance(cal_elapsed, (int, float))
            and not isinstance(cal_elapsed, bool)
            and math.isfinite(float(cal_elapsed))
            and float(cal_elapsed) > 0.0
        ):
            total_s += float(cal_elapsed)

    results = report.get("runtime_sweep_results")
    if isinstance(results, list) and results:
        rs_elapsed: Optional[float] = None
        control_s = 0.0
        points_s = 0.0
        for item in results:
            if not isinstance(item, Mapping):
                continue
            rs_summary = item.get("recovery_state_search_summary")
            if isinstance(rs_summary, Mapping) and rs_elapsed is None:
                raw_rs = rs_summary.get("elapsed_s")
                if (
                    isinstance(raw_rs, (int, float))
                    and not isinstance(raw_rs, bool)
                    and math.isfinite(float(raw_rs))
                    and float(raw_rs) >= 0.0
                ):
                    rs_elapsed = float(raw_rs)
            signals = item.get("signals")
            item_s = 0.0
            if isinstance(signals, Mapping):
                total_ms = signals.get("total_ms")
                if (
                    isinstance(total_ms, (int, float))
                    and not isinstance(total_ms, bool)
                    and math.isfinite(float(total_ms))
                    and float(total_ms) > 0.0
                ):
                    item_s = float(total_ms) / 1000.0
            if item.get("is_control"):
                control_s += item_s
            else:
                points_s += item_s
        if rs_elapsed is not None:
            total_s += control_s + rs_elapsed
        else:
            total_s += control_s + points_s
    return round(total_s, 3)


def _is_state_search_row(result: Mapping[str, Any]) -> bool:
    """Return whether a result row is a state booted by recovery-state search."""
    return str(result.get("fault_type") or "") == "rs" or isinstance(
        result.get("recovery_state_search"), Mapping
    )


def extract_report_limit_status(
    report: Mapping[str, Any],
    mode: str,
) -> Tuple[bool, str]:
    """Return ``(limit_hit, stopped_reason)`` for one audit report."""
    results = report.get("runtime_sweep_results")
    non_control = [
        item
        for item in (results if isinstance(results, list) else ())
        if isinstance(item, Mapping) and not bool(item.get("is_control"))
    ]

    if mode in STATE_SEARCH_MODE_ORDERS:
        non_control = [item for item in non_control if _is_state_search_row(item)]
        rs_summary: Optional[Mapping[str, Any]] = None
        for item in non_control:
            candidate = item.get("recovery_state_search_summary")
            if isinstance(candidate, Mapping):
                rs_summary = candidate
                break
        if rs_summary is None:
            summary_block = report.get("summary")
            if isinstance(summary_block, Mapping):
                rt = summary_block.get("runtime_sweep")
                if isinstance(rt, Mapping) and isinstance(
                    rt.get("recovery_state_search"), Mapping
                ):
                    rs_summary = rt["recovery_state_search"]
        if isinstance(rs_summary, Mapping):
            stopped_reason = str(rs_summary.get("stopped_reason") or "").strip()
            if stopped_reason in {
                "max_new_states",
                "max_wall_time_s",
                "coverage_plateau",
            }:
                return True, stopped_reason
            if rs_summary.get("complete") is False and stopped_reason:
                return True, stopped_reason
            if stopped_reason:
                return False, stopped_reason
        if len(non_control) >= UNIFORM_STATE_SEARCH_MAX_NEW_STATES:
            return True, "max_new_states"
        return False, "complete"

    if len(non_control) >= UNIFORM_DEFAULT_MAX_SEARCH_BOOTS:
        return True, "max_search_boots"
    return False, "complete"


# Verdict prefix written by the shard merge when a shard stopped on a search
# limit.  The limit is scored (limit_hit / stopped_reason), not refused.
STATE_SEARCH_LIMIT_VERDICT_PREFIX = "INCONCLUSIVE \u2014 state search stopped on "


def _validate_report_campaign_health(
    report: Mapping[str, Any],
    role: str,
    mode: str = "default",
) -> Optional[str]:
    if not isinstance(report, Mapping):
        return "{} report is not a JSON mapping".format(role)
    verdict = str(report.get("verdict") or "").strip()
    stopped_on_search_limit = (
        mode in STATE_SEARCH_MODE_ORDERS
        and verdict.startswith(STATE_SEARCH_LIMIT_VERDICT_PREFIX)
    )
    if verdict.upper().startswith("INCONCLUSIVE") and not stopped_on_search_limit:
        return "{} report verdict is inconclusive: {}".format(role, verdict)
    results = report.get("runtime_sweep_results")
    if not isinstance(results, list) or not results:
        return "{} report has no runtime_sweep_results".format(role)
    for idx, item in enumerate(results):
        if not isinstance(item, Mapping):
            return "{} report runtime_sweep_results[{}] is not a mapping".format(
                role, idx
            )
        if result_is_infrastructure_error(dict(item)):
            return "{} report runtime_sweep_results[{}] had infrastructure_error".format(
                role, idx
            )
        if result_is_timeout(dict(item)):
            return "{} report runtime_sweep_results[{}] timed out".format(
                role, idx
            )
    return None


def score_pair_reports(
    entry: BenchmarkEntry,
    mode: str,
    broken_report: Mapping[str, Any],
    fixed_report: Mapping[str, Any],
    *,
    broken_wall_time_s: Optional[float] = None,
    fixed_wall_time_s: Optional[float] = None,
) -> Dict[str, Any]:
    """Score broken and fixed audit reports for one benchmark entry and mode."""
    b_wall = extract_report_wall_time_s(
        broken_report, external_wall_time_s=broken_wall_time_s
    )
    f_wall = extract_report_wall_time_s(
        fixed_report, external_wall_time_s=fixed_wall_time_s
    )
    total_wall = round(b_wall + f_wall, 3)

    b_limit_hit, b_stopped = extract_report_limit_status(broken_report, mode)
    f_limit_hit, f_stopped = extract_report_limit_status(fixed_report, mode)
    limit_hit = bool(b_limit_hit or f_limit_hit)
    limit_reason: Optional[str] = (
        b_stopped if b_limit_hit else (f_stopped if f_limit_hit else None)
    )

    for role, rep in (("broken", broken_report), ("fixed", fixed_report)):
        health_err = _validate_report_campaign_health(rep, role, mode)
        if health_err is not None:
            return {
                "entry_id": entry.id,
                "mode": mode,
                "status": "infrastructure_error",
                "found": False,
                "error": health_err,
                "boots_to_first_failure": None,
                "campaign_boots_to_first_failure": None,
                "total_search_boots": 0,
                "broken_search_boots": 0,
                "fixed_search_boots": 0,
                "limit_hit": limit_hit,
                "limit_reason": limit_reason,
                "broken_limit_hit": b_limit_hit,
                "fixed_limit_hit": f_limit_hit,
                "broken_stopped_reason": b_stopped,
                "fixed_stopped_reason": f_stopped,
                "first_failing_point": None,
                "matched_fixed_point": None,
                "observed_failure_class": None,
                "observed_boot_outcome": None,
                "observed_issue_reasons": [],
                "broken_issue_points": 0,
                "fixed_issue_points": 0,
                "broken_wall_time_s": b_wall,
                "fixed_wall_time_s": f_wall,
                "wall_time_s": total_wall,
            }

    broken_results = [
        item
        for item in broken_report["runtime_sweep_results"]
        if isinstance(item, Mapping)
    ]
    fixed_results = [
        item
        for item in fixed_report["runtime_sweep_results"]
        if isinstance(item, Mapping)
    ]

    # In the state-search modes only the states booted by the search are
    # scored.  Ordinary points the same audit runs beside the search (the
    # standalone erase points planned for include_erase_fault_points) are
    # health-checked above and counted in standalone_points, not in boots.
    is_state_search_mode = mode in STATE_SEARCH_MODE_ORDERS

    def _is_search_row(res: Mapping[str, Any]) -> bool:
        if bool(res.get("is_control")):
            return False
        return _is_state_search_row(res) if is_state_search_mode else True

    if is_state_search_mode:
        fixed_results = [
            res
            for res in fixed_results
            if bool(res.get("is_control")) or _is_state_search_row(res)
        ]

    # Index fixed results by (match_category, key_tuple) -> first matching result
    fixed_index: Dict[Tuple[str, Tuple[Any, ...]], Tuple[Mapping[str, Any], str]] = {}
    for f_res in fixed_results:
        buckets, f_label = result_match_keys_and_label(f_res)
        for category, key_list in buckets.items():
            for key_tuple in key_list:
                compound_key = (category, key_tuple)
                if compound_key not in fixed_index:
                    fixed_index[compound_key] = (f_res, f_label)

    broken_non_control = [res for res in broken_results if _is_search_row(res)]
    standalone_points = sum(
        1
        for res in broken_results
        if not bool(res.get("is_control")) and not _is_search_row(res)
    )
    broken_controls = [
        res for res in broken_results if bool(res.get("is_control"))
    ]
    fixed_non_control = [
        res for res in fixed_results if not bool(res.get("is_control"))
    ]
    fixed_controls = [
        res for res in fixed_results if bool(res.get("is_control"))
    ]

    broken_issue_points = sum(
        1
        for res in broken_non_control
        if bool(
            effective_benchmark_issue_reasons(res, expected_outcome="success")
        )
    )
    fixed_issue_points = sum(
        1
        for res in fixed_non_control
        if bool(
            effective_benchmark_issue_reasons(res, expected_outcome="success")
        )
    )

    cal = broken_report.get("calibration")
    cal_boots = (
        1
        if isinstance(cal, Mapping) and bool(cal.get("performed"))
        else 0
    )
    ctrl_boots = sum(_result_boot_cycles_count(c) for c in broken_controls)
    broken_search_boots = (
        len(broken_non_control)
        if broken_non_control
        else len(broken_controls)
    )
    fixed_search_boots = (
        len(fixed_non_control)
        if fixed_non_control
        else len(fixed_controls)
    )
    total_search_boots = broken_search_boots

    cumulative_point_cycles = 0
    for ordinal, b_res in enumerate(broken_non_control, start=1):
        cumulative_point_cycles += _result_boot_cycles_count(b_res)
        matches_oracle, f_class, b_outcome, b_reasons = (
            _result_matches_oracle_failure(b_res, entry.oracle)
        )
        if not matches_oracle:
            continue
        b_buckets, b_label = result_match_keys_and_label(b_res)
        matched_fixed: Optional[Tuple[Mapping[str, Any], str]] = None
        for category in entry.oracle.match_on:
            if category == "control":
                continue
            for key_tuple in b_buckets.get(category, ()):
                candidate = fixed_index.get((category, key_tuple))
                if candidate is not None:
                    matched_fixed = candidate
                    break
            if matched_fixed is not None:
                break
        if matched_fixed is None:
            continue
        f_res, f_label = matched_fixed
        if not _result_passes_fixed_oracle(f_res):
            continue
        return {
            "entry_id": entry.id,
            "mode": mode,
            "status": "scored",
            "found": True,
            "boots_to_first_failure": ordinal,
            "campaign_boots_to_first_failure": (
                cal_boots + ctrl_boots + cumulative_point_cycles
            ),
            "total_search_boots": total_search_boots,
            "standalone_points": standalone_points,
            "broken_search_boots": broken_search_boots,
            "fixed_search_boots": fixed_search_boots,
            "limit_hit": limit_hit,
            "limit_reason": limit_reason,
            "broken_limit_hit": b_limit_hit,
            "fixed_limit_hit": f_limit_hit,
            "broken_stopped_reason": b_stopped,
            "fixed_stopped_reason": f_stopped,
            "first_failing_point": b_label,
            "matched_fixed_point": f_label,
            "observed_failure_class": f_class,
            "observed_boot_outcome": b_outcome,
            "observed_issue_reasons": b_reasons,
            "broken_issue_points": broken_issue_points,
            "fixed_issue_points": fixed_issue_points,
            "broken_wall_time_s": b_wall,
            "fixed_wall_time_s": f_wall,
            "wall_time_s": total_wall,
        }

    # Check control differential when "control" is in oracle.match_on
    if "control" in entry.oracle.match_on and broken_controls:
        b_ctrl = broken_controls[0]
        matches_oracle, f_class, b_outcome, b_reasons = (
            _result_matches_oracle_failure(b_ctrl, entry.oracle)
        )
        matched_ctrl = fixed_index.get(("control", ("control",)))
        if (
            matches_oracle
            and matched_ctrl is not None
            and _result_passes_fixed_oracle(matched_ctrl[0])
        ):
            return {
                "entry_id": entry.id,
                "mode": mode,
                "status": "scored",
                "found": True,
                "boots_to_first_failure": 1,
                "campaign_boots_to_first_failure": cal_boots + ctrl_boots,
                "total_search_boots": total_search_boots,
                "standalone_points": standalone_points,
                "broken_search_boots": broken_search_boots,
                "fixed_search_boots": fixed_search_boots,
                "limit_hit": limit_hit,
                "limit_reason": limit_reason,
                "broken_limit_hit": b_limit_hit,
                "fixed_limit_hit": f_limit_hit,
                "broken_stopped_reason": b_stopped,
                "fixed_stopped_reason": f_stopped,
                "first_failing_point": "control",
                "matched_fixed_point": "control",
                "observed_failure_class": f_class,
                "observed_boot_outcome": b_outcome,
                "observed_issue_reasons": b_reasons,
                "broken_issue_points": broken_issue_points or 1,
                "fixed_issue_points": fixed_issue_points,
                "broken_wall_time_s": b_wall,
                "fixed_wall_time_s": f_wall,
                "wall_time_s": total_wall,
            }

    return {
        "entry_id": entry.id,
        "mode": mode,
        "status": "scored",
        "found": False,
        "boots_to_first_failure": None,
        "campaign_boots_to_first_failure": None,
        "total_search_boots": total_search_boots,
        "standalone_points": standalone_points,
        "broken_search_boots": broken_search_boots,
        "fixed_search_boots": fixed_search_boots,
        "limit_hit": limit_hit,
        "limit_reason": limit_reason,
        "broken_limit_hit": b_limit_hit,
        "fixed_limit_hit": f_limit_hit,
        "broken_stopped_reason": b_stopped,
        "fixed_stopped_reason": f_stopped,
        "first_failing_point": None,
        "matched_fixed_point": None,
        "observed_failure_class": None,
        "observed_boot_outcome": None,
        "observed_issue_reasons": [],
        "broken_issue_points": broken_issue_points,
        "fixed_issue_points": fixed_issue_points,
        "broken_wall_time_s": b_wall,
        "fixed_wall_time_s": f_wall,
        "wall_time_s": total_wall,
    }


def score_unreproducible_entry(
    entry: BenchmarkEntry,
    modes: Sequence[str] = STANDARD_SEARCH_MODES,
) -> Dict[str, Any]:
    """Build a score record for an entry whose build is not reproducible."""
    mode_scores: Dict[str, Any] = {}
    for mode in modes:
        mode_scores[mode] = {
            "entry_id": entry.id,
            "mode": mode,
            "status": "not_reproducible",
            "found": None,
            "boots_to_first_failure": None,
            "campaign_boots_to_first_failure": None,
            "total_search_boots": 0,
            "broken_search_boots": 0,
            "fixed_search_boots": 0,
            "limit_hit": None,
            "limit_reason": None,
            "broken_limit_hit": None,
            "fixed_limit_hit": None,
            "broken_stopped_reason": None,
            "fixed_stopped_reason": None,
            "first_failing_point": None,
            "matched_fixed_point": None,
            "observed_failure_class": None,
            "observed_boot_outcome": None,
            "observed_issue_reasons": [],
            "broken_issue_points": None,
            "fixed_issue_points": None,
            "broken_wall_time_s": None,
            "fixed_wall_time_s": None,
            "wall_time_s": None,
            "unreproducible_reason": entry.unreproducible_reason,
        }
    return {
        "entry": entry.to_dict(),
        "reproducible": False,
        "status": "not_reproducible",
        "unreproducible_reason": entry.unreproducible_reason,
        "modes": mode_scores,
    }


def probe_renode_version(renode_test: str) -> str:
    """Detect the Renode version from ``renode --version`` adjacent to ``renode-test``."""
    env_override = os.environ.get("POWERLOSS_BENCHMARK_RENODE_VERSION", "").strip()
    if env_override:
        return env_override
    runner_path = shutil.which(renode_test) or (
        renode_test if Path(renode_test).exists() else None
    )
    candidates: List[Path] = []
    if runner_path:
        resolved = Path(runner_path).resolve()
        candidates.append(resolved.with_name("renode"))
        candidates.append(resolved.parent / "Renode.exe")
    for candidate in candidates:
        if not candidate.exists():
            continue
        try:
            proc = subprocess.run(
                [str(candidate), "--version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            output = "{}\n{}".format(proc.stdout or "", proc.stderr or "")
            match = re.search(
                r"\bRenode(?:,? version)?\s+v?(\d+\.\d+\.\d+)\b",
                output,
                re.I,
            )
            if match:
                return match.group(1)
        except (OSError, subprocess.TimeoutExpired):
            continue
    return "unknown"


def _report_path_for(
    results_dir: Path,
    entry_id: str,
    mode: str,
    role: str,
) -> Path:
    return results_dir / entry_id / "{}_{}.json".format(mode, role)


def run_single_audit(
    profile_rel: str,
    output_path: Path,
    *,
    repo_root: Path,
    renode_test: str,
    workers: int,
    timeout_s: int,
    cal_cache_path: Optional[Path] = None,
) -> Tuple[Dict[str, Any], float]:
    """Run ``scripts/audit_bootloader.py`` on one profile and return (report, wall_s)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        output_path.unlink()
    cmd = [
        sys.executable,
        str(repo_root / "scripts" / "audit_bootloader.py"),
        "--profile",
        str(repo_root / profile_rel),  # an absolute profile_rel wins the join
        "--output",
        str(output_path),
        "--renode-test",
        renode_test,
        "--workers",
        str(workers),
        "--no-assert-verdict",
        "--no-assert-control-boots",
    ]
    if cal_cache_path is not None:
        cmd.extend(
            [
                "--reuse-calibration",
                str(cal_cache_path),
                "--trust-unsigned-calibration-cache",
            ]
        )

    env = dict(os.environ)
    env.setdefault(
        "OTA_RENODE_POINT_TIMEOUT_S",
        str(max(1200, int(UNIFORM_STATE_SEARCH_MAX_WALL_TIME_S) + 600)),
    )
    env.setdefault(
        "OTA_RENODE_ROBOT_TIMEOUT_MINUTES",
        str(max(25, (int(UNIFORM_STATE_SEARCH_MAX_WALL_TIME_S) + 900) // 60)),
    )
    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    finally:
        checkpoint_path = output_path.with_name(
            output_path.stem + ".checkpoint.json"
        )
        if checkpoint_path.exists():
            try:
                checkpoint_path.unlink()
            except OSError:
                pass
        for tmp_ckpt in output_path.parent.glob(
            output_path.stem + ".checkpoint.json.tmp.*"
        ):
            try:
                tmp_ckpt.unlink()
            except OSError:
                pass
    elapsed_s = round(max(0.0, time.monotonic() - started), 3)
    if not output_path.is_file():
        raise BenchmarkError(
            "audit_bootloader.py did not produce {} (exit {}): {}".format(
                output_path,
                proc.returncode,
                (proc.stderr or proc.stdout or "").strip()[-1000:],
            )
        )
    try:
        payload = json.loads(output_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BenchmarkError(
            "Failed to parse audit report {}: {}".format(output_path, exc)
        ) from exc
    if not isinstance(payload, dict):
        raise BenchmarkError(
            "Audit report {} is not a JSON object".format(output_path)
        )
    payload["benchmark_execution"] = {
        "wall_time_s": elapsed_s,
        "returncode": proc.returncode,
        "quick": False,
    }
    output_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return payload, elapsed_s


def _shard_report_path(output_path: Path, shard_index: int) -> Path:
    return output_path.with_name(
        "{}.shard-{}.json".format(output_path.stem, shard_index)
    )


def _create_isolated_shard_repo(
    repo_root: Path,
    output_dir: Path,
    shard_index: int,
) -> Path:
    """Create a disposable repository copy for one concurrent Renode shard.

    Renode's test launcher writes fixed-name XML and HTML files at the
    repository root. Concurrent launchers therefore need distinct roots even
    though their audit reports and temporary directories are already unique.
    Regular files are hard-linked when possible so the copies are inexpensive.
    """
    resolved_repo = repo_root.resolve()
    resolved_output = output_dir.resolve()
    try:
        resolved_output.relative_to(resolved_repo)
        temp_parent = resolved_repo.parent
    except ValueError:
        temp_parent = resolved_output
    parent = Path(
        tempfile.mkdtemp(
            prefix=".benchmark-shard-{}-".format(shard_index),
            # The normal results directory is inside the checkout. Placing the
            # copy there would make copytree encounter and recursively copy its
            # own destination. Keep that temporary sibling outside the source
            # tree while retaining same-filesystem hard links.
            dir=str(temp_parent),
        )
    )
    isolated_root = parent / "repo"

    def link_or_copy(source: str, destination: str) -> str:
        try:
            os.link(source, destination, follow_symlinks=False)
            return destination
        except OSError:
            return shutil.copy2(
                source,
                destination,
                follow_symlinks=False,
            )

    try:
        shutil.copytree(
            repo_root,
            isolated_root,
            copy_function=link_or_copy,
            symlinks=True,
            ignore=shutil.ignore_patterns(
                ".git",
                ".mypy_cache",
                ".pytest_cache",
                ".ruff_cache",
                ".tox",
                ".venv",
                "__pycache__",
                "*.pyc",
                "audit_runs",
                "log.html",
                "logs",
                "report.html",
                "results-*.xml",
                "snapshots",
                "third_party",
            ),
        )
    except Exception:
        shutil.rmtree(parent, ignore_errors=True)
        raise
    return isolated_root


def run_sharded_state_search(
    profile_rel: str,
    output_path: Path,
    *,
    repo_root: Path,
    renode_test: str,
    workers: int,
    timeout_s: int,
    shard_count: int = UNIFORM_STATE_SEARCH_SHARD_COUNT,
) -> Tuple[Dict[str, Any], float]:
    """Run one build's state search as concurrent shards and merge the reports.

    Each shard is an ordinary audit of a small overlay profile that inherits
    the benchmark profile and sets ``shard_index``.  The merged report replays
    the search over the union of the shard evidence, so its result rows are in
    the order one search would have visited them.  Returns the merged report
    and the wall time from first shard start to merge completion.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        output_path.unlink()
    base_profile = (repo_root / profile_rel).resolve()
    overlays: List[Path] = []
    shard_outputs: List[Path] = []
    isolated_roots: List[Path] = []
    shard_walls: List[float] = [0.0] * shard_count
    calibration_dir: Optional[Path] = None
    calibration_cache: Optional[Path] = None
    errors: List[str] = []
    started = time.monotonic()
    try:
        for index in range(shard_count):
            overlay = output_path.with_name(
                "{}.shard-{}.yaml".format(output_path.stem, index)
            )
            overlay.write_text(
                "base_profile: {}\n"
                "fault_sweep:\n"
                "  phase2_fault:\n"
                "    state_search:\n"
                "      shard_count: {}\n"
                "      shard_index: {}\n".format(
                    json.dumps(os.path.relpath(base_profile, overlay.parent.resolve())),
                    shard_count,
                    index,
                ),
                encoding="utf-8",
            )
            overlays.append(overlay)
            shard_outputs.append(_shard_report_path(output_path, index))

        calibration_dir = Path(
            tempfile.mkdtemp(
                prefix=".benchmark-calibration-",
                dir=str(output_path.parent),
            )
        )
        calibration_cache = calibration_dir / "calibration.json"

        for index in range(shard_count):
            isolated_roots.append(
                _create_isolated_shard_repo(repo_root, output_path.parent, index)
            )

        shard_calibrations: List[Optional[bool]] = [None] * shard_count
        shared_calibration_cache = False
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(shard_count, UNIFORM_STATE_SEARCH_MAX_PARALLEL_SHARDS)
        ) as pool:
            def submit_shard(index: int, cache_path: Optional[Path]):
                return pool.submit(
                    run_single_audit,
                    str(overlays[index].resolve()),
                    shard_outputs[index],
                    repo_root=isolated_roots[index],
                    renode_test=renode_test,
                    workers=workers,
                    timeout_s=timeout_s,
                    cal_cache_path=cache_path,
                )

            producer = submit_shard(0, calibration_cache)
            futures = {producer: 0}
            while not calibration_cache.is_file() and not producer.done():
                concurrent.futures.wait((producer,), timeout=0.05)
            if calibration_cache.is_file():
                shared_calibration_cache = True
                for index in range(1, shard_count):
                    futures[submit_shard(index, calibration_cache)] = index
            else:
                # Cache serialization has deliberate size limits and can fail
                # even when the calibration itself is valid. Preserve the old
                # complete-search behavior by retrying the producer without a
                # cache and letting every consumer calibrate independently.
                try:
                    producer.result()
                except (BenchmarkError, subprocess.TimeoutExpired):
                    del futures[producer]
                    producer = submit_shard(0, None)
                    futures[producer] = 0
                for index in range(1, shard_count):
                    futures[submit_shard(index, None)] = index
            for future in concurrent.futures.as_completed(futures):
                index = futures[future]
                try:
                    shard_payload, shard_walls[index] = future.result()
                    calibration = shard_payload.get("calibration")
                    if isinstance(calibration, Mapping) and isinstance(
                        calibration.get("performed"), bool
                    ):
                        shard_calibrations[index] = calibration["performed"]
                except (BenchmarkError, subprocess.TimeoutExpired) as exc:
                    errors.append("shard {}: {}".format(index, exc))
    finally:
        for overlay in overlays:
            try:
                overlay.unlink()
            except OSError:
                pass
        for isolated_root in isolated_roots:
            shutil.rmtree(isolated_root.parent, ignore_errors=True)
        if calibration_dir is not None:
            shutil.rmtree(calibration_dir, ignore_errors=True)
    if errors:
        raise BenchmarkError(
            "sharded state search for {} failed: {}".format(
                profile_rel, "; ".join(sorted(errors))
            )
        )

    from merge_state_search import merge_files

    try:
        merge_files(shard_outputs, output_path)
    except ValueError as exc:
        raise BenchmarkError(
            "failed to merge state-search shards for {}: {}".format(profile_rel, exc)
        ) from exc
    elapsed_s = round(max(0.0, time.monotonic() - started), 3)
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    payload["benchmark_execution"] = {
        "wall_time_s": elapsed_s,
        "shard_count": shard_count,
        "shard_wall_times_s": shard_walls,
        "calibration_runs": (
            sum(value is True for value in shard_calibrations)
            if all(value is not None for value in shard_calibrations)
            else None
        ),
        "calibration_producer_shard": 0 if shared_calibration_cache else None,
        "shared_calibration_cache": shared_calibration_cache,
        "quick": False,
    }
    output_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return payload, elapsed_s


def _load_finished_report(path: Path) -> Optional[Dict[str, Any]]:
    """Return a report an earlier benchmark run completed at *path*, if any."""
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    if not isinstance(payload.get("benchmark_execution"), Mapping):
        return None
    return payload


def evaluate_entry(
    entry: BenchmarkEntry,
    *,
    modes: Sequence[str] = STANDARD_SEARCH_MODES,
    results_dir: Path,
    repo_root: Path = REPO_ROOT,
    renode_test: str = "renode-test",
    workers: int = 1,
    timeout_s: int = UNIFORM_PROFILE_TIMEOUT_S,
    score_only: bool = False,
    resume: bool = False,
) -> Dict[str, Any]:
    """Run (or load) and score one benchmark entry across requested modes."""
    if not entry.reproducible:
        return score_unreproducible_entry(entry, modes=modes)

    mode_scores: Dict[str, Any] = {}
    for mode in modes:
        if mode not in entry.profiles:
            continue
        mode_cfg = entry.profiles[mode]
        broken_json_path = _report_path_for(results_dir, entry.id, mode, "broken")
        fixed_json_path = _report_path_for(results_dir, entry.id, mode, "fixed")

        if score_only:
            if not broken_json_path.is_file() or not fixed_json_path.is_file():
                raise BenchmarkError(
                    "Missing precomputed report(s) for {} [{}]: expected {} and {}".format(
                        entry.id, mode, broken_json_path, fixed_json_path
                    )
                )
            broken_report = json.loads(
                broken_json_path.read_text(encoding="utf-8")
            )
            fixed_report = json.loads(
                fixed_json_path.read_text(encoding="utf-8")
            )
            b_wall = None
            f_wall = None
        else:
            run_build = (
                run_sharded_state_search
                if mode in STATE_SEARCH_MODE_ORDERS
                else run_single_audit
            )
            build_reports: List[Tuple[Dict[str, Any], Optional[float]]] = []
            for profile_rel, json_path in (
                (mode_cfg.broken, broken_json_path),
                (mode_cfg.fixed, fixed_json_path),
            ):
                finished = _load_finished_report(json_path) if resume else None
                if finished is not None:
                    # The recorded benchmark_execution wall time is scored.
                    build_reports.append((finished, None))
                    continue
                build_reports.append(
                    run_build(
                        profile_rel,
                        json_path,
                        repo_root=repo_root,
                        renode_test=renode_test,
                        workers=workers,
                        timeout_s=timeout_s,
                    )
                )
            (broken_report, b_wall), (fixed_report, f_wall) = build_reports

        mode_scores[mode] = score_pair_reports(
            entry,
            mode,
            broken_report,
            fixed_report,
            broken_wall_time_s=b_wall,
            fixed_wall_time_s=f_wall,
        )

    return {
        "entry": entry.to_dict(),
        "reproducible": True,
        "status": "scored",
        "unreproducible_reason": None,
        "modes": mode_scores,
    }


def _format_cell_found(mode_score: Optional[Mapping[str, Any]], reproducible: bool) -> str:
    if not reproducible:
        return "not reproducible"
    if not isinstance(mode_score, Mapping):
        return "-"
    if mode_score.get("status") == "infrastructure_error":
        return "infra_error"
    return "yes" if mode_score.get("found") else "no"


def _format_cell_wall(mode_score: Optional[Mapping[str, Any]], reproducible: bool) -> str:
    if not reproducible or not isinstance(mode_score, Mapping):
        return "-"
    wall = mode_score.get("wall_time_s")
    if wall is None:
        return "-"
    return "{:.2f}s".format(float(wall))


def _format_cell_point(mode_score: Optional[Mapping[str, Any]], reproducible: bool) -> str:
    if not reproducible or not isinstance(mode_score, Mapping):
        return "-"
    pt = mode_score.get("first_failing_point")
    return "`{}`".format(pt) if pt else "-"


MODE_TABLE_LABELS: Dict[str, str] = {
    "default": "default",
    "recovery_state_search": "recovery_state_search (breadth_first)",
    "coverage_guided": "coverage_guided",
    "best_first": "best_first",
}


def _format_cell_build_boots(
    mode_score: Optional[Mapping[str, Any]], reproducible: bool
) -> str:
    if not reproducible or not isinstance(mode_score, Mapping):
        return "-"
    if mode_score.get("status") == "infrastructure_error":
        return "-"
    return "{} / {}".format(
        mode_score.get("broken_search_boots", 0),
        mode_score.get("fixed_search_boots", 0),
    )


def _format_cell_stopped(
    mode_score: Optional[Mapping[str, Any]], reproducible: bool
) -> str:
    if not reproducible or not isinstance(mode_score, Mapping):
        return "-"
    b_stop = mode_score.get("broken_stopped_reason")
    f_stop = mode_score.get("fixed_stopped_reason")
    if not b_stop and not f_stop:
        return "-"
    return "{} / {}".format(b_stop or "-", f_stop or "-")


def render_markdown_results_table(
    suite_result: Mapping[str, Any],
) -> str:
    """Render a GitHub-flavored Markdown summary of all benchmark entries.

    One row per entry and search mode.  "First failing boot" is the ordinal of
    the first broken-build search boot that matches the oracle; "Boots" and
    "Stopped by" give broken / fixed build values.
    """
    renode_version = str(suite_result.get("renode_version") or "unknown")
    entries = suite_result.get("entries") or []
    suite_modes = [
        mode
        for mode in (suite_result.get("modes") or STANDARD_SEARCH_MODES)
        if mode in MODE_TABLE_LABELS
    ]
    lines: List[str] = [
        "### Power-Loss Benchmark Results (Renode {})".format(renode_version),
        "",
        "| Entry | Expected failure | Mode | Found | First failing boot | Boots (broken / fixed) | Wall (broken + fixed) | Stopped by (broken / fixed) | First failing point |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in entries:
        entry = item["entry"]
        repro = bool(item.get("reproducible"))
        expected_cls = "`{}`".format(entry["oracle"]["expected_failure_class"])
        modes = item.get("modes") or {}
        if not repro:
            lines.append(
                "| `{}` | {} | all | not reproducible | - | - | - | - | - |".format(
                    entry["id"], expected_cls
                )
            )
            continue
        for mode in suite_modes:
            score = modes.get(mode)
            if not isinstance(score, Mapping):
                continue
            first_boot = score.get("boots_to_first_failure")
            lines.append(
                "| `{}` | {} | {} | {} | {} | {} | {} | {} | {} |".format(
                    entry["id"],
                    expected_cls,
                    MODE_TABLE_LABELS[mode],
                    _format_cell_found(score, repro),
                    first_boot if first_boot is not None else "-",
                    _format_cell_build_boots(score, repro),
                    _format_cell_wall(score, repro),
                    _format_cell_stopped(score, repro),
                    _format_cell_point(score, repro),
                )
            )

    lines.extend(
        [
            "",
            "#### Entries",
            "",
            "| Entry | Project & Reference | Commits (broken -> fixed) | Reproducible |",
            "| --- | --- | --- | --- |",
        ]
    )
    for item in entries:
        entry = item["entry"]
        lines.append(
            "| `{}` | {} ({}) | `{}` -> `{}` | {} |".format(
                entry["id"],
                entry["project"]["name"],
                ", ".join(r["id"] for r in entry["bug"]["references"]),
                entry["commits"]["broken"][:8],
                entry["commits"]["fixed"][:8],
                "yes" if item.get("reproducible") else "no",
            )
        )

    unrepro = [item for item in entries if not bool(item.get("reproducible"))]
    if unrepro:
        lines.extend(
            [
                "",
                "#### Unreproducible Entries",
                "",
                "| Entry | Project & Reference | Commits (broken -> fixed) | Pinned Build Script | Reason Build Cannot Be Reproduced |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for item in unrepro:
            entry = item["entry"]
            refs = ", ".join(r["id"] for r in entry["bug"]["references"])
            lines.append(
                "| `{}` | {} ({}) | `{}` -> `{}` | `{}` | {} |".format(
                    entry["id"],
                    entry["project"]["name"],
                    refs,
                    entry["commits"]["broken"][:8],
                    entry["commits"]["fixed"][:8],
                    entry["build"]["script"],
                    str(item.get("unreproducible_reason") or "").replace(
                        "\n", " "
                    ),
                )
            )
    return "\n".join(lines) + "\n"


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run or score the benchmark of known power-loss bugs."
    )
    parser.add_argument(
        "--benchmark-dir",
        type=Path,
        default=REPO_ROOT / "benchmark",
        help="Path to the benchmark entries directory (default: benchmark/).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root path.",
    )
    parser.add_argument(
        "--entry",
        action="append",
        dest="entries",
        default=[],
        help="Benchmark entry id to run/score (repeatable; default: all entries).",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run or score all discovered benchmark entries (default when --entry is omitted).",
    )
    parser.add_argument(
        "--modes",
        default=",".join(STANDARD_SEARCH_MODES),
        help="Comma-separated search modes to evaluate (default: {}).".format(
            ",".join(STANDARD_SEARCH_MODES)
        ),
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=REPO_ROOT / "results" / "powerloss_benchmark",
        help="Directory for per-entry audit JSON reports.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write the aggregate benchmark JSON summary.",
    )
    parser.add_argument(
        "--markdown-output",
        type=Path,
        default=None,
        help="Optional path to write the rendered Markdown results table.",
    )
    parser.add_argument(
        "--renode-test",
        default=os.environ.get("RENODE_TEST", "renode-test"),
        help="Path or command name for renode-test.",
    )
    parser.add_argument(
        "--renode-version",
        default=None,
        help="Explicit Renode version label (auto-detected from renode --version if omitted).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="Worker count passed to audit_bootloader.py (default: 1).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=UNIFORM_PROFILE_TIMEOUT_S,
        help="Per-profile audit timeout in seconds (default: {}).".format(
            UNIFORM_PROFILE_TIMEOUT_S
        ),
    )
    parser.add_argument(
        "--score-only",
        action="store_true",
        help="Score existing audit JSON reports in --results-dir without invoking Renode.",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Reuse per-build reports an earlier run completed in --results-dir "
        "and run only the missing builds.",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate all selected benchmark entry manifests and profiles without running audits.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    repo_root = args.repo_root.resolve()
    benchmark_dir = args.benchmark_dir.resolve()

    try:
        all_entries = discover_benchmark_entries(
            benchmark_dir,
            repo_root=repo_root,
            validate_profiles=True,
        )
    except (BenchmarkError, FileNotFoundError) as exc:
        print("BENCHMARK VALIDATION ERROR: {}".format(exc), file=sys.stderr)
        return 2

    by_id = {entry.id: entry for entry in all_entries}
    if args.entries:
        unknown = [eid for eid in args.entries if eid not in by_id]
        if unknown:
            print(
                "BENCHMARK ERROR: unknown entry id(s): {} (available: {})".format(
                    ", ".join(unknown), ", ".join(sorted(by_id))
                ),
                file=sys.stderr,
            )
            return 2
        selected_entries = [by_id[eid] for eid in args.entries]
    else:
        selected_entries = all_entries

    requested_modes = [
        m.strip() for m in str(args.modes or "").split(",") if m.strip()
    ]
    invalid_modes = [m for m in requested_modes if m not in ALL_SEARCH_MODES]
    if not requested_modes or invalid_modes:
        print(
            "BENCHMARK ERROR: invalid search mode(s): {} (valid: {})".format(
                ", ".join(invalid_modes) or "<empty>",
                ", ".join(ALL_SEARCH_MODES),
            ),
            file=sys.stderr,
        )
        return 2

    if args.validate_only:
        summary = {
            "validated": True,
            "entry_count": len(selected_entries),
            "reproducible_count": sum(
                1 for e in selected_entries if e.reproducible
            ),
            "unreproducible_count": sum(
                1 for e in selected_entries if not e.reproducible
            ),
            "uniform_limits": uniform_limits_dict(),
            "entries": [e.id for e in selected_entries],
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    renode_version = (
        str(args.renode_version).strip()
        if args.renode_version
        else probe_renode_version(args.renode_test)
    )
    results_dir = args.results_dir.resolve()
    evaluated_entries: List[Dict[str, Any]] = []
    had_infra_error = False

    try:
        for entry in selected_entries:
            evaluated = evaluate_entry(
                entry,
                modes=requested_modes,
                results_dir=results_dir,
                repo_root=repo_root,
                renode_test=args.renode_test,
                workers=args.workers,
                timeout_s=args.timeout,
                score_only=args.score_only,
                resume=args.resume,
            )
            for m_score in (evaluated.get("modes") or {}).values():
                if (
                    isinstance(m_score, Mapping)
                    and m_score.get("status") == "infrastructure_error"
                ):
                    had_infra_error = True
            evaluated_entries.append(evaluated)
    except (BenchmarkError, subprocess.TimeoutExpired) as exc:
        print("BENCHMARK EXECUTION ERROR: {}".format(exc), file=sys.stderr)
        return 2

    suite_payload: Dict[str, Any] = {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "renode_version": renode_version,
        "generated_utc": (
            dt.datetime.now(dt.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        ),
        "modes": requested_modes,
        "uniform_limits": uniform_limits_dict(),
        "summary": {
            "total_entries": len(evaluated_entries),
            "reproducible_entries": sum(
                1 for item in evaluated_entries if item.get("reproducible")
            ),
            "unreproducible_entries": sum(
                1 for item in evaluated_entries if not item.get("reproducible")
            ),
            "found_by_mode": {
                mode: sum(
                    1
                    for item in evaluated_entries
                    if item.get("reproducible")
                    and isinstance((item.get("modes") or {}).get(mode), Mapping)
                    and bool(item["modes"][mode].get("found"))
                )
                for mode in requested_modes
            },
            "limit_hit_by_mode": {
                mode: sum(
                    1
                    for item in evaluated_entries
                    if item.get("reproducible")
                    and isinstance((item.get("modes") or {}).get(mode), Mapping)
                    and bool(item["modes"][mode].get("limit_hit"))
                )
                for mode in requested_modes
            },
        },
        "entries": evaluated_entries,
    }

    markdown = render_markdown_results_table(suite_payload)

    if args.output is not None:
        out_path = args.output.resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(suite_payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    if args.markdown_output is not None:
        md_path = args.markdown_output.resolve()
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(markdown, encoding="utf-8")

    print(markdown)
    return 1 if had_infra_error else 0


if __name__ == "__main__":
    raise SystemExit(main())
