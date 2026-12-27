# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Shared CLI option help text, exit-status epilogs, and option-role consistency rules."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

# Single source of truth for help text shared between `tardigrade audit`
# (tardigrade/cli.py) and `scripts/audit_bootloader.py` so `--help` and the
# forwarded-options epilog can never drift apart.
SHARED_AUDIT_OPTION_HELP: Dict[str, str] = {
    "--profile": (
        "Path to a YAML bootloader profile (repeatable to audit multiple profiles "
        "in one emulator session)."
    ),
    "--output": (
        "Output JSON report path (repeatable to pair 1:1 with multiple --profile "
        "flags; mutually exclusive with --output-dir)."
    ),
    "--output-dir": (
        "Directory for per-profile JSON reports (<output-dir>/<profile.name>.json; "
        "mutually exclusive with --output)."
    ),
    "--peripheral-cache-dir": (
        "Shared directory for compiled C# peripheral assemblies reused across audits "
        "(default: $TARDIGRADE_PERIPHERAL_CACHE_DIR, $XDG_CACHE_HOME/tardigrade/peripherals, "
        "or ~/.cache/tardigrade/peripherals)."
    ),
    "--repo-root": (
        "Override the target project root used for relative paths inside the profile "
        "(useful when running via symlinks or outside a checkout)."
    ),
    "--clause-map": "Replacement YAML clause mapping for report evidence.",
    "--renode-test": (
        "Path to the renode-test executable, or docker://IMAGE to run inside Docker "
        "(default: $RENODE_TEST or renode-test)."
    ),
    "--resume-state-search": (
        "Continue a limited recovery state search from CHECKPOINT using this "
        "invocation's state and wall-time budgets."
    ),
    "--corpus": (
        "Read and atomically update this recovery-chain corpus YAML "
        "(overrides the profile's corpus.path)."
    ),
    "--corpus-output": (
        "Write updated corpus, sharded deltas, and rejected updates here so "
        "corpus.path / --corpus can remain read-only."
    ),
    "--results-dir": (
        "Directory for retained run artifacts (default: <repo-root>/results)."
    ),
    "--point-budget-s": (
        "Wall-clock budget in seconds (>0) for each fault point and all of its boot cycles."
    ),
    "--control-budget-s": (
        "Wall-clock budget in seconds (>0) for the clean control boot "
        "(separate from --point-budget-s; falls back to OTA_RENODE_CONTROL_TIMEOUT_S)."
    ),
    "--max-cuts": (
        "Evenly sample at most N (>=1) program and erase cuts, always keeping the "
        "first and last cut of every selected operation kind."
    ),
    "--target-revision": "Firmware revision identifier under test, recorded verbatim in the report.",
    "--fail-on-unclassified-findings": (
        "Fail the audit verdict only when a finding does not match exactly one configured known_findings class."
    ),
    "--require-complete-state-search": (
        "Fail unless the recovery state search completed with all required evidence checked."
    ),
    "--allow-empty-corpus": (
        "Allow a configured zero-entry chain corpus under --require-complete-state-search or replay_only."
    ),
    "--allow-deferred-corpus-replay": (
        "Allow deferred chain corpus replay entries under --require-complete-state-search."
    ),
    "--require-expected-points": (
        "Fail when an expect.points cut falls outside the requested fault plan."
    ),
    "--assert-expected-points": (
        "Return assertion failure (exit 1) when expect.points fails, even with --no-assert-verdict."
    ),
}

# Concise exit-status summaries shown in each command's `--help` epilog and
# in the generated CLI reference.
COMMAND_EXIT_STATUSES: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "doctor": (
        ("0", "Renode and Python dependencies passed, or Docker answered with no broken local Renode."),
        ("1", "Environment check failed."),
        ("2", "Usage error."),
    ),
    "check": (
        ("0", "All supplied profiles passed pre-Renode validation."),
        ("2", "Usage error, invalid profile or input, or compiled flash-map mismatch."),
        ("3", "Runner, host or saved corpus failure."),
    ),
    "init": (
        ("0", "Starter profile written (and clean control passed if --control was set)."),
        ("2", "Usage error, invalid input, or incomplete layout."),
        ("other", "With --control, propagates the audit exit status (1, 2, 3, 124, or 128+signal)."),
    ),
    "audit": (
        ("0", "Audit passed all configured assertions."),
        ("1", "Clean assertion, verdict, expectation or corpus-policy failure, or reported flash-map mismatch."),
        ("2", "Usage error, invalid environment variable, profile, input or option, or flash-map mismatch with --check-only."),
        ("3", "Infrastructure failure (including saved cache, checkpoint or corpus), CLEAN CONTROL FAILED, INCONCLUSIVE or incomplete evidence."),
        ("124", "tardigrade audit --timeout hard-kill backstop expired before child exited."),
        ("128+N", "Interrupted by signal N (for example 130 on SIGINT)."),
    ),
    "demo": (
        ("0", "Both demo profiles matched their expected verdicts."),
        ("1", "Demo smoke check failed."),
        ("2", "Usage error, setup error, or renode-test not found."),
    ),
    "bisect": (
        ("0", "Unique first-changed commit found."),
        ("2", "Usage error, invalid input, or inconclusive bisection."),
        ("130", "Interrupted (repeat command to resume)."),
    ),
    "report": (
        ("0", "Report rendered, summarized, or rejudged cleanly."),
        ("1", "--markdown-summary --fail-on-error saw a failing report, or --rejudge failed verdict assertions."),
        ("2", "Usage error, mode/option conflict, or missing/malformed input report or profile."),
    ),
    "merge-state-search": (
        ("0", "Shard reports merged cleanly."),
        ("1", "Merged corpus policy failed."),
        ("2", "Usage error, invalid/incomplete shard input, or shard mismatch."),
    ),
    "merge-cut-coverage": (
        ("0", "Summary written."),
        ("1", "--require-complete and a merged rotation has cells that were not judged."),
        ("2", "Usage error, unreadable input, or an input that is not a rotated audit report or cut-coverage summary."),
    ),
    "corpus": (
        ("0", "Subcommand succeeded."),
        ("1", "Guarded publication, merge, or supersession refused (see subcommand --help)."),
        ("2", "Usage error or invalid input."),
    ),
    "corpus merge": (
        ("0", "Corpus merged and written cleanly."),
        ("1", "Refused by corpus integrity, policy, or unreadable delta (writes refused --summary when requested)."),
        ("2", "Usage error, missing --working/--output/--profile, or conflicting paths."),
    ),
    "corpus publish-shard": (
        ("0", "Shard delta(s) published, or exploration-only delta(s) validated without write."),
        ("1", "Refused by provenance, policy, write failure, or invalid delta."),
        ("2", "Usage error, missing --working/--profile, or conflicting paths."),
    ),
    "corpus supersede": (
        ("0", "Protected entry superseded cleanly."),
        ("1", "Refused (missing entry, invalid keys, ineligible source, or write failure)."),
        ("2", "Usage error or conflicting paths."),
    ),
    "corpus ids": (
        ("0", "IDs computed or corpus inventoried cleanly."),
        ("2", "Usage error or invalid/missing --corpus or --keys input."),
    ),
    "debug": (
        ("0", "Debug session completed cleanly."),
        ("2", "Usage error or missing/invalid report, point, state, or profile."),
    ),
    "export-repro": (
        ("0", "Reproducer bundle exported cleanly."),
        ("2", "Usage error or missing/invalid report, point, state, profile, or Renode version mismatch."),
    ),
    "perf": (
        ("0", "Action succeeded and any checked budget passed."),
        ("1", "Budget violated (or wrapped command exited 1 in record)."),
        ("2", "Usage error or malformed input."),
        ("other", "perf record propagates the wrapped command's non-zero exit status."),
    ),
    "perf analyze": (
        ("0", "Report analyzed (and optional --budget passed)."),
        ("1", "Optional --budget violated."),
        ("2", "Usage error or malformed report/budget JSON."),
    ),
    "perf record": (
        ("0", "Wrapped command exited 0 and optional --budget passed."),
        ("1", "Optional --budget violated (or wrapped command exited 1)."),
        ("2", "Usage error or malformed input."),
        ("other", "Propagates the wrapped command's non-zero exit status."),
    ),
    "perf check": (
        ("0", "Budget check passed."),
        ("1", "Budget check failed."),
        ("2", "Usage error or malformed measurement/report/budget JSON."),
    ),
}


def format_exit_status_epilog(command: str) -> str:
    """Format the exit-status epilog block for ``command``."""
    rows = COMMAND_EXIT_STATUSES.get(command)
    if not rows:
        return ""
    lines = ["Exit statuses:"]
    for code, desc in rows:
        lines.append(f"  {code:<6} {desc}")
    return "\n".join(lines)


def format_command_epilog(
    command: str,
    *,
    env_command: Optional[str] = None,
    extra_sections: Sequence[str] = (),
) -> str:
    """Combine optional extra sections, environment variables, and exit statuses."""
    from env_options import format_command_env_epilog

    sections: List[str] = [s.rstrip() for s in extra_sections if s and s.strip()]
    env_key = command if env_command is None else env_command
    if env_key:
        env_block = format_command_env_epilog(env_key)
        if env_block:
            sections.append(env_block)
    exit_block = format_exit_status_epilog(command)
    if exit_block:
        sections.append(exit_block)
    return "\n\n".join(sections)


# Canonical option roles enforced across all Tardigrade CLI parsers (item 336).
# Allowed roles:
#   - "input_path": reads an existing file, directory, or working repository/corpus
#   - "output_path": writes an output file or directory
#   - "flag": boolean switch (nargs == 0)
#   - "count": numeric value (int or float count, timeout, budget, port, step, interval)
#   - "value": non-path string, identifier, mode, or command option
VALID_OPTION_ROLES = frozenset({"input_path", "output_path", "flag", "count", "value"})

CANONICAL_OPTION_ROLES: Dict[str, str] = {
    # Input paths
    "--audit-report": "input_path",
    "--authorization-review-trace": "input_path",
    "--bootloader": "input_path",
    "--budget": "input_path",
    "--build-dir": "input_path",
    "--bundle": "input_path",
    "--clause-map": "input_path",
    "--corpus": "input_path",
    "--elf": "input_path",
    "--input": "input_path",
    "--measurement": "input_path",
    "--primary": "input_path",
    "--profile": "input_path",
    "--renode-remote-server-dir": "input_path",
    "--repo": "input_path",
    "--repo-root": "input_path",
    "--repro": "input_path",
    "--report": "input_path",
    "--resume-state-search": "input_path",
    "--reuse-calibration": "input_path",
    "--robot-suite": "input_path",
    "--trace": "input_path",
    "--trial": "input_path",
    "--update": "input_path",
    "--working": "input_path",
    # Output paths
    "-o": "output_path",
    "--cache-dir": "output_path",
    "--corpus-output": "output_path",
    "--fuzz-crash-dir": "output_path",
    "--html": "output_path",
    "--json-output": "output_path",
    "--junit": "output_path",
    "--output": "output_path",
    "--output-dir": "output_path",
    "--peripheral-cache-dir": "output_path",
    "--results-dir": "output_path",
    "--sarif": "output_path",
    "--state-dir": "output_path",
    "--summary": "output_path",
    # Flags (nargs == 0)
    "--allow-bounded-search": "flag",
    "--allow-deferred-corpus-replay": "flag",
    "--allow-empty-corpus": "flag",
    "--allow-mcuboot-state-evaluator": "flag",
    "--allow-unknown-keys": "flag",
    "--archive": "flag",
    "--assert-expected-points": "flag",
    "--control": "flag",
    "--check-only": "flag",
    "--debug": "flag",
    "--discovery-report": "flag",
    "--explain-multi-fault-plan": "flag",
    "--exploration-only": "flag",
    "--fail-on-error": "flag",
    "--fail-on-unclassified-findings": "flag",
    "--force": "flag",
    "--full-first-cut-states": "flag",
    "--ignore-replay-policy": "flag",
    "--json": "flag",
    "--keep-run-artifacts": "flag",
    "--markdown-summary": "flag",
    "--no-assert-control-boots": "flag",
    "--no-assert-verdict": "flag",
    "--no-control": "flag",
    "--no-hash-bypass": "flag",
    "--no-trace-replay": "flag",
    "--plan-only": "flag",
    "--quick": "flag",
    "--recalibrate-on-unauthenticated-cache": "flag",
    "--rejudge": "flag",
    "--replay-only": "flag",
    "--require-complete-state-search": "flag",
    "--require-expected-points": "flag",
    "--siblings": "flag",
    "--skip-boundary-campaign": "flag",
    "--skip-multi-fault": "flag",
    "--skip-terminal-errors": "flag",
    "--strict-profile": "flag",
    "--summary-json": "flag",
    "--trust-unsigned-calibration-cache": "flag",
    # Counts / numeric quantities
    "--control-budget-s": "count",
    "--fault-end": "count",
    "--fault-start": "count",
    "--fault-step": "count",
    "--max-batch-points": "count",
    "--max-cuts": "count",
    "--max-entries": "count",
    "--point-budget-s": "count",
    "--port": "count",
    "--prefix": "count",
    "--progress-stall-timeout-s": "count",
    "--repeat": "count",
    "--retain-not-found-runs": "count",
    "--sample-interval-ms": "count",
    "--shard-count": "count",
    "--shard-index": "count",
    "--sweep-deadline-reserve-s": "count",
    "--sweep-deadline-s": "count",
    "--timeout": "count",
    # Values (strings, identifiers, modes, executables)
    "--allow-renode-version": "value",
    "--at": "value",
    "--bad": "value",
    "--build": "value",
    "--by-keys": "value",
    "--entry": "value",
    "--evaluation-mode": "value",
    "--ex": "value",
    "--find": "value",
    "--gdb": "value",
    "--good": "value",
    "--keys": "value",
    "--point": "value",
    "--reason": "value",
    "--renode": "value",
    "--renode-test": "value",
    "--renode-version": "value",
    "--reproduction": "value",
    "--reuse-calibration-sha256": "value",
    "--robot-var": "value",
    "--seed-chain": "value",
    "--state": "value",
    "--stop": "value",
    "--stop-at": "value",
    "--target-revision": "value",
    "--torn-word-mode": "value",
    "--workers": "value",
}


def infer_action_role(action: argparse.Action, option_string: str) -> str:
    """Resolve the declared or structurally inferred role for ``option_string``."""
    explicit = getattr(action, "_tardigrade_role", None)
    if explicit is not None:
        if explicit not in VALID_OPTION_ROLES:
            raise ValueError(
                f"Invalid _tardigrade_role {explicit!r} on {option_string} "
                f"(expected one of {sorted(VALID_OPTION_ROLES)})"
            )
        return str(explicit)
    if option_string in CANONICAL_OPTION_ROLES:
        return CANONICAL_OPTION_ROLES[option_string]
    if action.nargs == 0:
        return "flag"
    if action.type in (int, float):
        return "count"
    if action.type is Path or getattr(action, "_tardigrade_is_path", False):
        if any(
            token in option_string
            for token in ("output", "summary", "junit", "sarif", "html", "results-dir", "crash-dir")
        ):
            return "output_path"
        return "input_path"
    return "value"


def check_option_role_consistency(
    named_parsers: Sequence[Tuple[str, argparse.ArgumentParser]],
) -> List[str]:
    """Validate that every non-deprecated option string has one consistent role across parsers.

    Returns a list of error strings (empty when consistent).
    """
    errors: List[str] = []
    seen: Dict[str, List[Tuple[str, str]]] = {}

    for parser_label, parser in named_parsers:
        for action in parser._actions:
            if isinstance(action, (argparse._HelpAction, argparse._SubParsersAction)):
                continue
            if action.help is argparse.SUPPRESS or getattr(
                action, "_tardigrade_deprecated_alias", None
            ):
                continue
            for opt in action.option_strings:
                try:
                    role = infer_action_role(action, opt)
                except ValueError as exc:
                    errors.append(f"{parser_label} {opt}: {exc}")
                    continue
                # Structural sanity check between role and nargs
                if action.nargs == 0 and role != "flag":
                    errors.append(
                        f"{parser_label} {opt}: flag action (nargs=0) has non-flag role {role!r}"
                    )
                elif action.nargs != 0 and role == "flag":
                    errors.append(
                        f"{parser_label} {opt}: value-taking action (nargs={action.nargs!r}) has role 'flag'"
                    )
                seen.setdefault(opt, []).append((parser_label, role))

    for opt, entries in sorted(seen.items()):
        roles = sorted({role for _, role in entries})
        if len(roles) > 1:
            detail = ", ".join(f"{label}={role}" for label, role in entries)
            errors.append(
                f"Option {opt} has conflicting roles across parsers ({', '.join(roles)}): {detail}"
            )
    return errors
