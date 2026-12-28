#!/usr/bin/env python3
"""Generic scenario/replay runner for tardigrade discovery workflows.

Scenarios orchestrate one or more audit runs without encoding bootloader-
specific semantics in the core tool. A scenario uses a base profile and
applies per-step profile overrides or replay specs.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import yaml
except ImportError as exc:  # pragma: no cover - runtime dependency check
    raise SystemExit("PyYAML is required for run_scenario.py (pip install pyyaml).") from exc

from audit_exit_codes import (
    EXIT_ASSERTION_FAILURE,
    EXIT_INFRA_FAILURE,
    EXIT_TIMEOUT,
    EXIT_USAGE_OR_PROFILE_ERROR,
)
from report_formats import add_report_options, child_report_args, collect_child_reports, validate_report_paths
from profile_loader import ProfileError, _load_yaml_document, load_profile_raw
from point_counts import render_point_counts_text
from process_cleanup import PGID_REGISTRY_ENV, terminate_registered_process_groups
from result_checks import _MISSING, _lookup_path as _walk_path, _tokenize_path
from verdicts import is_pass_verdict


SUPPORTED_SCHEMA_VERSIONS = {1}
SUPPORTED_REPLAY_KINDS = {"replay"}
SUPPORTED_STEP_KINDS = {"audit", "replay", "assert"}


class ScenarioError(Exception):
    """Raised when a scenario or replay spec is invalid."""


def _progress(message: str) -> None:
    print("[scenario] {}".format(message), flush=True)


def _terminate_child_process_group(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def _run_command_streamed(cmd: List[str], cwd: Path) -> Tuple[int, str, str]:
    lines: List[str] = []
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        start_new_session=True,
    )
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.append(line)
            print(line, end="", flush=True)
        proc.stdout.close()
        return_code = proc.wait()
    except BaseException:
        try:
            proc.stdout.close()
        except OSError:
            pass
        _terminate_child_process_group(proc)
        raise
    finally:
        # An audit step runs Renode in sessions of their own and records their
        # process groups in the registry named by TARDIGRADE_PGID_REGISTRY_DIR.
        # A step that was killed, or that was interrupted and then killed for
        # taking too long to exit, may not have stopped them all.
        terminate_registered_process_groups(grace_s=2.0)
    combined = "".join(lines)
    return return_code, combined, ""


def _summarize_step_report(step_id: str, report: Optional[Dict[str, Any]]) -> None:
    if not isinstance(report, dict):
        return
    verdict = report.get("verdict")
    runtime = ((report.get("summary") or {}).get("runtime_sweep") or {})
    if not isinstance(runtime, dict):
        if verdict:
            _progress("step {} verdict={}".format(step_id, verdict))
        return
    control = runtime.get("control") or {}
    point_counts = runtime.get("point_counts")
    total_points = runtime.get("total_fault_points")
    issue_points = runtime.get("issue_points")
    bricks = runtime.get("bricks")
    control_outcome = control.get("boot_outcome")
    details: List[str] = []
    if verdict is not None:
        details.append("verdict={}".format(verdict))
    if total_points is not None:
        details.append("main_runtime_injected_points={}".format(total_points))
    if issue_points is not None:
        details.append("main_runtime_issue_points={}".format(issue_points))
    if bricks is not None:
        details.append("main_runtime_bricks={}".format(bricks))
    if control_outcome is not None:
        details.append("control={}".format(control_outcome))
    if isinstance(point_counts, dict):
        for line in render_point_counts_text(point_counts).splitlines():
            _progress("step {} {}".format(step_id, line))
    if details:
        _progress("step {} {}".format(step_id, " ".join(details)))


def _report_verdict_passes(report: Optional[Dict[str, Any]]) -> bool:
    """Return True only for an explicit top-level PASS verdict."""
    if not isinstance(report, dict):
        return False
    return is_pass_verdict(report.get("verdict"))


def _report_has_explicit_verdict(report: Optional[Dict[str, Any]]) -> bool:
    """Return whether a child report contains a non-empty string verdict."""
    return bool(
        isinstance(report, dict)
        and isinstance(report.get("verdict"), str)
        and report["verdict"].strip()
    )


def _consistent_target_source(results: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return a shared child target source for the scenario wrapper.

    Each audit child remains authoritative.  The wrapper advertises one
    top-level value only when every audit/replay child declares provenance
    and those declarations agree, avoiding a misleading value for scenarios
    that intentionally compare different target revisions or have incomplete
    provenance. Assertion steps do not produce child audit reports and are
    therefore excluded.
    """
    sources: List[Dict[str, Any]] = []
    for step in (results.get("steps") or {}).values():
        if not isinstance(step, dict):
            continue
        kind = str(step.get("kind", "audit")).strip().lower()
        if kind not in {"audit", "replay"}:
            continue
        report = step.get("report")
        if not isinstance(report, dict):
            return None
        source = report.get("target_source")
        if not isinstance(source, dict) or not source:
            return None
        sources.append(source)
    if not sources or any(source != sources[0] for source in sources[1:]):
        return None
    return dict(sources[0])


def _scenario_asserts_step_verdict(
    steps: Sequence[Dict[str, Any]],
    audit_step_id: str,
) -> bool:
    """Return whether a scenario assertion explicitly owns this verdict."""
    expected_path = "steps.{}.report.verdict".format(audit_step_id)
    for step in steps:
        if str(step.get("kind", "audit")).strip().lower() != "assert":
            continue
        assertions = step.get("assertions")
        if not isinstance(assertions, list):
            continue
        for assertion in assertions:
            if (
                isinstance(assertion, dict)
                and str(assertion.get("path") or "").strip() == expected_path
                and str(assertion.get("op", "equals")).strip().lower()
                in {"equals", "not_equals", "in"}
            ):
                return True
    return False


def _parse_workers_option(value: str) -> str:
    raw = str(value).strip().lower()
    if raw in ("0", "profile"):
        return "profile"
    if raw == "auto":
        return "auto"
    try:
        parsed = int(raw, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "--workers must be an integer between 1 and 64, 'auto', 'profile', or 0"
        ) from exc
    if parsed < 1 or parsed > 64:
        raise argparse.ArgumentTypeError(
            "--workers must be between 1 and 64, 'auto', 'profile', or 0"
        )
    return str(parsed)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run a generic multi-step tardigrade scenario.",
        allow_abbrev=False,
    )
    parser.add_argument("--scenario", required=True, help="Scenario YAML/JSON path.")
    parser.add_argument("--output", required=True, help="Output JSON report path.")
    parser.add_argument(
        "--renode-test",
        default="",
        help="Override renode-test path or docker://IMAGE for all audit steps.",
    )
    parser.add_argument(
        "--renode-remote-server-dir",
        default="",
        help="Forward Renode remote server directory to audit steps.",
    )
    parser.add_argument(
        "--robot-var",
        action="append",
        default=[],
        metavar="KEY:VALUE",
        help="Extra Robot variable forwarded to every audit step (repeatable).",
    )
    parser.add_argument(
        "--keep-run-artifacts",
        action="store_true",
        help="Preserve per-step audit artifacts under results/scenario_runs.",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Run a smoke subset (first, middle, last fault points) for every audit step.",
    )
    parser.add_argument(
        "--fault-start",
        type=int,
        default=None,
        help="Override inclusive start fault point index for all audit steps.",
    )
    parser.add_argument(
        "--fault-end",
        type=int,
        default=None,
        help="Override exclusive end fault point index for all audit steps.",
    )
    parser.add_argument(
        "--workers",
        type=_parse_workers_option,
        default="profile",
        help="Override worker count for all audit steps (1-64, 'auto', 'profile', or 0 = use per-step YAML value).",
    )
    add_report_options(parser)
    args = parser.parse_args(argv)
    validate_report_paths(parser, args, [args.scenario])
    return args


def _load_data(path: Path, kind: str) -> Dict[str, Any]:
    try:
        raw = _load_yaml_document(path.read_text(encoding="utf-8"), path)
    except (OSError, ProfileError, ValueError) as exc:
        raise ScenarioError(str(exc)) from exc
    if not isinstance(raw, dict):
        raise ScenarioError("{} must be a mapping/object".format(path))
    try:
        version = int(raw.get("schema_version", 0))
    except (TypeError, ValueError, OverflowError) as exc:
        raise ScenarioError(f"{path}: schema_version must be an integer") from exc
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        raise ScenarioError(f"Unsupported {kind} schema_version {version} in {path}")
    return raw


def _deep_merge(base: Any, override: Any) -> Any:
    if isinstance(base, dict) and isinstance(override, dict):
        merged = dict(base)
        for key, value in override.items():
            if key in merged:
                merged[key] = _deep_merge(merged[key], value)
            else:
                merged[key] = value
        return merged
    return override


def _lookup_path(data: Any, path: str) -> Any:
    try:
        return _walk_path(data, path)
    except ValueError as exc:
        raise ScenarioError(str(exc)) from exc


def _resolve_repo_or_scenario_path(repo_root: Path, scenario_dir: Path, value: str) -> str:
    path = Path(value)
    if path.is_absolute():
        return str(path)
    scenario_candidate = (scenario_dir / path).resolve()
    if scenario_candidate.exists():
        return str(scenario_candidate)
    repo_candidate = (repo_root / path).resolve()
    if repo_candidate.exists():
        return str(repo_candidate)
    return str(scenario_candidate)


def _parse_step_assertions(raw: Sequence[Dict[str, Any]], step_index: int) -> List[Dict[str, Any]]:
    parsed: List[Dict[str, Any]] = []
    for idx, entry in enumerate(raw):
        context = f"steps[{step_index}].assertions[{idx}]"
        if not isinstance(entry, dict):
            raise ScenarioError(f"{context}: expected mapping")
        path = entry.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ScenarioError(f"{context}.path: expected non-empty string")
        path = path.strip()
        try:
            _tokenize_path(path)
        except ValueError as exc:
            raise ScenarioError(
                f"{context}.path: invalid index in {path!r}, expected an integer in brackets"
            ) from exc
        op = str(entry.get("op", "equals")).strip().lower()
        if op not in {"equals", "not_equals", "ge", "gt", "le", "lt", "exists", "in"}:
            raise ScenarioError(f"{context}.op: unsupported operator {op!r}")
        parsed.append(
            {
                "path": path,
                "op": op,
                "value": entry.get("value"),
            }
        )
    return parsed


def evaluate_assertions(context: Dict[str, Any], assertions: Sequence[Dict[str, Any]]) -> List[str]:
    failures: List[str] = []
    for assertion in assertions:
        path = assertion["path"]
        op = assertion["op"]
        expected = assertion.get("value")
        actual = _lookup_path(context, path)
        if op == "exists":
            if actual is _MISSING:
                failures.append("{} missing".format(path))
            continue
        if actual is _MISSING:
            failures.append("{} missing".format(path))
            continue
        if op == "equals" and actual != expected:
            failures.append("{} expected {!r}, got {!r}".format(path, expected, actual))
        elif op == "not_equals" and actual == expected:
            failures.append("{} unexpectedly matched {!r}".format(path, expected))
        elif op == "in" and actual not in (expected or []):
            failures.append("{} expected one of {!r}, got {!r}".format(path, expected, actual))
        elif op == "ge" and not (actual >= expected):
            failures.append("{} expected >= {!r}, got {!r}".format(path, expected, actual))
        elif op == "gt" and not (actual > expected):
            failures.append("{} expected > {!r}, got {!r}".format(path, expected, actual))
        elif op == "le" and not (actual <= expected):
            failures.append("{} expected <= {!r}, got {!r}".format(path, expected, actual))
        elif op == "lt" and not (actual < expected):
            failures.append("{} expected < {!r}, got {!r}".format(path, expected, actual))
    return failures


def load_replay_spec(path: Path) -> Dict[str, Any]:
    data = _load_data(path, "replay")
    kind = str(data.get("kind", "replay")).strip().lower()
    if kind not in SUPPORTED_REPLAY_KINDS:
        raise ScenarioError("Unsupported replay kind '{}' in {}".format(kind, path))
    overrides = data.get("profile_overrides", {})
    if not isinstance(overrides, dict):
        raise ScenarioError("replay.profile_overrides must be a mapping in {}".format(path))
    return data


def apply_replay_to_profile(
    profile_raw: Dict[str, Any],
    replay_raw: Dict[str, Any],
    inline_overrides: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    merged = _deep_merge(profile_raw, replay_raw.get("profile_overrides", {}))
    if inline_overrides:
        merged = _deep_merge(merged, inline_overrides)
    return merged


def build_audit_command(
    repo_root: Path,
    profile_path: Path,
    output_path: Path,
    step_audit: Dict[str, Any],
    args: argparse.Namespace,
) -> List[str]:
    cmd = [
        sys.executable,
        str(repo_root / "scripts" / "audit_bootloader.py"),
        "--profile",
        str(profile_path),
        "--output",
        str(output_path),
        "--no-assert-verdict",
        "--no-assert-control-boots",
    ]
    if args.renode_test:
        cmd.extend(["--renode-test", args.renode_test])
    if args.renode_remote_server_dir:
        cmd.extend(["--renode-remote-server-dir", args.renode_remote_server_dir])
    for robot_var in args.robot_var:
        cmd.extend(["--robot-var", robot_var])
    if getattr(args, "quick", False) or step_audit.get("quick"):
        cmd.append("--quick")
    if step_audit.get("no_control"):
        cmd.append("--no-control")
    if step_audit.get("no_trace_replay"):
        cmd.append("--no-trace-replay")
    if step_audit.get("no_hash_bypass"):
        cmd.append("--no-hash-bypass")
    if step_audit.get("keep_run_artifacts") or args.keep_run_artifacts:
        cmd.append("--keep-run-artifacts")
    for key in ("fault_start", "fault_end", "fault_step", "workers", "max_batch_points"):
        if key == "workers" and args.workers not in (None, "", 0, "0", "profile"):
            value = args.workers
        elif key == "fault_start" and getattr(args, "fault_start", None) is not None:
            value = args.fault_start
        elif key == "fault_end" and getattr(args, "fault_end", None) is not None:
            value = args.fault_end
        else:
            value = step_audit.get(key)
        if value is not None:
            cmd.extend(["--{}".format(key.replace("_", "-")), str(value)])
    evaluation_mode = step_audit.get("evaluation_mode")
    if evaluation_mode:
        cmd.extend(["--evaluation-mode", str(evaluation_mode)])
    for robot_var in step_audit.get("robot_vars", []) or []:
        cmd.extend(["--robot-var", str(robot_var)])
    return cmd


def run_audit_step(
    repo_root: Path,
    scenario_dir: Path,
    default_base_profile_path: Path,
    step: Dict[str, Any],
    tempdir: Path,
    args: argparse.Namespace,
    defer_verdict_to_assertion: bool = False,
) -> Dict[str, Any]:
    step_id = str(step.get("id") or "step")
    step_kind = str(step.get("kind", "audit")).strip().lower()
    step_audit = step.get("audit", {})
    if step_audit is None:
        step_audit = {}
    if not isinstance(step_audit, dict):
        raise ScenarioError("step {} audit: expected mapping".format(step_id))
    inline_overrides = step.get("profile_overrides", {})
    if inline_overrides is None:
        inline_overrides = {}
    if not isinstance(inline_overrides, dict):
        raise ScenarioError("step {} profile_overrides: expected mapping".format(step_id))

    step_base_profile_raw = step.get("base_profile")
    if step_base_profile_raw:
        base_profile_path = Path(
            _resolve_repo_or_scenario_path(repo_root, scenario_dir, str(step_base_profile_raw))
        )
    else:
        base_profile_path = default_base_profile_path
    # Materialize inheritance while the profile still lives beside its base
    # files.  The per-step profile is written to a temporary directory, where
    # an unresolved relative ``base_profile`` reference would point at the
    # wrong location and make otherwise valid scenarios fail to load.
    try:
        loaded_profile = load_profile_raw(base_profile_path)
    except (OSError, ValueError, TypeError) as exc:
        raise ProfileError(str(exc)) from exc
    if not isinstance(loaded_profile, dict):
        raise ProfileError(
            "base profile {} did not resolve to a mapping".format(
                base_profile_path
            )
        )
    profile_raw = dict(loaded_profile)
    profile_raw.pop("base_profile", None)
    replay_meta: Optional[Dict[str, Any]] = None
    if step_kind == "replay":
        replay_file = step.get("replay_file")
        if replay_file:
            replay_raw = load_replay_spec(
                Path(_resolve_repo_or_scenario_path(repo_root, scenario_dir, str(replay_file)))
            )
        else:
            replay_inline = step.get("replay")
            if not isinstance(replay_inline, dict):
                raise ScenarioError(
                    "step {} replay: expected replay mapping or replay_file".format(step_id)
                )
            replay_raw = replay_inline
        profile_raw = apply_replay_to_profile(profile_raw, replay_raw, inline_overrides)
        replay_meta = {
            "name": replay_raw.get("name"),
            "description": replay_raw.get("description"),
            "source": replay_raw.get("source"),
        }
    else:
        profile_raw = _deep_merge(profile_raw, inline_overrides)

    step_profile = tempdir / "{}_profile.yaml".format(step_id)
    step_output = tempdir / "{}_report.json".format(step_id)
    step_profile.write_text(yaml.safe_dump(profile_raw, sort_keys=False), encoding="utf-8")

    cmd = build_audit_command(repo_root, step_profile, step_output, step_audit, args)
    cmd.extend(child_report_args(args, step_output))
    _progress("starting step {} ({})".format(step_id, step_kind))
    _progress("profile {}".format(step_profile))
    proc_returncode, proc_stdout, proc_stderr = _run_command_streamed(cmd, repo_root)
    report: Optional[Dict[str, Any]] = None
    if step_output.exists():
        report = json.loads(step_output.read_text(encoding="utf-8"))
    _summarize_step_report(step_id, report)
    audit_status = "PASS" if (
        proc_returncode == 0
        and _report_has_explicit_verdict(report)
        and (
            defer_verdict_to_assertion
            or _report_verdict_passes(report)
        )
    ) else "FAIL"
    _progress(
        "completed step {} status={} exit={}".format(
            step_id,
            audit_status,
            proc_returncode,
        )
    )

    return {
        "id": step_id,
        "kind": step_kind,
        "base_profile": str(base_profile_path),
        "exit_code": proc_returncode,
        "status": audit_status,
        "verdict_policy": (
            "scenario_assertion" if defer_verdict_to_assertion else "require_pass"
        ),
        "command": cmd,
        "report": report,
        "stdout": proc_stdout,
        "stderr": proc_stderr,
        "replay": replay_meta,
    }


def load_scenario(path: Path) -> Dict[str, Any]:
    data = _load_data(path, "scenario")
    base_profile = str(data.get("base_profile", "")).strip()
    if not base_profile:
        raise ScenarioError("scenario.base_profile: expected non-empty string")
    steps = data.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ScenarioError("scenario.steps: expected non-empty list")
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            raise ScenarioError("steps[{}]: expected mapping".format(idx))
        kind = str(step.get("kind", "audit")).strip().lower()
        if kind not in SUPPORTED_STEP_KINDS:
            raise ScenarioError("steps[{}].kind: unsupported '{}'".format(idx, kind))
        step_id = str(step.get("id", "")).strip()
        if not step_id:
            raise ScenarioError("steps[{}].id: expected non-empty string".format(idx))
        if kind == "assert":
            assertions = step.get("assertions")
            if not isinstance(assertions, list) or not assertions:
                raise ScenarioError("steps[{}].assertions: expected non-empty list".format(idx))
            step["assertions"] = _parse_step_assertions(assertions, idx)
    return data


def main() -> int:
    args = parse_args()
    try:
        return _run_scenario(args)
    except (ScenarioError, ProfileError) as exc:
        label = "PROFILE ERROR" if isinstance(exc, ProfileError) else "SCENARIO ERROR"
        print(f"{label}: {' '.join(str(exc).splitlines())}", file=sys.stderr)
        return EXIT_USAGE_OR_PROFILE_ERROR


def _run_scenario(args: argparse.Namespace) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    scenario_path = Path(args.scenario).resolve()
    scenario_dir = scenario_path.parent
    scenario = load_scenario(scenario_path)
    base_profile_path = Path(
        _resolve_repo_or_scenario_path(repo_root, scenario_dir, str(scenario["base_profile"]))
    )

    results: Dict[str, Any] = {
        "scenario": {
            "name": scenario.get("name"),
            "path": str(scenario_path),
            "base_profile": str(base_profile_path),
        },
        "steps": {},
        "status": "PASS",
    }

    audit_exit_codes: set[int] = set()
    received_signal: List[int] = []
    prev_sigterm = None
    installed_sigterm = False
    owned_pgid_registry_dir: Optional[str] = None

    def _handle_sigterm(signum: int, _frame: Any) -> None:
        received_signal.append(signum)
        raise KeyboardInterrupt()

    try:
        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
            installed_sigterm = True
        except (ValueError, OSError):
            installed_sigterm = False

        # Audit steps inherit the registry; a caller's registry is kept so
        # that the caller can still stop what this run leaves behind.
        if not os.environ.get(PGID_REGISTRY_ENV, "").strip():
            owned_pgid_registry_dir = tempfile.mkdtemp(prefix="tardigrade_pgids_")
            os.environ[PGID_REGISTRY_ENV] = owned_pgid_registry_dir

        with tempfile.TemporaryDirectory(prefix="tardigrade_scenario_") as td:
            tempdir = Path(td)
            _progress("running scenario {}".format(scenario.get("name") or scenario_path.name))
            for step in scenario["steps"]:
                step_id = str(step["id"])
                kind = str(step.get("kind", "audit")).strip().lower()
                if kind in {"audit", "replay"}:
                    step_result = run_audit_step(
                        repo_root=repo_root,
                        scenario_dir=scenario_dir,
                        default_base_profile_path=base_profile_path,
                        step=step,
                        tempdir=tempdir,
                        args=args,
                        defer_verdict_to_assertion=_scenario_asserts_step_verdict(
                            scenario["steps"], step_id
                        ),
                    )
                    code = step_result["exit_code"]
                    if code != 0 and step_result["report"] is None:
                        if code == EXIT_USAGE_OR_PROFILE_ERROR:
                            # The child audit already labelled its input error.
                            diagnostic = step_result["stderr"] or step_result["stdout"]
                            print(" ".join(diagnostic.splitlines()), file=sys.stderr)
                            return EXIT_USAGE_OR_PROFILE_ERROR
                        print(
                            f"INFRASTRUCTURE FAILURE: audit step {step_id!r} "
                            f"exited with status {code} without a report",
                            file=sys.stderr,
                        )
                        return EXIT_TIMEOUT if code == EXIT_TIMEOUT else EXIT_INFRA_FAILURE
                    audit_exit_codes.add(code)
                    if step_result["status"] != "PASS":
                        results["status"] = "FAIL"
                    results["steps"][step_id] = step_result
                    continue

                assertions = step["assertions"]
                failures = evaluate_assertions(results, assertions)
                step_result = {
                    "id": step_id,
                    "kind": kind,
                    "assertions": assertions,
                    "failures": failures,
                    "status": "PASS" if not failures else "FAIL",
                }
                _progress(
                    "completed step {} status={} failures={}".format(
                        step_id,
                        step_result["status"],
                        len(failures),
                    )
                )
                if failures:
                    results["status"] = "FAIL"
                results["steps"][step_id] = step_result

            audit_steps = [step for step in results["steps"].values() if step.get("kind") in {"audit", "replay"}]
            if args.junit or args.sarif:
                collect_child_reports(args, [
                    (step["id"], tempdir / (step["id"] + "_report.json"), Path(step["base_profile"]),
                     f"Scenario step {step['id']} produced no report") for step in audit_steps
                ], root=repo_root)
            if args.html:
                from render_results_html import write_html
                write_html([(Path(step["base_profile"]), {**(step["report"] or {}), "profile": step["id"]})
                            for step in audit_steps], args.html)
    except KeyboardInterrupt:
        sig = received_signal[0] if received_signal else signal.SIGINT
        return 128 + int(sig)
    finally:
        if owned_pgid_registry_dir is not None:
            os.environ.pop(PGID_REGISTRY_ENV, None)
            shutil.rmtree(owned_pgid_registry_dir, ignore_errors=True)
        if installed_sigterm:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (ValueError, OSError):
                pass

    target_source = _consistent_target_source(results)
    if target_source is not None:
        results["target_source"] = target_source

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(results, indent=2, sort_keys=True))
    if EXIT_INFRA_FAILURE in audit_exit_codes:
        return EXIT_INFRA_FAILURE
    if EXIT_TIMEOUT in audit_exit_codes:
        return EXIT_TIMEOUT
    return EXIT_ASSERTION_FAILURE if results["status"] != "PASS" else 0


if __name__ == "__main__":
    raise SystemExit(main())
