# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""Bisect a source history using repeated observations of one explicit point."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time


PACKAGE = Path(__file__).resolve().parent
RUNTIME = PACKAGE / "runtime" if (PACKAGE / "runtime").is_dir() else PACKAGE.parent
RECORD_TRIAL = RUNTIME / "scripts/record_recovery_trial.py"


def add_arguments(parser):
    parser.add_argument("--repo", type=Path, required=True, help="source repository")
    parser.add_argument("--good", required=True, help="revision where the point passes")
    parser.add_argument("--bad", required=True, help="revision where the point fails")
    parser.add_argument("--find", choices=("regression", "fix"), default="regression",
                        help="direction to search for: regression or fix (default: regression)")
    parser.add_argument("--build", required=True, help="shell command exporting build outputs to $BISECT_OUT")
    parser.add_argument("--trial", type=Path, default=RECORD_TRIAL,
                        help="point test executable (default: built-in profile point runner)")
    parser.add_argument("--profile", type=Path, required=True, help="profile YAML path")
    parser.add_argument("--point", default=None,
                        help="one raw write or erase index, e.g. w0, or an ordered tuple, e.g. w0,e1 (optional when --keys is given)")
    parser.add_argument("--keys", default=None,
                        help="chain key JSON/YAML (inline or file path) resolving the target cut by function, call chain, and target across revisions")
    parser.add_argument("--torn-word-mode", default=None,
                        help="pin a torn-word mode (or comma-separated per-cut modes) on the selected point")
    parser.add_argument("--report", type=Path, default=None,
                        help="campaign audit report JSON used to copy the recorded torn-word mode and cut identity of --point")
    parser.add_argument("--repeat", type=int, default=3, help="repeated trials per revision (default: 3)")
    parser.add_argument("--timeout", type=float, default=300.0, help="seconds per build or trial (default: 300)")
    parser.add_argument("--state-dir", type=Path, required=True, help="persistent session and report directory")
    parser.add_argument("--cache-dir", type=Path, help="build cache, defaults to the session's cache directory")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path, value):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False, encoding="utf-8") as file:
        json.dump(value, file, indent=2)
        file.write("\n")
    os.replace(file.name, path)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def git(repo, *args, check=True):
    result = subprocess.run(
        ["git", "-C", repo, *args], capture_output=True, text=True,
        env={**os.environ, "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0"},
    )
    if check and result.returncode:
        raise ValueError(result.stderr.strip() or result.stdout.strip() or f"git {args[0]} failed")
    return result


@contextmanager
def locked(path, *, wait=False):
    import fcntl

    with path.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            raise ValueError(f"session already in use: {path.parent}") from None
        yield lock


def registered(repo, path):
    records = git(repo, "worktree", "list", "--porcelain", "-z").stdout.split("\0")
    return f"worktree {path}" in records


def remove_worktree(repo, path):
    if registered(repo, path):
        git(repo, "worktree", "remove", "--force", str(path))


@contextmanager
def worktree(repo, path, commit):
    # A killed session can leave its private checkout registered.
    remove_worktree(repo, path)
    git(repo, "worktree", "add", "--detach", str(path), commit)
    try:
        yield
    finally:
        remove_worktree(repo, path)


def _signal_process_group():
    scripts_dir = str(RUNTIME / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    from process_cleanup import signal_process_group

    return signal_process_group


def execute(command, cwd, env, timeout, log):
    start = time.monotonic()
    reason = None
    code = None
    signal_process_group = _signal_process_group()
    with log.open("wb") as stream:
        try:
            with subprocess.Popen(command, cwd=cwd, env=env, stdout=stream,
                                  stderr=subprocess.STDOUT, start_new_session=True) as process:
                try:
                    code = process.wait(timeout=timeout)
                finally:
                    # Include helpers left behind by a timed-out or interrupted command.
                    # A group that has already exited leaves the command's result as it is.
                    signal_process_group(process.pid, signal.SIGKILL)
        except subprocess.TimeoutExpired:
            reason = f"timeout after {timeout}s"
        except OSError as exc:
            reason = str(exc)
    return {"seconds": time.monotonic() - start, "exit_code": code, "error": reason, "log": log.name}


def build(config, state, commit, logs):
    # A Git commit identifies its tree. The command must identify its toolchain
    # and other external build inputs for reuse across sessions.
    key = digest(json.dumps([commit, config["build"]]).encode())
    cache = Path(config["cache"])
    cache.mkdir(parents=True, exist_ok=True)
    entry = cache / key
    with locked(cache / (key + ".lock"), wait=True):
        if entry.exists():
            info = read_json(entry / "build.json")
            return entry / "out", {**info, "cached": True, "seconds": 0.0, "log": None}
        with tempfile.TemporaryDirectory(dir=cache, prefix=key + ".") as staging:
            stage = Path(staging)
            out = stage / "out"
            out.mkdir()
            tree = state / "build-tree"
            with worktree(config["repo"], tree, commit):
                info = execute(
                    ["/bin/sh", "-c", config["build"]], tree,
                    {**os.environ, "BISECT_OUT": str(out)}, config["timeout"], logs / "build.log",
                )
            info.update(cached=False, key=key)
            if info["exit_code"] == 0 and not any(p.is_file() for p in out.rglob("*")):
                info["error"] = "build exported no files"
            if info["exit_code"] or info["error"]:
                return None, info
            if any(p.is_symlink() or not (p.is_dir() or p.is_file()) for p in out.rglob("*")):
                info["error"] = "build exports must be regular files and directories"
                return None, info
            save_json(stage / "build.json", info)
            stage.rename(entry)
            return entry / "out", info


def _row_matches_point(row, cuts):
    if not isinstance(row, dict) or row.get("is_control"):
        return False
    if len(cuts) == 1:
        op, idx = cuts[0]
        return row.get("fault_at") == idx and row.get("fault_type") == op
    if len(cuts) == 2:
        (op1, idx1), (op2, idx2) = cuts
        expected_type = f"p2:{idx1}:{idx2}:{op1}:{op2}"
        p2 = row.get("phase2_fault")
        if row.get("fault_at") != idx1 or row.get("fault_type") not in ("p2", expected_type):
            return False
        return (
            isinstance(p2, dict)
            and p2.get("p1_fault_at") == idx1
            and p2.get("p2_fault_at") == idx2
            and p2.get("p1_fault_type") == op1
            and p2.get("p2_fault_type") == op2
        )
    expected_code = "pc:" + ":".join(f"{idx}:{op}" for op, idx in cuts)
    chain = row.get("phase2_fault_chain")
    if row.get("fault_at") != cuts[0][1] or row.get("fault_type") not in ("pc", expected_code):
        return False
    recorded = chain.get("cuts") if isinstance(chain, dict) else None
    if not isinstance(recorded, list) or len(recorded) != len(cuts):
        return False
    return all(
        isinstance(item, dict) and item.get("fault_at") == idx and item.get("fault_type") == op
        for (op, idx), item in zip(cuts, recorded)
    )


def _load_bisect_keys(raw_keys):
    scripts_dir = str(RUNTIME / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import yaml
    from chain_corpus import ChainCorpusError, _validate_key, load_keys_spec

    try:
        keys = load_keys_spec(raw_keys)
    except ChainCorpusError:
        # Also accept a single inline key mapping {"kind": ...} for convenience.
        try:
            parsed = yaml.safe_load(str(raw_keys))
        except Exception as exc:
            raise ValueError(f"invalid --keys specification: {exc}") from exc
        if isinstance(parsed, dict) and "kind" in parsed:
            try:
                keys = [_validate_key(parsed, "keys[0]", require_index_hint=False)]
            except ChainCorpusError as exc:
                raise ValueError(str(exc)) from exc
        else:
            raise ValueError(
                "--keys must be a file path or YAML/JSON cut key (or non-empty list of cut keys)"
            )
    if not keys or len(keys) > 8:
        raise ValueError("--keys expects 1 to 8 cut keys")
    return keys


def _default_point_for_keys(keys):
    tokens = []
    for key in keys:
        idx = key.get("index_hint")
        if not isinstance(idx, int) or isinstance(idx, bool) or idx < 0:
            return "key"
        op = "e" if str(key.get("kind") or "") == "erase" else "w"
        tokens.append(f"{op}{idx}")
    return ",".join(tokens)


def _extract_row_cut_identity(row):
    if not isinstance(row, dict):
        return None
    mfe = row.get("mram_fault_evidence") if isinstance(row.get("mram_fault_evidence"), dict) else {}
    sigs = row.get("signals") if isinstance(row.get("signals"), dict) else {}
    identity = {}
    addr = row.get("fault_address") or mfe.get("fault_address")
    if addr is not None:
        identity["fault_address"] = str(addr)
    pc = row.get("fault_pc") or mfe.get("fault_pc")
    if pc is not None:
        identity["fault_pc"] = str(pc)
    ctx = row.get("fault_call_context") or mfe.get("fault_call_context") or sigs.get("fault_call_context")
    if ctx is not None:
        identity["fault_call_context"] = str(ctx)
    if row.get("function"):
        identity["function"] = str(row["function"])
    if isinstance(row.get("call_chain"), list):
        identity["call_chain"] = [str(f) for f in row["call_chain"]]
    return identity or None


def _extract_report_point_metadata(report_path, point):
    cuts = [(tok[0], int(tok[1:])) for tok in point.split(",")]
    data = read_json(report_path)
    rows = data.get("runtime_sweep_results")
    if not isinstance(rows, list):
        raise ValueError(f"--report {report_path} is missing runtime_sweep_results")
    matches = [r for r in rows if _row_matches_point(r, cuts)]
    if not matches:
        raise ValueError(f"--report {report_path} contains no row matching point {point}")
    row = matches[0]
    mode = None
    if len(cuts) == 1:
        sigs = row.get("signals") if isinstance(row.get("signals"), dict) else {}
        raw_mode = (
            row.get("mram_torn_word")
            or row.get("torn_word")
            or sigs.get("mram_torn_word_mode")
            or sigs.get("torn_word_mode")
        )
        mode = str(raw_mode).strip().lower() if raw_mode else None
    elif len(cuts) == 2:
        p2 = row.get("phase2_fault") or {}
        m1 = p2.get("p1_mram_torn_word") or p2.get("p1_torn_word")
        m2 = p2.get("p2_mram_torn_word") or p2.get("p2_torn_word")
        if m1 and m2:
            mode = f"{str(m1).strip().lower()},{str(m2).strip().lower()}"
    else:
        chain_cuts = (row.get("phase2_fault_chain") or {}).get("cuts") or []
        modes = [
            str(c.get("mram_torn_word") or c.get("torn_word")).strip().lower()
            for c in chain_cuts
            if isinstance(c, dict) and (c.get("mram_torn_word") or c.get("torn_word"))
        ]
        if len(modes) == len(cuts):
            mode = ",".join(modes)
    return mode, _extract_row_cut_identity(row)


def _cut_identities_differ(reference, observed):
    if not isinstance(reference, dict) or not isinstance(observed, dict):
        return None
    reasons = []
    if (
        reference.get("fault_address") is not None
        and observed.get("fault_address") is not None
        and str(reference["fault_address"]).lower() != str(observed["fault_address"]).lower()
    ):
        reasons.append(
            f"fault_address changed from {reference['fault_address']} to {observed['fault_address']}"
        )
    if (
        reference.get("function") is not None
        and observed.get("function") is not None
        and str(reference["function"]) != str(observed["function"])
    ):
        reasons.append(
            f"function changed from {reference['function']} to {observed['function']}"
        )
    if (
        isinstance(reference.get("call_chain"), list)
        and isinstance(observed.get("call_chain"), list)
        and reference["call_chain"] != observed["call_chain"]
    ):
        reasons.append(
            f"call_chain changed from {reference['call_chain']} to {observed['call_chain']}"
        )
    # fault_call_context holds the PC, link register, stack pointer and stack
    # bytes of the write.  Every one of them shifts when unrelated code moves,
    # so the raw context never identifies the cut and is not compared.  The PC
    # alone stands in for the function only when neither revision resolved one.
    if (
        not reasons
        and reference.get("function") is None
        and observed.get("function") is None
        and reference.get("fault_pc") is not None
        and observed.get("fault_pc") is not None
        and str(reference["fault_pc"]).lower() != str(observed["fault_pc"]).lower()
    ):
        reasons.append(
            f"fault_pc changed from {reference['fault_pc']} to {observed['fault_pc']}"
        )
    return "; ".join(reasons) if reasons else None


def _annotate_moved_points(report):
    config = report.get("config") or {}
    steps = report.get("steps") or []
    is_key_based = bool(config.get("keys"))
    reference_identity = config.get("recorded_cut_identity")
    if not is_key_based and reference_identity is None:
        for row in steps:
            if isinstance(row.get("cut_identity"), dict):
                reference_identity = row["cut_identity"]
                break
    reference_point = config.get("point") if config.get("point") != "key" else None
    if is_key_based and reference_point is None:
        for row in steps:
            if row.get("resolved_point"):
                reference_point = row["resolved_point"]
                break

    moved_commits = []
    warnings = []
    for row in steps:
        moved = bool(row.get("point_moved"))
        reason = row.get("point_moved_reason")
        if is_key_based:
            rp = row.get("resolved_point")
            if rp and reference_point and rp != reference_point:
                moved = True
                if not reason:
                    reason = f"resolved to {rp} instead of {reference_point}"
        elif reference_identity is not None and isinstance(row.get("cut_identity"), dict):
            diff = _cut_identities_differ(reference_identity, row["cut_identity"])
            if diff:
                moved = True
                reason = diff
        if moved:
            row["point_moved"] = True
            if reason:
                row["point_moved_reason"] = reason
            entry = {
                "commit": row["commit"],
                "resolved_point": row.get("resolved_point") or config.get("point"),
                "reason": reason or "point moved across revisions",
            }
            moved_commits.append(entry)
            warnings.append(
                f"point_moved at {row['commit'][:12]}: {entry['reason']}"
            )
    if moved_commits:
        report["point_moved"] = True
        report["point_moved_commits"] = moved_commits
        report["warnings"] = warnings
    else:
        report.pop("point_moved", None)
        report.pop("point_moved_commits", None)
        report.pop("warnings", None)


def trial(config, artifacts, logs, number):
    with tempfile.TemporaryDirectory(dir=logs) as scratch:
        directory = Path(scratch)
        cwd = directory / "build"
        shutil.copytree(artifacts, cwd)
        result = directory / "result.json"
        command = [config["trial"]]
        if Path(config["trial"]) == RECORD_TRIAL:
            command.insert(0, sys.executable)
        trial_env = {**os.environ, "BISECT_RESULT": str(result)}
        if config.get("torn_word_mode"):
            trial_env["BISECT_TORN_WORD_MODE"] = str(config["torn_word_mode"])
        if config.get("keys"):
            trial_env["BISECT_POINT_KEYS"] = json.dumps(config["keys"], sort_keys=True)
        run = execute(
            command + [config["profile"], config["point"]], cwd,
            trial_env, config["timeout"], logs / f"trial-{number}.log",
        )
        verdict = "skip"
        reason = run["error"]
        extra = {}
        if run["exit_code"] == 0:
            try:
                record = read_json(result)
                if not isinstance(record, dict) or record.get("verdict") not in ("pass", "fail", "skip"):
                    raise ValueError("expected a pass, fail or skip verdict")
                verdict = record["verdict"]
                reason = record.get("reason") or ("trial skipped" if verdict == "skip" else None)
                for field in (
                    "resolved_point",
                    "recorded_point",
                    "key_resolution",
                    "point_moved",
                    "point_moved_reason",
                    "cut_identity",
                ):
                    if field in record and record[field] is not None:
                        extra[field] = record[field]
            except (ValueError, OSError) as exc:
                reason = f"invalid trial result: {exc}"
        elif reason is None:
            reason = f"trial exited {run['exit_code']}"
        return {**run, "verdict": verdict, "reason": reason, **extra}


def verify_inputs(config):
    for name in ("profile", "trial"):
        if digest(Path(config[name]).read_bytes()) != config[f"{name}_sha256"]:
            raise ValueError(f"{name} changed during bisection")


def step(state, commit):
    report_path = state / "report.json"
    report = read_json(report_path)
    config = report["config"]
    rows = report["steps"]
    row = next((item for item in rows if item["commit"] == commit), None)
    if row is None:
        row = {"commit": commit, "runs": []}
        rows.append(row)
    if "verdict" not in row:
        logs = state / "logs" / commit
        logs.mkdir(parents=True, exist_ok=True)
        artifacts, info = build(config, state, commit, logs)
        if "build" not in row or not info["cached"]:
            row["build"] = info
        save_json(report_path, report)
        if artifacts is None:
            row.update(verdict="skip", reason=info["error"] or f"build exited {info['exit_code']}")
        else:
            while len(row["runs"]) < config["repeat"]:
                verify_inputs(config)
                observation = trial(config, artifacts, logs, len(row["runs"]) + 1)
                verify_inputs(config)
                row["runs"].append(observation)
                save_json(report_path, report)
            runs = row["runs"]
            skipped = next((run for run in runs if run["verdict"] == "skip"), None)
            resolved_points = {run["resolved_point"] for run in runs if run.get("resolved_point")}
            if skipped:
                row.update(verdict="skip", reason=skipped["reason"])
            elif len({run["verdict"] for run in runs}) != 1:
                row.update(verdict="skip", reason="trial verdicts disagree")
            elif len(resolved_points) > 1:
                row.update(verdict="skip", reason="resolved point disagreed across trials")
            else:
                row.update(verdict=runs[0]["verdict"], reason=None)
                if resolved_points:
                    row["resolved_point"] = next(iter(resolved_points))
                if runs[0].get("key_resolution"):
                    row["key_resolution"] = runs[0]["key_resolution"]
                if isinstance(runs[0].get("cut_identity"), dict):
                    row["cut_identity"] = runs[0]["cut_identity"]
                if any(run.get("point_moved") is True for run in runs):
                    row["point_moved"] = True
                    moved_run = next(run for run in runs if run.get("point_moved") is True)
                    if moved_run.get("point_moved_reason"):
                        row["point_moved_reason"] = moved_run["point_moved_reason"]
        _annotate_moved_points(report)
        save_json(report_path, report)
    return row["verdict"]


def classify(state, commit):
    verdict = step(state, commit)
    if verdict == "skip":
        return 125
    old = read_json(state / "report.json")["old_verdict"]
    return 0 if verdict == old else 1


def configuration(args, state):
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        raise ValueError("--timeout must be positive")
    if args.repeat < 1:
        raise ValueError("--repeat must be positive")
    keys_arg = getattr(args, "keys", None)
    parsed_keys = _load_bisect_keys(keys_arg) if keys_arg else None
    raw_point = args.point
    if raw_point is None and parsed_keys is None:
        raise ValueError("specify --point (raw write/erase index) or --keys (chain key)")
    if raw_point is not None:
        if not re.fullmatch(r"[we](?:0|[1-9][0-9]*)(?:,[we](?:0|[1-9][0-9]*)){0,7}", raw_point):
            raise ValueError("--point requires 1 to 8 explicit write/erase indices, such as w0, w3,w6 or w1,e2,w0")
    else:
        raw_point = _default_point_for_keys(parsed_keys)
    source = args.repo.resolve()
    bare = git(source, "rev-parse", "--is-bare-repository").stdout.strip() == "true"
    location = "--absolute-git-dir" if bare else "--show-toplevel"
    repo = Path(git(source, "rev-parse", location).stdout.strip()).resolve()
    cache = (args.cache_dir or state / "cache").resolve()
    if state.is_relative_to(repo) or cache.is_relative_to(repo):
        raise ValueError("place session and cache directories outside the source checkout")
    trial_path = args.trial.resolve(strict=True)
    if not trial_path.is_file() or (trial_path != RECORD_TRIAL and not os.access(trial_path, os.X_OK)):
        raise ValueError("--trial must name an executable file")
    if parsed_keys is not None and trial_path == RECORD_TRIAL and len(parsed_keys) != 1:
        raise ValueError("built-in bisect trial supports single-cut --keys; use a custom --trial for multi-cut keys")
    profile = args.profile.resolve(strict=True)
    config = dict(repo=str(repo), build=args.build, point=raw_point, find=args.find,
                  profile=str(profile), profile_sha256=digest(profile.read_bytes()),
                  trial=str(trial_path), trial_sha256=digest(trial_path.read_bytes()),
                  repeat=args.repeat, timeout=args.timeout, cache=str(cache))
    if parsed_keys is not None:
        config["keys"] = parsed_keys
    torn_word_mode = getattr(args, "torn_word_mode", None)
    report_path = getattr(args, "report", None)
    if report_path is not None:
        if raw_point == "key":
            raise ValueError("--report requires --point or a key with index_hint to locate the recorded row")
        resolved_report = report_path.resolve(strict=True)
        extracted_mode, recorded_identity = _extract_report_point_metadata(resolved_report, raw_point)
        if not torn_word_mode and extracted_mode:
            torn_word_mode = extracted_mode
        if recorded_identity:
            config["recorded_cut_identity"] = recorded_identity
    if torn_word_mode:
        config["torn_word_mode"] = str(torn_word_mode).strip().lower()
    for term in ("good", "bad"):
        ref = getattr(args, term)
        config[term] = git(repo, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").stdout.strip()
    return config


def git_probe(select, state, session_lock):
    command = ["git", "-C", select, "bisect", "run", sys.executable, str(Path(__file__).resolve()),
               "--step", str(state)]
    signal_process_group = _signal_process_group()
    with (state / "git-run.log").open("w") as log:
        # Keep the session locked while Git drives its callbacks, even if the
        # parent is killed before it can wait for Git.
        with subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                              env={**os.environ, "LC_ALL": "C"}, pass_fds=(session_lock.fileno(),)) as process:
            try:
                return process.wait()
            except BaseException:
                signal_process_group(process.pid, signal.SIGTERM)
                raise


def search(state, config, old, new, old_verdict, session_lock):
    select = state / "select-tree"
    log_path = state / "bisect.log"
    term_old, term_new = ("passing", "failing") if old_verdict == "pass" else ("failing", "passing")
    with worktree(config["repo"], select, new):
        for revision, expected in ((old, old_verdict), (new, "fail" if old_verdict == "pass" else "pass")):
            actual = step(state, revision)
            if actual != expected:
                return {"status": "endpoint_mismatch", "endpoint": revision, "expected": expected, "actual": actual}
        git(select, "bisect", "start", f"--term-old={term_old}", f"--term-new={term_new}", new, old, "--")
        log = git(select, "bisect", "log").stdout
        first = rf"^# first '?{term_new}'? commit: \[([0-9a-f]+)\]"
        possible = []
        if not re.search(first, log, re.M):
            exit_code = git_probe(select, state, session_lock)
            log = git(select, "bisect", "log").stdout
            possible = re.findall(rf"^# possible first '?{term_new}'? commit: \[([0-9a-f]+)\]", log, re.M)
            if exit_code and not possible:
                log_path.write_text(log)
                raise ValueError(f"git bisect run exited {exit_code}; see git-run.log")
        log_path.write_text(log)
        found = re.search(first, log, re.M)
        if found:
            return {"status": "found", "first_changed_commit": found[1]}
        if possible:
            return {"status": "ambiguous", "candidates": possible}
        raise ValueError("git bisect produced no conclusion; see bisect.log")


def run_session(args):
    state = args.state_dir.resolve()
    config = configuration(args, state)
    old_verdict = "pass" if args.find == "regression" else "fail"
    old, new = (config["good"], config["bad"]) if old_verdict == "pass" else (config["bad"], config["good"])
    if old == new or git(config["repo"], "merge-base", "--is-ancestor", old, new, check=False).returncode:
        raise ValueError("expected distinct, ordered endpoints; check --find, --good and --bad")
    state.mkdir(parents=True, exist_ok=True)
    path = state / "report.json"
    with locked(state / "session.lock") as session_lock:
        if path.exists():
            report = read_json(path)
            if report.get("config") != config:
                raise ValueError("session inputs changed; use a new --state-dir")
        else:
            if any(p.name != "session.lock" for p in state.iterdir()):
                raise ValueError("new session requires an empty --state-dir")
            report = {"config": config, "old_verdict": old_verdict, "status": "running", "steps": []}
            save_json(path, report)
        if report["status"] == "running":
            outcome = search(state, config, old, new, old_verdict, session_lock)
            report = read_json(path)
            report.update(outcome)
            _annotate_moved_points(report)
            save_json(path, report)
    print(report.get("first_changed_commit", report["status"]), path)
    return 0 if report["status"] == "found" else 2


def interrupt(signum, frame):
    raise KeyboardInterrupt


def run(args):
    previous = signal.signal(signal.SIGTERM, interrupt)
    try:
        return run_session(args)
    except KeyboardInterrupt:
        print("bisection interrupted; repeat the command to resume", file=sys.stderr)
        return 130
    finally:
        signal.signal(signal.SIGTERM, previous)


def main(argv):
    if len(argv) == 2 and argv[0] == "--step":
        signal.signal(signal.SIGTERM, interrupt)
        state = Path(argv[1])
        commit = git(Path.cwd(), "rev-parse", "HEAD").stdout.strip()
        try:
            return classify(state, commit)
        except KeyboardInterrupt:
            return 130
        except (ValueError, OSError) as exc:
            print(exc, file=sys.stderr)
            return 128
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    add_arguments(parser)
    try:
        return run(parser.parse_args(argv))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{exc}\n")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
