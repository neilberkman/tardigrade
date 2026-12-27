"""Command line entry point for an installed Tardigrade distribution."""
from __future__ import annotations

import argparse
import difflib
import errno
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
from typing import Sequence

PACKAGE = Path(__file__).resolve().parent
# Checkout scripts and Renode includes use the same relative layout as the wheel.
RUNTIME = PACKAGE / "runtime" if (PACKAGE / "runtime").is_dir() else PACKAGE.parent
SUPPORTED_RENODE_VERSION = "1.17.1"
SUPPORTED_ROBOT_VERSION = "6.1"
RENODE_INSTALL_DOC = "docs/getting-started.md#install-renode"
EXIT_TIMEOUT = 124


def _format_timeout(value: float) -> str:
    numeric = float(value)
    return str(int(numeric)) if numeric.is_integer() else str(numeric)


def _deprecated_alias_action(canonical: str):
    class _DeprecatedOptionAction(argparse.Action):
        def __call__(self, parser_obj, namespace, values, option_string=None):
            if option_string:
                print(
                    f"{parser_obj.prog}: warning: {option_string} is deprecated and will be "
                    f"removed in a future release; use {canonical} instead",
                    file=sys.stderr,
                )
            setattr(namespace, self.dest, values)

    return _DeprecatedOptionAction


def _audit_path_options() -> set[str]:
    scripts_dir = str(RUNTIME / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import audit_bootloader

    return audit_bootloader.path_option_strings()


def _resolve_forwarded_path_args(
    args_list: list[str],
    path_options: set[str],
    base_dir: Path | None = None,
) -> list[str]:
    cwd = (base_dir or Path.cwd()).resolve()

    def _resolve_one(raw: str) -> str:
        if not raw:
            return raw
        candidate = Path(raw).expanduser()
        if not candidate.is_absolute():
            candidate = cwd / candidate
        return str(candidate.resolve())

    resolved: list[str] = []
    idx = 0
    passthrough = False
    while idx < len(args_list):
        token = args_list[idx]
        if passthrough:
            resolved.append(token)
            idx += 1
            continue
        if token == "--":
            passthrough = True
            resolved.append(token)
            idx += 1
            continue
        if token in path_options and idx + 1 < len(args_list):
            resolved.append(token)
            resolved.append(_resolve_one(args_list[idx + 1]))
            idx += 2
            continue
        if token.startswith("--") and "=" in token:
            opt, raw_val = token.split("=", 1)
            if opt in path_options and raw_val:
                resolved.append(f"{opt}={_resolve_one(raw_val)}")
                idx += 1
                continue
        resolved.append(token)
        idx += 1
    return resolved


def _validate_audit_child_args(
    audit_subparser: argparse.ArgumentParser,
    child_args: list[str],
) -> None:
    scripts_dir = str(RUNTIME / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import audit_bootloader

    ab_parser = audit_bootloader.build_arg_parser(prog="tardigrade audit")
    ab_parser.error = audit_subparser.error  # type: ignore[method-assign]
    ab_args, extra = ab_parser.parse_known_args(child_args)
    if extra:
        known_opts: set[str] = set()
        for src_parser in (audit_subparser, ab_parser):
            for action in src_parser._actions:
                if action.help == argparse.SUPPRESS:
                    continue
                for opt in action.option_strings or ():
                    if opt not in ("-h", "--help"):
                        known_opts.add(opt)
        suggestions: list[str] = []
        known_sorted = sorted(known_opts)
        for tok in extra:
            if tok.startswith("-"):
                flag = tok.split("=", 1)[0]
                matches = difflib.get_close_matches(flag, known_sorted, n=1, cutoff=0.6)
                if matches and matches[0] not in suggestions:
                    suggestions.append(matches[0])
        msg = f"unrecognized arguments: {' '.join(extra)}"
        if len(suggestions) == 1:
            msg += f" (did you mean {suggestions[0]}?)"
        elif suggestions:
            msg += f" (did you mean {', '.join(suggestions)}?)"
        audit_subparser.error(msg)
    audit_bootloader.validate_parsed_args(audit_subparser, ab_args)


def _create_umask_temp_file(directory: Path, prefix: str, suffix: str) -> tuple[int, str]:
    """Create a unique temp file honoring the process umask (unlike mkstemp 0600)."""
    for _ in range(100):
        candidate = str(directory / f"{prefix}{secrets.token_hex(6)}{suffix}")
        try:
            fd = os.open(
                candidate,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o666,
            )
            return fd, candidate
        except FileExistsError:
            continue
    raise OSError(errno.EEXIST, "could not create unique temporary file", str(directory))


def _write_json_atomic(path: Path, payload) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = _create_umask_temp_file(
        target.parent, prefix="." + target.name + ".", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(payload, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, target)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass


def probe(command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=8)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def _expected_robot_version(runner_path: Path) -> str:
    reqs_path = runner_path.resolve().parent / "tests" / "requirements.txt"
    try:
        text = reqs_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return SUPPORTED_ROBOT_VERSION
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        match = re.match(r"^robotframework\s*==\s*([^\s;]+)", line, re.I)
        if match:
            return match.group(1)
    return SUPPORTED_ROBOT_VERSION


def _renode_python_executable() -> str:
    return sys.executable


def _probe_renode_python(python_bin: str) -> tuple[bool, str]:
    try:
        result = subprocess.run(
            [python_bin, "-c", "import psutil, robot; print(robot.__version__)"],
            capture_output=True,
            text=True,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    if result.returncode == 0:
        return True, result.stdout.strip()
    detail = (result.stderr or result.stdout or "").strip()
    last_line = detail.splitlines()[-1] if detail else f"exit code {result.returncode}"
    return False, last_line


def doctor(args):
    print(f"Python {sys.version.split()[0]} ({sys.executable})")
    runner = shutil.which(args.renode_test)
    binary = Path(runner).resolve().with_name("renode") if runner else None
    version = probe([str(binary), "--version"]) if binary else ""
    match = re.search(r"\bRenode(?:,? version)?\s+v?(\d+\.\d+\.\d+)\b", version, re.I)
    supported = bool(match and match[1] == SUPPORTED_RENODE_VERSION)
    renode_python_ok = True
    if supported:
        print(f"Renode {match[1]} ({runner})")
        runner_path = Path(runner)
        renode_reqs = runner_path.resolve().parent / "tests" / "requirements.txt"
        expected_rf = _expected_robot_version(runner_path)
        python_bin = _renode_python_executable()
        py_ok, py_detail = _probe_renode_python(python_bin)
        install_cmd = (
            f"pip install -c requirements-renode-constraints.txt -r {renode_reqs} "
            "&& pip install -r requirements.txt"
        )
        if not py_ok:
            renode_python_ok = False
            print(
                f"Renode Python dependencies unavailable in {python_bin}: {py_detail}. "
                f"Install them with: {install_cmd} (or reinstall with: pip install .)."
            )
        elif py_detail != expected_rf:
            renode_python_ok = False
            print(
                f"Robot Framework {py_detail} is incompatible with Renode "
                f"{SUPPORTED_RENODE_VERSION} (requires robotframework=={expected_rf}). "
                f"Fix with: pip install 'robotframework=={expected_rf}' "
                f"(or: {install_cmd})."
            )
        else:
            print(f"Robot Framework {py_detail} (psutil ok)")
    else:
        reason = f"unsupported {match[1]}" if match else "unavailable"
        print(
            f"Renode {reason}. Install Renode {SUPPORTED_RENODE_VERSION} and set "
            f"RENODE_TEST to its renode-test (see {RENODE_INSTALL_DOC})."
        )
    client = shutil.which("docker")
    docker = probe([client, "version", "--format", "{{.Server.Version}}"]) if client else ""
    if docker:
        print(f"Docker {docker}")
    elif client:
        print("Docker server unavailable. Start the daemon and check access with docker version.")
    else:
        print("Docker unavailable. Install Docker Engine or Docker Desktop to use the Docker demo.")
    if supported and not renode_python_ok:
        return 1
    return 0 if (supported and renode_python_ok) or docker else 1


def _resolve_runner_arg(value: str) -> str:
    if not value or value.startswith("docker://"):
        return value
    if "/" in value or os.sep in value:
        candidate = Path(value).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        return str(candidate.resolve())
    return value


def _is_packaged_runtime() -> bool:
    return (PACKAGE / "runtime").is_dir()


def _looks_like_project_root(candidate: Path) -> bool:
    try:
        resolved = candidate.resolve()
    except OSError:
        return False
    if _is_packaged_runtime() and resolved == RUNTIME.resolve():
        return False
    if not _is_packaged_runtime() and resolved == RUNTIME.resolve():
        return True
    return (
        (resolved / "scripts" / "audit_bootloader.py").is_file()
        or (resolved / "platforms").is_dir()
        or (resolved / ".git").exists()
    )


def _project_root(
    profile_path: Path | None = None,
    repo_root: Path | None = None,
) -> Path:
    if repo_root is not None:
        return repo_root.expanduser().resolve()
    if profile_path is not None:
        resolved_profile = profile_path.expanduser().resolve()
        if _is_packaged_runtime():
            try:
                resolved_profile.relative_to(RUNTIME.resolve())
            except ValueError:
                pass
            else:
                return Path.cwd().resolve()
        for ancestor in resolved_profile.parents:
            if ancestor == ancestor.parent:
                break
            if _looks_like_project_root(ancestor):
                return ancestor.resolve()
        return resolved_profile.parent.resolve()
    return Path.cwd().resolve()


def _report_recorded_context(
    report_path: Path | None,
) -> tuple[Path | None, Path | None]:
    """Return ``(project_root, profile_path)`` recorded in a saved JSON report, if present."""
    if report_path is None:
        return None, None
    resolved_report = report_path.expanduser().resolve()
    try:
        data = json.loads(resolved_report.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, None
    if not isinstance(data, dict):
        return None, None
    recorded_root: Path | None = None
    raw_root = data.get("project_root")
    if isinstance(raw_root, str) and raw_root.strip():
        recorded_root = Path(raw_root).expanduser().resolve()
    recorded_profile: Path | None = None
    raw_profile = data.get("profile_path")
    if isinstance(raw_profile, str) and raw_profile.strip():
        cand = Path(raw_profile).expanduser()
        if not cand.is_absolute():
            if recorded_root is not None and (recorded_root / cand).is_file():
                cand = recorded_root / cand
            elif (resolved_report.parent / cand).is_file():
                cand = resolved_report.parent / cand
            elif recorded_root is not None:
                cand = recorded_root / cand
        recorded_profile = cand.resolve()
    return recorded_root, recorded_profile


def _resolve_report_command_root(
    *,
    report_path: Path | None,
    profile_path: Path | None,
    repo_root: Path | None,
) -> Path:
    if repo_root is not None:
        return repo_root.expanduser().resolve()
    recorded_root, recorded_profile = _report_recorded_context(report_path)
    if recorded_root is not None:
        return recorded_root
    if profile_path is not None:
        return _project_root(profile_path, repo_root=None)
    if recorded_profile is not None:
        return _project_root(recorded_profile, repo_root=None)
    return Path.cwd().resolve()


def _audit_workdir(profile_path: Path, repo_root: Path | None = None) -> Path:
    return _project_root(profile_path, repo_root=repo_root)


def _corpus_refusal_identifiers(item):
    identifiers = []
    for key in ("entry_id", "seed_id"):
        value = item.get(key)
        if value:
            identifiers.append(str(value))
    identifiers.extend(str(value) for value in item.get("entry_ids") or () if value)
    for record in item.get("records") or ():
        if isinstance(record, dict) and record.get("entry_id"):
            identifiers.append(str(record["entry_id"]))
    if item.get("shard") is not None:
        identifiers.append("shard-{}".format(item["shard"]))
    return list(dict.fromkeys(identifiers))


def _print_corpus_refusal(report):
    """Print one actionable line for every corpus publication rule."""
    working_base_items = []
    other_items = []
    for item in report.get("refused") or ():
        if isinstance(item, dict) and str(item.get("rule") or "") == "working_base":
            working_base_items.append(item)
        else:
            other_items.append(item)

    if working_base_items:
        reason = str(
            working_base_items[0].get("reason")
            or "delta base does not match the complete working corpus"
        )
        working_paths = list(
            dict.fromkeys(
                str(i["working_path"])
                for i in working_base_items
                if i.get("working_path")
            )
        )
        delta_paths = list(
            dict.fromkeys(
                str(i["delta_path"])
                for i in working_base_items
                if i.get("delta_path")
            )
        )
        details = []
        if working_paths:
            details.append("working: {}".format(", ".join(working_paths)))
        if delta_paths:
            details.append("delta(s): {}".format(", ".join(delta_paths)))
        suffix = " ({})".format("; ".join(details)) if details else ""
        print("refused working_base: {}{}".format(reason, suffix), file=sys.stderr)

    for item in other_items:
        if not isinstance(item, dict):
            print("refused: {}".format(item), file=sys.stderr)
            continue
        rule = str(item.get("rule") or "unknown_rule")
        identifiers = _corpus_refusal_identifiers(item)
        identity = " [{}]".format(", ".join(identifiers)) if identifiers else ""
        reason = str(item.get("reason") or "corpus publication rule failed")
        print("refused {}{}: {}".format(rule, identity, reason), file=sys.stderr)


def _corpus_profile_settings(profile_path: Path, repo_root: Path | None = None):
    sys.path.insert(0, str(RUNTIME / "scripts"))
    from profile_loader import format_profile_warnings_as_lines, load_profile

    resolved_profile = profile_path.expanduser().resolve()
    project_root = _audit_workdir(resolved_profile, repo_root=repo_root)
    with format_profile_warnings_as_lines():
        profile = load_profile(resolved_profile, repo_root=project_root)
    search = profile.fault_sweep.phase2_fault.state_search
    corpus = search.corpus
    if not corpus.path:
        raise ValueError(
            "--profile requires fault_sweep.phase2_fault.state_search.corpus.path"
        )
    corpus_path = Path(
        profile.resolve_path(project_root, corpus.path)
    ).expanduser().resolve()
    corpus_output_path = (
        Path(profile.resolve_path(project_root, corpus.output_path)).expanduser().resolve()
        if getattr(corpus, "output_path", None)
        else None
    )
    return {
        "path": corpus_path,
        "output_path": corpus_output_path,
        "retain_not_found_runs": int(corpus.retain_not_found_runs),
        "max_entries": int(corpus.max_entries),
        "seed_chains": list(corpus.seed_chains),
        "replay_shard": corpus.replay_shard,
        "shard_count": int(search.shard_count),
        "policy": {
            "error_on_regression": bool(corpus.error_on_regression),
            "error_on_different_failure": bool(
                corpus.error_on_different_failure
            ),
            "error_on_not_found": bool(corpus.error_on_not_found),
            "error_on_deferred": bool(corpus.error_on_deferred),
            "error_on_approximate": bool(corpus.error_on_approximate),
            "accept_group_size_change": bool(
                getattr(corpus, "accept_group_size_change", False)
            ),
        },
    }


def _missing_replay_shard_report(paths, replay_shard, shard_count):
    found = set()
    for path in paths:
        match = re.search(r"\.shard-(\d+)\.delta\.ya?ml$", Path(path).name)
        if match:
            found.add(int(match.group(1)))
    required = (
        set(range(int(shard_count)))
        if replay_shard == "all"
        else {int(replay_shard)}
    )
    missing = sorted(required - found)
    if not missing:
        return None
    return {
        "status": "refused",
        "added": [],
        "retired": [],
        "kept": [],
        "refused": [
            {
                "rule": "missing_replay_shard",
                "shard": shard,
                "reason": "missing corpus delta for replay shard {}".format(shard),
            }
            for shard in missing
        ],
    }


def run_audit(
    profile: Path | Sequence[Path],
    output: Path | Sequence[Path] | None,
    renode_test: str,
    timeout: float | None = None,
    extra_args=(),
    repo_root: Path | None = None,
    *,
    output_dir: Path | None = None,
):
    if timeout is not None and (not math.isfinite(float(timeout)) or float(timeout) <= 0):
        raise ValueError("--timeout must be positive")
    profile_list = (
        [Path(profile)]
        if isinstance(profile, (str, Path))
        else [Path(p) for p in profile]
    )
    output_list = (
        []
        if output is None
        else (
            [Path(output)]
            if isinstance(output, (str, Path))
            else [Path(o) for o in output]
        )
    )
    resolved_profiles = [p.expanduser().resolve() for p in profile_list]
    resolved_outputs = [o.expanduser().resolve() for o in output_list]
    resolved_output_dir = output_dir.expanduser().resolve() if output_dir is not None else None
    runner = _resolve_runner_arg(renode_test)
    extra_list = _resolve_forwarded_path_args(list(extra_args), _audit_path_options())
    resolved_repo_root = repo_root.expanduser().resolve() if repo_root is not None else None
    has_repo_root_flag = any(
        t == "--repo-root" or t.startswith("--repo-root=") for t in extra_list
    )
    if resolved_repo_root is None and has_repo_root_flag:
        for idx, token in enumerate(extra_list):
            if token == "--repo-root" and idx + 1 < len(extra_list):
                resolved_repo_root = Path(extra_list[idx + 1]).expanduser().resolve()
                break
            if token.startswith("--repo-root="):
                resolved_repo_root = Path(token.split("=", 1)[1]).expanduser().resolve()
                break
    workdir = _audit_workdir(resolved_profiles[0], repo_root=resolved_repo_root)
    if not has_repo_root_flag:
        extra_list.extend(["--repo-root", str(workdir)])
    if timeout is not None:
        has_deadline_flag = any(
            t == "--sweep-deadline-s" or t.startswith("--sweep-deadline-s=")
            for t in extra_list
        )
        has_deadline_env = bool(str(os.environ.get("OTA_SWEEP_DEADLINE_S", "") or "").strip())
        if not has_deadline_flag and not has_deadline_env:
            timeout_f = float(timeout)
            has_reserve_flag = any(
                t == "--sweep-deadline-reserve-s"
                or t.startswith("--sweep-deadline-reserve-s=")
                for t in extra_list
            )
            effective_reserve = 30.0
            raw_env_reserve = str(os.environ.get("OTA_SWEEP_DEADLINE_RESERVE_S", "") or "").strip()
            if raw_env_reserve:
                try:
                    effective_reserve = float(raw_env_reserve)
                except ValueError:
                    effective_reserve = 30.0
            extra_list.extend(["--sweep-deadline-s", _format_timeout(timeout_f)])
            if not has_reserve_flag and timeout_f <= effective_reserve:
                clamped_reserve = round(timeout_f * 0.25, 3)
                extra_list.extend(
                    ["--sweep-deadline-reserve-s", _format_timeout(clamped_reserve)]
                )
    command = [
        sys.executable,
        str(RUNTIME / "scripts/audit_bootloader.py"),
    ]
    for rp in resolved_profiles:
        command.extend(["--profile", str(rp)])
    for ro in resolved_outputs:
        command.extend(["--output", str(ro)])
    if resolved_output_dir is not None:
        command.extend(["--output-dir", str(resolved_output_dir)])
    command.extend([
        "--renode-test",
        runner,
        *extra_list,
    ])
    if "--check-only" in extra_list:
        try:
            return subprocess.run(command, cwd=str(workdir), check=False, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            print(f"tardigrade audit: audit exceeded {_format_timeout(timeout)}s; no report written", file=sys.stderr)
            return EXIT_TIMEOUT
    env = os.environ.copy()
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
    pgid_registry_dir = Path(tempfile.mkdtemp(prefix="tardigrade_pgids_"))
    env["TARDIGRADE_PGID_REGISTRY_DIR"] = str(pgid_registry_dir)
    process = subprocess.Popen(command, cwd=str(workdir), env=env, start_new_session=True)
    received_signal: list[int] = []
    prev_sigterm = None
    installed_sigterm = False

    def _handle_sigterm(signum, _frame):
        received_signal.append(signum)
        raise KeyboardInterrupt()

    try:
        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
            installed_sigterm = True
        except (ValueError, OSError):
            installed_sigterm = False
        try:
            return process.wait(timeout=timeout)
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
            grace_sig = signal.SIGTERM
            if isinstance(exc, KeyboardInterrupt) and not received_signal:
                grace_sig = signal.SIGINT
            if isinstance(exc, subprocess.TimeoutExpired):
                try:
                    (pgid_registry_dir / ".timeout").write_text("timeout\n", encoding="utf-8")
                except OSError:
                    pass
            try:
                os.killpg(process.pid, grace_sig)
            except (ProcessLookupError, PermissionError, OSError):
                pass
            exited_gracefully = False
            try:
                process.wait(timeout=5.0)
                exited_gracefully = True
            except subprocess.TimeoutExpired:
                exited_gracefully = False
            except TypeError:
                process.wait()
                exited_gracefully = True
            except Exception:
                exited_gracefully = False
            if not exited_gracefully:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
                try:
                    process.wait()
                except Exception:
                    pass
            scripts_dir = str(RUNTIME / "scripts")
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            from process_cleanup import terminate_registered_process_groups

            stopped_extra = terminate_registered_process_groups(
                pgid_registry_dir, grace_s=2.0
            )
            if isinstance(exc, KeyboardInterrupt):
                if stopped_extra > 0:
                    noun = "process" if stopped_extra == 1 else "processes"
                    print(
                        f"interrupted; stopped {stopped_extra} Renode {noun}",
                        file=sys.stderr,
                    )
                elif not exited_gracefully:
                    print(
                        "interrupted; Renode stopped",
                        file=sys.stderr,
                    )
                sig = received_signal[0] if received_signal else signal.SIGINT
                return 128 + int(sig)
            timeout_str = _format_timeout(timeout) if timeout is not None else "?"
            any_report_written = any(o.is_file() for o in resolved_outputs) or (
                resolved_output_dir is not None
                and resolved_output_dir.is_dir()
                and any(resolved_output_dir.glob("*.json"))
            )
            suffix = "; no report written" if not any_report_written else ""
            print(
                f"tardigrade audit: audit exceeded {timeout_str}s{suffix}",
                file=sys.stderr,
            )
            return EXIT_TIMEOUT
    finally:
        if installed_sigterm:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (ValueError, OSError):
                pass
        shutil.rmtree(pgid_registry_dir, ignore_errors=True)


def build_arg_parser(runner: str | None = None) -> argparse.ArgumentParser:
    scripts_path = str(RUNTIME / "scripts")
    if scripts_path not in sys.path:
        sys.path.insert(0, scripts_path)
    from cli_option_specs import SHARED_AUDIT_OPTION_HELP, format_command_epilog

    resolved_runner = os.environ.get("RENODE_TEST", "renode-test") if runner is None else runner

    parser = argparse.ArgumentParser(prog="tardigrade", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    doctor_cmd = commands.add_parser(
        "doctor",
        help="check the local execution environment",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("doctor"),
    )
    doctor_cmd.add_argument(
        "--renode-test",
        default=resolved_runner,
        help="Path to the renode-test executable to check (default: $RENODE_TEST or renode-test).",
    )
    check_cmd = commands.add_parser(
        "check",
        help="validate one or more profiles without launching Renode",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("check", env_command=""),
    )
    check_cmd.add_argument(
        "--profile",
        action="append",
        required=True,
        type=Path,
        help="Profile YAML path to validate (repeatable).",
    )
    check_cmd.add_argument(
        "--strict-profile",
        action="store_true",
        help="Enable strict profile validation (asset containment and observable criteria).",
    )
    check_cmd.add_argument(
        "--allow-unknown-keys",
        action="store_true",
        help="Allow unknown profile keys during local migration (ignored with --strict-profile).",
    )
    check_cmd.add_argument(
        "--repo-root",
        type=Path,
        help="Target checkout used to resolve relative paths inside the profile.",
    )
    check_cmd.add_argument(
        "--require-complete-state-search",
        action="store_true",
        help="Enforce complete state-search corpus preflight (refuse an empty configured corpus unless --allow-empty-corpus is set).",
    )
    check_cmd.add_argument(
        "--allow-empty-corpus",
        action="store_true",
        help="Allow a configured chain corpus with zero active entries under --require-complete-state-search or replay_only.",
    )
    init = commands.add_parser(
        "init",
        help="derive a starter profile from build artifacts",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("init"),
    )
    init.add_argument("--bootloader", required=True, type=Path, help="Bootloader ELF or binary artifact path.")
    init.add_argument("--primary", required=True, type=Path, help="Primary (currently installed) slot firmware image path.")
    init.add_argument("--update", required=True, type=Path, help="Update (candidate) slot firmware image path.")
    init.add_argument("--build-dir", type=Path, help="Bootloader build directory containing zephyr/ or a NuttX .config.")
    init.add_argument("--output", required=True, type=Path, help="Output starter profile YAML path.")
    init.add_argument("--control", action="store_true", help="Boot the completed starter profile once and write <stem>.control.json.")
    init.add_argument(
        "--renode-test",
        default=resolved_runner,
        help="Path to renode-test or docker://IMAGE used when --control is set (default: $RENODE_TEST or renode-test).",
    )
    init.add_argument("--timeout", type=float, default=300.0, help="Control-boot wall-clock budget in seconds (>0; default: 300).")
    audit = commands.add_parser(
        "audit",
        help="run the profile-driven bootloader audit",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("audit"),
    )
    audit.add_argument("--profile", action="append", required=True, type=Path, help=SHARED_AUDIT_OPTION_HELP["--profile"])
    audit.add_argument("--output", action="append", default=None, type=Path, help=SHARED_AUDIT_OPTION_HELP["--output"])
    audit.add_argument("--output-dir", type=Path, default=None, help=SHARED_AUDIT_OPTION_HELP["--output-dir"])
    audit.add_argument("--peripheral-cache-dir", type=Path, default=None, help=SHARED_AUDIT_OPTION_HELP["--peripheral-cache-dir"])
    audit.add_argument("--repo-root", type=Path, help=SHARED_AUDIT_OPTION_HELP["--repo-root"])
    audit.add_argument("--clause-map", type=Path, help=SHARED_AUDIT_OPTION_HELP["--clause-map"])
    audit.add_argument("--renode-test", default=resolved_runner, help=SHARED_AUDIT_OPTION_HELP["--renode-test"])
    audit.add_argument(
        "--resume-state-search",
        type=Path,
        metavar="CHECKPOINT",
        help=SHARED_AUDIT_OPTION_HELP["--resume-state-search"],
    )
    audit.add_argument("--corpus", type=Path, help=SHARED_AUDIT_OPTION_HELP["--corpus"])
    audit.add_argument("--corpus-output", type=Path, help=SHARED_AUDIT_OPTION_HELP["--corpus-output"])
    audit.add_argument("--results-dir", type=Path, help=SHARED_AUDIT_OPTION_HELP["--results-dir"])
    audit.add_argument("--point-budget-s", type=float, help=SHARED_AUDIT_OPTION_HELP["--point-budget-s"])
    audit.add_argument("--control-budget-s", type=float, help=SHARED_AUDIT_OPTION_HELP["--control-budget-s"])
    audit.add_argument("--max-cuts", type=int, help=SHARED_AUDIT_OPTION_HELP["--max-cuts"])
    audit.add_argument("--target-revision", help=SHARED_AUDIT_OPTION_HELP["--target-revision"])
    audit.add_argument(
        "--fail-on-unclassified-findings",
        action="store_true",
        help=SHARED_AUDIT_OPTION_HELP["--fail-on-unclassified-findings"],
    )
    audit.add_argument(
        "--require-complete-state-search",
        action="store_true",
        help=SHARED_AUDIT_OPTION_HELP["--require-complete-state-search"],
    )
    audit.add_argument(
        "--allow-empty-corpus",
        action="store_true",
        help=SHARED_AUDIT_OPTION_HELP["--allow-empty-corpus"],
    )
    audit.add_argument(
        "--allow-deferred-corpus-replay",
        action="store_true",
        help=SHARED_AUDIT_OPTION_HELP["--allow-deferred-corpus-replay"],
    )
    audit.add_argument(
        "--require-expected-points",
        action="store_true",
        help=SHARED_AUDIT_OPTION_HELP["--require-expected-points"],
    )
    audit.add_argument(
        "--assert-expected-points",
        action="store_true",
        help=SHARED_AUDIT_OPTION_HELP["--assert-expected-points"],
    )
    audit.add_argument(
        "--timeout",
        type=float,
        default=None,
        help=(
            "Optional total audit wall-clock timeout in seconds (>0); forwards --sweep-deadline-s "
            "for graceful report writing with a hard-kill backstop (does not alter --point-budget-s)."
        ),
    )
    _orig_audit_format_help = audit.format_help

    def _audit_format_help_with_forwarded() -> str:
        existing_flags = {
            opt
            for action in audit._actions
            for opt in (action.option_strings or ())
        }
        lines = ["Forwarded audit options (passed to audit_bootloader.py):"]
        try:
            import audit_bootloader as _ab

            ab_parser = _ab.build_arg_parser(prog="tardigrade audit")
            for action in ab_parser._actions:
                if action.help == argparse.SUPPRESS:
                    continue
                opts = [
                    opt
                    for opt in (action.option_strings or ())
                    if opt not in ("-h", "--help") and opt not in existing_flags
                ]
                if not opts:
                    continue
                if action.nargs == 0:
                    opt_spec = ", ".join(opts)
                else:
                    metavar = (
                        action.metavar
                        if isinstance(action.metavar, str)
                        else str(action.dest or "VALUE").upper()
                    )
                    opt_spec = ", ".join(f"{opt} {metavar}" for opt in opts)
                help_text = (action.help or "").strip()
                if help_text:
                    help_text = help_text.replace("%%", "%")
                lines.append(f"  {opt_spec:<36} {help_text}".rstrip())
        except Exception as exc:
            lines.append(f"  (forwarded options unavailable: {exc})")
        audit.epilog = format_command_epilog("audit", extra_sections=("\n".join(lines),))
        return _orig_audit_format_help()

    audit.format_help = _audit_format_help_with_forwarded  # type: ignore[method-assign]
    demo = commands.add_parser(
        "demo",
        help="run the two-profile power-loss demo",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("demo"),
    )
    demo.add_argument(
        "--renode-test",
        default=resolved_runner,
        help="Path to the renode-test executable (default: $RENODE_TEST or renode-test).",
    )
    demo.add_argument("--timeout", type=float, default=600.0, help="Wall-clock timeout in seconds per demo profile (>0; default: 600).")
    demo.add_argument("--workers", type=int, default=1, help="Parallel workers per demo profile (1 or 2; default: 1).")
    demo.add_argument("--output-dir", type=Path, default=Path("results/demo"), help="Report output directory (default: results/demo).")
    bisect_parser = commands.add_parser(
        "bisect",
        help="find a change in a repeated point verdict",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("bisect"),
    )
    from .verdict_bisect import add_arguments
    add_arguments(bisect_parser)
    report = commands.add_parser(
        "report",
        help="render or rejudge saved audit JSON reports",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("report", env_command=""),
    )
    report.add_argument("paths", nargs="*", type=Path, help="Report JSON files or directories (accepted in every mode).")
    report.add_argument("--input", action="append", default=[], help="Input report JSON file (repeatable; accepted in every mode).")
    report.add_argument("--output", help="Output path (HTML in default mode, JSON with --rejudge, or Markdown with --markdown-summary).")
    report.add_argument("--junit", type=Path, metavar="FILE", help="Write a JUnit XML report to FILE (not with --rejudge or --markdown-summary).")
    report.add_argument("--sarif", type=Path, metavar="FILE", help="Write a SARIF 2.1.0 report to FILE (not with --rejudge or --markdown-summary).")
    report.add_argument("--html", type=Path, metavar="FILE", help="Write an HTML report to FILE (not with --rejudge or --markdown-summary).")
    report.add_argument("--elf", type=Path, help="ELF with debug line information (applies only with --junit, --sarif, or --html).")
    report.add_argument("--clause-map", type=Path, help="Replace the saved clause mapping (applies with --output or --junit/--sarif/--html).")
    report.add_argument(
        "--markdown-summary",
        action="store_true",
        help="Render a Markdown summary table across one or more reports or directories.",
    )
    report.add_argument(
        "--fail-on-error",
        action="store_true",
        help="With --markdown-summary only, exit 1 when any report failed.",
    )
    report.add_argument(
        "--rejudge",
        action="store_true",
        help="Re-evaluate saved report rows against --profile without booting Renode.",
    )
    report.add_argument(
        "--profile",
        type=Path,
        help="Profile YAML (applies with --rejudge or --junit/--sarif/--html).",
    )
    report.add_argument(
        "--repo-root",
        type=Path,
        help="Target checkout used by profile paths (applies with --rejudge or --junit/--sarif/--html).",
    )
    report.add_argument(
        "--fail-on-unclassified-findings",
        action="store_true",
        help="With --rejudge, fail the verdict if unclassified_findings is nonzero.",
    )
    report.add_argument(
        "--require-complete-state-search",
        action="store_true",
        help="With --rejudge, enforce complete state-search policy.",
    )
    report.add_argument(
        "--allow-empty-corpus",
        action="store_true",
        help="With --rejudge and --require-complete-state-search, allow empty corpus.",
    )
    report.add_argument(
        "--allow-deferred-corpus-replay",
        action="store_true",
        help="With --rejudge and --require-complete-state-search, allow deferred corpus replay entries.",
    )
    report.add_argument(
        "--require-expected-points",
        action="store_true",
        help="With --rejudge, enforce expect.points.",
    )
    merge = commands.add_parser(
        "merge-state-search",
        help="merge recovery state search shard reports",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("merge-state-search", env_command=""),
    )
    merge.add_argument("shards", nargs="+", type=Path, metavar="SHARD.json", help="Sharded recovery state-search report JSON files to merge.")
    merge.add_argument("--output", required=True, type=Path, help="Output path for the merged state-search report JSON.")
    merge_coverage = commands.add_parser(
        "merge-cut-coverage",
        help="merge the cut coverage of rotated audit runs",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("merge-cut-coverage", env_command=""),
    )
    merge_coverage.add_argument("inputs", nargs="+", type=Path, metavar="INPUT.json", help="Audit reports of cut-rotation runs, or cut-coverage summaries written by this command.")
    merge_coverage.add_argument("--output", required=True, type=Path, help="Output path for the cumulative cut-coverage summary JSON.")
    merge_coverage.add_argument("--require-complete", action="store_true", help="Exit 1 unless every cell of every merged rotation has been judged.")
    corpus = commands.add_parser(
        "corpus",
        help="manage recovery-chain corpus files",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("corpus", env_command=""),
    )
    corpus_commands = corpus.add_subparsers(dest="corpus_command", required=True)
    corpus_merge = corpus_commands.add_parser(
        "merge",
        help="merge shard corpus deltas",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("corpus merge", env_command=""),
    )
    corpus_merge.add_argument("deltas", nargs="+", type=Path, metavar="DELTA.yaml", help="Sharded chain-corpus delta YAML files to merge.")
    corpus_merge.add_argument(
        "--profile",
        type=Path,
        help="Derive the corpus path, retention limits, seeds, and replay shard from this profile YAML.",
    )
    corpus_merge.add_argument(
        "--repo-root",
        type=Path,
        help="Target checkout used by profile paths.",
    )
    corpus_merge.add_argument(
        "--working",
        type=Path,
        help="Working corpus YAML to validate and publish against (also default --output when --profile is omitted).",
    )
    corpus_merge.add_argument(
        "--seed-chain",
        action="append",
        default=None,
        help="Configured point-ID seed chain; repeat for each chain.",
    )
    corpus_merge.add_argument(
        "--output",
        type=Path,
        help="Published corpus YAML path (defaults to the profile corpus path or --working).",
    )
    corpus_merge.add_argument(
        "--retain-not-found-runs",
        type=int,
        help="Consecutive not-found runs before retiring an entry (>=1; default: profile setting or 3).",
    )
    corpus_merge.add_argument(
        "--max-entries",
        type=int,
        help="Maximum active entries retained in the corpus (>=1; default: profile setting or 1000).",
    )
    corpus_merge.add_argument(
        "--ignore-replay-policy",
        action="store_true",
        help="Publish despite profile replay completeness policy failures.",
    )
    corpus_merge.add_argument(
        "--allow-bounded-search",
        action="store_true",
        help="Publish shards whose state search stopped at its configured max_new_states bound (failed_search_bound deltas): in full when the bound is the only verdict cause, discoveries only when findings accompany it.",
    )
    corpus_merge.add_argument(
        "--summary",
        dest="summary",
        type=Path,
        help="Write the merge summary, including retired entries, as JSON.",
    )
    _cm_dep = corpus_merge.add_argument(
        "--report",
        dest="summary",
        type=Path,
        action=_deprecated_alias_action("--summary"),
        help=argparse.SUPPRESS,
    )
    _cm_dep._tardigrade_deprecated_alias = "--summary"  # type: ignore[attr-defined]
    corpus_publish_shard = corpus_commands.add_parser(
        "publish-shard",
        help="validate and publish replay or exploration-only shard deltas",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("corpus publish-shard", env_command=""),
    )
    corpus_publish_shard.add_argument("deltas", nargs="+", type=Path, metavar="DELTA.yaml", help="Shard corpus delta YAML file(s) to validate or publish.")
    corpus_publish_shard.add_argument(
        "--profile",
        type=Path,
        help="Derive the corpus path, output path, retention limits, seeds, and replay shard from this profile YAML.",
    )
    corpus_publish_shard.add_argument(
        "--repo-root",
        type=Path,
        help="Target checkout used by profile paths.",
    )
    corpus_publish_shard.add_argument(
        "--working",
        type=Path,
        help="Working corpus YAML to validate and publish against.",
    )
    corpus_publish_shard.add_argument(
        "--output",
        type=Path,
        help="Published corpus YAML path (defaults to corpus.output_path or corpus.path).",
    )
    corpus_publish_shard.add_argument(
        "--exploration-only",
        action="store_true",
        help="Validate exploration-only shard delta(s) without requiring the replay shard.",
    )
    corpus_publish_shard.add_argument(
        "--siblings",
        action="store_true",
        help="Gather compatible passed sibling shard deltas beside the given delta.",
    )
    corpus_publish_shard.add_argument(
        "--ignore-replay-policy",
        action="store_true",
        help="Publish despite profile replay completeness policy failures.",
    )
    corpus_publish_shard.add_argument(
        "--allow-bounded-search",
        action="store_true",
        help="Publish shards whose state search stopped at its configured max_new_states bound (failed_search_bound deltas): in full when the bound is the only verdict cause, discoveries only when findings accompany it.",
    )
    corpus_publish_shard.add_argument(
        "--summary",
        dest="summary",
        type=Path,
        help="Write the publication/validation summary as JSON.",
    )
    _cps_dep = corpus_publish_shard.add_argument(
        "--report",
        dest="summary",
        type=Path,
        action=_deprecated_alias_action("--summary"),
        help=argparse.SUPPRESS,
    )
    _cps_dep._tardigrade_deprecated_alias = "--summary"  # type: ignore[attr-defined]
    corpus_supersede = corpus_commands.add_parser(
        "supersede",
        help="retire a protected keyed chain in favor of new keys",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("corpus supersede", env_command=""),
    )
    corpus_supersede.add_argument("--working", required=True, type=Path, help="Working corpus YAML file to update.")
    corpus_supersede.add_argument("--entry", required=True, help="Active protected entry ID to retire.")
    corpus_supersede.add_argument(
        "--by-keys",
        required=True,
        help="Inline YAML/JSON keys or a YAML/JSON file containing the successor keys.",
    )
    corpus_supersede.add_argument("--reason", required=True, help="Human-readable explanation recorded on the retired entry.")
    corpus_supersede.add_argument("--force", action="store_true", help="Allow superseding an entry that is still resolving in recent runs.")
    corpus_supersede.add_argument("--output", type=Path, help="Output corpus YAML path (defaults to updating --working in place).")
    corpus_supersede.add_argument("--summary", dest="summary", type=Path, help="Write the supersession summary as JSON.")
    _cs_dep = corpus_supersede.add_argument(
        "--report",
        dest="summary",
        type=Path,
        action=_deprecated_alias_action("--summary"),
        help=argparse.SUPPRESS,
    )
    _cs_dep._tardigrade_deprecated_alias = "--summary"  # type: ignore[attr-defined]
    corpus_ids = corpus_commands.add_parser(
        "ids",
        help="compute canonical chain IDs or inventory active corpus entries",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("corpus ids", env_command=""),
    )
    corpus_ids.add_argument(
        "--keys",
        action="append",
        default=None,
        help="Inline YAML/JSON key list (or mapping with 'keys') or path to a YAML/JSON file; repeat for multiple chains.",
    )
    corpus_ids.add_argument(
        "--corpus",
        type=Path,
        help="Chain corpus YAML file to inspect as the audit would load it.",
    )
    corpus_ids.add_argument(
        "--seed-chain",
        action="append",
        default=None,
        help="Configured point-ID seed chain; repeat for each chain (with --corpus or standalone).",
    )
    corpus_ids.add_argument(
        "--prefix",
        type=int,
        default=None,
        help="Also compute the canonical ID of the first N (>=1) keys.",
    )
    corpus_ids.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit structured JSON output.",
    )
    debug = commands.add_parser(
        "debug",
        help="open a failing point or state in a Renode GDB session",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("debug"),
    )
    debug.add_argument("--report", dest="report", type=Path, help="Audit JSON or SARIF 2.1.0 report file.")
    _dbg_dep = debug.add_argument(
        "--input",
        "--sarif",
        dest="report",
        type=Path,
        action=_deprecated_alias_action("--report"),
        help=argparse.SUPPRESS,
    )
    _dbg_dep._tardigrade_deprecated_alias = "--report"  # type: ignore[attr-defined]
    debug.add_argument("--point", help="Fault point selector (for example w42, e3, w42,e1, or a row index).")
    debug.add_argument("--state", help="State identity/prefix or chain corpus entry ID from recovery state search.")
    debug.add_argument("--reproduction", help="Copy-pasted reproduction token or descriptor from a report.")
    debug.add_argument("--profile", type=Path, help="Override the bootloader profile YAML path.")
    debug.add_argument("--elf", type=Path, help="Override the bootloader ELF path with debug symbols.")
    debug.add_argument(
        "--stop-at",
        "--at",
        "--stop",
        dest="stop_at",
        default="recovery-reset",
        help="Stop point before GDB attaches: recovery-reset (default), cut, or first-fault.",
    )
    debug.add_argument("--port", type=int, default=3333, help="TCP port for Renode's GDB server (0-65535; 0 for ephemeral; default: 3333).")
    debug.add_argument("--gdb", help="GDB executable to launch automatically (omit to wait for an external GDB client).")
    debug.add_argument(
        "--renode-test",
        default=resolved_runner,
        help="Path to the renode-test executable (default: $RENODE_TEST or renode-test).",
    )
    debug.add_argument("--timeout", type=float, default=300.0, help="Seconds to keep Renode running waiting for GDB to detach (>0; default: 300).")
    debug.add_argument("--output", type=Path, help="Directory for generated debug session files (default: temporary directory).")
    debug.add_argument("--ex", dest="gdb_ex", action="append", help="Repeatable GDB command executed automatically in batch/interactive mode.")
    debug.add_argument("--repo-root", type=Path, help="Target checkout used by profile paths.")
    export_repro = commands.add_parser(
        "export-repro",
        help="export a failing point or state as a standalone reproducer bundle",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("export-repro"),
    )
    export_repro.add_argument("positional", nargs="*", help="Shorthand positional form: <report> <point or state id> [output].")
    export_repro.add_argument("--report", dest="report", type=Path, help="Audit JSON, state-search checkpoint, or SARIF 2.1.0 report file.")
    _exp_dep = export_repro.add_argument(
        "--input",
        "--sarif",
        dest="report",
        type=Path,
        action=_deprecated_alias_action("--report"),
        help=argparse.SUPPRESS,
    )
    _exp_dep._tardigrade_deprecated_alias = "--report"  # type: ignore[attr-defined]
    export_repro.add_argument("--point", help="Fault point selector (for example w42, e3, w42,e1, or a row index).")
    export_repro.add_argument("--state", help="State identity/prefix or chain corpus entry ID from recovery state search.")
    export_repro.add_argument("--reproduction", help="Copy-pasted reproduction token or descriptor from a report.")
    export_repro.add_argument("--profile", type=Path, help="Override the bootloader profile YAML path.")
    export_repro.add_argument("--elf", type=Path, help="Override the bootloader ELF path.")
    export_repro.add_argument("--output", "-o", type=Path, help="Output bundle directory or .tar.gz archive path.")
    export_repro.add_argument("--archive", action="store_true", help="Write a .tar.gz archive instead of a plain bundle directory.")
    export_repro.add_argument(
        "--renode-test",
        default=resolved_runner,
        help="Path to the renode-test executable used to reconstruct state (default: $RENODE_TEST or renode-test).",
    )
    export_repro.add_argument("--renode-version", help="Explicit Renode version recorded in the bundle (auto-detected by default).")
    export_repro.add_argument(
        "--allow-renode-version",
        nargs="?",
        const="any",
        default=None,
        metavar="VERSION",
        help="Allow exporting reports recorded under a different Renode version (omit VERSION or pass 'any' to allow any version).",
    )
    export_repro.add_argument("--timeout", type=float, default=300.0, help="Wall-clock timeout in seconds for state reconstruction (>0; default: 300).")
    export_repro.add_argument("--repo-root", type=Path, help="Target checkout used by profile paths.")
    commands.add_parser(
        "perf",
        help="record campaign resources, analyze boot-time breakdowns, and check budgets",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("perf", env_command=""),
    )
    parser._subparsers_map = {  # type: ignore[attr-defined]
        "doctor": doctor_cmd,
        "check": check_cmd,
        "init": init,
        "audit": audit,
        "demo": demo,
        "bisect": bisect_parser,
        "report": report,
        "merge-state-search": merge,
        "merge-cut-coverage": merge_coverage,
        "corpus": corpus,
        "debug": debug,
        "export-repro": export_repro,
    }
    parser._corpus_subparsers_map = {  # type: ignore[attr-defined]
        "merge": corpus_merge,
        "publish-shard": corpus_publish_shard,
        "supersede": corpus_supersede,
        "ids": corpus_ids,
    }
    return parser


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "perf":
        sys.path.insert(0, str(RUNTIME / "scripts"))
        import performance_budget as perf_mod

        return perf_mod.main(raw_argv[1:], prog="tardigrade perf")

    from .verdict_bisect import run as run_bisect

    parser = build_arg_parser()
    subparsers_map = parser._subparsers_map  # type: ignore[attr-defined]
    corpus_subparsers_map = parser._corpus_subparsers_map  # type: ignore[attr-defined]
    doctor_cmd = subparsers_map["doctor"]
    check_cmd = subparsers_map["check"]
    init = subparsers_map["init"]
    audit = subparsers_map["audit"]
    demo = subparsers_map["demo"]
    bisect_parser = subparsers_map["bisect"]
    report = subparsers_map["report"]
    merge = subparsers_map["merge-state-search"]
    corpus = subparsers_map["corpus"]
    debug = subparsers_map["debug"]
    export_repro = subparsers_map["export-repro"]
    args, unknown = parser.parse_known_args(argv)
    if unknown and args.command != "audit":
        if args.command == "corpus":
            owner = corpus_subparsers_map.get(getattr(args, "corpus_command", None), corpus)
        else:
            owner = subparsers_map.get(args.command, parser)
        owner.error(f"unrecognized arguments: {' '.join(unknown)}")
    if args.command == "doctor":
        return doctor(args)
    if args.command == "check":
        sys.path.insert(0, str(RUNTIME / "scripts"))
        import audit_bootloader
        from profile_loader import ProfileError, format_profile_warnings_as_lines

        explicit_repo_root = (
            args.repo_root.expanduser().resolve()
            if args.repo_root is not None
            else None
        )
        any_failed = False
        for raw_profile in args.profile:
            resolved_profile = raw_profile.expanduser().resolve()
            workdir = _audit_workdir(resolved_profile, repo_root=explicit_repo_root)
            try:
                with format_profile_warnings_as_lines():
                    loaded = audit_bootloader.check_profile(
                        resolved_profile,
                        repo_root=workdir,
                        strict=bool(args.strict_profile),
                        strict_root=workdir,
                        allow_unknown_keys=bool(args.allow_unknown_keys),
                        require_complete_state_search=bool(args.require_complete_state_search),
                        allow_empty_corpus=bool(args.allow_empty_corpus),
                    )
            except ProfileError as exc:
                print(
                    f"PROFILE ERROR ({raw_profile}): {exc}",
                    file=sys.stderr,
                )
                any_failed = True
            except (OSError, ValueError, RuntimeError) as exc:
                print(
                    f"PROFILE ERROR ({raw_profile}): {exc}",
                    file=sys.stderr,
                )
                any_failed = True
            else:
                print(f"OK {loaded.name}")
        return 2 if any_failed else 0
    if args.command == "export-repro":
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            export_repro.error("--timeout must be a finite positive number")
        sys.path.insert(0, str(RUNTIME / "scripts"))
        import export_repro as export_repro_mod

        pos = list(args.positional or ())
        if pos and args.report is None and args.reproduction is None:
            args.report = Path(pos.pop(0))
        if pos and args.point is None and args.state is None:
            args.point = str(pos.pop(0))
        if pos and args.output is None:
            args.output = Path(pos.pop(0))

        target_root = _resolve_report_command_root(
            report_path=args.report,
            profile_path=args.profile,
            repo_root=args.repo_root,
        )
        export_argv = [
            "--renode-test",
            _resolve_runner_arg(args.renode_test),
            "--timeout",
            _format_timeout(args.timeout),
            "--repo-root",
            str(target_root),
        ]
        if args.report is not None:
            export_argv.extend(["--report", str(args.report.expanduser().resolve())])
        if args.point is not None:
            export_argv.extend(["--point", str(args.point)])
        if args.state is not None:
            export_argv.extend(["--state", str(args.state)])
        if args.reproduction is not None:
            export_argv.extend(["--reproduction", str(args.reproduction)])
        if args.profile is not None:
            export_argv.extend(["--profile", str(args.profile.expanduser().resolve())])
        if args.elf is not None:
            export_argv.extend(["--elf", str(args.elf.expanduser().resolve())])
        if args.output is not None:
            export_argv.extend(["--output", str(args.output.expanduser().resolve())])
        if args.archive:
            export_argv.append("--archive")
        if args.renode_version is not None:
            export_argv.extend(["--renode-version", str(args.renode_version)])
        if args.allow_renode_version is not None:
            export_argv.extend(["--allow-renode-version", str(args.allow_renode_version)])
        for extra_pos in pos:
            export_argv.append(str(extra_pos))
        return export_repro_mod.main(export_argv, prog="tardigrade export-repro")
    if args.command == "debug":
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            debug.error("--timeout must be a finite positive number")
        sys.path.insert(0, str(RUNTIME / "scripts"))
        import debug_point

        target_root = _resolve_report_command_root(
            report_path=args.report,
            profile_path=args.profile,
            repo_root=args.repo_root,
        )
        debug_argv = [
            "--stop-at",
            str(args.stop_at),
            "--port",
            str(args.port),
            "--renode-test",
            _resolve_runner_arg(args.renode_test),
            "--timeout",
            _format_timeout(args.timeout),
            "--repo-root",
            str(target_root),
        ]
        if args.report is not None:
            debug_argv.extend(["--report", str(args.report.expanduser().resolve())])
        if args.point is not None:
            debug_argv.extend(["--point", str(args.point)])
        if args.state is not None:
            debug_argv.extend(["--state", str(args.state)])
        if args.reproduction is not None:
            debug_argv.extend(["--reproduction", str(args.reproduction)])
        if args.profile is not None:
            debug_argv.extend(["--profile", str(args.profile.expanduser().resolve())])
        if args.elf is not None:
            debug_argv.extend(["--elf", str(args.elf.expanduser().resolve())])
        if args.gdb is not None:
            debug_argv.extend(["--gdb", str(args.gdb)])
        if args.output is not None:
            debug_argv.extend(["--output", str(args.output.expanduser().resolve())])
        for ex_cmd in args.gdb_ex or ():
            debug_argv.extend(["--ex", str(ex_cmd)])
        return debug_point.main(debug_argv, prog="tardigrade debug")
    if args.command == "report":
        has_formats = bool(args.junit or args.sarif or args.html)
        rejudge_only_flags = (
            ("--fail-on-unclassified-findings", bool(args.fail_on_unclassified_findings)),
            ("--require-complete-state-search", bool(args.require_complete_state_search)),
            ("--allow-empty-corpus", bool(args.allow_empty_corpus)),
            ("--allow-deferred-corpus-replay", bool(args.allow_deferred_corpus_replay)),
            ("--require-expected-points", bool(args.require_expected_points)),
        )
        if args.rejudge:
            if args.markdown_summary:
                report.error("--rejudge cannot be combined with --markdown-summary")
            if has_formats:
                report.error("--rejudge cannot be combined with --junit, --sarif, or --html")
            if args.elf is not None:
                report.error("--elf applies only with --junit, --sarif, or --html (not --rejudge)")
            if args.clause_map is not None:
                report.error("--clause-map does not apply with --rejudge")
            if args.fail_on_error:
                report.error("--fail-on-error applies only with --markdown-summary (not --rejudge)")
            if not args.output:
                report.error("report --rejudge requires --output")
            candidates = [Path(p) for p in (args.paths or ())] + [
                Path(p) for p in (args.input or ())
            ]
            if len(candidates) != 1:
                report.error("report --rejudge requires exactly one input report path")
            recorded_root, recorded_profile = _report_recorded_context(candidates[0])
            effective_profile = args.profile if args.profile is not None else recorded_profile
            if effective_profile is None:
                report.error("report --rejudge requires --profile")
            sys.path.insert(0, str(RUNTIME / "scripts"))
            from profile_loader import ProfileError
            from rejudge_report import rejudge_report_file

            target_root = _resolve_report_command_root(
                report_path=candidates[0],
                profile_path=effective_profile,
                repo_root=args.repo_root,
            )
            try:
                rejudged = rejudge_report_file(
                    candidates[0],
                    effective_profile,
                    repo_root=target_root,
                    fail_on_unclassified_findings=bool(
                        args.fail_on_unclassified_findings
                    ),
                    require_complete_state_search=bool(
                        args.require_complete_state_search
                    ),
                    allow_empty_corpus=bool(args.allow_empty_corpus),
                    allow_deferred_corpus_replay=bool(
                        args.allow_deferred_corpus_replay
                    ),
                    require_expected_points=bool(args.require_expected_points),
                )
                _write_json_atomic(Path(args.output), rejudged)
            except (OSError, ValueError, ProfileError) as exc:
                report.exit(2, f"tardigrade report: {exc}\n")
            verdict = str(rejudged.get("verdict") or "")
            if verdict:
                print(verdict)
            return 0 if verdict.strip().upper().startswith("PASS") else 1
        if args.markdown_summary:
            if has_formats:
                report.error("--markdown-summary cannot be combined with --junit, --sarif, or --html")
            for opt_name, is_set in (
                ("--profile", args.profile is not None),
                ("--repo-root", args.repo_root is not None),
                ("--elf", args.elf is not None),
                ("--clause-map", args.clause_map is not None),
                *rejudge_only_flags,
            ):
                if is_set:
                    report.error(f"{opt_name} does not apply with --markdown-summary")
            sys.path.insert(0, str(RUNTIME / "scripts"))
            from markdown_summary import main as markdown_summary_main

            md_argv: list[str] = [str(p) for p in (args.paths or ())]
            for item in args.input or ():
                md_argv.extend(["--input", str(item)])
            if args.output:
                md_argv.extend(["--output", str(args.output)])
            if args.fail_on_error:
                md_argv.append("--fail-on-error")
            return markdown_summary_main(md_argv, prog="tardigrade report")
        if has_formats:
            if args.output:
                report.error("--output cannot be combined with --junit/--sarif/--html; use --html FILE")
            for opt_name, is_set in (
                ("--fail-on-error", bool(args.fail_on_error)),
                *rejudge_only_flags,
            ):
                if is_set:
                    report.error(f"{opt_name} does not apply with --junit, --sarif, or --html")
            inputs = [str(p) for p in (args.input or ())] + [
                str(p) for p in (args.paths or ())
            ]
            if not inputs:
                report.error("report requires --input (or positional report path) with --junit/--sarif/--html")
            sys.path.insert(0, str(RUNTIME / "scripts"))
            import report_formats as report_formats_mod

            rf_argv: list[str] = []
            for item in inputs:
                rf_argv.extend(["--input", item])
            if args.profile is not None:
                rf_argv.extend(["--profile", str(args.profile.expanduser().resolve())])
            if args.elf is not None:
                rf_argv.extend(["--elf", str(args.elf.expanduser().resolve())])
            if args.clause_map is not None:
                rf_argv.extend(["--clause-map", str(args.clause_map.expanduser().resolve())])
            target_root = _resolve_report_command_root(
                report_path=Path(inputs[0]) if inputs else None,
                profile_path=args.profile,
                repo_root=args.repo_root,
            )
            rf_argv.extend(["--repo-root", str(target_root)])
            if args.junit is not None:
                rf_argv.extend(["--junit", str(args.junit)])
            if args.sarif is not None:
                rf_argv.extend(["--sarif", str(args.sarif)])
            if args.html is not None:
                rf_argv.extend(["--html", str(args.html)])
            return report_formats_mod.main(rf_argv, prog="tardigrade report")
        for opt_name, is_set in (
            ("--profile", args.profile is not None),
            ("--repo-root", args.repo_root is not None),
            ("--elf", args.elf is not None),
            ("--fail-on-error", bool(args.fail_on_error)),
            *rejudge_only_flags,
        ):
            if is_set:
                report.error(f"{opt_name} does not apply with HTML --output mode")
        inputs = [str(p) for p in (args.paths or ())] + [
            str(p) for p in (args.input or ())
        ]
        if not inputs:
            report.error("report requires --input or positional report path(s) (or use --markdown-summary)")
        if not args.output:
            report.error("report requires --output when rendering HTML")
        output_suffix = Path(args.output).suffix.lower()
        if output_suffix in {".xml", ".sarif", ".json"}:
            report.error(
                f"--output {args.output} writes HTML only and cannot target a {output_suffix} file; "
                "use --junit FILE, --sarif FILE, --html FILE, or --rejudge --output FILE"
            )
        sys.path.insert(0, str(RUNTIME / "scripts"))
        import render_results_html as render_html_mod

        html_argv: list[str] = []
        if args.clause_map:
            html_argv.extend(["--clause-map", str(args.clause_map.expanduser().resolve())])
        for item in inputs:
            html_argv.extend(["--input", item])
        html_argv.extend(["--output", args.output])
        return render_html_mod.main(html_argv, prog="tardigrade report")
    if args.command == "demo":
        if args.workers not in (1, 2):
            demo.error("--workers must be 1 or 2")
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            demo.error("--timeout must be a finite positive number")
        return subprocess.call([
            sys.executable,
            str(RUNTIME / "scripts/run_demo.py"),
            "--renode-test",
            _resolve_runner_arg(args.renode_test),
            "--timeout",
            _format_timeout(args.timeout),
            "--workers",
            str(args.workers),
            "--output-dir",
            str(args.output_dir.expanduser().resolve()),
        ])
    try:
        if args.command == "bisect":
            return run_bisect(args)
        if args.command == "merge-state-search":
            sys.path.insert(0, str(RUNTIME / "scripts"))
            from merge_state_search import merge_files
            merged = merge_files(args.shards, args.output)
            verdict = merged.get("verdict") or ""
            print(
                "merged {} shard report(s) into {}: {}".format(
                    len(args.shards), args.output, verdict
                )
            )
            return int(bool(merged["summary"].get("chain_corpus", {}).get("policy_failure")))
        if args.command == "merge-cut-coverage":
            sys.path.insert(0, str(RUNTIME / "scripts"))
            from merge_cut_coverage import CutCoverageError, merge_files, render_text
            try:
                merged = merge_files(args.inputs, args.output)
            except CutCoverageError as exc:
                print("error: {}".format(exc), file=sys.stderr)
                return 2
            print(render_text(merged))
            return int(bool(args.require_complete and not merged["complete"]))
        if args.command == "corpus":
            sys.path.insert(0, str(RUNTIME / "scripts"))
            from chain_corpus import (
                ChainCorpusError,
                CorpusPublishRefused,
                CorpusSizeLimitError,
                annotate_publish_output_summary,
                build_merge_publication_summary,
                corpus_inventory,
                gather_compatible_sibling_deltas,
                load_corpus,
                load_corpus_snapshot,
                load_delta,
                load_key_chain_spec,
                load_keys_spec,
                merge_deltas,
                publish_deltas,
                seed_only_corpus,
                supersede_corpus_entry,
                validate_exploration_deltas,
                write_corpus_atomic,
                write_corpus_atomic_if_unchanged,
            )
            if args.corpus_command == "ids":
                from chain_keys import entry_id as chain_entry_id

                has_keys = bool(args.keys)
                has_corpus = args.corpus is not None
                has_seeds = bool(args.seed_chain)
                if has_keys and (has_corpus or has_seeds):
                    raise ValueError(
                        "--keys cannot be combined with --corpus or --seed-chain"
                    )
                if not has_keys and not has_corpus and not has_seeds:
                    raise ValueError(
                        "specify --keys, --corpus, or --seed-chain"
                    )
                if args.prefix is not None and args.prefix < 1:
                    raise ValueError("--prefix must be a positive integer")
                if has_keys:
                    items = []
                    for spec in args.keys:
                        keys = load_keys_spec(spec)
                        computed_id = chain_entry_id(keys)
                        entry_payload = {
                            "id": computed_id,
                            "key_count": len(keys),
                        }
                        if args.prefix is not None:
                            entry_payload["prefix"] = args.prefix
                            entry_payload["prefix_id"] = (
                                chain_entry_id(keys[:args.prefix])
                                if len(keys) >= args.prefix
                                else None
                            )
                        items.append(entry_payload)
                    if args.as_json:
                        print(
                            json.dumps(
                                items[0] if len(items) == 1 else items,
                                indent=2,
                            )
                        )
                    else:
                        for entry_payload in items:
                            if args.prefix is not None:
                                if entry_payload["prefix_id"] is None:
                                    raise ValueError(
                                        "key list has {} keys, fewer than --prefix {}".format(
                                            entry_payload["key_count"],
                                            args.prefix,
                                        )
                                    )
                                print(entry_payload["prefix_id"])
                            else:
                                print(entry_payload["id"])
                    return 0
                if has_corpus:
                    if not Path(args.corpus).is_file():
                        raise ValueError(f"corpus file not found: {args.corpus}")
                    loaded = load_corpus(args.corpus, seeds=args.seed_chain or ())
                else:
                    loaded = seed_only_corpus(args.seed_chain or ())
                inventory = corpus_inventory(loaded, prefix=args.prefix)
                if args.as_json:
                    print(json.dumps(inventory, indent=2))
                else:
                    print("entries_available: {}".format(inventory["entries_available"]))
                    for item in inventory["entries"]:
                        line = "{}  keys={}".format(item["id"], item["key_count"])
                        if args.prefix is not None:
                            prefix_value = (
                                item["prefix_id"]
                                if item["prefix_id"] is not None
                                else "none"
                            )
                            line += "  prefix[{}]={}".format(args.prefix, prefix_value)
                        print(line)
                return 0
            if args.corpus_command == "supersede":
                working = args.working.expanduser().resolve()
                output = (
                    args.output.expanduser().resolve()
                    if args.output is not None
                    else working
                )
                if args.summary is not None:
                    summary_path = args.summary.expanduser().resolve()
                    if summary_path in {working, output}:
                        raise ValueError(
                            "--summary must use a different path from --working and --output"
                        )
                try:
                    keys = load_key_chain_spec(args.by_keys)
                    updated, summary = supersede_corpus_entry(
                        load_corpus(working),
                        args.entry,
                        keys,
                        reason=args.reason,
                        force=args.force,
                    )
                except CorpusPublishRefused as exc:
                    if args.summary:
                        _write_json_atomic(args.summary, exc.report)
                    _print_corpus_refusal(exc.report)
                    return 1
                except ChainCorpusError as exc:
                    report = {
                        "status": "refused",
                        "added": [],
                        "retired": [],
                        "retired_ids": [],
                        "superseded": [],
                        "kept": [],
                        "refused": [{"rule": "invalid_supersession", "reason": str(exc)}],
                    }
                    if args.summary:
                        _write_json_atomic(args.summary, report)
                    _print_corpus_refusal(report)
                    return 1
                write_corpus_atomic(output, updated)
                if args.summary:
                    _write_json_atomic(args.summary, summary)
                item = summary["superseded"][0]
                print(
                    "superseded {} by {}: {}".format(
                        item["entry_id"], item["successor_id"], item["reason"]
                    )
                )
                return 0
            if args.corpus_command == "publish-shard":
                profile_settings = (
                    _corpus_profile_settings(args.profile, repo_root=args.repo_root)
                    if args.profile is not None
                    else None
                )
                working_path = args.working
                output_path = args.output
                seeds = []
                retain_not_found = 3
                max_entries = 1000
                expected_shard_count = None
                expected_replay_shard = None
                policy = None
                if profile_settings is not None:
                    configured_path = profile_settings["path"]
                    if (
                        working_path is not None
                        and working_path.expanduser().resolve() != configured_path
                    ):
                        raise ValueError(
                            "--working {!s} disagrees with profile corpus path {!s}".format(
                                working_path, configured_path
                            )
                        )
                    working_path = configured_path
                    if output_path is None:
                        output_path = (
                            profile_settings.get("output_path") or configured_path
                        )
                    else:
                        output_path = output_path.expanduser().resolve()
                    seeds = profile_settings["seed_chains"]
                    retain_not_found = profile_settings["retain_not_found_runs"]
                    max_entries = profile_settings["max_entries"]
                    expected_shard_count = (
                        profile_settings["shard_count"]
                        if profile_settings["shard_count"] > 1
                        else None
                    )
                    expected_replay_shard = profile_settings["replay_shard"]
                    policy = (
                        None
                        if args.ignore_replay_policy
                        else profile_settings["policy"]
                    )
                else:
                    if working_path is None:
                        raise ValueError("--working or --profile is required")
                    working_path = working_path.expanduser().resolve()
                    output_path = (
                        output_path.expanduser().resolve()
                        if output_path is not None
                        else working_path
                    )
                if args.summary:
                    summary_path = args.summary.expanduser().resolve()
                    if summary_path in {working_path.resolve(), output_path.resolve()}:
                        raise ValueError(
                            "--summary must use a different path from --working and --output"
                        )
                if args.siblings and len(args.deltas) != 1:
                    raise ValueError("--siblings requires exactly one input delta")
                skipped_siblings = None
                try:
                    delta_paths = list(args.deltas)
                    deltas = [load_delta(path) for path in delta_paths]
                    if args.siblings:
                        (
                            delta_paths,
                            deltas,
                            skipped_siblings,
                        ) = gather_compatible_sibling_deltas(
                            delta_paths[0],
                            deltas[0],
                            allow_bounded_search=args.allow_bounded_search,
                        )
                    working_corpus, working_snapshot = load_corpus_snapshot(working_path)
                    if output_path.is_file():
                        try:
                            output_before_corpus = load_corpus(output_path)
                        except ChainCorpusError as exc:
                            reason = str(exc)
                            if str(output_path) not in reason:
                                reason = "{}: {}".format(output_path, reason)
                            report = {
                                "status": "refused",
                                "added": [],
                                "discoveries": [],
                                "rekeyed": [],
                                "retired": [],
                                "retired_ids": [],
                                "kept": [],
                                "refused": [{"rule": "invalid_output", "reason": reason}],
                            }
                            if skipped_siblings is not None:
                                report["skipped_siblings"] = skipped_siblings
                            if args.summary:
                                _write_json_atomic(args.summary, report)
                            _print_corpus_refusal(report)
                            return 1
                        output_before_ids = [
                            entry["id"]
                            for entry in output_before_corpus.get("entries") or ()
                            if entry.get("id")
                        ]
                    else:
                        output_before_ids = []
                    delta_shards = {
                        (delta.get("provenance") or {}).get("shard_index")
                        for delta in deltas
                        if isinstance(delta.get("provenance"), dict)
                    }
                    is_exploration_only = bool(args.exploration_only) or (
                        expected_replay_shard is not None
                        and expected_replay_shard != "all"
                        and expected_replay_shard not in delta_shards
                        and all(not (delta.get("replay_records") or ()) for delta in deltas)
                    )
                    if is_exploration_only:
                        summary = validate_exploration_deltas(
                            working_corpus,
                            deltas,
                            seeds=seeds,
                            expected_shard_count=expected_shard_count,
                            delta_paths=delta_paths,
                            working_path=working_path,
                            allow_bounded_search=args.allow_bounded_search,
                        )
                        annotate_publish_output_summary(
                            summary,
                            deltas=deltas,
                            delta_paths=delta_paths,
                            output_before=output_before_ids,
                            include_siblings=bool(args.siblings),
                        )
                        if skipped_siblings is not None:
                            summary["skipped_siblings"] = skipped_siblings
                        if args.summary:
                            _write_json_atomic(args.summary, summary)
                        kept_count = len(working_corpus.get("entries") or ())
                        disc_count = len(summary.get("discoveries") or ())
                        delta_label = (
                            str(delta_paths[0])
                            if len(delta_paths) == 1
                            else "{} deltas (primary {})".format(len(delta_paths), delta_paths[0])
                        )
                        print(
                            "validated {} (exploration-only; no write): discoveries {}, kept {}, retired 0".format(
                                delta_label, disc_count, kept_count
                            )
                        )
                        return 0
                    merged, summary = publish_deltas(
                        working_corpus,
                        deltas,
                        seeds=seeds,
                        retain_not_found_runs=retain_not_found,
                        max_entries=max_entries,
                        policy=policy,
                        require_provenance=True,
                        expected_shard_count=expected_shard_count,
                        expected_replay_shard=expected_replay_shard,
                        delta_paths=delta_paths,
                        working_path=working_path,
                        allow_bounded_search=args.allow_bounded_search,
                    )
                    annotate_publish_output_summary(
                        summary,
                        deltas=deltas,
                        delta_paths=delta_paths,
                        output_before=output_before_ids,
                        include_siblings=bool(args.siblings),
                    )
                    if skipped_siblings is not None:
                        summary["skipped_siblings"] = skipped_siblings
                    try:
                        output_path.parent.mkdir(parents=True, exist_ok=True)
                        if output_path.resolve() == working_path.resolve():
                            write_corpus_atomic_if_unchanged(
                                output_path, merged, working_snapshot
                            )
                        else:
                            write_corpus_atomic(output_path, merged)
                        output_path.with_name(
                            output_path.stem + ".rejected.yaml"
                        ).unlink(missing_ok=True)
                    except OSError as exc:
                        report = {
                            "status": "refused",
                            "added": [],
                            "discoveries": [],
                            "rekeyed": [],
                            "retired": [],
                            "retired_ids": [],
                            "kept": [],
                            "refused": [{"rule": "write_failed", "reason": str(exc)}],
                        }
                        if skipped_siblings is not None:
                            report["skipped_siblings"] = skipped_siblings
                        if args.summary:
                            _write_json_atomic(args.summary, report)
                        _print_corpus_refusal(report)
                        return 1
                    if args.summary:
                        _write_json_atomic(args.summary, summary)
                    print(
                        "published {}: added {}, kept {}, retired {}".format(
                            output_path,
                            len(summary.get("added") or ()),
                            len(summary.get("kept") or ()),
                            len(summary.get("retired") or ()),
                        )
                    )
                    return 0
                except (CorpusPublishRefused, CorpusSizeLimitError) as exc:
                    report = dict(exc.report)
                    if skipped_siblings is not None:
                        report["skipped_siblings"] = skipped_siblings
                    if args.summary:
                        _write_json_atomic(args.summary, report)
                    _print_corpus_refusal(report)
                    return 1
                except ChainCorpusError as exc:
                    report = {
                        "status": "refused",
                        "added": [],
                        "discoveries": [],
                        "rekeyed": [],
                        "retired": [],
                        "retired_ids": [],
                        "kept": [],
                        "refused": [{"rule": "invalid_delta", "reason": str(exc)}],
                    }
                    if skipped_siblings is not None:
                        report["skipped_siblings"] = skipped_siblings
                    if args.summary:
                        _write_json_atomic(args.summary, report)
                    _print_corpus_refusal(report)
                    return 1
            if args.corpus_command == "merge":
                profile_settings = (
                    _corpus_profile_settings(args.profile, repo_root=args.repo_root)
                    if args.profile is not None
                    else None
                )
                if profile_settings is not None:
                    configured_path = profile_settings["path"]
                    if (
                        args.working is not None
                        and args.working.expanduser().resolve() != configured_path
                    ):
                        raise ValueError(
                            "--working {!s} disagrees with profile corpus path {!s}".format(
                                args.working, configured_path
                            )
                        )
                    for option, explicit, configured in (
                        (
                            "--retain-not-found-runs",
                            args.retain_not_found_runs,
                            profile_settings["retain_not_found_runs"],
                        ),
                        ("--max-entries", args.max_entries, profile_settings["max_entries"]),
                    ):
                        if explicit is not None and explicit != configured:
                            raise ValueError(
                                "{} {} disagrees with profile value {}".format(
                                    option, explicit, configured
                                )
                            )
                    configured_seeds = profile_settings["seed_chains"]
                    if args.seed_chain is not None and args.seed_chain != configured_seeds:
                        raise ValueError(
                            "--seed-chain values disagree with profile seed_chains"
                        )
                    args.working = configured_path
                    args.output = (
                        args.output.expanduser().resolve()
                        if args.output is not None
                        else (profile_settings.get("output_path") or configured_path)
                    )
                    args.retain_not_found_runs = profile_settings[
                        "retain_not_found_runs"
                    ]
                    args.max_entries = profile_settings["max_entries"]
                    args.seed_chain = configured_seeds
                else:
                    if args.output is None:
                        if args.working is not None:
                            args.output = args.working.expanduser().resolve()
                        else:
                            raise ValueError(
                                "--output or --working is required without --profile"
                            )
                    if args.retain_not_found_runs is None:
                        args.retain_not_found_runs = 3
                    if args.max_entries is None:
                        args.max_entries = 1000
                    if args.seed_chain is None:
                        args.seed_chain = []
                if args.retain_not_found_runs < 0:
                    raise ValueError("--retain-not-found-runs must be non-negative")
                if args.max_entries < 1:
                    raise ValueError("--max-entries must be positive")
                if args.summary:
                    summary_path = args.summary.resolve()
                    if summary_path == args.output.resolve():
                        raise ValueError("--summary and --output must use different paths")
                    if args.working and summary_path == args.working.resolve():
                        raise ValueError("--summary and --working must use different paths")
                try:
                    deltas = [load_delta(path) for path in args.deltas]
                    provenance_options = {
                        # Every publication path is fail-closed. Legacy shard
                        # deltas cannot prove that their audit completed.
                        "require_provenance": True,
                        "expected_shard_count": (
                            profile_settings["shard_count"]
                            if profile_settings is not None
                            and profile_settings["shard_count"] > 1
                            else None
                        ),
                        "expected_replay_shard": (
                            profile_settings["replay_shard"]
                            if profile_settings is not None
                            else None
                        ),
                        "delta_paths": args.deltas,
                        "allow_bounded_search": args.allow_bounded_search,
                    }
                    working_snapshot = None
                    if args.working:
                        working_corpus, working_snapshot = load_corpus_snapshot(
                            args.working
                        )
                        merged, summary = publish_deltas(
                            working_corpus,
                            deltas,
                            seeds=args.seed_chain,
                            retain_not_found_runs=args.retain_not_found_runs,
                            max_entries=args.max_entries,
                            policy=(
                                None
                                if args.ignore_replay_policy
                                else (
                                    profile_settings["policy"]
                                    if profile_settings is not None
                                    else None
                                )
                            ),
                            working_path=args.working,
                            **provenance_options,
                        )
                    else:
                        merged, raw_merge_summary = merge_deltas(
                            deltas,
                            retain_not_found_runs=args.retain_not_found_runs,
                            max_entries=args.max_entries,
                            **provenance_options,
                        )
                        base_for_summary = (
                            deltas[0].get("base") or {}
                            if deltas
                            else {}
                        )
                        summary = build_merge_publication_summary(
                            base_for_summary, merged, raw_merge_summary
                        )
                    # Replace the output before writing --summary, as
                    # publish-shard does, so a failed write never leaves a
                    # status=published summary behind.
                    try:
                        if (
                            args.working
                            and args.output.resolve() == args.working.resolve()
                        ):
                            write_corpus_atomic_if_unchanged(
                                args.output, merged, working_snapshot
                            )
                        else:
                            write_corpus_atomic(args.output, merged)
                        args.output.with_name(
                            args.output.stem + ".rejected.yaml"
                        ).unlink(missing_ok=True)
                    except OSError as exc:
                        report = {
                            "status": "refused",
                            "added": [],
                            "discoveries": [],
                            "rekeyed": [],
                            "retired": [],
                            "retired_ids": [],
                            "kept": [],
                            "refused": [{"rule": "write_failed", "reason": str(exc)}],
                        }
                        if args.summary:
                            _write_json_atomic(args.summary, report)
                        _print_corpus_refusal(report)
                        return 1
                    if args.summary:
                        _write_json_atomic(args.summary, summary)
                except (CorpusPublishRefused, CorpusSizeLimitError) as exc:
                    if args.summary:
                        _write_json_atomic(args.summary, exc.report)
                    _print_corpus_refusal(exc.report)
                    return 1
                except ChainCorpusError as exc:
                    report = {
                        "status": "refused",
                        "added": [],
                        "retired": [],
                        "retired_ids": [],
                        "kept": [],
                        "refused": [{
                            "rule": "invalid_delta",
                            "reason": str(exc),
                        }],
                    }
                    if args.summary:
                        _write_json_atomic(args.summary, report)
                    _print_corpus_refusal(report)
                    return 1
                retired = summary.get("retired", ())
                if retired and not isinstance(retired[0], dict):
                    details = {
                        item["entry_id"]: item
                        for item in summary.get("merge_summary", {}).get("retired", ())
                    }
                    retired_entries = {entry["id"]: entry for entry in merged["retired"]}
                    retired = [
                        details.get(entry_id) or {
                            "entry_id": entry_id,
                            "purposes": retired_entries.get(entry_id, {}).get("purposes", []),
                            "reason": retired_entries.get(entry_id, {}).get(
                                "retired_reason", "removed_by_merge"
                            ),
                        }
                        for entry_id in retired
                    ]
                for item in retired:
                    print("retired {} ({}): {}".format(
                        item["entry_id"], ", ".join(item["purposes"]) or "no purpose",
                        item["reason"],
                    ))
                print(
                    "published {}: added {}, kept {}, retired {}".format(
                        args.output,
                        len(summary.get("added") or ()),
                        len(summary.get("kept") or ()),
                        len(retired),
                    )
                )
                return 0
        if args.command == "init":
            if args.timeout is not None and (not math.isfinite(args.timeout) or args.timeout <= 0):
                raise ValueError("--timeout must be positive")
            sys.path.insert(0, str(RUNTIME / "scripts"))
            from .starter import generate
            generate(args)
            if not args.control:
                return 0
            return run_audit(
                args.output,
                args.output.with_suffix(".control.json"),
                args.renode_test,
                args.timeout,
            )
        if args.timeout is not None and (not math.isfinite(args.timeout) or args.timeout <= 0):
            audit.error("--timeout must be a finite positive number")
        if args.clause_map:
            unknown.extend(["--clause-map", str(args.clause_map.expanduser().resolve())])
        if args.resume_state_search:
            unknown.extend(["--resume-state-search", str(args.resume_state_search.expanduser().resolve())])
        if args.corpus:
            unknown.extend(["--corpus", str(args.corpus.expanduser().resolve())])
        if args.corpus_output:
            unknown.extend(["--corpus-output", str(args.corpus_output.expanduser().resolve())])
        if args.results_dir:
            unknown.extend(["--results-dir", str(args.results_dir.expanduser().resolve())])
        if args.peripheral_cache_dir:
            unknown.extend(["--peripheral-cache-dir", str(args.peripheral_cache_dir.expanduser().resolve())])
        if args.point_budget_s is not None:
            if not math.isfinite(args.point_budget_s) or args.point_budget_s <= 0:
                audit.error("--point-budget-s must be a finite positive number")
            unknown.extend(["--point-budget-s", str(args.point_budget_s)])
        if args.control_budget_s is not None:
            if not math.isfinite(args.control_budget_s) or args.control_budget_s <= 0:
                audit.error("--control-budget-s must be a finite positive number")
            unknown.extend(["--control-budget-s", str(args.control_budget_s)])
        if args.max_cuts is not None:
            unknown.extend(["--max-cuts", str(args.max_cuts)])
        if args.target_revision is not None:
            unknown.extend(["--target-revision", args.target_revision])
        if args.fail_on_unclassified_findings:
            unknown.append("--fail-on-unclassified-findings")
        if args.require_complete_state_search:
            unknown.append("--require-complete-state-search")
        if args.allow_empty_corpus:
            unknown.append("--allow-empty-corpus")
        if args.allow_deferred_corpus_replay:
            unknown.append("--allow-deferred-corpus-replay")
        if args.require_expected_points:
            unknown.append("--require-expected-points")
        if args.assert_expected_points:
            unknown.append("--assert-expected-points")
        resolved_unknown = _resolve_forwarded_path_args(unknown, _audit_path_options())
        validation_argv: list[str] = []
        for prof_p in args.profile:
            validation_argv.extend(["--profile", str(prof_p.expanduser().resolve())])
        for out_p in (args.output or ()):
            validation_argv.extend(["--output", str(out_p.expanduser().resolve())])
        if args.output_dir is not None:
            validation_argv.extend(["--output-dir", str(args.output_dir.expanduser().resolve())])
        validation_argv.extend([
            "--renode-test",
            _resolve_runner_arg(args.renode_test),
            *resolved_unknown,
        ])
        if args.repo_root is not None:
            validation_argv.extend(["--repo-root", str(args.repo_root.expanduser().resolve())])
        _validate_audit_child_args(audit, validation_argv)
        if args.output_dir is None and len(args.profile) == 1 and args.output and len(args.output) == 1:
            return run_audit(
                args.profile[0],
                args.output[0],
                args.renode_test,
                args.timeout,
                resolved_unknown,
                repo_root=args.repo_root,
            )
        return run_audit(
            args.profile,
            args.output,
            args.renode_test,
            args.timeout,
            resolved_unknown,
            repo_root=args.repo_root,
            output_dir=args.output_dir,
        )
    except (OSError, ValueError) as exc:
        if args.command == "corpus" and getattr(args, "corpus_command", None):
            prefix = f"tardigrade corpus {args.corpus_command}"
        else:
            prefix = f"tardigrade {args.command}"
        parser.exit(2, f"{prefix}: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
