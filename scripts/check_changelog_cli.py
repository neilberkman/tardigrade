#!/usr/bin/env python3
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Check that PRs changing the CLI option set also update CHANGELOG.md.

Compares the argparse command/option trees of Tardigrade's user-facing CLIs
between a base revision (or directory) and a head revision (or directory).
Fails with exit code 1 when any command, subcommand, option flag, or option
choice changes without a corresponding update to CHANGELOG.md, unless the PR is
explicitly marked as having no user-visible change via either:

- the ``no-changelog`` PR label (``--pr-label`` / ``PR_LABELS_JSON``), or
- a ``Changelog: none`` line in the PR description (``--pr-body`` / ``PR_BODY``)
  or in a commit message in ``base..head``.
"""

from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


EXEMPT_PR_LABELS = frozenset({"no-changelog"})
CHANGELOG_NONE_RE = re.compile(
    r"^\s*changelog\s*:\s*none(?:\s*\(.*\)|\s*[-—–:].*|\s*)?$",
    re.IGNORECASE | re.MULTILINE,
)
ARCHIVE_CANDIDATE_PATHS = ("tardigrade", "scripts", "CHANGELOG.md", "pyproject.toml")
CHANGELOG_REPO_PATH_PREFIXES = (
    "scripts/",
    "profiles/",
    "docs/",
    "platforms/",
    "scenarios/",
    "examples/",
    "targets/",
    "docker/",
    "tests/",
    "tardigrade/",
    ".github/",
    "peripherals/",
)
CHANGELOG_REPO_ROOT_FILES = frozenset(
    {
        "action.yml",
        "pyproject.toml",
        "requirements.txt",
        "requirements-renode-constraints.txt",
        "README.md",
        "CHANGELOG.md",
    }
)
_BACKTICK_SPAN_RE = re.compile(r"`([^`\n]+)`")


def find_missing_changelog_paths(repo_root: Path, changelog_text: str) -> List[str]:
    """Return missing backticked repository paths referenced in CHANGELOG.md."""
    root = Path(repo_root).resolve()
    missing: List[str] = []
    seen: set[str] = set()
    in_fence = False
    for lineno, line in enumerate(changelog_text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for match in _BACKTICK_SPAN_RE.finditer(line):
            token = match.group(1).strip()
            if not token:
                continue
            is_prefixed = token.startswith(CHANGELOG_REPO_PATH_PREFIXES)
            is_root_file = token in CHANGELOG_REPO_ROOT_FILES
            if not is_prefixed and not is_root_file:
                continue
            if any(ch in token for ch in (" ", "*", "?", "{", "}", "<", ">", "[", "]")) or "..." in token:
                continue
            candidate = token.split("#", 1)[0].split(":", 1)[0]
            if not candidate:
                continue
            if not (root / candidate).exists():
                entry = f"L{lineno}: {token}"
                if entry not in seen:
                    seen.add(entry)
                    missing.append(entry)
    return missing


def find_undocumented_tardigrade_subcommands(
    cli_spec: Dict[str, Dict[str, Any]],
    changelog_text: str,
) -> List[str]:
    """Return every leaf ``tardigrade`` subcommand absent from CHANGELOG.md."""
    missing: List[str] = []
    for cmd in sorted(cli_spec.keys()):
        if not cmd.startswith("tardigrade "):
            continue
        if cli_spec[cmd].get("subcommands"):
            continue
        pattern = re.compile(rf"(?<![\w-]){re.escape(cmd)}(?![\w-])")
        if not pattern.search(changelog_text):
            missing.append(cmd)
    return missing


class _CapturedParser(BaseException):
    def __init__(self, parser: argparse.ArgumentParser) -> None:
        self.parser = parser


def _capture_parser(fn) -> argparse.ArgumentParser:
    orig_parse_args = argparse.ArgumentParser.parse_args
    orig_parse_known_args = argparse.ArgumentParser.parse_known_args

    def _hook(self, args=None, namespace=None):
        raise _CapturedParser(self)

    argparse.ArgumentParser.parse_args = _hook  # type: ignore[method-assign]
    argparse.ArgumentParser.parse_known_args = _hook  # type: ignore[method-assign]
    try:
        fn()
    except _CapturedParser as captured:
        return captured.parser
    finally:
        argparse.ArgumentParser.parse_args = orig_parse_args  # type: ignore[method-assign]
        argparse.ArgumentParser.parse_known_args = orig_parse_known_args  # type: ignore[method-assign]
    raise RuntimeError("CLI entrypoint did not invoke ArgumentParser.parse_args")


def _serialize_parser(
    parser: argparse.ArgumentParser,
    prefix: str,
    out: Dict[str, Dict[str, Any]],
) -> None:
    options: Dict[str, Dict[str, Any]] = {}
    subcommands: List[str] = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, subparser in sorted(action.choices.items()):
                subcommands.append(str(name))
                _serialize_parser(subparser, f"{prefix} {name}", out)
            continue
        if action.help == argparse.SUPPRESS:
            continue
        if not action.option_strings:
            continue
        if set(action.option_strings) <= {"-h", "--help"}:
            continue
        choices = (
            [str(choice) for choice in action.choices]
            if action.choices is not None
            else None
        )
        meta = {
            "choices": choices,
            "required": bool(getattr(action, "required", False)),
        }
        for flag in action.option_strings:
            options[str(flag)] = meta
    out[prefix] = {
        "subcommands": sorted(set(subcommands)),
        "options": dict(sorted(options.items())),
    }


def _assert_module_under_root(mod: Any, root: Path) -> None:
    mod_file = getattr(mod, "__file__", None)
    if not mod_file:
        return
    resolved = Path(mod_file).resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise RuntimeError(
            f"Refusing to inspect module {mod.__name__!r} loaded from {resolved} "
            f"outside target tree {root}"
        ) from exc


def extract_cli_spec_in_process(tree_dir: Path) -> Dict[str, Dict[str, Any]]:
    """Extract canonical CLI command/option sets from a checkout directory."""
    root = Path(tree_dir).resolve()
    scripts_dir = root / "scripts"
    this_dir = Path(__file__).resolve().parent
    this_repo = this_dir.parent
    filtered_path = []
    for entry in sys.path:
        if not entry:
            continue
        try:
            resolved_entry = Path(entry).resolve()
        except OSError:
            filtered_path.append(entry)
            continue
        if resolved_entry in (root, scripts_dir, this_dir, this_repo):
            continue
        filtered_path.append(entry)
    sys.path[:] = [str(root), str(scripts_dir), *filtered_path]

    spec: Dict[str, Dict[str, Any]] = {}

    if (root / "tardigrade" / "cli.py").is_file():
        import tardigrade.cli as cli_mod

        _assert_module_under_root(cli_mod, root)
        _serialize_parser(_capture_parser(lambda: cli_mod.main([])), "tardigrade", spec)

    if (scripts_dir / "performance_budget.py").is_file():
        import performance_budget as perf_mod

        _assert_module_under_root(perf_mod, root)
        if hasattr(perf_mod, "_parser"):
            _serialize_parser(perf_mod._parser(), "tardigrade perf", spec)
        else:
            _serialize_parser(
                _capture_parser(lambda: perf_mod.main([])),
                "tardigrade perf",
                spec,
            )

    if (scripts_dir / "audit_bootloader.py").is_file():
        import audit_bootloader as audit_mod

        _assert_module_under_root(audit_mod, root)
        _serialize_parser(
            _capture_parser(lambda: audit_mod.parse_args()),
            "audit_bootloader",
            spec,
        )

    if (scripts_dir / "debug_point.py").is_file():
        import debug_point as debug_mod

        _assert_module_under_root(debug_mod, root)
        if hasattr(debug_mod, "build_arg_parser"):
            _serialize_parser(debug_mod.build_arg_parser(), "debug_point", spec)

    if (scripts_dir / "export_repro.py").is_file():
        import export_repro as export_mod

        _assert_module_under_root(export_mod, root)
        if hasattr(export_mod, "build_arg_parser"):
            _serialize_parser(export_mod.build_arg_parser(), "export_repro", spec)

    return dict(sorted(spec.items()))


def _sanitized_extract_env(tree_dir: Path) -> Dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k != "RENODE_TEST"
        and not k.startswith("OTA_")
        and not k.startswith("TARDIGRADE_")
        and k != "PYTHONPATH"
    }
    env["COLUMNS"] = "120"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = os.pathsep.join([str(tree_dir), str(tree_dir / "scripts")])
    return env


def extract_cli_spec(tree_dir: Path) -> Dict[str, Dict[str, Any]]:
    """Run CLI spec extraction in an isolated subprocess for ``tree_dir``."""
    resolved = Path(tree_dir).resolve()
    cmd = [sys.executable, str(Path(__file__).resolve()), "--extract-dir", str(resolved)]
    proc = subprocess.run(
        cmd,
        cwd=str(resolved),
        env=_sanitized_extract_env(resolved),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "Failed to extract CLI options from {}: {}\n{}".format(
                resolved,
                proc.stderr.strip(),
                proc.stdout.strip(),
            ).strip()
        )
    return json.loads(proc.stdout)


def diff_cli_specs(
    base_spec: Dict[str, Dict[str, Any]],
    head_spec: Dict[str, Dict[str, Any]],
) -> List[str]:
    """Return human-readable descriptions of every CLI command/option change."""
    changes: List[str] = []
    base_cmds = set(base_spec.keys())
    head_cmds = set(head_spec.keys())

    for cmd in sorted(head_cmds - base_cmds):
        opts = sorted((head_spec[cmd].get("options") or {}).keys())
        suffix = f" (options: {', '.join(opts)})" if opts else ""
        changes.append(f"+ command '{cmd}'{suffix}")

    for cmd in sorted(base_cmds - head_cmds):
        changes.append(f"- command '{cmd}'")

    for cmd in sorted(base_cmds & head_cmds):
        b_entry = base_spec[cmd]
        h_entry = head_spec[cmd]

        b_subs = set(b_entry.get("subcommands") or ())
        h_subs = set(h_entry.get("subcommands") or ())
        for sub in sorted(h_subs - b_subs):
            changes.append(f"+ subcommand '{cmd} {sub}'")
        for sub in sorted(b_subs - h_subs):
            changes.append(f"- subcommand '{cmd} {sub}'")

        b_opts = dict(b_entry.get("options") or {})
        h_opts = dict(h_entry.get("options") or {})
        for flag in sorted(set(h_opts.keys()) - set(b_opts.keys())):
            changes.append(f"+ option '{cmd}' {flag}")
        for flag in sorted(set(b_opts.keys()) - set(h_opts.keys())):
            changes.append(f"- option '{cmd}' {flag}")
        for flag in sorted(set(b_opts.keys()) & set(h_opts.keys())):
            if b_opts[flag] != h_opts[flag]:
                changes.append(
                    f"~ option '{cmd}' {flag}: {b_opts[flag]} -> {h_opts[flag]}"
                )

    return changes


def _git(repo_root: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo_root), *args],
        capture_output=True,
        check=False,
    )


def _export_git_ref(repo_root: Path, ref: str, dest_dir: Path) -> None:
    ls = _git(repo_root, "ls-tree", "--name-only", ref)
    if ls.returncode != 0:
        raise RuntimeError(
            f"git ls-tree failed for {ref!r}: {ls.stderr.decode('utf-8', 'replace').strip()}"
        )
    present = set(ls.stdout.decode("utf-8", "replace").splitlines())
    selected = [p for p in ARCHIVE_CANDIDATE_PATHS if p in present]
    if not selected:
        return
    archive = _git(repo_root, "archive", "--format=tar", ref, "--", *selected)
    if archive.returncode != 0:
        raise RuntimeError(
            f"git archive failed for {ref!r}: {archive.stderr.decode('utf-8', 'replace').strip()}"
        )
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as tf:
        try:
            tf.extractall(dest_dir, filter="data")
        except TypeError:
            tf.extractall(dest_dir)


def _changelog_changed_in_git(
    repo_root: Path,
    base_ref: str,
    head_ref: str,
    changelog_rel: str,
) -> bool:
    diff_args = (
        ["diff", "--unified=0", base_ref, "--", changelog_rel]
        if head_ref == "WORKTREE"
        else ["diff", "--unified=0", base_ref, head_ref, "--", changelog_rel]
    )
    res = _git(repo_root, *diff_args)
    if res.returncode != 0:
        raise RuntimeError(
            f"git diff failed: {res.stderr.decode('utf-8', 'replace').strip()}"
        )
    for line in res.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+") and line[1:].strip():
            return True
    return False


def _changelog_changed_in_dirs(
    base_dir: Path,
    head_dir: Path,
    changelog_rel: str,
) -> bool:
    base_file = base_dir / changelog_rel
    head_file = head_dir / changelog_rel
    if not head_file.is_file():
        return False
    head_text = head_file.read_text(encoding="utf-8", errors="replace")
    base_text = (
        base_file.read_text(encoding="utf-8", errors="replace")
        if base_file.is_file()
        else ""
    )
    if head_text == base_text:
        return False
    base_lines = set(line.strip() for line in base_text.splitlines() if line.strip())
    for line in head_text.splitlines():
        stripped = line.strip()
        if stripped and stripped not in base_lines:
            return True
    return False


def _commit_messages_between(repo_root: Path, base_ref: str, head_ref: str) -> str:
    rev_range = f"{base_ref}..HEAD" if head_ref == "WORKTREE" else f"{base_ref}..{head_ref}"
    res = _git(repo_root, "log", "--format=%B", rev_range)
    if res.returncode != 0:
        return ""
    return res.stdout.decode("utf-8", "replace")


def _parse_pr_labels(
    cli_labels: Sequence[str],
    env_labels_json: Optional[str],
) -> List[str]:
    labels: List[str] = [str(label).strip() for label in cli_labels if str(label).strip()]
    if env_labels_json:
        raw = env_labels_json.strip()
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    for item in parsed:
                        text = str(item).strip()
                        if text:
                            labels.append(text)
            except ValueError:
                for item in raw.split(","):
                    text = item.strip()
                    if text:
                        labels.append(text)
    return labels


def _find_exemption_reason(
    *,
    labels: Sequence[str],
    pr_body: str,
    commit_messages: str,
    explicit_flag: bool,
) -> Optional[str]:
    if explicit_flag:
        return "--no-user-visible-change flag"
    for label in labels:
        if label.strip().lower() in EXEMPT_PR_LABELS:
            return f"PR label '{label.strip()}'"
    if pr_body and CHANGELOG_NONE_RE.search(pr_body):
        return "'Changelog: none' in PR description"
    if commit_messages and CHANGELOG_NONE_RE.search(commit_messages):
        return "'Changelog: none' in commit message"
    return None


def evaluate_changelog_check(
    *,
    repo_root: Optional[Path] = None,
    base_ref: Optional[str] = None,
    head_ref: str = "HEAD",
    base_dir: Optional[Path] = None,
    head_dir: Optional[Path] = None,
    changelog_rel: str = "CHANGELOG.md",
    pr_labels: Sequence[str] = (),
    pr_body: str = "",
    no_user_visible_change: bool = False,
    check_integrity: bool = False,
) -> Dict[str, Any]:
    """Run the CLI-option vs CHANGELOG.md check and return a structured result."""
    integrity_root: Optional[Path] = None
    if base_dir is not None and head_dir is not None:
        base_spec = extract_cli_spec(base_dir)
        head_spec = extract_cli_spec(head_dir)
        changelog_updated = _changelog_changed_in_dirs(base_dir, head_dir, changelog_rel)
        commit_messages = ""
        integrity_root = head_dir
    else:
        if repo_root is None or not base_ref:
            raise ValueError("either (--base-dir and --head-dir) or --base is required")
        integrity_root = repo_root
        with tempfile.TemporaryDirectory(prefix="tardigrade_cli_check_") as tmp:
            tmp_path = Path(tmp)
            exported_base = tmp_path / "base"
            _export_git_ref(repo_root, base_ref, exported_base)
            if head_ref == "WORKTREE":
                head_path = repo_root
            else:
                exported_head = tmp_path / "head"
                _export_git_ref(repo_root, head_ref, exported_head)
                head_path = exported_head
            base_spec = extract_cli_spec(exported_base)
            head_spec = extract_cli_spec(head_path)
        changelog_updated = _changelog_changed_in_git(
            repo_root, base_ref, head_ref, changelog_rel
        )
        commit_messages = _commit_messages_between(repo_root, base_ref, head_ref)

    missing_paths: List[str] = []
    undocumented_subcommands: List[str] = []
    if check_integrity and integrity_root is not None:
        cl_path = integrity_root / changelog_rel
        if cl_path.is_file():
            cl_text = cl_path.read_text(encoding="utf-8", errors="replace")
            missing_paths = find_missing_changelog_paths(integrity_root, cl_text)
            undocumented_subcommands = find_undocumented_tardigrade_subcommands(
                head_spec, cl_text
            )

    cli_changes = diff_cli_specs(base_spec, head_spec)
    exemption = _find_exemption_reason(
        labels=pr_labels,
        pr_body=pr_body,
        commit_messages=commit_messages,
        explicit_flag=no_user_visible_change,
    )

    if check_integrity and (missing_paths or undocumented_subcommands):
        parts: List[str] = []
        if missing_paths:
            parts.append(f"{len(missing_paths)} missing repository path(s)")
        if undocumented_subcommands:
            parts.append(
                f"{len(undocumented_subcommands)} undocumented tardigrade subcommand(s)"
            )
        return {
            "ok": False,
            "status": "integrity_error",
            "cli_changes": cli_changes,
            "changelog_updated": changelog_updated,
            "exemption": exemption,
            "missing_paths": missing_paths,
            "undocumented_subcommands": undocumented_subcommands,
            "message": f"{changelog_rel} integrity check failed: {', '.join(parts)}.",
        }

    if not cli_changes:
        return {
            "ok": True,
            "status": "no_cli_change",
            "cli_changes": [],
            "changelog_updated": changelog_updated,
            "exemption": exemption,
            "missing_paths": missing_paths,
            "undocumented_subcommands": undocumented_subcommands,
            "message": "CLI option set unchanged.",
        }

    if changelog_updated:
        return {
            "ok": True,
            "status": "changelog_updated",
            "cli_changes": cli_changes,
            "changelog_updated": True,
            "exemption": exemption,
            "missing_paths": missing_paths,
            "undocumented_subcommands": undocumented_subcommands,
            "message": (
                f"CLI option set changed ({len(cli_changes)} change(s)) and "
                f"{changelog_rel} was updated."
            ),
        }

    if exemption is not None:
        return {
            "ok": True,
            "status": "exempt",
            "cli_changes": cli_changes,
            "changelog_updated": False,
            "exemption": exemption,
            "missing_paths": missing_paths,
            "undocumented_subcommands": undocumented_subcommands,
            "message": (
                f"CLI option set changed ({len(cli_changes)} change(s)), "
                f"marked as having no user-visible change via {exemption}."
            ),
        }

    return {
        "ok": False,
        "status": "missing_changelog",
        "cli_changes": cli_changes,
        "changelog_updated": False,
        "exemption": None,
        "missing_paths": missing_paths,
        "undocumented_subcommands": undocumented_subcommands,
        "message": (
            f"CLI option set changed ({len(cli_changes)} change(s)) without updating "
            f"{changelog_rel}. Add an entry under '## [Unreleased]' in {changelog_rel}, "
            "or mark this PR as having no user-visible change with the 'no-changelog' "
            "PR label or a 'Changelog: none' line in the PR description or commit message."
        ),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify that CLI option-set changes include a CHANGELOG.md update.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--extract-dir",
        type=Path,
        default=None,
        help="Internal helper: extract canonical CLI option JSON from a checkout directory.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Git repository root (default: current directory).",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="Base git ref/SHA to compare against.",
    )
    parser.add_argument(
        "--head",
        default="HEAD",
        help="Head git ref/SHA to compare (or WORKTREE for working tree; default: HEAD).",
    )
    parser.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        help="Compare two checkout directories directly instead of git refs.",
    )
    parser.add_argument(
        "--head-dir",
        type=Path,
        default=None,
        help="Head checkout directory when using --base-dir.",
    )
    parser.add_argument(
        "--changelog",
        default="CHANGELOG.md",
        help="Changelog path relative to repo root (default: CHANGELOG.md).",
    )
    parser.add_argument(
        "--pr-label",
        action="append",
        default=[],
        help="PR label name (repeatable; also reads PR_LABELS_JSON env var).",
    )
    parser.add_argument(
        "--pr-body",
        default=None,
        help="PR description text (defaults to PR_BODY env var).",
    )
    parser.add_argument(
        "--no-user-visible-change",
        action="store_true",
        help="Mark this change as having no user-visible change.",
    )
    parser.add_argument(
        "--check-integrity",
        action="store_true",
        help="Also verify backticked repo paths exist and every tardigrade subcommand is documented.",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.extract_dir is not None:
        real_stdout = sys.stdout
        sys.stdout = sys.stderr
        try:
            spec = extract_cli_spec_in_process(args.extract_dir)
        finally:
            sys.stdout = real_stdout
        print(json.dumps(spec, sort_keys=True))
        return 0

    if (args.base_dir is None) != (args.head_dir is None):
        parser.error("--base-dir and --head-dir must be provided together")
    if args.base_dir is None and not args.base:
        parser.error("either --base or (--base-dir and --head-dir) is required")

    labels = _parse_pr_labels(args.pr_label, os.environ.get("PR_LABELS_JSON"))
    pr_body = args.pr_body if args.pr_body is not None else os.environ.get("PR_BODY", "")

    result = evaluate_changelog_check(
        repo_root=args.repo_root.resolve(),
        base_ref=args.base,
        head_ref=args.head,
        base_dir=args.base_dir.resolve() if args.base_dir is not None else None,
        head_dir=args.head_dir.resolve() if args.head_dir is not None else None,
        changelog_rel=args.changelog,
        pr_labels=labels,
        pr_body=pr_body,
        no_user_visible_change=bool(args.no_user_visible_change),
        check_integrity=bool(args.check_integrity),
    )

    if args.as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        stream = sys.stdout if result["ok"] else sys.stderr
        print(result["message"], file=stream)
        for item in result["cli_changes"]:
            print(f"  {item}", file=stream)
        for item in result.get("missing_paths") or ():
            print(f"  missing path: {item}", file=stream)
        for item in result.get("undocumented_subcommands") or ():
            print(f"  undocumented subcommand: {item}", file=stream)

    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
