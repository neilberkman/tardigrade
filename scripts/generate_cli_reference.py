#!/usr/bin/env python3
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Generate and verify docs/cli-reference.md and CLI option-role consistency."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_bootloader  # noqa: E402
import check_repro_bundle  # noqa: E402
import cli_option_specs  # noqa: E402
import debug_point  # noqa: E402
import env_options  # noqa: E402
import export_repro  # noqa: E402
import markdown_summary  # noqa: E402
import performance_budget  # noqa: E402
import render_results_html  # noqa: E402
import report_formats  # noqa: E402
import run_demo  # noqa: E402
from tardigrade import cli as tardigrade_cli  # noqa: E402

CLI_REFERENCE_PATH = ROOT / "docs" / "cli-reference.md"


def _walk_subparsers(
    parser: argparse.ArgumentParser,
    label: str,
) -> List[Tuple[str, argparse.ArgumentParser]]:
    result: List[Tuple[str, argparse.ArgumentParser]] = [(label, parser)]
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, subparser in action.choices.items():
                result.extend(_walk_subparsers(subparser, f"{label} {name}"))
    return result


def collect_tardigrade_parsers() -> List[Tuple[str, argparse.ArgumentParser]]:
    """Return every parser reachable from the `tardigrade` command."""
    top = tardigrade_cli.build_arg_parser(runner="renode-test")
    perf = performance_budget._parser(prog="tardigrade perf")
    parsers: List[Tuple[str, argparse.ArgumentParser]] = []
    for label, sub in _walk_subparsers(top, "tardigrade"):
        if label == "tardigrade perf":
            parsers.extend(_walk_subparsers(perf, "tardigrade perf"))
        else:
            parsers.append((label, sub))
    # Forwarded parsers invoked under `tardigrade`
    parsers.extend(
        [
            ("tardigrade audit (forwarded)", audit_bootloader.build_arg_parser(prog="tardigrade audit")),
            ("tardigrade debug (script)", debug_point.build_arg_parser(prog="tardigrade debug")),
            ("tardigrade export-repro (script)", export_repro.build_arg_parser(prog="tardigrade export-repro")),
            ("tardigrade demo (script)", run_demo.build_arg_parser(prog="tardigrade demo")),
            ("tardigrade report (report_formats)", report_formats.build_arg_parser(prog="tardigrade report")),
            ("tardigrade report (render_results_html)", render_results_html.build_arg_parser(prog="tardigrade report")),
            ("tardigrade report (markdown_summary)", markdown_summary.build_arg_parser(prog="tardigrade report")),
        ]
    )
    return parsers


def collect_all_role_checked_parsers() -> List[Tuple[str, argparse.ArgumentParser]]:
    """Return all parsers covered by the cross-command option-role consistency check."""
    parsers = list(collect_tardigrade_parsers())
    parsers.extend(_walk_subparsers(check_repro_bundle.build_arg_parser(), "check_repro_bundle"))
    return parsers


def check_parser_invariants() -> List[str]:
    """Verify help text, allow_abbrev=False, tardigrade prog, shared audit help, and option roles."""
    errors: List[str] = []
    tardigrade_parsers = collect_tardigrade_parsers()
    for label, parser in tardigrade_parsers:
        if parser.allow_abbrev is not False:
            errors.append(f"{label}: expected allow_abbrev=False, got {parser.allow_abbrev!r}")
        if not str(parser.prog).startswith("tardigrade"):
            errors.append(f"{label}: expected prog starting with 'tardigrade', got {parser.prog!r}")
        for action in parser._actions:
            if isinstance(action, (argparse._HelpAction, argparse._SubParsersAction)):
                continue
            if action.help is argparse.SUPPRESS:
                continue
            if not action.help or not str(action.help).strip():
                names = ", ".join(action.option_strings) if action.option_strings else action.dest
                errors.append(f"{label}: option/argument {names!r} is missing help text")

    # Shared options between `tardigrade audit` and `scripts/audit_bootloader.py` must match verbatim.
    top = tardigrade_cli.build_arg_parser(runner="renode-test")
    audit_sub = top._subparsers_map["audit"]  # type: ignore[attr-defined]
    ab_parser = audit_bootloader.build_arg_parser(prog="tardigrade audit")
    cli_help = {
        opt: action.help
        for action in audit_sub._actions
        for opt in action.option_strings
        if opt not in ("-h", "--help") and action.help is not argparse.SUPPRESS
    }
    ab_help = {
        opt: action.help
        for action in ab_parser._actions
        for opt in action.option_strings
        if opt not in ("-h", "--help") and action.help is not argparse.SUPPRESS
    }
    for opt in sorted(set(cli_help) & set(ab_help)):
        if cli_help[opt] != ab_help[opt]:
            errors.append(
                f"Shadowed audit option {opt} help differs between tardigrade/cli.py and scripts/audit_bootloader.py"
            )

    errors.extend(cli_option_specs.check_option_role_consistency(collect_all_role_checked_parsers()))
    return errors


def _format_default(action: argparse.Action) -> str:
    default = action.default
    if default is None or default is argparse.SUPPRESS:
        return "—"
    if isinstance(action, argparse._StoreTrueAction) or default is False:
        return "`false`"
    if default is True:
        return "`true`"
    if default == []:
        return "`[]`"
    if default == "":
        return "—"
    if isinstance(default, Path):
        text = str(default)
        try:
            rel = default.resolve().relative_to(ROOT.resolve())
            text = f"<checkout>/{rel.as_posix()}"
        except (ValueError, OSError):
            text = default.as_posix()
        return f"`{text}`"
    return f"`{default}`"


def _format_type_and_choices(action: argparse.Action) -> str:
    if action.nargs == 0:
        return "flag"
    parts: List[str] = []
    if action.required and action.option_strings:
        parts.append("required")
    if action.choices is not None:
        choices_str = ", ".join(str(c) for c in action.choices)
        parts.append(f"{{{choices_str}}}")
    elif action.type is Path:
        parts.append("path")
    elif action.type is int:
        parts.append("int")
    elif action.type is float:
        parts.append("float")
    elif getattr(action, "_tardigrade_is_path", False):
        parts.append("path")
    else:
        parts.append("string")
    if action.nargs in ("+", "*", argparse.REMAINDER, "?"):
        parts.append(f"nargs={action.nargs}")
    elif isinstance(action, argparse._AppendAction):
        parts.append("repeatable")
    return " ".join(parts)


def _escape_md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _render_actions_table(
    actions: Sequence[argparse.Action],
    *,
    exclude_options: Optional[set[str]] = None,
) -> List[str]:
    rows: List[str] = []
    for action in actions:
        if isinstance(action, (argparse._HelpAction, argparse._SubParsersAction)):
            continue
        if action.help is argparse.SUPPRESS or getattr(action, "_tardigrade_deprecated_alias", None):
            continue
        if action.option_strings:
            if exclude_options and all(opt in exclude_options for opt in action.option_strings):
                continue
            name = ", ".join(f"`{opt}`" for opt in action.option_strings)
            role = f"`{cli_option_specs.infer_action_role(action, action.option_strings[0])}`"
        else:
            metavar = action.metavar if isinstance(action.metavar, str) else action.dest
            name = f"`{metavar}` (positional)"
            role = "`positional`"
        type_str = _format_type_and_choices(action)
        default_str = _format_default(action)
        help_str = _escape_md_cell((action.help or "").replace("%%", "%"))
        rows.append(f"| {name} | {type_str} | {default_str} | {role} | {help_str} |")
    if not rows:
        return ["_(No options.)_"]
    return [
        "| Option | Type / Choices | Default | Role | Description |",
        "| --- | --- | --- | --- | --- |",
        *rows,
    ]


def _anchor(heading: str) -> str:
    out = []
    for ch in heading.lower():
        if ch.isalnum() or ch == "-":
            out.append(ch)
        elif ch in (" ", "_"):
            out.append("-")
    return "".join(out)


def render_cli_reference() -> str:
    """Render the complete docs/cli-reference.md markdown document from live parsers."""
    top = tardigrade_cli.build_arg_parser(runner="renode-test")
    perf = performance_budget._parser(prog="tardigrade perf")
    ab_parser = audit_bootloader.build_arg_parser(prog="tardigrade audit")

    lines: List[str] = [
        "# Command-Line Reference",
        "",
        "<!-- Generated by scripts/generate_cli_reference.py --write. Do not edit by hand. -->",
        "",
        "This reference is generated directly from the live `tardigrade` command parsers,",
        "forwarded `scripts/audit_bootloader.py` options, `scripts/env_options.py`, and",
        "`scripts/cli_option_specs.py`. Verify that it is up to date with:",
        "",
        "```sh",
        "python3 scripts/generate_cli_reference.py --check",
        "```",
        "",
        "Every parser reachable from `tardigrade` sets `allow_abbrev=False` and enforces",
        "consistent option roles (`input_path`, `output_path`, `flag`, `count`, `value`)",
        "across commands.",
        "",
        "## Subcommands",
        "",
        "| Command | Summary |",
        "| --- | --- |",
    ]

    # Collect top-level subcommand descriptions
    subparsers_action = next(
        a for a in top._actions if isinstance(a, argparse._SubParsersAction)
    )
    sub_help_map: Dict[str, str] = {}
    for choice_action in subparsers_action._choices_actions:
        sub_help_map[choice_action.dest] = (choice_action.help or "").strip()

    for name in subparsers_action.choices.keys():
        anchor = _anchor(f"tardigrade {name}")
        lines.append(f"| [`tardigrade {name}`](#{anchor}) | {_escape_md_cell(sub_help_map.get(name, ''))} |")

    # Render each command section
    for name, sub in subparsers_action.choices.items():
        if name == "perf":
            lines.extend(["", "## `tardigrade perf`", ""])
            lines.append(sub_help_map.get("perf", ""))
            perf_sub_action = next(
                a for a in perf._actions if isinstance(a, argparse._SubParsersAction)
            )
            perf_help_map = {
                ca.dest: (ca.help or "").strip() for ca in perf_sub_action._choices_actions
            }
            for pname, psub in perf_sub_action.choices.items():
                lines.extend(["", f"### `tardigrade perf {pname}`", ""])
                if perf_help_map.get(pname):
                    lines.append(perf_help_map[pname] + ".")
                    lines.append("")
                lines.extend(_render_actions_table(psub._actions))
                exits = cli_option_specs.COMMAND_EXIT_STATUSES.get(f"perf {pname}", ())
                if exits:
                    lines.extend(["", "**Exit statuses:**", ""])
                    for code, desc in exits:
                        lines.append(f"- `{code}`: {desc}")
            continue

        nested = next(
            (a for a in sub._actions if isinstance(a, argparse._SubParsersAction)),
            None,
        )
        if nested is not None:
            lines.extend(["", f"## `tardigrade {name}`", ""])
            lines.append(sub_help_map.get(name, ""))
            nested_help = {
                ca.dest: (ca.help or "").strip() for ca in nested._choices_actions
            }
            for cname, csub in nested.choices.items():
                lines.extend(["", f"### `tardigrade {name} {cname}`", ""])
                if nested_help.get(cname):
                    lines.append(nested_help[cname] + ".")
                    lines.append("")
                lines.extend(_render_actions_table(csub._actions))
                exits = cli_option_specs.COMMAND_EXIT_STATUSES.get(f"{name} {cname}", ())
                if exits:
                    lines.extend(["", "**Exit statuses:**", ""])
                    for code, desc in exits:
                        lines.append(f"- `{code}`: {desc}")
            continue

        lines.extend(["", f"## `tardigrade {name}`", ""])
        if sub_help_map.get(name):
            lines.append(sub_help_map[name] + ".")
            lines.append("")
        lines.extend(_render_actions_table(sub._actions))

        if name == "audit":
            audit_own_opts = {
                opt for action in sub._actions for opt in action.option_strings
            }
            lines.extend(
                [
                    "",
                    "### Forwarded `tardigrade audit` options (`scripts/audit_bootloader.py`)",
                    "",
                    "In addition to the primary options above, `tardigrade audit` forwards the",
                    "following options to `scripts/audit_bootloader.py` (resolving every path-valued",
                    "option against the caller's working directory):",
                    "",
                ]
            )
            lines.extend(
                _render_actions_table(ab_parser._actions, exclude_options=audit_own_opts)
            )

        exits = cli_option_specs.COMMAND_EXIT_STATUSES.get(name, ())
        if exits:
            lines.extend(["", "**Exit statuses:**", ""])
            for code, desc in exits:
                lines.append(f"- `{code}`: {desc}")

    # Environment variables section (generated from scripts/env_options.py)
    lines.extend(
        [
            "",
            "## Environment variables",
            "",
            "All environment variables are declared once in `scripts/env_options.py`.",
            "Boolean variables accept `1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`",
            "(case-insensitive); invalid non-string values exit `2` naming the variable.",
            "",
            env_options.render_env_markdown_table(include_internal=False),
            "",
            "### Internal hand-off and helper variables",
            "",
            "| Variable | Type | Default | Commands | Effect |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for opt in env_options.ENV_OPTIONS:
        if not opt.internal:
            continue
        cmds = ", ".join(f"`{c}`" for c in opt.commands) if opt.commands else "—"
        lines.append(
            f"| `{opt.name}` | `{opt.value_type}` | `{opt.default}` | {cmds} | {_escape_md_cell(opt.effect)} |"
        )

    # Consolidated exit-status summary table (including ./demo)
    lines.extend(
        [
            "",
            "## Exit-status summary",
            "",
            "| Command | Exit statuses |",
            "| --- | --- |",
        ]
    )
    for cmd_key, rows in cli_option_specs.COMMAND_EXIT_STATUSES.items():
        if cmd_key in ("corpus", "perf"):
            continue
        summary = "; ".join(f"`{code}`: {desc}" for code, desc in rows)
        lines.append(f"| `tardigrade {cmd_key}` | {_escape_md_cell(summary)} |")
    lines.append(
        "| `./demo` | `0`: Both demo profiles matched their expected verdicts; "
        "`1`: Demo smoke check failed; `2`: Usage error, setup error, or renode-test/Docker unavailable. |"
    )

    return "\n".join(lines) + "\n"


def check_or_write(*, write: bool) -> Tuple[bool, List[str]]:
    errors = check_parser_invariants()
    if errors:
        return False, errors

    rendered = render_cli_reference()
    if write:
        CLI_REFERENCE_PATH.write_text(rendered, encoding="utf-8")
        return True, []

    if not CLI_REFERENCE_PATH.is_file():
        return False, [f"Missing generated CLI reference: {CLI_REFERENCE_PATH}"]
    current = CLI_REFERENCE_PATH.read_text(encoding="utf-8")
    if current != rendered:
        return False, [
            f"{CLI_REFERENCE_PATH} is out of date; run: python3 scripts/generate_cli_reference.py --write"
        ]
    return True, []


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify docs/cli-reference.md and CLI option consistency.",
        allow_abbrev=False,
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--write",
        action="store_true",
        help="Write docs/cli-reference.md from the live CLI parsers.",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verify parser invariants, option roles, and docs/cli-reference.md (default).",
    )
    args = parser.parse_args(argv)
    ok, messages = check_or_write(write=bool(args.write))
    if not ok:
        for msg in messages:
            print(f"ERROR: {msg}", file=sys.stderr)
        return 1
    if args.write:
        print(f"Wrote CLI reference to {CLI_REFERENCE_PATH}")
    else:
        print(f"Verified CLI parsers, option roles, and {CLI_REFERENCE_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
