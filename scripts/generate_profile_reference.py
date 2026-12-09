#!/usr/bin/env python3
"""Generate or verify the profile key reference appendix in docs/writing-profiles.md.

Usage:
    python3 scripts/generate_profile_reference.py --write
    python3 scripts/generate_profile_reference.py --check
"""

from __future__ import annotations

import argparse
import difflib
import sys
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).resolve().parent
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from profile_schema import PROFILE_SECTIONS, FieldSpec, SectionSpec, raw_reader_paths

BEGIN_MARKER = "<!-- BEGIN GENERATED PROFILE KEY REFERENCE -->"
END_MARKER = "<!-- END GENERATED PROFILE KEY REFERENCE -->"
DEFAULT_DOC = ROOT / "docs" / "writing-profiles.md"


def _escape_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _format_key_cell(field: FieldSpec) -> str:
    base = f"`{field.name}`"
    if field.aliases:
        alias_list = ", ".join(f"`{alias}`" for alias in field.aliases)
        return f"{base} (alias: {alias_list})" if len(field.aliases) == 1 else f"{base} (aliases: {alias_list})"
    return base


def render_profile_reference() -> str:
    """Render the full Markdown reference appendix from ``profile_schema.PROFILE_SECTIONS``."""
    lines: List[str] = [
        BEGIN_MARKER,
        "## Complete Profile Key Reference",
        "",
        "Generated from `scripts/profile_schema.py` via "
        "`python3 scripts/generate_profile_reference.py --write`. "
        "Do not edit this appendix by hand; update `scripts/profile_schema.py` "
        "and regenerate.",
        "",
        "### Raw metadata readers",
        "",
        "Keys read directly from profile YAML by tooling outside the runtime sweep:",
        "",
        "| Reader | Accepted profile paths |",
        "| --- | --- |",
    ]
    for reader, label in (
        ("export_repro_license", "export_repro (license)"),
        ("export_repro_build", "export_repro (build_command)"),
        ("self_test", "self_test"),
    ):
        entries: List[str] = []
        for parent, keys in raw_reader_paths(reader):
            for key in keys:
                dotted = f"{parent}.{key}" if parent else key
                entries.append(f"`{dotted}`")
        if entries:
            lines.append(f"| `{label}` | {', '.join(entries)} |")
    lines.append("")

    for section in PROFILE_SECTIONS:
        lines.extend(_render_section(section))

    lines.append(END_MARKER)
    return "\n".join(lines) + "\n"


def _render_section(section: SectionSpec) -> List[str]:
    out: List[str] = [f"### {section.title}", ""]
    if section.description:
        out.append(section.description)
        out.append("")
    out.append("| Key | Type | Default | Condition | Description |")
    out.append("| --- | --- | --- | --- | --- |")
    for field in section.fields:
        out.append(
            "| {key} | {type} | {default} | {condition} | {desc} |".format(
                key=_escape_cell(_format_key_cell(field)),
                type=_escape_cell(field.type),
                default=_escape_cell(field.default),
                condition=_escape_cell(field.condition),
                desc=_escape_cell(field.description),
            )
        )
    out.append("")
    return out


def splice_reference(doc_text: str, rendered_block: str) -> str:
    """Insert or replace the generated reference appendix in ``doc_text``."""
    begin_idx = doc_text.find(BEGIN_MARKER)
    end_idx = doc_text.find(END_MARKER)
    if begin_idx != -1 and end_idx != -1 and end_idx >= begin_idx:
        after_end = end_idx + len(END_MARKER)
        if after_end < len(doc_text) and doc_text[after_end] == "\n":
            after_end += 1
        return doc_text[:begin_idx] + rendered_block + doc_text[after_end:]
    stripped = doc_text.rstrip("\n")
    return stripped + "\n\n---\n\n" + rendered_block


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or check the profile key reference appendix."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--write",
        action="store_true",
        help="Write the generated reference into the target doc file.",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verify the target doc file matches the generated reference.",
    )
    parser.add_argument(
        "--doc",
        type=Path,
        default=DEFAULT_DOC,
        help="Path to writing-profiles.md (default: docs/writing-profiles.md).",
    )
    args = parser.parse_args(argv)

    original = args.doc.read_text(encoding="utf-8")
    expected = splice_reference(original, render_profile_reference())
    if args.write:
        args.doc.write_text(expected, encoding="utf-8")
        print(f"Updated {args.doc}")
        return 0
    if original != expected:
        diff = "".join(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                expected.splitlines(keepends=True),
                fromfile=str(args.doc),
                tofile=str(args.doc) + " (generated)",
                n=2,
            )
        )
        sys.stderr.write(
            "Generated profile key reference is out of date. "
            "Run: python3 scripts/generate_profile_reference.py --write\n"
        )
        sys.stderr.write(diff[:4000])
        return 1
    print(f"OK {args.doc} profile key reference is up to date.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
