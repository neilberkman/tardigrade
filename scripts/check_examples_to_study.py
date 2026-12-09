#!/usr/bin/env python3
"""Run every profile listed under '## Examples to study' in docs/writing-profiles.md."""

from __future__ import annotations

import argparse
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent.parent
WRITING_PROFILES = ROOT / "docs/writing-profiles.md"


def parse_examples_to_study(doc_path: Path = WRITING_PROFILES) -> List[Tuple[str, List[str]]]:
    """Return [(profile_rel_path, smoke_flags), ...] from '## Examples to study'."""
    lines = doc_path.read_text(encoding="utf-8").splitlines()
    in_section = False
    entries: List[Tuple[str, List[str]]] = []
    for line in lines:
        if line.strip() == "## Examples to study":
            in_section = True
            continue
        if in_section and line.startswith("## "):
            break
        if not in_section or not line.strip().startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if not cells or cells[0].startswith("-") or cells[0].lower() == "profile":
            continue
        m_prof = re.search(r"`([^`]+\.yaml)`", cells[0])
        if not m_prof:
            continue
        flags = ["--quick"]
        if len(cells) >= 2:
            m_flags = re.search(r"`([^`]+)`", cells[1])
            if m_flags:
                flags = shlex.split(m_flags.group(1))
        entries.append((m_prof.group(1), flags))
    return entries


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run every profile under '## Examples to study' and assert its expect block holds."
    )
    parser.add_argument("--renode-test", required=True, help="Path to renode-test.")
    parser.add_argument(
        "--workers",
        type=int,
        default=2,
        help="Worker count passed to audit_bootloader.py (default: 2).",
    )
    args = parser.parse_args(argv)

    entries = parse_examples_to_study()
    if not entries:
        print("ERROR: no profiles found under '## Examples to study'", file=sys.stderr)
        return 1

    failures: List[str] = []
    with tempfile.TemporaryDirectory(prefix="examples_to_study_") as td:
        out_dir = Path(td)
        for profile_rel, flags in entries:
            out_json = out_dir / (Path(profile_rel).stem + ".json")
            cmd = [
                sys.executable,
                str(ROOT / "scripts/audit_bootloader.py"),
                "--profile",
                str(ROOT / profile_rel),
                "--renode-test",
                args.renode_test,
                "--output",
                str(out_json),
                "--workers",
                str(args.workers),
                *flags,
            ]
            print(f"=== Running {profile_rel} ({' '.join(flags)}) ===", flush=True)
            res = subprocess.run(cmd, cwd=str(ROOT))
            if res.returncode != 0:
                failures.append(f"{profile_rel} exited {res.returncode}")

    if failures:
        print("FAILURES in Examples to study:", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print(f"All {len(entries)} 'Examples to study' profiles passed.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
