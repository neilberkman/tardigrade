#!/usr/bin/env python3
"""Run every profile listed under '## Examples to study' in docs/writing-profiles.md."""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent.parent
WRITING_PROFILES = ROOT / "docs/writing-profiles.md"
RUNTIME_MANIFEST = ROOT / "scripts/self_test_runtime_manifest.json"
DEFAULT_EXAMPLE_COST_S = 60.0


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


def load_ci_skip_examples(manifest_path: Path = RUNTIME_MANIFEST) -> List[str]:
    """Return 'Examples to study' profiles skipped in CI shard mode (covered elsewhere)."""
    if not manifest_path.is_file():
        return []
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw = payload.get("ci_skip_examples") or []
    if not isinstance(raw, list):
        raise ValueError("ci_skip_examples must be a list of profile paths")
    return [str(item) for item in raw]


def select_shard(
    entries: List[Tuple[str, List[str]]],
    shard: str,
    manifest_path: Path = RUNTIME_MANIFEST,
) -> List[Tuple[str, List[str]]]:
    """Return the table entries assigned to shard K/N.

    Excludes profiles listed in ``ci_skip_examples`` (already covered more
    strictly by another CI job). Uses the manifest's explicit
    ``examples_ci_shards`` partition when it has N shards; otherwise
    distributes entries longest-first by ``example_costs_s``.
    """
    parts = shard.split("/")
    if len(parts) != 2 or not all(part.isdigit() for part in parts):
        raise ValueError("--shard must be K/N, got {!r}".format(shard))
    index, total = int(parts[0]), int(parts[1])
    if not 1 <= index <= total:
        raise ValueError("--shard {} out of range".format(shard))
    payload = (
        json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest_path.is_file()
        else {}
    )
    skipped = set(load_ci_skip_examples(manifest_path))
    active_entries = [entry for entry in entries if entry[0] not in skipped]
    names = [profile for profile, _ in active_entries]
    explicit = payload.get("examples_ci_shards")
    if isinstance(explicit, list) and len(explicit) == total:
        flat = [name for bucket in explicit for name in bucket]
        if sorted(flat) != sorted(names):
            raise ValueError(
                "examples_ci_shards must list every non-skipped 'Examples to study' profile exactly once"
            )
        chosen = set(explicit[index - 1])
    else:
        costs = payload.get("example_costs_s", {})
        buckets: List[List[str]] = [[] for _ in range(total)]
        totals = [0.0] * total
        for name in sorted(
            names,
            key=lambda item: (-float(costs.get(item, DEFAULT_EXAMPLE_COST_S)), item),
        ):
            target = min(
                range(total), key=lambda idx: (totals[idx], len(buckets[idx]), idx)
            )
            buckets[target].append(name)
            totals[target] += float(costs.get(name, DEFAULT_EXAMPLE_COST_S))
        chosen = set(buckets[index - 1])
    return [entry for entry in active_entries if entry[0] in chosen]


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
    parser.add_argument(
        "--shard",
        default=None,
        help="Run only shard K/N of the table (e.g. 2/5), as listed in the runtime manifest.",
    )
    parser.add_argument(
        "--timings-output",
        type=Path,
        default=None,
        help="Write each profile's wall time in seconds as JSON (input for the runtime manifest).",
    )
    args = parser.parse_args(argv)

    entries = parse_examples_to_study()
    if not entries:
        print("ERROR: no profiles found under '## Examples to study'", file=sys.stderr)
        return 1
    if args.shard:
        skipped_in_ci = [
            name for name, _ in entries if name in set(load_ci_skip_examples())
        ]
        if skipped_in_ci:
            print(
                "Skipped in CI shard mode (covered elsewhere): {}".format(
                    ", ".join(skipped_in_ci)
                ),
                flush=True,
            )
        entries = select_shard(entries, args.shard)
        if not entries:
            print(
                "No 'Examples to study' profiles in shard {}.".format(args.shard),
                flush=True,
            )
            if args.timings_output is not None:
                args.timings_output.parent.mkdir(parents=True, exist_ok=True)
                args.timings_output.write_text("{}\n", encoding="utf-8")
            return 0

    failures: List[str] = []
    timings = {}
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
            started = time.monotonic()
            res = subprocess.run(cmd, cwd=str(ROOT))
            timings[profile_rel] = round(time.monotonic() - started, 1)
            print(f"=== {profile_rel} took {timings[profile_rel]}s ===", flush=True)
            if res.returncode != 0:
                failures.append(f"{profile_rel} exited {res.returncode}")

    if args.timings_output is not None:
        args.timings_output.parent.mkdir(parents=True, exist_ok=True)
        args.timings_output.write_text(
            json.dumps(timings, indent=2) + "\n", encoding="utf-8"
        )

    if failures:
        print("FAILURES in Examples to study:", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print(f"All {len(entries)} 'Examples to study' profiles passed.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
