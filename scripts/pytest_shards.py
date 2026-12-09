#!/usr/bin/env python3
"""Deterministic duration-balanced sharding for Tardigrade's pytest suite."""

from __future__ import annotations

import argparse
import ast
import json
import math
import os
from pathlib import Path
import subprocess
import sys
from typing import Dict, List, Mapping, Optional, Sequence, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PYTEST_RUNTIME_MANIFEST = "scripts/pytest_runtime_manifest.json"
DEFAULT_FILE_COST_S = 0.5
IGNORED_DIR_NAMES = frozenset({".git", "results", "third_party", "__pycache__"})


def discover_test_files(repo_root: Path = REPO_ROOT) -> List[str]:
    """Discover pytest modules under ``tests/`` matching ``pytest.ini``."""
    tests_dir = (repo_root / "tests").resolve()
    if not tests_dir.is_dir():
        raise FileNotFoundError("tests directory not found: {}".format(tests_dir))
    discovered: List[str] = []
    for root, dirs, filenames in os.walk(tests_dir):
        dirs[:] = sorted(
            name
            for name in dirs
            if name not in IGNORED_DIR_NAMES and not name.startswith(".")
        )
        root_path = Path(root)
        for filename in sorted(filenames):
            if filename.startswith("test_") and filename.endswith(".py"):
                rel_path = (root_path / filename).relative_to(repo_root.resolve())
                discovered.append(rel_path.as_posix())
    discovered.sort()
    return discovered


def load_runtime_manifest(
    repo_root: Path = REPO_ROOT,
    manifest_path: Optional[str] = None,
) -> Tuple[float, Dict[str, float]]:
    """Load per-file pytest duration estimates used for deterministic sharding."""
    path = Path(manifest_path or DEFAULT_PYTEST_RUNTIME_MANIFEST)
    if not path.is_absolute():
        path = (repo_root / path).resolve()
    if not path.is_file():
        raise FileNotFoundError("pytest runtime manifest not found: {}".format(path))

    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("pytest runtime manifest must be a JSON object")

    raw_default = payload.get("default_cost_s", DEFAULT_FILE_COST_S)
    if isinstance(raw_default, bool) or not isinstance(raw_default, (int, float)):
        raise ValueError("pytest runtime manifest default_cost_s must be numeric")
    default_cost_s = float(raw_default)
    if not math.isfinite(default_cost_s) or default_cost_s <= 0:
        raise ValueError("pytest runtime manifest default_cost_s must be > 0")

    raw_files = payload.get("files", {})
    if not isinstance(raw_files, dict):
        raise ValueError("pytest runtime manifest files must be an object")

    file_costs: Dict[str, float] = {}
    for rel_path, raw_cost in raw_files.items():
        if not isinstance(rel_path, str) or not rel_path.strip():
            raise ValueError("pytest runtime manifest file keys must be non-empty strings")
        if isinstance(raw_cost, bool) or not isinstance(raw_cost, (int, float)):
            raise ValueError(
                "pytest runtime manifest cost for {} must be numeric".format(rel_path)
            )
        cost_s = float(raw_cost)
        if not math.isfinite(cost_s) or cost_s <= 0:
            raise ValueError(
                "pytest runtime manifest cost for {} must be > 0".format(rel_path)
            )
        file_costs[rel_path.strip()] = cost_s
    return default_cost_s, file_costs


def parse_shard_spec(spec: str) -> Tuple[int, int]:
    """Parse a ``K/N`` 1-based shard selector."""
    parts = str(spec).strip().split("/")
    if len(parts) != 2:
        raise ValueError("shard spec must have the form K/N, got {!r}".format(spec))
    try:
        shard_index = int(parts[0])
        shard_count = int(parts[1])
    except ValueError as exc:
        raise ValueError(
            "shard spec must use integer K/N values, got {!r}".format(spec)
        ) from exc
    if shard_count < 1 or not (1 <= shard_index <= shard_count):
        raise ValueError(
            "shard spec {!r} out of range (expected 1 <= K <= N)".format(spec)
        )
    return shard_index, shard_count


def _module_has_marker(path: Path, marker_name: str) -> bool:
    """Return True when a test module declares a pytest marker ``marker_name``."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError):
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == marker_name:
            owner = node.value
            if isinstance(owner, ast.Attribute) and owner.attr == "mark":
                return True
    return False


def discover_pinned_shard_files(
    files: Sequence[str],
    repo_root: Path = REPO_ROOT,
) -> Dict[str, int]:
    """Return 0-based shard assignments for modules pinned by pytest markers.

    Modules marked with ``requires_toolchain`` are pinned to shard 0 (1-based
    shard 1) so only that CI shard needs the Arm GNU cross-toolchain installed.
    """
    pinned: Dict[str, int] = {}
    root = repo_root.resolve()
    for rel_path in files:
        if _module_has_marker(root / rel_path, "requires_toolchain"):
            pinned[rel_path] = 0
    return pinned


def partition_test_files(
    files: Sequence[str],
    shard_count: int,
    *,
    file_costs: Mapping[str, float],
    default_cost_s: float = DEFAULT_FILE_COST_S,
    pinned_files: Optional[Mapping[str, int]] = None,
) -> List[List[str]]:
    """Deterministically partition test files across ``shard_count`` shards via LPT.

    Optional ``pinned_files`` maps test paths to 0-based shard indices that are
    pre-assigned before LPT balances the remaining files across all shards.
    """
    if shard_count < 1:
        raise ValueError("shard_count must be >= 1")
    if not math.isfinite(default_cost_s) or default_cost_s <= 0:
        raise ValueError("default_cost_s must be > 0")

    unique_files = list(files)
    if len(unique_files) != len(set(unique_files)):
        raise ValueError("duplicate test file path in shard input")

    def file_cost(path: str) -> float:
        return float(file_costs.get(path, default_cost_s))

    ordered = sorted(unique_files, key=lambda path: (-file_cost(path), path))
    shards: List[List[str]] = [[] for _ in range(shard_count)]
    totals: List[float] = [0.0 for _ in range(shard_count)]
    pinned_map = dict(pinned_files or {})

    remaining: List[str] = []
    for path in ordered:
        if path in pinned_map:
            raw_target = int(pinned_map[path])
            if not (0 <= raw_target < shard_count):
                raise ValueError(
                    "pinned shard index {} for {} out of range for {} shard(s)".format(
                        raw_target, path, shard_count
                    )
                )
            shards[raw_target].append(path)
            totals[raw_target] += file_cost(path)
        else:
            remaining.append(path)

    for path in remaining:
        target = min(
            range(shard_count),
            key=lambda idx: (totals[idx], len(shards[idx]), idx),
        )
        shards[target].append(path)
        totals[target] += file_cost(path)

    for shard in shards:
        shard.sort()

    flattened = [path for shard in shards for path in shard]
    if len(flattened) != len(unique_files) or set(flattened) != set(unique_files):
        raise RuntimeError("pytest shard partition lost or duplicated test files")
    return shards


def shard_costs_s(
    shards: Sequence[Sequence[str]],
    *,
    file_costs: Mapping[str, float],
    default_cost_s: float = DEFAULT_FILE_COST_S,
) -> List[float]:
    """Compute estimated total cost in seconds for each shard."""
    return [
        round(sum(float(file_costs.get(path, default_cost_s)) for path in shard), 3)
        for shard in shards
    ]


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run or inspect a duration-balanced shard of the pytest suite.",
    )
    parser.add_argument(
        "--shard",
        required=True,
        help="1-based shard selector in K/N form (e.g. 1/4).",
    )
    parser.add_argument(
        "--manifest",
        default=DEFAULT_PYTEST_RUNTIME_MANIFEST,
        help="Path to the pytest runtime manifest JSON file.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="Print assigned test files for the selected shard and exit.",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print file counts and estimated costs for all shards and exit.",
    )
    parser.add_argument(
        "pytest_args",
        nargs=argparse.REMAINDER,
        help="Additional arguments forwarded to pytest (prefix with --).",
    )
    args = parser.parse_args(argv)

    shard_index, shard_count = parse_shard_spec(args.shard)
    default_cost_s, file_costs = load_runtime_manifest(REPO_ROOT, args.manifest)
    discovered = discover_test_files(REPO_ROOT)
    pinned = discover_pinned_shard_files(discovered, REPO_ROOT)
    shards = partition_test_files(
        discovered,
        shard_count,
        file_costs=file_costs,
        default_cost_s=default_cost_s,
        pinned_files=pinned,
    )
    costs = shard_costs_s(shards, file_costs=file_costs, default_cost_s=default_cost_s)

    if args.summary:
        for idx, (shard, cost) in enumerate(zip(shards, costs), start=1):
            print(
                "shard {}/{}: {} files, est {:.2f}s".format(
                    idx, shard_count, len(shard), cost
                )
            )
        return 0

    selected = shards[shard_index - 1]
    if not selected:
        raise RuntimeError(
            "pytest shard {}/{} has no assigned test files".format(
                shard_index, shard_count
            )
        )

    if args.list:
        for path in selected:
            print(path)
        return 0

    extra_args = list(args.pytest_args)
    if extra_args and extra_args[0] == "--":
        extra_args = extra_args[1:]

    print(
        "Running pytest shard {}/{}: {} files (est {:.2f}s across {} total files)".format(
            shard_index,
            shard_count,
            len(selected),
            costs[shard_index - 1],
            len(discovered),
        ),
        flush=True,
    )
    cmd = [sys.executable, "-m", "pytest", *extra_args, *selected]
    return subprocess.run(cmd, cwd=str(REPO_ROOT)).returncode


if __name__ == "__main__":
    raise SystemExit(main())
