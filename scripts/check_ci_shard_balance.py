#!/usr/bin/env python3
"""Fail when the CI shard runtime manifests drift from the suites they balance.

check (default): every pytest module and every self-test / 'Examples to study'
profile has a measured cost, and no estimated shard exceeds the mean by more
than --max-ratio.
refresh-pytest: rewrite the pytest manifest's per-file costs from the JUnit XML
of a full run (pytest --junitxml), e.g. the four CI shard artifacts.
refresh-self-test: update self-test profile costs from self-test summaries
(results/self_test_shard_*.json, field elapsed_s) and 'Examples to study' costs
from check_examples_to_study.py --timings-output files.
plan-self-test: rewrite ci_shards and examples_ci_shards so that each shard's
estimate (profile costs / jobs + example costs + extra shard costs) is as even
as longest-first allows.
"""

from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Sequence

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_examples_to_study  # noqa: E402
import pytest_shards  # noqa: E402
import self_test  # noqa: E402

SELF_TEST_MANIFEST = ROOT / "scripts/self_test_runtime_manifest.json"


def _ratio(costs: Sequence[float]) -> float:
    mean = sum(costs) / len(costs) if costs else 0.0
    return max(costs) / mean if mean > 0 else 1.0


def check_pytest(
    shards: int,
    max_ratio: float,
    *,
    repo_root: Path = ROOT,
    manifest_path: str | None = None,
) -> List[str]:
    errors: List[str] = []
    default_cost, costs = pytest_shards.load_runtime_manifest(repo_root, manifest_path)
    files = pytest_shards.discover_test_files(repo_root)
    missing = [path for path in files if path not in costs]
    stale = sorted(set(costs) - set(files))
    if missing:
        errors.append(
            "pytest manifest has no cost for {} module(s): {}".format(
                len(missing),
                ", ".join(missing[:10]) + (" ..." if len(missing) > 10 else ""),
            )
        )
    if stale:
        errors.append(
            "pytest manifest lists {} module(s) that no longer exist: {}".format(
                len(stale), ", ".join(stale[:10])
            )
        )
    pinned = pytest_shards.discover_pinned_shard_files(files, repo_root)
    parts = pytest_shards.partition_test_files(
        files,
        shards,
        file_costs=costs,
        default_cost_s=default_cost,
        pinned_files=pinned,
    )
    est = pytest_shards.shard_costs_s(parts, file_costs=costs, default_cost_s=default_cost)
    print("pytest {} shards, estimated s: {}".format(shards, est))
    if _ratio(est) > max_ratio:
        errors.append(
            "pytest estimated shard imbalance {:.2f} > {:.2f}".format(
                _ratio(est), max_ratio
            )
        )
    return errors


def check_self_test(
    shards: int,
    jobs: int,
    max_ratio: float,
    *,
    repo_root: Path = ROOT,
    manifest_path: Path | None = None,
) -> List[str]:
    errors: List[str] = []
    manifest_file = manifest_path or (repo_root / "scripts/self_test_runtime_manifest.json")
    payload = json.loads(manifest_file.read_text(encoding="utf-8"))
    default_cost, costs = self_test.load_runtime_manifest(repo_root, str(manifest_file))
    profiles = self_test.discover_profiles(repo_root)
    uncosted = [p.name for p in profiles if p.name not in costs]
    if uncosted:
        errors.append(
            "self-test manifest has no cost for: {}".format(", ".join(uncosted))
        )
    names = self_test.load_ci_shard_profile_names(repo_root, str(manifest_file))
    if names is None or len(names) != shards:
        errors.append("self-test manifest ci_shards must list {} shards".format(shards))
        return errors
    parts = self_test.partition_profiles_by_name(profiles, names)
    entries = check_examples_to_study.parse_examples_to_study(
        repo_root / "docs/writing-profiles.md"
    )
    example_costs: Dict[str, float] = payload.get("example_costs_s", {})
    uncosted_examples = [name for name, _ in entries if name not in example_costs]
    if uncosted_examples:
        errors.append(
            "example_costs_s has no cost for: {}".format(", ".join(uncosted_examples))
        )
    extra_raw = payload.get("extra_ci_shard_costs_s") or [0.0] * shards
    if not isinstance(extra_raw, list) or len(extra_raw) != shards:
        errors.append(
            "extra_ci_shard_costs_s must have {} entries".format(shards)
        )
        return errors
    est = []
    for index, part in enumerate(parts, start=1):
        selected = check_examples_to_study.select_shard(
            entries, "{}/{}".format(index, shards), manifest_path=manifest_file
        )
        est.append(
            round(
                sum(costs.get(p.name, default_cost) for p in part) / jobs
                + sum(
                    float(
                        example_costs.get(
                            name, check_examples_to_study.DEFAULT_EXAMPLE_COST_S
                        )
                    )
                    for name, _ in selected
                )
                + float(extra_raw[index - 1]),
                1,
            )
        )
    print(
        "self-test {} shards (jobs={}) incl. Examples to study, estimated s: {}".format(
            shards, jobs, est
        )
    )
    if _ratio(est) > max_ratio:
        errors.append(
            "self-test estimated shard imbalance {:.2f} > {:.2f}".format(
                _ratio(est), max_ratio
            )
        )
    return errors


def refresh_pytest(
    junit_paths: Sequence[Path],
    manifest: Path,
    *,
    repo_root: Path = ROOT,
) -> int:
    per_file: Dict[str, float] = {}
    for junit in junit_paths:
        for case in ET.parse(junit).getroot().iter("testcase"):
            module = case.get("classname", "").split(".")
            for end in range(len(module), 0, -1):
                rel = "/".join(module[:end]) + ".py"
                if (repo_root / rel).is_file():
                    per_file[rel] = per_file.get(rel, 0.0) + float(
                        case.get("time") or 0.0
                    )
                    break
    files = pytest_shards.discover_test_files(repo_root)
    payload = (
        json.loads(manifest.read_text(encoding="utf-8"))
        if manifest.is_file()
        else {"version": 1}
    )
    floor = float(payload.get("default_cost_s", pytest_shards.DEFAULT_FILE_COST_S))
    payload["files"] = {
        path: round(max(per_file.get(path, 0.0), floor), 2) for path in files
    }
    manifest.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print("wrote {} module costs to {}".format(len(payload["files"]), manifest))
    return 0


def refresh_self_test(
    paths: Sequence[Path],
    *,
    manifest_path: Path = SELF_TEST_MANIFEST,
) -> int:
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    profiles = payload.setdefault("profiles", {})
    examples = payload.setdefault("example_costs_s", {})
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("results"), list):
            for row in data["results"]:
                if (
                    isinstance(row.get("elapsed_s"), (int, float))
                    and row["elapsed_s"] > 0
                ):
                    profiles[str(row["profile"]) + ".yaml"] = round(
                        float(row["elapsed_s"]), 1
                    )
        elif isinstance(data, dict):
            for name, seconds in data.items():
                examples[name] = round(float(seconds), 1)
    manifest_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print("updated costs in {}".format(manifest_path))
    return 0


def plan_self_test(
    shards: int,
    jobs: int,
    *,
    repo_root: Path = ROOT,
    manifest_path: Path = SELF_TEST_MANIFEST,
) -> int:
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    default_cost, costs = self_test.load_runtime_manifest(repo_root, str(manifest_path))
    example_costs = payload.get("example_costs_s", {})
    skipped_examples = set(
        check_examples_to_study.load_ci_skip_examples(manifest_path)
    )
    items = [
        (costs.get(p.name, default_cost) / jobs, "profile", p.name)
        for p in self_test.discover_profiles(repo_root)
    ]
    items += [
        (
            float(
                example_costs.get(name, check_examples_to_study.DEFAULT_EXAMPLE_COST_S)
            ),
            "example",
            name,
        )
        for name, _ in check_examples_to_study.parse_examples_to_study(
            repo_root / "docs/writing-profiles.md"
        )
        if name not in skipped_examples
    ]
    extra_raw = payload.get("extra_ci_shard_costs_s") or [0.0] * shards
    totals = [float(extra_raw[idx]) for idx in range(shards)]
    buckets: List[List[tuple]] = [[] for _ in range(shards)]
    for cost, kind, name in sorted(items, key=lambda item: (-item[0], item[2])):
        target = min(range(shards), key=lambda idx: (totals[idx], len(buckets[idx]), idx))
        buckets[target].append((kind, name))
        totals[target] += cost
    payload["ci_shards"] = [
        sorted(name for kind, name in bucket if kind == "profile")
        for bucket in buckets
    ]
    payload["examples_ci_shards"] = [
        [name for kind, name in bucket if kind == "example"]
        for bucket in buckets
    ]
    manifest_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(
        "planned {} shards, estimated s: {}".format(
            shards, [round(total, 1) for total in totals]
        )
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "command",
        nargs="?",
        default="check",
        choices=("check", "refresh-pytest", "refresh-self-test", "plan-self-test"),
    )
    parser.add_argument(
        "inputs",
        nargs="*",
        type=Path,
        help="JUnit XML (refresh-pytest) or summary/timing JSON (refresh-self-test)",
    )
    parser.add_argument("--pytest-shards", type=int, default=4)
    parser.add_argument("--self-test-shards", type=int, default=5)
    parser.add_argument("--self-test-jobs", type=int, default=2)
    parser.add_argument("--max-ratio", type=float, default=1.15)
    args = parser.parse_args(argv)
    if args.command in ("refresh-pytest", "refresh-self-test") and not args.inputs:
        parser.error("{} needs input files".format(args.command))
    if args.command == "refresh-pytest":
        return refresh_pytest(
            args.inputs, ROOT / pytest_shards.DEFAULT_PYTEST_RUNTIME_MANIFEST
        )
    if args.command == "refresh-self-test":
        return refresh_self_test(args.inputs)
    if args.command == "plan-self-test":
        return plan_self_test(args.self_test_shards, args.self_test_jobs)
    errors = check_pytest(args.pytest_shards, args.max_ratio)
    errors += check_self_test(
        args.self_test_shards, args.self_test_jobs, args.max_ratio
    )
    for error in errors:
        print("ERROR: " + error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
