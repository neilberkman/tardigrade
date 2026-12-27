#!/usr/bin/env python3
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""Sweep the plain-name MappedMRAMTracker fixture and check its live cross-checks.

The fixture registers a MappedMRAMTracker as ``tracker``. Each profile is swept
in batches of 32 points, so cross-checked cuts 0, 32 and 64 open a Renode batch
and cuts 16 and 48 follow an earlier live cut in the same batch.

Build the fixture first: ``make -C tests/fixtures/mram_tracker_plain_name``.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from verdicts import is_pass_verdict  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "mram_tracker_plain_name"
SLOT_BYTES = 0x100
PROGRAM_UNIT = 4
BATCH_POINTS = 32
MODES = (
    "half",
    "half_retain",
    "untouched",
    "erased",
    "programmed",
    "uncorrectable",
    "corrupted",
)


def run_audit(profile: Path, output: Path, renode_test: str) -> Dict[str, Any]:
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        output.unlink()
    command = [
        sys.executable,
        str(ROOT / "scripts" / "audit_bootloader.py"),
        "--profile", str(profile.relative_to(ROOT)),
        "--output", str(output),
        "--renode-test", renode_test,
        "--workers", "1",
        "--max-batch-points", str(BATCH_POINTS),
        "--strict-profile",
        "--no-assert-verdict",
    ]
    completed = subprocess.run(command, cwd=str(ROOT), check=False)
    if not output.exists():
        raise SystemExit(
            "audit of {} wrote no report (exit code {})".format(
                profile.name, completed.returncode
            )
        )
    return json.loads(output.read_text(encoding="utf-8"))


def fault_points(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        point
        for point in report.get("runtime_sweep_results", [])
        if not point.get("is_control") and point.get("fault_type") == "w"
    ]


def expected_half_word(update_image: bytes, cut: int) -> int:
    """Word left by ``half`` with erase fill 0x00: new lower half, zero upper half."""
    if cut == 0:
        intended = 0  # the update request is cleared before the copy
    else:
        offset = (cut - 1) * PROGRAM_UNIT
        intended = int.from_bytes(update_image[offset:offset + PROGRAM_UNIT], "little")
    return intended & 0x0000FFFF


def check_report(
    name: str,
    report: Dict[str, Any],
    *,
    cross_check_every: int,
    update_image: bytes,
) -> List[str]:
    errors: List[str] = []
    points = fault_points(report)
    expected_points = 1 + SLOT_BYTES // PROGRAM_UNIT
    cuts = sorted(int(point["fault_at"]) for point in points)
    if cuts != list(range(expected_points)):
        errors.append(
            "{}: expected program cuts 0..{}, got {} points".format(
                name, expected_points - 1, len(cuts)
            )
        )
    expected_checked = [
        cut for cut in range(expected_points) if cut % cross_check_every == 0
    ]
    counts = (
        report.get("summary", {})
        .get("runtime_sweep", {})
        .get("point_counts", {})
        .get("trace_replay_cross_checks", {})
    )
    wanted = {"run": len(expected_checked), "passed": len(expected_checked), "failed": 0}
    if {key: counts.get(key) for key in wanted} != wanted:
        errors.append(
            "{}: trace replay cross-checks {} != {}".format(name, counts, wanted)
        )
    checked = []
    for point in points:
        cut = int(point["fault_at"])
        if point.get("infrastructure_error") or point.get("boot_outcome") == "infra_error":
            errors.append(
                "{}: cut {} is an infrastructure error: {}".format(
                    name, cut, point.get("error")
                )
            )
            continue
        if not point.get("fault_injected"):
            errors.append("{}: cut {} was not injected".format(name, cut))
        status = point.get("trace_replay_cross_check")
        if status is not None:
            checked.append(cut)
            if not status.get("matched"):
                errors.append(
                    "{}: cut {} cross-check: {}".format(name, cut, status.get("error"))
                )
    if sorted(checked) != expected_checked:
        errors.append(
            "{}: cross-checked cuts {} != {}".format(name, sorted(checked), expected_checked)
        )
    opened_batch = [cut for cut in expected_checked if cut % BATCH_POINTS == 0]
    followed_live_cut = [
        cut for cut in expected_checked
        if cut % BATCH_POINTS != 0
        and any(other // BATCH_POINTS == cut // BATCH_POINTS and other < cut
                for other in expected_checked)
    ]
    if len(opened_batch) < 2 or not followed_live_cut:
        errors.append(
            "{}: the plan no longer covers a batch-opening and a later "
            "cross-check".format(name)
        )
    if not is_pass_verdict(report.get("verdict")):
        errors.append("{}: verdict is {!r}".format(name, report.get("verdict")))
    if name == "profile":
        wrong_words = []
        for point in points:
            cut = int(point["fault_at"])
            word = (point.get("signals") or {}).get("fault_snapshot_word")
            expected = "0x{:08X}".format(expected_half_word(update_image, cut))
            if word != expected:
                wrong_words.append(
                    "cut {} holds {}, documented half result is {}".format(
                        cut, word, expected
                    )
                )
        if wrong_words:
            errors.append(
                "{}: {} interrupted words differ from the documented result; "
                "first: {}".format(name, len(wrong_words), "; ".join(wrong_words[:3]))
            )
    else:
        drawn = {str(point.get("mram_torn_word")) for point in points}
        missing = [mode for mode in MODES if mode not in drawn]
        if missing:
            errors.append("{}: modes never drawn: {}".format(name, ", ".join(missing)))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--renode-test", required=True)
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()

    update_path = FIXTURE / "update.bin"
    if not update_path.is_file():
        raise SystemExit(
            "missing {}; run make -C {}".format(update_path, FIXTURE.relative_to(ROOT))
        )
    update_image = update_path.read_bytes()
    output_dir = Path(args.output_dir)
    errors: List[str] = []
    for name, cross_check_every in (("profile", 16), ("profile_modes", 1)):
        report = run_audit(
            FIXTURE / "{}.yaml".format(name),
            output_dir / "{}.json".format(name),
            args.renode_test,
        )
        errors.extend(
            check_report(
                name,
                report,
                cross_check_every=cross_check_every,
                update_image=update_image,
            )
        )
    for error in errors:
        print("FAIL: {}".format(error), file=sys.stderr)
    if errors:
        return 1
    print("mram_tracker_plain_name: all trace replay cross-checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
