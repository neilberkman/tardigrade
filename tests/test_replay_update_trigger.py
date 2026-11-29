# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""A replay boots the update trigger that the sweep's discovery selected."""

from __future__ import annotations

import copy
import dataclasses
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import debug_point  # noqa: E402
from debug_point import (  # noqa: E402
    DebugError,
    build_debug_robot_vars,
    resolve_debug_target,
)
from export_repro import resolve_export_target  # noqa: E402
from report_formats import saved_run  # noqa: E402
from report_sarif import sarif_report  # noqa: E402
from sweep import _cleanup_generated_robot_vars  # noqa: E402

STM32F4_PROFILES = (
    "mcuboot_head_move_stm32f4_upgrade",
    "mcuboot_head_move_stm32f4_fast_upgrade",
)
STRATEGY = "trailer_magic_swap_metadata_align8"
TRIGGER = {
    "type": "mcuboot_trailer_magic",
    "slot": "staging",
    "max_align": 8,
    "swap_type": 2,
    "image_num": 0,
    "swap_size": 37200,
}
LOAD_ADDRESSES = {"exec": "0x08020000", "staging": "0x08080000"}
STAGING_END = 0x08080000 + 0x60000
MCUBOOT_MAGIC = bytes.fromhex("77c295f360d2ef7f3552500f2cb67980")


def _discovery_summary() -> dict:
    """The parts of an audit report's ``trigger_discovery`` block a replay reads."""
    return {
        "selected_strategy": STRATEGY,
        "failure_reason": None,
        "geometry_override": None,
        "attempts": [
            {
                "name": STRATEGY,
                "selected": True,
                "update_trigger": dict(TRIGGER),
                "image_load_addresses": dict(LOAD_ADDRESSES),
            }
        ],
    }


def _report(tmp_path: Path, profile_name: str, discovery: dict | None) -> Path:
    report = {
        "profile": profile_name,
        "profile_path": f"profiles/{profile_name}.yaml",
        "engine": "renode",
        "verdict": "PASS",
        "summary": {},
        "runtime_sweep_results": [
            {
                "fault_at": 5,
                "fault_requested": 5,
                "fault_type": "w",
                "fault_injected": True,
                "fault_address": "0x0807FFD0",
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_class": "recoverable",
                "actual_writes": 5,
                "signals": {},
            }
        ],
    }
    if discovery is not None:
        report["trigger_discovery"] = discovery
    path = tmp_path / f"{profile_name}.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def _pre_boot_bytes(target, tmp_path: Path) -> dict[int, int]:
    """Bytes that the replay's Robot variables seed before the first boot."""
    robot_vars, base_vars = build_debug_robot_vars(
        target,
        stop_at="recovery-reset",
        port=3333,
        ready_file=tmp_path / "ready.json",
        timeout_s=30,
        repo_root=ROOT,
    )
    try:
        seeded: dict[int, int] = {}
        for item in robot_vars:
            if item.startswith("PRE_BOOT_STATE_BIN:"):
                raw = Path(item.split(":", 1)[1]).read_bytes()
                for offset in range(0, len(raw) - len(raw) % 8, 8):
                    address = int.from_bytes(raw[offset:offset + 4], "little")
                    word = raw[offset + 4:offset + 8]
                    for index, value in enumerate(word):
                        seeded[address + index] = value
        return seeded
    finally:
        _cleanup_generated_robot_vars(base_vars)


@pytest.mark.parametrize("profile_name", STM32F4_PROFILES)
@pytest.mark.parametrize("resolver", ["debug", "export"])
def test_replay_seeds_the_trigger_the_sweep_selected(tmp_path, profile_name, resolver):
    report = _report(tmp_path, profile_name, _discovery_summary())
    resolve = resolve_debug_target if resolver == "debug" else resolve_export_target
    target = resolve(report=report, point="w[5]", repo_root=ROOT)

    assert target.fault_at == 5 and target.fault_type_code == "w"
    trigger = target.profile.update_trigger
    assert trigger is not None
    assert {"type": trigger.type, "slot": trigger.slot, **trigger.fields} == TRIGGER
    seeded = _pre_boot_bytes(target, tmp_path)
    magic = bytes(seeded.get(STAGING_END - 16 + index, 0xFF) for index in range(16))
    assert magic == MCUBOOT_MAGIC


def test_sarif_report_carries_the_selected_trigger(tmp_path):
    profile_name = STM32F4_PROFILES[0]
    report = _report(tmp_path, profile_name, _discovery_summary())
    data = json.loads(report.read_text(encoding="utf-8"))
    data["runtime_sweep_results"][0].update(boot_outcome="no_boot", fault_class="unrecoverable")
    data["verdict"] = "FAIL"
    run = saved_run(data, report, ROOT, explain=False)
    sarif = sarif_report([run], ROOT)
    assert sarif["runs"][0]["properties"]["update_trigger"] == {
        "selected_strategy": STRATEGY,
        "update_trigger": TRIGGER,
        "image_load_addresses": LOAD_ADDRESSES,
        "changed_slots": None,
    }
    sarif_path = tmp_path / "report.sarif"
    sarif_path.write_text(json.dumps(sarif), encoding="utf-8")

    target = resolve_debug_target(report=sarif_path, point="w[5]", repo_root=ROOT)
    assert target.profile.update_trigger is not None
    assert target.profile.pre_boot_state

    # A SARIF report written before the property existed cannot say.
    del sarif["runs"][0]["properties"]["update_trigger"]
    sarif_path.write_text(json.dumps(sarif), encoding="utf-8")
    with pytest.raises(DebugError, match="does not record which trigger"):
        resolve_debug_target(report=sarif_path, point="w[5]", repo_root=ROOT)


def test_replay_refuses_an_unknown_or_different_trigger(tmp_path):
    profile_name = STM32F4_PROFILES[0]
    profile_path = ROOT / "profiles" / f"{profile_name}.yaml"
    block = '{"FAULT_POINTS_CSV": "5", "FAULT_TYPE_CSV": "w"}'

    with pytest.raises(DebugError, match="does not record which trigger"):
        resolve_debug_target(reproduction=block, profile=profile_path, repo_root=ROOT)

    # The same block is accepted next to the audit report that swept it.
    report = _report(tmp_path, profile_name, _discovery_summary())
    target = resolve_debug_target(
        reproduction=block, report=report, profile=profile_path, repo_root=ROOT
    )
    assert target.profile.pre_boot_state

    renamed = _discovery_summary()
    renamed["selected_strategy"] = renamed["attempts"][0]["name"] = "trailer_magic_align64"
    with pytest.raises(DebugError, match="is not one of"):
        resolve_debug_target(
            report=_report(tmp_path, profile_name, renamed), point="w[5]", repo_root=ROOT
        )

    other_image = _discovery_summary()
    other_image["attempts"][0]["update_trigger"]["swap_size"] = 4096
    with pytest.raises(DebugError, match="recorded update_trigger"):
        resolve_debug_target(
            report=_report(tmp_path, profile_name, other_image), point="w[5]", repo_root=ROOT
        )

    moved = copy.deepcopy(_discovery_summary())
    moved["geometry_override"] = {
        "status": "applied",
        "changed_slots": [{"slot": "staging", "new_base": "0x080A0000"}],
    }
    with pytest.raises(DebugError, match="recorded slot rewrite"):
        resolve_debug_target(
            report=_report(tmp_path, profile_name, moved), point="w[5]", repo_root=ROOT
        )

    # An audit report with no discovery block swept the profile as written.
    plain = resolve_debug_target(
        report=_report(tmp_path, profile_name, None), point="w[5]", repo_root=ROOT
    )
    assert plain.profile.update_trigger is None and not plain.profile.pre_boot_state


def test_checkpoint_reads_the_trigger_from_the_report_beside_it(tmp_path):
    profile_name = STM32F4_PROFILES[0]
    replayed = resolve_debug_target(
        report=_report(tmp_path, profile_name, None), point="w[5]", repo_root=ROOT
    )
    assert replayed.cuts and replayed.profile.update_trigger is None
    restored = dataclasses.replace(replayed, cuts=())
    checkpoint = {"version": 1, "inputs": {}, "results": [], "snapshots": {}, "chunks": []}
    checkpoint_path = tmp_path / "nightly.checkpoint.json"

    def apply(target):
        return debug_point._apply_sweep_update_trigger(
            target, checkpoint, ROOT, report_path=checkpoint_path
        )

    # No report beside the checkpoint: a stored snapshot is restored as before,
    # and cuts that would have to be replayed from the first boot are refused.
    assert apply(restored) is restored
    with pytest.raises(DebugError, match="does not record which trigger"):
        apply(replayed)

    _report(tmp_path, profile_name, _discovery_summary()).rename(tmp_path / "nightly.json")
    for target in (restored, replayed):
        assert apply(target).profile.pre_boot_state

    # A report for another profile says nothing about this one.
    other = json.loads((tmp_path / "nightly.json").read_text(encoding="utf-8"))
    other["profile"] = "some_other_profile"
    (tmp_path / "nightly.json").write_text(json.dumps(other), encoding="utf-8")
    assert apply(restored) is restored
    with pytest.raises(DebugError, match="does not record which trigger"):
        apply(replayed)


def test_export_replays_stm32f4_point_the_sweep_injected(tmp_path):
    renode_test = shutil.which(os.environ.get("RENODE_TEST", "renode-test"))
    if renode_test is None:
        pytest.skip("renode-test is required to sweep and replay a point")
    report = tmp_path / "report.json"
    env = dict(os.environ, TMPDIR=str(tmp_path))
    sweep = subprocess.run(
        [
            sys.executable, str(SCRIPTS_DIR / "audit_bootloader.py"),
            "--profile", str(ROOT / "profiles" / f"{STM32F4_PROFILES[0]}.yaml"),
            "--output", str(report),
            "--renode-test", renode_test,
            "--fault-start", "0", "--fault-end", "1",
            "--no-assert-verdict",
        ],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=1500,
    )
    assert sweep.returncode == 0, sweep.stderr[-4000:]
    swept = json.loads(report.read_text(encoding="utf-8"))
    row = next(r for r in swept["runtime_sweep_results"] if r.get("fault_type") == "w")
    assert row["fault_at"] == 0 and row["fault_injected"] is True

    bundle = tmp_path / "repro"
    export = subprocess.run(
        [
            sys.executable, str(SCRIPTS_DIR / "export_repro.py"),
            str(report), "w[0]", "--output", str(bundle),
            "--renode-test", renode_test,
        ],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=900,
    )
    assert export.returncode == 0, export.stderr[-4000:]
    assert (bundle / "state" / "persistent_state.bin").is_file()
