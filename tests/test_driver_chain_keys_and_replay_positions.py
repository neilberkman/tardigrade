"""Tests for Item 135: driver_functions stripping in chain keys and replay_positions observed_or_recorded."""

from __future__ import annotations

import base64
import json
import sys
import textwrap
from pathlib import Path
from typing import Any, Dict, List

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from audit_report import summarize_known_findings
from chain_keys import (
    TraceKeys,
    cut_keys,
    entry_id,
    normalize_key_driver_functions,
    strip_driver_frames,
)
from profile_loader import ProfileError, load_profile
from recovery_search import select_first_cut_operations


def _write_profile(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "profile.yaml"
    path.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
    return path


def test_driver_functions_stripped_from_chain_keys_and_stable_across_driver_refactor() -> None:
    drivers = ["WriteStorageWord", "BusWriteWord", "Driver_*"]
    ops = [
        {"kind": "write", "offset": 0x40, "operation_index": 0},
        {"kind": "write", "offset": 0x44, "operation_index": 1},
    ]
    ranges = [("store", 0x08040000, 0x08048000)]

    frames_v1 = [
        ["WriteStorageWord", "BusWriteWord", "StorePutRecord", "AppApplyUpdate"],
        ["WriteStorageWord", "Driver_Block", "BusWriteWord", "StoreCommit", "AppApplyUpdate"],
    ]
    # Refactor inserts Driver_Chunk and renames Driver_Block -> Driver_ChunkV2.
    frames_v2 = [
        ["WriteStorageWord", "Driver_Chunk", "BusWriteWord", "StorePutRecord", "AppApplyUpdate"],
        ["WriteStorageWord", "Driver_ChunkV2", "BusWriteWord", "StoreCommit", "AppApplyUpdate"],
    ]

    keys_v1 = cut_keys(ops, frames_v1, 0x08040000, ranges, driver_functions=drivers)
    keys_v2 = cut_keys(ops, frames_v2, 0x08040000, ranges, driver_functions=drivers)

    assert keys_v1[0]["function"] == "StorePutRecord"
    assert keys_v1[0]["call_chain"] == ["AppApplyUpdate"]
    assert keys_v1[1]["function"] == "StoreCommit"
    assert keys_v1[1]["call_chain"] == ["AppApplyUpdate"]
    assert keys_v1 == keys_v2
    assert entry_id([keys_v1[0]]) == entry_id([keys_v2[0]])

    # Without driver_functions, raw frames are preserved untouched (existing MCUboot compatibility).
    raw_keys = cut_keys(ops, frames_v1, 0x08040000, ranges)
    assert raw_keys[0]["function"] == "WriteStorageWord"

    # Fallback when every frame matches driver_functions: never drops key to None.
    assert strip_driver_frames(["WriteStorageWord", "Driver_X"], drivers) == [
        "WriteStorageWord",
        "Driver_X",
    ]

    # first_cuts.keys resolves cleanly on logical caller StorePutRecord even after driver refactor.
    enriched_v2 = [dict(op, corpus_key=key) for op, key in zip(ops, keys_v2)]
    selected, _excluded = select_first_cut_operations(
        enriched_v2,
        {
            "mode": "keys",
            "fault_types": ["power_loss"],
            "driver_functions": drivers,
            "keys": [
                {
                    "kind": "write",
                    "function": "StorePutRecord",
                    "call_chain": ["AppApplyUpdate"],
                    "target": {"range": "store", "offset": 0x40},
                    "occurrence": 1,
                    "index_hint": 0,
                }
            ],
        },
    )
    assert selected == (("write", 0),)

    # Legacy key still carrying driver frames also resolves when driver_functions is passed.
    selected_legacy, _ = select_first_cut_operations(
        enriched_v2,
        {
            "mode": "keys",
            "fault_types": ["power_loss"],
            "driver_functions": drivers,
            "keys": [
                {
                    "kind": "write",
                    "function": "WriteStorageWord",
                    "call_chain": ["BusWriteWord", "StorePutRecord", "AppApplyUpdate"],
                    "target": {"range": "store", "offset": 0x40},
                    "occurrence": 1,
                    "index_hint": 0,
                }
            ],
        },
    )
    assert selected_legacy == (("write", 0),)


def test_profile_robot_vars_forwards_driver_functions_and_respects_opt_out(
    tmp_path: Path,
) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: driver_chain_keys
            description: test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
              driver_functions:
                - WriteStorageWord
                - Driver_*
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            fault_sweep:
              evaluation_mode: execute
              phase2_fault:
                enabled: true
                state_search:
                  enabled: true
            expect:
              should_find_issues: false
            """,
        )
    )
    rv = profile.robot_vars(REPO_ROOT)
    b64_var = next(v for v in rv if v.startswith("PHASE2_STATE_SEARCH_B64:"))
    payload = json.loads(base64.b64decode(b64_var.split(":", 1)[1]).decode("utf-8"))
    assert payload["driver_functions"] == ["WriteStorageWord", "Driver_*"]

    # Opt-out via chain_keys.strip_driver_functions: false omits driver_functions from key stripping.
    profile_opt_out = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: driver_chain_keys_opt_out
            description: test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
              driver_functions:
                - WriteStorageWord
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            fault_sweep:
              evaluation_mode: execute
              phase2_fault:
                enabled: true
                state_search:
                  enabled: true
                  chain_keys:
                    strip_driver_functions: false
            expect:
              should_find_issues: false
            """,
        )
    )
    rv2 = profile_opt_out.robot_vars(REPO_ROOT)
    b64_var2 = next(v for v in rv2 if v.startswith("PHASE2_STATE_SEARCH_B64:"))
    payload2 = json.loads(base64.b64decode(b64_var2.split(":", 1)[1]).decode("utf-8"))
    assert "driver_functions" not in payload2


def test_declarative_known_findings_matches_exact_replay_observed_key_without_stable_ids(
    tmp_path: Path,
) -> None:
    profile = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: replay_positions_declarative
            description: test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
              driver_functions:
                - WriteStorageWord
                - Driver_*
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            known_findings:
              - name: store_commit_window
                cut_chain:
                  replay_positions: observed_or_recorded
                  positions:
                    0:
                      function: StorePutRecord
                      target_ranges:
                        - range: exec
                          start_offset: 0x20
                          end_offset: 0x80
                      occurrence: 1
            expect:
              should_find_issues: false
            """,
        )
    )

    observed_key = {
        "kind": "write",
        "function": "StorePutRecord",
        "call_chain": ["AppApplyUpdate"],
        "target": {"range": "exec", "offset": 0x40},
        "occurrence": 1,
        "index_hint": 3,
    }
    exact_eid = entry_id([observed_key])
    # Exact replay row carrying observed_key in corpus_replay.resolutions (and no stable_chain_ids in rule).
    exact_row: Dict[str, Any] = {
        "fault_at": 3,
        "fault_type": "rs",
        "fault_injected": True,
        "boot_outcome": "no_boot",
        "effective_outcome": "no_boot",
        "fault_address": 0x10000040,
        "corpus_replay_step": True,
        "corpus_replay": {
            "entry_id": exact_eid,
            "final": True,
            "resolutions": [{"status": "exact", "observed_key": observed_key}],
        },
        "recovery_state_search": {
            "state_identity": "state-exact-1",
            "chain": {
                "cuts": [
                    {
                        "operation": "write",
                        "operation_index": 3,
                        "address": 0x10000040,
                    }
                ]
            },
        },
    }
    named_ranges = [{"name": "exec", "start": 0x10000000, "end": 0x10001000}]
    summary = summarize_known_findings(
        [exact_row],
        [exact_row],
        profile.known_findings,
        named_ranges=named_ranges,
        driver_functions=profile.driver_functions,
    )
    assert summary["unclassified"] == 0
    assert summary["counts"]["store_commit_window"] == 1

    # Negative test: approximate (unverified) resolution must NOT match.
    approx_row = json.loads(json.dumps(exact_row))
    approx_row["corpus_replay"]["resolutions"][0]["status"] = "approximate"
    approx_summary = summarize_known_findings(
        [approx_row],
        [approx_row],
        profile.known_findings,
        named_ranges=named_ranges,
        driver_functions=profile.driver_functions,
    )
    assert approx_summary["unclassified"] == 1
    assert approx_summary["counts"]["store_commit_window"] == 0

    # Driver-wrapped key in row still matches logical caller StorePutRecord via driver_functions.
    wrapped_key = {
        "kind": "write",
        "function": "WriteStorageWord",
        "call_chain": ["Driver_Chunk", "StorePutRecord", "AppApplyUpdate"],
        "target": {"range": "exec", "offset": 0x40},
        "occurrence": 1,
        "index_hint": 3,
    }
    wrapped_row = json.loads(json.dumps(exact_row))
    wrapped_row["corpus_replay"]["entry_id"] = entry_id([wrapped_key])
    wrapped_row["corpus_replay"]["resolutions"][0]["observed_key"] = wrapped_key
    wrapped_summary = summarize_known_findings(
        [wrapped_row],
        [wrapped_row],
        profile.known_findings,
        named_ranges=named_ranges,
        driver_functions=profile.driver_functions,
    )
    assert wrapped_summary["unclassified"] == 0
    assert wrapped_summary["counts"]["store_commit_window"] == 1

    # Invalid replay_positions rejected at profile load.
    with pytest.raises(ProfileError, match="replay_positions"):
        load_profile(
            _write_profile(
                tmp_path,
                """
                schema_version: 1
                name: bad_replay_pos
                description: test
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                success_criteria:
                  vtor_in_slot: exec
                known_findings:
                  - name: bad
                    cut_chain:
                      replay_positions: bogus
                      positions:
                        0:
                          function: foo
                expect:
                  should_find_issues: false
                """,
            )
        )
