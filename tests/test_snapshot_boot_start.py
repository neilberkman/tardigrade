# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for snapshot-before-first-persistent-read boot starts (Item 71)."""

import copy
import os
import sys
import unittest

SCRIPTS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts"))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from audit_report import complete_state_search_policy_reason
from performance_budget import _state_search_metrics
from profile_loader import (
    ProfileError,
    RecoveryStateSearchConfig,
    _parse_recovery_state_search,
    load_profile,
)
from recovery_state import PersistentState
from snapshot_boot_start import SnapshotBootManager, format_earliest_read


class _FakeObserver(object):
    def __init__(
        self,
        observed=True,
        address=0x10102000,
        offset=0x2000,
        width=4,
        pc=0x10000310,
        operation="read",
        virtual_us=12.5,
        wall_us=450.0,
        instructions=24,
    ):
        self.Observed = observed
        self.Address = address
        self.Offset = offset
        self.Width = width
        self.PC = pc
        self.Operation = operation
        self.VirtualMicroseconds = virtual_us
        self.WallMicroseconds = wall_us
        self.Instructions = instructions


def _make_state(byte_val):
    buf = bytearray(64)
    buf[0] = byte_val
    return PersistentState.from_bytes(buf, name="nvm", base_address=0x10100000)


def _sample_result(outcome="ok", slot="exec", writes=2, key2=0x2B2B2B):
    return {
        "boot_outcome": outcome,
        "boot_slot": slot,
        "fault_class": None,
        "infrastructure_error": False,
        "recovery_writes": writes,
        "fault_semantic_state": {"live_records": 3},
        "semantic_state": {"records": {"key2": key2}, "live_records": 3},
        "boot_cycles": [],
    }


class TestSnapshotBootStart(unittest.TestCase):
    def test_format_earliest_read_reports_observer_fields(self):
        self.assertIsNone(format_earliest_read(None))
        self.assertIsNone(format_earliest_read(_FakeObserver(observed=False)))
        formatted = format_earliest_read(_FakeObserver())
        self.assertEqual(formatted["address"], "0x10102000")
        self.assertEqual(formatted["offset"], 0x2000)
        self.assertEqual(formatted["width"], 4)
        self.assertEqual(formatted["pc"], "0x10000310")
        self.assertEqual(formatted["operation"], "read")
        self.assertEqual(formatted["instructions"], 24)

    def test_capture_once_per_variant_and_reuse(self):
        mgr = SnapshotBootManager(enabled=True, verify_every=3)
        calls = []

        def fake_capture(vk):
            calls.append(vk)
            return {
                "ok": True,
                "mode": "auto",
                "path": "/tmp/snap_{}.save".format(len(calls)),
                "pc": "0x10000308",
                "virtual_us": 15.0,
                "instructions": 18,
                "capture_wall_s": 0.25,
            }

        s1 = mgr.capture_or_get(("v1",), fake_capture)
        s2 = mgr.capture_or_get(("v1",), fake_capture)
        s3 = mgr.capture_or_get(("v2",), fake_capture)
        self.assertEqual(s1["path"], s2["path"])
        self.assertNotEqual(s1["path"], s3["path"])
        self.assertEqual(calls, [("v1",), ("v2",)])
        summary = mgr.summary()
        self.assertTrue(summary["requested"])
        self.assertTrue(summary["active"])
        self.assertEqual(summary["variants_captured"], 2)
        self.assertEqual(summary["variants_refused"], 0)
        self.assertAlmostEqual(summary["capture_wall_s"], 0.5, places=6)

    def test_early_boot_read_before_snapshot_refuses_and_reports_earliest_read(self):
        mgr = SnapshotBootManager(
            enabled=True,
            configured_address="kv_rebuild",
            verify_every=5,
        )
        earliest = format_earliest_read(_FakeObserver(address=0x10102000, pc=0x100002F8))
        calls = []

        def refused_capture(vk):
            calls.append(vk)
            return {
                "ok": False,
                "refused_reason": "persistent_read_before_snapshot_point",
                "earliest_read": earliest,
            }

        self.assertIsNone(mgr.capture_or_get(("v1",), refused_capture))
        # Second attempt for same variant does not re-attempt capture.
        self.assertIsNone(mgr.capture_or_get(("v1",), refused_capture))
        self.assertEqual(len(calls), 1)
        mgr.note_cold_boot()
        summary = mgr.summary()
        self.assertTrue(summary["requested"])
        self.assertFalse(summary["active"])
        self.assertEqual(summary["mode"], "address")
        self.assertEqual(summary["configured_address"], "kv_rebuild")
        self.assertEqual(summary["refused_reason"], "persistent_read_before_snapshot_point")
        self.assertEqual(summary["earliest_read"]["address"], "0x10102000")
        self.assertEqual(summary["earliest_read"]["pc"], "0x100002F8")
        self.assertEqual(summary["snapshot_boots"], 0)
        self.assertEqual(summary["cold_boots"], 1)

    def test_sampled_verification_matches_and_mismatch_falls_back_to_cold(self):
        mgr = SnapshotBootManager(enabled=True, verify_every=2)
        snap = mgr.capture_or_get(
            ("v1",),
            lambda _vk: {
                "ok": True,
                "mode": "auto",
                "path": "/tmp/snap.save",
                "pc": "0x10000300",
                "virtual_us": 10.0,
                "instructions": 12,
                "capture_wall_s": 0.1,
            },
        )
        self.assertIsNotNone(snap)

        # Sampling cadence: ordinals 1, 3, 5 verified when verify_every=2.
        self.assertTrue(mgr.should_verify_boot(1))
        self.assertFalse(mgr.should_verify_boot(2))
        self.assertTrue(mgr.should_verify_boot(3))

        # Matching boot passes verification and stays active.
        state_a = _make_state(0x55)
        ops = [{"kind": "write", "region": "nvm", "offset": 0, "width": 4, "value": 0x55}]
        ok_verdict = mgr.verify_against_cold_boot(
            snapshot_result=_sample_result(),
            snapshot_operations=ops,
            snapshot_final_state=state_a,
            cold_result=_sample_result(),
            cold_operations=ops,
            cold_final_state=state_a,
        )
        self.assertTrue(ok_verdict["matched"])
        self.assertTrue(mgr.should_use_snapshot(("v1",)))
        self.assertFalse(mgr.fallback_to_cold)

        # Mismatched final state triggers automatic fallback to cold boots.
        bad_verdict = mgr.verify_against_cold_boot(
            snapshot_result=_sample_result(key2=0x111111),
            snapshot_operations=ops,
            snapshot_final_state=_make_state(0x66),
            cold_result=_sample_result(key2=0x2B2B2B),
            cold_operations=ops,
            cold_final_state=state_a,
            chain=[{"operation": "write", "operation_index": 1}],
        )
        self.assertFalse(bad_verdict["matched"])
        self.assertTrue(bad_verdict["fallback_to_cold"])
        self.assertTrue(mgr.fallback_to_cold)
        self.assertEqual(mgr.fallback_reason, "snapshot_cold_boot_mismatch")
        self.assertFalse(mgr.should_use_snapshot(("v1",)))

        summary = mgr.summary()
        self.assertFalse(summary["active"])
        self.assertTrue(summary["fallback_to_cold"])
        self.assertEqual(summary["verifications_run"], 2)
        self.assertEqual(summary["verifications_passed"], 1)
        self.assertEqual(summary["verifications_failed"], 1)
        self.assertIn("last_mismatch", summary)
        fields = {d["field"] for d in summary["last_mismatch"]["differences"]}
        self.assertIn("semantic_state", fields)
        self.assertIn("final_persistent_state", fields)

    def test_recovery_writes_mismatch_triggers_fallback(self):
        mgr = SnapshotBootManager(enabled=True, verify_every=1)
        mgr.capture_or_get(
            ("v1",),
            lambda _vk: {"ok": True, "mode": "auto", "path": "/tmp/s.save", "pc": "0x10", "virtual_us": 1.0, "instructions": 1},
        )
        st = _make_state(0x11)
        verdict = mgr.verify_against_cold_boot(
            snapshot_result=_sample_result(writes=3),
            snapshot_operations=(),
            snapshot_final_state=st,
            cold_result=_sample_result(writes=2),
            cold_operations=(),
            cold_final_state=st,
            check_operations=False,
        )
        self.assertFalse(verdict["matched"])
        self.assertTrue(mgr.fallback_to_cold)
        self.assertEqual(verdict["differences"][0]["field"], "recovery_writes")

    def test_profile_loader_snapshot_start_schema_and_validation(self):
        cfg_bool = _parse_recovery_state_search({
            "enabled": True,
            "snapshot_start": True,
        })
        self.assertTrue(cfg_bool.snapshot_start_enabled)
        self.assertIsNone(cfg_bool.snapshot_start_address)
        self.assertEqual(cfg_bool.snapshot_start_verify_every, 10)
        rt = cfg_bool.to_runtime_dict()
        self.assertEqual(
            rt["snapshot_start"],
            {"enabled": True, "address": None, "verify_every": 10},
        )

        cfg_map = _parse_recovery_state_search({
            "enabled": True,
            "snapshot_start": {
                "enabled": True,
                "address": "0x1000023c",
                "verify_every": 4,
            },
        })
        self.assertEqual(cfg_map.snapshot_start_address, 0x1000023C)
        self.assertEqual(cfg_map.snapshot_start_verify_every, 4)

        cfg_sym = _parse_recovery_state_search({
            "enabled": True,
            "snapshot_start": {
                "enabled": True,
                "address": "kv_rebuild",
                "verify_every": 5,
            },
        })
        self.assertEqual(cfg_sym.snapshot_start_address, "kv_rebuild")

        with self.assertRaises(ProfileError):
            RecoveryStateSearchConfig(enabled=False, snapshot_start_enabled=True)
        with self.assertRaises(ProfileError):
            _parse_recovery_state_search({
                "enabled": True,
                "snapshot_start": {"enabled": True, "verify_every": 0},
            })
        with self.assertRaises(ProfileError):
            _parse_recovery_state_search({
                "enabled": True,
                "snapshot_start": {"enabled": True, "address": True},
            })
        with self.assertRaises(ProfileError):
            _parse_recovery_state_search({
                "enabled": True,
                "snapshot_start": "invalid",
            })

    def test_audit_report_and_performance_budget_snapshot_start_handling(self):
        search = {
            "complete": True,
            "stopped_reason": "complete",
            "first_cut_states_computed": 4,
            "states_computed": 10,
            "states_booted": 10,
            "states_reused": 0,
            "first_cuts_selected": 4,
            "recovery_operations_considered": 20,
            "first_cuts_out_of_range": 0,
            "first_cut_programs_out_of_range": 0,
            "first_cut_erases_out_of_range": 0,
            "cross_checks_run": 0,
            "cross_checks_passed": 0,
            "corpus": {
                "configured": False,
                "entries_available": 0,
                "entries_replayed": 0,
                "entries_not_found": 0,
                "entries_deferred": 0,
                "replay_boots": 0,
                "replay_boots_counted_in_states_booted": True,
            },
            "snapshot_start": {
                "requested": True,
                "active": True,
                "fallback_to_cold": False,
                "verifications_run": 2,
                "verifications_passed": 2,
                "verifications_failed": 0,
                "snapshot_boots": 10,
                "cold_boots": 0,
            },
        }
        def _summary_for(s):
            return {
                "recovery_state_search": s,
                "campaign_integrity": {"complete": True},
                "unclassified_findings": 0,
            }

        self.assertIsNone(
            complete_state_search_policy_reason(
                _summary_for(search), allow_empty_corpus=True
            )
        )
        metrics = _state_search_metrics(search)
        self.assertEqual(metrics["snapshot_start"]["snapshot_boots"], 10)

        # Failed verification with fallback_to_cold=True is accepted (campaign fell back cleanly).
        fell_back = copy.deepcopy(search)
        fell_back["snapshot_start"]["verifications_failed"] = 1
        fell_back["snapshot_start"]["fallback_to_cold"] = True
        fell_back["snapshot_start"]["active"] = False
        self.assertIsNone(
            complete_state_search_policy_reason(
                _summary_for(fell_back), allow_empty_corpus=True
            )
        )

        # Failed verification WITHOUT fallback_to_cold=True is rejected.
        inconsistent = copy.deepcopy(search)
        inconsistent["snapshot_start"]["verifications_failed"] = 1
        inconsistent["snapshot_start"]["fallback_to_cold"] = False
        err = complete_state_search_policy_reason(
            _summary_for(inconsistent), allow_empty_corpus=True
        )
        self.assertIsNotNone(err)
        self.assertIn("falling back", err)

    def test_snapshot_manager_reports_observed_persistent_ranges_and_immutable_digest(self):
        from concurrent_state_search import _merge_worker_snapshot_summaries

        ranges = [{"start": "0x001C0000", "end": "0x001FFFFF", "offset": 0x1C0000, "size": 0x40000, "source": "memory.persistent_ranges"}]
        imm_sha = "a" * 64
        mgr = SnapshotBootManager(
            enabled=True,
            verify_every=5,
            observed_persistent_ranges=ranges,
            immutable_region_sha256=imm_sha,
        )
        summary = mgr.summary()
        self.assertEqual(summary["observed_persistent_ranges"], ranges)
        self.assertEqual(summary["immutable_region_sha256"], imm_sha)

        merged = _merge_worker_snapshot_summaries([summary, copy.deepcopy(summary)])
        self.assertEqual(merged["observed_persistent_ranges"], ranges)
        self.assertEqual(merged["immutable_region_sha256"], imm_sha)


if __name__ == "__main__":
    unittest.main()
