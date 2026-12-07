# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Snapshot-before-first-persistent-read manager for recovery state search.

This module runs under both host CPython 3 and Renode's IronPython 2.7.
Avoid type annotations, dataclasses, and Python 3-only syntax.
"""

from __future__ import division

import copy

from read_set_reuse import compare_read_set_verification


def format_earliest_read(observer):
    """Build a JSON-safe earliest-read report dict from PersistentReadObserver."""
    if observer is None or not getattr(observer, "Observed", False):
        return None
    return {
        "address": "0x{:08X}".format(int(observer.Address) & 0xFFFFFFFF),
        "offset": int(observer.Offset),
        "width": int(observer.Width),
        "pc": "0x{:08X}".format(int(observer.PC) & 0xFFFFFFFF),
        "operation": str(observer.Operation or "read"),
        "virtual_us": round(float(observer.VirtualMicroseconds), 3),
        "wall_us": round(float(observer.WallMicroseconds), 3),
        "instructions": int(observer.Instructions),
    }


class SnapshotBootManager(object):
    """Per-campaign manager for snapshot-before-first-persistent-read starts.

    Captures at most one snapshot per stimulus/setup variant, verifies a
    sampled fraction of snapshot-started boots against cold boots in every
    observed outcome (boot results, probe output, recovery operations, and
    final persistent state), and automatically falls back to cold boots if
    any verification disagrees or if early boot reads persistent memory
    before the snapshot point.
    """

    def __init__(
        self,
        enabled=False,
        configured_address=None,
        verify_every=10,
        observed_persistent_ranges=None,
        immutable_region_sha256=None,
        followup_cycles=True,
    ):
        self.requested = bool(enabled)
        self.configured_address = configured_address
        self.mode = "address" if configured_address is not None else "auto"
        self.verify_every = max(1, int(verify_every))
        self.followup_cycles_enabled = bool(followup_cycles) if self.requested else False
        self.observed_persistent_ranges = (
            [dict(item) for item in observed_persistent_ranges]
            if observed_persistent_ranges
            else None
        )
        self.immutable_region_sha256 = (
            str(immutable_region_sha256)
            if immutable_region_sha256
            else None
        )
        self.active = bool(enabled)
        self.fallback_to_cold = False
        self.fallback_reason = None
        self.refused_reason = None
        self.earliest_read = None
        self.last_mismatch = None
        self._variants = {}
        self._refused_variants = {}
        self.snapshot_boots = 0
        self.cold_boots = 0
        self.verifications_run = 0
        self.verifications_passed = 0
        self.verifications_failed = 0
        self.capture_wall_s = 0.0
        self.verification_wall_s = 0.0
        self.followup_active = bool(self.followup_cycles_enabled)
        self.followup_fallback_to_cold = False
        self.followup_fallback_reason = None
        self.followup_refused_reason = None
        self.followup_earliest_read = None
        self.followup_last_mismatch = None
        self._followup_variants = {}
        self._followup_refused_variants = {}
        self.followup_snapshot_boots = 0
        self.followup_cold_boots = 0
        self.followup_verifications_run = 0
        self.followup_verifications_passed = 0
        self.followup_verifications_failed = 0

    def should_use_snapshot(self, variant_key):
        if not self.requested or not self.active or self.fallback_to_cold:
            return False
        if variant_key in self._refused_variants:
            return False
        return True

    def get_snapshot(self, variant_key):
        return self._variants.get(variant_key)

    def get_followup_snapshot(self, variant_key):
        return self._followup_variants.get(variant_key)

    def capture_or_get(self, variant_key, capture_fn):
        """Return an existing snapshot for variant_key or capture one once."""
        if not self.should_use_snapshot(variant_key):
            return None
        existing = self._variants.get(variant_key)
        if existing is not None:
            return existing
        outcome = capture_fn(variant_key)
        if isinstance(outcome, dict) and outcome.get("capture_wall_s"):
            self.capture_wall_s += max(0.0, float(outcome.get("capture_wall_s", 0.0) or 0.0))
        if not isinstance(outcome, dict) or not outcome.get("ok"):
            reason = (
                str(outcome.get("refused_reason") or "snapshot_capture_failed")
                if isinstance(outcome, dict)
                else "snapshot_capture_failed"
            )
            earliest = (
                copy.deepcopy(outcome.get("earliest_read"))
                if isinstance(outcome, dict) and outcome.get("earliest_read") is not None
                else None
            )
            self._refused_variants[variant_key] = {
                "refused_reason": reason,
                "earliest_read": earliest,
            }
            if self.refused_reason is None:
                self.refused_reason = reason
            if self.earliest_read is None and earliest is not None:
                self.earliest_read = earliest
            if not self._variants:
                self.active = False
            return None
        record = copy.deepcopy(outcome)
        self._variants[variant_key] = record
        return record

    def note_snapshot_boot(self):
        self.snapshot_boots += 1
        return self.snapshot_boots

    def note_cold_boot(self):
        self.cold_boots += 1
        return self.cold_boots

    def note_verification_wall(self, wall_s):
        try:
            delta = float(wall_s)
        except (TypeError, ValueError):
            delta = 0.0
        if delta > 0.0:
            self.verification_wall_s += delta
        return self.verification_wall_s

    def should_verify_boot(self, snapshot_boot_ordinal):
        if self.verify_every <= 0:
            return False
        return (int(snapshot_boot_ordinal) - 1) % self.verify_every == 0

    def should_use_followup_snapshot(self, variant_key):
        if (
            not self.requested
            or not self.followup_cycles_enabled
            or not self.followup_active
            or self.followup_fallback_to_cold
            or self.fallback_to_cold
        ):
            return False
        if variant_key in self._followup_refused_variants:
            return False
        return True

    def capture_or_get_followup(self, variant_key, capture_fn):
        """Return an existing warm-reset follow-up snapshot or capture one once."""
        if not self.should_use_followup_snapshot(variant_key):
            return None
        existing = self._followup_variants.get(variant_key)
        if existing is not None:
            return existing
        outcome = capture_fn(variant_key)
        if isinstance(outcome, dict) and outcome.get("capture_wall_s"):
            self.capture_wall_s += max(0.0, float(outcome.get("capture_wall_s", 0.0) or 0.0))
        if not isinstance(outcome, dict) or not outcome.get("ok"):
            reason = (
                str(outcome.get("refused_reason") or "followup_snapshot_capture_failed")
                if isinstance(outcome, dict)
                else "followup_snapshot_capture_failed"
            )
            earliest = (
                copy.deepcopy(outcome.get("earliest_read"))
                if isinstance(outcome, dict) and outcome.get("earliest_read") is not None
                else None
            )
            self._followup_refused_variants[variant_key] = {
                "refused_reason": reason,
                "earliest_read": earliest,
            }
            if self.followup_refused_reason is None:
                self.followup_refused_reason = reason
            if self.followup_earliest_read is None and earliest is not None:
                self.followup_earliest_read = earliest
            if not self._followup_variants:
                self.followup_active = False
            return None
        record = copy.deepcopy(outcome)
        self._followup_variants[variant_key] = record
        return record

    def note_followup_snapshot_boot(self):
        self.followup_snapshot_boots += 1
        return self.followup_snapshot_boots

    def note_followup_cold_boot(self):
        self.followup_cold_boots += 1
        return self.followup_cold_boots

    def should_verify_followup_boot(self, followup_boot_ordinal):
        if self.verify_every <= 0:
            return False
        return (int(followup_boot_ordinal) - 1) % self.verify_every == 0

    def verify_followup_against_cold_boot(
        self,
        snapshot_cycle,
        snapshot_final_bytes,
        snapshot_final_marks,
        cold_cycle,
        cold_final_bytes,
        cold_final_marks,
        cycle_index=1,
        chain=None,
        verification_wall_s=0.0,
    ):
        """Verify a snapshot-started follow-up cycle against a cold follow-up boot."""
        self.followup_verifications_run += 1
        if verification_wall_s:
            self.note_verification_wall(verification_wall_s)
        differences = []
        snap_c = snapshot_cycle if isinstance(snapshot_cycle, dict) else {}
        cold_c = cold_cycle if isinstance(cold_cycle, dict) else {}
        for field in (
            "boot_outcome",
            "boot_slot",
            "fault_class",
            "infrastructure_error",
            "reset_kind",
            "semantic_state",
        ):
            if snap_c.get(field) != cold_c.get(field):
                differences.append({
                    "field": "followup_cycle[{}].{}".format(int(cycle_index), field),
                    "expected": copy.deepcopy(cold_c.get(field)),
                    "observed": copy.deepcopy(snap_c.get(field)),
                })
        snap_ev = snap_c.get("stimulus_events") or []
        cold_ev = cold_c.get("stimulus_events") or []
        if snap_ev != cold_ev:
            differences.append({
                "field": "followup_cycle[{}].stimulus_events".format(int(cycle_index)),
                "expected": copy.deepcopy(cold_ev),
                "observed": copy.deepcopy(snap_ev),
            })
        if bytes(bytearray(snapshot_final_bytes or b"")) != bytes(
            bytearray(cold_final_bytes or b"")
        ):
            differences.append({
                "field": "followup_cycle[{}].final_persistent_state".format(
                    int(cycle_index)
                ),
                "expected": "cold_flash_bytes",
                "observed": "snapshot_flash_bytes_differ",
            })
        if sorted(int(m) for m in (snapshot_final_marks or ())) != sorted(
            int(m) for m in (cold_final_marks or ())
        ):
            differences.append({
                "field": "followup_cycle[{}].uncorrectable_words".format(
                    int(cycle_index)
                ),
                "expected": sorted(int(m) for m in (cold_final_marks or ())),
                "observed": sorted(int(m) for m in (snapshot_final_marks or ())),
            })
        if not differences:
            self.followup_verifications_passed += 1
            return {"verified": True, "matched": True}
        self.followup_verifications_failed += 1
        self.followup_fallback_to_cold = True
        self.followup_fallback_reason = "followup_snapshot_cold_boot_mismatch"
        self.followup_active = False
        self.followup_last_mismatch = {
            "classification": "followup_snapshot_cold_boot_mismatch",
            "cycle": int(cycle_index),
            "differences": copy.deepcopy(differences),
        }
        if chain is not None:
            self.followup_last_mismatch["chain"] = copy.deepcopy(chain)
        return {
            "verified": True,
            "matched": False,
            "fallback_to_cold": True,
            "differences": copy.deepcopy(differences),
        }

    def verify_against_cold_boot(
        self,
        snapshot_result,
        snapshot_operations,
        snapshot_final_state,
        cold_result,
        cold_operations,
        cold_final_state,
        check_operations=True,
        chain=None,
        verification_wall_s=0.0,
    ):
        """Verify snapshot-started boot matches cold boot; fall back on mismatch."""
        self.verifications_run += 1
        if verification_wall_s:
            self.note_verification_wall(verification_wall_s)
        comparison = compare_read_set_verification(
            donor_result=cold_result,
            donor_operations=cold_operations,
            expected_final_state=cold_final_state,
            actual_result=snapshot_result,
            actual_operations=snapshot_operations,
            actual_final_state=snapshot_final_state,
            check_operations=check_operations,
        )
        differences = list(comparison.get("differences") or [])
        if (
            isinstance(cold_result, dict)
            and isinstance(snapshot_result, dict)
            and "recovery_writes" in cold_result
            and "recovery_writes" in snapshot_result
            and int(cold_result.get("recovery_writes") or 0)
            != int(snapshot_result.get("recovery_writes") or 0)
        ):
            differences.append({
                "field": "recovery_writes",
                "expected": int(cold_result.get("recovery_writes") or 0),
                "observed": int(snapshot_result.get("recovery_writes") or 0),
            })
        if not differences:
            self.verifications_passed += 1
            return {
                "verified": True,
                "matched": True,
                "final_state_checked": bool(
                    cold_final_state is not None and snapshot_final_state is not None
                ),
            }
        self.verifications_failed += 1
        self.fallback_to_cold = True
        self.fallback_reason = "snapshot_cold_boot_mismatch"
        self.active = False
        self.followup_active = False
        self.last_mismatch = {
            "classification": "snapshot_cold_boot_mismatch",
            "differences": copy.deepcopy(differences),
        }
        if chain is not None:
            self.last_mismatch["chain"] = copy.deepcopy(chain)
        return {
            "verified": True,
            "matched": False,
            "fallback_to_cold": True,
            "differences": copy.deepcopy(differences),
        }

    def note_load_failure(self, reason="snapshot_load_failed", detail=None, chain=None):
        """Force cold-boot fallback after a snapshot load or execution failure."""
        self.verifications_run += 1
        self.verifications_failed += 1
        self.fallback_to_cold = True
        self.fallback_reason = str(reason or "snapshot_load_failed")
        self.active = False
        self.followup_active = False
        self.last_mismatch = {
            "classification": self.fallback_reason,
            "differences": [
                {
                    "field": "snapshot_load",
                    "expected": "clean_cold_boot",
                    "observed": str(detail or self.fallback_reason),
                }
            ],
        }
        if chain is not None:
            self.last_mismatch["chain"] = copy.deepcopy(chain)

    def note_followup_load_failure(
        self,
        reason="followup_snapshot_load_failed",
        detail=None,
        cycle_index=1,
        chain=None,
    ):
        """Force cold-boot fallback for follow-up cycles after a load failure."""
        self.followup_verifications_run += 1
        self.followup_verifications_failed += 1
        self.followup_fallback_to_cold = True
        self.followup_fallback_reason = str(reason or "followup_snapshot_load_failed")
        self.followup_active = False
        self.followup_last_mismatch = {
            "classification": self.followup_fallback_reason,
            "cycle": int(cycle_index),
            "differences": [
                {
                    "field": "followup_cycle[{}].snapshot_load".format(int(cycle_index)),
                    "expected": "clean_cold_boot",
                    "observed": str(detail or self.followup_fallback_reason),
                }
            ],
        }
        if chain is not None:
            self.followup_last_mismatch["chain"] = copy.deepcopy(chain)

    def summary(self):
        first_snapshot = None
        if self._variants:
            first_key = sorted(self._variants.keys(), key=lambda item: str(item))[0]
            rec = self._variants[first_key]
            first_snapshot = {
                "mode": rec.get("mode", self.mode),
                "pc": rec.get("pc"),
                "virtual_us": rec.get("virtual_us"),
                "instructions": rec.get("instructions"),
            }
        first_followup_snapshot = None
        if self._followup_variants:
            first_fu_key = sorted(
                self._followup_variants.keys(), key=lambda item: str(item)
            )[0]
            fu_rec = self._followup_variants[first_fu_key]
            first_followup_snapshot = {
                "mode": fu_rec.get("mode", self.mode),
                "pc": fu_rec.get("pc"),
                "virtual_us": fu_rec.get("virtual_us"),
                "instructions": fu_rec.get("instructions"),
            }
        configured_addr_str = None
        if isinstance(self.configured_address, int):
            configured_addr_str = "0x{:08X}".format(self.configured_address & 0xFFFFFFFF)
        elif self.configured_address is not None:
            configured_addr_str = str(self.configured_address)
        payload = {
            "requested": self.requested,
            "active": bool(self.active and len(self._variants) > 0 and not self.fallback_to_cold),
            "scope": (
                "cycle_0_and_followup"
                if self.followup_cycles_enabled
                else "cycle_0_only"
            ),
            "mode": self.mode,
            "configured_address": configured_addr_str,
            "fallback_to_cold": self.fallback_to_cold,
            "fallback_reason": self.fallback_reason,
            "refused_reason": self.refused_reason,
            "earliest_read": copy.deepcopy(self.earliest_read),
            "snapshot_point": first_snapshot,
            "variants_captured": len(self._variants),
            "variants_refused": len(self._refused_variants),
            "snapshot_boots": self.snapshot_boots,
            "cold_boots": self.cold_boots,
            "verify_every": self.verify_every,
            "verifications_run": self.verifications_run,
            "verifications_passed": self.verifications_passed,
            "verifications_failed": self.verifications_failed,
            "followup_cycles_enabled": self.followup_cycles_enabled,
            "followup_active": bool(
                self.followup_active
                and len(self._followup_variants) > 0
                and not self.followup_fallback_to_cold
                and not self.fallback_to_cold
            ),
            "followup_fallback_to_cold": self.followup_fallback_to_cold,
            "followup_fallback_reason": self.followup_fallback_reason,
            "followup_refused_reason": self.followup_refused_reason,
            "followup_snapshot_point": first_followup_snapshot,
            "followup_variants_captured": len(self._followup_variants),
            "followup_variants_refused": len(self._followup_refused_variants),
            "followup_snapshot_boots": self.followup_snapshot_boots,
            "followup_cold_boots": self.followup_cold_boots,
            "followup_verifications_run": self.followup_verifications_run,
            "followup_verifications_passed": self.followup_verifications_passed,
            "followup_verifications_failed": self.followup_verifications_failed,
            "capture_wall_s": round(self.capture_wall_s, 6),
            "verification_wall_s": round(self.verification_wall_s, 6),
        }
        if self.observed_persistent_ranges:
            payload["observed_persistent_ranges"] = copy.deepcopy(
                self.observed_persistent_ranges
            )
        if self.immutable_region_sha256:
            payload["immutable_region_sha256"] = self.immutable_region_sha256
        if self.last_mismatch is not None:
            payload["last_mismatch"] = copy.deepcopy(self.last_mismatch)
        if self.followup_earliest_read is not None:
            payload["followup_earliest_read"] = copy.deepcopy(
                self.followup_earliest_read
            )
        if self.followup_last_mismatch is not None:
            payload["followup_last_mismatch"] = copy.deepcopy(
                self.followup_last_mismatch
            )
        return payload
