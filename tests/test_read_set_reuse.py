# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for Item 70: read-set outcome reuse in recovery state search."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from audit_report import complete_state_search_policy_reason  # noqa: E402
from performance_budget import analyze_audit_report  # noqa: E402
from profile_loader import ProfileError, _parse_recovery_state_search  # noqa: E402
from read_set_reuse import (  # noqa: E402
    ReadSetCache,
    apply_state_delta,
    compare_read_set_verification,
    compute_state_delta,
    compute_state_delta_from_bytes,
    merge_byte_spans,
    parse_byte_spans,
)
from recovery_search import RecoveryStateExplorer  # noqa: E402
from recovery_state import PersistentState  # noqa: E402
from recovery_trace_comparison import RecoveryTraceMismatch  # noqa: E402


def _make_state(data: bytes, *, uncorrectable=(), persistent_values=None) -> PersistentState:
    return PersistentState.from_bytes(
        data,
        name="nvm",
        base_address=0x10100000,
        uncorrectable_words=uncorrectable,
        persistent_values=persistent_values or {},
    )


def _write_op(index: int, offset: int, value: int, width: int = 4) -> dict:
    return {
        "kind": "write",
        "region": "nvm",
        "write_index": index + 1,
        "operation_index": index,
        "sequence": index,
        "offset": offset,
        "width": width,
        "value": value,
        "completed_value": value,
    }


def _ok_result(outcome="success", slot="exec", probe=None) -> dict:
    row = {
        "fault_injected": True,
        "boot_outcome": outcome,
        "boot_slot": slot,
        "fault_class": None if outcome == "success" else outcome,
        "signals": {},
    }
    if probe is not None:
        row["semantic_state"] = copy.deepcopy(probe)
    return row


class FakeClock:
    def __init__(self, step: float = 0.01) -> None:
        self.now = 0.0
        self.step = step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


def test_parse_and_merge_byte_spans() -> None:
    text = "16:4\n4:4\n8:4\n20:8\n"
    assert parse_byte_spans(text) == ((4, 8), (16, 12))
    assert merge_byte_spans([(10, 0), (-2, 6), (3, 4)]) == ((0, 7),)


def test_state_delta_preserves_same_value_overwrites_and_clears_marks() -> None:
    # Donor starts with 0xAA at offset 8; boot overwrites offset 8 with 0xAA.
    # Candidate starts with 0x55 at offset 8 (unread) and an uncorrectable mark at 8.
    donor_pre = _make_state(bytes([0x00] * 8 + [0xAA] * 4 + [0x11] * 4))
    donor_post = _make_state(bytes([0x00] * 8 + [0xAA] * 4 + [0x22] * 4))
    delta = compute_state_delta(
        donor_pre,
        donor_post,
        written_spans_by_region={"nvm": ((8, 8),)},
        program_unit=4,
    )
    cand_pre = _make_state(
        bytes([0x00] * 8 + [0x55] * 4 + [0x99] * 4),
        uncorrectable=(("nvm", 8), ("nvm", 0)),
    )
    cand_post = apply_state_delta(cand_pre, delta)
    # Offset 8..15 overwritten by donor's post bytes (0xAA.. and 0x22..);
    # mark at 8 cleared by write, mark at 0 preserved.
    assert cand_post.read("nvm", 8, 8) == bytes([0xAA] * 4 + [0x22] * 4)
    assert cand_post.uncorrectable_words == frozenset([("nvm", 0)])


def test_read_set_cache_chunk_boundaries_and_serialization() -> None:
    # 12 KB region spanning 3 4096-byte chunks: chunk 0 fully read, chunk 1 partial, chunk 2 unread.
    base_data = bytearray(b"\x11" * 4096 + b"\x22" * 4096 + b"\x33" * 4096)
    donor = _make_state(bytes(base_data))
    cache = ReadSetCache(max_entries=16, program_unit=8)
    entry = cache.record(
        donor_index=0,
        donor_state=donor,
        stimulus_setup_key="setup_a",
        spans_by_region={"nvm": ((0, 4096), (4096 + 16, 8))},
        has_recovery_trace=True,
    )
    assert entry is not None
    assert entry.read_byte_count == 4104

    # Differ only in unread chunk 2 -> matches!
    cand_unread = bytearray(base_data)
    cand_unread[8192 + 100] = 0xEE
    assert cache.lookup(_make_state(bytes(cand_unread)), "setup_a") is not None

    # Differ in unread byte of chunk 1 -> matches!
    cand_unread_c1 = bytearray(base_data)
    cand_unread_c1[4096 + 64] = 0xDD
    assert cache.lookup(_make_state(bytes(cand_unread_c1)), "setup_a") is not None

    # Differ in read byte of chunk 1 -> misses!
    cand_read_c1 = bytearray(base_data)
    cand_read_c1[4096 + 20] = 0xCC
    assert cache.lookup(_make_state(bytes(cand_read_c1)), "setup_a") is None

    # Differ in full-chunk Merkle leaf (chunk 0) -> misses!
    cand_read_c0 = bytearray(base_data)
    cand_read_c0[10] = 0xBB
    assert cache.lookup(_make_state(bytes(cand_read_c0)), "setup_a") is None

    # Different stimulus/setup key -> misses!
    assert cache.lookup(_make_state(bytes(cand_unread)), "setup_b") is None

    # Uncorrectable mark on unread unit -> matches; on read unit -> misses!
    assert cache.lookup(
        _make_state(bytes(cand_unread), uncorrectable=(("nvm", 8192),)),
        "setup_a",
    ) is not None
    assert cache.lookup(
        _make_state(bytes(cand_unread), uncorrectable=(("nvm", 4096 + 16),)),
        "setup_a",
    ) is None

    # Round-trip serialize/deserialize preserves matching behavior.
    restored = ReadSetCache.deserialize(cache.serialize())
    assert restored.entry_count == 1
    assert restored.lookup(_make_state(bytes(cand_unread)), "setup_a") is not None
    assert restored.lookup(_make_state(bytes(cand_read_c1)), "setup_a") is None


def test_acceptance_1_unread_byte_difference_reused_and_sampled_real_boot_agrees() -> None:
    """Acceptance test 1: two states differing only in an unread address reuse outcome and verification agrees."""
    initial = _make_state(bytes([0x00] * 64))
    # Cut 0 writes unread offset 32; cut 1 writes unread offset 40.
    # The boot only reads offsets [0..8) and writes offset 16.
    cal_ops = [
        _write_op(0, 32, 0x11111111),
        _write_op(1, 40, 0x22222222),
    ]
    boot_calls = []
    verify_calls = []

    def simulate_boot(state, chain, generation, *, record_obs=True):
        # Firmware reads bytes [0..8), writes 0xCAFEBABE to offset 16.
        hdr = state.read("nvm", 0, 8)
        post = state.write_many("nvm", [(16, b"\xBE\xBA\xFE\xCA")])
        probe = {"header_hex": hdr.hex(), "status": "recovered"}
        result = _ok_result("success", "exec", probe=probe)
        if record_obs:
            result["_read_set_observation"] = {
                "complete": True,
                "spans_by_region": {"nvm": ((0, 8),)},
                "written_spans_by_region": {"nvm": ((16, 4),)},
                "has_recovery_trace": True,
                "final_state": post,
            }
        return result, [], post

    def boot_state(state, chain, generation):
        boot_calls.append(state.identity_hex())
        res, ops, _post = simulate_boot(state, chain, generation, record_obs=True)
        return res, ops

    def verify_boot(state, chain, generation, donor_entry):
        verify_calls.append((state.identity_hex(), donor_entry.donor_identity))
        return simulate_boot(state, chain, generation, record_obs=False)

    explorer = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0), ("write", 1)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        clock=FakeClock(),
        boot_state=boot_state,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        corruption_seed=7,
        read_set_reuse={"enabled": True, "verify_every": 10},
        determinism_verified=True,
        read_tracking_complete=True,
        verify_read_set_reuse=verify_boot,
    )
    results, summary = explorer.run()

    assert summary["stopped_reason"] == "complete"
    assert summary["states_computed"] == 2
    assert summary["states_booted"] == 1
    assert summary["states_reused"] == 1
    assert summary["states_reused_exact"] == 0
    assert summary["states_reused_by_read_set"] == 1
    assert summary["unique_states_seen"] == 2
    assert len(boot_calls) == 1
    assert len(verify_calls) == 1  # Hit #1 sampled and verified by real boot

    rs = summary["read_set_reuse"]
    assert rs["requested"] is True
    assert rs["active"] is True
    assert rs["refused_reason"] is None
    assert rs["hits"] == 1
    assert rs["verifications_run"] == 1
    assert rs["verifications_passed"] == 1
    assert rs["verifications_failed"] == 0

    assert len(results) == 1
    eq_chains = results[0]["recovery_state_search"]["equivalent_chains"]
    assert len(eq_chains) == 1
    assert eq_chains[0]["reuse_kind"] == "read_set"
    assert eq_chains[0]["read_set_verification"]["matched"] is True
    assert eq_chains[0]["read_set_verification"]["final_state_checked"] is True


def test_acceptance_2_differing_in_read_address_both_booted() -> None:
    """Acceptance test 2: two states differing in a read address are both booted."""
    initial = _make_state(bytes([0x00] * 64))
    # Cut 0 modifies offset 0 (which IS read); cut 1 modifies offset 4 (also read).
    cal_ops = [
        _write_op(0, 0, 0xAAAAAAAA),
        _write_op(1, 4, 0xBBBBBBBB),
    ]
    boot_calls = []

    def boot_state(state, chain, generation):
        boot_calls.append(state.identity_hex())
        hdr = state.read("nvm", 0, 8)
        result = _ok_result("success", "exec", probe={"hdr": hdr.hex()})
        result["_read_set_observation"] = {
            "complete": True,
            "spans_by_region": {"nvm": ((0, 8),)},
            "has_recovery_trace": True,
            "final_state": state,
        }
        return result, []

    explorer = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0), ("write", 1)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        clock=FakeClock(),
        boot_state=boot_state,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        corruption_seed=7,
        read_set_reuse=True,
        determinism_verified=True,
        read_tracking_complete=True,
    )
    results, summary = explorer.run()

    assert len(boot_calls) == 2
    assert len(results) == 2
    assert summary["states_booted"] == 2
    assert summary["states_reused"] == 0
    assert summary["states_reused_by_read_set"] == 0
    assert summary["read_set_reuse"]["hits"] == 0


def test_acceptance_3_incomplete_read_tracking_refuses_reuse_and_reports_why() -> None:
    """Acceptance test 3: static OR dynamic incomplete read tracking produces 0 read-set reuse and explains why."""
    initial = _make_state(bytes([0x00] * 64))
    cal_ops = [
        _write_op(0, 32, 0x11111111),
        _write_op(1, 40, 0x22222222),
    ]

    # Case A: static pre-search refusal (e.g. MappedMemory fast flash / OTP).
    def boot_static(state, chain, generation):
        return _ok_result(), []

    exp_static = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0), ("write", 1)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        clock=FakeClock(),
        boot_state=boot_static,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        read_set_reuse=True,
        determinism_verified=True,
        read_tracking_complete=False,
        read_tracking_incomplete_reason="incomplete_read_tracking:region=nvm:mapped_memory_reads_unobserved",
        untracked_regions=[{"region": "nvm", "reason": "mapped_memory_reads_unobserved"}],
    )
    _, summary_static = exp_static.run()
    assert summary_static["states_booted"] == 2
    assert summary_static["states_reused_by_read_set"] == 0
    rs_static = summary_static["read_set_reuse"]
    assert rs_static["active"] is False
    assert rs_static["read_tracking_complete"] is False
    assert "mapped_memory_reads_unobserved" in rs_static["refused_reason"]
    assert rs_static["untracked_regions"][0]["region"] == "nvm"

    # Case B: dynamic incomplete read tracking discovered during boot #1 (e.g. XIP into MappedMRAMTracker).
    def boot_dynamic(state, chain, generation):
        res = _ok_result()
        res["_read_set_observation"] = {
            "complete": False,
            "incomplete_reason": "incomplete_read_tracking:region=nvm:mapped_memory_xip_unobserved",
            "untracked_regions": [{"region": "nvm", "reason": "mapped_memory_xip_unobserved"}],
        }
        return res, []

    exp_dyn = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0), ("write", 1)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        clock=FakeClock(),
        boot_state=boot_dynamic,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        read_set_reuse=True,
        determinism_verified=True,
        read_tracking_complete=True,
    )
    _, summary_dyn = exp_dyn.run()
    assert summary_dyn["states_booted"] == 2
    assert summary_dyn["states_reused_by_read_set"] == 0
    assert summary_dyn["read_set_reuse"]["active"] is False
    assert "mapped_memory_xip_unobserved" in summary_dyn["read_set_reuse"]["refused_reason"]


def test_determinism_gate_refuses_read_set_reuse_when_not_verified() -> None:
    initial = _make_state(bytes([0x00] * 64))
    cal_ops = [_write_op(0, 32, 0x11111111), _write_op(1, 40, 0x22222222)]

    def boot_state(state, chain, generation):
        res = _ok_result()
        res["_read_set_observation"] = {
            "complete": True,
            "spans_by_region": {"nvm": ((0, 8),)},
            "has_recovery_trace": True,
            "final_state": state,
        }
        return res, []

    explorer = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0), ("write", 1)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        clock=FakeClock(),
        boot_state=boot_state,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        read_set_reuse=True,
        determinism_verified=False,
        read_tracking_complete=True,
    )
    _, summary = explorer.run()
    assert summary["states_booted"] == 2
    assert summary["states_reused_by_read_set"] == 0
    assert summary["read_set_reuse"]["active"] is False
    assert summary["read_set_reuse"]["refused_reason"] == "determinism_check_not_passed"


def test_different_stimulus_or_setup_prevents_read_set_reuse() -> None:
    initial = _make_state(bytes([0x00] * 64))
    cal_ops = [_write_op(0, 32, 0x11111111), _write_op(1, 40, 0x22222222)]

    def boot_state(state, chain, generation):
        res = _ok_result()
        res["_read_set_observation"] = {
            "complete": True,
            "spans_by_region": {"nvm": ((0, 8),)},
            "has_recovery_trace": True,
            "final_state": state,
        }
        return res, []

    explorer = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0), ("write", 1)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        clock=FakeClock(),
        boot_state=boot_state,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        read_set_reuse=True,
        determinism_verified=True,
        read_tracking_complete=True,
        # Different setup key per cut index -> must NOT reuse!
        stimulus_setup_key=lambda s, chain, gen: (
            "setup",
            chain[0]["operation_index"] if chain else -1,
        ),
    )
    _, summary = explorer.run()
    assert summary["states_booted"] == 2
    assert summary["states_reused_by_read_set"] == 0


def test_deeper_cuts_preserve_reused_candidates_unread_bytes() -> None:
    """Gen-1 reused state preserves its own unread bytes so gen-2 fallback reading them still boots!"""
    initial = _make_state(bytes([0x00] * 64))
    # Cut 0 corrupts offset 32 (unread in gen 1); cut 1 corrupts offset 40 (unread in gen 1).
    # In gen 1, firmware reads [0..4) and writes recovery_op at offset 8 (value 0x55555555).
    # In gen 2 (when recovery write at offset 8 is interrupted!), firmware falls back and reads
    # offsets [32..44), which differ between cut-0's child and cut-1's child!
    cal_ops = [
        _write_op(0, 32, 0x11111111),
        _write_op(1, 40, 0x22222222),
    ]
    rec_op = _write_op(0, 8, 0x55555555)
    booted_generations = []

    def boot_state(state, chain, generation):
        booted_generations.append((generation, state.read("nvm", 32, 12)))
        if state.read("nvm", 8, 4) == b"\x00\x00\x00\x00":
            # Gen-1 path: reads [0..4) and [8..12), writes offset 8.
            post = state.write_many("nvm", [(8, b"\x55\x55\x55\x55")])
            res = _ok_result("success", "exec", probe={"path": "gen1"})
            res["_read_set_observation"] = {
                "complete": True,
                "spans_by_region": {"nvm": ((0, 4), (8, 4))},
                "written_spans_by_region": {"nvm": ((8, 4),)},
                "has_recovery_trace": True,
                "final_state": post,
            }
            return res, [rec_op]
        # Gen-2 fallback path: reads offset 8 AND fallback region [32..44)!
        fallback_bytes = state.read("nvm", 32, 12)
        outcome = "hard_fault" if fallback_bytes[8:12] != b"\x00\x00\x00\x00" else "success"
        res = _ok_result(outcome, "exec", probe={"fallback": fallback_bytes.hex()})
        res["_read_set_observation"] = {
            "complete": True,
            "spans_by_region": {"nvm": ((8, 4), (32, 12))},
            "has_recovery_trace": False,
            "final_state": state,
        }
        return res, []

    explorer = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0), ("write", 1)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        clock=FakeClock(),
        boot_state=boot_state,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="half",
        read_set_reuse={"enabled": True, "verify_every": 100},
        determinism_verified=True,
        read_tracking_complete=True,
        verify_read_set_reuse=lambda s, c, g, e: (
            boot_state(s, c, g)[0],
            boot_state(s, c, g)[1],
            s.write_many("nvm", [(8, b"\x55\x55\x55\x55")]) if g == 1 else s,
        ),
    )
    results, summary = explorer.run()

    # Gen 1: cut 0 booted, cut 1 reused by read-set (1 gen-1 boot, 1 gen-1 read-set reuse).
    # Gen 2: cut-0 child AND cut-1 child differ in [32..44) which gen 2 READS -> BOTH gen-2 children booted!
    # And cut-1's gen-2 child finds the hard_fault!
    assert summary["single_cut_states_booted"] == 1
    assert summary["states_reused_by_read_set"] == 1
    assert summary["deeper_cut_states_booted"] == 2
    assert summary["states_booted"] == 3
    assert any(r["boot_outcome"] == "hard_fault" for r in results)


def test_verification_mismatch_fails_closed() -> None:
    initial = _make_state(bytes([0x00] * 64))
    cal_ops = [_write_op(0, 32, 0x11111111), _write_op(1, 40, 0x22222222)]

    def boot_state(state, chain, generation):
        res = _ok_result("success", "exec", probe={"v": 1})
        res["_read_set_observation"] = {
            "complete": True,
            "spans_by_region": {"nvm": ((0, 8),)},
            "has_recovery_trace": True,
            "final_state": state,
        }
        return res, []

    def disagreeing_verify(state, chain, generation, donor_entry):
        # Real boot returns a different probe output (simulating unobserved read!).
        return _ok_result("success", "exec", probe={"v": 2}), [], state

    explorer = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0), ("write", 1)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        clock=FakeClock(),
        boot_state=boot_state,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        read_set_reuse={"enabled": True, "verify_every": 1},
        determinism_verified=True,
        read_tracking_complete=True,
        verify_read_set_reuse=disagreeing_verify,
    )
    with pytest.raises(RecoveryTraceMismatch) as exc_info:
        explorer.run()
    assert exc_info.value.kind == "recovery_state_read_set_mismatch"
    assert explorer.summary["read_set_reuse"]["verifications_failed"] == 1


def test_exact_vs_read_set_reuse_reported_separately_and_checkpoint_roundtrips() -> None:
    initial = _make_state(bytes([0x00] * 64))
    # Cut 0: writes 0x11111111 at 32 (unread) -> booted (donor).
    # Cut 1: writes 0x00000000 at 32 (in untouched mode, leaves state IDENTICAL to cut 0? Wait:
    # use untouched mode for exact reuse vs corrupted? Even simpler: cut 0 and cut 1 write 0x00000000
    # to offset 32 (exact same state in programmed mode!), cut 2 writes 0x22222222 to offset 40 (unread -> read-set reuse!).
    cal_ops = [
        _write_op(0, 32, 0x00000000),
        _write_op(1, 32, 0x00000000),
        _write_op(2, 40, 0x22222222),
    ]

    def boot_state(state, chain, generation):
        res = _ok_result("success", "exec", probe={"ok": True})
        res["_read_set_observation"] = {
            "complete": True,
            "spans_by_region": {"nvm": ((0, 8),)},
            "has_recovery_trace": True,
            "final_state": state,
        }
        return res, []

    def verify_boot(state, chain, generation, donor_entry):
        return _ok_result("success", "exec", probe={"ok": True}), [], state

    explorer = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0), ("write", 1), ("write", 2)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        clock=FakeClock(),
        boot_state=boot_state,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="programmed",
        read_set_reuse={"enabled": True, "verify_every": 10},
        determinism_verified=True,
        read_tracking_complete=True,
        verify_read_set_reuse=verify_boot,
    )
    _, summary = explorer.run()

    assert summary["states_computed"] == 3
    assert summary["states_booted"] == 1
    assert summary["states_reused"] == 2
    assert summary["states_reused_exact"] == 1
    assert summary["states_reused_by_read_set"] == 1

    # Verify audit_report completeness policy accepts balanced exact + read_set reuse.
    sweep_summary = {
        "recovery_state_search": {
            **summary,
            "first_cuts_out_of_range": 0,
            "first_cut_programs_out_of_range": 0,
            "first_cut_erases_out_of_range": 0,
        },
        "campaign_integrity": {"complete": True},
        "unclassified_findings": 0,
    }
    assert complete_state_search_policy_reason(sweep_summary) is None

    # Imbalanced exact + read_set reuse must fail completeness policy.
    bad = copy.deepcopy(sweep_summary)
    bad["recovery_state_search"]["states_reused_exact"] = 0
    assert "states_reused_exact" in (complete_state_search_policy_reason(bad) or "")

    # Failed read-set verification must fail completeness policy.
    bad_v = copy.deepcopy(sweep_summary)
    bad_v["recovery_state_search"]["read_set_reuse"]["verifications_failed"] = 1
    assert "verifications_failed" in (complete_state_search_policy_reason(bad_v) or "")

    # performance_budget.analyze_audit_report surfaces exact vs read-set metrics.
    analyzed = analyze_audit_report({
        "profile_name": "read_set_test",
        "elapsed_s": 5.0,
        "summary": {
            "runtime_sweep": {
                "recovery_state_search": summary,
            },
        },
        "runtime_sweep_results": [
            {"boot_outcome": "success", "recovery_state_search": {"generation": 1}},
        ],
    })
    assert analyzed["state_search"]["states_reused_exact"] == 1
    assert analyzed["state_search"]["states_reused_by_read_set"] == 1
    assert analyzed["state_search"]["read_set_reuse"]["hits"] == 1


def test_profile_loader_parses_read_set_reuse_config() -> None:
    cfg_bool = _parse_recovery_state_search({
        "enabled": True,
        "read_set_reuse": True,
    })
    assert cfg_bool.read_set_reuse_enabled is True
    assert cfg_bool.read_set_verify_every == 10
    assert cfg_bool.to_runtime_dict()["read_set_reuse"] == {
        "enabled": True,
        "verify_every": 10,
        "max_entries": 4096,
    }

    cfg_map = _parse_recovery_state_search({
        "enabled": True,
        "read_set_reuse": {"enabled": True, "verify_every": 5, "max_entries": 256},
    })
    assert cfg_map.read_set_reuse_enabled is True
    assert cfg_map.read_set_verify_every == 5
    assert cfg_map.read_set_max_entries == 256

    with pytest.raises(ProfileError, match="state_search.enabled"):
        _parse_recovery_state_search({"enabled": False, "read_set_reuse": True})

    with pytest.raises(ProfileError, match="verify_every"):
        _parse_recovery_state_search({
            "enabled": True,
            "read_set_reuse": {"enabled": True, "verify_every": 0},
        })


def test_read_set_reuse_checkpoint_and_restore_preserves_cache() -> None:
    initial = _make_state(bytes([0x00] * 64))
    cal_ops = [
        _write_op(0, 32, 0x11111111),
        _write_op(1, 40, 0x22222222),
        _write_op(2, 48, 0x33333333),
    ]
    boot_calls = []

    def boot_state(state, chain, generation):
        boot_calls.append(state.identity_hex())
        res = _ok_result("success", "exec", probe={"ok": True})
        res["_read_set_observation"] = {
            "complete": True,
            "spans_by_region": {"nvm": ((0, 8),)},
            "has_recovery_trace": True,
            "final_state": state,
        }
        return res, []

    def verify_boot(state, chain, generation, donor_entry):
        return _ok_result("success", "exec", probe={"ok": True}), [], state

    inputs = {"profile": "checkpoint-test"}
    # First run with max_new_states=1 boots cut 0 and stops? Wait: cut 1 & cut 2 do NOT need a boot!
    # So interrupt via wall time after cut 0 is booted and cut 1 is still pending, then resume.
    clock_state = {"now": 0.0}

    def tight_clock():
        return clock_state["now"]

    def boot_state_then_expire(state, chain, generation):
        res, ops = boot_state(state, chain, generation)
        clock_state["now"] = 12.0
        return res, ops

    exp1 = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0), ("write", 1), ("write", 2)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=10.0,
        clock=tight_clock,
        boot_state=boot_state_then_expire,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        read_set_reuse={"enabled": True, "verify_every": 10},
        determinism_verified=True,
        read_tracking_complete=True,
        verify_read_set_reuse=verify_boot,
    )
    _, summary1 = exp1.run()
    assert summary1["stopped_reason"] == "max_wall_time_s"
    assert summary1["states_booted"] == 1
    cp = exp1.checkpoint(inputs)
    assert cp is not None and "read_set_state" in cp

    # Resume in a fresh explorer: cut 1 and cut 2 must reuse cut 0 from restored ReadSetCache!
    exp2 = RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0), ("write", 1), ("write", 2)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        clock=FakeClock(),
        boot_state=boot_state,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        read_set_reuse={"enabled": True, "verify_every": 10},
        determinism_verified=True,
        read_tracking_complete=True,
        verify_read_set_reuse=verify_boot,
    )
    exp2.restore(cp, inputs)
    _, summary2 = exp2.run()
    assert summary2["stopped_reason"] == "complete"
    assert summary2["states_booted"] == 1
    assert summary2["states_reused_by_read_set"] == 2
    assert summary2["read_set_reuse"]["verifications_run"] == 1
    assert summary2["read_set_reuse"]["verifications_passed"] == 1
    assert len(boot_calls) == 1


def _build_sharded_read_set_fixture(*, order="breadth_first", shard_count=3, shard_index=None, max_cuts=3):
    """Run an unsharded or sharded search with read_set_reuse active and unread-byte fallback."""
    from audit_report import summarize_runtime_sweep
    from recovery_search_shard import ShardedRecoveryStateExplorer

    initial = _make_state(b"\x00" * 64)
    # 3 first cuts: cut 0 writes offset 0 (read byte); cuts 1 & 2 write unread
    # bytes at offset 16 (different values under corrupted mode).  Because
    # gen-1 only reads offset 0..4 (when offset 0 != 0xFF), cuts 1 & 2 reuse
    # cut 0 via read-set reuse while preserving their distinct offset-16 bytes!
    # Recovery writes offset 0 = 0xFF (creating gen-2 states whose offset 0 is
    # corrupted/0xFF so gen-2 triggers a fallback path that DOES read offset 16,
    # exposing distinct outcomes for preserved unread bytes!), plus additional
    # writes to unread offset 32 (so gen-2 states also hit shard-local read-set
    # reuse!).
    cal_ops = [
        _write_op(0, 0, 0x11111111, width=4),
        _write_op(1, 16, 0x22222222, width=4),
        _write_op(2, 16, 0x33333333, width=4),
    ]
    boot_calls = []

    def simulate(state, chain, generation, *, record_read_set=True):
        raw = state.materialize()["nvm"]
        w0 = int.from_bytes(raw[0:4], "little")
        w16 = int.from_bytes(raw[16:20], "little")
        if w0 == 0x11111111:
            # Gen-1 branch: only reads offset 0..4, writes offset 0 = 0xDEAD0001
            # and unread offset 32 = 0xAAAAAAAA / 0xBBBBBBBB.
            read_spans = [(0, 4)]
            ops = [
                _write_op(0, 0, 0xDEAD0001, width=4),
                _write_op(1, 32, 0xAAAAAAAA, width=4),
                _write_op(2, 32, 0xBBBBBBBB, width=4),
            ]
            outcome = "success"
            post_bytes = bytearray(raw)
            post_bytes[0:4] = (0xDEAD0001).to_bytes(4, "little")
            written_spans = [(0, 4)]
        else:
            # Gen-2 / fallback branch: reads BOTH offset 0..4 and offset 16..20!
            # Different unread offset-16 bytes from read-set-reused gen-1 parents
            # produce distinct outcomes here.
            read_spans = [(0, 4), (16, 4)]
            ops = [_write_op(0, 48, 0x44444444, width=4)] if generation < max_cuts else []
            outcome = "no_boot" if w16 != 0 else "success"
            post_bytes = bytearray(raw)
            written_spans = []
        res = _ok_result(outcome=outcome)
        final_state = _make_state(bytes(post_bytes))
        if record_read_set:
            res["_read_set_observation"] = {
                "complete": True,
                "spans_by_region": {"nvm": read_spans},
                "written_spans_by_region": {"nvm": written_spans},
                "has_recovery_trace": generation < max_cuts,
                "final_state_delta": compute_state_delta(
                    state,
                    final_state,
                    written_spans_by_region={"nvm": written_spans},
                ),
            }
        return res, ops, final_state

    def boot_state(state, chain, generation):
        boot_calls.append((generation, state.identity_hex()))
        res, ops, _ = simulate(state, chain, generation, record_read_set=True)
        return res, ops

    def verify_boot(state, chain, generation, _donor):
        res, ops, final_state = simulate(state, chain, generation, record_read_set=False)
        return res, ops, final_state

    kwargs = dict(
        initial_state=initial,
        calibration_operations=cal_ops,
        first_cuts=[("write", 0), ("write", 1), ("write", 2)],
        max_cuts=max_cuts,
        max_new_states=100,
        max_wall_time_s=60.0,
        clock=lambda: 0.0,
        boot_state=boot_state,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        cross_check_every=1,
        cross_check=lambda *_: {"matched": True},
        order=order,
        read_set_reuse={"enabled": True, "verify_every": 2},
        determinism_verified=True,
        read_tracking_complete=True,
        verify_read_set_reuse=verify_boot,
    )
    if shard_index is None:
        explorer = RecoveryStateExplorer(**kwargs)
        rows, summary = explorer.run()
        return rows, summary, len(boot_calls)

    explorer = ShardedRecoveryStateExplorer(
        shard_count=shard_count,
        shard_index=shard_index,
        **kwargs,
    )
    rows, summary = explorer.run()
    summary["first_cuts_out_of_range"] = 0
    summary["first_cut_programs_out_of_range"] = 0
    summary["first_cut_erases_out_of_range"] = 0
    summary["first_cuts_selected"] = 3
    summary["calibration_operations"] = 3
    if rows:
        rows[0]["recovery_state_search_summary"] = dict(summary)
    runtime = summarize_runtime_sweep(
        rows, expected_fault_points=1, expected_control_points=0
    )
    expect = {
        "control_outcome": "success",
        "should_find_issues": True,
        "mode": "regression",
    }
    report = {
        "state_search_shard": {
            **explorer.partition,
            "firmware_sha256": "1" * 64,
            "profile_sha256": "2" * 64,
            "tardigrade_revision": "3" * 40,
            "renode_version": "1.17.1",
            "report_context": {
                "expect": expect,
                "page_size": 4096,
                "slots": {},
                "planned_fault_types": ["rs"],
                "total_writes": 3,
                "calibration_point_coverage": {},
                "require_complete_state_search": True,
            },
        },
        "summary": {"runtime_sweep": runtime},
        "runtime_sweep_results": rows,
        "expect": expect,
        "profile": "sharded_read_set_model",
        "calibrated_writes": 3,
        "fault_points_tested": 1,
    }
    return report, summary, len(boot_calls)


@pytest.mark.parametrize("order", ["breadth_first", "write_site"])
def test_sharded_read_set_reuse_merges_with_unsharded_parity(order):
    """Item 80: shard-local ReadSetCache activates, preserves unread bytes, and merges cleanly."""
    from merge_state_search import merge_reports

    unsharded_rows, unsharded_summary, _ = _build_sharded_read_set_fixture(
        order=order, shard_index=None, max_cuts=3
    )
    assert unsharded_summary["read_set_reuse"]["active"] is True
    assert unsharded_summary["states_reused_by_read_set"] > 0

    shard_reports = []
    for idx in range(3):
        rep, shard_summary, _ = _build_sharded_read_set_fixture(
            order=order, shard_count=3, shard_index=idx, max_cuts=3
        )
        assert shard_summary["read_set_reuse"]["active"] is True
        assert shard_summary["read_set_reuse"]["refused_reason"] is None
        assert shard_summary["read_set_reuse"]["read_tracking_complete"] is True
        assert shard_summary["read_set_reuse"]["verifications_failed"] == 0
        shard_reports.append(rep)

    merged = merge_reports(shard_reports)
    merged_sweep = merged["summary"]["runtime_sweep"]
    merged_summary = merged_sweep["recovery_state_search"]

    assert merged_summary["complete"] is True
    assert merged_summary["stopped_reason"] == "complete"
    assert merged_summary["unique_states_seen"] == unsharded_summary["unique_states_seen"]
    assert merged_summary["states_reused"] == (
        merged_summary["states_reused_exact"] + merged_summary["states_reused_by_read_set"]
    )
    assert merged_summary["states_reused_by_read_set"] > 0
    assert merged_summary["read_set_reuse"]["active"] is True
    assert merged_summary["read_set_reuse"]["refused_reason"] is None
    assert merged_summary["read_set_reuse"]["read_tracking_complete"] is True
    assert merged_summary["read_set_reuse"]["hits"] == merged_summary["states_reused_by_read_set"]
    assert merged_summary["read_set_reuse"]["verifications_run"] >= 1
    assert (
        merged_summary["read_set_reuse"]["verifications_passed"]
        == merged_summary["read_set_reuse"]["verifications_run"]
    )
    assert merged_summary["read_set_reuse"]["verifications_failed"] == 0
    assert complete_state_search_policy_reason(
        {**merged_sweep, "unclassified_findings": 0}
    ) is None

    # Preserved unread bytes from read-set-reused gen-1 parents must surface the
    # exact same outcome for every reachable state identity and cut chain across
    # booted rows and read-set equivalent_chains (shard-local caches may boot a
    # donor on each shard that unsharded search reuses across shards).
    def _state_and_chain_outcomes(rs_rows):
        by_state = {}
        by_chain = {}
        for row in rs_rows:
            outcome = row["boot_outcome"]
            meta = row["recovery_state_search"]
            by_state[meta["state_identity"]] = outcome
            by_chain[meta["chain"]["text"]] = outcome
            for eq in meta.get("equivalent_chains") or ():
                if eq.get("state_identity"):
                    by_state[eq["state_identity"]] = outcome
                eq_chain = eq.get("chain") or eq
                if eq_chain.get("text"):
                    by_chain[eq_chain["text"]] = outcome
        return by_state, by_chain

    merged_rs_rows = [
        r for r in merged["runtime_sweep_results"] if r.get("fault_type") == "rs"
    ]
    unsharded_states, unsharded_chains = _state_and_chain_outcomes(unsharded_rows)
    merged_states, merged_chains = _state_and_chain_outcomes(merged_rs_rows)
    assert "no_boot" in unsharded_states.values()
    assert merged_states == unsharded_states
    assert merged_chains == unsharded_chains


def test_sharded_read_set_reuse_preserves_orthogonal_observability_diagnostics():
    """Item 80: sharding and plan_only never mask backend read-observability diagnostics."""
    from recovery_search_shard import ShardedRecoveryStateExplorer

    initial = _make_state(b"\x00" * 32)
    cal_ops = [_write_op(0, 0, 0x11111111, width=4)]
    untracked = [{"region": "nvm", "backend": "CustomNvmModel", "reason": "backend_lacks_read_tracking"}]

    # Sharded run with incomplete backend reports actual backend reason, not a sharding error.
    sharded = ShardedRecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        clock=lambda: 0.0,
        boot_state=lambda s, c, g: (_ok_result(), ()),
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        shard_count=4,
        shard_index=0,
        read_set_reuse=True,
        determinism_verified=True,
        read_tracking_complete=False,
        read_tracking_incomplete_reason="incomplete_read_tracking:region=nvm:backend_lacks_read_tracking",
        untracked_regions=untracked,
    )
    rs = sharded.summary["read_set_reuse"]
    assert rs["active"] is False
    assert rs["refused_reason"] == "incomplete_read_tracking:region=nvm:backend_lacks_read_tracking"
    assert rs["read_tracking_complete"] is False
    assert rs["untracked_regions"] == untracked

    # plan_only with incomplete backend still keeps read_tracking_complete and untracked_regions accurate.
    planned = ShardedRecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        clock=lambda: 0.0,
        boot_state=lambda s, c, g: (_ok_result(), ()),
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        shard_count=4,
        shard_index=0,
        plan_only=True,
        read_set_reuse=True,
        determinism_verified=True,
        read_tracking_complete=False,
        read_tracking_incomplete_reason="incomplete_read_tracking:region=nvm:backend_lacks_read_tracking",
        untracked_regions=untracked,
    )
    plan_rs = planned.summary["read_set_reuse"]
    assert plan_rs["active"] is False
    assert plan_rs["refused_reason"] == "unsupported_in_plan_or_replay_only"
    assert plan_rs["read_tracking_complete"] is False
    assert plan_rs["read_tracking_incomplete_reason"] == (
        "incomplete_read_tracking:region=nvm:backend_lacks_read_tracking"
    )
    assert plan_rs["untracked_regions"] == untracked


def test_persistent_ranges_parsing_and_immutable_code_digest(tmp_path):
    """Item 81 + XIP: memory.persistent_ranges parsing, complement spans, and fixed-code digest."""
    from profile_loader import _parse_memory, _validate_strict_memory, load_profile
    from read_set_reuse import (
        compute_complement_spans,
        compute_immutable_region_digest,
        format_byte_spans,
    )

    # 2 MiB mapped device: code 0x000000-0x1BFFFF, records 0x1C0000-0x1FFFFF.
    raw_mem = {
        "sram": {"start": 0x20000000, "end": 0x20020000},
        "slots": {
            "exec": {"base": 0x00000000, "size": 0x001C0000},
            "staging": {"base": 0x001C0000, "size": 0x00040000},
        },
        "persistent_ranges": [
            {"name": "records", "start": 0x001C0000, "end": 0x001FFFFF},
        ],
    }
    _validate_strict_memory(raw_mem, "memory")
    mem = _parse_memory(raw_mem)
    assert len(mem.persistent_ranges) == 1
    assert mem.persistent_ranges[0].base == 0x001C0000
    assert mem.persistent_ranges[0].size == 0x00040000
    assert mem.persistent_ranges[0].name == "records"

    # Half-open {base, size} form parses identically.
    raw_mem_bs = copy.deepcopy(raw_mem)
    raw_mem_bs["persistent_ranges"] = [
        {"base": 0x001C0000, "size": 0x00040000}
    ]
    mem_bs = _parse_memory(raw_mem_bs)
    assert (mem_bs.persistent_ranges[0].base, mem_bs.persistent_ranges[0].size) == (
        0x001C0000,
        0x00040000,
    )

    # Mixing (base, size) and (start, end) or overlapping ranges must fail closed.
    bad_mix = copy.deepcopy(raw_mem)
    bad_mix["persistent_ranges"] = [{"base": 0x1C0000, "size": 0x1000, "end": 0x1C0FFF}]
    with pytest.raises(ProfileError, match="not both"):
        _parse_memory(bad_mix)

    bad_overlap = copy.deepcopy(raw_mem)
    bad_overlap["persistent_ranges"] = [
        {"start": 0x1C0000, "end": 0x1D0000},
        {"start": 0x1D0000, "end": 0x1E0000},
    ]
    with pytest.raises(ProfileError, match="overlapping"):
        _parse_memory(bad_overlap)

    # Complement spans and immutable digest on a 2 MiB state.
    total_size = 0x200000
    observed_spans = ((0x1C0000, 0x40000),)
    assert format_byte_spans(observed_spans) == "1835008:262144"
    assert compute_complement_spans(total_size, observed_spans) == ((0, 0x1C0000),)

    base_bytes = bytearray(b"\xAA" * 0x1C0000 + b"\x00" * 0x40000)
    state_a = PersistentState.from_bytes(bytes(base_bytes), name="nvm", base_address=0x0)
    # Mutating inside the declared persistent records range keeps code digest identical.
    state_b = state_a.write_many("nvm", [(0x1C0010, b"\x12\x34\x56\x78")])
    # Mutating inside the immutable code range changes the digest immediately.
    state_code_mut = state_a.write_many("nvm", [(0x000100, b"\xFF")])
    # Marking an ECC uncorrectable word inside the immutable code range also changes the digest.
    state_code_ecc = PersistentState.from_bytes(
        bytes(base_bytes),
        name="nvm",
        base_address=0x0,
        uncorrectable_words=(("nvm", 0x000200),),
    )
    # Marking an ECC uncorrectable word inside the records range does NOT alter code digest.
    state_rec_ecc = PersistentState.from_bytes(
        bytes(base_bytes),
        name="nvm",
        base_address=0x0,
        uncorrectable_words=(("nvm", 0x1C0200),),
    )

    dig_a = compute_immutable_region_digest(state_a, "nvm", observed_spans, program_unit=16)
    dig_b = compute_immutable_region_digest(state_b, "nvm", observed_spans, program_unit=16)
    dig_code_mut = compute_immutable_region_digest(state_code_mut, "nvm", observed_spans, program_unit=16)
    dig_code_ecc = compute_immutable_region_digest(state_code_ecc, "nvm", observed_spans, program_unit=16)
    dig_rec_ecc = compute_immutable_region_digest(state_rec_ecc, "nvm", observed_spans, program_unit=16)

    assert dig_a == dig_b == dig_rec_ecc
    assert dig_code_mut != dig_a
    assert dig_code_ecc != dig_a

    # Verify read-set cache keyed by immutable code digest reuses unread record
    # differences while refusing reuse if code bytes differ.
    cache = ReadSetCache(program_unit=16)
    cache.record(
        donor_index=0,
        donor_state=state_a,
        stimulus_setup_key=("default", dig_a),
        spans_by_region={"nvm": ((0x1C0000, 16),)},
    )
    assert cache.lookup(state_b, ("default", dig_b)) is not None
    assert cache.lookup(state_code_mut, ("default", dig_code_mut)) is None

    # Verify robot_vars emits PERSISTENT_RANGES_B64 when memory.persistent_ranges is set.
    profile_path = tmp_path / "xip_profile.yaml"
    profile_path.write_text(
        """
schema_version: 1
name: xip-mram-test
platform: platforms/cortex_m0_self_update.repl
flash_backend: mramTracker
bootloader:
  elf: firmware/dummy.elf
  entry: 0x00000101
bootloader_region:
  base: 0x00000000
  size: 0x00010000
memory:
  sram:
    start: 0x20000000
    end: 0x20020000
  write_granularity: 16
  page_size: 4096
  slots:
    exec:
      base: 0x00010000
      size: 0x001B0000
    staging:
      base: 0x001C0000
      size: 0x00040000
  persistent_ranges:
    - name: records
      start: 0x001C0000
      end: 0x001FFFFF
images:
  exec: firmware/dummy.bin
  staging: firmware/dummy.bin
success_criteria:
  vtor_in_slot: exec
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  max_writes: 10
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      read_set_reuse: true
      snapshot_start: true
expect:
  control_outcome: success
""".lstrip(),
        encoding="utf-8",
    )
    prof = load_profile(profile_path)
    rvars = dict(item.split(":", 1) for item in prof.robot_vars(ROOT))
    assert "PERSISTENT_RANGES_B64" in rvars
    assert rvars["BOOTLOADER_REGION_BASE"] == "0x00000000"
    assert rvars["BOOTLOADER_REGION_SIZE"] == "0x00010000"
    import base64 as _b64
    import json as _json

    pr_decoded = _json.loads(_b64.b64decode(rvars["PERSISTENT_RANGES_B64"]).decode("utf-8"))
    assert pr_decoded == [{"base": 0x001C0000, "name": "records", "size": 0x00040000}]
    ss_decoded = _json.loads(_b64.b64decode(rvars["PHASE2_STATE_SEARCH_B64"]).decode("utf-8"))
    assert ss_decoded["bootloader_region"] == {"base": 0x0, "size": 0x00010000}
    assert ss_decoded["persistent_ranges"] == [
        {"base": 0x001C0000, "name": "records", "size": 0x00040000}
    ]


def test_subtract_byte_spans_edge_cases():
    """Item 122: subtract_byte_spans handles partial, multi-hole, cross-span, and boundary cuts."""
    from read_set_reuse import subtract_byte_spans

    assert subtract_byte_spans([], [(0, 16)]) == ()
    assert subtract_byte_spans([(0, 16)], []) == ((0, 16),)
    assert subtract_byte_spans([(0, 0x1000)], [(0, 0xFE0)]) == ((0xFE0, 32),)
    assert subtract_byte_spans([(0, 0x1000)], [(0, 0x400)]) == ((0x400, 0xC00),)
    # Cut spanning across two disjoint base spans.
    assert subtract_byte_spans([(0, 10), (20, 10)], [(5, 20)]) == ((0, 5), (25, 5))
    # Multiple holes inside one span, plus unsorted/overlapping inputs.
    assert subtract_byte_spans(
        [(50, 50), (0, 60)], [(90, 50), (10, 10), (30, 20)]
    ) == ((0, 10), (20, 10), (50, 40))
    # Full coverage yields empty.
    assert subtract_byte_spans([(10, 10)], [(0, 100)]) == ()
    # Adjacent non-overlapping cuts leave span intact.
    assert subtract_byte_spans([(10, 10)], [(0, 10), (20, 10)]) == ((10, 10),)


def test_multicycle_rewrite_then_readback_achieves_read_set_reuse_hits():
    """Item 122 Acceptance Test 3: in a 2-cycle recovery search where cycle 0 reads a
    32-byte header and overwrites a 4096-byte body unread, and cycle 1 reads the full
    repaired 4096-byte store back, sibling states differing only inside the overwritten
    unread body achieve read-set reuse hits and pass sampled verification (while states
    differing in the header or in untouched bytes first read on cycle 1 do not reuse)."""
    import ast
    from read_set_reuse import merge_byte_spans, subtract_byte_spans

    runtime_path = ROOT / "scripts" / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"), filename=str(runtime_path))
    merge_nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_merge_read_set_segments"
    ]
    assert len(merge_nodes) == 1
    ns = {
        "merge_byte_spans": merge_byte_spans,
        "subtract_byte_spans": subtract_byte_spans,
    }
    exec(
        compile(ast.Module(body=merge_nodes, type_ignores=[]), str(runtime_path), "exec"),
        ns,
        ns,
    )
    merge_segments = ns["_merge_read_set_segments"]

    # 8192-byte store:
    #   [0x0000..0x0FE0): 4064-byte primary body rewritten unread by cycle 0 when header != 0xA5A5A5A5
    #   [0x0FE0..0x1000): 32-byte header read by cycle 0
    #   [0x1000..0x1004): untouched-in-cycle-0 sentinel read for the first time in cycle 1
    initial = _make_state(b"\xFF" * 8192)
    cal_ops = [
        # Cuts 0..3 mutate distinct offsets inside the overwritten unread body [0x0000..0x0FE0).
        _write_op(0, 0x0000, 0x11111111, width=4),
        _write_op(1, 0x0100, 0x22222222, width=4),
        _write_op(2, 0x0200, 0x33333333, width=4),
        _write_op(3, 0x0300, 0x44444444, width=4),
        # Cut 4 mutates untouched byte [0x1000..0x1004) first read on cycle 1 while
        # header is still 0xFFFFFFFF (same cycle-0 repair path!) -> must NOT reuse donor!
        _write_op(4, 0x1000, 0xDEAD0001, width=4),
        # Cut 5 mutates the 32-byte header [0x0FE0..0x1000) -> must NOT reuse donor!
        _write_op(5, 0x0FE0, 0xA5A5A5A5, width=4),
        # Cut 6 runs after header=0xA5A5A5A5 is committed -> non-repair path!
        _write_op(6, 0x0400, 0x55555555, width=4),
    ]

    boot_calls = []
    verify_calls = []

    def simulate_two_cycle_boot(state, chain, generation, *, record_read_set=True):
        raw = bytearray(state.materialize()["nvm"])
        # Cycle 0: reads 32-byte header at [0x0FE0..0x1000).
        hdr = int.from_bytes(raw[0x0FE0:0x0FE4], "little")
        seg0_reads = [(0x0FE0, 32)]
        seg0_writes = []
        if hdr != 0xA5A5A5A5:
            # Header corrupt/uninitialized: overwrite entire [0x0000..0x0FE0) body unread
            # and write clean header magic.
            raw[0x0000:0x0FE0] = b"\x5A" * 0x0FE0
            raw[0x0FE0:0x0FE4] = (0xA5A5A5A5).to_bytes(4, "little")
            seg0_writes = [(0x0000, 0x0FE4)]
            c0_repaired = True
        else:
            c0_repaired = False

        # Cycle 1: reads entire 4096-byte region [0x0000..0x1000) AND untouched sentinel [0x1000..0x1004).
        body_sum = sum(raw[0x0000:0x0FE0])
        sentinel = int.from_bytes(raw[0x1000:0x1004], "little")
        seg1_reads = [(0x0000, 0x1004)]
        seg1_writes = []

        outcome = "no_boot" if sentinel != 0xFFFFFFFF else "success"
        res = _ok_result(outcome=outcome)
        res["semantic_state"] = {
            "repaired": c0_repaired,
            "body_sum": body_sum,
            "sentinel": sentinel,
        }
        final_state = _make_state(bytes(raw))

        if record_read_set:
            ok, merged_reads, merged_writes, reason = merge_segments([
                {
                    "cycle": 0,
                    "complete": True,
                    "read_spans": seg0_reads,
                    "written_spans": seg0_writes,
                },
                {
                    "cycle": 1,
                    "complete": True,
                    "read_spans": seg1_reads,
                    "written_spans": seg1_writes,
                },
            ])
            assert ok and reason is None
            res["_read_set_observation"] = {
                "complete": True,
                "spans_by_region": {"nvm": merged_reads},
                "written_spans_by_region": {"nvm": merged_writes},
                "has_recovery_trace": False,
                "final_state_delta": compute_state_delta(
                    state,
                    final_state,
                    written_spans_by_region={"nvm": merged_writes},
                ),
            }
        return res, [], final_state

    def boot_state(state, chain, generation):
        boot_calls.append(state.identity_hex())
        res, ops, _ = simulate_two_cycle_boot(state, chain, generation, record_read_set=True)
        return res, ops

    def verify_boot(state, chain, generation, _donor):
        verify_calls.append(state.identity_hex())
        return simulate_two_cycle_boot(state, chain, generation, record_read_set=False)

    explorer = RecoveryStateExplorer(
        initial_state=initial,
        calibration_operations=cal_ops,
        first_cuts=[("write", i) for i in range(len(cal_ops))],
        max_cuts=1,
        max_new_states=64,
        max_wall_time_s=60.0,
        clock=lambda: 0.0,
        boot_state=boot_state,
        flash_base=0x10100000,
        backend_kind="mram",
        torn_word_mode="corrupted",
        read_set_reuse={"enabled": True, "verify_every": 1},
        determinism_verified=True,
        read_tracking_complete=True,
        verify_read_set_reuse=verify_boot,
    )
    rows, summary = explorer.run()
    assert summary["stopped_reason"] == "complete"
    # Cuts 0..3 all hit the repair path where cycle 0 overwrote [0x0000..0x0FE0) unread,
    # so cuts 1, 2, 3 reuse cut 0's donor (at least 3 reuse hits)!
    assert summary["states_reused_by_read_set"] >= 3
    assert summary["read_set_reuse"]["verifications_run"] >= 3
    assert summary["read_set_reuse"]["verifications_passed"] >= 3
    assert summary["read_set_reuse"]["verifications_failed"] == 0
    # Cut 4 (same cycle-0 repair path, changed untouched cycle-1 sentinel -> no_boot)
    # and Cut 6 (changed header -> repaired=False) MUST NOT falsely reuse cut 0's donor!
    assert any(
        r["boot_outcome"] == "no_boot" and r.get("semantic_state", {}).get("repaired") is True
        for r in rows
    )
    assert any(
        r.get("semantic_state", {}).get("repaired") is False for r in rows
    )


def test_blind_overwrite_then_read_reuse_verifies_and_unmasked_pre_erase_prevents_false_reuse() -> None:
    """Item 131: blind overwrite + read-back excludes overwritten region from read_spans,
    enabling verified reuse hits (verifications_failed == 0), while an unmasked pre-erase
    check keeps the dependency in read_spans so differing states do not falsely reuse."""
    initial = _make_state(b"\xAA" * 0x400)
    cal_ops = [
        _write_op(0, 0x100, 0x11111111, 4),
        _write_op(1, 0x104, 0x22222222, 4),
        _write_op(2, 0x108, 0x33333333, 4),
        _write_op(3, 0x200, 0x44444444, 4),
    ]

    def run_explorer(unmasked_pre_erase_check: bool):
        def simulate_boot(state, _chain, _gen, *, record_read_set: bool):
            raw = bytearray(state.materialize()["nvm"])
            pre_erase_word = int.from_bytes(raw[0x100:0x104], "little")
            # Blindly overwrite 0x100..0x10F and read it back for verification.
            raw[0x100:0x110] = b"\x55" * 16
            readback = bytes(raw[0x100:0x110])
            # Always read control header at 0x000..0x004.
            header = int.from_bytes(raw[0x000:0x004], "little")
            # When unmasked_pre_erase_check is True, the recovery path also inspected
            # 0x100..0x103 BEFORE erasing it (changing semantic output based on pre-boot bits).
            sem = {
                "header": header,
                "readback_sum": sum(readback),
            }
            if unmasked_pre_erase_check:
                sem["pre_erase_word"] = pre_erase_word
            res = _ok_result(outcome="success", probe=sem)
            final_state = _make_state(bytes(raw))
            if record_read_set:
                # Blind overwrite of 0x100..0x10F masks subsequent readback of 0x100..0x10F.
                # Only 0x000..0x004 (plus 0x100..0x104 if unmasked pre-erase read occurred)
                # appears in read_spans.
                read_spans = [(0x000, 4)]
                if unmasked_pre_erase_check:
                    read_spans.append((0x100, 4))
                written_spans = [(0x100, 16)]
                res["_read_set_observation"] = {
                    "complete": True,
                    "spans_by_region": {"nvm": tuple(read_spans)},
                    "written_spans_by_region": {"nvm": tuple(written_spans)},
                    "has_recovery_trace": False,
                    "final_state_delta": compute_state_delta(
                        state,
                        final_state,
                        written_spans_by_region={"nvm": tuple(written_spans)},
                    ),
                }
            return res, [], final_state

        explorer = RecoveryStateExplorer(
            initial_state=initial,
            calibration_operations=cal_ops,
            first_cuts=[("write", i) for i in range(len(cal_ops))],
            max_cuts=1,
            max_new_states=32,
            max_wall_time_s=60.0,
            clock=lambda: 0.0,
            boot_state=lambda s, c, g: simulate_boot(s, c, g, record_read_set=True)[:2],
            flash_base=0x10100000,
            backend_kind="mram",
            torn_word_mode="corrupted",
            read_set_reuse={"enabled": True, "verify_every": 1},
            determinism_verified=True,
            read_tracking_complete=True,
            verify_read_set_reuse=lambda s, c, g, _d: simulate_boot(
                s, c, g, record_read_set=False
            ),
        )
        return explorer.run()

    # Positive: blind overwrite + read-back excludes 0x100..0x10F -> cuts 1, 2, 3 reuse cut 0!
    rows_masked, summary_masked = run_explorer(unmasked_pre_erase_check=False)
    assert summary_masked["stopped_reason"] == "complete"
    assert summary_masked["states_reused_by_read_set"] == 3
    assert summary_masked["read_set_reuse"]["verifications_run"] == 3
    assert summary_masked["read_set_reuse"]["verifications_passed"] == 3
    assert summary_masked["read_set_reuse"]["verifications_failed"] == 0

    # Negative: unmasked pre-erase read keeps 0x100..0x104 in read_spans ->
    # cut 0 (corrupted 0x100..0x104) differs from cuts 1..3 (committed 0x11111111 at 0x100..0x104),
    # so cut 1 MUST execute cleanly while cuts 2 and 3 reuse cut 1, with zero verification failures!
    rows_unmasked, summary_unmasked = run_explorer(unmasked_pre_erase_check=True)
    assert summary_unmasked["stopped_reason"] == "complete"
    assert summary_unmasked["states_reused_by_read_set"] == 2
    assert summary_unmasked["read_set_reuse"]["verifications_run"] == 2
    assert summary_unmasked["read_set_reuse"]["verifications_passed"] == 2
    assert summary_unmasked["read_set_reuse"]["verifications_failed"] == 0
    seen_pre_words = {r["semantic_state"]["pre_erase_word"] for r in rows_unmasked}
    assert 0x11111111 in seen_pre_words and len(seen_pre_words) == 2
