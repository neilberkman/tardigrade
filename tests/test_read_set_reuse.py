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
