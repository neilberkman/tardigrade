# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for snapshot-before-first-persistent-read boot starts (Item 71)."""

import copy
import hashlib
import json
import os
import sys
import unittest
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from test_runtime_fault_sweep_loader import with_provisioning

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


@pytest.fixture(scope="module")
def snapshot_runtime():
    from test_runtime_fault_sweep_loader import load_runtime_symbols

    return load_runtime_symbols({
        "_capture_pre_first_read_snapshot", "_capture_followup_pre_first_read_snapshot",
        "_snapshot_capture_preflight", "_snapshot_capture_refusal",
        "_observe_snapshot_boot", "_probe_and_capture_pre_first_read_snapshot",
        "_evaluate_snapshot_start_safety", "_resolve_snapshot_start_address",
        "_first_persistent_read_target", "_begin_first_persistent_read_observation",
        "_stop_first_persistent_read_observation", "_maybe_record_xip_first_read",
        "_apply_observed_persistent_ranges", "_active_observed_persistent_ranges",
        "fmt_u32", "as_int",
    }, {
        "hashlib": hashlib, "json": json, "contextmanager": contextmanager,
        "format_earliest_read": format_earliest_read,
        "_enumerate_machine_peripherals": lambda: [],
        "_hash_bypass_active": False, "_recovery_zero_vector_guard": False,
        "_recovery_tracking_start": lambda: 0,
        "reset_nvmc_for_recovery": lambda **kwargs: None,
        "_clear_mram_uncorrectable_words": lambda: None,
        "_restore_mram_uncorrectable_offsets": lambda offsets: None,
        "_clear_mram_uncorrectable_read_log": lambda: None,
        "to_clr_bytes": bytes, "get_machine_snapshot_path": str, "log": lambda msg: None,
        "phase2_time_slice": "0.05", "phase2_wall_timeout_s": 60,
    })


@pytest.mark.parametrize("followup", [False, True], ids=["cold", "followup"])
@pytest.mark.parametrize("event,reason", [
    ("immediate", None),
    ("hook", None),
    ("read", "persistent_read_before_snapshot_point"),
    ("write", "persistent_write_before_snapshot_point"),
    ("erase", "persistent_write_before_snapshot_point"),
    ("stimulus", "stimulus_delivered_before_snapshot_point"),
    ("stall", "snapshot_point_not_reached"),
    ("watchdog", "snapshot_capture_runfor_error"),
    ("probe_stall", "no_persistent_read_observed"),
    ("probe_watchdog", "snapshot_probe_runfor_error"),
])
def test_pre_first_read_capture(snapshot_runtime, followup, event, reason):
    observer = _FakeObserver(observed=False)
    target_pc = observer.PC
    cpu = SimpleNamespace(ExecutedInstructions=0)
    hooks = {}
    cpu.AddHook = hooks.__setitem__

    def remove_hook(pc, callback):
        assert hooks.pop(pc) is callback

    cpu.RemoveHook = remove_hook
    cpu.RemoveAllHooks = hooks.clear
    cpu.ClearHookAtBlockBegin = lambda: None
    cpu.GetRegisterUnsafe = lambda reg: cpu.pc
    elapsed = SimpleNamespace(TotalMicroseconds=0)

    class Machine(dict):
        ElapsedVirtualTime = SimpleNamespace(TimeElapsed=elapsed)

        def Pause(self):
            assert events[-1] == "stop"

    machine = Machine({"sysbus.cpu": cpu})
    events = []
    stimulus = ["previous boot"] if followup else []
    saved = []
    slices = []
    label = "followup_snapshot" if followup else "snapshot"

    def restore(flash):
        cpu.pc = target_pc if event == "immediate" else target_pc - 4
        cpu.ExecutedInstructions = 0

    def begin(cpu_ref):
        observer.Observed = False
        events.append("observe")

    def run_slice(cpu_ref, duration, timeout, label):
        slices.append((label, duration))
        elapsed.TotalMicroseconds += 1
        if label.endswith("_probe"):
            if event == "probe_watchdog":
                return "watchdog"
            if event != "probe_stall":
                observer.Observed = True
            return None
        if event == "watchdog":
            return "watchdog"
        if event == "stall":
            return None
        cpu_ref.ExecutedInstructions += 1
        cpu_ref.pc = target_pc
        if event == "read":
            observer.Observed = True
        if event == "stimulus":
            stimulus.append("current boot")
        hooks[target_pc](cpu_ref, target_pc)

    def start_coverage(cpu_ref, label):
        events.append(label)
        return object()

    def stop_coverage(cpu_ref, session, stop_status):
        events.append("coverage stopped")
        stop_status["recovery_coverage"] = session

    device = SimpleNamespace(
        ReadObserver=observer, BeginFirstReadObservation=begin,
        StopFirstReadObservation=lambda: events.append("stop"),
    )
    ns = snapshot_runtime
    ns.update(
        monitor=SimpleNamespace(Machine=machine), bus=SimpleNamespace(GetCPUs=lambda: [cpu]),
        backend={"kind": "mram", "data": device}, stimulus=SimpleNamespace(report=lambda: stimulus),
        _time=SimpleNamespace(time=lambda: len(slices)), restore_flash_and_boot=restore,
        _run_for_with_watchdog=run_slice, save_machine_snapshot=saved.append,
        get_total_writes=lambda: int(event == "write"), get_total_erases=lambda: int(event == "erase"),
        _start_recovery_coverage_boot=start_coverage, _stop_recovery_coverage_boot=stop_coverage,
    )
    state = _make_state(0x11)
    cfg = _parse_recovery_state_search({"enabled": True, "snapshot_start": True}).to_runtime_dict()
    if followup:
        result = ns["_capture_followup_pre_first_read_snapshot"](
            (), state.materialize()["nvm"], [], 1, (), 1, cfg["snapshot_start"], state
        )
    else:
        result = ns["_capture_pre_first_read_snapshot"]((), state, (), 1, cfg["snapshot_start"])

    expected = ["observe", "stop"]
    probe_count = 3 if event == "probe_stall" else 1
    capture_count = 3 if event == "stall" else 1
    if event == "immediate" or event.startswith("probe_"):
        capture_count = 0
    durations = ["0.0001", "0.0005", "0.002"]
    assert slices == (
        [(label + "_probe", s) for s in durations[:probe_count]]
        + [(label + "_capture", s) for s in durations[:capture_count]]
    )
    if not event.startswith("probe_"):
        expected += ["observe"]
        if not followup:
            expected += ["snapshot_capture", "coverage stopped"]
        expected += ["stop"]
    assert events == expected
    assert not hooks
    assert result["capture_wall_s"] == len(slices)
    assert result["ok"] is (reason is None)
    if reason:
        assert result["refused_reason"] == reason
        assert result["earliest_read"] == (format_earliest_read(observer) if event == "read" else None)
        assert not saved
    else:
        assert saved == [result["path"]]
        assert result["pc"] == result["target_pc"] == ns["fmt_u32"](target_pc)
        assert result["boot_entry_hits"] == result["instructions"] == int(event == "hook")
        assert result["virtual_us"] == capture_count
        if followup:
            assert "pre_snapshot_coverage" not in result
        else:
            assert result["pre_snapshot_coverage"] is not None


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
            {
                "enabled": True,
                "address": None,
                "verify_every": 10,
                "followup_cycles": True,
            },
        )

        cfg_c0_only = _parse_recovery_state_search({
            "enabled": True,
            "snapshot_start": {"enabled": True, "followup_cycles": False},
        })
        self.assertFalse(cfg_c0_only.snapshot_start_followup_cycles)
        self.assertFalse(cfg_c0_only.to_runtime_dict()["snapshot_start"]["followup_cycles"])
        with self.assertRaises(ProfileError):
            _parse_recovery_state_search({
                "enabled": True,
                "snapshot_start": {"enabled": True, "followup_cycles": "yes"},
            })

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
            "cross_checks_run": 1,
            "cross_checks_passed": 1,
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

        # Failed verification is rejected even when fallback_to_cold=True because
        # unverified snapshot-started boots preceded the mismatch.
        fell_back = copy.deepcopy(search)
        fell_back["snapshot_start"]["verifications_failed"] = 1
        fell_back["snapshot_start"]["fallback_to_cold"] = True
        fell_back["snapshot_start"]["active"] = False
        err_fb = complete_state_search_policy_reason(
            _summary_for(fell_back), allow_empty_corpus=True
        )
        self.assertIsNotNone(err_fb)
        self.assertIn("snapshot_start.verifications_failed", err_fb)

        # Failed verification WITHOUT fallback_to_cold=True is also rejected.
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

    def test_snapshot_restore_holds_stimulus_reruns_setup_script_and_requeues_declarative_frames(self):
        import ast
        import time

        runtime_path = os.path.join(SCRIPTS_DIR, "run_runtime_fault_sweep.py")
        with open(runtime_path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=runtime_path)
        wanted = {
            "_begin_boot_tree",
            "_requeue_recovery_declarative_stimulus",
            "_run_active_recovery_setup_script_for_snapshot",
            "_restore_pre_first_read_snapshot_state",
        }
        selected = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]
        self.assertEqual({node.name for node in selected}, wanted)

        events = []

        class _FakeStimulus(object):
            def __init__(self):
                self.hold_depth = 0

            def clear(self):
                events.append("stimulus.clear")
                self.hold_depth = 0

            def hold_delivery(self):
                self.hold_depth += 1
                events.append(("stimulus.hold_delivery", self.hold_depth))

            def release_delivery(self):
                self.hold_depth -= 1
                events.append(("stimulus.release_delivery", self.hold_depth))

            def after_machine_reset(self):
                events.append(("stimulus.after_machine_reset", self.hold_depth))

        class _FakeSnapCPU(object):
            def __init__(self):
                self.IsHalted = True

        fake_cpu = _FakeSnapCPU()
        fake_monitor = type("FakeMon", (), {"Machine": {"sysbus.cpu": fake_cpu},
                                           'Parse': lambda self, command: None})()
        stim = _FakeStimulus()
        ns = {
            "_time": time,
            "monitor": fake_monitor,
            'backend': {'data': object()},
            "_phase_setup_runs": set(),
            "_declarative_stimulus_runs": set(),
            "stimulus": stim,
            "update_sequence_enabled": True,
            "update_sequence_fault_phase": {
                "name": "fault_phase",
                "setup_script": "examples/custom_uart_setup.resc",
                "stimulus_frames": [{"peripheral": "usart0", "frames": ["aa"]}],
            },
            "setup_script": "base.resc",
            "declarative_stimulus_frames": [],
            "power_domain": None,
            "_defer_stimulus_after_machine_reset": False,
            "load_machine_snapshot": lambda path: events.append(
                ("load_machine_snapshot", path, ns["_defer_stimulus_after_machine_reset"], stim.hold_depth)
            ),
            "_overlay_persistent_state_on_loaded_machine": lambda *_a, **_k: events.append(
                ("overlay", stim.hold_depth)
            ),
            "_queue_declarative_stimulus_frames": lambda key="profile": events.append(
                ("queue_declarative", key, list(ns["declarative_stimulus_frames"]), stim.hold_depth)
            ),
            "apply_boundary_setup_environment": lambda: events.append("apply_boundary_env"),
            "_export_boot_role_to_monitor": lambda: events.append("export_boot_role"),
            "_include_phase_setup": lambda path, phase_key: events.append(
                ("include_phase_setup", path, phase_key, stim.hold_depth)
            ),
        }
        exec(compile(ast.Module(body=with_provisioning(selected), type_ignores=[]), runtime_path, "exec"), ns, ns)

        ns["_begin_boot_tree"](hold_delivery=True)
        detail = ns["_restore_pre_first_read_snapshot_state"](
            {"path": "/tmp/pre_first_read.save"},
            b"\x01\x02",
            [],
            state_bytes=b"\x01\x02",
        )
        stim.release_delivery()
        stim.after_machine_reset()

        self.assertEqual(detail["shell_mode"], "pre_first_read_snapshot")
        self.assertFalse(fake_cpu.IsHalted)
        self.assertEqual(ns["_current_boot_reset_kind"], "power_loss")
        self.assertFalse(ns["_defer_stimulus_after_machine_reset"])
        self.assertEqual(stim.hold_depth, 0)
        # Verify exact ordering: load (with deferred reset & hold) -> overlay -> requeue declarative -> setup script -> release -> after_machine_reset.
        load_idx = next(i for i, e in enumerate(events) if isinstance(e, tuple) and e[0] == "load_machine_snapshot")
        overlay_idx = next(i for i, e in enumerate(events) if isinstance(e, tuple) and e[0] == "overlay")
        requeue_idx = next(i for i, e in enumerate(events) if isinstance(e, tuple) and e[0] == "queue_declarative")
        setup_idx = next(i for i, e in enumerate(events) if isinstance(e, tuple) and e[0] == "include_phase_setup")
        final_after_idx = max(i for i, e in enumerate(events) if isinstance(e, tuple) and e[0] == "stimulus.after_machine_reset")
        self.assertLess(load_idx, overlay_idx)
        self.assertLess(overlay_idx, requeue_idx)
        self.assertLess(requeue_idx, setup_idx)
        self.assertLess(setup_idx, final_after_idx)
        self.assertEqual(events[load_idx], ("load_machine_snapshot", "/tmp/pre_first_read.save", True, 2))
        self.assertEqual(events[setup_idx], ("include_phase_setup", "examples/custom_uart_setup.resc", "profile", 2))
        self.assertEqual(events[requeue_idx][1], "fault_phase")
        self.assertEqual(events[final_after_idx], ("stimulus.after_machine_reset", 0))

    def test_snapshot_safety_gate_refuses_secondary_peripherals_otp_multi_cpu_and_dma(self):
        import ast

        runtime_path = os.path.join(SCRIPTS_DIR, "run_runtime_fault_sweep.py")
        with open(runtime_path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=runtime_path)
        wanted = {"_evaluate_snapshot_start_safety", "_overlay_persistent_state_on_loaded_machine"}
        selected = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]
        self.assertEqual({node.name for node in selected}, wanted)

        class _FakeType(object):
            def __init__(self, name, full_name=None):
                self.Name = name
                self.FullName = full_name or ("Antmicro.Renode.Peripherals." + name)

        class _FakePeriph(object):
            def __init__(self, name, full_name=None):
                self._type = _FakeType(name, full_name)
                self.AliasTarget = None

            def GetType(self):
                return self._type

        class _FakeBus(object):
            def __init__(self, cpus):
                self._cpus = cpus

            def GetCPUs(self):
                return list(self._cpus)

        primary = _FakePeriph("MRAMMemory")
        obs = _FakeObserver(observed=False)

        def _eval_with(peripherals=None, cpus=None, state=None, otp_dev=None):
            ns = {
                "_first_persistent_read_target": lambda: (primary, obs, True, None),
                "bus": _FakeBus(cpus if cpus is not None else ["cpu0"]),
                "_enumerate_machine_peripherals": lambda: (
                    list(peripherals) if peripherals is not None else [("sysbus.mram", primary)]
                ),
                "_same_peripheral": lambda a, b: a is b,
                "backend": {"kind": "mram", "data": primary, "otp": otp_dev},
                "flash_timing_active": False,
                "flash_timing_peripheral": None,
            }
            exec(compile(ast.Module(body=with_provisioning(selected), type_ignores=[]), runtime_path, "exec"), ns, ns)
            return ns["_evaluate_snapshot_start_safety"](state)

        # Clean single-CPU single-MRAM target passes.
        ok, reason = _eval_with(state=_make_state(0x11))
        self.assertTrue(ok)
        self.assertIsNone(reason)

        # Secondary persistent peripheral (OTPMemory, secondary NVMemory, SPINORFlash).
        for ptype in ("OTPMemory", "NVMemory", "SPINORFlash", "I2CEEPROM", "CFIFlash"):
            sec = _FakePeriph(ptype)
            ok, reason = _eval_with(
                peripherals=[("sysbus.mram", primary), ("sysbus.sec", sec)],
                state=_make_state(0x11),
            )
            self.assertFalse(ok)
            self.assertIn("untracked_persistent_peripheral", reason)

        # Declared backend OTP peripheral refused.
        ok, reason = _eval_with(state=_make_state(0x11), otp_dev=_FakePeriph("CustomOTP"))
        self.assertFalse(ok)
        self.assertEqual(reason, "untracked_persistent_peripheral:otp")

        # Multi-CPU refused.
        ok, reason = _eval_with(cpus=["cpu0", "cpu1"], state=_make_state(0x11))
        self.assertFalse(ok)
        self.assertEqual(reason, "multi_cpu_unobserved")

        # DMA bus master refused.
        dma = _FakePeriph("STM32DMA", "Antmicro.Renode.Peripherals.DMA.STM32DMA")
        ok, reason = _eval_with(
            peripherals=[("sysbus.mram", primary), ("sysbus.dma1", dma)],
            state=_make_state(0x11),
        )
        self.assertFalse(ok)
        self.assertIn("non_cpu_bus_master", reason)

        # Non-nvm persistent region or persistent_values in sample_state refused.
        st_pv = PersistentState.from_bytes(
            bytearray(64), name="nvm", base_address=0x10100000, persistent_values={"otp": "0102"}
        )
        ok, reason = _eval_with(state=st_pv)
        self.assertFalse(ok)
        self.assertEqual(reason, "untracked_persistent_values")

        # Custom ArrayMemory XIP peripheral overlapping bootloader_entry is refused,
        # whereas non-XIP ArrayMemory MMIO stubs (e.g. ficr/clock) are allowed.
        class _FakeRange(object):
            def __init__(self, start, end):
                self.StartAddress = start
                self.EndAddress = end

        class _FakeReg(object):
            def __init__(self, start, end):
                self.Range = _FakeRange(start, end)

        class _FakeTypeChain(object):
            def __init__(self, name, full_name, base_type=None):
                self.Name = name
                self.FullName = full_name
                self.BaseType = base_type

        class _FakeArrayPeriph(object):
            def __init__(self, name, full_name, base_type=None):
                self._type = _FakeTypeChain(name, full_name, base_type)
                self.AliasTarget = None

            def GetType(self):
                return self._type

        class _FakeRegBus(_FakeBus):
            def __init__(self, cpus, regs_by_periph):
                super().__init__(cpus)
                self._regs = regs_by_periph

            def GetRegistrationPoints(self, periph):
                return self._regs.get(id(periph), [])

        am_base = _FakeTypeChain("ArrayMemory", "Antmicro.Renode.Peripherals.Memory.ArrayMemory")
        boot_rom_xip = _FakeArrayPeriph("BootRomStub", "Antmicro.Renode.Peripherals.Memory.BootRomStub", am_base)
        mmio_stub = _FakeArrayPeriph("ArrayMemory", "Antmicro.Renode.Peripherals.Memory.ArrayMemory", None)

        ns_xip = {
            "_first_persistent_read_target": lambda: (primary, obs, True, None),
            "bus": _FakeRegBus(["cpu0"], {id(boot_rom_xip): [_FakeReg(0x10000000, 0x10000FFF)]}),
            "_enumerate_machine_peripherals": lambda: [("sysbus.mram", primary), ("sysbus.boot", boot_rom_xip)],
            "_same_peripheral": lambda a, b: a is b,
            "backend": {"kind": "mram", "data": primary, "otp": None},
            "bootloader_entry": 0x10000000,
            "slot_ranges": {"exec": (0x10100000, 0x10102000)},
            "flash_timing_active": False,
            "flash_timing_peripheral": None,
        }
        exec(compile(ast.Module(body=with_provisioning(selected), type_ignores=[]), runtime_path, "exec"), ns_xip, ns_xip)
        ok, reason = ns_xip["_evaluate_snapshot_start_safety"](_make_state(0x11))
        self.assertFalse(ok)
        self.assertEqual(reason, "array_memory_xip_snapshot_unsafe:sysbus.boot:BootRomStub")

        # Non-XIP ArrayMemory stub at 0x40000000 (clock/ficr) stays allowed!
        ns_mmio = dict(ns_xip)
        ns_mmio["bus"] = _FakeRegBus(["cpu0"], {id(mmio_stub): [_FakeReg(0x40000000, 0x40000FFF)]})
        ns_mmio["_enumerate_machine_peripherals"] = lambda: [("sysbus.mram", primary), ("sysbus.clock", mmio_stub)]
        exec(compile(ast.Module(body=with_provisioning(selected), type_ignores=[]), runtime_path, "exec"), ns_mmio, ns_mmio)
        ok, reason = ns_mmio["_evaluate_snapshot_start_safety"](_make_state(0x11))
        self.assertTrue(ok)
        self.assertIsNone(reason)

        # Defense-in-depth: overlay restores pending OTP snapshot if present.
        otp_restored = []

        class _FakeOtp(object):
            def TestRestore(self, snap):
                otp_restored.append(snap)
                self.snapshot = snap

            def TestSnapshot(self):
                return self.snapshot

        class _FakeMram(object):
            def RestoreSnapshotRaw(self, raw):
                self.snapshot = raw

            def ReadBytes(self, offset, count):
                return self.snapshot[offset:offset + count]

        ns_ov = {
            "backend": {"kind": "mram", "data": _FakeMram(), "otp": _FakeOtp()},
            "_clear_mram_uncorrectable_words": lambda: None,
            "_restore_mram_uncorrectable_offsets": lambda _m: None,
            "_pending_recovery_otp_snapshot": b"\xAA\xBB",
        }
        exec(compile(ast.Module(body=with_provisioning(selected), type_ignores=[]), runtime_path, "exec"), ns_ov, ns_ov)
        ns_ov["_overlay_persistent_state_on_loaded_machine"](b"\x00" * 16, [])
        self.assertEqual(otp_restored, [b"\xAA\xBB"])
        self.assertNotIn("_pending_recovery_otp_snapshot", ns_ov)

    def test_verification_wall_s_tracked_and_merged_across_workers_and_shards(self):
        from concurrent_state_search import _merge_worker_snapshot_summaries
        from merge_state_search import _merge_snapshot_start_summaries

        mgr = SnapshotBootManager(enabled=True, verify_every=2)
        mgr.capture_or_get(
            ("v1",),
            lambda _vk: {
                "ok": True,
                "mode": "auto",
                "path": "/tmp/s.save",
                "pc": "0x10000300",
                "virtual_us": 10.0,
                "instructions": 12,
                "capture_wall_s": 0.4,
            },
        )
        st = _make_state(0x33)
        mgr.verify_against_cold_boot(
            snapshot_result=_sample_result(),
            snapshot_operations=(),
            snapshot_final_state=st,
            cold_result=_sample_result(),
            cold_operations=(),
            cold_final_state=st,
            check_operations=False,
            verification_wall_s=1.25,
        )
        mgr.note_verification_wall(0.75)
        summary = mgr.summary()
        self.assertAlmostEqual(summary["verification_wall_s"], 2.0, places=6)

        merged_w = _merge_worker_snapshot_summaries([summary, copy.deepcopy(summary)])
        self.assertAlmostEqual(merged_w["capture_wall_s"], 0.8, places=6)
        self.assertAlmostEqual(merged_w["verification_wall_s"], 4.0, places=6)

        merged_s = _merge_snapshot_start_summaries([
            {"snapshot_start": summary},
            {"snapshot_start": copy.deepcopy(summary)},
        ])
        self.assertAlmostEqual(merged_s["capture_wall_s"], 0.8, places=6)
        self.assertAlmostEqual(merged_s["verification_wall_s"], 4.0, places=6)

    def test_followup_snapshot_capture_verification_fallback_and_policy(self):
        from concurrent_state_search import _merge_worker_snapshot_summaries
        from merge_state_search import _merge_snapshot_start_summaries
        from stimulus import StimulusAPI

        # Test StimulusAPI snapshot_state / restore_state round-trip.
        delivered = []
        api = StimulusAPI(
            peripheral_resolver=lambda _name: delivered.append,
            hook_installer=lambda sym, cb: (sym, cb),
            hook_remover=lambda _tok: None,
            boot_index_provider=lambda: 0,
            reset_kind_provider=lambda: "power_on",
        )
        api.queue_frame("uart", b"a", boot_index=1, idle_symbol="idle", quiet_gap=1)
        api.begin_machine_reset("warm")
        saved = api.snapshot_state()
        api.after_machine_reset()
        api.queue_frame("uart", b"extra", boot_index=1)
        self.assertEqual(delivered, [b"extra"])
        api.restore_state(saved)
        self.assertTrue(api.reset_pending)
        self.assertEqual(api.report(), [])
        self.assertEqual(len(api._queued), 1)

        # Test SnapshotBootManager follow-up cycle capture, verification, and fallback.
        mgr = SnapshotBootManager(enabled=True, verify_every=2, followup_cycles=True)
        fu_snap = mgr.capture_or_get_followup(
            ("followup", 1, ("v1",)),
            lambda _vk: {
                "ok": True,
                "mode": "auto",
                "path": "/tmp/fu.save",
                "pc": "0x10000310",
                "virtual_us": 8.0,
                "instructions": 10,
                "capture_wall_s": 0.3,
            },
        )
        self.assertIsNotNone(fu_snap)
        self.assertIsNotNone(mgr.get_followup_snapshot(("followup", 1, ("v1",))))
        self.assertEqual(mgr.note_followup_snapshot_boot(), 1)
        self.assertTrue(mgr.should_verify_followup_boot(1))
        self.assertFalse(mgr.should_verify_followup_boot(2))

        cyc_ok = {
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": None,
            "infrastructure_error": False,
            "reset_kind": "warm",
            "semantic_state": {"live": 3},
            "stimulus_events": [{"id": 1, "status": "delivered"}],
        }
        v_ok = mgr.verify_followup_against_cold_boot(
            snapshot_cycle=cyc_ok,
            snapshot_final_bytes=b"\x01\x02",
            snapshot_final_marks=[4],
            cold_cycle=copy.deepcopy(cyc_ok),
            cold_final_bytes=b"\x01\x02",
            cold_final_marks=[4],
            cycle_index=1,
            verification_wall_s=0.5,
        )
        self.assertTrue(v_ok["matched"])
        self.assertTrue(mgr.followup_active)
        self.assertFalse(mgr.followup_fallback_to_cold)

        # Mismatch in follow-up persistent state falls back follow-up cycles to cold.
        v_bad = mgr.verify_followup_against_cold_boot(
            snapshot_cycle=cyc_ok,
            snapshot_final_bytes=b"\x01\x99",
            snapshot_final_marks=[4],
            cold_cycle=copy.deepcopy(cyc_ok),
            cold_final_bytes=b"\x01\x02",
            cold_final_marks=[4],
            cycle_index=1,
            verification_wall_s=0.4,
        )
        self.assertFalse(v_bad["matched"])
        self.assertTrue(mgr.followup_fallback_to_cold)
        self.assertFalse(mgr.followup_active)
        self.assertFalse(mgr.should_use_followup_snapshot(("followup", 1, ("v1",))))

        s = mgr.summary()
        self.assertEqual(s["scope"], "cycle_0_and_followup")
        self.assertTrue(s["followup_cycles_enabled"])
        self.assertEqual(s["followup_snapshot_boots"], 1)
        self.assertEqual(s["followup_verifications_run"], 2)
        self.assertEqual(s["followup_verifications_passed"], 1)
        self.assertEqual(s["followup_verifications_failed"], 1)
        self.assertAlmostEqual(s["capture_wall_s"], 0.3, places=6)
        self.assertAlmostEqual(s["verification_wall_s"], 0.9, places=6)
        self.assertIn("followup_last_mismatch", s)

        # Worker and shard merges preserve follow-up counters.
        mw = _merge_worker_snapshot_summaries([s, copy.deepcopy(s)])
        self.assertEqual(mw["followup_snapshot_boots"], 2)
        self.assertEqual(mw["followup_verifications_failed"], 2)
        self.assertTrue(mw["followup_fallback_to_cold"])
        ms = _merge_snapshot_start_summaries([{"snapshot_start": s}, {"snapshot_start": copy.deepcopy(s)}])
        self.assertEqual(ms["followup_snapshot_boots"], 2)
        self.assertEqual(ms["followup_verifications_failed"], 2)
        self.assertTrue(ms["followup_fallback_to_cold"])

        # Policy rejects followup_verifications_failed > 0 without followup_fallback_to_cold.
        bad_search = {
            "complete": True,
            "stopped_reason": "complete",
            "first_cut_states_computed": 1,
            "states_computed": 1,
            "states_booted": 1,
            "states_reused": 0,
            "first_cuts_selected": 1,
            "recovery_operations_considered": 1,
            "first_cuts_out_of_range": 0,
            "first_cut_programs_out_of_range": 0,
            "first_cut_erases_out_of_range": 0,
            "cross_checks_run": 1,
            "cross_checks_passed": 1,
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
                "verifications_failed": 0,
                "followup_verifications_failed": 1,
                "followup_fallback_to_cold": False,
            },
        }
        err = complete_state_search_policy_reason(
            {
                "recovery_state_search": bad_search,
                "campaign_integrity": {"complete": True},
                "unclassified_findings": 0,
            },
            allow_empty_corpus=True,
        )
        self.assertIsNotNone(err)
        self.assertIn("follow-up", err)

        # Cycle-0-only mode reports scope="cycle_0_only".
        mgr_c0 = SnapshotBootManager(enabled=True, followup_cycles=False)
        self.assertEqual(mgr_c0.summary()["scope"], "cycle_0_only")
        self.assertFalse(mgr_c0.summary()["followup_cycles_enabled"])

    def test_recreate_clean_cold_machine_rebuilds_from_repl_and_resets_hooks(self):
        import ast

        runtime_path = os.path.join(SCRIPTS_DIR, "run_runtime_fault_sweep.py")
        with open(runtime_path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=runtime_path)
        wanted = {"_recreate_clean_cold_machine"}
        selected = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]
        self.assertEqual({node.name for node in selected}, wanted)

        parsed_cmds = []
        calls = []

        class _FakeCPU(object):
            def __init__(self):
                self.hooks = []

            def AddHook(self, addr, cb):
                self.hooks.append((addr, cb))

        fresh_cpu = _FakeCPU()

        class _FakeMon(object):
            def __init__(self):
                self.Machine = {"sysbus.cpu": fresh_cpu}

            def Parse(self, cmd):
                parsed_cmds.append(cmd)

        ns = {
            "monitor": _FakeMon(),
            "platform_repl_path": "/repo/platforms/custom_xip.repl",
            "repo_root": "/repo",
            "bootloader_elf": "/repo/build/app.elf",
            "symbols_elf": "/repo/build/app.elf",
            "watchdog_frequency_config": "32768",
            "_cached_phase1_snapshot_path": "/tmp/p1.save",
            "_cached_recovery_snapshot_path": "/tmp/rec.save",
            "_machine_selector": "0",
            "_machine_loaded_from_snapshot": True,
            "enable_machine_snapshots": True,
            "_interrupt_begin_hook_cpus": ["stale_cpu"],
            "_python_tracking_gate": {"cpu": "stale_cpu", "installed": True, "address": 0},
            "_phase_setup_runs": {"profile:setup.resc"},
            "_terminal_error_state": {
                "paths": ["p"],
                "by_callsite": {0x1000: {}},
                "by_sink": {0x2000: []},
                "hook_addrs": {0x1000},
            },
            "_terminal_error_hook": lambda *_a: None,
            "_verification_probe_state": {
                "entry_templates": {0x3000: [{}]},
                "entry_hook_addrs": {0x3000},
                "installed_return_hooks": {0x3004},
            },
            "_verification_probe_entry_hook": lambda *_a: None,
            "_rc_injection_state": {"checked": True, "installed_return_hooks": {0x4000}},
            "backend": {"kind": "mram", "data": object()},
            "volatile_regions_auto_enabled": True,
            "_explicit_volatile_regions": [{"name": "sram", "base": 0x20000000, "size": 0x1000}],
            "volatile_regions": [],
            "retained_regions": [],
            "_remove_tardigrade_boot_hooks": lambda: calls.append("remove_hooks"),
            "_ensure_power_reset_domain": lambda: calls.append("power_domain"),
            "refresh_runtime_handles": lambda: calls.append("refresh_handles"),
            "_discover_backend_bus_base": lambda _d: (0x10000000, 0x200000),
            "_resolve_auto_volatile_regions": lambda base, *_a: list(base) + [{"name": "auto:ram", "base": 0x20001000, "size": 0x1000}],
            "reload_images": lambda: calls.append("reload_images"),
            "_bus_load_elf": lambda p: calls.append(("load_elf", p)),
            "restore_hw_init": lambda: calls.append("hw_init"),
            "_configure_tracking_start_address": lambda: calls.append("track_addr"),
            "_set_preserve_counters_across_reset": lambda v: calls.append(("preserve", v)),
            "_configure_python_tracking_gate": lambda force=False: calls.append(("py_gate", force)),
            "_restore_tardigrade_boot_hooks": lambda: calls.append("restore_hooks"),
            "_enable_released_cpu_time_handles": lambda: calls.append("enable_th"),
            "log": lambda _m: None,
        }
        exec(compile(ast.Module(body=with_provisioning(selected), type_ignores=[]), runtime_path, "exec"), ns, ns)

        ok = ns["_recreate_clean_cold_machine"](
            reason="snapshot_cold_boot_mismatch",
            disable_machine_snapshots=True,
        )
        self.assertTrue(ok)
        self.assertFalse(ns["_machine_loaded_from_snapshot"])
        self.assertFalse(ns["enable_machine_snapshots"])
        self.assertIsNone(ns["_cached_phase1_snapshot_path"])
        self.assertIsNone(ns["_cached_recovery_snapshot_path"])
        self.assertEqual(ns["_interrupt_begin_hook_cpus"], [])
        self.assertEqual(ns["_phase_setup_runs"], set())
        self.assertEqual(ns["_rc_injection_state"]["checked"], False)
        self.assertIn("Clear", parsed_cmds)
        self.assertIn("mach create", parsed_cmds)
        self.assertIn("mach set 0", parsed_cmds)
        self.assertIn("machine LoadPlatformDescription @/repo/platforms/custom_xip.repl", parsed_cmds)
        self.assertIn("watchdogNs ClockFrequency 32768", parsed_cmds)
        self.assertIn("refresh_handles", calls)
        self.assertIn("reload_images", calls)
        self.assertIn(("load_elf", "/repo/build/app.elf"), calls)
        self.assertIn("restore_hooks", calls)
        self.assertEqual(len(ns["volatile_regions"]), 2)
        self.assertEqual({addr for addr, _ in fresh_cpu.hooks}, {0x1000, 0x2000, 0x3000})

    def test_snapshot_provisioning_failure_cannot_fall_back_to_a_passing_cold_boot(self):
        import ast
        import tempfile
        import time
        from pathlib import Path
        from test_runtime_fault_sweep_loader import ProvisioningMemory, provisioning_runtime
        from test_state_completion_marker import _state_runner

        root = Path(SCRIPTS_DIR).parent
        source = root / 'scripts/run_runtime_fault_sweep.py'
        tree = ast.parse(source.read_text())
        selected = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == '_run_verified_snapshot_boot']
        # Saved output of the real pre-first-read capture path.
        record = json.loads((root / 'tests/fixtures/power_cut_capture/snapshot_record.json').read_text())
        state = _make_state(0x42)
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / 'image.bin'
            image.write_bytes(b'1234')
            for loaded, verify_every in ((False, 1), (True, 1), (False, 10)):
                recreated = []

                def boot(state, chain, generation, **kwargs):
                    if kwargs.get('snapshot_record') is not None:
                        memory = ProvisioningMemory()
                        memory.FaultEverFired = True
                        runtime = provisioning_runtime(memory, 'slow', image, 'unused.elf')
                        runtime['_bus_load_binary'](str(image), 0x10000300, 'exec')
                    return _state_runner()[0](-1), (), state

                ns = {'_time': time, '_machine_loaded_from_snapshot': loaded,
                      '_state_search_boot_state': boot,
                      '_recreate_clean_cold_machine': lambda **kwargs: recreated.append(kwargs),
                      '_state_search_should_capture_trace': lambda *args, **kwargs: False,
                      'log': lambda message: None}
                exec(compile(ast.Module(body=with_provisioning(selected), type_ignores=[]), str(source), 'exec'), ns)
                manager = SnapshotBootManager(enabled=True, verify_every=verify_every)
                manager.capture_or_get(('baseline',), lambda key: record)
                manager.note_snapshot_boot()
                with self.assertRaisesRegex(RuntimeError, 'verification failed'):
                    ns['_run_verified_snapshot_boot'](
                        manager, manager.get_snapshot(('baseline',)), None, state, (), 1)
                self.assertEqual(recreated, [])

    def test_verified_snapshot_boot_recreates_clean_machine_on_xip_busfault_fallback(self):
        import ast
        import time

        runtime_path = os.path.join(SCRIPTS_DIR, "run_runtime_fault_sweep.py")
        with open(runtime_path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=runtime_path)
        wanted = {"_run_verified_snapshot_boot"}
        selected = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]
        self.assertEqual({node.name for node in selected}, wanted)

        # Simulate a custom ArrayMemory XIP target: once load_machine_snapshot
        # runs (_machine_loaded_from_snapshot=True), every boot on that broken
        # deserialized Machine BusFaults until _recreate_clean_cold_machine resets it!
        recreate_calls = []
        boot_order = []
        clean_state = _make_state(0x42)
        fault_state = _make_state(0xEE)

        ns = {
            "_time": time,
            "_machine_loaded_from_snapshot": False,
            "enable_machine_snapshots": True,
            "_state_search_should_capture_trace": lambda *_a, **_k: False,
            "log": lambda _m: None,
        }

        def fake_recreate(reason="snapshot_fallback", disable_machine_snapshots=False):
            recreate_calls.append((reason, disable_machine_snapshots))
            ns["_machine_loaded_from_snapshot"] = False
            if disable_machine_snapshots:
                ns["enable_machine_snapshots"] = False
            return True

        def fake_boot(state, chain, generation, **kwargs):
            snap_rec = kwargs.get("snapshot_record")
            if snap_rec is not None:
                ns["_machine_loaded_from_snapshot"] = True
            boot_order.append(("snap" if snap_rec is not None else "cold", ns["_machine_loaded_from_snapshot"]))
            if ns["_machine_loaded_from_snapshot"]:
                return (
                    {
                        "boot_outcome": "bus_fault",
                        "final_boot_outcome": "bus_fault",
                        "boot_slot": None,
                        "recovery_writes": 0,
                        "_read_set_observation": {"final_state": fault_state},
                    },
                    (),
                    state,
                )
            return (
                {
                    "boot_outcome": "success",
                    "final_boot_outcome": "success",
                    "boot_slot": "exec",
                    "recovery_writes": 2,
                    "_read_set_observation": {"final_state": clean_state},
                },
                (),
                state,
            )

        ns["_recreate_clean_cold_machine"] = fake_recreate
        ns["_state_search_boot_state"] = fake_boot
        exec(compile(ast.Module(body=with_provisioning(selected), type_ignores=[]), runtime_path, "exec"), ns, ns)

        mgr = SnapshotBootManager(enabled=True, verify_every=10)
        mgr.capture_or_get(
            ("v1",),
            lambda _vk: {
                "ok": True,
                "mode": "auto",
                "path": "/tmp/xip.save",
                "pc": "0x10000100",
                "virtual_us": 1.0,
                "instructions": 10,
                "capture_wall_s": 0.1,
            },
        )
        snap_rec = mgr.get_snapshot(("v1",))

        # Ordinal 1 verification: runs cold FIRST on pristine Machine, then snap
        # SECOND (BusFaults!), detects mismatch, recreates clean Machine, returns
        # the clean cold result, and leaves Machine clean for subsequent cold boots.
        res, _ops, _base = ns["_run_verified_snapshot_boot"](
            mgr,
            snap_rec,
            None,
            clean_state,
            ({"operation_index": 1},),
            1,
        )
        self.assertEqual(res["boot_outcome"], "success")
        self.assertTrue(mgr.fallback_to_cold)
        self.assertEqual(mgr.verifications_failed, 1)
        self.assertEqual(boot_order, [("cold", False), ("snap", True)])
        self.assertEqual(recreate_calls, [("snapshot_cold_boot_mismatch", True)])
        self.assertFalse(ns["_machine_loaded_from_snapshot"])
        self.assertFalse(ns["enable_machine_snapshots"])

        # Subsequent cold boot runs on the recreated pristine Machine -> passes!
        res2, _, _ = fake_boot(clean_state, ({"operation_index": 2},), 1, snapshot_record=None)
        self.assertEqual(res2["boot_outcome"], "success")

        # Also test ordinal 11 verification (when Machine was already loaded from
        # snapshot): recreates clean Machine BEFORE running cold reference boot!
        recreate_calls.clear()
        boot_order.clear()
        ns["_machine_loaded_from_snapshot"] = True
        mgr2 = SnapshotBootManager(enabled=True, verify_every=1)
        mgr2.capture_or_get(
            ("v2",),
            lambda _vk: {
                "ok": True,
                "mode": "auto",
                "path": "/tmp/xip2.save",
                "pc": "0x10000100",
                "virtual_us": 1.0,
                "instructions": 10,
                "capture_wall_s": 0.1,
            },
        )
        res3, _, _ = ns["_run_verified_snapshot_boot"](
            mgr2,
            mgr2.get_snapshot(("v2",)),
            None,
            clean_state,
            ({"operation_index": 3},),
            1,
        )
        self.assertEqual(res3["boot_outcome"], "success")
        self.assertEqual(boot_order, [("snap", True), ("cold", False)])
        self.assertEqual(recreate_calls, [("snapshot_verify_cold_reference", False)])
        self.assertTrue(mgr2.fallback_to_cold)
        self.assertFalse(ns["_machine_loaded_from_snapshot"])

    def test_followup_snapshot_reattaches_read_set_tracker_across_fresh_machines(self):
        import ast

        from read_set_reuse import merge_byte_spans, parse_byte_spans, subtract_byte_spans

        runtime_path = os.path.join(SCRIPTS_DIR, "run_runtime_fault_sweep.py")
        with open(runtime_path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=runtime_path)
        wanted = {
            "_start_boot_read_set_session",
            "_drain_active_read_set_tracker",
            "_commit_read_set_segment",
            "_reattach_active_read_set_tracker",
            "_merge_read_set_segments",
        }
        selected = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]
        self.assertEqual({node.name for node in selected}, wanted)

        class _FakeTracker(object):
            def __init__(self, read_str, write_str="", complete=True, reason=""):
                self._read_str = read_str
                self._write_str = write_str
                self.Complete = complete
                self.IncompleteReason = reason
                self.TrackPartialUnitSiblingReads = False

            def ReadSpansToString(self):
                return self._read_str

            def WriteSpansToString(self):
                return self._write_str

        class _FakeTarget(object):
            def __init__(self, name, read_str, write_str="", complete=True, reason=""):
                self.name = name
                self.ReadSetTracker = _FakeTracker(read_str, write_str, complete, reason)
                self.began_cpus = []
                self.stopped_cpus = []

            def BeginReadSetTracking(self, cpu):
                self.began_cpus.append(cpu)

            def StopReadSetTracking(self, cpu):
                self.stopped_cpus.append(cpu)

        target_c0 = _FakeTarget("m0", "0:16", "0:4")
        target_c1 = _FakeTarget("m1", "256:272", "256:260")
        cpu_c0 = object()
        cpu_c1 = object()
        applied_ranges = []
        active_machine = {"target": target_c0, "cpu": cpu_c0}

        class _FakeMon(object):
            @property
            def Machine(self):
                return {"sysbus.cpu": active_machine["cpu"]}

        ns = {
            "_ACTIVE_READ_SET_TRACKER": None,
            "_ACTIVE_BOOT_READ_SET_SESSION": None,
            "monitor": _FakeMon(),
            "_state_search_trace_target": lambda: active_machine["target"],
            "_apply_observed_persistent_ranges": lambda t, spans: applied_ranges.append((t.name, tuple(spans))),
            "parse_byte_spans": parse_byte_spans,
            "merge_byte_spans": merge_byte_spans,
            "subtract_byte_spans": subtract_byte_spans,
        }
        exec(compile(ast.Module(body=with_provisioning(selected), type_ignores=[]), runtime_path, "exec"), ns, ns)

        # Cycle 0 starts on Machine 0.
        session = ns["_start_boot_read_set_session"](
            target_c0,
            cpu_c0,
            0x10100000,
            0x40000,
            track_sibling_reads=True,
            observed_ranges=((0, 0x40000),),
        )
        self.assertEqual(target_c0.began_cpus, [cpu_c0])
        self.assertTrue(target_c0.ReadSetTracker.TrackPartialUnitSiblingReads)

        # Before follow-up snapshot load: drain cycle 0 from Machine 0.
        seg0 = ns["_drain_active_read_set_tracker"](cycle_label=0, commit=True)
        self.assertTrue(seg0["complete"])
        self.assertEqual(seg0["read_spans"], ((0, 16),))
        self.assertEqual(target_c0.stopped_cpus, [cpu_c0])
        self.assertIsNone(ns["_ACTIVE_READ_SET_TRACKER"])

        # Follow-up snapshot replaces monitor.Machine with fresh Machine 1!
        active_machine["target"] = target_c1
        active_machine["cpu"] = cpu_c1
        reattached = ns["_reattach_active_read_set_tracker"]()
        self.assertTrue(reattached)
        self.assertEqual(target_c1.began_cpus, [cpu_c1])
        self.assertEqual(applied_ranges, [("m0", ((0, 0x40000),)), ("m1", ((0, 0x40000),))])
        self.assertIs(ns["_ACTIVE_READ_SET_TRACKER"][0], target_c1.ReadSetTracker)

        # End of cycle 1: drain Machine 1 and merge both cycles.
        seg1 = ns["_drain_active_read_set_tracker"](cycle_label=1, commit=True)
        self.assertTrue(seg1["complete"])
        self.assertEqual(seg1["read_spans"], ((256, 272),))
        complete, reads, writes, reason = ns["_merge_read_set_segments"](session["segments"])
        self.assertTrue(complete)
        self.assertIsNone(reason)
        self.assertEqual(reads, ((0, 16), (256, 272)))
        self.assertEqual(writes, ((0, 4), (256, 260)))

        # Fail-closed check: if a follow-up cycle's target has incomplete tracking,
        # merged result marks complete=False instead of dropping follow-up reads.
        bad_target = _FakeTarget("m2", "", "", complete=False, reason="unobserved_dma")
        active_machine["target"] = bad_target
        ns["_reattach_active_read_set_tracker"]()
        ns["_drain_active_read_set_tracker"](cycle_label=2, commit=True)
        complete2, _r2, _w2, reason2 = ns["_merge_read_set_segments"](session["segments"])
        self.assertFalse(complete2)
        self.assertEqual(reason2, "unobserved_dma")

        # Item 122 Acceptance Test 1: bytes overwritten unread in cycle 0 and read
        # back in cycle 1 are excluded from the merged initial-state read set.
        ok_a, reads_a, writes_a, reason_a = ns["_merge_read_set_segments"]([
            {
                "cycle": 0,
                "complete": True,
                "read_spans": [(0xFE0, 32)],
                "written_spans": [(0x0, 0xFE0)],
            },
            {
                "cycle": 1,
                "complete": True,
                "read_spans": [(0x0, 0x1000)],
                "written_spans": [],
            },
        ])
        self.assertTrue(ok_a)
        self.assertIsNone(reason_a)
        self.assertEqual(reads_a, ((0xFE0, 32),))
        self.assertEqual(writes_a, ((0x0, 0xFE0),))

        # Item 122 Acceptance Test 2: bytes untouched in cycle 0 and first read in
        # cycle 1 stay in the merged initial-state read set.
        ok_b, reads_b, writes_b, reason_b = ns["_merge_read_set_segments"]([
            {
                "cycle": 0,
                "complete": True,
                "read_spans": [(0xFE0, 32)],
                "written_spans": [(0x0, 0x400)],
            },
            {
                "cycle": 1,
                "complete": True,
                "read_spans": [(0x0, 0x1000)],
                "written_spans": [],
            },
        ])
        self.assertTrue(ok_b)
        self.assertIsNone(reason_b)
        self.assertEqual(reads_b, ((0x400, 0xC00),))
        self.assertEqual(writes_b, ((0x0, 0x400),))

        # Read-before-write in cycle 0 stays in read_spans even though cycle 0 also
        # wrote it, and 3-cycle cumulative subtraction removes cycle 0 + cycle 1 writes
        # from cycle 2's reads.
        ok_c, reads_c, writes_c, reason_c = ns["_merge_read_set_segments"]([
            {
                "cycle": 0,
                "complete": True,
                "read_spans": [(0x0, 16)],
                "written_spans": [(0x0, 64)],
            },
            {
                "cycle": 1,
                "complete": True,
                "read_spans": [(0x0, 64)],
                "written_spans": [(0x40, 64)],
            },
            {
                "cycle": 2,
                "complete": True,
                "read_spans": [(0x0, 0x100)],
                "written_spans": [],
            },
        ])
        self.assertTrue(ok_c)
        self.assertIsNone(reason_c)
        self.assertEqual(reads_c, ((0x0, 16), (0x80, 0x80)))
        self.assertEqual(writes_c, ((0x0, 0x80),))


if __name__ == "__main__":
    unittest.main()
