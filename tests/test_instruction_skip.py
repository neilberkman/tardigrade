#!/usr/bin/env python3
"""Unit tests for instruction_skip fault type support."""

from __future__ import annotations

import base64
import copy
import ast
import json
import sys
import tempfile
import textwrap
import unittest
import warnings
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RESC = ROOT / "scripts" / "run_runtime_fault_sweep.py"
sys.path.insert(0, str(SCRIPTS))

from fault_types import (  # noqa: E402
    EXECUTE_ONLY_FAULT_TYPES,
    FAULT_TYPE_NAME_TO_CODE,
    _fault_type_label,
)
from fault_plan import CalibrationInputs, build_fault_plan  # noqa: E402
from profile_loader import (  # noqa: E402
    IMPLEMENTED_FAULT_TYPES,
    KNOWN_FAULT_TYPES,
    FaultSweepConfig,
    InstructionSkipConfig,
    ProfileError,
    VerificationProbeConfig,
    _find_clone_siblings,
    _is_glob_pattern,
    _match_symbol_query,
    _parse_verification_bypass_probe,
    _parse_instruction_skip_config,
    _parse_verification_probes,
    _strip_gcc_clone_suffixes,
    load_profile,
)
from thumb_instructions import (  # noqa: E402
    build_instruction_skip_patch_plan,
    enumerate_instruction_skip_addresses,
    is_thumb_32bit_first_halfword,
)


class InstructionSkipFollowupTest(unittest.TestCase):
    def runtime(self, persistent_bus_fault=False, followup_wall_s=0,
                followup_emulated_s=0, followup_stop_reason=None,
                followup_point_budget=False, measure_control=True):
        from types import SimpleNamespace
        from boot_cycle_analysis import analyze_boot_cycles
        from boot_outcomes import count_followup_boot_cycles
        from success_checks import DEFAULT_BOOT_OBSERVATION_SLICES
        from test_instruction_skip_severity import SeverityClassificationTests
        from test_runtime_fault_sweep_loader import load_runtime_symbols

        ns = SeverityClassificationTests()._build_runtime_evaluator_env()
        cpu = ns['monitor'].Machine['sysbus.cpu']
        state = {'instruction': 0x6001, 'persistent': b'baseline', 'vtor': 0, 'pc': 0x100, 'bus_fault': False, 'wall_s': 0.0}
        cpu.PerformanceInMips = 100.0
        cpu.GetRegisterUnsafe = lambda index: state['pc'] if index == 15 else (0x20000100 if index == 13 else 0)
        boots, resets = [], []

        class Bus:
            def ReadWord(self, addr):
                return state['instruction'] if addr == 0x100 else 0

            def WriteWord(self, addr, value):
                assert addr == 0x100
                state['instruction'] = value

            def ReadDoubleWord(self, addr):
                if addr == 0xE000ED08:
                    return state['vtor']
                if addr == 0xE000ED28:
                    return 0x100 if state['bus_fault'] else 0
                return {0: 0x20000100, 4: 0x101, 0x2000: 0x20000100, 0x2004: 0x2041,
                        0x4000: 0x20000100, 0x4004: 0x4041}.get(addr, 0)

        def run_cpu(_cpu, **kwargs):
            control = kwargs.get('label') in ('control_p1', 'instruction_skip_control')
            if not control:
                boots.append((state['instruction'], state['persistent'], kwargs))
            else:
                state.setdefault('controls', []).append(dict(kwargs))
            skipped = state['instruction'] == 0xBF00
            timed_out = False
            if kwargs.get('followup_cycle'):
                state['point_budget_exceeded'] = followup_point_budget
                emulated_budget = kwargs.get('max_iters', DEFAULT_BOOT_OBSERVATION_SLICES) * float(kwargs['time_slice'])
                timed_out = (followup_stop_reason is not None
                             or followup_wall_s > kwargs['wall_timeout']
                             or followup_emulated_s > emulated_budget)
            bus_fault = (not timed_out and persistent_bus_fault
                         and (skipped or state['persistent'] == b'faulted storage'))
            if skipped:
                state['persistent'] = b'faulted storage'
            state['bus_fault'] = bus_fault
            cpu.XProgramStatusRegister = 5 if bus_fault else 0
            stalled = (skipped and not bus_fault) or timed_out
            state['vtor'] = 0 if stalled else 0x4000
            state['pc'] = 0x100 if stalled else 0x4040
            ns['sticky_vtor'].update(captured=not stalled, value=state['vtor'])
            ns['sticky_pc'].update(captured=not stalled, value=state['pc'], slot=None if stalled else 'staging')
            reason = 'fault_handler_early_stop' if bus_fault else ('no_boot_stall' if stalled else 'vtor_captured')
            if timed_out:
                reason = followup_stop_reason or 'wall_timeout(profile_budget)'
            state['wall_s'] += 0.2 if control else (followup_wall_s if kwargs.get('followup_cycle') else 2.0)
            if control and ns.get('_TIMING_COUNTERS') is not None:
                ns['_TIMING_COUNTERS']['state_probe_calls'] += 1
            return {'reason': reason,
                    'point_budget_exceeded': state.get('point_budget_exceeded', False),
                    'elapsed_s': 0.2 if control else (followup_wall_s if kwargs.get('followup_cycle') else 2.0),
                    'emulated_s': 0.02 if control else (followup_emulated_s if kwargs.get('followup_cycle') else 0.51),
                    'executed_instructions': 2000000 if control else 51000000,
                    'instruction_skip_mode': skipped, 'writes': 1, 'erases': 0}

        def restore(snapshot):
            resets.append((state['instruction'], snapshot))
            state['persistent'] = snapshot
            state['vtor'] = 0
            state['bus_fault'] = False
            cpu.XProgramStatusRegister = 0

        ns.update({
            'bus': Bus(), 'monitor': SimpleNamespace(Machine={'sysbus.cpu': cpu}, Parse=lambda _cmd: None),
            'backend': {'kind': 'mram', 'data': SimpleNamespace(Size=64, ReadBytes=lambda *_args: state['persistent'])},
            '_time': SimpleNamespace(time=lambda: state['wall_s']),
            'build_instruction_skip_patch_plan': build_instruction_skip_patch_plan,
            '_instruction_skip_count': 1, 'progress_stall_timeout_s': 0.5,
            'phase1_wall_timeout_s': 3, 'phase1_time_slice': '0.01',
            'phase2_wall_timeout_s': 3, 'phase2_time_slice': '0.01',
            'run_duration': '0.5', 'progress_stall_timeout_configured': True,
            'max_step_limit': 200000000, 'zero_point_execute_control': False,
            'get_optional_var': lambda *_args: '',
            '_copy_on_boot_vtor_settle_iters': lambda: 0,
            'get_effective_criteria': lambda _kind: {'vtor_slot': 'any'},
            'reset_verification_probes': lambda **_kwargs: None,
            'restore_phase1_baseline': lambda: (state.update(persistent=b'baseline', vtor=0, bus_fault=False), ns['sticky_vtor'].update(captured=False), ns['sticky_pc'].update(captured=False)),
            'reset_nvmc_for_sweep': lambda: None, 'reset_nvmc_for_recovery': lambda **_kw: None,
            'disarm_fault': lambda: None,
            'arm_vtor_watchpoint': lambda: None, 'disarm_vtor_watchpoint': lambda: None,
            'run_until_done': run_cpu,
            '_read_bus_u32_safe': lambda addr: ns['bus'].ReadDoubleWord(addr),
            '_read_cpu_pc_safe': lambda _cpu: state['pc'],
            'merge_verification_probe_signals': lambda *_args, **_kwargs: None,
            'merge_stop_status_signals': lambda *_args: None,
            'collect_semantic_state': lambda _ctx: {'attempt': len(boots)},
            'boot_cycles': 1, 'skip_followup_on_terminal_fault': True,
            'count_followup_boot_cycles': count_followup_boot_cycles,
            'analyze_boot_cycles': lambda records: analyze_boot_cycles(records, requested_cycles=1),
            'run_boot_cycle_hook': lambda *_args: None,
            '_snapshot_mram_uncorrectable_offsets': lambda: [],
            '_snapshot_mram_uncorrectable_addresses': lambda: [],
            '_read_current_nvm_raw': lambda: state['persistent'],
            'restore_flash_and_boot': restore, '_hash_bypass_active': False,
            '_apply_rc_injection_result_contract': lambda *_args: None,
            'writeback_active': lambda: False, 'durability_model': 'direct',
            'postmortem_dump_no_boot': False, 'resume_trace_no_boot': False,
            'log': lambda _message: None,
        })
        if followup_point_budget:
            ns['_point_budget_is_exceeded'] = lambda: state.get('point_budget_exceeded', False)
        loaded = load_runtime_symbols({
            'invert_thumb_branch_halfword', 'patch_instruction_halfwords', 'restore_instruction_halfwords',
            'run_instruction_skip_fault', '_build_fault_result', 'run_followup_boot_cycles',
            '_continue_followup_boot_cycles', '_boot_followup_cycle', 'build_cycle_record',
            'set_multiboot_cycles_run', '_instruction_skip_phase1_wall_timeout',
            '_instruction_skip_budgets', '_validate_instruction_skip_stall_budget',
            '_instruction_skip_control_rate', '_instruction_skip_control_measurement',
            '_measure_instruction_skip_control', 'run_control_phase1',
            'phase1_budget_duration', 'phase1_max_iters', 'phase1_wall_timeout',
            'parse_duration_seconds', 'merge_stop_status_signals',
            '_instruction_skip_stall_timeout', '_instruction_skip_phase1_max_iters',
            'annotate_boot_span_result', '_instruction_skip_execution_outcome',
            '_is_unrecoverable_terminal_fault_for_followup_skip',
        }, ns)
        # All loaded functions must share the evaluator's state dictionary.
        ns = loaded
        if measure_control:
            ns['run_control_phase1'](cpu)
        return ns, state, boots, resets

    def assert_skip_budgets(self, runtime, row, boots):
        budget = row['signals']['instruction_skip_budget']
        self.assertEqual(budget['stall_s'], 0.5)
        self.assertEqual(budget['instruction_limit'], 200000000)
        self.assertEqual(budget['control']['executed_instructions'], 2000000)
        self.assertEqual(budget['control']['elapsed_s'], 0.2)
        self.assertEqual(budget['control']['instructions_per_second'], 10000000)
        self.assertEqual(budget['initial_wall_timeout_s'], 80)
        self.assertEqual(budget['wall_timeout_s'], 80)
        self.assertEqual(boots[0][2]['wall_timeout'], budget['initial_wall_timeout_s'])
        self.assertEqual(boots[0][2]['max_iters'], budget['max_iters'])
        self.assertEqual(budget['max_iters'], 400)
        self.assertEqual(row['signals']['phase1_stop_reason'], row['boot_cycles'][0]['stop_reason'])
        self.assertEqual(row['signals']['phase1_emulated_s'], 0.51)
        self.assertEqual(row['boot_cycles'][0]['emulated_s'], 0.51)

    def test_campaign_control_measurement_reaches_fresh_skip_sessions(self):
        import base64
        import json
        from audit_session import _extract_var_overrides
        producer, state, _boots, _resets = self.runtime(measure_control=False)
        producer['get_optional_var'] = lambda name, *_args: 'configured' if name == 'instruction_skip_regions' else ''
        status = producer['run_control_phase1'](producer['monitor'].Machine['sysbus.cpu'])
        signals = {}
        producer['merge_stop_status_signals'](signals, 'phase1', status)
        measurement = signals['phase1_instruction_skip_control_measurement']
        encoded = base64.b64encode(json.dumps(measurement).encode()).decode()
        overrides = _extract_var_overrides(['INSTRUCTION_SKIP_CONTROL_B64:' + encoded])
        for _ in range(2):
            runtime, fresh, boots, resets = self.runtime(measure_control=False)
            runtime['get_optional_var'] = lambda name, *_args: overrides.get(name, '')
            row = runtime['run_instruction_skip_fault'](0x100)
            self.assert_skip_budgets(runtime, row, boots)
            self.assertNotIn('controls', fresh)
            control = row['signals']['instruction_skip_budget']['control']
            self.assertEqual(control['source'], 'campaign_control')
            self.assertFalse(control['additional_boot'])
            self.assertEqual(control['additional_boot_wall_s'], 0)

    def test_rate_measurement_is_one_boot_outside_point_counters(self):
        ns, state, boots, resets = self.runtime(measure_control=False, followup_wall_s=1)
        ns.update(_active_point_start_t=0.0, _active_point_deadline=10.0,
                  _active_point_budget_exceeded=False,
                  _TIMING_COUNTERS={'state_probe_calls': 0, 'state_probe_stages': {}})
        row = ns['annotate_boot_span_result'](ns['run_instruction_skip_fault'](0x100))
        self.assert_skip_budgets(ns, row, boots)
        control = row['signals']['instruction_skip_budget']['control']
        self.assertTrue(control['additional_boot'])
        self.assertAlmostEqual(control['additional_boot_wall_s'], 0.2)
        self.assertEqual(len(state['controls']), 1)
        self.assertEqual(len(boots), 2)
        self.assertEqual(len(row['boot_cycles']), 2)
        self.assertEqual(row['signals']['multiboot_cycles_run'], 1)
        self.assertEqual(row['signals']['phase1_ms'], 2000)
        self.assertEqual(ns['_TIMING_COUNTERS']['state_probe_calls'], 0)
        self.assertAlmostEqual(ns['_active_point_start_t'], 0.2)
        self.assertAlmostEqual(ns['_active_point_deadline'], 10.2)
        ns['run_instruction_skip_fault'](0x100)
        self.assertEqual(len(state['controls']), 1)

    def test_failed_skip_reboots_with_original_code_and_faulted_storage(self):
        ns, state, boots, resets = self.runtime()
        row = ns['annotate_boot_span_result'](ns['run_instruction_skip_fault'](0x100))
        self.assertEqual(len(boots), 2)
        self.assert_skip_budgets(ns, row, boots)
        self.assertEqual(boots[0][:2], (0xBF00, b'baseline'))
        self.assertEqual(boots[1][:2], (0x6001, b'faulted storage'))
        self.assertEqual(resets, [(0x6001, b'faulted storage')])
        self.assertEqual([cycle['boot_outcome'] for cycle in row['boot_cycles']], ['no_boot', 'success'])
        self.assertEqual(row['final_boot_outcome'], 'success')
        self.assertEqual(row['signals']['multiboot_cycles_run'], 1)
        self.assertEqual(row['multi_boot_analysis']['requested_cycles'], 2)
        self.assertEqual(boots[1][2]['wall_timeout'], 3)
        from boot_outcomes import followup_boot_observed
        from audit_report import summarize_runtime_sweep
        self.assertEqual(summarize_runtime_sweep([row])['dos_recovery_points'], 1)
        initial = row['boot_cycles'][0]
        for fault_type in ('f', 'tb'):
            other = ns['_build_fault_result'](
                0, fault_type, True, 0x100, 0, dict(initial['signals']),
                boot_outcome=initial['boot_outcome'], boot_slot=initial['boot_slot'],
                eff_criteria={'vtor_slot': 'any'},
            )
            self.assertEqual(len(other['boot_cycles']), 2)
            self.assertEqual(other['boot_cycles'][-1]['boot_outcome'], 'success')
            self.assertEqual(other['fault_class'], 'recoverable')
        ns['_point_budget_is_exceeded'] = lambda: True
        budget_row = ns['_build_fault_result'](
            0, 'f', True, 0x100, 0, dict(initial['signals']),
            boot_outcome=initial['boot_outcome'], boot_slot=initial['boot_slot'],
        )
        self.assertFalse(followup_boot_observed(budget_row))
        self.assertEqual(budget_row['signals']['multiboot_cycles_run'], 0)
        self.assertEqual(budget_row['multi_boot_analysis']['completed_cycles'], 1)
        self.assertEqual(budget_row['multi_boot_analysis']['outcomes_observed'], [initial['boot_outcome']])
        self.assertEqual(budget_row['fault_class'], 'incomplete')
        self.assertEqual(summarize_runtime_sweep([budget_row])['bricks'], 0)
        single = copy.deepcopy(row)
        single.pop('boot_cycles')
        single.pop('multi_boot_analysis')
        single['signals']['multiboot_cycles_run'] = 0
        summary = summarize_runtime_sweep([single])
        self.assertEqual(summary['recoveries'], 0)
        self.assertEqual(summary['dos_recovery_points'], 0)

    def test_persistent_bus_fault_follows_the_severity_model(self):
        import yaml
        from audit_report import summarize_runtime_sweep
        from boot_cycle_analysis import analyze_boot_cycles
        from finding_validator import validate_runtime_findings
        runtime, _state, boots, resets = self.runtime(persistent_bus_fault=True)
        row = runtime['annotate_boot_span_result'](runtime['run_instruction_skip_fault'](0x100))
        self.assertEqual(len(boots), 2)
        self.assert_skip_budgets(runtime, row, boots)
        self.assertEqual([boot['boot_outcome'] for boot in row['boot_cycles']], ['bus_fault', 'hard_fault'])
        self.assertEqual(resets, [(0x6001, b'faulted storage')])
        summary = summarize_runtime_sweep([row])
        self.assertEqual(row['fault_class'], 'unrecoverable')
        self.assertEqual(summary['bricks'], 0)
        self.assertEqual(summary['issue_points'], 0)
        self.assertEqual(summary['failure_classes'], {})
        self.assertEqual(summary['dos_persistent_points'], 1)
        raw_profile = yaml.safe_load((ROOT / 'profiles/esp_idf_ota_upgrade_instruction_skip.yaml').read_text())
        raw_profile['memory']['slots'] = {
            name: {'base': lo, 'size': hi - lo}
            for name, (lo, hi) in runtime['slot_ranges'].items()
        }
        raw_profile['success_criteria'] = {'vtor_in_slot': raw_profile['success_criteria']['vtor_in_slot']}
        raw_profile['fault_sweep']['instruction_skip_config']['target_addresses'] = [{'start': 0x100, 'end': 0x102}]
        single = copy.deepcopy(row)
        single['boot_cycles'] = single['boot_cycles'][:1]
        single['multi_boot_analysis'] = analyze_boot_cycles(single['boot_cycles'], requested_cycles=2)
        single['signals']['multiboot_cycles_run'] = 0
        single['final_boot_outcome'] = single['initial_boot_outcome']
        single['fault_class'] = runtime['classify_fault_result'](
            single['boot_outcome'], single['boot_slot'], single['signals'], single['effective_success_criteria'],
        )
        with tempfile.TemporaryDirectory() as work:
            profile_path = Path(work) / 'profile.yaml'
            profile_path.write_text(yaml.safe_dump(raw_profile))
            profile = load_profile(profile_path, repo_root=ROOT)
            with mock.patch('finding_validator.run_single_point', side_effect=AssertionError('no rerun needed')):
                validate_runtime_findings(
                    results=[single], profile=profile, repo_root=ROOT, renode_test='renode-test',
                    robot_suite='tests/ota_fault_point.robot', robot_vars=[],
                    work_dir=Path(work), renode_remote_server_dir='',
                )
        self.assertEqual(single['finding_validation']['disposition'], 'dos_only')
        row['finding_validation'] = single['finding_validation']
        summary = summarize_runtime_sweep([row])
        self.assertEqual(summary['bricks'], 0)
        self.assertEqual(summary['issue_points'], 0)

        row['instruction_skip_severity_model'] = 'availability'
        summary = summarize_runtime_sweep([row])
        self.assertEqual(summary['bricks'], 1)
        self.assertEqual(summary['issue_points'], 1)
        self.assertEqual(summary['failure_classes'], {'unrecoverable': 1})
        self.assertEqual(summary['dos_persistent_points'], 1)

    def test_fault_free_retry_uses_the_profile_recovery_boot_budgets(self):
        from audit_report import summarize_runtime_sweep
        runtime, _state, boots, _resets = self.runtime(
            followup_wall_s=4, followup_emulated_s=1,
        )
        runtime['phase2_wall_timeout_s'] = 9
        runtime['phase2_time_slice'] = '0.02'
        row = runtime['annotate_boot_span_result'](runtime['run_instruction_skip_fault'](0x100))
        self.assertEqual(len(boots), 2)
        self.assert_skip_budgets(runtime, row, boots)
        self.assertEqual(boots[1][2]['wall_timeout'], 9)
        self.assertEqual(boots[1][2]['time_slice'], '0.02')
        self.assertNotIn('max_iters', boots[1][2])
        self.assertEqual(row['boot_cycles'][1]['boot_outcome'], 'success')
        self.assertTrue(row['boot_cycles'][1]['automatic_followup'])
        self.assertEqual(row['final_boot_outcome'], 'success')
        self.assertEqual(summarize_runtime_sweep([row])['dos_recovery_points'], 1)
        runtime['boot_cycles'] = 2
        runtime['_build_fault_result'](
            -1, 'w', False, 0, 0, {}, boot_outcome='success', boot_slot='staging',
        )
        for key in ('wall_timeout', 'time_slice'):
            self.assertEqual(boots[-1][2][key], boots[1][2][key])

    def test_unfinished_automatic_retry_keeps_single_boot_labels_and_completeness(self):
        import yaml
        from audit_report import compute_verdict, summarize_runtime_sweep
        from boot_outcomes import followup_boot_observed
        from boot_cycle_analysis import analyze_boot_cycles
        from finding_validator import validate_runtime_findings
        from result_checks import annotate_result_checks

        raw = yaml.safe_load((ROOT / 'profiles/esp_idf_ota_upgrade_instruction_skip.yaml').read_text())
        raw['success_criteria'] = {'vtor_in_slot': 'any'}
        clean_runtime, _state, _boots, _resets = self.runtime()
        clean_runtime['run_until_done'](clean_runtime['monitor'].Machine['sysbus.cpu'])
        outcome, slot, signals = clean_runtime['evaluate_boot_outcome'](
            0x4000, 0x4040, fault_injected=False, p2_status={'reason': 'vtor_captured'},
            effective_criteria={'vtor_slot': 'any'},
        )
        control = clean_runtime['annotate_boot_span_result'](clean_runtime['_build_fault_result'](
            -1, 'w', False, 0, 0, signals, boot_outcome=outcome, boot_slot=slot,
            eff_criteria={'vtor_slot': 'any'},
        ))
        control['is_control'] = True
        for requested, tolerate, stop, point_budget in (
            (1, False, 'wall_timeout(profile_budget)', False),
            (1, False, 'budget', False),
            (1, False, 'budget', True),
            (2, False, 'wall_timeout(profile_budget)', False),
            (2, True, 'wall_timeout(profile_budget)', False),
        ):
            with self.subTest(requested=requested, tolerate=tolerate, stop=stop):
                runtime, _state, boots, _resets = self.runtime(
                    persistent_bus_fault=True, followup_stop_reason=stop,
                    followup_point_budget=point_budget,
                )
                runtime['boot_cycles'] = requested
                runtime['phase2_wall_timeout_s'] = 9
                runtime['analyze_boot_cycles'] = lambda records: analyze_boot_cycles(records, requested)
                row = runtime['annotate_boot_span_result'](runtime['run_instruction_skip_fault'](0x100))
                self.assertEqual(len(boots), 2)
                self.assert_skip_budgets(runtime, row, boots)
                retry = row['boot_cycles'][1]
                self.assertEqual(retry['boot_outcome'], 'timeout')
                self.assertEqual(retry['stop_reason'], stop)
                self.assertEqual(retry.get('automatic_followup', False), requested == 1)
                raw['fault_sweep']['boot_cycles'] = requested
                raw['fault_sweep']['allow_followup_timeout'] = tolerate
                raw['semantic_assertions'] = {
                    'faulted': {'semantic_state.attempt': 1 if requested == 1 else 2},
                    'all_cycles': {'attempt': 1} if requested == 1 else {},
                }
                rows = [copy.deepcopy(control), row]
                with tempfile.TemporaryDirectory() as work:
                    path = Path(work) / 'profile.yaml'
                    path.write_text(yaml.safe_dump(raw))
                    profile = load_profile(path, repo_root=ROOT)
                    annotate_result_checks(rows, profile, repo_root=ROOT)
                    validate_runtime_findings(
                        results=rows, profile=profile, repo_root=ROOT, renode_test='renode-test',
                        robot_suite='tests/ota_fault_point.robot', robot_vars=[], work_dir=Path(work),
                        renode_remote_server_dir='',
                    )
                summary = summarize_runtime_sweep(rows, profile=profile)
                self.assertEqual(summary['issue_points'], 0)
                self.assertEqual(summary['bricks'], 0)
                self.assertEqual(summary['dos_persistent_points'], 0)
                self.assertEqual(summary['dos_crash_points'], 1)
                self.assertEqual(summary['timeout_points'], int(requested == 2 and not tolerate), row)
                self.assertEqual(summary['campaign_complete'], requested == 1 or tolerate)
                self.assertEqual(row['boot_outcome'], 'bus_fault')
                self.assertEqual(row['fault_class'], 'single_boot_failure')
                self.assertEqual(row['severity'], 'dos_crash')
                self.assertEqual(row['semantic_state']['attempt'], 1 if requested == 1 else 2)
                self.assertEqual(retry['semantic_state']['attempt'], 2)
                self.assertEqual(row.get('followup_timeout_tolerated', False), tolerate)
                if requested == 1:
                    self.assertFalse(followup_boot_observed(row))
                    self.assertEqual(row['final_boot_outcome'], 'bus_fault')
                    self.assertEqual(row['signals']['multiboot_cycles_run'], 0)
                    self.assertEqual(row['finding_validation']['counterfactuals']['multi_boot_replay'], 'single_boot_only')
                    self.assertEqual(row['status'], 'cut_and_judged')
                    self.assertEqual(compute_verdict(summary, profile.expect),
                                     'PASS — 0 security bypass points (1 DoS crash points, expected for glitch model)')


class InstructionSkipRegistrationTest(unittest.TestCase):
    """Verify instruction_skip is wired into the type registries."""

    def test_in_known_types(self) -> None:
        self.assertIn("instruction_skip", KNOWN_FAULT_TYPES)

    def test_in_implemented_types(self) -> None:
        self.assertIn("instruction_skip", IMPLEMENTED_FAULT_TYPES)

    def test_is_execute_only(self) -> None:
        self.assertIn("instruction_skip", EXECUTE_ONLY_FAULT_TYPES)

    def test_fault_type_code(self) -> None:
        self.assertEqual(FAULT_TYPE_NAME_TO_CODE["instruction_skip"], "i")

    def test_fault_type_label(self) -> None:
        self.assertEqual(_fault_type_label("i"), "instruction_skip")

    def test_debug_replay_uses_the_runtime_instruction_patch_helper(self) -> None:
        tree = ast.parse(RESC.read_text(encoding="utf-8"), filename=str(RESC))
        function = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_debug_prepare_and_arm_cut"
        )
        calls = {
            node.func.id
            for node in ast.walk(function)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }

        self.assertIn("patch_instruction_halfwords", calls)
        self.assertNotIn("_resolve_instruction_skip_patch", calls)


class SymbolGlobMatchingTest(unittest.TestCase):
    """Unit tests for _is_glob_pattern and _match_symbol_query helpers."""

    def test_is_glob_detects_star(self) -> None:
        self.assertTrue(_is_glob_pattern("foo*"))

    def test_is_glob_detects_question(self) -> None:
        self.assertTrue(_is_glob_pattern("foo?bar"))

    def test_is_glob_detects_bracket(self) -> None:
        self.assertTrue(_is_glob_pattern("foo[ab]"))

    def test_is_glob_plain_string(self) -> None:
        self.assertFalse(_is_glob_pattern("foo_bar"))

    def test_is_glob_empty(self) -> None:
        self.assertFalse(_is_glob_pattern(""))

    def test_match_substring_without_glob(self) -> None:
        self.assertTrue(_match_symbol_query("Validate", "BOOT_META_ValidateSlotImage"))
        self.assertTrue(_match_symbol_query("Validate", "ValidateHash"))

    def test_match_substring_no_match(self) -> None:
        self.assertFalse(_match_symbol_query("Zzz", "BOOT_META_ValidateSlotImage"))

    def test_match_glob_star(self) -> None:
        self.assertTrue(_match_symbol_query("BOOT_META_Validate*", "BOOT_META_ValidateSlotImage"))
        self.assertTrue(
            _match_symbol_query(
                "BOOT_META_Validate*",
                "BOOT_META_ValidateSlotImage.part.3.constprop.8",
            )
        )

    def test_match_glob_star_no_match(self) -> None:
        self.assertFalse(_match_symbol_query("BOOT_META_Validate*", "Reset_Handler"))

    def test_match_glob_question(self) -> None:
        self.assertTrue(_match_symbol_query("Reset_Handle?", "Reset_Handler"))
        self.assertFalse(_match_symbol_query("Reset_Handle?", "Reset_Handler2"))

    def test_match_glob_is_case_sensitive(self) -> None:
        self.assertFalse(_match_symbol_query("reset*", "Reset_Handler"))

    def test_match_glob_full_wildcard(self) -> None:
        self.assertTrue(_match_symbol_query("*", "anything"))

    def test_match_glob_anchored(self) -> None:
        # fnmatch globs are anchored: "Validate*" does NOT match
        # "BOOT_META_ValidateSlotImage" because the prefix doesn't match.
        self.assertFalse(
            _match_symbol_query("Validate*", "BOOT_META_ValidateSlotImage")
        )
        # But substring match without glob does:
        self.assertTrue(
            _match_symbol_query("Validate", "BOOT_META_ValidateSlotImage")
        )


class GccCloneSuffixTest(unittest.TestCase):
    """Unit tests for compiler-clone-sibling symbol handling."""

    def test_strip_passthrough_for_plain_name(self) -> None:
        self.assertEqual(_strip_gcc_clone_suffixes("bootloader_main"), "bootloader_main")

    def test_strip_constprop(self) -> None:
        self.assertEqual(
            _strip_gcc_clone_suffixes("bootloader_main.constprop.0"),
            "bootloader_main",
        )

    def test_strip_part(self) -> None:
        self.assertEqual(_strip_gcc_clone_suffixes("helper.part.1"), "helper")

    def test_strip_isra(self) -> None:
        self.assertEqual(_strip_gcc_clone_suffixes("helper.isra.0"), "helper")

    def test_strip_cold(self) -> None:
        self.assertEqual(_strip_gcc_clone_suffixes("helper.cold.0"), "helper")

    def test_strip_cold_without_counter(self) -> None:
        # Some GCC versions emit bare ``.cold`` with no numeric suffix.
        self.assertEqual(_strip_gcc_clone_suffixes("helper.cold"), "helper")

    def test_strip_localalias(self) -> None:
        self.assertEqual(
            _strip_gcc_clone_suffixes("helper.localalias.0"),
            "helper",
        )

    def test_strip_lto_priv(self) -> None:
        self.assertEqual(_strip_gcc_clone_suffixes("helper.lto_priv.2"), "helper")

    def test_strip_chained_suffixes(self) -> None:
        self.assertEqual(
            _strip_gcc_clone_suffixes("helper.constprop.0.isra.1"),
            "helper",
        )

    def test_strip_does_not_eat_unrelated_dot_name(self) -> None:
        # ".data" style suffixes or user-defined dotted names must not be
        # stripped.  Only recognised GCC clone tags are removed.
        self.assertEqual(_strip_gcc_clone_suffixes("foo.bar.0"), "foo.bar.0")
        self.assertEqual(_strip_gcc_clone_suffixes("foo.section.0"), "foo.section.0")

    def test_strip_requires_trailing_digits(self) -> None:
        self.assertEqual(
            _strip_gcc_clone_suffixes("foo.constprop"),
            "foo.constprop",
        )

    def test_find_siblings_returns_clones_of_same_base(self) -> None:
        functions = [
            ("bootloader_main", 0x1000, 0x1200),
            ("bootloader_main.constprop.0", 0x1200, 0x1300),
            ("bootloader_main.part.1", 0x1300, 0x1380),
            ("unrelated_fn", 0x2000, 0x2100),
        ]
        siblings = _find_clone_siblings(
            "bootloader_main", functions, {"bootloader_main"}
        )
        sibling_names = [s[0] for s in siblings]
        self.assertEqual(
            sibling_names,
            ["bootloader_main.constprop.0", "bootloader_main.part.1"],
        )

    def test_find_siblings_skips_already_matched(self) -> None:
        functions = [
            ("helper", 0x1000, 0x1100),
            ("helper.constprop.0", 0x1100, 0x1180),
        ]
        siblings = _find_clone_siblings(
            "helper", functions, {"helper", "helper.constprop.0"}
        )
        self.assertEqual(siblings, [])

    def test_find_siblings_ignores_other_bases(self) -> None:
        functions = [
            ("helper", 0x1000, 0x1100),
            ("other_helper.constprop.0", 0x1100, 0x1180),
        ]
        siblings = _find_clone_siblings("helper", functions, {"helper"})
        self.assertEqual(siblings, [])


class InstructionSkipConfigTest(unittest.TestCase):
    """Validate InstructionSkipConfig construction and validation."""

    def test_defaults(self) -> None:
        cfg = InstructionSkipConfig()
        self.assertEqual(cfg.target_addresses, [])
        self.assertEqual(cfg.skip_count, 1)

    def test_valid_config(self) -> None:
        cfg = InstructionSkipConfig(
            target_addresses=[(0x1000, 0x2000), (0x3000, 0x4000)],
            skip_count=2,
        )
        self.assertEqual(len(cfg.target_addresses), 2)
        self.assertEqual(cfg.target_addresses[0], (0x1000, 0x2000))
        self.assertEqual(cfg.skip_count, 2)

    def test_end_must_exceed_start(self) -> None:
        with self.assertRaises(ProfileError) as ctx:
            InstructionSkipConfig(target_addresses=[(0x2000, 0x1000)])
        self.assertIn("end", str(ctx.exception))
        self.assertIn("must be > start", str(ctx.exception))

    def test_equal_start_end_rejected(self) -> None:
        with self.assertRaises(ProfileError):
            InstructionSkipConfig(target_addresses=[(0x1000, 0x1000)])

    def test_start_must_be_halfword_aligned(self) -> None:
        with self.assertRaises(ProfileError) as ctx:
            InstructionSkipConfig(target_addresses=[(0x1001, 0x2000)])
        self.assertIn("halfword-aligned", str(ctx.exception))

    def test_skip_count_minimum_is_one(self) -> None:
        cfg = InstructionSkipConfig(skip_count=0)
        self.assertEqual(cfg.skip_count, 1)

    def test_skip_count_negative_clamped(self) -> None:
        cfg = InstructionSkipConfig(skip_count=-5)
        self.assertEqual(cfg.skip_count, 1)


class ParseInstructionSkipConfigTest(unittest.TestCase):
    """Test YAML parsing of instruction_skip_config."""

    def test_none_returns_none(self) -> None:
        self.assertIsNone(_parse_instruction_skip_config(None))

    def test_valid_yaml(self) -> None:
        raw = {
            "target_addresses": [
                {"start": "0x1000", "end": "0x2000"},
                {"start": "0x3000", "end": "0x3100"},
            ],
            "skip_count": 2,
        }
        cfg = _parse_instruction_skip_config(raw)
        self.assertIsNotNone(cfg)
        self.assertEqual(len(cfg.target_addresses), 2)
        self.assertEqual(cfg.target_addresses[0], (0x1000, 0x2000))
        self.assertEqual(cfg.target_addresses[1], (0x3000, 0x3100))
        self.assertEqual(cfg.skip_count, 2)

    def test_default_skip_count(self) -> None:
        raw = {"target_addresses": [{"start": "0x1000", "end": "0x2000"}]}
        cfg = _parse_instruction_skip_config(raw)
        self.assertEqual(cfg.skip_count, 1)

    def test_non_dict_raises(self) -> None:
        with self.assertRaises(ProfileError):
            _parse_instruction_skip_config("not a dict")

    def test_non_list_target_addresses_raises(self) -> None:
        with self.assertRaises(ProfileError):
            _parse_instruction_skip_config({"target_addresses": "not a list"})

    def test_invalid_region_raises(self) -> None:
        with self.assertRaises(ProfileError):
            _parse_instruction_skip_config(
                {"target_addresses": ["not a dict"]}
            )

    def test_missing_start_raises(self) -> None:
        with self.assertRaises(ProfileError):
            _parse_instruction_skip_config(
                {"target_addresses": [{"end": "0x2000"}]}
            )

    def test_missing_end_raises(self) -> None:
        with self.assertRaises(ProfileError):
            _parse_instruction_skip_config(
                {"target_addresses": [{"start": "0x1000"}]}
            )

    def test_invalid_skip_count_raises(self) -> None:
        with self.assertRaises(ProfileError):
            _parse_instruction_skip_config({"skip_count": -1})


class VerificationProbeConfigTest(unittest.TestCase):
    def test_parse_verification_probes(self) -> None:
        probes = _parse_verification_probes(
            [
                {
                    "symbol": "bootutil_img_validate",
                    "return_register": "r0",
                    "success_value": 0,
                    "label": "hash_validation",
                },
                {
                    "symbol": "boot_validate_slot.isra.3",
                    "return_register": "w0",
                    "success_value": 0,
                    "label": "slot_validation",
                },
            ]
        )
        self.assertEqual([p.label for p in probes], ["hash_validation", "slot_validation"])
        self.assertEqual(probes[0].return_register, "r0")
        self.assertEqual(probes[1].return_register, "r0")
        self.assertEqual(probes[1].return_register_index, 0)

    def test_duplicate_labels_raise(self) -> None:
        with self.assertRaises(ProfileError):
            _parse_verification_probes(
                [
                    {"symbol": "a", "label": "dup"},
                    {"symbol": "b", "label": "dup"},
                ]
            )

    def test_invalid_register_raises(self) -> None:
        with self.assertRaises(ProfileError):
            _parse_verification_probes(
                [{"symbol": "bootutil_img_validate", "return_register": "pc"}]
            )

    def test_parse_verification_bypass_probe_alias(self) -> None:
        probes = _parse_verification_bypass_probe(
            {
                "enabled": True,
                "probe_functions": [
                    {
                        "symbol": "bootutil_img_validate",
                        "expected_success_value": 0,
                        "layer": "hash_validation",
                    },
                    {
                        "symbol": "boot_validate_slot.isra.3",
                        "return_register": "w0",
                        "expected_success_value": 0,
                        "layer": "slot_validation",
                    },
                ],
            }
        )
        self.assertEqual([p.label for p in probes], ["hash_validation", "slot_validation"])
        self.assertEqual(probes[0].success_value, 0)
        self.assertEqual(probes[1].return_register, "r0")

    def test_disabled_verification_bypass_probe_alias_returns_empty(self) -> None:
        probes = _parse_verification_bypass_probe(
            {
                "enabled": False,
                "probe_functions": [
                    {"symbol": "bootutil_img_validate", "layer": "hash_validation"}
                ],
            }
        )
        self.assertEqual(probes, [])

    def test_probe_summary_tracks_first_return_for_classification(self) -> None:
        resc_text = RESC.read_text(encoding="utf-8")
        self.assertIn("first_return_value", resc_text)
        self.assertIn("first_bypassed", resc_text)
        self.assertIn("'bypassed': bool(capture.get('first_bypassed'))", resc_text)


class InstructionSkipSymbolResolutionTest(unittest.TestCase):
    EXAMPLE_ELF = ROOT / "examples" / "vulnerable_ota" / "firmware.elf"
    ZERO_SIZE_ELF = (
        ROOT / "results" / "oss_validation" / "assets" / "oss_mcuboot_mcuboot_swap_current_guard.elf"
    )

    def _write_profile(self, tempdir: Path, target_block: str) -> Path:
        profile_path = tempdir / "profile.yaml"
        profile_path.write_text(
            textwrap.dedent(
                f"""
                schema_version: 1
                name: instruction_skip_symbol_profile
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: {self.EXAMPLE_ELF}
                  entry: 0x10000000
                memory:
                  sram: {{ start: 0x20000000, end: 0x20020000 }}
                  write_granularity: 4
                  slots:
                    primary: {{ base: 0x10000000, size: 0x1000 }}
                    staging: {{ base: 0x10001000, size: 0x1000 }}
                fault_sweep:
                  fault_types: [instruction_skip]
                  evaluation_mode: execute
                  instruction_skip_config:
                    target_addresses:
                {target_block}
                """
            ).strip()
            + "\n",
            encoding="utf-8",
        )
        return profile_path

    def test_load_profile_resolves_single_symbol_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profile_path = self._write_profile(
                Path(td),
                "      - { symbol: Reset }",
            )
            stderr = StringIO()
            with redirect_stderr(stderr):
                profile = load_profile(profile_path)
        self.assertEqual(
            profile.fault_sweep.instruction_skip_config.target_addresses,
            [(0x10000044, 0x100000C8)],
        )
        self.assertIn("Resolved 'Reset' -> Reset_Handler", stderr.getvalue())
        self.assertIn("65 fault points", stderr.getvalue())

    def test_symbol_target_resolves_multiple_matches(self) -> None:
        cfg = _parse_instruction_skip_config(
            {"target_addresses": [{"symbol": "Handler"}]},
            bootloader_elf=str(self.EXAMPLE_ELF),
        )
        self.assertEqual(
            cfg.target_addresses,
            [(0x10000040, 0x10000042), (0x10000044, 0x100000C8)],
        )

    def test_symbol_target_no_match_lists_available_symbols(self) -> None:
        with self.assertRaises(ProfileError) as ctx:
            _parse_instruction_skip_config(
                {"target_addresses": [{"symbol": "NoSuchFunction"}]},
                bootloader_elf=str(self.EXAMPLE_ELF),
            )
        message = str(ctx.exception)
        self.assertIn("Available function symbols:", message)
        self.assertIn("Default_Handler", message)
        self.assertIn("Reset_Handler", message)

    def test_mixed_symbol_and_explicit_ranges_are_allowed(self) -> None:
        cfg = _parse_instruction_skip_config(
            {
                "target_addresses": [
                    {"symbol": "Default"},
                    {"start": "0x2000", "end": "0x2008"},
                ]
            },
            bootloader_elf=str(self.EXAMPLE_ELF),
        )
        self.assertEqual(
            cfg.target_addresses,
            [(0x10000040, 0x10000042), (0x2000, 0x2008)],
        )

    def test_zero_size_function_uses_next_function_start(self) -> None:
        if not self.ZERO_SIZE_ELF.exists():
            self.skipTest("zero-size ELF fixture not present")
        cfg = _parse_instruction_skip_config(
            {"target_addresses": [{"symbol": "arch_cpu_idle"}]},
            bootloader_elf=str(self.ZERO_SIZE_ELF),
        )
        self.assertEqual(cfg.target_addresses, [(0x1F38, 0x1F54)])

    def test_glob_star_matches_multiple_symbols(self) -> None:
        """A trailing glob ``*_Handler`` should match both Default_Handler and Reset_Handler."""
        cfg = _parse_instruction_skip_config(
            {"target_addresses": [{"symbol": "*_Handler"}]},
            bootloader_elf=str(self.EXAMPLE_ELF),
        )
        self.assertEqual(
            cfg.target_addresses,
            [(0x10000040, 0x10000042), (0x10000044, 0x100000C8)],
        )

    def test_glob_prefix_star_matches(self) -> None:
        """``Reset*`` should match Reset_Handler."""
        cfg = _parse_instruction_skip_config(
            {"target_addresses": [{"symbol": "Reset*"}]},
            bootloader_elf=str(self.EXAMPLE_ELF),
        )
        self.assertEqual(
            cfg.target_addresses,
            [(0x10000044, 0x100000C8)],
        )

    def test_glob_question_mark_matches(self) -> None:
        """``Reset_Handle?`` should match Reset_Handler."""
        cfg = _parse_instruction_skip_config(
            {"target_addresses": [{"symbol": "Reset_Handle?"}]},
            bootloader_elf=str(self.EXAMPLE_ELF),
        )
        self.assertEqual(
            cfg.target_addresses,
            [(0x10000044, 0x100000C8)],
        )

    def test_glob_no_match_raises(self) -> None:
        """A glob that matches nothing should raise with available symbols."""
        with self.assertRaises(ProfileError) as ctx:
            _parse_instruction_skip_config(
                {"target_addresses": [{"symbol": "Zzz*"}]},
                bootloader_elf=str(self.EXAMPLE_ELF),
            )
        self.assertIn("Available function symbols:", str(ctx.exception))

    def test_exact_match_still_works_with_no_glob(self) -> None:
        """An exact symbol name without glob chars uses substring matching."""
        cfg = _parse_instruction_skip_config(
            {"target_addresses": [{"symbol": "Reset_Handler"}]},
            bootloader_elf=str(self.EXAMPLE_ELF),
        )
        self.assertEqual(
            cfg.target_addresses,
            [(0x10000044, 0x100000C8)],
        )


class FaultSweepConfigIntegrationTest(unittest.TestCase):
    """Verify instruction_skip_config integrates into FaultSweepConfig."""

    def test_default_is_none(self) -> None:
        fs = FaultSweepConfig()
        self.assertIsNone(fs.instruction_skip_config)

    def test_can_set_config(self) -> None:
        isc = InstructionSkipConfig(
            target_addresses=[(0x1000, 0x2000)], skip_count=1
        )
        probe = VerificationProbeConfig(
            symbol="bootutil_img_validate",
            return_register="r0",
            return_register_index=0,
            success_value=0,
            label="hash_validation",
        )
        fs = FaultSweepConfig(
            fault_types=["instruction_skip"],
            instruction_skip_config=isc,
            verification_probes=[probe],
        )
        self.assertIsNotNone(fs.instruction_skip_config)
        self.assertEqual(fs.instruction_skip_config.target_addresses, [(0x1000, 0x2000)])
        self.assertEqual(fs.verification_probes[0].label, "hash_validation")


class InstructionSkipPlannerRangeFilterTest(unittest.TestCase):
    """Instruction-skip addresses must honor fault_start/fault_end."""

    EXAMPLE_ELF = ROOT / "examples" / "vulnerable_ota" / "firmware.elf"

    def test_fault_start_end_narrow_symbol_range(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profile_path = Path(td) / "profile.yaml"
            profile_path.write_text(
                textwrap.dedent(
                    f"""
                    schema_version: 1
                    name: instruction_skip_range_filter_profile
                    platform: platforms/cortex_m4_flash_fast.repl
                    flash_backend: faultFlash
                    bootloader:
                      elf: {self.EXAMPLE_ELF}
                      entry: 0x10000000
                    memory:
                      sram: {{ start: 0x20000000, end: 0x20020000 }}
                      write_granularity: 4
                      slots:
                        primary: {{ base: 0x10000000, size: 0x1000 }}
                        staging: {{ base: 0x10001000, size: 0x1000 }}
                    fault_sweep:
                      fault_types: [instruction_skip]
                      evaluation_mode: execute
                      instruction_skip_config:
                        target_addresses:
                          - {{ symbol: Reset }}
                    """
                ).strip()
                + "\n",
                encoding="utf-8",
            )
            profile = load_profile(profile_path)

        plan = build_fault_plan(
            profile,
            CalibrationInputs(max_writes=0),
            fault_start=0x10000048,
            fault_end=0x1000004C,
        )

        self.assertEqual(plan.fault_points, [0x10000048, 0x1000004A])
        self.assertEqual(plan.fault_types_list, ["i:0x10000048", "i:0x1000004A"])

    def test_relative_elf_resolves_against_repo_root(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_root = Path(td)
            relative_elf = Path("consumer-assets") / "bootloader.elf"
            expected_elf = repo_root / relative_elf
            expected_elf.parent.mkdir()
            expected_elf.touch()
            profile_path = repo_root / "profile.yaml"
            profile_path.write_text(
                textwrap.dedent(
                    f"""
                    schema_version: 1
                    name: instruction_skip_relative_elf_profile
                    platform: platforms/cortex_m4_flash_fast.repl
                    flash_backend: faultFlash
                    bootloader:
                      elf: {relative_elf}
                      entry: 0x10000000
                    memory:
                      sram: {{ start: 0x20000000, end: 0x20020000 }}
                      write_granularity: 4
                      slots:
                        primary: {{ base: 0x10000000, size: 0x1000 }}
                        staging: {{ base: 0x10001000, size: 0x1000 }}
                    fault_sweep:
                      fault_types: [instruction_skip]
                      evaluation_mode: execute
                      instruction_skip_config:
                        include_literal_pools: false
                        target_addresses:
                          - {{ start: 0x1000, end: 0x1004 }}
                    """
                ).strip()
                + "\n",
                encoding="utf-8",
            )
            profile = load_profile(profile_path)

            with (
                mock.patch(
                    "fault_plan.make_elf_halfword_reader",
                    return_value=None,
                ) as reader,
                mock.patch(
                    "thumb_classify.find_literal_pools",
                    return_value=set(),
                ) as literal_pools,
            ):
                build_fault_plan(
                    profile,
                    CalibrationInputs(max_writes=0),
                    repo_root=repo_root,
                )

            reader.assert_called_once_with(str(expected_elf))
            literal_pools.assert_called_once_with(
                str(expected_elf),
                [(0x1000, 0x1004)],
            )


class InstructionSkipQuickSamplingTest(unittest.TestCase):
    EXAMPLE_ELF = ROOT / "examples" / "vulnerable_ota" / "firmware.elf"

    def test_quick_samples_each_target_range(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profile_path = Path(td) / "profile.yaml"
            profile_path.write_text(
                textwrap.dedent(
                    f"""
                    schema_version: 1
                    name: instruction_skip_quick_sampling_profile
                    platform: platforms/cortex_m4_flash_fast.repl
                    flash_backend: faultFlash
                    bootloader:
                      elf: {self.EXAMPLE_ELF}
                      entry: 0x10000000
                    memory:
                      sram: {{ start: 0x20000000, end: 0x20020000 }}
                      write_granularity: 4
                      slots:
                        exec: {{ base: 0x10000000, size: 0x1000 }}
                        staging: {{ base: 0x10001000, size: 0x1000 }}
                    fault_sweep:
                      fault_types: [instruction_skip]
                      evaluation_mode: execute
                      instruction_skip_config:
                        target_addresses:
                          - {{ start: 0x1000, end: 0x1014 }}
                          - {{ start: 0x2000, end: 0x2014 }}
                          - {{ start: 0x3000, end: 0x3006 }}
                    """
                ).strip()
                + "\n",
                encoding="utf-8",
            )
            profile = load_profile(profile_path)

        with mock.patch("fault_plan.make_elf_halfword_reader", return_value=None):
            plan = build_fault_plan(
                profile,
                CalibrationInputs(max_writes=0),
                quick=True,
            )

        self.assertEqual(
            plan.fault_points,
            [
                0x1000,
                0x1004,
                0x1008,
                0x100C,
                0x1012,
                0x2000,
                0x2004,
                0x2008,
                0x200C,
                0x2012,
                0x3000,
                0x3002,
                0x3004,
            ],
        )
        self.assertEqual(
            plan.fault_types_list,
            [
                "i:0x1000",
                "i:0x1004",
                "i:0x1008",
                "i:0x100C",
                "i:0x1012",
                "i:0x2000",
                "i:0x2004",
                "i:0x2008",
                "i:0x200C",
                "i:0x2012",
                "i:0x3000",
                "i:0x3002",
                "i:0x3004",
            ],
        )

    def test_quick_prioritizes_branch_and_compare_sites(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profile_path = Path(td) / "profile.yaml"
            profile_path.write_text(
                textwrap.dedent(
                    f"""
                    schema_version: 1
                    name: instruction_skip_quick_priority_profile
                    platform: platforms/cortex_m4_flash_fast.repl
                    flash_backend: faultFlash
                    bootloader:
                      elf: {self.EXAMPLE_ELF}
                      entry: 0x10000000
                    memory:
                      sram: {{ start: 0x20000000, end: 0x20020000 }}
                      write_granularity: 4
                      slots:
                        exec: {{ base: 0x10000000, size: 0x1000 }}
                        staging: {{ base: 0x10001000, size: 0x1000 }}
                    fault_sweep:
                      fault_types: [instruction_skip]
                      evaluation_mode: execute
                      instruction_skip_config:
                        target_addresses:
                          - {{ start: 0x1000, end: 0x1014 }}
                    """
                ).strip()
                + "\n",
                encoding="utf-8",
            )
            profile = load_profile(profile_path)

        mapping = {
            0x1000: 0x6800,
            0x1002: 0x6801,
            0x1004: 0x6802,
            0x1006: 0xE001,
            0x1008: 0x6804,
            0x100A: 0x2C01,
            0x100C: 0x6806,
            0x100E: 0x6807,
            0x1010: 0x6808,
            0x1012: 0x6809,
        }

        def read_halfword(addr: int) -> int:
            return mapping[int(addr)]

        with mock.patch("fault_plan.make_elf_halfword_reader", return_value=read_halfword):
            plan = build_fault_plan(
                profile,
                CalibrationInputs(max_writes=0),
                quick=True,
            )

        self.assertEqual(len(plan.fault_points), 5)
        self.assertIn(0x1006, plan.fault_points)
        self.assertIn(0x100A, plan.fault_points)

    def test_quick_keeps_tail_branch_and_compare_sites(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profile_path = Path(td) / "profile.yaml"
            profile_path.write_text(
                textwrap.dedent(
                    f"""
                    schema_version: 1
                    name: instruction_skip_quick_tail_priority_profile
                    platform: platforms/cortex_m4_flash_fast.repl
                    flash_backend: faultFlash
                    bootloader:
                      elf: {self.EXAMPLE_ELF}
                      entry: 0x10000000
                    memory:
                      sram: {{ start: 0x20000000, end: 0x20020000 }}
                      write_granularity: 4
                      slots:
                        exec: {{ base: 0x10000000, size: 0x1000 }}
                        staging: {{ base: 0x10001000, size: 0x1000 }}
                    fault_sweep:
                      fault_types: [instruction_skip]
                      evaluation_mode: execute
                      instruction_skip_config:
                        target_addresses:
                          - {{ start: 0x1000, end: 0x1016 }}
                    """
                ).strip()
                + "\n",
                encoding="utf-8",
            )
            profile = load_profile(profile_path)

        mapping = {
            0x1000: 0x6800,
            0x1002: 0xE001,
            0x1004: 0x6802,
            0x1006: 0x2801,
            0x1008: 0x6804,
            0x100A: 0x6805,
            0x100C: 0xB108,
            0x100E: 0x6807,
            0x1010: 0x4283,
            0x1012: 0x6809,
            0x1014: 0x680A,
        }

        def read_halfword(addr: int) -> int:
            return mapping[int(addr)]

        with mock.patch("fault_plan.make_elf_halfword_reader", return_value=read_halfword):
            plan = build_fault_plan(
                profile,
                CalibrationInputs(max_writes=0),
                quick=True,
            )

        self.assertIn(0x100C, plan.fault_points)
        self.assertIn(0x1010, plan.fault_points)


class VerificationProbeRobotVarsTest(unittest.TestCase):
    EXAMPLE_ELF = ROOT / "examples" / "vulnerable_ota" / "firmware.elf"

    def test_robot_vars_emit_verification_probe_payload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profile_path = Path(td) / "profile.yaml"
            profile_path.write_text(
                textwrap.dedent(
                    f"""
                    schema_version: 1
                    name: instruction_skip_verification_probe_profile
                    platform: platforms/cortex_m4_flash_fast.repl
                    flash_backend: faultFlash
                    bootloader:
                      elf: {self.EXAMPLE_ELF}
                      entry: 0x10000000
                    memory:
                      sram: {{ start: 0x20000000, end: 0x20020000 }}
                      write_granularity: 4
                      slots:
                        exec: {{ base: 0x10000000, size: 0x1000 }}
                        staging: {{ base: 0x10001000, size: 0x1000 }}
                    fault_sweep:
                      fault_types: [instruction_skip]
                      evaluation_mode: execute
                      instruction_skip_config:
                        target_addresses:
                          - {{ symbol: Reset }}
                      verification_probes:
                        - symbol: bootutil_img_validate
                          return_register: r0
                          success_value: 0
                          label: hash_validation
                    """
                ).strip()
                + "\n",
                encoding="utf-8",
            )
            profile = load_profile(profile_path)
            robot_vars = profile.robot_vars(ROOT)
        payload = next(
            rv.split(":", 1)[1]
            for rv in robot_vars
            if rv.startswith("VERIFICATION_PROBES:")
        )
        decoded = json.loads(base64.b64decode(payload).decode("utf-8"))
        self.assertEqual(decoded[0]["label"], "hash_validation")
        self.assertEqual(decoded[0]["return_register"], "r0")

    def test_verification_bypass_probe_alias_emits_same_payload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profile_path = Path(td) / "profile.yaml"
            profile_path.write_text(
                textwrap.dedent(
                    f"""
                    schema_version: 1
                    name: instruction_skip_verification_bypass_probe_alias_profile
                    platform: platforms/cortex_m4_flash_fast.repl
                    flash_backend: faultFlash
                    bootloader:
                      elf: {self.EXAMPLE_ELF}
                      entry: 0x10000000
                    memory:
                      sram: {{ start: 0x20000000, end: 0x20020000 }}
                      write_granularity: 4
                      slots:
                        exec: {{ base: 0x10000000, size: 0x1000 }}
                        staging: {{ base: 0x10001000, size: 0x1000 }}
                    fault_sweep:
                      fault_types: [instruction_skip]
                      evaluation_mode: execute
                      instruction_skip_config:
                        target_addresses:
                          - {{ symbol: Reset }}
                      verification_bypass_probe:
                        enabled: true
                        probe_functions:
                          - symbol: bootutil_img_validate
                            expected_success_value: 0
                            layer: hash_validation
                    """
                ).strip()
                + "\n",
                encoding="utf-8",
            )
            profile = load_profile(profile_path)
            robot_vars = profile.robot_vars(ROOT)
        payload = next(
            rv.split(":", 1)[1]
            for rv in robot_vars
            if rv.startswith("VERIFICATION_PROBES:")
        )
        decoded = json.loads(base64.b64decode(payload).decode("utf-8"))
        self.assertEqual(decoded[0]["label"], "hash_validation")
        self.assertEqual(decoded[0]["success_value"], 0)

    def test_new_and_old_verification_probe_configs_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profile_path = Path(td) / "profile.yaml"
            profile_path.write_text(
                textwrap.dedent(
                    f"""
                    schema_version: 1
                    name: instruction_skip_verification_probe_conflict_profile
                    platform: platforms/cortex_m4_flash_fast.repl
                    flash_backend: faultFlash
                    bootloader:
                      elf: {self.EXAMPLE_ELF}
                      entry: 0x10000000
                    memory:
                      sram: {{ start: 0x20000000, end: 0x20020000 }}
                      write_granularity: 4
                      slots:
                        exec: {{ base: 0x10000000, size: 0x1000 }}
                        staging: {{ base: 0x10001000, size: 0x1000 }}
                    fault_sweep:
                      fault_types: [instruction_skip]
                      evaluation_mode: execute
                      instruction_skip_config:
                        target_addresses:
                          - {{ symbol: Reset }}
                      verification_probes:
                        - symbol: bootutil_img_validate
                          label: hash_validation
                      verification_bypass_probe:
                        enabled: true
                        probe_functions:
                          - symbol: boot_validate_slot
                            layer: slot_validation
                    """
                ).strip()
                + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(ProfileError):
                load_profile(profile_path)


class VerificationProbeProfileFixtureTest(unittest.TestCase):
    def test_nxboot_probe_profile_loads(self) -> None:
        profile = load_profile(ROOT / "profiles" / "nxboot_style_instruction_skip_probe.yaml")
        self.assertEqual(profile.fault_sweep.verification_probes[0].label, "image_validation")
        self.assertEqual(profile.fault_sweep.verification_probes[0].success_value, 0)

    def test_mcuboot_probe_profile_loads(self) -> None:
        profile = load_profile(
            ROOT / "profiles" / "mcuboot_head_move_nrf52_verify_instruction_skip_probe.yaml"
        )
        labels = [p.label for p in profile.fault_sweep.verification_probes]
        self.assertEqual(labels, ["hash_validation", "slot_validation"])
        self.assertEqual(profile.fault_sweep.verification_probes[0].success_value, 0)
        self.assertEqual(profile.fault_sweep.verification_probes[1].success_value, 0)


class FaultPointGenerationTest(unittest.TestCase):
    """Verify instruction_skip fault points are generated from address ranges."""

    @staticmethod
    def _reader(mapping):
        def read_halfword(addr):
            if addr not in mapping:
                raise KeyError(addr)
            return mapping[addr]

        return read_halfword

    @classmethod
    def _enumerate(cls, isc: InstructionSkipConfig, mapping):
        sc = isc.skip_count if isc.skip_count > 0 else 1
        read_halfword = cls._reader(mapping)
        addrs = []
        for start, end in isc.target_addresses:
            addrs.extend(
                enumerate_instruction_skip_addresses(
                    read_halfword,
                    start,
                    end,
                    skip_count=sc,
                )
            )
        return addrs

    def test_is_thumb_32bit_first_halfword(self) -> None:
        self.assertTrue(is_thumb_32bit_first_halfword(0xF000))
        self.assertTrue(is_thumb_32bit_first_halfword(0xF800))
        self.assertTrue(is_thumb_32bit_first_halfword(0xE800))
        self.assertFalse(is_thumb_32bit_first_halfword(0x4770))
        self.assertFalse(is_thumb_32bit_first_halfword(0xBF00))
        self.assertFalse(is_thumb_32bit_first_halfword(0xB500))

    def test_address_enumeration(self) -> None:
        """Mixed-width instruction ranges should skip second halfwords."""
        isc = InstructionSkipConfig(
            target_addresses=[(0x1000, 0x1010)],
            skip_count=1,
        )
        mapping = {
            0x1000: 0xB500,
            0x1002: 0xF000,
            0x1004: 0xF800,
            0x1006: 0x4770,
            0x1008: 0xF000,
            0x100A: 0xF800,
            0x100C: 0xBF00,
            0x100E: 0x4770,
        }
        addrs = self._enumerate(isc, mapping)
        self.assertEqual(addrs, [0x1000, 0x1002, 0x1006, 0x1008, 0x100C, 0x100E])

    def test_multiple_ranges(self) -> None:
        isc = InstructionSkipConfig(
            target_addresses=[(0x1000, 0x1004), (0x2000, 0x2006)],
        )
        mapping = {
            0x1000: 0xB500,
            0x1002: 0x4770,
            0x2000: 0xF000,
            0x2002: 0xF800,
            0x2004: 0x4770,
        }
        addrs = self._enumerate(isc, mapping)
        self.assertEqual(addrs, [0x1000, 0x1002, 0x2000, 0x2004])

    def test_fault_type_code_format(self) -> None:
        """Fault type codes should be 'i:0xADDR' format."""
        addr = 0x1234
        code = "i:0x{:X}".format(addr)
        self.assertEqual(code, "i:0x1234")
        # Parse it back
        parts = code.split(":")
        self.assertEqual(parts[0], "i")
        self.assertEqual(int(parts[1], 0), 0x1234)

    def test_skip_count_boundary_no_overflow(self) -> None:
        """With skip_count=3, addresses within 4 bytes of region_end must be excluded.

        Patching 3 consecutive halfwords (6 bytes) from start address must
        not extend past region_end.  So the last valid start is
        region_end - skip_count * 2 (exclusive upper bound of range).
        """
        # Region: 0x1000..0x100C (12 bytes = 6 halfwords)
        isc = InstructionSkipConfig(
            target_addresses=[(0x1000, 0x100C)],
            skip_count=3,
        )
        mapping = {
            0x1000: 0xB500,
            0x1002: 0xF000,
            0x1004: 0xF800,
            0x1006: 0x4770,
            0x1008: 0xBF00,
            0x100A: 0x4770,
        }
        addrs = self._enumerate(isc, mapping)
        # Instructions are [16-bit, 32-bit, 16-bit, 16-bit, 16-bit].
        # A 3-instruction skip fits at 0x1000, 0x1002, and 0x1006 only.
        self.assertEqual(len(addrs), 3)
        self.assertEqual(addrs[0], 0x1000)
        self.assertEqual(addrs[-1], 0x1006)

    def test_skip_count_1_unchanged(self) -> None:
        """skip_count=1 should still hit every real instruction boundary."""
        isc = InstructionSkipConfig(
            target_addresses=[(0x1000, 0x1008)],
            skip_count=1,
        )
        mapping = {
            0x1000: 0xB500,
            0x1002: 0x4770,
            0x1004: 0xBF00,
            0x1006: 0x4770,
        }
        addrs = self._enumerate(isc, mapping)
        self.assertEqual(len(addrs), 4)
        self.assertEqual(addrs[-1], 0x1006)

    def test_skip_count_equals_region_size(self) -> None:
        """When skip_count covers the entire region, only one address is valid."""
        # Two 16-bit instructions, skip_count=2.
        isc = InstructionSkipConfig(
            target_addresses=[(0x2000, 0x2004)],
            skip_count=2,
        )
        mapping = {
            0x2000: 0xB500,
            0x2002: 0x4770,
        }
        addrs = self._enumerate(isc, mapping)
        self.assertEqual(addrs, [0x2000])

    def test_skip_count_exceeds_region(self) -> None:
        """When skip_count > region halfwords, no addresses should be enumerated."""
        # Two 16-bit instructions, skip_count=3.
        isc = InstructionSkipConfig(
            target_addresses=[(0x3000, 0x3004)],
            skip_count=3,
        )
        mapping = {
            0x3000: 0xB500,
            0x3002: 0x4770,
        }
        addrs = self._enumerate(isc, mapping)
        self.assertEqual(addrs, [])

    def test_skip_count_treats_32bit_instruction_as_single_instruction(self) -> None:
        isc = InstructionSkipConfig(
            target_addresses=[(0x4000, 0x4008)],
            skip_count=2,
        )
        mapping = {
            0x4000: 0xF000,
            0x4002: 0xF800,
            0x4004: 0x4770,
            0x4006: 0xBF00,
        }
        addrs = self._enumerate(isc, mapping)
        self.assertEqual(addrs, [0x4000, 0x4004])

    def test_patch_plan_nops_both_halfwords_of_32bit_instruction(self) -> None:
        mapping = {
            0x5000: 0xF000,
            0x5002: 0xF800,
        }
        patch = build_instruction_skip_patch_plan(
            self._reader(mapping),
            0x5000,
            1,
            patch_model="nop",
        )
        self.assertTrue(patch["supported"])
        self.assertEqual(patch["patched_addresses"], [0x5000, 0x5002])
        self.assertEqual(patch["original_halfwords"], [0xF000, 0xF800])
        self.assertEqual(patch["patched_halfwords"], [0xBF00, 0xBF00])

    def test_patch_plan_skip_count_two_nops_two_instructions(self) -> None:
        mapping = {
            0x6000: 0xF000,
            0x6002: 0xF800,
            0x6004: 0x4770,
        }
        patch = build_instruction_skip_patch_plan(
            self._reader(mapping),
            0x6000,
            2,
            patch_model="nop",
        )
        self.assertTrue(patch["supported"])
        self.assertEqual(patch["patched_addresses"], [0x6000, 0x6002, 0x6004])
        self.assertEqual(patch["patched_halfwords"], [0xBF00, 0xBF00, 0xBF00])


class TrackedInstructionSkipProfileTest(unittest.TestCase):
    """Validate tracked example instruction-skip profile layout and planning."""

    def test_instruction_skip_symbols_example_has_valid_boot_layout_and_mixed_targets(self) -> None:
        from elftools.elf.elffile import ELFFile

        profile_path = ROOT / "profiles" / "examples" / "instruction_skip_symbols.yaml"
        profile = load_profile(profile_path, strict=True, validate_runtime=True)

        repl_text = (ROOT / profile.platform).read_text(encoding="utf-8")
        self.assertIn(
            f"MappedMemory @ sysbus 0x{profile.bootloader_entry:08X}",
            repl_text,
            f"Platform {profile.platform} does not map MappedMemory at bootloader_entry 0x{profile.bootloader_entry:X}",
        )
        self.assertIn("exec", profile.images)
        self.assertIn("staging", profile.images)
        exec_slot = profile.memory.slots["exec"]
        self.assertFalse(
            exec_slot.base <= profile.bootloader_entry < exec_slot.base + exec_slot.size,
            "exec slot must not overlap bootloader.entry",
        )
        self.assertEqual(len(profile.fault_sweep.instruction_skip_config.target_addresses), 2)

        with open(ROOT / profile.bootloader_elf, "rb") as handle:
            elf = ELFFile(handle)
            symtab = elf.get_section_by_name(".symtab")
            target_sym = symtab.get_symbol_by_name("validate_image")[0]
            bounds = (
                target_sym["st_value"] & ~1,
                (target_sym["st_value"] & ~1) + target_sym["st_size"],
            )
            maps = sorted(
                (sym["st_value"], sym.name.split(".")[0])
                for sym in symtab.iter_symbols()
                if sym["st_shndx"] == target_sym["st_shndx"]
                and sym.name.split(".")[0] in ("$d", "$t")
            )

        for quick in (False, True):
            plan = build_fault_plan(profile, CalibrationInputs(0, 0), quick=quick)
            selected = [int(entry.split(":")[1], 16) for entry in plan.fault_types_list]
            self.assertGreater(len(selected), 0)
            literal_pool_points = [
                addr
                for addr in selected
                if bounds[0] <= addr < bounds[1]
                and max(m for m in maps if m[0] <= addr)[1] == "$d"
            ]
            self.assertEqual(literal_pool_points, [])

    def test_slow_instruction_skip_profiles_declare_explicit_phase1_wall_budgets(self) -> None:
        expected_budgets = {
            "nxboot_style_instruction_skip.yaml": 90.0,
            "nxboot_style_instruction_skip_boot_logic.yaml": 150.0,
            "esp_idf_ota_upgrade_instruction_skip.yaml": 120.0,
        }
        for filename, expected_wall_s in expected_budgets.items():
            with self.subTest(profile=filename):
                profile = load_profile(
                    ROOT / "profiles" / filename, strict=True, validate_runtime=True
                )
                self.assertEqual(
                    profile.fault_sweep.phase1_wall_timeout_s, expected_wall_s
                )
                rvars = profile.robot_vars(ROOT)
                self.assertIn(f"PHASE1_WALL_TIMEOUT_S:{expected_wall_s}", rvars)

    def test_profile_loop_budget_allows_stall_checks_below_a_minute(self) -> None:
        profile = load_profile(ROOT / "profiles/esp_idf_ota_upgrade_instruction_skip.yaml")
        self.assertEqual(profile.fault_sweep.run_duration, "0.5")
        self.assertEqual(profile.fault_sweep.progress_stall_timeout_s, 0.5)
        self.assertEqual(profile.fault_sweep.phase1_wall_timeout_s, 120.0)

    def test_tracked_instruction_skip_stalls_fit_the_instruction_ceiling(self) -> None:
        expected_stalls = {
            "nxboot_style_instruction_skip.yaml": 0.5,
            "nxboot_style_instruction_skip_bad_image.yaml": 0.5,
            "nxboot_style_instruction_skip_boot_logic.yaml": 0.5,
            "nxboot_style_instruction_skip_probe.yaml": 0.5,
            "nxboot_style_instruction_skip_severity.yaml": 0.5,
            "examples/instruction_skip_symbols.yaml": 0.5,
            "esp_idf_ota_upgrade_instruction_skip.yaml": 0.5,
            "mcuboot_head_move_nrf52_revert_instruction_skip.yaml": 1.0,
            "mcuboot_head_move_nrf52_verify_instruction_skip.yaml": 1.0,
            "mcuboot_head_move_nrf52_verify_instruction_skip_probe.yaml": 1.0,
            "resilient_instruction_skip_severity.yaml": 1.0,
            "mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_candidates.yaml": 1.0,
            "mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_critical.yaml": 2.0,
            "mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_full.yaml": 2.0,
        }
        for rel_path, expected_stall_s in expected_stalls.items():
            with self.subTest(profile=rel_path):
                profile = load_profile(
                    ROOT / "profiles" / rel_path, strict=True, validate_runtime=True
                )
                self.assertEqual(
                    profile.fault_sweep.progress_stall_timeout_s, expected_stall_s
                )
                if profile.fault_sweep.max_step_limit is not None:
                    self.assertLess(
                        expected_stall_s,
                        profile.fault_sweep.max_step_limit / 100000000,
                    )
                else:
                    self.assertGreaterEqual(
                        expected_stall_s, float(profile.fault_sweep.run_duration)
                    )
                rvars = profile.robot_vars(ROOT)
                self.assertIn(f"PROGRESS_STALL_TIMEOUT_S:{expected_stall_s}", rvars)
                self.assertIn("PROGRESS_STALL_TIMEOUT_CONFIGURED:true", rvars)


if __name__ == "__main__":
    unittest.main()
