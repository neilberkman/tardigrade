# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""Patch a Thumb return and observe the CPU through the runtime watchdog."""
import ast
import json
import sys
import time


def _probe_message(cpu, namespace, stage, status=None):
    registers = dict(('r%d' % index, namespace['fmt_u32'](
        namespace['as_int'](cpu.GetRegisterUnsafe(index)))) for index in range(16))
    evidence = status if isinstance(status, dict) else {}
    return json.dumps({'stage': stage, 'pc': registers['r15'],
                      'registers': registers, 'stop_status': status,
                      'evidence': evidence.get('invalid_nvic_priority_write',
                                               evidence.get('unmapped_fetch', evidence)),
                      'halted': bool(cpu.IsHalted),
                      'xpsr': namespace['fmt_u32'](namespace['as_int'](cpu.XProgramStatusRegister)),
                      'instructions': namespace['as_int'](cpu.ExecutedInstructions)},
                     sort_keys=True)


def probe_terminal(root, kind):
    sys.path.insert(0, root + '/scripts')
    from thumb_instructions import build_instruction_skip_patch_plan
    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    names = set(('_runfor_fetch_preflight', '_run_for_with_watchdog',
                 '_runfor_error_status', '_nvic_priority_write_guard', '_dispatch_interrupt_begin',
                 '_ensure_interrupt_begin_hook', 'patch_instruction_halfwords',
                 'invert_thumb_branch_halfword'))
    with open(root + '/scripts/run_runtime_fault_sweep.py') as stream:
        tree = ast.parse(stream.read())
    functions = [node for node in tree.body
                 if isinstance(node, ast.FunctionDef) and node.name in names]
    interrupts = []
    namespace = {
        'monitor': monitor, 'bus': bus, '_time': time,
        'as_int': lambda value: int(getattr(value, 'RawValue', value)),
        'fmt_u32': lambda value: '0x%08X' % (value & 0xffffffff),
        'build_instruction_skip_patch_plan': build_instruction_skip_patch_plan,
        '_active_interrupt_begin_observer': [lambda index: interrupts.append(int(index)) if len(interrupts) < 100 else None],
        '_interrupt_begin_hook_cpus': [],
    }
    exec(compile(ast.Module(body=functions), '<terminal-probe>', 'exec'), namespace)
    # Valid vectors keep this probe independent of erased-vector preflight.
    bus.WriteDoubleWord(0, 0x20002000)
    bus.WriteDoubleWord(4, 0x41)
    bus.WriteDoubleWord(12, 0x81)
    bus.WriteWord(0x80, 0xe7fe)
    if kind == 'stack_return':
        # sub sp,#4; add sp,#4; pop {pc}. Skipping the add returns through
        # the local word, reproducing validate_image's missing stack release.
        code = [0xb081, 0xb001, 0xbd00]
        bus.WriteDoubleWord(0x20001ffc, 0xffffffff)
        bus.WriteDoubleWord(0x20002000, 0x81)
        start = 0x40
        skip = 0x42
        expected_pc = 0xffffffff
    else:
        # flash_write_otadata's pop followed by its NVMC address literal.
        # The skipped wide pop falls into e504: b.n 0xfffffb48.
        code = [0xe8bd, 0x83f8, 0xe504, 0x4001]
        bus.WriteWord(0x40, 0xe07a)  # b.n 0x138
        start = 0x138
        skip = 0x138
        expected_pc = 0xfffffb48
    for index, halfword in enumerate(code):
        bus.WriteWord(start + index * 2, halfword)
    patch = namespace['patch_instruction_halfwords'](skip, 1, 'nop')
    assert patch['supported'], _probe_message(cpu, namespace, 'patch', patch)
    monitor.Parse('cpu SetRegister 13 0x20002000')
    monitor.Parse('cpu SetRegister 15 0x40')
    cpu.IsHalted = False
    started = time.time()
    error = namespace['_run_for_with_watchdog'](cpu, '0.5', 90.0, label=kind)
    status = namespace['_runfor_error_status'](error) if error is not None else {'reason': 'returned'}
    status['probe'] = {
        'wall_s': time.time() - started,
        'pc': namespace['as_int'](cpu.GetRegisterUnsafe(15)),
        'ipsr': namespace['as_int'](cpu.XProgramStatusRegister) & 0x1ff,
        'instructions': namespace['as_int'](cpu.ExecutedInstructions),
        'interrupts': interrupts,
    }
    import os
    artifact = root + '/results/ci_artifacts'
    if not os.path.isdir(artifact):
        os.makedirs(artifact)
    with open(artifact + '/' + kind + '.json', 'w') as stream:
        json.dump(status, stream, sort_keys=True, indent=2)
    assert status['reason'] == 'unmapped_fetch', _probe_message(cpu, namespace, 'stop status', status)
    samples = status['unmapped_fetch']['progress_samples']
    assert status['unmapped_fetch']['source'] == 'instruction_fetch_bus_fault', _probe_message(cpu, namespace, 'stop status', status)
    assert samples[-1]['pc'] == expected_pc, _probe_message(cpu, namespace, 'fetch samples', status)
    assert status['executed_instructions'] > 0, _probe_message(cpu, namespace, 'stop status', status)
    assert 0.0 <= status['emulated_s'] < 0.5, _probe_message(cpu, namespace, 'stop status', status)
    assert namespace['as_int'](cpu.XProgramStatusRegister) & 0x1ff == 0, _probe_message(cpu, namespace, 'stop status', status)
    print(json.dumps(status, sort_keys=True))


def _artifact(root, name, data):
    import os
    directory = root + '/results/ci_artifacts'
    if not os.path.isdir(directory):
        os.makedirs(directory)
    with open(directory + '/' + name + '.json', 'w') as stream:
        json.dump(data, stream, indent=2, sort_keys=True)


def probe_nvic_priority_write(root, address, opcode):
    sys.path.insert(0, root + '/scripts')
    from thumb_instructions import build_instruction_skip_patch_plan
    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    names = set(('_runfor_fetch_preflight', '_run_for_with_watchdog',
                 '_runfor_error_status', '_nvic_priority_write_guard', 'patch_instruction_halfwords',
                 'invert_thumb_branch_halfword',
                 '_instruction_skip_execution_outcome', 'recovery_failure_outcome'))
    with open(root + '/scripts/run_runtime_fault_sweep.py') as stream:
        tree = ast.parse(stream.read())
    functions = [node for node in tree.body
                 if isinstance(node, ast.FunctionDef) and node.name in names]
    namespace = {
        'monitor': monitor, 'bus': bus, '_time': time,
        'as_int': lambda value: int(getattr(value, 'RawValue', value)),
        'fmt_u32': lambda value: '0x%08X' % (value & 0xffffffff),
        'build_instruction_skip_patch_plan': build_instruction_skip_patch_plan,
    }
    exec(compile(ast.Module(body=functions), '<nvic-priority-probe>', 'exec'), namespace)
    bus.WriteDoubleWord(0, 0x20002000)
    bus.WriteDoubleWord(4, 0x41)
    bus.WriteDoubleWord(0x20002000, 0x81)
    # A skipped pop {pc} falls into a store. Park in two-instruction loops
    # so changing PC resumes execution after the unpatched control.
    bus.WriteWord(0x40, 0xbd00)
    bus.WriteWord(0x42, opcode)
    bus.WriteWord(0x44, 0xbf00)
    bus.WriteWord(0x46, 0xe7fd)
    bus.WriteWord(0x80, 0xbf00)
    bus.WriteWord(0x82, 0xe7fd)
    monitor.Parse('cpu SetRegister 1 0xffffffff')
    monitor.Parse('cpu SetRegister 2 {}'.format(address))
    monitor.Parse('cpu SetRegister 13 0x20002000')
    monitor.Parse('cpu SetRegister 15 0x40')
    cpu.IsHalted = False
    installer = namespace.get('_nvic_priority_write_guard')
    if installer is not None:
        started = time.time()
        observer = installer(install=True)
        installation_s = time.time() - started
        _artifact(root, 'nvic_installation_%x_%x' % (address, opcode),
                  {'installation_s': installation_s, 'addresses': 488})
        print(json.dumps({'nvic_watchpoint_installation_s': installation_s,
                          'addresses': 488, 'address': address}, sort_keys=True))
        assert installer() is observer, _probe_message(cpu, namespace, 'installation reuse')
    # The unpatched return must leave even an invalid destination untouched.
    error = namespace['_run_for_with_watchdog'](cpu, '0.001', 90.0)
    assert error is None, _probe_message(cpu, namespace, 'unpatched return', error)
    assert namespace['as_int'](cpu.GetRegisterUnsafe(15)) in (0x80, 0x82), _probe_message(cpu, namespace, 'unpatched parking loop', error)
    patch = namespace['patch_instruction_halfwords'](0x40, 1, 'nop')
    assert patch['supported'], _probe_message(cpu, namespace, 'patch', patch)
    monitor.Parse('cpu SetRegister 1 0xffffffff')
    monitor.Parse('cpu SetRegister 2 {}'.format(address))
    monitor.Parse('cpu SetRegister 13 0x20002000')
    monitor.Parse('cpu SetRegister 15 0x40')
    cpu.IsHalted = False
    error = namespace['_run_for_with_watchdog'](cpu, '0.001', 90.0)
    if address == 0xe000e400:
        assert error is None, _probe_message(cpu, namespace, 'implemented store', error)
        assert namespace['as_int'](cpu.GetRegisterUnsafe(15)) in (0x44, 0x46), _probe_message(cpu, namespace, 'implemented parking loop', error)
        cpu.IsHalted = True
        return
    assert error is not None, _probe_message(cpu, namespace, 'missing access observation', error)
    status = namespace['_runfor_error_status'](error)
    observation = status['invalid_nvic_priority_write']
    assert status['reason'] == 'invalid_nvic_priority_write', _probe_message(cpu, namespace, 'stop status', status)
    assert observation['pc'] == '0x00000042', _probe_message(cpu, namespace, 'stop status', status)
    assert observation['address'] == '0x%08X' % address, _probe_message(cpu, namespace, 'stop status', status)
    assert observation['width'] == {0x6011: 4, 0x7011: 1, 0x8011: 2}[opcode], _probe_message(cpu, namespace, 'stop status', status)
    assert observation['instructions'] > 0, _probe_message(cpu, namespace, 'stop status', status)
    assert 0.0 <= observation['emulated_s'] <= 0.001, _probe_message(cpu, namespace, 'stop status', status)
    assert 'infrastructure_error' not in status, _probe_message(cpu, namespace, 'stop status', status)
    assert namespace['_instruction_skip_execution_outcome']('timeout', False, False, status) == 'no_boot', _probe_message(cpu, namespace, 'skip outcome', status)
    assert namespace['recovery_failure_outcome'](
        {'invalid_nvic_priority_write': observation}, False) == 'no_boot', _probe_message(cpu, namespace, 'failure outcome', status)
    # Renode disables a handler before interrupting the store. A second
    # patched boot on this bus must observe the same address again.
    monitor.Parse('cpu SetRegister 13 0x20002000')
    monitor.Parse('cpu SetRegister 15 0x40')
    cpu.IsHalted = False
    repeated = namespace['_run_for_with_watchdog'](cpu, '0.001', 90.0)
    assert repeated is not None, _probe_message(cpu, namespace, 'repeated store', repeated)
    assert repeated.get('error_kind') == 'invalid_nvic_priority_write', _probe_message(cpu, namespace, 'rearmed store', repeated)
    assert repeated.get('address') == observation['address'], _probe_message(cpu, namespace, 'repeated address', repeated)
    _artifact(root, 'nvic_priority_%x_%x' % (address, opcode), status)
    print(json.dumps(status, sort_keys=True))
