# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""Patch a Thumb return and observe the CPU through the runtime watchdog."""
import ast
import json
import sys
import time


def probe_terminal(root, kind):
    sys.path.insert(0, root + '/scripts')
    from thumb_instructions import build_instruction_skip_patch_plan
    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    names = set(('_runfor_fetch_preflight', '_run_for_with_watchdog',
                 '_runfor_error_status', '_dispatch_interrupt_begin',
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
    assert patch['supported'], str(patch)
    monitor.Parse('cpu SP 0x20002000')
    monitor.Parse('cpu PC 0x41')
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
    assert status['reason'] == 'unmapped_fetch', str(status)
    samples = status['unmapped_fetch']['progress_samples']
    assert status['unmapped_fetch']['source'] == 'instruction_fetch_bus_fault', str(status)
    assert samples[-1]['pc'] == expected_pc, str(samples)
    assert status['executed_instructions'] > 0, str(status)
    assert 0.0 <= status['emulated_s'] < 0.5, str(status)
    assert namespace['as_int'](cpu.XProgramStatusRegister) & 0x1ff == 0, str(status)
    print(json.dumps(status, sort_keys=True))


def _artifact(root, name, data):
    import os
    directory = root + '/results/ci_artifacts'
    if not os.path.isdir(directory):
        os.makedirs(directory)
    with open(directory + '/' + name + '.json', 'w') as stream:
        json.dump(data, stream, indent=2, sort_keys=True)
