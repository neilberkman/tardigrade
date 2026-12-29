# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""Restore a real cut through the runner and copy recovery's first reads to SRAM."""
import ast
import os
import struct
import sys
import tempfile
import time


def restore_and_read_cut(root, model, name, boot, frozen):
    bus = monitor.Machine.SystemBus
    # Recovery copies all eight probed units to SRAM using guest loads.
    start = 0x800
    instructions = []
    for index in range(8):
        instructions.extend([0, 0x6801, 0, 0x6011])
    instructions.append(0xe7fe)
    literal = (start + len(instructions) * 2 + 3) & ~3
    for index in range(8):
        for position, register, address in (
            (index * 4, 0, 0x10100100 + index * 4),
            (index * 4 + 2, 2, 0x20000100 + index * 4),
        ):
            pc = (start + position * 2 + 4) & ~3
            address_slot = literal + index * 8 + (4 if register == 2 else 0)
            instructions[position] = 0x4800 | (register << 8) | ((address_slot - pc) // 4)
            bus.WriteDoubleWord(boot + address_slot, address)
    bus.WriteDoubleWord(boot, 0x20002000)
    bus.WriteDoubleWord(boot + 4, boot + start + 1)
    for index, instruction in enumerate(instructions):
        bus.WriteWord(boot + start + index * 2, instruction)

    # Supply the runner's ELF loader with the generated boot memory, including
    # the recovery reader. No compiler or firmware binary is needed.
    payload = bytearray(int(value) for value in bus.ReadBytes(boot, 0x1000))
    header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01' + b'\x00' * 9,
                         2, 40, 1, boot + start + 1, 52, 0, 0, 52, 32, 1, 0, 0, 0)
    segment = struct.pack('<IIIIIIII', 1, 84, boot, boot, len(payload), len(payload), 5, 4)
    descriptor, elf_path = tempfile.mkstemp(prefix='power-cut-recovery-', suffix='.elf')
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(header + segment)
        stream.write(payload)
    names = set((
        '_capture_fault_flash', '_snapshot_current_flash',
        'prepare_recovery_shell_state', '_restore_flash_and_boot_contents',
        'restore_flash_and_boot', '_clear_volatile_memory',
        '_bus_load_elf', 'restore_hw_init', 'prime_bootloader_entry',
        '_enable_released_cpu_time_handles',
        '_begin_boot_tree', '_replay_storage_read_bytes',
    ))
    with open(root + '/scripts/run_runtime_fault_sweep.py') as stream:
        tree = ast.parse(stream.read())
    functions = [node for node in tree.body
                 if (isinstance(node, ast.FunctionDef) and node.name in names)
                 or (isinstance(node, ast.ImportFrom) and node.module == 'storage_provisioning')]
    sys.path.insert(0, os.path.join(root, 'scripts'))
    namespace = {
        'monitor': monitor, 'bus': bus, '_time': time, 'os': os, 'struct': struct,
        'backend': {'kind': 'fast', 'data': model, 'backend_sysbus_name': name},
        'enable_machine_snapshots': False, 'reset_mode': 'warm',
        'volatile_regions': [], 'retained_regions': [],
        'bootloader_elf': elf_path, 'bootloader_entry': boot,
        'platform_repl': 'capture.repl', 'observed_image_loads': set(),
        '_phase_setup_runs': set(),
        'as_int': lambda value: int(getattr(value, 'RawValue', value)),
        'fmt_u32': lambda value: '0x%08X' % value,
        'log': lambda message: None,
        '_machine_reset': lambda **kwargs: monitor.Parse('machine Reset'),
        '_capture_recovery_marker_precondition': lambda: None,
        '_verify_recovery_marker_cleared': lambda: None,
    }
    try:
        module = ast.Module(body=functions)
        if sys.version_info[0] >= 3:
            module.type_ignores = []
        exec(compile(module, '<recovery>', 'exec'), namespace)
        saved, error = namespace['_capture_fault_flash'](2, 'w', 'probe', bool(model.FaultFired))
        assert error is None, str(error)
        namespace['_begin_boot_tree']()
        namespace['restore_flash_and_boot'](saved)
    finally:
        os.unlink(elf_path)
    assert bytearray(model.Flash.ReadBytes(0, len(frozen))) == bytearray(frozen), 'recovery backing memory differs from frozen snapshot'
    monitor.Parse('emulation RunFor "0.005"')
    observed = bytearray(bus.ReadBytes(0x20000100, 32))
    assert observed == bytearray(frozen[0x100:0x120]), 'recovery CPU did not start from frozen snapshot'
    return [int(value) for value in observed]
