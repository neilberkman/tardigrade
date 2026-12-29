# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""Provision two points on one machine, with an actual cut between them."""
import ast
import os
import struct
import sys
import tempfile
from System import Array, Byte


def probe_two_point_provisioning(root, kind):
    sys.path.insert(0, os.path.join(root, 'scripts'))
    common = ('cpu: CPU.CortexM @ sysbus { cpuType: "cortex-m4"; nvic: nvic }; '
              'nvic: IRQControllers.NVIC @ sysbus 0xe000e000 { -> cpu@0 }; '
              'boot: Memory.MappedMemory @ sysbus 0x10000000 { size: 0x1000 }; '
              'sram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }; ')
    if kind == 'nvm_ctrl':
        description = common + ('nvm: Memory.NVMemory @ sysbus 0x10100000 { Size: 0x4000; WordSize: 4 }; '
            'nvm_ctrl: NVMemoryController @ sysbus 0x40000000 { Nvm: nvm; NvmBaseAddress: 0x10100000 }')
        backend_kind, name = 'slow', 'nvm_ctrl'
    elif kind == 'mramTracker':
        description = common + ('nvm: Memory.MappedMemory @ sysbus 0x10100000 { size: 0x4000 }; '
            'mramTracker: Miscellaneous.MappedMRAMTracker @ sysbus 0x40000000 '
            '{ BackingMemory: nvm; FlashBaseAddress: 0x10100000; FlashSize: 0x4000; ProgramUnitSize: 4 }')
        backend_kind, name = 'mram', 'mramTracker'
    elif kind in ('SPINORFlash', 'I2CEEPROM'):
        description = common + ('nvm: %s.%s @ sysbus 0x10100000 '
            '{ size: 0x4000; FlashBaseAddress: 0x10100000 }' % (
                'SPI' if kind == 'SPINORFlash' else 'I2C', kind))
        backend_kind, name = 'fast', 'nvm'
    elif kind == 'STM32F4FlashInterceptor':
        description = common + ('nvm: Memory.MappedMemory @ sysbus 0x10300000 { size: 0x4000 }; '
            'ctl: Miscellaneous.STM32F4FlashController @ sysbus 0x40023800 '
            '{ Flash: nvm; FlashBaseAddress: 0x10100000; FlashSize: 0x4000 }; '
            'view: Miscellaneous.STM32F4FlashInterceptor @ sysbus 0x10100000 '
            '{ BackingMemory: nvm; Controller: ctl }')
        backend_kind, name = 'fast', 'ctl'
    else:
        assert kind == 'STM32H7FlashController'
        description = common + ('bankA: Memory.MappedMemory @ sysbus 0x10100000 { size: 0x20000 }; '
            'bankB: Memory.MappedMemory @ sysbus 0x10120000 { size: 0x20000 }; '
            'ctl: Miscellaneous.STM32H7FlashController @ sysbus 0x52002000 '
            '{ flash1: bankA; flash2: bankB; FlashBaseAddress: 0x10100000 }')
        backend_kind, name = 'fast', 'ctl'
    monitor.Parse('mach create "provision_%s"' % kind)
    monitor.Parse("machine LoadPlatformDescriptionFromString '%s'" % description)
    bus = monitor.Machine.SystemBus
    data = monitor.Machine['sysbus.' + name]
    model = data.Nvm if backend_kind == 'slow' else data
    size = int(model.Size) if backend_kind in ('mram', 'slow') else int(data.FlashSize)
    backend = {'kind': backend_kind, 'data': data, 'bus_base': 0x10100000, 'bus_size': size}
    source = os.path.join(root, 'scripts', 'run_runtime_fault_sweep.py')
    with open(source) as stream:
        tree = ast.parse(stream.read())
    names = set(('_begin_boot_tree', '_begin_fault_point', '_load_images_mapping',
                 '_bus_load_binary', '_verify_loaded_binary',
                 '_bus_load_elf', '_to_byte_list', '_read_bus_bytes',
                 '_apply_pre_boot_entries', '_write_pre_boot_value'))
    scope = {'monitor': monitor, 'bus': bus, 'backend': backend, 'struct': struct,
             '_phase_setup_runs': set(), 'observed_image_loads': set(),
             'slot_load_addresses': {'exec': 0x10100400}}
    # Inspect state at the last setup operation, before a boot can change it.
    def before_boot():
        assert bytearray(bus.ReadBytes(0x10100400, 64)) == payload, kind + ' image missing'
        assert int(bus.ReadDoubleWord(0x10100500)) == pre_boot_value, kind + ' pre_boot_state missing'
        assert int(bus.ReadDoubleWord(0x10000000)) == stack_pointer, kind + ' ELF missing'
    scope['prime_bootloader_entry'] = before_boot
    try:
        from storage_provisioning import (
            ProvisioningError, clear_storage_faults, monitor_path_token, verify_bytes,
        )
    except ImportError:
        pass
    else:
        scope.update(ProvisioningError=ProvisioningError, clear_storage_faults=clear_storage_faults,
                     monitor_path_token=monitor_path_token, verify_provisioned_bytes=verify_bytes)
    exec(compile(ast.Module(body=[node for node in tree.body
                                 if isinstance(node, ast.FunctionDef) and node.name in names]), source, 'exec'), scope)
    directory = tempfile.mkdtemp(prefix='point-provisioning-')
    image_path = os.path.join(directory, 'image.bin')
    elf_path = os.path.join(directory, 'boot.elf')
    try:
        header = struct.pack('<16sHHIIIIIHHHHHH', b'\x7fELF\x01\x01\x01' + b'\0' * 9,
                             2, 40, 1, 0x10000041, 52, 0, 0, 52, 32, 1, 0, 0, 0)
        segment = struct.pack('<IIIIIIII', 1, 84, 0x10000000, 0x10000000, 8, 8, 5, 4)
        for point in range(2):
            payload = bytearray(value ^ (0xff if point else 0) for value in range(64))
            pre_boot_value = 0x87654321 if point else 0x12345678
            stack_pointer = 0x20001800 if point else 0x20002000
            with open(image_path, 'wb') as stream:
                stream.write(payload)
            with open(elf_path, 'wb') as stream:
                stream.write(header + segment + struct.pack('<II', stack_pointer, 0x10000041))
            scope['_begin_fault_point']()
            scope['_bus_load_elf'](elf_path)
            scope['_load_images_mapping']({'exec': image_path})
            scope['_apply_pre_boot_entries']([{'address': 0x10100500, 'u32': pre_boot_value}])
            assert not bool(model.FaultRequiresImmediateStop), kind + ' cut remained latched before boot'
            if point == 1:
                break
            model.TotalWordWrites = 0
            model.FaultAtWordWrite = 1
            model.WriteFaultMode = 0
            if hasattr(model, 'TrackingStartAddress'):
                model.TrackingStartAddress = 0
            if kind in ('nvm_ctrl', 'mramTracker'):
                run_stores([(0x10100100, 0xa5a5a5a5, 4)])
            elif kind == 'STM32F4FlashInterceptor':
                model.WriteTraceEnabled = True
                bus.WriteDoubleWord(0x40023c04, 0x45670123)
                bus.WriteDoubleWord(0x40023c04, 0xcdef89ab)
                run_stores([(0x40023c10, 0x201, 4), (0x10100100, 0xa5a5a5a5, 4),
                            (0x40023c10, 0x200, 4)])
            elif kind == 'STM32H7FlashController':
                model.FaultAtPageErase = 1
                bus.WriteDoubleWord(0x52002004, 0x45670123)
                bus.WriteDoubleWord(0x52002004, 0xcdef89ab)
                run_stores([(0x5200200c, 0x34, 4), (0x5200200c, 0xb4, 4)])
            elif kind == 'SPINORFlash':
                model.BusyPollsPerProgram = 0
                model.Transmit(6)
                model.FinishTransmission()
                for value in (2, 0, 1, 0, 0xa5, 0xa5, 0xa5, 0xa5):
                    model.Transmit(value)
                model.FinishTransmission()
            else:
                model.BusyPollsPerWrite = 0
                model.Write(Array[Byte]([1, 0, 0xa5, 0xa5, 0xa5, 0xa5]))
                model.FinishTransmission()
            assert bool(model.FaultRequiresImmediateStop), kind + ' first point did not cut'
        print('%s: second image, ELF and pre_boot_state verified before boot' % kind)
    finally:
        for path in (image_path, elf_path):
            if os.path.exists(path):
                os.unlink(path)
        os.rmdir(directory)
