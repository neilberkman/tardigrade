# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""Exercise program and erase entry points after an interrupted operation."""
import json
from System import Array, Byte

_program_cursors = {}


def run_stores(stores, boot=0x10000000):
    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    if cpu in _program_cursors:
        monitor.Parse('cpu Reset')
    # A later segment uses fresh instruction addresses on the same CPU.
    start = _program_cursors.get(cpu, 0x40)
    instructions = []
    for address, value, width in stores:
        instructions.extend([0, 0, {1: 0x7001, 2: 0x8001, 4: 0x6001}[width]])
    instructions.append(0xe7fe)
    literal = (start + len(instructions) * 2 + 3) & ~3
    _program_cursors[cpu] = (literal + len(stores) * 8 + 15) & ~15
    assert _program_cursors[cpu] <= 0x1000, 'probe program exceeds boot memory'
    for index, (address, value, width) in enumerate(stores):
        for register in (0, 1):
            pos = index * 3 + register
            pc = (start + pos * 2 + 4) & ~3
            instructions[pos] = 0x4800 | (register << 8) | ((literal + index * 8 + register * 4 - pc) // 4)
        bus.WriteDoubleWord(boot + literal + index * 8, address)
        bus.WriteDoubleWord(boot + literal + index * 8 + 4, value)
    bus.WriteDoubleWord(boot, 0x20002000)
    bus.WriteDoubleWord(boot + 4, boot + start + 1)
    for index, instruction in enumerate(instructions):
        bus.WriteWord(boot + start + index * 2, instruction)
    monitor.Parse('cpu SP 0x20002000')
    monitor.Parse('cpu PC 0x%x' % (boot + start + 1))
    cpu.IsHalted = False
    monitor.Parse('emulation RunFor "0.005"')
    print(json.dumps({'program_start': hex(boot + start), 'program_end': hex(int(cpu.PC.RawValue))}))


def probe_mram_paths(output):
    model = monitor.Machine['sysbus.mram']
    alias = monitor.Machine['sysbus.alias']
    size = int(model.Size)
    model.ProgramAddressBase = 0x10100000
    records = []
    for enforced in (True, False):
        for cut in ('program', 'erase'):
            for mode in (0, 1, 6) if cut == 'program' else (0,):
                monitor.Parse('machine Reset')
                model.TrackingStartAddress = 0
                model.FaultEverFired = False
                model.EraseFaultFired = False
                model.FaultFlashSnapshot = None
                model.RestoreSnapshotRaw(Array[Byte]([0x3c] * size))
                model.ClearWordWear()
                model.ConfigureWordWear(1, 2)
                model.Wear.Configure(0, 7)
                model.EnforceWordWriteSemantics = enforced
                model.WriteFaultMode = mode
                model.MramTornWordMode = 'uncorrectable'
                model.TotalWordWrites = 0
                model.TotalPageErases = 0
                model.FaultAtWordWrite = 1 if cut == 'program' else 0x7fffffff
                model.FaultAtPageErase = 1 if cut == 'erase' else 0x7fffffff
                model.MarkWordUncorrectable(0x108)
                trigger = [(0x10100100, 0xa5a5a5a5, 4)] if cut == 'program' else [
                    (0x40000030, 2, 4), (0x40000038, 0x10100100, 4)]
                later = [(0x10200108, 0xa5, 1), (0x1020010a, 0xa5a5, 2),
                         (0x10200110, 0xa5a5a5a5, 4),
                         (0x40000030, 2, 4), (0x40000038, 0x10100118, 4),
                         (0x40000030, 4, 4), (0x40000034, 8, 4),
                         (0x40000038, 0x10100120, 4)]
                run_stores(trigger + later)
                frozen = bytearray(model.FaultFlashSnapshot)
                post = bytearray(model.ReadBytes(0, size))
                stopped = cut == 'erase' or mode == 0
                print(json.dumps({'enforced': enforced, 'cut': cut, 'mode': mode,
                                  'writes': int(model.TotalWordWrites), 'erases': int(model.TotalPageErases),
                                  'post_matches_frozen': post == frozen}))
                assert bool(model.FaultRequiresImmediateStop) == stopped
                if stopped:
                    assert post == frozen, 'post-cut program or erase changed memory'
                    assert int(model.TotalWordWrites) == (1 if cut == 'program' else 0), 'post-cut program was counted'
                    assert int(model.TotalPageErases) == (1 if cut == 'erase' else 0), 'post-cut erase was counted'
                    assert str(model.UncorrectableWordsToString()) == str(model.FaultUncorrectableWordsToString())
                    assert int(model.WordWearCount(0x110)) == 0
                    assert int(model.Wear.ObservedErases) == (1 if cut == 'erase' else 0)
                    # Both bulk overloads share the owner through the alias.
                    alias.WriteBytes(0x108, Array[Byte]([0xa5] * 8), 0, 8)
                    alias.WriteBytes(0x110, Array[Byte]([0xa5] * 8), 0, 8, model)
                    alias.EraseWord(0x108)
                    alias.EraseSector(0x110, 8)
                    assert bytearray(model.ReadBytes(0, size)) == frozen
                    assert str(model.UncorrectableWordsToString()) == str(model.FaultUncorrectableWordsToString())
                else:
                    assert post[0x108] == 0xa5 and post[0x110:0x114] == bytearray([0xa5] * 4)
                    assert not model.IsWordUncorrectable(0x108)
                    assert post[0x118:0x128] == bytearray([int(model.EraseFill)] * 16)
                    assert mode != 6 or model.DriverErrorFired
                records.append({'enforced': enforced, 'cut': cut, 'mode': mode,
                                'post_matches_frozen': post == frozen,
                                'later_program': [int(value) for value in post[0x110:0x114]]})
                # Restoration APIs work while the cut flag remains set.
                model.RestoreSnapshotRaw(Array[Byte]([0x3c] * size))
                alias.WriteSpanRaw(0x110, Array[Byte]([0x5a] * 8))
                alias.EraseSectorRaw(0x118, 8)
                assert bytearray(model.ReadBytes(0x110, 8)) == bytearray([0x5a] * 8)
                assert bytearray(model.ReadBytes(0x118, 8)) == bytearray([int(model.EraseFill)] * 8)
                monitor.Parse('machine Reset')
                assert not model.TrackingStarted, 'reset did not suspend tracking'
                alias.WriteBytes(0x130, Array[Byte]([0x5a] * 8), 0, 8)
                assert bytearray(model.ReadBytes(0x130, 8)) == bytearray([0x5a] * 8)
                model.FaultEverFired = False
                model.EraseFaultFired = False
                model.FaultAtWordWrite = 0x7fffffff
                model.FaultAtPageErase = 0x7fffffff
                model.TrackingStartAddress = 0
                run_stores([(0x10200108, 0x5a5a5a5a, 4)])
                assert bytearray(model.ReadBytes(0x108, 4)) == bytearray([0x5a] * 4), 'program after clearing fault did not land'
    model.ClearWordWear()
    model.Wear.Configure(1, 7)
    model.EraseSector(0x100, 8)
    model.EraseSector(0x100, 8)
    worn = bytearray(model.ReadBytes(0x100, 8))
    model.WriteSpanRaw(0x110, Array[Byte]([0x3c] * 8))
    run_stores([(0x10100100, 0xa5a5a5a5, 4), (0x10200110, 0x5a5a5a5a, 4)])
    assert bytearray(model.ReadBytes(0x100, 8)) == worn
    assert bytearray(model.ReadBytes(0x110, 4)) == bytearray([0x5a] * 4)
    assert int(model.Wear.ProgramFailures) > 0 and not model.FaultRequiresImmediateStop
    records.append({'fault': 'wear', 'later_program': [int(value) for value in model.ReadBytes(0x110, 4)]})
    with open(output, 'w') as stream:
        json.dump(records, stream, indent=2)
    print(json.dumps(records))


def probe_other_models(output, root, selection='mapped'):
    records = []
    recovery = {'monitor': monitor}
    execfile(root + '/tests/fixtures/power_cut_capture/recovery.py', recovery)
    common = ('cpu: CPU.CortexM @ sysbus { cpuType: "cortex-m4"; nvic: nvic }; '
              'nvic: IRQControllers.NVIC @ sysbus 0xe000e000 { -> cpu@0 }; '
              'boot: Memory.MappedMemory @ sysbus 0x10000000 { size: 0x1000 }; '
              'sram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }; ')
    kinds = (('STM32F4FlashInterceptor',) if selection == 'intercepted' else
             ('STM32H7FlashController',) if selection == 'h7_erase' else
             ('STM32F4FlashController', 'STM32F4FastFlash', 'STM32H7FlashController') if selection == 'mapped' else
             () if selection == 'inspection' else (selection,))
    for kind in kinds:
        monitor.Parse('mach create "%s"' % kind)
        if kind == 'STM32H7FlashController':
            description = common + ('bankA: Memory.MappedMemory @ sysbus 0x10100000 { size: 0x20000 }; '
                'bankB: Memory.MappedMemory @ sysbus 0x10120000 { size: 0x20000 }; '
                'ctl: Miscellaneous.STM32H7FlashController @ sysbus 0x52002000 '
                '{ flash1: bankA; flash2: bankB; FlashBaseAddress: 0x10100000 }')
            control, active = 0x5200200c, 0x32
        else:
            intercepted = kind == 'STM32F4FlashInterceptor'
            controller = 'STM32F4FlashController' if intercepted else kind
            description = common + ('nvm: Memory.MappedMemory @ sysbus 0x%x { size: 0x4000 }; '
                'ctl: Miscellaneous.%s @ sysbus 0x%x '
                '{ Flash: nvm; FlashBaseAddress: 0x10100000; FlashSize: 0x4000 }' % (
                    0x10300000 if intercepted else 0x10100000, controller,
                    0x40023c00 if kind == 'STM32F4FastFlash' else 0x40023800))
            if intercepted:
                description += ('; view: Miscellaneous.STM32F4FlashInterceptor @ sysbus 0x10100000 '
                                '{ BackingMemory: nvm; Controller: ctl }')
            control, active = 0x40023c10, 0x201
        monitor.Parse("machine LoadPlatformDescriptionFromString '%s'" % description)
        model = monitor.Machine['sysbus.ctl']
        bus = monitor.Machine.SystemBus
        raw = Array[Byte]([0xff] * int(model.FlashSize))
        model.Flash.WriteBytes(0, raw, 0, len(raw))
        model.WriteTraceEnabled = True
        model.FaultAtWordWrite = 3
        key = 0x52002004 if kind == 'STM32H7FlashController' else 0x40023c04
        bus.WriteDoubleWord(key, 0x45670123)
        bus.WriteDoubleWord(key, 0xcdef89ab)
        stores = []
        if kind == 'STM32H7FlashController':
            stores.append((control, active, 4))
        for index in range(8):
            if kind != 'STM32H7FlashController':
                stores.append((control, active, 4))
            stores.append((0x10100100 + index * 4, 0xa5a5a5a5, 4))
            if kind != 'STM32H7FlashController':
                stores.append((control, 0x200, 4))
        run_stores(stores)
        assert model.FaultFlashSnapshot is not None, kind + ' missing snapshot'
        frozen = bytearray(model.FaultFlashSnapshot)
        post = bytearray(model.Flash.ReadBytes(0, len(raw)))
        later = [index for index in range(3, 8)
                 if post[0x100 + index * 4:0x104 + index * 4] != frozen[0x100 + index * 4:0x104 + index * 4]]
        records.append({'backend': kind, 'later_units_changed': later,
                        'post_matches_frozen': post == frozen})
        with open(output, 'w') as stream:
            json.dump(records, stream, indent=2)
        if kind == 'STM32F4FlashInterceptor':
            assert post == frozen, 'intercepted flash must suppress post-cut stores'
            view = monitor.Machine['sysbus.view']
            view.WriteByte(0x110, 0)
            view.WriteWord(0x110, 0)
            view.WriteDoubleWord(0x110, 0)
            view.WriteQuadWord(0x110, 0)
            assert bytearray(model.Flash.ReadBytes(0, len(raw))) == frozen
            assert not model.OnDirectFlashWrite(0x110, 0)
            model.FaultFired = False
            model.WriteFaultMode = 1
            model.TotalWordWrites = 0
            model.FaultAtWordWrite = 1
            bus.WriteDoubleWord(control, active)
            run_stores([(0x10100120, 0xa5a5a5a5, 4), (0x10100124, 0x5a5a5a5a, 4)])
            assert model.FaultFired and not model.FaultRequiresImmediateStop, 'corruption fault did not fire'
            assert int(model.Flash.ReadDoubleWord(0x124)) == 0x5a5a5a5a, 'program after corruption did not land'
        else:
            assert later, kind + ' mapped probe must expose post-cut stores'
            if selection != 'h7_erase':
                records[-1]['recovery_first_reads'] = recovery['restore_and_read_cut'](
                    root, model, 'sysbus.ctl', 0x10000000, frozen)
        if selection == 'h7_erase':
            bus.WriteDoubleWord(control, 0x34)
            bus.WriteDoubleWord(control, 0xb4)
            print(json.dumps({'stage': 'erase_after_program', 'control': int(bus.ReadDoubleWord(control)),
                              'erases': int(model.TotalPageErases)}))
            assert bytearray(model.Flash.ReadBytes(0, len(raw))) == post, 'post-cut H7 erase changed memory'
            model.FaultFired = False
            model.FaultAtWordWrite = 0x7fffffff
            model.TotalPageErases = 0
            model.FaultAtPageErase = 1
            model.Flash.WriteBytes(0, Array[Byte]([0x3c] * len(raw)), 0, len(raw))
            model.InvalidateShadow()
            for _ in range(2):
                bus.WriteDoubleWord(control, 0x34)
                bus.WriteDoubleWord(control, 0xb4)
            print(json.dumps({'stage': 'repeated_erase', 'control': int(bus.ReadDoubleWord(control)),
                              'erases': int(model.TotalPageErases)}))
            assert model.EraseFaultFired, 'H7 erase fault did not fire'
            assert bytearray(model.Flash.ReadBytes(0, len(raw))) == bytearray(model.FaultFlashSnapshot), 'H7 repeated erase changed cut memory'
            assert int(model.TotalPageErases) == 1, 'H7 counted an erase after power loss'
    for kind in ('SPINORFlash', 'I2CEEPROM') if selection in ('mapped', 'inspection') else ():
        monitor.Parse('mach create "%s"' % kind)
        namespace = 'SPI' if kind == 'SPINORFlash' else 'I2C'
        monitor.Parse("machine LoadPlatformDescriptionFromString '%snvm: %s.%s @ sysbus 0x10100000 { size: 0x2000 }'" % (common, namespace, kind))
        model = monitor.Machine['sysbus.nvm']
        if kind == 'SPINORFlash':
            model.BusyPollsPerProgram = 0
            model.BusyPollsPerErase = 0
        else:
            model.BusyPollsPerWrite = 0
        model.FaultAtWordWrite = 3
        for index in range(8):
            offset = 0x100 + index * 4
            if kind == 'SPINORFlash':
                model.Transmit(6)
                model.FinishTransmission()
                for value in [2, 0, offset >> 8, offset & 0xff] + [0xa5] * 4:
                    model.Transmit(value)
            else:
                model.Write(Array[Byte]([offset >> 8, offset & 0xff] + [0xa5] * 4))
            model.FinishTransmission()
        frozen = bytearray(model.FaultFlashSnapshot)
        post = bytearray(model.ReadBytes(0, 0x2000))
        assert post == frozen, kind + ' protocol must suppress post-cut stores'
        if kind == 'SPINORFlash':
            model.Transmit(6)
            model.FinishTransmission()
            for value in (0x20, 0, 0, 0):
                model.Transmit(value)
            model.FinishTransmission()
            assert bytearray(model.ReadBytes(0, 0x2000)) == frozen
        for after_cut in (True, False):
            if not after_cut:
                monitor.Parse('machine Reset')
            run_stores([(0x11000000, 0x5a5a5a5a, 4), (0x20000000, 0x5a, 4)])
            assert int(monitor.Machine.SystemBus.ReadDoubleWord(0x20000000)) == 0x5a, 'unhandled bus write stopped the CPU'
            run_stores([(0x10100140, 0x5a, 1), (0x10100142, 0x5a5a, 2),
                        (0x10100144, 0x5a5a5a5a, 4), (0x20000000, 0xa5, 4)])
            assert int(monitor.Machine.SystemBus.ReadDoubleWord(0x20000000)) == 0xa5, 'inspection write differs from an unhandled bus write'
            assert bytearray(model.ReadBytes(0, 0x2000)) == frozen, 'CPU inspection writes changed the device'
        # Both scalar and bulk monitor paths remain available for provisioning.
        bus = monitor.Machine.SystemBus
        bus.WriteByte(0x10100140, 0x5a)
        bus.WriteWord(0x10100142, 0x5a5a)
        bus.WriteDoubleWord(0x10100144, 0x5a5a5a5a)
        bus.WriteQuadWord(0x10100148, 0x5a5a5a5a5a5a5a5a)
        model.WriteBytes(0x150, Array[Byte]([0x5a] * 8))
        model.WriteBytes(0x158, Array[Byte]([0x5a] * 8), 0, 8)
        assert int(model.ReadByte(0x140)) == 0x5a
        assert int(model.ReadWord(0x142)) == 0x5a5a
        assert bytearray(model.ReadBytes(0x144, 28)) == bytearray([0x5a] * 28)
        records.append({'backend': kind, 'later_units_changed': [], 'post_matches_frozen': post == frozen,
                        'raw_window_write_landed': False})
    with open(output, 'w') as stream:
        json.dump(records, stream, indent=2)
    print(json.dumps(records))
