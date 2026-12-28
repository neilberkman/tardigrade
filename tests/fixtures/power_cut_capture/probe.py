# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""Run straight-line Thumb stores across eight persistent program units."""
import json
import os
from System import Array, Byte


def probe_capture(kind, output, root, unit=8):
    records = []
    recovery = {'monitor': monitor}
    execfile(root + '/tests/fixtures/power_cut_capture/recovery.py', recovery)
    modes = ('half', 'half_retain', 'untouched', 'erased', 'programmed', 'corrupted', 'uncorrectable') if kind != 'faultFlash' else ('fixed', 'untouched', 'programmed', 'partial_bits')
    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    model = monitor.Machine['sysbus.' + kind]
    backing = model if kind == 'mram' else model.BackingMemory if kind == 'mramTracker' else model.Flash
    size = int(model.Size) if kind != 'faultFlash' else int(model.FlashSize)
    boot = 0x10000000 if kind == 'mram' else 0
    if kind != 'faultFlash':
        model.ClearUncorrectableWords()
    if kind == 'mram':
        model.WordSize = unit
    elif kind == 'mramTracker':
        model.ProgramUnitSize = unit
    else:
        unit = 4
    for mode in modes:
        initial = 0xff if kind == 'faultFlash' else 0x3c
        raw = Array[Byte]([initial] * size)
        for segment in (1, 2):
            monitor.Parse('machine Reset')
            if kind == 'mram':
                model.RestoreSnapshotRaw(raw)
            else:
                backing.WriteBytes(0, raw)
            if kind != 'faultFlash':
                model.ClearUncorrectableWords()
                if segment == 2 and mode == 'uncorrectable':
                    model.MarkWordUncorrectable(cut_offset)
            if kind != 'mram':
                model.InvalidateShadow()
            if kind == 'faultFlash':
                model.DiffLookahead = 0x7fffffff
                model.TornWordMode = mode
                model.TornWordSeed = 0x12345678
            if kind != 'faultFlash':
                model.TrackingStartAddress = 0
                model.FaultEverFired = False
            if kind == 'faultFlash':
                model.FaultFired = False
                model.EraseFaultFired = False
                model.FaultFlashSnapshot = None
            model.TotalWordWrites = 0
            model.WriteFaultMode = 0
            model.FaultAtWordWrite = 3
            if kind != 'faultFlash':
                model.MramTornWordMode = mode
                model.MramTornWordSeed = 0x12345678
                model.ProgramAddressBase = 0x10100000
            # ldr r0, target; ldr r1, value; [ldr r2, CONFIG; movs r3,1; movs r4,0]
            # str r1,[r0,#offset] repeated across eight units; b .
            # Flash stores each have a CONFIG=WEN / CONFIG=REN pair.
            instructions = [0, 0]
            if kind == 'faultFlash':
                instructions += [0, 0x2301, 0x2400]
            for offset in range(0, unit * 8, 4):
                if kind == 'faultFlash':
                    instructions.append(0x6013)  # str r3,[r2]
                instructions.append(0x6001 | ((offset // 4) << 6))
                if kind == 'faultFlash':
                    instructions.append(0x6014)  # str r4,[r2]
            instructions.append(0xe7fe)
            literal = (0x40 + 2 * len(instructions) + 3) & ~3
            for index, register in ((0, 0), (1, 1)):
                pc = (0x40 + index * 2 + 4) & ~3
                instructions[index] = 0x4800 | (register << 8) | ((literal + register * 4 - pc) // 4)
            if kind == 'faultFlash':
                instructions[2] = 0x4a00 | ((literal + 8 - 0x48) // 4)
            bus.WriteDoubleWord(boot, 0x20002000)
            bus.WriteDoubleWord(boot + 4, boot + 0x41)
            for index, instruction in enumerate(instructions):
                bus.WriteWord(boot + 0x40 + index * 2, instruction)
            bus.WriteDoubleWord(boot + literal, 0x10100100)
            bus.WriteDoubleWord(boot + literal + 4, 0xa5a5a5a5)
            if kind == 'faultFlash':
                bus.WriteDoubleWord(boot + literal + 8, 0x4001e504)
            monitor.Parse('cpu SP 0x20002000')
            monitor.Parse('cpu PC 0x%x' % (boot + 0x41))
            cpu.IsHalted = False
            monitor.Parse('emulation RunFor "0.005"')
            frozen = model.FaultFlashSnapshot
            assert frozen is not None, 'fault snapshot missing'
            post = backing.ReadBytes(0, size)
            cut_offset = int(model.LastFaultOffset) if kind != 'faultFlash' else int(model.LastFaultAddress) - 0x10100000
            # Legacy NVMemory exposes its fault-time unit offset as LastFaultOffset.
            cut_unit = cut_offset // unit
            units = []
            for index in range(8):
                offset = 0x100 + index * unit
                freeze_hex = ''.join('%02x' % int(x) for x in frozen[offset:offset + unit])
                post_hex = ''.join('%02x' % int(x) for x in post[offset:offset + unit])
                units.append({'index': index, 'offset': offset, 'initial': ''.join('%02x' % int(x) for x in raw[offset:offset + unit]), 'frozen': freeze_hex, 'post_segment': post_hex})
            record = {'backend': kind, 'mode': mode, 'segment': segment, 'program_unit': unit,
                      'cut_unit': cut_unit - 0x100 // unit, 'pc': int(cpu.PC.RawValue),
                      'cpu_halted': bool(cpu.IsHalted), 'writes': int(model.TotalWordWrites), 'units': units}
            if kind != 'faultFlash':
                record['fault_uncorrectable_words'] = str(model.FaultUncorrectableWordsToString()).strip()
                record['post_uncorrectable_words'] = str(model.UncorrectableWordsToString()).strip()
                record['interrupted_pre'] = ''.join('%02x' % int(x) for x in model.LastFaultPreProgramBytes)
                record['interrupted_intended'] = ''.join('%02x' % int(x) for x in model.LastFaultIntendedBytes)
                record['interrupted_post_fault'] = ''.join('%02x' % int(x) for x in model.LastFaultPostFaultBytes)
            record['later_units_changed'] = [u['index'] for u in units if u['index'] > record['cut_unit'] and u['frozen'] != u['post_segment']]
            assert 0 <= record['cut_unit'] < 7
            assert all(u['frozen'] == u['initial'] for u in units if u['index'] > record['cut_unit'])
            if kind != 'faultFlash':
                assert units[record['cut_unit']]['frozen'] == record['interrupted_post_fault']
            if kind == 'mram':
                assert bytearray(frozen) == bytearray(post), 'MRAM must suppress post-cut stores'
                assert record['fault_uncorrectable_words'] == record['post_uncorrectable_words']
            elif kind == 'mramTracker':
                assert all(u['frozen'] == u['post_segment'] for u in units), 'mapped MRAM must suppress post-cut stores'
                assert record['fault_uncorrectable_words'] == record['post_uncorrectable_words']
            else:
                assert record['later_units_changed'], 'mapped flash probe must expose post-cut stores'
                record['recovery_first_reads'] = recovery['restore_and_read_cut'](
                    root, model, 'sysbus.' + kind, boot, frozen)
            records.append(record)
            # The next segment starts from the frozen cut state, as a live pair must.
            raw = frozen
    existing = []
    if os.path.isfile(output):
        with open(output) as stream:
            existing = json.load(stream)
    with open(output, 'w') as stream:
        json.dump(existing + records, stream, indent=2)
    print(json.dumps(records))
