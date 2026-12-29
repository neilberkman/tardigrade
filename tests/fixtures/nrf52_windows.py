# Copyright (c) 2026
# SPDX-License-Identifier: Apache-2.0
"""CPU programs for NVMC window regression cases (Renode IronPython)."""


def _nrf52_window_state(offsets):
    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    model = monitor.Machine['sysbus.faultFlash']
    return 'pc 0x%x r2 0x%x r6 0x%x CONFIG %d fired %s instructions %d flash words %s' % (
        int(cpu.GetRegisterUnsafe(15).RawValue), int(cpu.GetRegisterUnsafe(2).RawValue),
        int(cpu.GetRegisterUnsafe(6).RawValue), int(bus.ReadDoubleWord(0x4001e504)),
        bool(model.FaultFired), int(cpu.ExecutedInstructions),
        ['0x%x' % int(bus.ReadDoubleWord(0xc000 + offset)) for offset in offsets])


def nrf52_windows(arrangement, trace=False, cut=0, warm=False, ready=False,
                  fast_trace=False, per_window=False, observe=False, cached=False):
    from System import Array, Byte

    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    model = monitor.Machine['sysbus.faultFlash']
    size = int(model.FlashSize)
    model.Flash.WriteBytes(0, Array[Byte]([255] * size), 0, size)
    model.InvalidateShadow()
    model.SkipShadowScan = cached
    model.DiffLookahead = 0 if per_window or fast_trace else 2147483647
    model.PassthroughMode = per_window
    model.OperationTraceFastMode = fast_trace
    # Tracing keeps the memory hook installed; the warm run needs it absent.
    model.WriteTraceEnabled = trace and not warm
    model.FaultAtWordWrite = cut if cut else 18446744073709551615
    model.TornWordMode = 'untouched'

    # r0=CONFIG, r1=page A, r5=page B, r4=READY, r6=WEN,
    # r2=program value, r3=REN. The stores and CONFIG writes share a block.
    code = [0x4800, 0x4900, 0x4d00, 0x4c00, 0x2300]
    if observe:
        code += [0x682f]  # first persistent read removes the observation hook
    expected_offsets = []
    expected_pcs = []
    for window in range(3):
        code += [0x6006]
        destinations = [] if arrangement == 'empty' else [(1, window * 8)]
        if arrangement == 'erase_between':
            destinations = [(1, 0)]
        elif arrangement != 'empty':
            destinations += ([(5, window * 8)] if arrangement == 'two_pages'
                             else [(1, window * 8 + 4)])
        if arrangement == 'three_same_page':
            destinations += [(5, window * 8)]
        if arrangement == 'reverse':
            destinations.reverse()
        for register, offset in destinations:
            expected_offsets.append(offset + (0 if register == 1 else 0x14000))
            expected_pcs.append(0x100 + 2 * len(code))
            code += [0x6000 | ((offset // 4) << 6) | (register << 3) | 2]
            if ready:
                code += [0x6827]  # ldr r7,[r4]
        code += [0x6003]
        if arrangement == 'erase_between' and window < 2:
            # CONFIG=EEN; ERASEPAGE=page A; CONFIG=REN.
            code += [0x2702, 0x6007, 0x6041, 0x6003]
    # Park in a two-instruction loop. A branch to itself leaves the CPU in a
    # state that a new PC does not resume, so a second run would not execute.
    code += [0xbf00, 0xe7fd]
    literal = (0x100 + 2 * len(code) + 3) & ~3
    for index, register, value in ((0, 0, 0x4001e504), (1, 1, 0xc000),
                                   (2, 5, 0x20000), (3, 4, 0x4001e400)):
        address = literal + index * 4
        pc = (0x100 + index * 2 + 4) & ~3
        code[index] = 0x4800 | (register << 8) | ((address - pc) // 4)
        bus.WriteDoubleWord(address, value)
    bus.WriteDoubleWord(0, 0x20002000)
    bus.WriteDoubleWord(4, 0x101)
    for index, instruction in enumerate(code):
        bus.WriteWord(0x100 + index * 2, instruction)

    def run(wen, value):
        monitor.Parse('cpu SetRegister 6 0x%x' % wen)
        monitor.Parse('cpu SetRegister 2 0x%x' % value)
        monitor.Parse('cpu SP 0x20002000')
        monitor.Parse('cpu PC 0x101')
        cpu.IsHalted = False
        # One block can overrun a 10 us slice and leave the next slice with
        # no instruction budget; a second run then executes nothing.
        monitor.Parse('emulation RunFor "0.001"')

    if warm:
        # Compile and execute this exact code with the hook absent. The warm
        # stores leave erased flash intact; neither code nor CPU is reset.
        run(0, 0xffffffff)
        model.WriteTraceEnabled = trace
    if observe:
        model.BeginFirstReadObservation(cpu)
    run(1, 1)
    expected_count = cut if cut else (3 if per_window else len(expected_offsets))
    assert int(model.TotalWordWrites) == expected_count, 'programs %d, expected %d (%s warm=%s ready=%s trace=%s cut=%s); %s' % (
        int(model.TotalWordWrites), expected_count, arrangement, warm, ready, trace, cut,
        _nrf52_window_state(expected_offsets))
    if arrangement == 'erase_between':
        assert int(model.TotalPageErases) == 2, 'erases %d' % int(model.TotalPageErases)
    if trace:
        rows = [line.split(':') for line in str(model.WriteTraceToString()).strip().splitlines()]
        assert len(rows) == expected_count, 'trace rows %s' % rows
        for index, row in enumerate(rows):
            assert [int(v) for v in row[:4]] == [index + 1, expected_offsets[index], 1, 4], 'trace rows %s, expected offsets %s' % (rows, expected_offsets)
            assert int(row[4], 0) == expected_pcs[index], 'trace rows %s, expected pcs %s' % (rows, expected_pcs)
    if cut:
        snapshot = model.FaultFlashSnapshot
        assert snapshot is not None, 'no frozen snapshot; programs %d fired %s' % (int(model.TotalWordWrites), bool(model.FaultFired))
        assert int(model.LastFaultAddress) == 0xc000 + expected_offsets[cut - 1], 'fault address 0x%x, expected 0x%x' % (
            int(model.LastFaultAddress), 0xc000 + expected_offsets[cut - 1])
        for index, offset in enumerate(expected_offsets):
            expected = 1 if index < cut - 1 else 0xffffffff
            actual = sum(int(snapshot[offset + j]) << (8 * j) for j in range(4))
            assert actual == expected, 'snapshot word %d is 0x%x, expected 0x%x' % (index, actual, expected)
        frozen = bytearray(snapshot)
        bus.WriteDoubleWord(0x20010, 42)
        assert bytearray(model.FaultFlashSnapshot) == frozen, 'frozen snapshot changed after a later store'
    if observe:
        assert model.ReadObserver.Observed
        model.StopFirstReadObservation()
    print('NVMC programs: %d' % expected_count)


def nrf52_windows_after_pause():
    from System import Array, Byte

    model = monitor.Machine['sysbus.faultFlash']
    # The preceding nine-program run paused after closing WEN. Tooling can
    # replace flash directly at that boundary, without shadow synchronization.
    # Re-enter the same CPU code without resetting the model or its shadow.
    model.Flash.WriteBytes(0, Array[Byte]([255] * int(model.FlashSize)), 0, int(model.FlashSize))
    model.TotalWordWrites = 0
    monitor.Parse('cpu PC 0x101')
    monitor.Machine['sysbus.cpu'].IsHalted = False
    monitor.Parse('emulation RunFor "0.001"')
    assert int(model.TotalWordWrites) == 9, 'programs after pause and replacement: %d, expected 9; %s' % (
        int(model.TotalWordWrites), _nrf52_window_state([0, 4, 0x14000, 8, 12, 0x14008, 16, 20, 0x14010]))


def nrf52_empty_windows(root, trace):
    import json
    import os
    import time
    from System import Activator, AppDomain

    # The counter is compiled by the suite's include, into an assembly the
    # interpreter has no reference to; find its type among the loaded ones.
    name = 'Antmicro.Renode.Peripherals.Memory.WindowReadCounter'
    counter_type = [t for t in (a.GetType(name) for a in AppDomain.CurrentDomain.GetAssemblies())
                    if t is not None][-1]
    model = monitor.Machine['sysbus.faultFlash']
    memory = Activator.CreateInstance(counter_type, model.Flash)
    model.Flash = memory
    model.SkipShadowScan = True
    cpu = monitor.Machine['sysbus.cpu']
    initial_time = float(monitor.Machine.ElapsedVirtualTime.TimeElapsed.TotalSeconds)
    initial_instructions = int(cpu.ExecutedInstructions)
    started = time.time()
    nrf52_windows('empty', trace=trace, observe=True, cached=True)
    record = {
        'tracing': trace,
        'wall_s': time.time() - started,
        'emulated_s': float(monitor.Machine.ElapsedVirtualTime.TimeElapsed.TotalSeconds) - initial_time,
        'instructions': int(cpu.ExecutedInstructions) - initial_instructions,
        'full_flash_reads': int(memory.FullReads),
        'full_flash_bytes': int(memory.FullReads) * int(model.FlashSize),
        'programs': int(model.TotalWordWrites),
        'trace': str(model.WriteTraceToString()),
        'fault_fired': bool(model.FaultFired),
    }
    directory = root + '/results/ci_artifacts'
    if not os.path.isdir(directory):
        os.makedirs(directory)
    with open(directory + '/nrf52-empty-windows-%s.json' % str(trace).lower(), 'w') as stream:
        json.dump(record, stream, sort_keys=True, indent=2)
    # Both modes retain one preimage across these empty windows. Neither
    # mode needs a closing scan.
    assert record['full_flash_reads'] == 1, str(record)
    assert not record['fault_fired'], str(record)
    assert model.FaultFlashSnapshot is None, str(record)

    # A monitor-controlled window must reconstruct a store that has no CPU
    # hook. StopFirstReadObservation above also exercises hook removal.
    bus = monitor.Machine.SystemBus
    bus.WriteDoubleWord(0x4001e504, 1)
    bus.WriteDoubleWord(0xc038, 3)
    bus.WriteDoubleWord(0x4001e504, 0)
    assert int(model.TotalWordWrites) == 1, 'monitor window programs %d' % int(model.TotalWordWrites)
    assert int(memory.FullReads) == record['full_flash_reads'] + (1 if trace else 2), 'full reads %d after the monitor window, %d before' % (
        int(memory.FullReads), record['full_flash_reads'])
