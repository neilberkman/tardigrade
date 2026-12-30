# Copyright (c) 2026
# SPDX-License-Identifier: Apache-2.0
"""CPU programs that reuse translations across memory hook installation."""


def _hook_program(code, address=0x20000000):
    bus = monitor.Machine.SystemBus
    # A two-instruction park allows another invocation by assigning PC.
    for index, instruction in enumerate(code + [0xbf00, 0xe7fd]):
        bus.WriteWord(address + 2 * index, instruction)
    return address


def _hook_run(address, registers, stack=None):
    cpu = monitor.Machine['sysbus.cpu']
    for number, value in registers.items():
        monitor.Parse('cpu SetRegister %d 0x%x' % (number, value))
    monitor.Parse('cpu SP 0x%x' % (address + 0x1000 if stack is None else stack))
    monitor.Parse('cpu PC 0x%x' % (address | 1))
    cpu.IsHalted = False
    monitor.Parse('emulation RunFor "0.001"')


def _hook_rows(model, expected):
    rows = [line.split(':') for line in str(model.WriteTraceToString()).strip().splitlines()]
    assert len(rows) == len(expected), 'trace rows %s, expected %s' % (rows, expected)
    for index, (row, fields) in enumerate(zip(rows, expected)):
        actual = [int(v, 0) if v.startswith('0x') else int(v) for v in row]
        assert actual == [index + 1] + fields, 'trace rows %s, expected %s' % (rows, expected)


def unlocked_hook_window(family):
    bus = monitor.Machine.SystemBus
    model = monitor.Machine['sysbus.faultFlash']
    key, control, pg, lock = {
        'f1': (0x40022004, 0x40022010, 1, 0x80),
        'l4': (0x40022008, 0x40022014, 0x1000001, 0x80000000),
        'f4': (0x40023c04, 0x40023c10, 1, 0x80000000),
        'h7_fast': (0x52002004, 0x5200200c, 2, 1),
    }[family]
    target = 0x08001000
    for offset in (0, 4):
        bus.WriteDoubleWord(target + offset, 0xffffffff)
    model.InvalidateShadow()
    # KEY2, PG, two stores to one page, relock. Only the second key write
    # installs the hook; the first key is supplied through the monitor.
    stores = [0x800a, 0x808a] if family == 'f1' else [0x600a, 0x604a]
    address = _hook_program([0x6003, 0x602e] + stores + [0x602f])
    registers = {0: address + 0x100, 1: address + 0x400, 2: 0xffffffff,
                 3: 0xcdef89ab, 5: control, 6: 0, 7: lock}
    # Warm with KEY2 and data stores directed at SRAM, and PG clear on the
    # locked controller. Leave the flash page out of the CPU's address cache.
    # No invalid key is sent to a controller that latches key errors.
    _hook_run(address, registers)
    assert int(model.TotalWordWrites) == 0, '%s warm programs %d' % (family, int(model.TotalWordWrites))
    if family in ('f1', 'l4', 'h7_fast'):
        installed = model.MemoryProgramHookInstalled if family == 'h7_fast' else model.MemoryAccessHookInstalled
        assert not bool(installed), '%s warm hook installed %s' % (family, installed)
    if family in ('f1', 'l4'):
        # These models keep a trace request gated by the lock interval.
        model.WriteTraceEnabled = True
    elif family == 'f4':
        # An armed F4 cut observes stores from unlock through relock.
        model.FaultAtWordWrite = 1
    bus.WriteDoubleWord(key, 0x45670123)
    registers.update({0: key, 1: target, 2: 0x1234, 6: pg})
    _hook_run(address, registers)
    expected = 1 if family in ('l4', 'f4') else 2
    assert int(model.TotalWordWrites) == expected, '%s programs %d, expected %d; pc 0x%x' % (
        family, int(model.TotalWordWrites), expected,
        int(monitor.Machine['sysbus.cpu'].GetRegisterUnsafe(15).RawValue))
    if family == 'f1':
        _hook_rows(model, [[0x1000, 0x1234, 2, address + 4],
                           [0x1004, 0x1234, 2, address + 6]])
        status = int(bus.ReadDoubleWord(0x4002200c))
        assert status == 0x20, 'F1 status 0x%x, expected EOP' % status
    elif family == 'l4':
        _hook_rows(model, [[0x1000, 0x123400001234, 8, address + 6]])
        status = int(bus.ReadDoubleWord(0x40022010))
        assert status == 1, 'L4 status 0x%x, expected EOP without sequence errors' % status
    elif family == 'f4':
        assert bool(model.FaultFired), 'F4 cut not fired; programs %d' % int(model.TotalWordWrites)
        assert int(model.LastFaultPC) == address + 6, 'F4 cut PC 0x%x, expected final store 0x%x' % (
            int(model.LastFaultPC), address + 6)
    print('%s warm window programs %d' % (family, expected))


def h7_pg_hook_window():
    bus = monitor.Machine.SystemBus
    model = monitor.Machine['sysbus.ctl']
    target = 0x08001000
    for offset in (0, 4):
        bus.WriteDoubleWord(target + offset, 0xffffffff)
    # KEY2, PG and both stores share a block. Warm while locked, directing
    # KEY2 and data stores to SRAM, then unlock through this exact block.
    address = _hook_program([0x6023, 0x6006, 0x600a, 0x604a, 0x6007])
    registers = {0: 0x5200200c, 1: address + 0x400, 2: 0xffffffff,
                 3: 0xcdef89ab, 4: address + 0x100, 6: 0, 7: 0}
    _hook_run(address, registers)
    assert int(model.TotalWordWrites) == 0, 'warm H7 programs %d' % int(model.TotalWordWrites)
    assert not bool(model.MemoryProgramHookInstalled), 'warm H7 hook installed %s' % model.MemoryProgramHookInstalled
    bus.WriteDoubleWord(0x52002004, 0x45670123)
    registers.update({1: target, 2: 0x1234, 4: 0x52002004, 6: 2})
    _hook_run(address, registers)
    assert int(model.TotalWordWrites) == 2, 'H7 programs %d, expected two observed stores' % int(model.TotalWordWrites)
    print('H7 warm PG window programs 2')


def h7_outside_execution_warm_store():
    bus = monitor.Machine.SystemBus
    model = monitor.Machine['sysbus.ctl']
    target = 0x08001000
    address = _hook_program([0x600a, 0x604a])
    registers = {1: 0x20000400, 2: 0xffffffff}
    _hook_run(address, registers)
    assert not bool(model.MemoryProgramHookInstalled), 'outside store warm hook %s' % model.MemoryProgramHookInstalled
    model.WriteTraceEnabled = True
    bus.WriteDoubleWord(0x52002004, 0x45670123)
    bus.WriteDoubleWord(0x52002004, 0xcdef89ab)
    bus.WriteDoubleWord(0x5200200c, 2)
    registers.update({1: target, 2: 0x1234})
    _hook_run(address, registers)
    programs = int(model.TotalWordWrites)
    assert programs == 2, 'outside store programs %d, expected 2' % programs
    _hook_rows(model, [[0x1000, 0x1234, 4, address],
                       [0x1004, 0x1234, 4, address + 2]])
    bus.WriteDoubleWord(0x5200200c, 0)
    for toggle in range(3):
        model.WriteTraceEnabled = False
        assert not bool(model.MemoryProgramHookInstalled), 'outside toggle %d removed hook %s' % (toggle, model.MemoryProgramHookInstalled)
        model.WriteTraceEnabled = True
        assert bool(model.MemoryProgramHookInstalled), 'outside toggle %d installed hook %s' % (toggle, model.MemoryProgramHookInstalled)
    bus.WriteDoubleWord(0x5200200c, 2)
    _hook_run(address, registers)
    assert bool(model.MemoryProgramHookInstalled), 'outside repeated store hook %s' % model.MemoryProgramHookInstalled
    programs = int(model.TotalWordWrites)
    assert programs == 4, 'outside repeated store programs %d, expected 4' % programs


def h7_outside_execution_warm_read():
    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    model = monitor.Machine['sysbus.ctl']
    target = 0x08000080
    bus.WriteDoubleWord(target, 0x12345678)
    address = _hook_program([0x680b], 0x08000040)
    registers = {1: target, 3: 0}
    _hook_run(address, registers, 0x20002000)
    assert not bool(model.MemoryProgramHookInstalled), 'outside read warm hook %s' % model.MemoryProgramHookInstalled
    model.ReadObserver.SetObservedRanges('0x80:4')
    model.BeginFirstReadObservation(cpu)
    assert bool(model.MemoryProgramHookInstalled), 'outside read requested hook %s' % model.MemoryProgramHookInstalled
    _hook_run(address, registers, 0x20002000)
    value = int(cpu.GetRegisterUnsafe(3).RawValue)
    observed = bool(model.ReadObserver.Observed)
    pc = int(model.ReadObserver.PC)
    actual = int(model.ReadObserver.Address)
    assert value == 0x12345678, 'outside read returned 0x%x' % value
    assert observed and pc == address and actual == target, 'outside read observed %s, PC 0x%x, address 0x%x' % (observed, pc, actual)


def h7_register_install_after_unobserved_execution():
    bus = monitor.Machine.SystemBus
    model = monitor.Machine['sysbus.ctl']
    first = _hook_program([0x600a, 0x604a])
    # Prepare different code before enabling observation; do not execute it
    # until after removal, so it is translated without the hook.
    second = _hook_program([0x6006, 0x600a, 0x604a, 0x6007], 0x20000800)
    model.WriteTraceEnabled = True
    bus.WriteDoubleWord(0x52002004, 0x45670123)
    bus.WriteDoubleWord(0x52002004, 0xcdef89ab)
    bus.WriteDoubleWord(0x5200200c, 2)
    _hook_run(first, {1: 0x08001000, 2: 0x1234})
    assert int(model.TotalWordWrites) == 2, 'first interval programs %d' % int(model.TotalWordWrites)
    bus.WriteDoubleWord(0x5200200c, 0)
    model.WriteTraceEnabled = False
    assert not bool(model.MemoryProgramHookInstalled), 'removed first interval hook %s' % model.MemoryProgramHookInstalled
    registers = {0: 0x5200200c, 1: 0x20000400, 2: 0xffffffff, 6: 0, 7: 0}
    _hook_run(second, registers)
    assert not bool(model.MemoryProgramHookInstalled), 'unobserved execution hook %s' % model.MemoryProgramHookInstalled
    registers.update({1: 0x08002000, 2: 0x5678, 6: 2})
    _hook_run(second, registers)
    programs = int(model.TotalWordWrites)
    assert programs == 4, 'register reinstallation programs %d, expected 4 including its first store' % programs
    assert not bool(model.MemoryProgramHookInstalled), 'second interval closed hook %s' % model.MemoryProgramHookInstalled


def h7_crossing_read_hook_window():
    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    model = monitor.Machine['sysbus.ctl']
    monitor.Parse('machine LoadPlatformDescriptionFromString "prefix: Memory.MappedMemory @ sysbus 0x07fff000 { size: 0x1000 }"')
    # LDR spans the page before flash and its first page. The callback names
    # the first byte outside flash, but both pages have been cached.
    address = _hook_program([0x6813, 0x600c])
    registers = {1: address + 0x100, 2: 0x07fffffe, 4: 0x12345678}
    _hook_run(address, registers)
    pc = int(cpu.PC.RawValue)
    assert pc in (address + 4, address + 6), 'warm crossing read PC 0x%x, expected park 0x%x' % (pc, address + 4)
    assert not bool(model.MemoryProgramHookInstalled), 'warm crossing read hook %s' % model.MemoryProgramHookInstalled
    model.WriteTraceEnabled = True
    bus.WriteDoubleWord(0x52002004, 0x45670123)
    bus.WriteDoubleWord(0x52002004, 0xcdef89ab)
    bus.WriteDoubleWord(0x5200200c, 2)
    registers[1] = 0x08000020
    _hook_run(address, registers)
    pc = int(cpu.PC.RawValue)
    value = int(bus.ReadDoubleWord(0x08000020))
    programs = int(model.TotalWordWrites)
    assert pc in (address + 4, address + 6), 'observed crossing read PC 0x%x, expected park 0x%x' % (pc, address + 4)
    assert value == 0x12345678, 'crossing read followed by store left 0x%x' % value
    assert programs == 1, 'crossing read followed by store counted %d programs, expected 1' % programs
    _hook_rows(model, [[0x20, 0x12345678, 4, address + 2]])


def h7_code_and_data_read_hook_window():
    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    model = monitor.Machine['sysbus.ctl']
    target = 0x08001000
    # Execute from flash, read a literal on that code page, then read a data
    # page before two stores. Only the code page has native write protection.
    address = _hook_program([0x681d, 0x6826, 0x600a, 0x604a], 0x08000000)
    bus.WriteDoubleWord(address + 0x80, 0x12345678)
    for offset in (0, 4):
        bus.WriteDoubleWord(target + offset, 0xffffffff)
    registers = {1: 0x20000400, 2: 0xffffffff, 3: address + 0x80, 4: target}
    _hook_run(address, registers)
    pc = int(cpu.PC.RawValue)
    assert pc in (address + 8, address + 10), 'warm flash code PC 0x%x, expected park 0x%x' % (pc, address + 8)
    assert not bool(model.MemoryProgramHookInstalled), 'warm flash code hook %s' % model.MemoryProgramHookInstalled
    model.WriteTraceEnabled = True
    bus.WriteDoubleWord(0x52002004, 0x45670123)
    bus.WriteDoubleWord(0x52002004, 0xcdef89ab)
    bus.WriteDoubleWord(0x5200200c, 2)
    registers.update({1: target, 2: 0x1234})
    _hook_run(address, registers)
    values = [int(bus.ReadDoubleWord(target + offset)) for offset in (0, 4)]
    programs = int(model.TotalWordWrites)
    assert values == [0x1234, 0x1234], 'flash code stored %s, expected two 0x1234 words' % values
    assert programs == 2, 'flash code and data reads followed by stores counted %d programs, expected 2' % programs
    _hook_rows(model, [[0x1000, 0x1234, 4, address + 4],
                       [0x1004, 0x1234, 4, address + 6]])


def h7_faulted_fetch_hook_window():
    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    model = monitor.Machine['sysbus.ctl']
    # Warm the exception handler without observation. Its store initially
    # targets SRAM; the faulting invocation targets the fetched flash page.
    handler = _hook_program([0x600a])
    _hook_run(handler, {1: 0x20000400, 2: 0xffffffff})
    target = 0x081ffc20
    bus.WriteDoubleWord(target, 0xffffffff)
    # The second half of this Thumb-2 instruction is outside mapped flash.
    # Translation must fault before it can protect the first code page.
    bus.WriteWord(0x081ffffe, 0xf8c1)
    vectors = 0x20001000
    bus.WriteDoubleWord(vectors, 0x20010000)
    bus.WriteDoubleWord(vectors + 12, handler | 1)
    bus.WriteDoubleWord(0xe000ed08, vectors)
    model.WriteTraceEnabled = True
    bus.WriteDoubleWord(0x52002104, 0x45670123)
    bus.WriteDoubleWord(0x52002104, 0xcdef89ab)
    bus.WriteDoubleWord(0x5200210c, 2)
    monitor.Parse('cpu SetRegister 1 0x%x' % target)
    monitor.Parse('cpu SetRegister 2 0x1234')
    monitor.Parse('cpu SP 0x20010000')
    monitor.Parse('cpu PC 0x081fffff')
    cpu.IsHalted = False
    monitor.Parse('emulation RunFor "0.001"')
    pc = int(cpu.PC.RawValue)
    value = int(bus.ReadDoubleWord(target))
    programs = int(model.TotalWordWrites)
    assert pc in (handler + 2, handler + 4), 'faulted fetch handler PC 0x%x, expected park 0x%x' % (pc, handler + 2)
    assert value == 0x1234, 'faulted fetch handler stored 0x%x, expected 0x1234' % value
    assert programs == 1, 'faulted fetch handler counted %d programs, expected 1' % programs
    _hook_rows(model, [[0x1ffc20, 0x1234, 4, handler]])


def h7_first_read_in_existing_hook():
    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    model = monitor.Machine['sysbus.ctl']
    target = 0x08000080
    bus.WriteDoubleWord(target, 0x12345678)
    address = _hook_program([0x680b], 0x08000040)
    registers = {1: target, 3: 0}
    _hook_run(address, registers, 0x20002000)
    assert not bool(model.MemoryProgramHookInstalled), 'warm H7 read hook %s' % model.MemoryProgramHookInstalled
    model.WriteTraceEnabled = True
    # Populate the code-page entry while the existing hook observes stores.
    _hook_run(address, registers, 0x20002000)
    model.ReadObserver.SetObservedRanges('0x80:4')
    model.BeginFirstReadObservation(cpu)
    assert bool(model.MemoryProgramHookInstalled), 'H7 read request hook %s' % model.MemoryProgramHookInstalled
    _hook_run(address, registers, 0x20002000)
    value = int(cpu.GetRegisterUnsafe(3).RawValue)
    observed = bool(model.ReadObserver.Observed)
    pc = int(model.ReadObserver.PC)
    actual = int(model.ReadObserver.Address)
    assert value == 0x12345678, 'H7 read request returned 0x%x' % value
    assert observed and pc == address and actual == target, 'H7 existing-hook read observed %s, PC 0x%x, address 0x%x' % (observed, pc, actual)
    model.StopFirstReadObservation()
    assert bool(model.MemoryProgramHookInstalled), 'H7 trace hook after read request %s' % model.MemoryProgramHookInstalled


def mram_warm_read_from_code_page(mode):
    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    model = monitor.Machine['sysbus.mramTracker']
    model.TrackingStartAddress = 0x10009999
    target = 0x10100080
    result = 0x20000100
    bus.WriteDoubleWord(target, 0x12345678)
    # LDR and the fetched instructions share a page. Warm the LDR while
    # observation is absent; code-page protection affects stores, not reads.
    address = _hook_program([0x680b, 0x6023], 0x10100040)
    registers = {1: target, 2: 0xbad00bad, 4: result}
    _hook_run(address, registers, 0x20002000)
    value = int(bus.ReadDoubleWord(result))
    assert value == 0x12345678, '%s warm read returned 0x%x' % (mode, value)
    assert not bool(model.MemoryAccessHookInstalled), '%s warm read hook %s' % (mode, model.MemoryAccessHookInstalled)
    if mode in ('read_set', 'first_read'):
        model.SetObservedPersistentRanges('0x80:4')
        if mode == 'read_set':
            model.BeginReadSetTracking(cpu)
        else:
            model.BeginFirstReadObservation(cpu)
    elif mode == 'corrected_read':
        model.ConfigureWordWear(1, 3)
        model.TrackingStartAddress = 0
        writer = _hook_program([0x600a, 0x600a])
        _hook_run(writer, {1: target, 2: 0x12345678}, 0x20002000)
        count = int(model.WordWearCount(0x80))
        assert count == 2 and bool(model.IsWordCorrectable(0x80)), 'warm read wear count %d, correctable %s' % (count, model.IsWordCorrectable(0x80))
    else:
        handler = _hook_program([0x6022], 0x20000400)
        bus.WriteDoubleWord(0xc, handler | 1)
        model.MarkWordUncorrectable(0x80)
    bus.WriteDoubleWord(result, 0)
    _hook_run(address, registers, 0x20002000)
    value = int(bus.ReadDoubleWord(result))
    if mode == 'read_set':
        model.StopReadSetTracking(cpu)
        complete = bool(model.ReadSetTracker.Complete)
        spans = str(model.ReadSetTracker.ReadSpansToString()).strip()
        assert complete and spans == '128:4', 'warm code-page read set complete %s, spans %s' % (complete, spans)
    elif mode == 'first_read':
        observed = bool(model.ReadObserver.Observed)
        pc = int(model.ReadObserver.PC)
        actual = int(model.ReadObserver.Address)
        assert observed and pc == address and actual == target, 'warm code-page first read observed %s, PC 0x%x, address 0x%x' % (observed, pc, actual)
    elif mode == 'corrected_read':
        reads = int(model.WordWearCorrectableReads)
        assert reads == 1, 'warm code-page corrected reads %d, expected 1' % reads
    else:
        fault_address = int(model.LastUncorrectableReadWordAddress)
        assert value == 0xbad00bad and fault_address == target, 'warm code-page read fault marker 0x%x, address 0x%x' % (value, fault_address)
    if mode != 'uncorrectable_read':
        assert value == 0x12345678, '%s observed read returned 0x%x' % (mode, value)


def h7_pg_windows_reuse_translations():
    from System.IO import File, Path

    bus = monitor.Machine.SystemBus
    cpu = monitor.Machine['sysbus.cpu']
    model = monitor.Machine['sysbus.ctl']

    def installed(expected, label):
        actual = bool(model.MemoryProgramHookInstalled)
        assert actual == expected, '%s: hook installed %s, expected %s; programs %d' % (
            label, actual, expected, int(model.TotalWordWrites))

    for target in (0x08001000, 0x08101000):
        for offset in range(0, 24, 4):
            bus.WriteDoubleWord(target + offset, 0xffffffff)
    installed(False, 'locked boot')
    # Read the destination before two same-page stores. A read must not leave
    # a cached entry that lets either store bypass observation in this block.
    address = _hook_program([0x680d, 0x600a, 0x604a, 0x6007])
    enabler = _hook_program([0x6006], address + 0x200)
    registers = {0: 0x5200200c, 1: 0x08001000, 2: 0xffffffff, 6: 0, 7: 0}
    log = Path.GetTempFileName()
    try:
        cpu.LogFile = log
        _hook_run(enabler, registers)
        _hook_run(address, registers)
        translated = File.ReadAllText(log)
        assert len(translated) > 0, 'warm translation log is empty: %s' % translated
        installed(False, 'boot without unlock')
        bus.WriteDoubleWord(0x52002004, 0x45670123)
        installed(False, 'first key')
        bus.WriteDoubleWord(0x52002004, 0xcdef89ab)
        installed(False, 'bank one unlocked before PG')
        registers.update({2: 0x1234, 6: 2})
        for window in range(3):
            installed(False, 'before PG window %d' % window)
            # The warmed enabler installs PG from the CPU. No translation
            # discard is permitted, including the already translated writer.
            _hook_run(enabler, registers)
            installed(True, 'inside PG window %d' % window)
            registers[1] = 0x08001000 + window * 8
            _hook_run(address, registers)
            installed(False, 'after PG window %d' % window)
            expected = (window + 1) * 2
            assert int(model.TotalWordWrites) == expected, 'window %d programs %d, expected %d' % (
                window, int(model.TotalWordWrites), expected)
        bus.WriteDoubleWord(0x52002104, 0x45670123)
        bus.WriteDoubleWord(0x52002104, 0xcdef89ab)
        installed(False, 'both banks unlocked')
        bus.WriteDoubleWord(0x5200200c, 1)
        installed(False, 'bank one locked, bank two unlocked')
        installed(False, 'before bank two PG window')
        registers.update({0: 0x5200210c, 1: 0x08101000})
        _hook_run(enabler, registers)
        installed(True, 'inside bank two PG window')
        _hook_run(address, registers)
        installed(False, 'bank two PG window closed')
        assert int(model.TotalWordWrites) == 8, 'both banks programs %d, expected 8' % int(model.TotalWordWrites)
        after = File.ReadAllText(log)
        assert after == translated, 'PG windows retranslated code: before %s; after %s' % (translated, after)
        # An existing tracing request can span PG windows without being removed.
        model.WriteTraceEnabled = True
        installed(True, 'tracing between windows')
        _hook_run(enabler, registers)
        _hook_run(address, registers)
        installed(True, 'tracing after PG')
        model.WriteTraceEnabled = False
        installed(False, 'tracing disabled outside PG')
        bus.WriteDoubleWord(0x5200210c, 1)
        installed(False, 'both banks relocked')
        # A LOCK write must take effect even when its stored bit was already one.
        control = int(bus.ReadDoubleWord(0x5200210c))
        assert control & 1, 'bank two did not relock: control 0x%x' % control
        model.Reset()
        installed(False, 'reset locks both banks')
    finally:
        cpu.LogFile = None
        File.Delete(log)
    print('H7 four PG windows count eight programs without retranslation')


def f4_fast_monitor_hook_windows():
    bus = monitor.Machine.SystemBus
    model = monitor.Machine['sysbus.faultFlash']
    target = 0x08001000
    for offset in (0, 4):
        bus.WriteDoubleWord(target + offset, 0xffffffff)
    # Two one-word windows retain F4 fast's one-operation-per-window contract.
    address = _hook_program([0x6006, 0x600a, 0x6007,
                             0x6006, 0x604a, 0x6007])
    registers = {0: 0x40023c10, 1: address + 0x400, 2: 0xffffffff, 6: 1, 7: 0}
    _hook_run(address, registers)
    # This model enables observation from a monitor request, even while locked.
    model.WriteTraceEnabled = True
    bus.WriteDoubleWord(0x40023c04, 0x45670123)
    bus.WriteDoubleWord(0x40023c04, 0xcdef89ab)
    registers[1] = target
    _hook_run(address, registers)
    assert int(model.TotalWordWrites) == 2, 'F4 fast programs %d' % int(model.TotalWordWrites)
    # An unchanged program has a trace row only if its store was observed.
    _hook_rows(model, [[0x1000, 0xffffffff, 4, address + 4],
                       [0x1004, 0xffffffff, 4, address + 10]])
    print('F4 fast warm windows trace two unchanged programs')
