*** Settings ***
Suite Setup       Setup
Suite Teardown    Teardown
Test Setup        Reset Emulation
Resource          ${RENODEKEYWORDS}

*** Variables ***
${FIXTURE_MODEL}    ${CURDIR}/fixtures/custom_memory_tracker/MinimalCustomMemory.cs
${CTRL_FIXTURE}     ${CURDIR}/fixtures/custom_memory_tracker/ControlledCustomMemory.cs
${UNIT_FIXTURE}     ${CURDIR}/fixtures/custom_memory_tracker/UnitStatusCustomMemory.cs
${OFFSET_FIXTURE}   ${CURDIR}/fixtures/custom_memory_tracker/OffsetSpanCustomMemory.cs

*** Test Cases ***
Standalone Custom Memory Model Compiles And Runs Without Tardigrade Sources
    Execute Command    include "${FIXTURE_MODEL}"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m0+\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000 { size: 0x2000; eraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    Execute Command    sysbus WriteDoubleWord 0x10100000 0xCAFEBABE
    ${val}=            Execute Command    sysbus ReadDoubleWord 0x10100000
    Should Be Equal As Numbers    ${val}    0xCAFEBABE

CustomMemoryFaultTracker Supports Torn Modes Traces Read Set And Deferred Halt
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${FIXTURE_MODEL}"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m4\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000 { size: 0x2000; eraseFill: 0xFF }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x2000; ProgramUnitSize: 4; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    # Program at 0x00000040:
    #   ldr r0, [pc, #20]  -> 0x10100100 (0x58: aligned 0x44 + 0x14 -> 0x4805)
    #   ldr r1, [pc, #20]  -> 0x11223344 (0x5C: aligned 0x46 + 0x14 = 0x58? Wait: 0x42 aligned 0x44 + 0x18 = 0x5C -> 0x4906)
    #   ldr r2, [pc, #20]  -> 0x55667788 (0x60: 0x44 aligned 0x48 + 0x18 = 0x60 -> 0x4A06)
    #   str r1, [r0, #0]   (0x6001)  -- write #1 at 0x10100100
    #   str r2, [r0, #4]   (0x6042)  -- write #2 at 0x10100104 (must be dropped on cut at #1!)
    #   ldr r3, [r0, #0]   (0x6803)  -- read back blindly written word
    #   ldr r4, [r0, #8]   (0x6884)  -- read pre-existing word at 0x10100108
    #   b .                (0xE7FE)
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041); b.WriteDoubleWord(0xC, 0x00000081); b.WriteWord(0x80, 0xE7FE)"
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4805),(0x42,0x4906),(0x44,0x4A06),(0x46,0x6001),(0x48,0x6042),(0x4A,0x6803),(0x4C,0x6884),(0x4E,0xE7FE),(0x58,0x0100),(0x5A,0x1010),(0x5C,0x3344),(0x5E,0x1122),(0x60,0x7788),(0x62,0x5566)]; [b.WriteWord(o, v) for o,v in code]"
    # Seed initial persistent state via tracker (raw host write, no tracking).
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.WriteDoubleWord(0x100, 0xAAAAAAAA); t.WriteDoubleWord(0x104, 0xBBBBBBBB); t.WriteDoubleWord(0x108, 0xCCCCCCCC)"
    # 1. Clean run with ReadObserver, ReadSetTracker (blindWriteMask!), WriteTrace, ProgramTrace, CallContext.
    Execute Command    cpu Reset
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; t.CutCpu=c; t.HaltOnCut=True; t.WriteTraceEnabled=True; t.TraceWrites=True; t.TraceWritePc=True; t.BeginFirstReadObservation(c); t.BeginReadSetTracking(c)"
    Execute Command    emulation RunFor "0.005"
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; t.StopFirstReadObservation(); t.StopReadSetTracking(c)"
    ${clean_summary}=  Execute Command    python "t=monitor.Machine['sysbus.tracker']; ctxs=list(t.DrainProgramTraceContexts()); print('%d|%d|%d|%s|%s|%s|%s' % (int(t.TotalWordWrites), int(t.ProgramTraceCount), len(ctxs), str(bool(ctxs[0].CallContext)).lower(), str(t.ReadObserver.Observed).lower(), '|'.join(t.ReadSetTracker.ReadSpansToString().strip().splitlines()), '|'.join(t.ReadSetTracker.WriteSpansToString().strip().splitlines())))"
    ${clean_summary}=  Strip String    ${clean_summary}
    # Write #1 blinds 0x100..0x103 so subsequent ldr r3,[r0,#0] is masked; only 0x108..0x10B (264:4) is in read_spans!
    Should Be Equal As Strings    ${clean_summary}    2|2|2|true|true|264:4|256:8
    # 2. Power-loss cut at write #1 with corrupted torn-word mode AND deferred CPU halt inside bus write callback!
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.WriteDoubleWord(0x100, 0xAAAAAAAA); t.WriteDoubleWord(0x104, 0xBBBBBBBB); t.MramTornWordMode='corrupted'; t.MramTornWordSeed=0x12345678; t.PreserveCountersAcrossReset=False"
    Execute Command    machine Reset
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; t.CutCpu=c; t.HaltOnCut=True; t.FaultAtWordWrite=1; c.IsHalted=False"
    Execute Command    emulation RunFor "0.01"
    ${cut_summary}=    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; w0=t.ReadDoubleWord(0x100); w1=t.ReadDoubleWord(0x104); print('%s|%s|%s|%d|%d|%s|%08X' % (str(t.FaultEverFired).lower(), str(t.FaultEvidenceExact).lower(), str(c.IsHalted).lower(), int(t.DeferredHaltCount), int(t.TotalWordWrites), str(w0 != 0x11223344 and w0 != 0xAAAAAAAA).lower(), int(w1)))"
    ${cut_summary}=    Strip String    ${cut_summary}
    # CPU halted cleanly via deferred halt, write #2 was suppressed (w1 stayed BBBBBBBB), w0 was deterministically corrupted!
    Should Be Equal As Strings    ${cut_summary}    true|true|true|1|1|true|BBBBBBBB
    # 3. Reboot after deferred halt works cleanly without tlib TB corruption!
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.FaultEverFired=False; t.EraseFaultFired=False; t.TrackingStartAddress=0; t.PreserveCountersAcrossReset=False; t.FaultAtWordWrite=0xFFFFFFFFFFFFFFFF"
    Execute Command    machine Reset
    Execute Command    python "c=monitor.Machine['sysbus.cpu']; c.IsHalted=False"
    Execute Command    emulation RunFor "0.005"
    ${reboot_w1}=      Execute Command    python "print('%08X' % int(monitor.Machine['sysbus.tracker'].ReadDoubleWord(0x104)))"
    ${reboot_w1}=      Strip String    ${reboot_w1}
    Should Be Equal As Strings    ${reboot_w1}    55667788
    # 4. Uncorrectable torn-word cut marks word uncorrectable and raises bus error / HardFault on recovery read!
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.WriteDoubleWord(0x100, 0xAAAAAAAA); t.MramTornWordMode='uncorrectable'; t.FaultEverFired=False; t.EraseFaultFired=False; t.TrackingStartAddress=0; t.PreserveCountersAcrossReset=False"
    Execute Command    machine Reset
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; t.FaultAtWordWrite=1; t.HaltOnCut=True; c.IsHalted=False"
    Execute Command    emulation RunFor "0.01"
    ${unc_mark}=       Execute Command    python "t=monitor.Machine['sysbus.tracker']; print('%s|%d' % (str(t.IsWordUncorrectable(0x100)).lower(), int(t.UncorrectableWordCount)))"
    ${unc_mark}=       Strip String    ${unc_mark}
    Should Be Equal As Strings    ${unc_mark}    true|1
    # Recovery program that reads 0x10100100 directly (at 0x40: ldr r0,[pc,#8]; ldr r1,[r0]; b .)
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4801),(0x42,0x6801),(0x44,0xE7FE),(0x48,0x0100),(0x4A,0x1010)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.FaultEverFired=False; t.EraseFaultFired=False; t.TrackingStartAddress=0; t.PreserveCountersAcrossReset=False; t.FaultAtWordWrite=0xFFFFFFFFFFFFFFFF"
    Execute Command    machine Reset
    Execute Command    python "c=monitor.Machine['sysbus.cpu']; c.IsHalted=False"
    Execute Command    emulation RunFor "0.005"
    ${unc_read}=       Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; print('%d|%08X' % (int(t.UncorrectableReadCount), int(c.PC.RawValue)))"
    ${unc_read}=       Strip String    ${unc_read}
    # Bus error dispatched HardFault handler at 0x00000080!
    Should Be Equal As Strings    ${unc_read}    1|00000080
    # 5. Migrant Save @ / Load @ preserves attachment and tracking!
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.ClearUncorrectableWords()"
    Execute Command    Save @/tmp/tardigrade_custom_mem_snap.save
    Execute Command    Load @/tmp/tardigrade_custom_mem_snap.save
    Execute Command    mach set 0
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.WriteDoubleWord(0x100, 0xDEADBEEF)"
    ${post_snap}=      Execute Command    python "print('%08X|%s' % (int(monitor.Machine['sysbus.tracker'].ReadDoubleWord(0x100)), str(monitor.Machine['sysbus.tracker'].IsAttached).lower()))"
    ${post_snap}=      Strip String    ${post_snap}
    Should Be Equal As Strings    ${post_snap}    DEADBEEF|true

CustomMemoryFaultTracker Short Circuits Out Of Range Reads And Unbinds ReadHook When Idle
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${FIXTURE_MODEL}"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m4\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000 { size: 0x100000; eraseFill: 0xFF }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x100000; ProgramUnitSize: 4; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    # Initially idle: no active read consumer, so ReadHook and UncorrectableReadHook stay unbound.
    ${idle_hooks}=     Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; print('%s|%s|%s|%s' % (str(t.ReadHookActive).lower(), str(m.ReadHook is None).lower(), str(t.UncorrectableReadHookActive).lower(), str(m.UncorrectableReadHook is None).lower()))"
    ${idle_hooks}=     Strip String    ${idle_hooks}
    Should Be Equal As Strings    ${idle_hooks}    false|true|false|true
    # Configure persistent range [0x0F0000, 0x100000).
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.SetObservedPersistentRanges('0x0F0000:0x10000'); t.WriteDoubleWord(0x001000, 0x12345678); t.WriteDoubleWord(0x0F0010, 0xCAFEBABE)"
    # Program A at 0x40: read ONLY out-of-range offset 0x001000 (0x10101000) twice, then b .
    #   0x40: ldr r0, [pc, #8]   (0x4802 -> addr at 0x4C)
    #   0x42: ldr r1, [r0, #0]   (0x6801)
    #   0x44: ldr r2, [r0, #0]   (0x6802)
    #   0x46: b .                (0xE7FE)
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041); b.WriteDoubleWord(0xC, 0x00000081); b.WriteWord(0x80, 0xE7FE)"
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4802),(0x42,0x6801),(0x44,0x6802),(0x46,0xE7FE),(0x4C,0x1000),(0x4E,0x1010)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu Reset
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; t.ClearReadCpuLookupCount(); t.BeginFirstReadObservation(c); t.BeginReadSetTracking(c)"
    Execute Command    emulation RunFor "0.005"
    ${oor_summary}=    Execute Command    python "t=monitor.Machine['sysbus.tracker']; print('%d|%s|%d|%s' % (int(t.ReadCpuLookupCount), str(t.ReadObserver.Observed).lower(), int(t.ReadSetTracker.TotalReads), str(t.ReadHookActive).lower()))"
    ${oor_summary}=    Strip String    ${oor_summary}
    Should Be Equal As Strings    ${oor_summary}    0|false|0|true
    # Program B at 0x40: read out-of-range 0x10101000, then in-range 0x101F0010 at PC=0x46, then out-of-range 0x10101000 again.
    #   0x40: ldr r0, [pc, #12]  (0x4803 -> 0x50: 0x10101000)
    #   0x42: ldr r1, [pc, #16]  (0x4904 -> 0x54: 0x101F0010)
    #   0x44: ldr r2, [r0, #0]   (0x6802 -> out-of-range)
    #   0x46: ldr r3, [r1, #0]   (0x680B -> in-range 0x0F0010)
    #   0x48: ldr r4, [r0, #0]   (0x6804 -> out-of-range after readObserver fired)
    #   0x4A: b .                (0xE7FE)
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4803),(0x42,0x4904),(0x44,0x6802),(0x46,0x680B),(0x48,0x6804),(0x4A,0xE7FE),(0x50,0x1000),(0x52,0x1010),(0x54,0x0010),(0x56,0x101F)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu Reset
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; t.ClearReadCpuLookupCount(); t.BeginFirstReadObservation(c); t.BeginReadSetTracking(c)"
    Execute Command    emulation RunFor "0.005"
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; t.StopFirstReadObservation(); t.StopReadSetTracking(c)"
    ${in_range}=       Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; o=t.ReadObserver; print('%d|%s|0x%X|0x%X|%s|%s|%s' % (int(t.ReadCpuLookupCount), str(o.Observed).lower(), int(o.Offset), int(o.PC), '|'.join(t.ReadSetTracker.ReadSpansToString().strip().splitlines()), str(t.ReadHookActive).lower(), str(m.ReadHook is None).lower()))"
    ${in_range}=       Strip String    ${in_range}
    # Exactly 1 CPU lookup (for 0x0F0010 only, 0 for both 0x001000 reads), first read at 0x0F0010 PC=0x46, ReadHook unbound after stop.
    Should Be Equal As Strings    ${in_range}    1|true|0xF0010|0x46|983056:4|false|true
    # Direct NotifyRead when idle still does zero CPU lookups.
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.NotifyRead(0x0F0010, 4, False)"
    ${after_idle}=     Execute Command    python "print(int(monitor.Machine['sysbus.tracker'].ReadCpuLookupCount))"
    ${after_idle}=     Strip String    ${after_idle}
    Should Be Equal As Strings    ${after_idle}    1
    # ReadObserver alone dynamically unbinds ReadHook immediately after the first in-range read!
    Execute Command    cpu Reset
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; t.ClearReadCpuLookupCount(); t.BeginFirstReadObservation(c)"
    ${obs_before}=     Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; print('%s|%s' % (str(t.ReadHookActive).lower(), str(m.ReadHook is not None).lower()))"
    ${obs_before}=     Strip String    ${obs_before}
    Should Be Equal As Strings    ${obs_before}    true|true
    Execute Command    emulation RunFor "0.005"
    ${obs_after}=      Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; print('%d|%s|%s|%s' % (int(t.ReadCpuLookupCount), str(t.ReadObserver.Observed).lower(), str(t.ReadHookActive).lower(), str(m.ReadHook is None).lower()))"
    ${obs_after}=      Strip String    ${obs_after}
    Should Be Equal As Strings    ${obs_after}    1|true|false|true

CustomMemoryFaultTracker Raises Synchronous Bus Fault On Byte Loop And Nested Lockup
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${FIXTURE_MODEL}"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m0+\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000 { size: 0x2000; eraseFill: 0xFF }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x2000; ProgramUnitSize: 16; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    # Acceptance test 1: 16-byte loop on ARMv6-M with PRIMASK=1 (cpsid i) reading marked 16-byte word at 0x10100100.
    #   0x40: cpsid i            (0xB672)
    #   0x42: ldr r0, [pc, #12]  (0x4803 -> 0x50: 0x10100100)
    #   0x44: movs r1, #0        (0x2100)
    #   0x46: ldrb r2, [r0, r1]  (0x5C42)  <-- must fault synchronously on r1==0!
    #   0x48: adds r1, #1        (0x3101)
    #   0x4A: cmp r1, #16        (0x2910)
    #   0x4C: bne 0x46           (0xD1FB)
    #   0x4E: b .                (0xE7FE)
    #   HardFault at 0x80: b .   (0xE7FE)
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041); b.WriteDoubleWord(0xC, 0x00000081); b.WriteWord(0x80, 0xE7FE)"
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0xB672),(0x42,0x4803),(0x44,0x2100),(0x46,0x5C42),(0x48,0x3101),(0x4A,0x2910),(0x4C,0xD1FB),(0x4E,0xE7FE),(0x50,0x0100),(0x52,0x1010)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.MarkWordUncorrectable(0x100)"
    Execute Command    cpu Reset
    Execute Command    emulation RunFor "0.005"
    ${sync_summary}=   Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; print('%d|0x%08X|0x%08X|%d' % (int(t.UncorrectableReadCount), int(t.LastUncorrectableReadAddress), int(c.PC.RawValue), int(c.GetRegisterUnsafe(1).RawValue)))"
    ${sync_summary}=   Strip String    ${sync_summary}
    # Exactly 1 uncorrectable read at offset +0 (0x10100100), HardFault entered at 0x80, r1 stayed 0!
    Should Be Equal As Strings    ${sync_summary}    1|0x10100100|0x00000080|0
    # Acceptance test 2: Nested uncorrectable read inside HardFault handler triggers architectural lockup (0xEFFFFFFE).
    #   0x80: ldr r0, [pc, #8]   (0x4802 -> 0x8C: 0x10100100)
    #   0x82: ldr r1, [r0, #0]   (0x6801)  <-- nested fault inside exception 3!
    #   0x84: movs r3, #0x55     (0x2355)  <-- must never execute!
    #   0x86: b .                (0xE7FE)
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x80,0x4802),(0x82,0x6801),(0x84,0x2355),(0x86,0xE7FE),(0x8C,0x0100),(0x8E,0x1010)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.ClearUncorrectableReadLog()"
    Execute Command    nvic Reset
    Execute Command    cpu Reset
    Execute Command    emulation RunFor "0.005"
    ${lockup_summary}=    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; print('%d|0x%08X|0x%X' % (int(t.UncorrectableReadCount), int(c.PC.RawValue), int(c.GetRegisterUnsafe(3).RawValue)))"
    ${lockup_summary}=    Strip String    ${lockup_summary}
    # 2 uncorrectable reads (main + nested inside HardFault), CPU entered lockup 0xEFFFFFFE, r3 stayed 0!
    Should Be Equal As Strings    ${lockup_summary}    2|0xEFFFFFFE|0x0

CustomMemoryFaultTracker Dual Cpu Faults Reading Cpu Only
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${FIXTURE_MODEL}"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu0: CPU.CortexM @ sysbus { cpuType: \\"cortex-m0+\\"; nvic: nvic0 }; nvic0: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu0@0 }; cpu1: CPU.CortexM @ sysbus { cpuType: \\"cortex-m0+\\"; nvic: nvic1 }; nvic1: IRQControllers.NVIC @ sysbus 0xE001E000 { -> cpu1@0 }; boot0: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; boot1: Memory.MappedMemory @ sysbus 0x00010000 { size: 0x1000 }; customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000 { size: 0x2000; eraseFill: 0xFF }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x2000; ProgramUnitSize: 16; EraseFill: 0xFF }; ram0: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }; ram1: Memory.MappedMemory @ sysbus 0x20010000 { size: 0x2000 }"
    # cpu0 vector table at 0x00000000: reset=0x41 (b .), HardFault=0x81 (b .).
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041); b.WriteDoubleWord(0xC, 0x00000081); b.WriteWord(0x40, 0xE7FE); b.WriteWord(0x80, 0xE7FE)"
    # cpu1 vector table at 0x00010000: reset=0x10041 (reads marked 0x10100100), HardFault=0x10081 (b .).
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x10000, 0x20012000); b.WriteDoubleWord(0x10004, 0x00010041); b.WriteDoubleWord(0x1000C, 0x00010081); b.WriteWord(0x10080, 0xE7FE)"
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x10040,0x4802),(0x10042,0x6801),(0x10044,0xE7FE),(0x1004C,0x0100),(0x1004E,0x1010)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.MarkWordUncorrectable(0x100); monitor.Machine['sysbus.cpu0'].VectorTableOffset=0x0; monitor.Machine['sysbus.cpu1'].VectorTableOffset=0x10000"
    Execute Command    cpu0 Reset
    Execute Command    cpu1 Reset
    Execute Command    python "monitor.Machine['sysbus.cpu1'].VectorTableOffset=0x10000"
    Execute Command    emulation RunFor "0.005"
    ${dual_sync}=      Execute Command    python "c0=monitor.Machine['sysbus.cpu0']; c1=monitor.Machine['sysbus.cpu1']; t=monitor.Machine['sysbus.tracker']; print('%d|0x%08X|0x%08X' % (int(t.UncorrectableReadCount), int(c0.PC.RawValue), int(c1.PC.RawValue)))"
    ${dual_sync}=      Strip String    ${dual_sync}
    # CPU 1 took HardFault at 0x00010080 while CPU 0 remained untouched at 0x00000040!
    Should Be Equal As Strings    ${dual_sync}    1|0x00000040|0x00010080
    # Verify per-CPU NVIC resolution returns each CPU's own attached NVIC (never FirstOrDefault).
    ${nvic_match}=     Execute Command    python "t=monitor.Machine['sysbus.tracker']; c0=monitor.Machine['sysbus.cpu0']; c1=monitor.Machine['sysbus.cpu1']; n0=monitor.Machine['sysbus.nvic0']; n1=monitor.Machine['sysbus.nvic1']; print('%s|%s' % (str(t.ResolveNvicForCpu(c0) == n0).lower(), str(t.ResolveNvicForCpu(c1) == n1).lower()))"
    ${nvic_match}=     Strip String    ${nvic_match}
    Should Be Equal As Strings    ${nvic_match}    true|true

CustomMemoryFaultTracker Reports Command Interruption And Halts Before Next Instruction
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${CTRL_FIXTURE}"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m0+\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.ControlledCustomMemory @ sysbus 0x10100000 { size: 0x1000; eraseFill: 0xFF }; ctrl: Memory.ControlledNvmController @ sysbus 0x40010000 { memory: customMem }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x1000; ProgramUnitSize: 4; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    # Guest program at 0x40 (all in ONE translation block):
    #   0x40: ldr r0, [pc, #20]  (0x4805 -> 0x58: 0x40010000 ctrl)
    #   0x42: ldr r1, [pc, #24]  (0x4906 -> 0x5C: 0x20000100 ram)
    #   0x44: ldr r2, [pc, #24]  (0x4A06 -> 0x60: cmd word set per test)
    #   0x46: str r2, [r0, #0]   (0x6002 -> CMD trigger!)
    #   0x48: ldr r3, [r0, #12]  (0x68C3 -> read STATUS immediately after trigger!)
    #   0x4A: str r3, [r1, #0]   (0x600B -> store STATUS into RAM[0x20000100])
    #   0x4C: movs r4, #0x5A     (0x245A -> canary)
    #   0x4E: str r4, [r1, #4]   (0x604C -> store canary into RAM[0x20000104])
    #   0x50: b .                (0xE7FE)
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041); code=[(0x40,0x4805),(0x42,0x4906),(0x44,0x4A06),(0x46,0x6002),(0x48,0x68C3),(0x4A,0x600B),(0x4C,0x245A),(0x4E,0x604C),(0x50,0xE7FE),(0x58,0x0000),(0x5A,0x4001),(0x5C,0x0100),(0x5E,0x2000)]; [b.WriteWord(o, v) for o,v in code]"
    # AT1: Interrupted program (WriteFaultMode=0, FaultAtWordWrite=1) across untouched, half, programmed.
    FOR    ${mode}    ${expected_word}    IN    untouched    AAAAAAAA    half    FFFF3344    programmed    11223344
        Execute Command    python "b=monitor.Machine.SystemBus; t=monitor.Machine['sysbus.tracker']; ctrl=monitor.Machine['sysbus.ctrl']; c=monitor.Machine['sysbus.cpu']; b.WriteDoubleWord(0x60, 1); b.WriteDoubleWord(0x20000100, 0xDEADBEEF); b.WriteDoubleWord(0x20000104, 0xDEADBEEF); t.WriteDoubleWord(0x100, 0xAAAAAAAA); t.FaultEverFired=False; t.EraseFaultFired=False; t.TrackingStartAddress=0; t.PreserveCountersAcrossReset=False; t.MramTornWordMode='${mode}'; t.WriteFaultMode=0; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; t.CutCpu=c; t.HaltOnCut=True; ctrl.Reset(); t.Reset(); b.WriteDoubleWord(0x40010004, 0x100); b.WriteDoubleWord(0x40010008, 0x11223344); t.FaultAtWordWrite=1; c.Reset(); c.IsHalted=False"
        Execute Command    emulation RunFor "0.005"
        ${prog_cut}=       Execute Command    python "b=monitor.Machine.SystemBus; t=monitor.Machine['sysbus.tracker']; ctrl=monitor.Machine['sysbus.ctrl']; c=monitor.Machine['sysbus.cpu']; m=monitor.Machine['sysbus.customMem']; print('%08X|%d|%d|%s|%08X|%08X|0x%X|%s|%s' % (int(t.ReadDoubleWord(0x100)), int(ctrl.Status), int(ctrl.DoneCount), str(m.LastCompleted).lower(), int(b.ReadDoubleWord(0x20000100)), int(b.ReadDoubleWord(0x20000104)), int(c.PC.RawValue), str(c.IsHalted).lower(), str(t.LastOperationInterrupted).lower()))"
        ${prog_cut}=       Strip String    ${prog_cut}
        Should Be Equal As Strings    ${prog_cut}    ${expected_word}|0|0|false|DEADBEEF|DEADBEEF|0x48|true|true
    END
    # AT2: Interrupted erase (FaultAtPageErase=1) across word (cmd=2), sector (cmd=3), and chip (cmd=4) erases.
    FOR    ${cmd}    IN    2    3    4
        Execute Command    python "b=monitor.Machine.SystemBus; t=monitor.Machine['sysbus.tracker']; ctrl=monitor.Machine['sysbus.ctrl']; c=monitor.Machine['sysbus.cpu']; b.WriteDoubleWord(0x60, ${cmd}); b.WriteDoubleWord(0x20000100, 0xDEADBEEF); b.WriteDoubleWord(0x20000104, 0xDEADBEEF); t.WriteDoubleWord(0x100, 0xAAAAAAAA); t.FaultEverFired=False; t.EraseFaultFired=False; t.TrackingStartAddress=0; t.PreserveCountersAcrossReset=False; t.MramTornWordMode='untouched'; t.WriteFaultMode=0; t.FaultAtWordWrite=0xFFFFFFFFFFFFFFFF; t.CutCpu=c; t.HaltOnCut=True; ctrl.Reset(); t.Reset(); b.WriteDoubleWord(0x40010004, 0x100); t.FaultAtPageErase=1; c.Reset(); c.IsHalted=False"
        Execute Command    emulation RunFor "0.005"
        ${erase_cut}=      Execute Command    python "b=monitor.Machine.SystemBus; t=monitor.Machine['sysbus.tracker']; ctrl=monitor.Machine['sysbus.ctrl']; c=monitor.Machine['sysbus.cpu']; m=monitor.Machine['sysbus.customMem']; print('%08X|%d|%d|%s|%08X|%08X|0x%X|%s|%s' % (int(t.ReadDoubleWord(0x100)), int(ctrl.Status), int(ctrl.DoneCount), str(m.LastCompleted).lower(), int(b.ReadDoubleWord(0x20000100)), int(b.ReadDoubleWord(0x20000104)), int(c.PC.RawValue), str(c.IsHalted).lower(), str(t.LastOperationInterrupted).lower()))"
        ${erase_cut}=      Strip String    ${erase_cut}
        Should Be Equal As Strings    ${erase_cut}    AAAAAAAA|0|0|false|DEADBEEF|DEADBEEF|0x48|true|true
    END
    # AT3: Non-halting corruption (WriteFaultMode=1, FaultAtWordWrite=1) stores corrupted bytes and signals completion (DONE=1).
    Execute Command    python "b=monitor.Machine.SystemBus; t=monitor.Machine['sysbus.tracker']; ctrl=monitor.Machine['sysbus.ctrl']; c=monitor.Machine['sysbus.cpu']; b.WriteDoubleWord(0x60, 1); b.WriteDoubleWord(0x20000100, 0); b.WriteDoubleWord(0x20000104, 0); t.WriteDoubleWord(0x100, 0xAAAAAAAA); t.FaultEverFired=False; t.EraseFaultFired=False; t.TrackingStartAddress=0; t.PreserveCountersAcrossReset=False; t.WriteFaultMode=1; t.CorruptionSeed=5; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; t.CutCpu=c; t.HaltOnCut=True; ctrl.Reset(); t.Reset(); b.WriteDoubleWord(0x40010004, 0x100); b.WriteDoubleWord(0x40010008, 0x11223344); t.FaultAtWordWrite=1; c.Reset(); c.IsHalted=False"
    Execute Command    emulation RunFor "0.005"
    ${corrupt_ok}=     Execute Command    python "b=monitor.Machine.SystemBus; t=monitor.Machine['sysbus.tracker']; ctrl=monitor.Machine['sysbus.ctrl']; c=monitor.Machine['sysbus.cpu']; m=monitor.Machine['sysbus.customMem']; w=int(t.ReadDoubleWord(0x100)); print('%s|%d|%d|%s|%d|%02X|%s|%s' % (str(w != 0x11223344 and w != 0xAAAAAAAA).lower(), int(ctrl.Status), int(ctrl.DoneCount), str(m.LastCompleted).lower(), int(b.ReadDoubleWord(0x20000100)), int(b.ReadDoubleWord(0x20000104)), str(c.IsHalted).lower(), str(t.LastOperationInterrupted).lower()))"
    ${corrupt_ok}=     Strip String    ${corrupt_ok}
    Should Be Equal As Strings    ${corrupt_ok}    true|1|1|true|1|5A|false|false

CustomMemoryFaultTracker Record Only Uncorrectable Read Hook Supports Controller Managed ECC
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${CTRL_FIXTURE}"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m0+\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.ControlledCustomMemory @ sysbus 0x10100000 { size: 0x4000; eraseFill: 0xFF }; ctrl: Memory.ControlledNvmController @ sysbus 0x40010000 { memory: customMem; IRQ -> nvic@5 }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x4000; ProgramUnitSize: 4; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    # Vector table: SP=0x20002000, Reset=0x41, HardFault=0x81 (b . at 0x80).
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041); b.WriteDoubleWord(0xC, 0x00000081); b.WriteWord(0x80, 0xE7FE)"
    # AT1: Suppressed direct read at offset 0x2000 (0x10102000) records UE + PC without faulting CPU, while controller latches UE status and asserts IRQ.
    #   0x40: ldr r0, [pc, #8]   (0x4802 -> 0x4C: 0x10102000)
    #   0x42: ldr r1, [r0, #0]   (0x6801)  <-- direct read at PC=0x42!
    #   0x44: movs r2, #0x77     (0x2277)  <-- proves CPU kept running cleanly!
    #   0x46: b .                (0xE7FE)
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4802),(0x42,0x6801),(0x44,0x2277),(0x46,0xE7FE),(0x4C,0x2000),(0x4E,0x1010)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    python "b=monitor.Machine.SystemBus; t=monitor.Machine['sysbus.tracker']; ctrl=monitor.Machine['sysbus.ctrl']; t.ClearUncorrectableWords(); ctrl.Reset(); t.MarkWordUncorrectable(0x2000); b.WriteDoubleWord(0x40010010, 1)"
    Execute Command    nvic Reset
    Execute Command    cpu Reset
    Execute Command    emulation RunFor "0.005"
    ${suppressed}=     Execute Command    python "t=monitor.Machine['sysbus.tracker']; ctrl=monitor.Machine['sysbus.ctrl']; c=monitor.Machine['sysbus.cpu']; print('%d|0x%X|0x%X|0x%X|%s|%s|0x%X' % (int(t.UncorrectableReadCount), int(t.LastUncorrectableReadPC), int(c.PC.RawValue), int(c.GetRegisterUnsafe(2).RawValue), str(ctrl.UeLatched).lower(), str(ctrl.IRQ.IsSet).lower(), int(ctrl.Status)))"
    ${suppressed}=     Strip String    ${suppressed}
    Should Be Equal As Strings    ${suppressed}    1|0x42|0x46|0x77|true|true|0x4
    # AT2: Controller indirect read (CMD=5) with suppression DISABLED fails command and latches UE without faulting CPU, and records UE in tracker.
    #   0x40: ldr r0, [pc, #16]  (0x4804 -> 0x54: 0x40010000 ctrl)
    #   0x42: movs r1, #5        (0x2105 -> CMD=5 indirect read)
    #   0x44: str r1, [r0, #0]   (0x6001)  <-- triggers indirect read at PC=0x44!
    #   0x46: movs r2, #0x33     (0x2233)  <-- proves CPU did not HardFault!
    #   0x48: b .                (0xE7FE)
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4804),(0x42,0x2105),(0x44,0x6001),(0x46,0x2233),(0x48,0xE7FE),(0x54,0x0000),(0x56,0x4001)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    python "b=monitor.Machine.SystemBus; t=monitor.Machine['sysbus.tracker']; ctrl=monitor.Machine['sysbus.ctrl']; t.ClearUncorrectableReadLog(); ctrl.Reset(); b.WriteDoubleWord(0x40010010, 0); b.WriteDoubleWord(0x40010004, 0x2000)"
    Execute Command    nvic Reset
    Execute Command    cpu Reset
    Execute Command    emulation RunFor "0.005"
    ${indirect}=       Execute Command    python "t=monitor.Machine['sysbus.tracker']; ctrl=monitor.Machine['sysbus.ctrl']; c=monitor.Machine['sysbus.cpu']; print('%d|0x%X|0x%X|0x%X|%d|%d|%s|0x%X' % (int(t.UncorrectableReadCount), int(t.LastUncorrectableReadPC), int(c.PC.RawValue), int(c.GetRegisterUnsafe(2).RawValue), int(ctrl.CommandFailCount), int(ctrl.DoneCount), str(ctrl.UeLatched).lower(), int(ctrl.Status)))"
    ${indirect}=       Strip String    ${indirect}
    Should Be Equal As Strings    ${indirect}    1|0x44|0x48|0x33|1|0|true|0x6
    # AT3: Direct unsuppressed read with suppression DISABLED throws synchronous BusAccessException -> CPU enters HardFault at 0x80 and tracker records UE!
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4802),(0x42,0x6801),(0x44,0x2277),(0x46,0xE7FE),(0x4C,0x2000),(0x4E,0x1010)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    python "b=monitor.Machine.SystemBus; t=monitor.Machine['sysbus.tracker']; ctrl=monitor.Machine['sysbus.ctrl']; t.ClearUncorrectableReadLog(); ctrl.Reset(); b.WriteDoubleWord(0x40010010, 0)"
    Execute Command    nvic Reset
    Execute Command    cpu Reset
    Execute Command    emulation RunFor "0.005"
    ${direct_hf}=      Execute Command    python "t=monitor.Machine['sysbus.tracker']; ctrl=monitor.Machine['sysbus.ctrl']; c=monitor.Machine['sysbus.cpu']; print('%d|0x%X|0x%X|0x%X|%s' % (int(t.UncorrectableReadCount), int(t.LastUncorrectableReadPC), int(c.PC.RawValue), int(c.GetRegisterUnsafe(2).RawValue), str(ctrl.UeLatched).lower()))"
    ${direct_hf}=      Strip String    ${direct_hf}
    Should Be Equal As Strings    ${direct_hf}    1|0x42|0x80|0x0|true

CustomMemoryFaultTracker Untouched Power Loss Cut Preserves Existing Uncorrectable Mark
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${FIXTURE_MODEL}"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m4\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000 { size: 0x4000; eraseFill: 0xFF }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x4000; ProgramUnitSize: 4; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    # AT1: Untouched program cut at WriteFaultMode=0 preserves pre-existing UE mark at 0x2000.
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.WriteDoubleWord(0x2000, 0xA5A55A5A); t.ClearUncorrectableWords(); t.MarkWordUncorrectable(0x2000); t.WriteFaultMode=0; t.MramTornWordMode='untouched'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF"
    Execute Command    sysbus WriteDoubleWord 0x10102000 0x12345678
    ${at1}=            Execute Command    python "t=monitor.Machine['sysbus.tracker']; print('%08X|%s|%d|%s|%s' % (int(t.ReadDoubleWord(0x2000)), str(t.IsWordUncorrectable(0x2000)).lower(), int(t.UncorrectableWordCount), str(t.LastFaultMarkedUncorrectable).lower(), t.FaultUncorrectableWordsToString()))"
    ${at1}=            Strip String    ${at1}
    Should Be Equal As Strings    ${at1}    A5A55A5A|true|1|false|8192:0x10102000
    # AT2: Modifying program cuts (programmed, erased, corrupted) and uninterrupted program clear pre-existing UE mark.
    FOR    ${mode}    IN    programmed    erased    corrupted
        Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.WriteDoubleWord(0x2000, 0xA5A55A5A); t.ClearUncorrectableWords(); t.MarkWordUncorrectable(0x2000); t.WriteFaultMode=0; t.MramTornWordMode='${mode}'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF"
        Execute Command    sysbus WriteDoubleWord 0x10102000 0x12345678
        ${at2}=            Execute Command    python "t=monitor.Machine['sysbus.tracker']; print('%s|%d|%s' % (str(t.IsWordUncorrectable(0x2000)).lower(), int(t.UncorrectableWordCount), t.FaultUncorrectableWordsToString()))"
        ${at2}=            Strip String    ${at2}
        Should Be Equal As Strings    ${at2}    false|0|
    END
    # Uninterrupted program also clears pre-existing UE mark.
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; t.WriteDoubleWord(0x2000, 0xA5A55A5A); t.ClearUncorrectableWords(); t.MarkWordUncorrectable(0x2000); t.WriteFaultMode=0; t.MramTornWordMode='untouched'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=0xFFFFFFFFFFFFFFFF; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF"
    Execute Command    sysbus WriteDoubleWord 0x10102000 0x12345678
    ${at2_clean}=      Execute Command    python "t=monitor.Machine['sysbus.tracker']; print('%08X|%s|%d' % (int(t.ReadDoubleWord(0x2000)), str(t.IsWordUncorrectable(0x2000)).lower(), int(t.UncorrectableWordCount)))"
    ${at2_clean}=      Strip String    ${at2_clean}
    Should Be Equal As Strings    ${at2_clean}    12345678|false|0
    # AT3: Untouched erase cut parity preserves pre-existing UE mark at 0x2000.
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; t.WriteDoubleWord(0x2000, 0xA5A55A5A); t.ClearUncorrectableWords(); t.MarkWordUncorrectable(0x2000); t.WriteFaultMode=0; t.EraseFaultMode=0; t.MramTornWordMode='untouched'; t.TotalPageErases=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=0xFFFFFFFFFFFFFFFF; t.FaultAtPageErase=1; m.EraseRange(0x2000, 0x100)"
    ${at3}=            Execute Command    python "t=monitor.Machine['sysbus.tracker']; print('%08X|%s|%d|%s|%s' % (int(t.ReadDoubleWord(0x2000)), str(t.IsWordUncorrectable(0x2000)).lower(), int(t.UncorrectableWordCount), str(t.LastFaultMarkedUncorrectable).lower(), t.FaultUncorrectableWordsToString()))"
    ${at3}=            Strip String    ${at3}
    Should Be Equal As Strings    ${at3}    A5A55A5A|true|1|false|8192:0x10102000

CustomMemoryFaultTracker Reports Per Unit Rewrite Flags On Program And Erase Hooks
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${UNIT_FIXTURE}"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m4\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.UnitStatusCustomMemory @ sysbus 0x10100000 { size: 0x4000; unitSize: 16; eraseFill: 0xFF }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x4000; ProgramUnitSize: 16; EraseFill: 0xFF }; legacyMem: Memory.LegacyTupleCustomMemory @ sysbus 0x10200000 { size: 0x4000; eraseFill: 0xFF }; legacyTracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40010000 { TargetPeripheral: legacyMem; FlashBaseAddress: 0x10200000; FlashSize: 0x4000; ProgramUnitSize: 16; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    # Verify both ValueTuple and Tuple 3-tuple hooks bound cleanly on UnitStatusCustomMemory.
    ${bound}=          Execute Command    python "m=monitor.Machine['sysbus.customMem']; lm=monitor.Machine['sysbus.legacyMem']; print('%s|%s|%s|%s|%s|%s' % (str(m.ProgramHook is not None).lower(), str(m.ProgramWithStatusHook is not None).lower(), str(m.EraseHook is not None).lower(), str(m.EraseWithStatusHook is not None).lower(), str(lm.ProgramHook is not None).lower(), str(lm.EraseHook is not None).lower()))"
    ${bound}=          Strip String    ${bound}
    Should Be Equal As Strings    ${bound}    true|true|true|true|true|true
    # AT1: Identical-byte "programmed" cut on 16-byte unit at 0x2000 reports effectiveBytes==preBytes, completed==false, rewrittenUnits==[true], clearing local ECC mark (both ValueTuple and Tuple hooks).
    FOR    ${use_tuple}    IN    False    True
        Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; m.FillRaw(0x2000, 16, 0xA5); m.ClearLocalEccMarks(); m.MarkLocalEcc(0x2000); t.WriteFaultMode=0; t.MramTornWordMode='programmed'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; m.ProgramRepeatedByte(0x2000, 16, 0xA5, ${use_tuple})"
        ${at1}=            Execute Command    python "m=monitor.Machine['sysbus.customMem']; eff=list(m.LastEffectiveBytes); print('%s|%s|%s|%s' % (str(eff == [0xA5]*16).lower(), str(m.LastCompleted).lower(), m.FormatLastRewrittenUnits(), str(m.HasLocalEcc(0x2000)).lower()))"
        ${at1}=            Strip String    ${at1}
        Should Be Equal As Strings    ${at1}    true|false|true|false
    END
    # AT2: "untouched" program cut (both identical and distinct bytes) reports effectiveBytes==preBytes, completed==false, rewrittenUnits==[false], preserving local ECC mark.
    FOR    ${write_byte}    IN    0xA5    0x3C
        Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; m.FillRaw(0x2000, 16, 0xA5); m.ClearLocalEccMarks(); m.MarkLocalEcc(0x2000); t.WriteFaultMode=0; t.MramTornWordMode='untouched'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; m.ProgramRepeatedByte(0x2000, 16, ${write_byte}, False)"
        ${at2}=            Execute Command    python "m=monitor.Machine['sysbus.customMem']; eff=list(m.LastEffectiveBytes); print('%s|%s|%s|%s' % (str(eff == [0xA5]*16).lower(), str(m.LastCompleted).lower(), m.FormatLastRewrittenUnits(), str(m.HasLocalEcc(0x2000)).lower()))"
        ${at2}=            Strip String    ${at2}
        Should Be Equal As Strings    ${at2}    true|false|false|true
    END
    # AT2b: Multi-unit program cut on unit 0 ("programmed") leaves trailing unit 1 untouched -> rewrittenUnits==[true, false].
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; m.FillRaw(0x2000, 32, 0xA5); m.ClearLocalEccMarks(); m.MarkLocalEcc(0x2000); m.MarkLocalEcc(0x2010); t.WriteFaultMode=0; t.MramTornWordMode='programmed'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; m.ProgramRepeatedByte(0x2000, 32, 0xA5, False)"
    ${at2_multi}=      Execute Command    python "m=monitor.Machine['sysbus.customMem']; print('%s|%s|%s|%s' % (str(m.LastCompleted).lower(), m.FormatLastRewrittenUnits(), str(m.HasLocalEcc(0x2000)).lower(), str(m.HasLocalEcc(0x2010)).lower()))"
    ${at2_multi}=      Strip String    ${at2_multi}
    Should Be Equal As Strings    ${at2_multi}    false|true,false|false|true
    # AT3: Already-erased two-unit span [0x2000, 0x2020) filled with EraseFill (0xFF).
    # AT3a: torn-word mode "erased" -> completed==false, rewrittenUnits==[true, true], both local ECC marks cleared.
    FOR    ${use_tuple}    IN    False    True
        Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; m.FillRaw(0x2000, 32, 0xFF); m.ClearLocalEccMarks(); m.MarkLocalEcc(0x2000); m.MarkLocalEcc(0x2010); t.WriteFaultMode=0; t.EraseFaultMode=0; t.MramTornWordMode='erased'; t.TotalPageErases=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=0xFFFFFFFFFFFFFFFF; t.FaultAtPageErase=1; m.EraseSpan(0x2000, 32, ${use_tuple})"
        ${at3a}=           Execute Command    python "m=monitor.Machine['sysbus.customMem']; print('%s|%s|%s|%s' % (str(m.LastCompleted).lower(), m.FormatLastRewrittenUnits(), str(m.HasLocalEcc(0x2000)).lower(), str(m.HasLocalEcc(0x2010)).lower()))"
        ${at3a}=           Strip String    ${at3a}
        Should Be Equal As Strings    ${at3a}    false|true,true|false|false
    END
    # AT3b: torn-word mode "untouched" -> completed==false, rewrittenUnits==[false, false], both local ECC marks preserved.
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; m.FillRaw(0x2000, 32, 0xFF); m.ClearLocalEccMarks(); m.MarkLocalEcc(0x2000); m.MarkLocalEcc(0x2010); t.WriteFaultMode=0; t.EraseFaultMode=0; t.MramTornWordMode='untouched'; t.TotalPageErases=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=0xFFFFFFFFFFFFFFFF; t.FaultAtPageErase=1; m.EraseSpan(0x2000, 32, False)"
    ${at3b}=           Execute Command    python "m=monitor.Machine['sysbus.customMem']; print('%s|%s|%s|%s' % (str(m.LastCompleted).lower(), m.FormatLastRewrittenUnits(), str(m.HasLocalEcc(0x2000)).lower(), str(m.HasLocalEcc(0x2010)).lower()))"
    ${at3b}=           Strip String    ${at3b}
    Should Be Equal As Strings    ${at3b}    false|false,false|true|true
    # AT3c: default half-span erase cut -> completed==false, rewrittenUnits==[true, false], unit 0x2000 cleared and 0x2010 preserved.
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; m.FillRaw(0x2000, 32, 0xFF); m.ClearLocalEccMarks(); m.MarkLocalEcc(0x2000); m.MarkLocalEcc(0x2010); t.WriteFaultMode=0; t.EraseFaultMode=0; t.MramTornWordMode='half'; t.TotalPageErases=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=0xFFFFFFFFFFFFFFFF; t.FaultAtPageErase=1; m.EraseSpan(0x2000, 32, False)"
    ${at3c}=           Execute Command    python "m=monitor.Machine['sysbus.customMem']; print('%s|%s|%s|%s' % (str(m.LastCompleted).lower(), m.FormatLastRewrittenUnits(), str(m.HasLocalEcc(0x2000)).lower(), str(m.HasLocalEcc(0x2010)).lower()))"
    ${at3c}=           Strip String    ${at3c}
    Should Be Equal As Strings    ${at3c}    false|true,false|false|true
    # AT4: Backward compatibility — LegacyTupleCustomMemory exposing Tuple<byte[], bool> ProgramHook and EraseHook operates unchanged.
    Execute Command    python "lt=monitor.Machine['sysbus.legacyTracker']; lm=monitor.Machine['sysbus.legacyMem']; lt.WriteDoubleWord(0x2000, 0x11223344); lt.WriteFaultMode=0; lt.MramTornWordMode='programmed'; lt.TotalWordWrites=0; lt.FaultEverFired=False; lt.EraseFaultFired=False; lt.FaultAtWordWrite=1; lt.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; lm.WriteDoubleWord(0x2000, 0x55667788)"
    ${at4_prog}=       Execute Command    python "lt=monitor.Machine['sysbus.legacyTracker']; lm=monitor.Machine['sysbus.legacyMem']; print('%08X|%s|%s' % (int(lt.ReadDoubleWord(0x2000)), str(lm.LastCompleted).lower(), str(lt.LastOperationInterrupted).lower()))"
    ${at4_prog}=       Strip String    ${at4_prog}
    Should Be Equal As Strings    ${at4_prog}    55667788|false|true
    Execute Command    python "lt=monitor.Machine['sysbus.legacyTracker']; lm=monitor.Machine['sysbus.legacyMem']; lt.TotalPageErases=0; lt.FaultEverFired=False; lt.EraseFaultFired=False; lt.FaultAtWordWrite=0xFFFFFFFFFFFFFFFF; lt.FaultAtPageErase=1; lt.MramTornWordMode='erased'; lm.EraseSpan(0x2000, 32)"
    ${at4_erase}=      Execute Command    python "lt=monitor.Machine['sysbus.legacyTracker']; lm=monitor.Machine['sysbus.legacyMem']; print('%08X|%s|%s' % (int(lt.ReadDoubleWord(0x2000)), str(lm.LastCompleted).lower(), str(lt.LastOperationInterrupted).lower()))"
    ${at4_erase}=      Strip String    ${at4_erase}
    Should Be Equal As Strings    ${at4_erase}    FFFFFFFF|false|true

CustomMemoryFaultTracker Synchronizes Sub Unit Torn Program Writes With Snapshot And Offset Hooks
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${FIXTURE_MODEL}"
    Execute Command    include "${OFFSET_FIXTURE}"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m4\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000 { size: 0x2000; eraseFill: 0xFF }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x2000; ProgramUnitSize: 16; EraseFill: 0xFF }; offsetMem: Memory.OffsetSpanCustomMemory @ sysbus 0x10200000 { size: 0x2000; eraseFill: 0xFF }; offsetTracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40010000 { TargetPeripheral: offsetMem; FlashBaseAddress: 0x10200000; FlashSize: 0x2000; ProgramUnitSize: 16; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    # AT1 (slice-returning MinimalCustomMemory): 1-byte write of 0x5a at 0x43 into 16-byte unit at 0x40 in mode "erased"
    # updates the target unit to 16x 0xFF, matching LastFaultPostFaultBytes and FaultMemorySnapshot.
    Execute Command    python "import System; t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; init=System.Array[System.Byte]([0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF]); m.RawWriteBytes(0x40, init, 0, 16); t.WriteFaultMode=0; t.MramTornWordMode='erased'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; m.WriteByte(0x43, 0x5A)"
    ${at1_slice}=      Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; live=[int(b) for b in m.RawReadBytes(0x40, 16)]; post=[int(b) for b in t.LastFaultPostFaultBytes]; snap=[int(b) for b in t.FaultMemorySnapshot[0x40:0x50]]; print('%s|%s|%s|%s|%d' % (str(live == [0xFF]*16).lower(), str(live == post).lower(), str(live == snap).lower(), str(t.LastOperationSubUnitExpanded).lower(), int(t.SubUnitOuterSyncWarnings)))"
    ${at1_slice}=      Strip String    ${at1_slice}
    Should Be Equal As Strings    ${at1_slice}    true|true|true|true|0
    # AT1b (offset-returning OffsetSpanCustomMemory): ProgramHook returns (0x40, 16x 0xFF) directly.
    Execute Command    python "import System; t=monitor.Machine['sysbus.offsetTracker']; m=monitor.Machine['sysbus.offsetMem']; init=System.Array[System.Byte]([0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF]); m.RawWriteBytes(0x40, init, 0, 16); t.WriteFaultMode=0; t.MramTornWordMode='erased'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; m.WriteByte(0x43, 0x5A)"
    ${at1_offset}=     Execute Command    python "t=monitor.Machine['sysbus.offsetTracker']; m=monitor.Machine['sysbus.offsetMem']; live=[int(b) for b in m.RawReadBytes(0x40, 16)]; post=[int(b) for b in t.LastFaultPostFaultBytes]; snap=[int(b) for b in t.FaultMemorySnapshot[0x40:0x50]]; print('0x%X|%d|%s|%s|%s' % (int(m.LastCommittedOffset), len(m.LastCommittedBytes), str(live == [0xFF]*16).lower(), str(live == post).lower(), str(live == snap).lower()))"
    ${at1_offset}=     Strip String    ${at1_offset}
    Should Be Equal As Strings    ${at1_offset}    0x40|16|true|true|true
    # AT2 (mode "programmed", 1-byte write of 0x5a at 0x43): outer bytes stay untouched on both slice and offset hooks.
    Execute Command    python "import System; t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; init=System.Array[System.Byte]([0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF]); m.RawWriteBytes(0x40, init, 0, 16); t.WriteFaultMode=0; t.MramTornWordMode='programmed'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; m.WriteByte(0x43, 0x5A)"
    ${at2_slice}=      Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; live=[int(b) for b in m.RawReadBytes(0x40, 16)]; expected=[0x00,0x11,0x22,0x5A,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF]; print('%s|%s' % (str(live == expected).lower(), str(t.LastOperationSubUnitExpanded).lower()))"
    ${at2_slice}=      Strip String    ${at2_slice}
    Should Be Equal As Strings    ${at2_slice}    true|false
    Execute Command    python "import System; t=monitor.Machine['sysbus.offsetTracker']; m=monitor.Machine['sysbus.offsetMem']; init=System.Array[System.Byte]([0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF]); m.RawWriteBytes(0x40, init, 0, 16); t.WriteFaultMode=0; t.MramTornWordMode='programmed'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; m.WriteByte(0x43, 0x5A)"
    ${at2_offset}=     Execute Command    python "t=monitor.Machine['sysbus.offsetTracker']; m=monitor.Machine['sysbus.offsetMem']; live=[int(b) for b in m.RawReadBytes(0x40, 16)]; expected=[0x00,0x11,0x22,0x5A,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF]; print('0x%X|%d|%s|%s' % (int(m.LastCommittedOffset), len(m.LastCommittedBytes), str(live == expected).lower(), str(t.LastOperationSubUnitExpanded).lower()))"
    ${at2_offset}=     Strip String    ${at2_offset}
    Should Be Equal As Strings    ${at2_offset}    0x43|1|true|false
    # AT3 (whole-unit 16-byte write at 0x40 in mode "erased"): unchanged, all 16x 0xFF and no sub-unit expansion.
    Execute Command    python "import System; t=monitor.Machine['sysbus.offsetTracker']; m=monitor.Machine['sysbus.offsetMem']; init=System.Array[System.Byte]([0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF]); intended=System.Array[System.Byte]([0xA5]*16); m.RawWriteBytes(0x40, init, 0, 16); t.WriteFaultMode=0; t.MramTornWordMode='erased'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; m.ProgramBytes(0x40, intended)"
    ${at3_whole}=      Execute Command    python "t=monitor.Machine['sysbus.offsetTracker']; m=monitor.Machine['sysbus.offsetMem']; live=[int(b) for b in m.RawReadBytes(0x40, 16)]; post=[int(b) for b in t.LastFaultPostFaultBytes]; snap=[int(b) for b in t.FaultMemorySnapshot[0x40:0x50]]; print('0x%X|%d|%s|%s|%s|%s' % (int(m.LastCommittedOffset), len(m.LastCommittedBytes), str(live == [0xFF]*16).lower(), str(live == post).lower(), str(live == snap).lower(), str(t.LastOperationSubUnitExpanded).lower()))"
    ${at3_whole}=      Strip String    ${at3_whole}
    Should Be Equal As Strings    ${at3_whole}    0x40|16|true|true|true|false

CustomMemoryFaultTracker Multi Unit Program Snapshot Matches Target Backing
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${FIXTURE_MODEL}"
    Execute Command    include "${OFFSET_FIXTURE}"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m4\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000 { size: 0x2000; eraseFill: 0xFF }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x2000; ProgramUnitSize: 16; EraseFill: 0xFF }; offsetMem: Memory.OffsetSpanCustomMemory @ sysbus 0x10200000 { size: 0x2000; eraseFill: 0xFF }; offsetTracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40010000 { TargetPeripheral: offsetMem; FlashBaseAddress: 0x10200000; FlashSize: 0x2000; ProgramUnitSize: 16; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    # AT1 (unit 0 cut, mode "programmed"): 32-byte write [0x33 x16, 0x44 x16] over [0x11 x16, 0x22 x16].
    # Both live target and FaultMemorySnapshot hold [0x33 x16, 0x22 x16] (trailing unit 1 is NOT 0x44).
    Execute Command    python "import System; t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; pre=System.Array[System.Byte]([0x11]*16 + [0x22]*16); intended=System.Array[System.Byte]([0x33]*16 + [0x44]*16); m.RawWriteBytes(0x80, pre, 0, 32); t.WriteFaultMode=0; t.MramTornWordMode='programmed'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; m.WriteBytes(0x80, intended, 0, 32, m)"
    ${at1_slice}=      Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; live=[int(b) for b in m.RawReadBytes(0x80, 32)]; snap=[int(b) for b in t.FaultMemorySnapshot[0x80:0xA0]]; exp=[0x33]*16 + [0x22]*16; print('%s|%s|%s' % (str(live == exp).lower(), str(snap == exp).lower(), str(live == snap).lower()))"
    ${at1_slice}=      Strip String    ${at1_slice}
    Should Be Equal As Strings    ${at1_slice}    true|true|true
    Execute Command    python "import System; t=monitor.Machine['sysbus.offsetTracker']; m=monitor.Machine['sysbus.offsetMem']; pre=System.Array[System.Byte]([0x11]*16 + [0x22]*16); intended=System.Array[System.Byte]([0x33]*16 + [0x44]*16); m.RawWriteBytes(0x80, pre, 0, 32); t.WriteFaultMode=0; t.MramTornWordMode='programmed'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; m.ProgramBytes(0x80, intended)"
    ${at1_offset}=     Execute Command    python "t=monitor.Machine['sysbus.offsetTracker']; m=monitor.Machine['sysbus.offsetMem']; live=[int(b) for b in m.RawReadBytes(0x80, 32)]; snap=[int(b) for b in t.FaultMemorySnapshot[0x80:0xA0]]; exp=[0x33]*16 + [0x22]*16; print('%s|%s|%s' % (str(live == exp).lower(), str(snap == exp).lower(), str(live == snap).lower()))"
    ${at1_offset}=     Strip String    ${at1_offset}
    Should Be Equal As Strings    ${at1_offset}    true|true|true
    # AT2 (unit 1 cut): unit 0 holds 0x33 in both live target and snapshot; unit 1 holds torn result in both.
    FOR    ${mode}    IN    erased    corrupted
        Execute Command    python "import System; t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; pre=System.Array[System.Byte]([0x11]*16 + [0x22]*16); intended=System.Array[System.Byte]([0x33]*16 + [0x44]*16); m.RawWriteBytes(0x80, pre, 0, 32); t.WriteFaultMode=0; t.MramTornWordMode='${mode}'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=2; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; m.WriteBytes(0x80, intended, 0, 32, m)"
        ${at2_u1}=         Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; live0=[int(b) for b in m.RawReadBytes(0x80, 16)]; live1=[int(b) for b in m.RawReadBytes(0x90, 16)]; snap0=[int(b) for b in t.FaultMemorySnapshot[0x80:0x90]]; snap1=[int(b) for b in t.FaultMemorySnapshot[0x90:0xA0]]; post=[int(b) for b in t.LastFaultPostFaultBytes]; print('%s|%s|%s|%s' % (str(live0 == [0x33]*16).lower(), str(snap0 == [0x33]*16).lower(), str(live1 == post).lower(), str(snap1 == post).lower()))"
        ${at2_u1}=         Strip String    ${at2_u1}
        Should Be Equal As Strings    ${at2_u1}    true|true|true|true
    END
    # AT3 (single-unit 16-byte write): snapshot matches target unchanged.
    Execute Command    python "import System; t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; pre=System.Array[System.Byte]([0x11]*16); intended=System.Array[System.Byte]([0x33]*16); m.RawWriteBytes(0x80, pre, 0, 16); t.WriteFaultMode=0; t.MramTornWordMode='erased'; t.TotalWordWrites=0; t.FaultEverFired=False; t.EraseFaultFired=False; t.FaultAtWordWrite=1; t.FaultAtPageErase=0xFFFFFFFFFFFFFFFF; m.WriteBytes(0x80, intended, 0, 16, m)"
    ${at3_single}=     Execute Command    python "t=monitor.Machine['sysbus.tracker']; m=monitor.Machine['sysbus.customMem']; live=[int(b) for b in m.RawReadBytes(0x80, 16)]; snap=[int(b) for b in t.FaultMemorySnapshot[0x80:0x90]]; post=[int(b) for b in t.LastFaultPostFaultBytes]; print('%s|%s|%s' % (str(live == [0xFF]*16).lower(), str(snap == [0xFF]*16).lower(), str(live == post).lower()))"
    ${at3_single}=     Strip String    ${at3_single}
    Should Be Equal As Strings    ${at3_single}    true|true|true
