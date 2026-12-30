*** Settings ***
Library    String

*** Keywords ***
Create NVM Machine
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/NVMemoryController.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_nvm.repl

Create Flash Machine
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/NVMemoryController.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_nvm_flash.repl

Create OTP Machine
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/NVMemoryController.cs"
    Execute Command    include "${CURDIR}/../peripherals/OTPMemory.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_otp.repl

Create MRAM Machine
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/NVMemoryController.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_mram.repl
    Execute Command    mram ProgramAddressBase 0x10100000

Load Word Reader Program
    # Reset_Handler @ 0x10000040 reads 0x10100004 and stores 1 at 0x20000100;
    # HardFault_Handler @ 0x10000060 stores 0xFA017003 there instead.
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x10000000, 0x20002000); b.WriteDoubleWord(0x10000004, 0x10000041); b.WriteDoubleWord(0x10000008, 0x10000061); b.WriteDoubleWord(0x1000000C, 0x10000061); b.WriteDoubleWord(0x00000000, 0x20002000); b.WriteDoubleWord(0x00000004, 0x10000041); b.WriteDoubleWord(0x00000008, 0x10000061); b.WriteDoubleWord(0x0000000C, 0x10000061)"
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4804),(0x42,0x6801),(0x44,0xF3BF),(0x46,0x8F4F),(0x48,0xF3BF),(0x4A,0x8F6F),(0x4C,0x4A02),(0x4E,0x2301),(0x50,0x6013),(0x52,0xE7FE),(0x54,0x0004),(0x56,0x1010),(0x58,0x0100),(0x5A,0x2000),(0x60,0x4A02),(0x62,0x4B03),(0x64,0x6013),(0x66,0xE7FE),(0x68,0xBF00),(0x6A,0xBF00),(0x6C,0x0100),(0x6E,0x2000),(0x70,0x7003),(0x72,0xFA01)]; [b.WriteWord(0x10000000+o, v) for o,v in code]; [b.WriteWord(o, v) for o,v in code]"

Run Word Reader Program
    Execute Command    sysbus WriteDoubleWord 0x20000100 0
    Execute Command    cpu SP 0x20002000
    Execute Command    cpu PC 0x10000041
    Execute Command    emulation RunFor "0.005"
    ${marker}=         Execute Command    sysbus ReadDoubleWord 0x20000100
    RETURN    ${marker}

Create MRAM Tracker Machine With Triple Store Program
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/MappedMRAMTracker.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_self_update.repl
    Execute Command    mramTracker ProgramAddressBase 0x10100000
    # Reset_Handler @ 0x40 stores 0x55 to 0x10100008 three times, reads it back
    # and stores 1 at 0x20000100; HardFault_Handler @ 0x60 stores 0xFA017003.
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041); b.WriteDoubleWord(0x8, 0x00000061); b.WriteDoubleWord(0xC, 0x00000061)"
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4805),(0x42,0x2155),(0x44,0x6001),(0x46,0x6001),(0x48,0x6001),(0x4A,0x6802),(0x4C,0x4B03),(0x4E,0x2101),(0x50,0x6019),(0x52,0xE7FE),(0x54,0xBF00),(0x56,0xBF00),(0x58,0x0008),(0x5A,0x1010),(0x5C,0x0100),(0x5E,0x2000),(0x60,0x4B02),(0x62,0x4903),(0x64,0x6019),(0x66,0xE7FE),(0x68,0xBF00),(0x6A,0xBF00),(0x6C,0x0100),(0x6E,0x2000),(0x70,0x7003),(0x72,0xFA01)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu SP 0x20002000
    Execute Command    cpu PC 0x00000041

Create MRAM Tracker Warm Read Machine
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/MappedMRAMTracker.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_self_update.repl
    Execute Command    mramTracker ProgramAddressBase 0x10100000
    Execute Command    include @${CURDIR}/fixtures/memory_hook_windows.py

Read Normalized Bool
    [Arguments]    ${command}
    ${raw}=             Execute Command    ${command}
    ${text}=            Convert To String    ${raw}
    ${text}=            Strip String    ${text}
    ${text}=            Convert To Lower Case    ${text}
    RETURN    ${text}

Put A Controller Clock On The Worn MRAM Word
    # One program of the word at offset 0x200, then a separate controller that
    # shares the memory goes into timed write mode, after wear was armed, as a
    # script can put it: from here the controller's clock completes programs.
    Create MRAM Machine
    Load Word Reader Program
    Execute Command    mram WordSize 4
    Execute Command    mram ConfigureWordWear 1 1
    Execute Command    sysbus WriteDoubleWord 0x10100200 0x11111111
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/NRF52NVMC.cs"
    Execute Command    machine LoadPlatformDescriptionFromString "ctl: Miscellaneous.NRF52NVMC @ sysbus 0x4001e000 { Nvm: mram; NvmBaseAddress: 0x10100000 }"
    Execute Command    ctl OperationTiming Typical
    Execute Command    sysbus WriteDoubleWord 0x4001e504 1

Worn MRAM Word After The Controller Clock Ran
    # The stored word, its program count and its mark, after 5 ms of CPU time.
    ${queued}=         Execute Command    sysbus ReadDoubleWord 0x10100200
    Should Be Equal As Numbers    ${queued}    0x11111111
    ${marker}=         Run Word Reader Program
    Should Be Equal As Numbers    ${marker}    1
    ${summary}=        Execute Command    python "m=monitor.Machine['sysbus.mram']; b=monitor.Machine.SystemBus; print('%08X|%d|%s' % (int(b.ReadDoubleWord(0x10100200)), int(m.WordWearCount(0x200)), str(m.IsWordUncorrectable(0x200)).lower()))"
    ${summary}=        Strip String    ${summary}
    RETURN    ${summary}

*** Test Cases ***
NVM Persists Across Reset
    Create NVM Machine
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xAABBCCDD
    Execute Command    nvm Reset
    ${read_back}=      Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Be Equal As Numbers    ${read_back}    0xAABBCCDD

MRAM Tracking Boundary Defers Counting Tracing And Faults
    Create NVM Machine
    Execute Command    nvm TrackingStartAddress 0x10000100
    Execute Command    nvm FaultAtWordWrite 1
    Execute Command    nvm WriteTraceEnabled true
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xAABBCCDD
    Execute Command    nvm MarkWordUncorrectable 0x10
    ${pre_value}=      Execute Command    sysbus ReadDoubleWord 0x10000000
    ${pre_count}=      Execute Command    nvm TotalWordWrites
    ${pre_trace}=      Execute Command    nvm WriteTraceCount
    ${pre_fault}=      Read Normalized Bool    nvm FaultEverFired
    ${waiting}=        Read Normalized Bool    nvm TrackingStarted
    Should Be Equal As Numbers    ${pre_value}    0xAABBCCDD
    Should Be Equal As Numbers    ${pre_count}    0
    Should Be Equal As Numbers    ${pre_trace}    0
    Should Be Equal As Strings    ${pre_fault}    false
    Should Be Equal As Strings    ${waiting}    false
    Execute Command    nvm TrackingStartAddress 0
    ${base_available}=    Read Normalized Bool    nvm TrackingBaseSnapshotAvailable
    ${base_size}=         Execute Command    nvm TrackingBaseSnapshotSize
    ${base_prefix}=       Execute Command    python "m=monitor.Machine['sysbus.nvm']; print(''.join('%02x' % b for b in m.TrackingBaseSnapshot[:4]))"
    ${base_prefix}=       Strip String    ${base_prefix}
    ${base_marks}=        Execute Command    nvm TrackingBaseUncorrectableWordsToString
    Execute Command    sysbus WriteDoubleWord 0x10000008 0x55667788
    ${active}=         Read Normalized Bool    nvm TrackingStarted
    ${count}=          Execute Command    nvm TotalWordWrites
    ${trace}=          Execute Command    nvm WriteTraceCount
    ${fault}=          Read Normalized Bool    nvm FaultEverFired
    Should Be Equal As Strings    ${active}    true
    Should Be Equal As Strings    ${base_available}    true
    Should Be Equal As Numbers    ${base_size}    0x80000
    Should Be Equal As Strings    ${base_prefix}    ddccbbaa
    Should Contain    ${base_marks}    16:
    Should Be Equal As Numbers    ${count}    1
    Should Be Equal As Numbers    ${trace}    1
    Should Be Equal As Strings    ${fault}    true

MRAM Sixteen Byte Power Cut Stops At Selected Program
    Create NVM Machine
    Execute Command    nvm WordSize 16
    Execute Command    nvm ProgramAddressBase 0x10000000
    Execute Command    nvm FaultAtWordWrite 2
    Execute Command    python "from System import Array,Byte; n=monitor.Machine['sysbus.nvm']; d=Array[Byte](([0x11]*16)+([0x22]*16)+([0x33]*16)); n.WriteBytes(0,d,0,len(d))"
    ${first}=          Execute Command    sysbus ReadQuadWord 0x10000000
    ${fault_first}=    Execute Command    sysbus ReadQuadWord 0x10000010
    ${fault_second}=   Execute Command    sysbus ReadQuadWord 0x10000018
    ${later}=          Execute Command    sysbus ReadQuadWord 0x10000020
    ${count}=          Execute Command    nvm TotalWordWrites
    ${fault_index}=    Execute Command    nvm LastFaultWriteIndex
    ${fault_address}=  Execute Command    nvm LastFaultProgramAddress
    ${fault_offset}=   Execute Command    nvm LastFaultOffset
    ${fault_width}=    Execute Command    nvm LastFaultProgramWidth
    ${exact}=          Read Normalized Bool    nvm FaultEvidenceExact
    ${program_trace}=  Execute Command    nvm ProgramTraceToString
    Should Be Equal As Numbers    ${first}    0x1111111111111111
    Should Be Equal As Numbers    ${fault_first}    0x2222222222222222
    Should Be Equal As Numbers    ${fault_second}    0
    Should Be Equal As Numbers    ${later}    0
    Should Be Equal As Numbers    ${count}    2
    Should Be Equal As Numbers    ${fault_index}    2
    Should Be Equal As Numbers    ${fault_address}    0x10000010
    Should Be Equal As Numbers    ${fault_offset}    16
    Should Be Equal As Numbers    ${fault_width}    16
    Should Be Equal As Strings    ${exact}    true
    Should Contain    ${program_trace}    2:16:16:22222222222222222222222222222222:00000000000000000000000000000000:22222222222222220000000000000000:1

MRAM First Program Retains Exact Immediate Evidence
    Create NVM Machine
    Execute Command    nvm WordSize 16
    Execute Command    nvm ProgramAddressBase 0x10000000
    Execute Command    nvm FaultAtWordWrite 1
    Execute Command    python "from System import Array,Byte; n=monitor.Machine['sysbus.nvm']; d=Array[Byte]([0x5A]*32); n.WriteBytes(0,d,0,len(d))"
    ${count}=          Execute Command    nvm TotalWordWrites
    ${trace_count}=    Execute Command    nvm ProgramTraceCount
    ${fault_index}=    Execute Command    nvm LastFaultWriteIndex
    ${snapshot}=       Execute Command    nvm FaultMemorySnapshotSize
    ${exact}=          Read Normalized Bool    nvm FaultEvidenceExact
    Should Be Equal As Numbers    ${count}    1
    Should Be Equal As Numbers    ${trace_count}    1
    Should Be Equal As Numbers    ${fault_index}    1
    Should Be Equal As Numbers    ${snapshot}    0x80000
    Should Be Equal As Strings    ${exact}    true

MRAM Final Torn Program Retains Erased Upper Bytes
    Create NVM Machine
    Execute Command    nvm WordSize 16
    Execute Command    nvm EraseFill 0xFF
    Execute Command    nvm ProgramAddressBase 0x10000000
    Execute Command    nvm FaultAtWordWrite 3
    Execute Command    python "from System import Array,Byte; n=monitor.Machine['sysbus.nvm']; d=Array[Byte](([0x11]*16)+([0x22]*16)+([0x33]*16)); n.WriteBytes(0,d,0,len(d))"
    ${final_first}=    Execute Command    sysbus ReadQuadWord 0x10000020
    ${final_second}=   Execute Command    sysbus ReadQuadWord 0x10000028
    ${trace_count}=    Execute Command    nvm ProgramTraceCount
    ${program_trace}=  Execute Command    nvm ProgramTraceToString
    ${exact}=          Read Normalized Bool    nvm FaultEvidenceExact
    Should Be Equal As Numbers    ${final_first}    0x3333333333333333
    Should Be Equal As Numbers    ${final_second}    0xFFFFFFFFFFFFFFFF
    Should Be Equal As Numbers    ${trace_count}    3
    Should Be Equal As Strings    ${exact}    true
    Should Contain    ${program_trace}    3:32:16:33333333333333333333333333333333:ffffffffffffffffffffffffffffffff:3333333333333333ffffffffffffffff:1

MRAM Reset Preserves Storage And Restores Waiting Boundary
    Create NVM Machine
    Execute Command    nvm TrackingStartAddress 0x10000100
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xAABBCCDD
    Execute Command    nvm TrackingStartAddress 0
    Execute Command    sysbus WriteDoubleWord 0x10000008 0x11223344
    Execute Command    nvm Reset
    ${first}=          Execute Command    sysbus ReadDoubleWord 0x10000000
    ${second}=         Execute Command    sysbus ReadDoubleWord 0x10000008
    ${address}=        Execute Command    nvm TrackingStartAddress
    ${started}=        Read Normalized Bool    nvm TrackingStarted
    ${count}=          Execute Command    nvm TotalWordWrites
    Should Be Equal As Numbers    ${first}    0xAABBCCDD
    Should Be Equal As Numbers    ${second}    0x11223344
    Should Be Equal As Numbers    ${address}    0x10000100
    Should Be Equal As Strings    ${started}    false
    Should Be Equal As Numbers    ${count}    0
    Execute Command    sysbus WriteDoubleWord 0x10000010 0xCAFEBABE
    ${third}=          Execute Command    sysbus ReadDoubleWord 0x10000010
    ${still_zero}=     Execute Command    nvm TotalWordWrites
    Should Be Equal As Numbers    ${third}    0xCAFEBABE
    Should Be Equal As Numbers    ${still_zero}    0

NVM Write Requires Erase First
    Create NVM Machine
    Execute Command    sysbus WriteQuadWord 0x10000000 0xFFEEDDCCBBAA9988
    Execute Command    sysbus WriteDoubleWord 0x10000004 0x11223344
    ${word}=           Execute Command    sysbus ReadQuadWord 0x10000000
    Should Be Equal As Numbers    ${word}    0x11223344BBAA9988

NVM Partial Write Leaves Corruption
    Create NVM Machine
    Execute Command    sysbus WriteQuadWord 0x10000000 0xA1A2A3A4A5A6A7A8
    Execute Command    nvm_ctrl InjectPartialWrite 0x10000000
    ${word}=           Execute Command    sysbus ReadQuadWord 0x10000000
    Should Not Be Equal As Numbers    ${word}    0xA1A2A3A4A5A6A7A8

Power Loss Does Not Persist Later Words
    Create Flash Machine
    Execute Command    nvm EnforceWordWriteSemantics false
    Execute Command    nvm FaultAtWordWrite 1
    Execute Command    sysbus WriteQuadWord 0x10000000 0x1122334455667788
    ${first}=          Execute Command    sysbus ReadDoubleWord 0x10000000
    ${later}=          Execute Command    sysbus ReadDoubleWord 0x10000004
    # The targeted word is partially committed; the later word was never reached.
    Should Be Equal As Numbers    ${first}    0xFFFF7788
    Should Be Equal As Numbers    ${later}    0xFFFFFFFF

NV Read Port Returns Same Data
    Create NVM Machine
    Execute Command    sysbus WriteDoubleWord 0x10000020 0xDEADBEEF
    ${alias}=          Execute Command    sysbus ReadDoubleWord 0x10080020
    Should Be Equal As Numbers    ${alias}    0xDEADBEEF

NV Read Alias Drops Writes
    Create NVM Machine
    Execute Command    sysbus WriteDoubleWord 0x10000040 0x12345678
    Execute Command    sysbus WriteDoubleWord 0x10080040 0xFFFFFFFF
    ${original}=       Execute Command    sysbus ReadDoubleWord 0x10000040
    Should Be Equal As Numbers    ${original}    0x12345678
    ${alias}=          Execute Command    sysbus ReadDoubleWord 0x10080040
    Should Be Equal As Numbers    ${alias}    0x12345678

Flash Sector Erase
    Create Flash Machine
    # Write known data across the first sector (0x1000 bytes)
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xDEADBEEF
    Execute Command    sysbus WriteDoubleWord 0x10000100 0xCAFEBABE
    Execute Command    sysbus WriteDoubleWord 0x10000FFC 0x12345678
    # Erase the sector via controller
    Execute Command    nvm_ctrl EraseSector 0x10000000
    # Entire sector should read as 0xFF (flash erase fill)
    ${word0}=          Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Be Equal As Numbers    ${word0}    0xFFFFFFFF
    ${word1}=          Execute Command    sysbus ReadDoubleWord 0x10000100
    Should Be Equal As Numbers    ${word1}    0xFFFFFFFF
    ${word2}=          Execute Command    sysbus ReadDoubleWord 0x10000FFC
    Should Be Equal As Numbers    ${word2}    0xFFFFFFFF

Flash Partial Erase
    Create Flash Machine
    # Fill first sector with known pattern
    Execute Command    sysbus WriteDoubleWord 0x10000000 0x11111111
    Execute Command    sysbus WriteDoubleWord 0x10000800 0x22222222
    Execute Command    sysbus WriteDoubleWord 0x10000FFC 0x33333333
    # Inject partial erase — first half erased, second half retained
    Execute Command    nvm_ctrl InjectPartialErase 0x10000000
    # First half of sector (offset 0x000) should be 0xFF
    ${first_half}=     Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Be Equal As Numbers    ${first_half}    0xFFFFFFFF
    # Second half of sector (offset 0x800) should retain original data
    ${second_half}=    Execute Command    sysbus ReadDoubleWord 0x10000800
    Should Be Equal As Numbers    ${second_half}    0x22222222
    # Last word of sector should also retain original data
    ${last_word}=      Execute Command    sysbus ReadDoubleWord 0x10000FFC
    Should Be Equal As Numbers    ${last_word}    0x33333333

Flash Erase Fill
    Create Flash Machine
    # Fresh flash memory should read as 0xFF without any writes
    ${fresh}=          Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Be Equal As Numbers    ${fresh}    0xFFFFFFFF
    ${fresh2}=         Execute Command    sysbus ReadDoubleWord 0x10001000
    Should Be Equal As Numbers    ${fresh2}    0xFFFFFFFF

Flash Partial Write Uses EraseFill
    Create Flash Machine
    # Write known data (4-byte word on flash)
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xAABBCCDD
    # Inject partial write — second half of the 4-byte word should become 0xFF
    Execute Command    nvm_ctrl InjectPartialWrite 0x10000000
    ${word}=           Execute Command    sysbus ReadDoubleWord 0x10000000
    # First 2 bytes preserved (0xCCDD), last 2 bytes erased to 0xFFFF
    Should Be Equal As Numbers    ${word}    0xFFFFCCDD

Flash OOB Read Returns Erased Bytes
    Create Flash Machine
    ${word}=           Execute Command    nvm ReadDoubleWord 0x80000
    Should Be Equal As Numbers    ${word}    0xFFFFFFFF

Flash OOB Write Is Dropped
    Create Flash Machine
    Execute Command    nvm WriteDoubleWord 0x80000 0x12345678
    ${word}=           Execute Command    nvm ReadDoubleWord 0x80000
    Should Be Equal As Numbers    ${word}    0xFFFFFFFF

Read Fault Corrupts First Read
    Create NVM Machine
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xAABBCCDD
    # Arm read fault at NVM offset 0, seed 3 => flip bit 0 => 0xAABBCCDC
    Execute Command    nvm ReadFaultAddress 0
    Execute Command    nvm ReadFaultSeed 3
    Execute Command    nvm ReadFaultEnabled true
    ${corrupted}=      Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Be Equal As Numbers    ${corrupted}    0xAABBCCDC

Read Fault Is One Shot
    Create NVM Machine
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xAABBCCDD
    Execute Command    nvm ReadFaultAddress 0
    Execute Command    nvm ReadFaultSeed 3
    Execute Command    nvm ReadFaultEnabled true
    # First read fires the fault
    Execute Command    sysbus ReadDoubleWord 0x10000000
    ${fired}=          Read Normalized Bool    nvm ReadFaultFired
    Should Be Equal As Strings    ${fired}    true
    # Second read returns correct data
    ${clean}=          Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Be Equal As Numbers    ${clean}    0xAABBCCDD

Read Fault Does Not Modify Storage
    Create NVM Machine
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xDEADBEEF
    Execute Command    nvm ReadFaultAddress 0
    Execute Command    nvm ReadFaultSeed 3
    Execute Command    nvm ReadFaultEnabled true
    # Trigger the fault via read
    ${corrupted}=      Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Not Be Equal As Numbers    ${corrupted}    0xDEADBEEF
    # Re-arm by clearing the fired flag — but read the ALIAS port which
    # delegates to the same NVM without going through ApplyReadFault on the
    # alias (alias ReadDoubleWord delegates to target which WILL apply fault).
    # Instead, just verify: after fault fired, storage is correct on next read.
    ${clean}=          Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Be Equal As Numbers    ${clean}    0xDEADBEEF

Read Fault Disabled By Default
    Create NVM Machine
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xAABBCCDD
    # Set address and seed but do NOT enable
    Execute Command    nvm ReadFaultAddress 0
    Execute Command    nvm ReadFaultSeed 3
    ${clean}=          Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Be Equal As Numbers    ${clean}    0xAABBCCDD
    # Confirm fault did not fire
    ${fired}=          Read Normalized Bool    nvm ReadFaultFired
    Should Be Equal As Strings    ${fired}    false

Read Fault Only At Armed Address
    Create NVM Machine
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xAABBCCDD
    Execute Command    sysbus WriteDoubleWord 0x10000100 0x11223344
    # Arm at offset 0x100 (sysbus 0x10000100)
    Execute Command    nvm ReadFaultAddress 0x100
    Execute Command    nvm ReadFaultSeed 3
    Execute Command    nvm ReadFaultEnabled true
    # Read at offset 0 — should be clean (not armed)
    ${clean}=          Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Be Equal As Numbers    ${clean}    0xAABBCCDD
    # Fault should not have fired yet
    ${fired}=          Read Normalized Bool    nvm ReadFaultFired
    Should Be Equal As Strings    ${fired}    false
    # Read at armed offset 0x100 — should be corrupted
    ${corrupted}=      Execute Command    sysbus ReadDoubleWord 0x10000100
    Should Not Be Equal As Numbers    ${corrupted}    0x11223344

Read Fault Skip Count
    Create NVM Machine
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xAABBCCDD
    Execute Command    nvm ReadFaultAddress 0
    Execute Command    nvm ReadFaultSeed 3
    Execute Command    nvm ReadFaultSkipCount 2
    Execute Command    nvm ReadFaultEnabled true
    # First two reads of armed address are clean (skip count = 2)
    ${r1}=             Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Be Equal As Numbers    ${r1}    0xAABBCCDD
    ${r2}=             Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Be Equal As Numbers    ${r2}    0xAABBCCDD
    # Third read fires the fault
    ${r3}=             Execute Command    sysbus ReadDoubleWord 0x10000000
    Should Be Equal As Numbers    ${r3}    0xAABBCCDC

Read Fault Total Reads Counter
    Create NVM Machine
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xAABBCCDD
    Execute Command    nvm ReadFaultAddress 0
    Execute Command    nvm ReadFaultSeed 3
    Execute Command    nvm ReadFaultSkipCount 100
    Execute Command    nvm ReadFaultEnabled true
    # Read the armed address 3 times (none will fire due to high skip count)
    Execute Command    sysbus ReadDoubleWord 0x10000000
    Execute Command    sysbus ReadDoubleWord 0x10000000
    Execute Command    sysbus ReadDoubleWord 0x10000000
    ${total}=          Execute Command    nvm ReadFaultTotalReads
    Should Be Equal As Numbers    ${total}    3

OTP OOB Read Returns Erased Bytes
    Create OTP Machine
    ${word}=           Execute Command    otp ReadDoubleWord 0x100
    Should Be Equal As Numbers    ${word}    0xFFFFFFFF

OTP OOB Write Is Dropped
    Create OTP Machine
    Execute Command    otp WriteDoubleWord 0x100 0x12345678
    ${word}=           Execute Command    otp ReadDoubleWord 0x100
    Should Be Equal As Numbers    ${word}    0xFFFFFFFF

NVMemory First Persistent Read Observer Ignores Tooling And Captures CPU Read
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/NVMemoryController.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_mram.repl
    Execute Command    mram ProgramAddressBase 0x10100000
    Execute Command    sysbus WriteDoubleWord 0x10100004 0xCAFEBABE
    # Begin observation while CPU is still in boot ROM (0x10000040), outside MRAM (0x10100000).
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x10000000, 0x20002000); b.WriteDoubleWord(0x10000004, 0x10000041); b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x10000041)"
    # ROM program: countdown loop in r2 (movs r2,#255; lsls r2,r2,#9 -> 130560 iters; subs r2,#1; bne -4), then ldr r0,[pc,#4] (0x10100004), ldr r1,[r0], b .
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x22FF),(0x42,0x0252),(0x44,0x3A01),(0x46,0xD1FD),(0x48,0x4801),(0x4A,0x6801),(0x4C,0xE7FE),(0x4E,0xBF00),(0x50,0x0004),(0x52,0x1010)]; [b.WriteWord(0x10000000+o, v) for o,v in code]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu SP 0x20002000
    Execute Command    cpu PC 0x10000041
    Execute Command    python "m=monitor.Machine['sysbus.mram']; c=monitor.Machine['sysbus.cpu']; m.BeginFirstReadObservation(c)"
    # Tooling/monitor read must NOT trigger first CPU read.
    ${tool_val}=       Execute Command    sysbus ReadDoubleWord 0x10100004
    Should Be Equal As Numbers    ${tool_val}    0xCAFEBABE
    ${obs_before}=     Execute Command    python "print(str(monitor.Machine['sysbus.mram'].ReadObserver.Observed).lower())"
    ${obs_before}=     Strip String    ${obs_before}
    Should Be Equal As Strings    ${obs_before}    false
    # Run CPU inside EnterRunFor/ExitRunFor window.
    Execute Command    python "monitor.Machine['sysbus.mram'].ReadObserver.EnterRunFor()"
    Execute Command    emulation RunFor "0.05"
    Execute Command    python "monitor.Machine['sysbus.mram'].ReadObserver.ExitRunFor()"
    ${summary}=        Execute Command    python "o=monitor.Machine['sysbus.mram'].ReadObserver; print('%s,%x,%d,%d,%s,%d,%.1f,%.1f' % (str(o.Observed).lower(), int(o.Address), int(o.Offset), int(o.Width), str(o.Operation), int(o.Instructions), float(o.WallMicroseconds), float(o.VirtualMicroseconds)))"
    ${summary}=        Strip String    ${summary}
    Should Start With    ${summary}    true,10100004,4,4,read,
    ${insns}=          Execute Command    python "print(int(monitor.Machine['sysbus.mram'].ReadObserver.Instructions))"
    ${insns}=          Strip String    ${insns}
    Should Be True     int(${insns}) > 100000
    ${virt_us}=        Execute Command    python "print(float(monitor.Machine['sysbus.mram'].ReadObserver.VirtualMicroseconds))"
    ${virt_us}=        Strip String    ${virt_us}
    Should Be True     float(${virt_us}) > 0.0
    ${wall_us}=        Execute Command    python "print(float(monitor.Machine['sysbus.mram'].ReadObserver.WallMicroseconds))"
    ${wall_us}=        Strip String    ${wall_us}
    Should Be True     float(${wall_us}) > 0.0
    Execute Command    python "monitor.Machine['sysbus.mram'].StopFirstReadObservation()"

MappedMRAMTracker First Persistent Read Observer Captures Read And Detaches Hook
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/MappedMRAMTracker.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_self_update.repl
    Execute Command    mramTracker ProgramAddressBase 0x10100000
    Execute Command    mramTracker TrackingStartAddress 0x10009999
    Execute Command    sysbus WriteDoubleWord 0x10100008 0x12345678
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041)"
    # ROM program at 0x40: countdown loop (movs r2,#24; subs r2,#1; bne -4), then ldr r0,[pc,#4] (0x10100008), ldr r1,[r0], b .
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x2218),(0x42,0x3A01),(0x44,0xD1FD),(0x46,0x4801),(0x48,0x6801),(0x4A,0xE7FE),(0x4C,0x0008),(0x4E,0x1010)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu SP 0x20002000
    Execute Command    cpu PC 0x00000041
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.BeginFirstReadObservation(c)"
    ${hook_armed}=     Read Normalized Bool    mramTracker MemoryAccessHookInstalled
    Should Be Equal As Strings    ${hook_armed}    true
    Execute Command    python "monitor.Machine['sysbus.mramTracker'].ReadObserver.EnterRunFor()"
    Execute Command    emulation RunFor "0.005"
    Execute Command    python "monitor.Machine['sysbus.mramTracker'].ReadObserver.ExitRunFor()"
    ${summary}=        Execute Command    python "o=monitor.Machine['sysbus.mramTracker'].ReadObserver; print('%s,%x,%d,%d,%s' % (str(o.Observed).lower(), int(o.Address), int(o.Offset), int(o.Width), str(o.Operation)))"
    ${summary}=        Strip String    ${summary}
    Should Be Equal As Strings    ${summary}    true,10100008,8,4,read
    # Since write tracking is still deferred and no uncorrectable words exist, hook detaches automatically after first read.
    ${hook_after}=     Read Normalized Bool    mramTracker MemoryAccessHookInstalled
    Should Be Equal As Strings    ${hook_after}    false
    Execute Command    python "monitor.Machine['sysbus.mramTracker'].StopFirstReadObservation()"

NVMemory Read Set Tracker Captures Exact Spans And Ignores Tooling
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/NVMemoryController.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_mram.repl
    Execute Command    mram ProgramAddressBase 0x10100000
    Execute Command    sysbus WriteDoubleWord 0x10100004 0x11111111
    Execute Command    sysbus WriteDoubleWord 0x10100020 0x22222222
    Execute Command    sysbus WriteDoubleWord 0x10100100 0x33333333
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x10000000, 0x20002000); b.WriteDoubleWord(0x10000004, 0x10000041); b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x10000041)"
    # ROM program at 0x40:
    #   ldr r0, [pc, #16] -> 0x10100004; ldr r1, [r0]
    #   ldr r0, [pc, #16] -> 0x10100020; ldr r2, [r0]
    #   ldr r0, [pc, #16] -> 0x10100040; str r1, [r0]; str r2, [r0, #4]
    #   b .
    # Offsets: 0x40:4804(pc+20=0x58), 0x42:6801, 0x44:4804(pc+20=0x5C), 0x46:6802,
    #          0x48:4804(pc+20=0x60), 0x4A:6001, 0x4C:6042, 0x4E:E7FE
    # Wait: 0x40: aligned pc=0x44, +0x14=0x58 (imm8=5 -> 0x4805); 0x44: aligned pc=0x48, +0x14=0x5C (0x4805); 0x48: aligned pc=0x4C, +0x14=0x60 (0x4805).
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4805),(0x42,0x6801),(0x44,0x4805),(0x46,0x6802),(0x48,0x4805),(0x4A,0x6001),(0x4C,0x6042),(0x4E,0xE7FE),(0x58,0x0004),(0x5A,0x1010),(0x5C,0x0020),(0x5E,0x1010),(0x60,0x0040),(0x62,0x1010)]; [b.WriteWord(0x10000000+o, v) for o,v in code]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu SP 0x20002000
    Execute Command    cpu PC 0x10000041
    Execute Command    python "m=monitor.Machine['sysbus.mram']; c=monitor.Machine['sysbus.cpu']; m.BeginReadSetTracking(c)"
    # Tooling read at 0x10100100 must NOT be recorded in read set.
    Execute Command    sysbus ReadDoubleWord 0x10100100
    Execute Command    emulation RunFor "0.005"
    Execute Command    python "m=monitor.Machine['sysbus.mram']; c=monitor.Machine['sysbus.cpu']; m.StopReadSetTracking(c)"
    ${complete}=       Execute Command    python "print(str(monitor.Machine['sysbus.mram'].ReadSetTracker.Complete).lower())"
    ${complete}=       Strip String    ${complete}
    Should Be Equal As Strings    ${complete}    true
    ${read_spans}=     Execute Command    python "print('|'.join(monitor.Machine['sysbus.mram'].ReadSetTracker.ReadSpansToString().strip().splitlines()))"
    ${read_spans}=     Strip String    ${read_spans}
    # Default TrackPartialUnitSiblingReads=true marks unwritten sibling bytes of the 8-byte word as read:
    # first 4B write (64..67) blinds 64..67 and marks unread sibling 68..71 as read;
    # second 4B write (68..71) finds sibling 64..67 already in blindWriteMask, so 64..67 is not added to read_spans.
    Should Be Equal As Strings    ${read_spans}    4:4|32:4|68:4
    ${write_spans}=    Execute Command    python "print('|'.join(monitor.Machine['sysbus.mram'].ReadSetTracker.WriteSpansToString().strip().splitlines()))"
    ${write_spans}=    Strip String    ${write_spans}
    Should Be Equal As Strings    ${write_spans}    64:8
    # With TrackPartialUnitSiblingReads=false (terminal generation), overwritten words are not added to read spans at all.
    Execute Command    cpu Reset
    Execute Command    cpu SP 0x20002000
    Execute Command    cpu PC 0x10000041
    Execute Command    python "m=monitor.Machine['sysbus.mram']; c=monitor.Machine['sysbus.cpu']; m.BeginReadSetTracking(c); m.ReadSetTracker.TrackPartialUnitSiblingReads = False"
    Execute Command    emulation RunFor "0.005"
    Execute Command    python "m=monitor.Machine['sysbus.mram']; c=monitor.Machine['sysbus.cpu']; m.StopReadSetTracking(c)"
    ${term_reads}=     Execute Command    python "print('|'.join(monitor.Machine['sysbus.mram'].ReadSetTracker.ReadSpansToString().strip().splitlines()))"
    ${term_reads}=     Strip String    ${term_reads}
    Should Be Equal As Strings    ${term_reads}    4:4|32:4
    ${term_writes}=    Execute Command    python "print('|'.join(monitor.Machine['sysbus.mram'].ReadSetTracker.WriteSpansToString().strip().splitlines()))"
    ${term_writes}=    Strip String    ${term_writes}
    Should Be Equal As Strings    ${term_writes}    64:8

MappedMRAMTracker Captures A Warm Read Set On Its Code Page
    Create MRAM Tracker Warm Read Machine
    Execute Command    python "mram_warm_read_from_code_page('read_set')"

MappedMRAMTracker Captures A Warm First Read On Its Code Page
    Create MRAM Tracker Warm Read Machine
    Execute Command    python "mram_warm_read_from_code_page('first_read')"

MappedMRAMTracker Counts A Warm Corrected Read On Its Code Page
    Create MRAM Tracker Warm Read Machine
    Execute Command    python "mram_warm_read_from_code_page('corrected_read')"

MappedMRAMTracker Faults A Warm Uncorrectable Read On Its Code Page
    Create MRAM Tracker Warm Read Machine
    Execute Command    python "mram_warm_read_from_code_page('uncorrectable_read')"

MappedMRAMTracker Read Set Tracker Captures Data Reads And Refuses XIP
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/MappedMRAMTracker.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_self_update.repl
    Execute Command    mramTracker ProgramAddressBase 0x10100000
    Execute Command    mramTracker TrackingStartAddress 0x10009999
    Execute Command    sysbus WriteDoubleWord 0x10100008 0x12345678
    Execute Command    sysbus WriteDoubleWord 0x10100010 0x87654321
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041)"
    # ROM program at 0x40: read 0x10100008 and 0x10100010, then spin.
    # 0x40: aligned=0x44, +0x0C=0x50 (4803); 0x44: aligned=0x48, +0x0C=0x54 (4803)
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4803),(0x42,0x6801),(0x44,0x4803),(0x46,0x6802),(0x48,0xE7FE),(0x50,0x0008),(0x52,0x1010),(0x54,0x0010),(0x56,0x1010)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu SP 0x20002000
    Execute Command    cpu PC 0x00000041
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.BeginReadSetTracking(c)"
    Execute Command    emulation RunFor "0.005"
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.StopReadSetTracking(c)"
    ${complete}=       Execute Command    python "print(str(monitor.Machine['sysbus.mramTracker'].ReadSetTracker.Complete).lower())"
    ${complete}=       Strip String    ${complete}
    Should Be Equal As Strings    ${complete}    true
    ${read_spans}=     Execute Command    python "print('|'.join(monitor.Machine['sysbus.mramTracker'].ReadSetTracker.ReadSpansToString().strip().splitlines()))"
    ${read_spans}=     Strip String    ${read_spans}
    Should Be Equal As Strings    ${read_spans}    8:4|16:4
    # Now place PC inside BackingMemory (XIP): tracker must mark incomplete with mapped_memory_xip_unobserved.
    Execute Command    python "monitor.Machine.SystemBus.WriteWord(0x10100040, 0xE7FE)"
    Execute Command    cpu PC 0x10100041
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.BeginReadSetTracking(c)"
    Execute Command    emulation RunFor "0.002"
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.StopReadSetTracking(c)"
    ${xip_complete}=   Execute Command    python "print(str(monitor.Machine['sysbus.mramTracker'].ReadSetTracker.Complete).lower())"
    ${xip_complete}=   Strip String    ${xip_complete}
    Should Be Equal As Strings    ${xip_complete}    false
    ${xip_reason}=     Execute Command    python "print(monitor.Machine['sysbus.mramTracker'].ReadSetTracker.IncompleteReason)"
    ${xip_reason}=     Strip String    ${xip_reason}
    Should Be Equal As Strings    ${xip_reason}    mapped_memory_xip_unobserved

Snapshot Before First Read Restores Cleanly And Offsets RecoveryTraceTimes
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/MappedMRAMTracker.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_self_update.repl
    Execute Command    mramTracker ProgramAddressBase 0x10100000
    Execute Command    sysbus WriteDoubleWord 0x10100008 0x11111111
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041)"
    # ROM init countdown (64 iters), then load 0x10100008 at PC=0x48, store value to SRAM 0x20000100, then spin.
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x2240),(0x42,0x3A01),(0x44,0xD1FD),(0x46,0x4803),(0x48,0x6801),(0x4A,0x4B03),(0x4C,0x6019),(0x4E,0xE7FE),(0x54,0x0008),(0x56,0x1010),(0x58,0x0100),(0x5A,0x2000)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu SP 0x20002000
    Execute Command    cpu PC 0x00000041
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.BeginFirstReadObservation(c)"
    Execute Command    python "hit=[False]; c=monitor.Machine['sysbus.cpu']; h=lambda cpu, addr: (hit.__setitem__(0, True), setattr(cpu, 'IsHalted', True)); c.AddHook(0x48, h); globals()['_snap_hit']=hit"
    Execute Command    emulation RunFor "0.01"
    ${snap_state}=     Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; print('%s,%x,%s' % (str(_snap_hit[0]).lower(), int(c.PC.RawValue), str(t.ReadObserver.Observed).lower()))"
    ${snap_state}=     Strip String    ${snap_state}
    Should Be Equal As Strings    ${snap_state}    true,48,false
    Execute Command    python "c=monitor.Machine['sysbus.cpu']; c.RemoveAllHooks(); monitor.Machine['sysbus.mramTracker'].StopFirstReadObservation()"
    Execute Command    Save @/tmp/tardigrade_robot_pre_read.save
    Execute Command    Load @/tmp/tardigrade_robot_pre_read.save
    Execute Command    mach set 0
    Execute Command    sysbus WriteDoubleWord 0x10100008 0xCAFEBABE
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; t.TraceTimes.Begin(monitor.Machine, 250.0); t.TraceTimes.Record(False, 1); print('%.1f' % float(t.TraceTimes.Microseconds(False, 1)))"
    ${trace_us}=       Execute Command    python "print('%.1f' % float(monitor.Machine['sysbus.mramTracker'].TraceTimes.Microseconds(False, 1)))"
    ${trace_us}=       Strip String    ${trace_us}
    Should Be True     float(${trace_us}) >= 250.0
    Execute Command    python "c=monitor.Machine['sysbus.cpu']; c.IsHalted=False; c.TimeHandle.Enabled=True"
    Execute Command    emulation RunFor "0.01"
    ${out_val1}=       Execute Command    sysbus ReadDoubleWord 0x20000100
    Should Be Equal As Numbers    ${out_val1}    0xCAFEBABE
    Execute Command    Load @/tmp/tardigrade_robot_pre_read.save
    Execute Command    mach set 0
    Execute Command    sysbus WriteDoubleWord 0x10100008 0xDEADBEEF
    Execute Command    python "c=monitor.Machine['sysbus.cpu']; c.IsHalted=False; c.TimeHandle.Enabled=True"
    Execute Command    emulation RunFor "0.01"
    ${out_val2}=       Execute Command    sysbus ReadDoubleWord 0x20000100
    Should Be Equal As Numbers    ${out_val2}    0xDEADBEEF

MappedMRAMTracker XIP Code With Observed Persistent Ranges Tracks Record Reads And Allows Snapshot Start
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/MappedMRAMTracker.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_self_update.repl
    Execute Command    mramTracker ProgramAddressBase 0x10100000
    Execute Command    mramTracker TrackingStartAddress 0x10009999
    # Layout inside BackingMemory (0x10100000..0x10102FFF, 12 KiB):
    #   code range (immutable XIP):   offset 0x0000..0x1FFF (0x10100000..0x10101FFF)
    #   records range (persistent):   offset 0x2000..0x2FFF (0x10102000..0x10102FFF)
    Execute Command    sysbus WriteDoubleWord 0x10102008 0x11223344
    Execute Command    sysbus WriteDoubleWord 0x10102010 0x55667788
    # Place XIP Thumb program directly in BackingMemory at 0x10100040:
    #   0x40: movs r2, #32  (0x2220)
    #   0x42: subs r2, #1   (0x3A01)
    #   0x44: bne -2        (0xD1FD)
    #   0x46: ldr r0, [pc, #12] -> 0x54 (0x4803)  [reads literal pool in code range!]
    #   0x48: ldr r1, [r0]      (0x6801)          [FIRST persistent record read @ 0x10102008!]
    #   0x4A: ldr r3, [pc, #12] -> 0x58 (0x4B03)  [reads literal pool in code range!]
    #   0x4C: str r1, [r3]      (0x6019)          [stores record value to SRAM 0x20000100]
    #   0x4E: b .               (0xE7FE)
    #   0x54: 0x10102008
    #   0x58: 0x20000100
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x10100041); code=[(0x10100040,0x2220),(0x10100042,0x3A01),(0x10100044,0xD1FD),(0x10100046,0x4803),(0x10100048,0x6801),(0x1010004A,0x4B03),(0x1010004C,0x6019),(0x1010004E,0xE7FE),(0x10100054,0x2008),(0x10100056,0x1010),(0x10100058,0x0100),(0x1010005A,0x2000)]; [b.WriteWord(o, v) for o,v in code]"
    # Scope both ReadObserver and ReadSetTracker to records range [0x2000, +0x1000).
    Execute Command    python "monitor.Machine['sysbus.mramTracker'].SetObservedPersistentRanges('0x2000:0x1000')"
    Execute Command    cpu SP 0x20002000
    Execute Command    cpu PC 0x10100041
    # 1. ReadSetTracker succeeds under XIP from code range, ignoring code fetches and literal-pool reads!
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.BeginReadSetTracking(c)"
    Execute Command    emulation RunFor "0.005"
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.StopReadSetTracking(c)"
    ${rs_ok}=          Execute Command    python "t=monitor.Machine['sysbus.mramTracker'].ReadSetTracker; print('%s|%s' % (str(t.Complete).lower(), '|'.join(t.ReadSpansToString().strip().splitlines())))"
    ${rs_ok}=          Strip String    ${rs_ok}
    Should Be Equal As Strings    ${rs_ok}    true|8200:4
    ${sram_val}=       Execute Command    sysbus ReadDoubleWord 0x20000100
    Should Be Equal As Numbers    ${sram_val}    0x11223344
    # 2. First-read observation ignores XIP init loop in code range and fires at exact record-read PC 0x10100048!
    Execute Command    machine Reset
    Execute Command    python "c=monitor.Machine['sysbus.cpu']; c.IsHalted=False"
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.BeginFirstReadObservation(c)"
    ${obs_at_reset}=   Execute Command    python "print(str(monitor.Machine['sysbus.mramTracker'].ReadObserver.Observed).lower())"
    ${obs_at_reset}=   Strip String    ${obs_at_reset}
    Should Be Equal As Strings    ${obs_at_reset}    false
    Execute Command    emulation RunFor "0.005"
    ${first_read}=     Execute Command    python "o=monitor.Machine['sysbus.mramTracker'].ReadObserver; print('%s,%x,%x,%s' % (str(o.Observed).lower(), int(o.PC), int(o.Address), o.Operation))"
    ${first_read}=     Strip String    ${first_read}
    Should Be Equal As Strings    ${first_read}    true,10100048,10102008,read
    Execute Command    python "monitor.Machine['sysbus.mramTracker'].StopFirstReadObservation()"
    # 3. Pre-first-read snapshot capture at 0x10100048 works cleanly on XIP code!
    Execute Command    machine Reset
    Execute Command    python "c=monitor.Machine['sysbus.cpu']; c.IsHalted=False"
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.BeginFirstReadObservation(c)"
    Execute Command    python "hit=[False]; c=monitor.Machine['sysbus.cpu']; h=lambda cpu, addr: (hit.__setitem__(0, True), setattr(cpu, 'IsHalted', True)); c.AddHook(0x10100048, h); globals()['_xip_snap_hit']=hit"
    Execute Command    emulation RunFor "0.01"
    ${xip_snap}=       Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; print('%s,%x,%s' % (str(_xip_snap_hit[0]).lower(), int(c.PC.RawValue), str(t.ReadObserver.Observed).lower()))"
    ${xip_snap}=       Strip String    ${xip_snap}
    Should Be Equal As Strings    ${xip_snap}    true,10100048,false
    Execute Command    python "c=monitor.Machine['sysbus.cpu']; c.RemoveAllHooks(); monitor.Machine['sysbus.mramTracker'].StopFirstReadObservation()"
    Execute Command    Save @/tmp/tardigrade_robot_xip_pre_read.save
    Execute Command    Load @/tmp/tardigrade_robot_xip_pre_read.save
    Execute Command    mach set 0
    Execute Command    sysbus WriteDoubleWord 0x10102008 0xA1B2C3D4
    Execute Command    python "c=monitor.Machine['sysbus.cpu']; c.IsHalted=False; c.TimeHandle.Enabled=True"
    Execute Command    emulation RunFor "0.01"
    ${xip_out1}=       Execute Command    sysbus ReadDoubleWord 0x20000100
    Should Be Equal As Numbers    ${xip_out1}    0xA1B2C3D4
    Execute Command    Load @/tmp/tardigrade_robot_xip_pre_read.save
    Execute Command    mach set 0
    Execute Command    sysbus WriteDoubleWord 0x10102008 0x5E6F7A8B
    Execute Command    python "c=monitor.Machine['sysbus.cpu']; c.IsHalted=False; c.TimeHandle.Enabled=True"
    Execute Command    emulation RunFor "0.01"
    ${xip_out2}=       Execute Command    sysbus ReadDoubleWord 0x20000100
    Should Be Equal As Numbers    ${xip_out2}    0x5E6F7A8B
    # 4. Writing outside observed persistent ranges (into code range) fails closed!
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.SetObservedPersistentRanges('0x2000:0x1000'); t.BeginReadSetTracking(c); t.ReadSetTracker.RecordWrite(0x200, 4, False); t.StopReadSetTracking(c)"
    ${bad_write}=      Execute Command    python "t=monitor.Machine['sysbus.mramTracker'].ReadSetTracker; print('%s|%s' % (str(t.Complete).lower(), t.IncompleteReason))"
    ${bad_write}=      Strip String    ${bad_write}
    Should Be Equal As Strings    ${bad_write}    false|write_outside_observed_persistent_ranges
    # 5. Executing XIP INSIDE the observed persistent records range still fails closed!
    Execute Command    python "monitor.Machine.SystemBus.WriteWord(0x10102040, 0xE7FE)"
    Execute Command    cpu PC 0x10102041
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.BeginReadSetTracking(c)"
    Execute Command    emulation RunFor "0.002"
    Execute Command    python "t=monitor.Machine['sysbus.mramTracker']; c=monitor.Machine['sysbus.cpu']; t.StopReadSetTracking(c)"
    ${bad_xip}=        Execute Command    python "t=monitor.Machine['sysbus.mramTracker'].ReadSetTracker; print('%s|%s' % (str(t.Complete).lower(), t.IncompleteReason))"
    ${bad_xip}=        Strip String    ${bad_xip}
    Should Be Equal As Strings    ${bad_xip}    false|mapped_memory_xip_unobserved

Read Set Tracker Blind Write Mask And Unmasked Read Semantics
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/NVMemoryController.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${CURDIR}/../platforms/cortex_m0_mram.repl
    Execute Command    mram ProgramAddressBase 0x10100000
    # 1. Blind erase/write 0x100..0x10F followed by read 0x100..0x10F -> excluded from read_spans, present in written_spans.
    Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; t.Begin(4096); t.MarkEraseBitRange(0x100, 16); t.MarkWriteBitRange(0x100, 16); t.RecordRead(0x100, 16)"
    ${case1}=          Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; print('%s|%s|%s' % ('|'.join(t.ReadSpansToString().strip().splitlines()), '|'.join(t.WriteSpansToString().strip().splitlines()), '|'.join(t.BlindWriteSpansToString().strip().splitlines())))"
    ${case1}=          Strip String    ${case1}
    Should Be Equal As Strings    ${case1}    |256:16|256:16
    # 2. Read 0x200..0x20F before erase and program -> appears in BOTH read_spans and written_spans.
    Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; t.Begin(4096); t.RecordRead(0x200, 16); t.RecordErase(0x200, 16); t.RecordWrite(0x200, 16, False)"
    ${case2}=          Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; print('%s|%s' % ('|'.join(t.ReadSpansToString().strip().splitlines()), '|'.join(t.WriteSpansToString().strip().splitlines())))"
    ${case2}=          Strip String    ${case2}
    Should Be Equal As Strings    ${case2}    512:16|512:16
    # 3. Partial blind overwrite 0x300..0x303 then read 0x300..0x30F -> read_spans records only 0x304..0x30F (772:12).
    Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; t.Begin(4096); t.RecordWrite(0x300, 4, False); t.RecordRead(0x300, 16)"
    ${case3}=          Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; print('%s|%s' % ('|'.join(t.ReadSpansToString().strip().splitlines()), '|'.join(t.WriteSpansToString().strip().splitlines())))"
    ${case3}=          Strip String    ${case3}
    Should Be Equal As Strings    ${case3}    772:12|768:4
    # 4. Unmasked read (RecordUnmaskedRead and maskBlindWrites=False) records dependency even when blind-masked, and Begin clears blindWriteMask.
    Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; t.Begin(4096); t.RecordWrite(0x400, 8, False); t.RecordRead(0x400, 8); t.RecordUnmaskedRead(0x400, 4); t.RecordRead(0x404, 4, False)"
    ${case4}=          Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; print('%s|%s' % ('|'.join(t.ReadSpansToString().strip().splitlines()), '|'.join(t.WriteSpansToString().strip().splitlines())))"
    ${case4}=          Strip String    ${case4}
    Should Be Equal As Strings    ${case4}    1024:8|1024:8
    # 5. NOR RMW write after blind erase does not add erased bytes to read_spans, while RMW without prior erase does.
    Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; t.Begin(4096); t.RecordErase(0x500, 16); t.RecordWrite(0x500, 8, True); t.RecordRead(0x500, 16); t.RecordWrite(0x600, 4, True)"
    ${case5}=          Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; print('%s|%s' % ('|'.join(t.ReadSpansToString().strip().splitlines()), '|'.join(t.WriteSpansToString().strip().splitlines())))"
    ${case5}=          Strip String    ${case5}
    Should Be Equal As Strings    ${case5}    1536:4|1280:16|1536:4
    # 6. Begin clears prior blindWriteMask so a subsequent boot reading 0x100..0x10F records the read.
    Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; t.Begin(4096); t.RecordRead(0x100, 16)"
    ${case6}=          Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; print('%s|%d' % ('|'.join(t.ReadSpansToString().strip().splitlines()), int(t.BlindWrittenByteCount)))"
    ${case6}=          Strip String    ${case6}
    Should Be Equal As Strings    ${case6}    256:16|0
    # 7. Real CPU boot blindly overwrites 8-byte word at 0x10100100..0x10100107 then reads it back -> excluded from read_spans!
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x10000000, 0x20002000); b.WriteDoubleWord(0x10000004, 0x10000041); b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x10000041)"
    # ROM program at 0x40:
    #   ldr r0, [pc, #16] -> 0x10100100 (at 0x54: aligned 0x44 + 0x10 = 0x54 -> 0x4804)
    #   movs r1, #0x55 (0x2155); str r1, [r0, #0] (0x6001); str r1, [r0, #4] (0x6041)
    #   ldr r2, [r0, #0] (0x6802); ldr r3, [r0, #4] (0x6843); b . (0xE7FE)
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4804),(0x42,0x2155),(0x44,0x6001),(0x46,0x6041),(0x48,0x6802),(0x4A,0x6843),(0x4C,0xE7FE),(0x54,0x0100),(0x56,0x1010)]; [b.WriteWord(0x10000000+o, v) for o,v in code]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu Reset
    Execute Command    cpu SP 0x20002000
    Execute Command    cpu PC 0x10000041
    Execute Command    python "m=monitor.Machine['sysbus.mram']; c=monitor.Machine['sysbus.cpu']; m.BeginReadSetTracking(c); m.ReadSetTracker.TrackPartialUnitSiblingReads = False"
    Execute Command    emulation RunFor "0.005"
    Execute Command    python "m=monitor.Machine['sysbus.mram']; c=monitor.Machine['sysbus.cpu']; m.StopReadSetTracking(c)"
    ${cpu_case}=       Execute Command    python "t=monitor.Machine['sysbus.mram'].ReadSetTracker; print('%s|%s|%s' % (str(t.Complete).lower(), '|'.join(t.ReadSpansToString().strip().splitlines()), '|'.join(t.WriteSpansToString().strip().splitlines())))"
    ${cpu_case}=       Strip String    ${cpu_case}
    Should Be Equal As Strings    ${cpu_case}    true||256:8

NVMemory Word Wear Makes A Word Correctable Then Uncorrectable By Program Count
    Create MRAM Machine
    Load Word Reader Program
    ${enabled_default}=    Read Normalized Bool    mram WordWearEnabled
    Should Be Equal As Strings    ${enabled_default}    false
    Execute Command    mram ConfigureWordWear 2 3

    # Programs 1 and 2 of word 0 leave it healthy.
    Execute Command    sysbus WriteQuadWord 0x10100000 0x1111111111111111
    Execute Command    sysbus WriteQuadWord 0x10100000 0x2222222222222222
    ${count_2}=        Execute Command    mram WordWearCount 0
    ${corr_2}=         Read Normalized Bool    mram IsWordCorrectable 0
    ${uncorr_2}=       Read Normalized Bool    mram IsWordUncorrectable 0
    Should Be Equal As Numbers    ${count_2}    2
    Should Be Equal As Strings    ${corr_2}    false
    Should Be Equal As Strings    ${uncorr_2}    false

    # Program 3 passes the correctable count: a CPU read still returns the
    # data without a fault and is counted as corrected.
    Execute Command    sysbus WriteQuadWord 0x10100000 0x3333333333333333
    ${corr_3}=         Read Normalized Bool    mram IsWordCorrectable 0
    ${uncorr_3}=       Read Normalized Bool    mram IsWordUncorrectable 0
    Should Be Equal As Strings    ${corr_3}    true
    Should Be Equal As Strings    ${uncorr_3}    false
    ${tool_read}=      Execute Command    sysbus ReadDoubleWord 0x10100004
    ${reads_tool}=     Execute Command    mram WordWearCorrectableReads
    Should Be Equal As Numbers    ${tool_read}    0x33333333
    Should Be Equal As Numbers    ${reads_tool}    0
    ${marker_ok}=      Run Word Reader Program
    ${reads_cpu}=      Execute Command    mram WordWearCorrectableReads
    ${faults_ok}=      Execute Command    mram UncorrectableReadCount
    Should Be Equal As Numbers    ${marker_ok}    1
    Should Be Equal As Numbers    ${reads_cpu}    1
    Should Be Equal As Numbers    ${faults_ok}    0

    # Program 4 passes the uncorrectable count: the word is marked and a CPU
    # read takes the fault handler.
    Execute Command    sysbus WriteQuadWord 0x10100000 0x4444444444444444
    ${corr_4}=         Read Normalized Bool    mram IsWordCorrectable 0
    ${uncorr_4}=       Read Normalized Bool    mram IsWordUncorrectable 0
    ${worn}=           Execute Command    mram WordWearToString
    Should Be Equal As Strings    ${corr_4}    false
    Should Be Equal As Strings    ${uncorr_4}    true
    Should Contain     ${worn}    0:4:uncorrectable

    # Another word has its own count.
    Execute Command    sysbus WriteQuadWord 0x10100008 0x5555555555555555
    ${other_count}=    Execute Command    mram WordWearCount 8
    ${other_uncorr}=   Read Normalized Bool    mram IsWordUncorrectable 8
    Should Be Equal As Numbers    ${other_count}    1
    Should Be Equal As Strings    ${other_uncorr}    false

    # A worn word stays worn when programmed again, and a reset keeps the count.
    Execute Command    sysbus WriteQuadWord 0x10100000 0x6666666666666666
    ${uncorr_5}=       Read Normalized Bool    mram IsWordUncorrectable 0
    Should Be Equal As Strings    ${uncorr_5}    true
    Execute Command    mram Reset
    ${count_reset}=    Execute Command    mram WordWearCount 0
    Should Be Equal As Numbers    ${count_reset}    5

    # Clearing the wear starts a new device life.
    Execute Command    mram ClearWordWear
    Execute Command    mram ClearUncorrectableWords
    ${count_clear}=    Execute Command    mram WordWearCount 0
    Should Be Equal As Numbers    ${count_clear}    0
    Execute Command    sysbus WriteQuadWord 0x10100000 0x7777777777777777
    ${uncorr_new}=     Read Normalized Bool    mram IsWordUncorrectable 0
    Should Be Equal As Strings    ${uncorr_new}    false

NVMemory Word Worn Past The Uncorrectable Count Faults A CPU Read
    Create MRAM Machine
    Load Word Reader Program
    Execute Command    mram ConfigureWordWear 1 1
    Execute Command    sysbus WriteQuadWord 0x10100000 0x1111111111111111
    ${uncorr_1}=       Read Normalized Bool    mram IsWordUncorrectable 0
    Should Be Equal As Strings    ${uncorr_1}    false
    Execute Command    sysbus WriteQuadWord 0x10100000 0x2222222222222222
    ${uncorr_2}=       Read Normalized Bool    mram IsWordUncorrectable 0
    Should Be Equal As Strings    ${uncorr_2}    true
    # Tooling reads still return the stored bytes.
    ${tool_read}=      Execute Command    sysbus ReadDoubleWord 0x10100004
    Should Be Equal As Numbers    ${tool_read}    0x22222222
    ${marker_fault}=   Run Word Reader Program
    ${faults_worn}=    Execute Command    mram UncorrectableReadCount
    ${corrected}=      Execute Command    mram WordWearCorrectableReads
    Should Be Equal As Numbers    ${marker_fault}    0xFA017003
    Should Be Equal As Numbers    ${faults_worn}    1
    Should Be Equal As Numbers    ${corrected}    0

NVMemory Word Wear Does Not Count An Interrupted Program
    Create MRAM Machine
    Execute Command    mram ConfigureWordWear 1 1
    Execute Command    mram FaultAtWordWrite 2
    Execute Command    sysbus WriteQuadWord 0x10100000 0x1111111111111111
    ${count_done}=     Execute Command    mram WordWearCount 0
    Should Be Equal As Numbers    ${count_done}    1
    # The second program of the word is the cut: it does not complete, so the
    # word stays at one program and wear does not mark it.
    Execute Command    sysbus WriteQuadWord 0x10100000 0x2222222222222222
    ${fired}=          Read Normalized Bool    mram FaultEverFired
    ${count_cut}=      Execute Command    mram WordWearCount 0
    ${worn}=           Execute Command    mram WordWearToString
    Should Be Equal As Strings    ${fired}    true
    Should Be Equal As Numbers    ${count_cut}    1
    Should Not Contain    ${worn}    uncorrectable

NVMemory Word Wear Does Not Count A Faulting Read As Corrected
    Create MRAM Machine
    Load Word Reader Program
    Execute Command    mram ConfigureWordWear 1 3
    Execute Command    sysbus WriteQuadWord 0x10100000 0x1111111111111111
    Execute Command    sysbus WriteQuadWord 0x10100000 0x2222222222222222
    ${corr}=           Read Normalized Bool    mram IsWordCorrectable 0
    Should Be Equal As Strings    ${corr}    true
    # The word is in its corrected range and also carries a torn mark, as
    # after an interrupted uncorrectable program: the read faults.
    Execute Command    mram MarkWordUncorrectable 0
    ${marker}=         Run Word Reader Program
    ${corrected}=      Execute Command    mram WordWearCorrectableReads
    ${faults}=         Execute Command    mram UncorrectableReadCount
    Should Be Equal As Numbers    ${marker}    0xFA017003
    Should Be Equal As Numbers    ${faults}    1
    Should Be Equal As Numbers    ${corrected}    0

NVMemory Word Wear Does Not Count A Bulk Image Copy
    Create MRAM Machine
    Execute Command    mram ConfigureWordWear 1 1
    Execute Command    sysbus WriteQuadWord 0x10100000 0x1111111111111111
    # Tooling restores an image over both words with one bulk copy, as a cold
    # recovery does while tracking is active.
    Execute Command    python "import System; m=monitor.Machine['sysbus.mram']; d=System.Array[System.Byte]([0x22]*16); m.WriteBytes(0, d, 0, 16)"
    ${copied}=         Execute Command    sysbus ReadDoubleWord 0x10100008
    ${count_0}=        Execute Command    mram WordWearCount 0
    ${count_8}=        Execute Command    mram WordWearCount 8
    ${worn}=           Execute Command    mram WordWearToString
    Should Be Equal As Numbers    ${copied}    0x22222222
    Should Be Equal As Numbers    ${count_0}    1
    Should Be Equal As Numbers    ${count_8}    0
    Should Not Contain    ${worn}    uncorrectable

NVMemory Word Wear Does Not Count A Bulk Image Copy Completed By The Operation Clock
    Create MRAM Machine
    Load Word Reader Program
    Execute Command    mram ConfigureWordWear 1 1
    Execute Command    sysbus WriteQuadWord 0x10100000 0x1111111111111111
    # A program delay set on the model after wear was armed, as a setup script
    # or a boot-cycle hook can set it. The copy returns at once and its two
    # words complete one after the other on the model's operation clock.
    Execute Command    mram WriteLatencyMicros 1
    Execute Command    python "import System; m=monitor.Machine['sysbus.mram']; d=System.Array[System.Byte]([0x22]*16); m.WriteBytes(0, d, 0, 16)"
    ${queued}=         Execute Command    sysbus ReadDoubleWord 0x10100008
    Should Not Be Equal As Numbers    ${queued}    0x22222222
    # The CPU runs for 5 ms of emulated time; both words complete in it.
    ${marker}=         Run Word Reader Program
    # Second word, count of each word, mark on the first: neither completion
    # is a firmware program, so word 0 stays at its one program, unmarked.
    ${summary}=        Execute Command    python "m=monitor.Machine['sysbus.mram']; b=monitor.Machine.SystemBus; print('%08X|%d|%d|%s' % (int(b.ReadDoubleWord(0x10100008)), int(m.WordWearCount(0)), int(m.WordWearCount(8)), str(m.IsWordUncorrectable(0)).lower()))"
    ${summary}=        Strip String    ${summary}
    Should Be Equal As Numbers    ${marker}    1
    Should Be Equal As Strings    ${summary}    22222222|1|0|false

NVMemory Word Wear Does Not Count A Bulk Image Copy Completed By A Controller Clock
    Put A Controller Clock On The Worn MRAM Word
    # Tooling copies one aligned word. The controller completes it later,
    # after the copy has returned; it is still not a firmware program.
    Execute Command    python "import System; m=monitor.Machine['sysbus.mram']; d=System.Array[System.Byte]([0x22]*4); m.WriteBytes(0x200, d, 0, 4)"
    ${summary}=        Worn MRAM Word After The Controller Clock Ran
    Should Be Equal As Strings    ${summary}    22222222|1|false

NVMemory Word Wear Counts A Program Completed By A Controller Clock
    Put A Controller Clock On The Worn MRAM Word
    # The same word programmed through the bus, as firmware programs it: the
    # second completed program wears the word.
    Execute Command    sysbus WriteDoubleWord 0x10100200 0x22222222
    ${summary}=        Worn MRAM Word After The Controller Clock Ran
    Should Be Equal As Strings    ${summary}    22222222|2|true

NVMemory Word Wear Stops Counting At A Cut Until The Fault Is Cleared
    Create MRAM Machine
    Execute Command    mram ConfigureWordWear 1 1
    Execute Command    mram MramTornWordMode "uncorrectable"
    Execute Command    mram FaultAtWordWrite 2
    Execute Command    sysbus WriteQuadWord 0x10100000 0x1111111111111111
    # The second program is the cut; it marks its word and leaves the CPU
    # running, and the firmware programs the first word once more.
    Execute Command    sysbus WriteQuadWord 0x10100008 0x2222222222222222
    Execute Command    sysbus WriteQuadWord 0x10100000 0x3333333333333333
    ${fired}=          Read Normalized Bool    mram FaultEverFired
    ${count_cut}=      Execute Command    mram WordWearCount 0
    ${worn_cut}=       Execute Command    mram WordWearToString
    Should Be Equal As Strings    ${fired}    true
    Should Be Equal As Numbers    ${count_cut}    1
    Should Not Contain    ${worn_cut}    0:2:uncorrectable
    # A reset the firmware makes in the faulted run does not resume counting.
    Execute Command    mram Reset
    Execute Command    sysbus WriteQuadWord 0x10100000 0x3333333333333333
    ${count_reset}=    Execute Command    mram WordWearCount 0
    Should Be Equal As Numbers    ${count_reset}    1
    # Tooling clears the fault for the recovery boot; programs count again.
    Execute Command    mram FaultAtWordWrite 0x7FFFFFFFFFFFFFFF
    Execute Command    mram FaultEverFired false
    Execute Command    mram Reset
    Execute Command    sysbus WriteQuadWord 0x10100000 0x4444444444444444
    ${count_after}=    Execute Command    mram WordWearCount 0
    Should Be Equal As Numbers    ${count_after}    2

NVMemory Without Word Wear Never Wears A Word
    Create MRAM Machine
    FOR    ${index}    IN RANGE    8
        Execute Command    sysbus WriteQuadWord 0x10100000 0x0101010101010101
    END
    ${count}=          Execute Command    mram WordWearCount 0
    ${uncorr}=         Read Normalized Bool    mram IsWordUncorrectable 0
    ${worn}=           Execute Command    mram WordWearToString
    Should Be Equal As Numbers    ${count}    0
    Should Be Equal As Strings    ${uncorr}    false
    Should Be Empty    ${worn.strip()}

MappedMRAMTracker Word Wear Marks A Unit Past The Uncorrectable Count And Faults The Read
    Create MRAM Tracker Machine With Triple Store Program
    Execute Command    mramTracker ConfigureWordWear 1 2
    Execute Command    emulation RunFor "0.005"
    ${marker}=         Execute Command    sysbus ReadDoubleWord 0x20000100
    ${count}=          Execute Command    mramTracker WordWearCount 8
    ${uncorr}=         Read Normalized Bool    mramTracker IsWordUncorrectable 8
    ${faults}=         Execute Command    mramTracker UncorrectableReadCount
    ${worn}=           Execute Command    mramTracker WordWearToString
    Should Be Equal As Numbers    ${marker}    0xFA017003
    Should Be Equal As Numbers    ${count}    3
    Should Be Equal As Strings    ${uncorr}    true
    Should Be Equal As Numbers    ${faults}    1
    Should Contain     ${worn}    0:3:uncorrectable

MappedMRAMTracker Word Wear Counts A Corrected Read Before The Uncorrectable Count
    Create MRAM Tracker Machine With Triple Store Program
    Execute Command    mramTracker ConfigureWordWear 2 5
    Execute Command    emulation RunFor "0.005"
    ${marker}=         Execute Command    sysbus ReadDoubleWord 0x20000100
    ${corr}=           Read Normalized Bool    mramTracker IsWordCorrectable 8
    ${uncorr}=         Read Normalized Bool    mramTracker IsWordUncorrectable 8
    ${corrected}=      Execute Command    mramTracker WordWearCorrectableReads
    ${faults}=         Execute Command    mramTracker UncorrectableReadCount
    Should Be Equal As Numbers    ${marker}    1
    Should Be Equal As Strings    ${corr}    true
    Should Be Equal As Strings    ${uncorr}    false
    Should Be Equal As Numbers    ${corrected}    1
    Should Be Equal As Numbers    ${faults}    0

MappedMRAMTracker Word Wear Stops Counting Corrected Reads At A Cut
    Create MRAM Tracker Machine With Triple Store Program
    Execute Command    mramTracker ConfigureWordWear 1 5
    Execute Command    mramTracker MramTornWordMode "untouched"
    Execute Command    mramTracker WriteFaultMode 0
    Execute Command    mramTracker TotalWordWrites 0
    Execute Command    mramTracker FaultAtWordWrite 3
    # Two stores complete, so the unit is in its corrected range; the third
    # is the cut. Nothing stops the CPU here, and its read-back of the unit
    # after the cut must stay out of the count.
    Execute Command    emulation RunFor "0.005"
    ${fired}=          Read Normalized Bool    mramTracker FaultEverFired
    ${count}=          Execute Command    mramTracker WordWearCount 8
    ${corrected}=      Execute Command    mramTracker WordWearCorrectableReads
    Should Be Equal As Strings    ${fired}    true
    Should Be Equal As Numbers    ${count}    2
    Should Be Equal As Numbers    ${corrected}    0

MappedMRAMTracker Without Word Wear Never Wears A Unit
    Create MRAM Tracker Machine With Triple Store Program
    Execute Command    emulation RunFor "0.005"
    ${marker}=         Execute Command    sysbus ReadDoubleWord 0x20000100
    ${count}=          Execute Command    mramTracker WordWearCount 8
    ${uncorr}=         Read Normalized Bool    mramTracker IsWordUncorrectable 8
    Should Be Equal As Numbers    ${marker}    1
    Should Be Equal As Numbers    ${count}    0
    Should Be Equal As Strings    ${uncorr}    false

CustomMemoryFaultTracker Word Wear Marks A Unit Past The Uncorrectable Count And Faults The Read
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${CURDIR}/fixtures/custom_memory_tracker/MinimalCustomMemory.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m4\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000 { size: 0x2000; eraseFill: 0xFF }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x2000; ProgramUnitSize: 4; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    # Reset_Handler @ 0x40 stores 0x55 to 0x10100100 three times, reads it back
    # and stores 1 at 0x20000100; the fault handler @ 0x60 stores 0xFA017003.
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041); b.WriteDoubleWord(0x8, 0x00000061); b.WriteDoubleWord(0xC, 0x00000061); b.WriteDoubleWord(0x14, 0x00000061)"
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4805),(0x42,0x2155),(0x44,0x6001),(0x46,0x6001),(0x48,0x6001),(0x4A,0x6802),(0x4C,0x4B03),(0x4E,0x2101),(0x50,0x6019),(0x52,0xE7FE),(0x54,0xBF00),(0x56,0xBF00),(0x58,0x0100),(0x5A,0x1010),(0x5C,0x0100),(0x5E,0x2000),(0x60,0x4B02),(0x62,0x4903),(0x64,0x6019),(0x66,0xE7FE),(0x68,0xBF00),(0x6A,0xBF00),(0x6C,0x0100),(0x6E,0x2000),(0x70,0x7003),(0x72,0xFA01)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu Reset
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; t.CutCpu=c; t.ConfigureWordWear(1, 2)"
    Execute Command    emulation RunFor "0.005"
    ${summary}=        Execute Command    python "t=monitor.Machine['sysbus.tracker']; b=monitor.Machine.SystemBus; print('%08X|%d|%s|%d|%s' % (int(b.ReadDoubleWord(0x20000100)), int(t.WordWearCount(0x100)), str(t.IsWordUncorrectable(0x100)).lower(), int(t.UncorrectableReadCount), str(t.WordWearToString()).strip()))"
    ${summary}=        Strip String    ${summary}
    Should Be Equal As Strings    ${summary}    FA017003|3|true|1|256:3:uncorrectable

CustomMemoryFaultTracker Word Wear Counts A Corrected Read Before The Uncorrectable Count
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${CURDIR}/fixtures/custom_memory_tracker/MinimalCustomMemory.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m4\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000 { size: 0x2000; eraseFill: 0xFF }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x2000; ProgramUnitSize: 4; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041); b.WriteDoubleWord(0x8, 0x00000061); b.WriteDoubleWord(0xC, 0x00000061); b.WriteDoubleWord(0x14, 0x00000061)"
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4805),(0x42,0x2155),(0x44,0x6001),(0x46,0x6001),(0x48,0x6001),(0x4A,0x6802),(0x4C,0x4B03),(0x4E,0x2101),(0x50,0x6019),(0x52,0xE7FE),(0x54,0xBF00),(0x56,0xBF00),(0x58,0x0100),(0x5A,0x1010),(0x5C,0x0100),(0x5E,0x2000),(0x60,0x4B02),(0x62,0x4903),(0x64,0x6019),(0x66,0xE7FE),(0x68,0xBF00),(0x6A,0xBF00),(0x6C,0x0100),(0x6E,0x2000),(0x70,0x7003),(0x72,0xFA01)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu Reset
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; t.CutCpu=c; t.ConfigureWordWear(2, 5)"
    Execute Command    emulation RunFor "0.005"
    ${summary}=        Execute Command    python "t=monitor.Machine['sysbus.tracker']; b=monitor.Machine.SystemBus; print('%08X|%d|%s|%s|%d|%d' % (int(b.ReadDoubleWord(0x20000100)), int(t.WordWearCount(0x100)), str(t.IsWordCorrectable(0x100)).lower(), str(t.IsWordUncorrectable(0x100)).lower(), int(t.WordWearCorrectableReads), int(t.UncorrectableReadCount)))"
    ${summary}=        Strip String    ${summary}
    Should Be Equal As Strings    ${summary}    00000001|3|true|false|1|0

CustomMemoryFaultTracker Word Wear Does Not Count A Read That Faults On The Next Unit
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${CURDIR}/fixtures/custom_memory_tracker/MinimalCustomMemory.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m4\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000 { size: 0x2000; eraseFill: 0xFF }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x2000; ProgramUnitSize: 2; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    # Units are two bytes wide. Reset_Handler @ 0x40 stores a halfword to
    # 0x10100100 twice, then reads the word there, one access over that unit
    # and the next; it stores 1 at 0x20000100, and the fault handler @ 0x60
    # stores 0xFA017003 there.
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041); b.WriteDoubleWord(0x8, 0x00000061); b.WriteDoubleWord(0xC, 0x00000061); b.WriteDoubleWord(0x14, 0x00000061)"
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4805),(0x42,0x2155),(0x44,0x8001),(0x46,0x8001),(0x48,0xBF00),(0x4A,0x6802),(0x4C,0x4B03),(0x4E,0x2101),(0x50,0x6019),(0x52,0xE7FE),(0x54,0xBF00),(0x56,0xBF00),(0x58,0x0100),(0x5A,0x1010),(0x5C,0x0100),(0x5E,0x2000),(0x60,0x4B02),(0x62,0x4903),(0x64,0x6019),(0x66,0xE7FE),(0x68,0xBF00),(0x6A,0xBF00),(0x6C,0x0100),(0x6E,0x2000),(0x70,0x7003),(0x72,0xFA01)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu Reset
    # The unit at 0x100 ends in its corrected range; the next unit is marked.
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; t.CutCpu=c; t.ConfigureWordWear(1, 3); t.MarkWordUncorrectable(0x102)"
    Execute Command    emulation RunFor "0.005"
    ${summary}=        Execute Command    python "t=monitor.Machine['sysbus.tracker']; b=monitor.Machine.SystemBus; print('%08X|%d|%s|%d|%d' % (int(b.ReadDoubleWord(0x20000100)), int(t.WordWearCount(0x100)), str(t.IsWordCorrectable(0x100)).lower(), int(t.UncorrectableReadCount), int(t.WordWearCorrectableReads)))"
    ${summary}=        Strip String    ${summary}
    Should Be Equal As Strings    ${summary}    FA017003|2|true|1|0

CustomMemoryFaultTracker Word Wear Stops Counting Corrected Reads At A Cut
    Execute Command    include "${CURDIR}/../peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${CURDIR}/../peripherals/FlashTiming.cs"
    Execute Command    include "${CURDIR}/../peripherals/FaultTracker.cs"
    Execute Command    include "${CURDIR}/../peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${CURDIR}/fixtures/custom_memory_tracker/MinimalCustomMemory.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString "cpu: CPU.CortexM @ sysbus { cpuType: \\"cortex-m4\\"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0x00000000 { size: 0x1000 }; customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000 { size: 0x2000; eraseFill: 0xFF }; tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000 { TargetPeripheral: customMem; FlashBaseAddress: 0x10100000; FlashSize: 0x2000; ProgramUnitSize: 4; EraseFill: 0xFF }; ram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x2000 }"
    # Reset_Handler @ 0x40 stores 0x55 to 0x10100100 three times, reads it back
    # and stores 1 at 0x20000100; the fault handler @ 0x60 stores 0xFA017003.
    Execute Command    python "b=monitor.Machine.SystemBus; b.WriteDoubleWord(0x0, 0x20002000); b.WriteDoubleWord(0x4, 0x00000041); b.WriteDoubleWord(0x8, 0x00000061); b.WriteDoubleWord(0xC, 0x00000061); b.WriteDoubleWord(0x14, 0x00000061)"
    Execute Command    python "b=monitor.Machine.SystemBus; code=[(0x40,0x4805),(0x42,0x2155),(0x44,0x6001),(0x46,0x6001),(0x48,0x6001),(0x4A,0x6802),(0x4C,0x4B03),(0x4E,0x2101),(0x50,0x6019),(0x52,0xE7FE),(0x54,0xBF00),(0x56,0xBF00),(0x58,0x0100),(0x5A,0x1010),(0x5C,0x0100),(0x5E,0x2000),(0x60,0x4B02),(0x62,0x4903),(0x64,0x6019),(0x66,0xE7FE),(0x68,0xBF00),(0x6A,0xBF00),(0x6C,0x0100),(0x6E,0x2000),(0x70,0x7003),(0x72,0xFA01)]; [b.WriteWord(o, v) for o,v in code]"
    Execute Command    cpu Reset
    Execute Command    python "t=monitor.Machine['sysbus.tracker']; c=monitor.Machine['sysbus.cpu']; t.CutCpu=c; t.HaltOnCut=False; t.ConfigureWordWear(1, 5); t.MramTornWordMode='untouched'; t.WriteFaultMode=0; t.TotalWordWrites=0; t.FaultAtWordWrite=3"
    # Two stores complete; the third is the cut. With the halt at the cut
    # switched off the CPU runs on, and its read-back of the unit must stay
    # out of the count.
    Execute Command    emulation RunFor "0.005"
    ${summary}=        Execute Command    python "t=monitor.Machine['sysbus.tracker']; print('%s|%d|%d' % (str(t.FaultEverFired).lower(), int(t.WordWearCount(0x100)), int(t.WordWearCorrectableReads)))"
    ${summary}=        Strip String    ${summary}
    Should Be Equal As Strings    ${summary}    true|2|0
