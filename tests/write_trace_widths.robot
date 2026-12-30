*** Settings ***

*** Keywords ***
Create STM32F4 Fast Machine
    ${root}=    Set Variable    ${CURDIR}/..
    Execute Command    include "${root}/peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${root}/peripherals/FlashTiming.cs"
    Execute Command    include "${root}/peripherals/FaultTracker.cs"
    Execute Command    include "${root}/peripherals/STM32F4FastFlash.cs"
    Execute Command    include "${root}/peripherals/STM32F4RCCStub.cs"
    Execute Command    include "${root}/peripherals/STM32DummyUSART.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${root}/platforms/stm32f4_fast.repl

Create STM32F4 Controller Machine
    ${root}=    Set Variable    ${CURDIR}/..
    Execute Command    include "${root}/peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${root}/peripherals/FlashTiming.cs"
    Execute Command    include "${root}/peripherals/FaultTracker.cs"
    Execute Command    include "${root}/peripherals/STM32F4FlashController.cs"
    Execute Command    include "${root}/peripherals/STM32DummyUSART.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${root}/platforms/stm32f4.repl

Run Repeated F4 Fast Programs
    [Arguments]    ${fault_at}=0
    Create STM32F4 Fast Machine
    Execute Command    sysbus WriteDoubleWord 0x08000000 0xFFFFFFFF
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    faultFlash FaultAtWordWrite ${fault_at}
    Execute Command    sysbus WriteDoubleWord 0x40023C04 0x45670123
    Execute Command    sysbus WriteDoubleWord 0x40023C04 0xCDEF89AB
    Program F4 Fast Word With CPU    0x08000000    0x44332211    3

Prepare F4 Program Fault
    [Arguments]    ${controller}    ${trace}    ${fault_at}    ${mode}
    Run Keyword    Create STM32F4 ${controller} Machine
    Execute Command    python "import System; f=monitor.Machine['sysbus.flash']; b=System.Array[System.Byte]([255]*65536); f.WriteBytes(0,b,0,len(b))"
    Execute Command    faultFlash SkipShadowScan true
    Execute Command    faultFlash WriteTraceEnabled ${trace}
    Execute Command    faultFlash FaultAtWordWrite ${fault_at}
    Execute Command    faultFlash WriteFaultMode ${mode}
    Execute Command    sysbus WriteDoubleWord 0x40023C04 0x45670123
    Execute Command    sysbus WriteDoubleWord 0x40023C04 0xCDEF89AB

Read F4 Program Fault State
    [Arguments]    ${label}
    ${state}=    Execute Command    python "import hashlib; c=monitor.Machine['sysbus.faultFlash']; s=c.FaultFlashSnapshot; s=None if s is None else bytearray(s); f=monitor.Machine['sysbus.flash']; m=bytearray(f.ReadBytes(0,int(c.FlashSize))); assert s is None or s==m; word=lambda b: 'none' if b is None else '%08X' % sum(int(b[16+i]) << (8*i) for i in range(4)); digest='-' if s is None else hashlib.sha256(s).hexdigest(); print('%08X %s %s %s %s %s %s' % (int(c.LastFaultAddress),c.FaultFired,word(s),word(m),c.TotalWordWrites,c.DriverErrorFired,digest))"
    Log To Console    ${label}: ${state.strip()}
    RETURN    ${state.strip()}

Check F4 Fast Unchanged Program Fault
    [Arguments]    ${mode}    ${word}    ${driver}=False
    Prepare F4 Program Fault    Fast    true    2    ${mode}
    Program F4 Fast Word With CPU    0x08000010    0x44332211    2
    ${traced}=    Read F4 Program Fault State    fast trace=true mode=${mode}
    Execute Command    mach clear
    Prepare F4 Program Fault    Fast    false    2    ${mode}
    Program F4 Fast Word With CPU    0x08000010    0x44332211    2
    ${untraced}=    Read F4 Program Fault State    fast trace=false mode=${mode}
    Should Be Equal    ${untraced}    ${traced}
    Should Start With    ${traced}    08000010 True ${word} ${word} 2 ${driver}
    Execute Command    mach clear
    Check F4 Fast Unchanged Monitor Fault    ${mode}

Check F4 Fast Program Indexes
    FOR    ${trace}    ${fault_at}    IN    false    0    true    0    false    3
        Execute Command    mach clear
        Prepare F4 Program Fault    Fast    ${trace}    ${fault_at}    0
        Program F4 Fast Word With CPU    0x08000010    0x44332211    3
        ${total}=    Execute Command    faultFlash TotalWordWrites
        Should Be Equal As Integers    ${total}    3
    END
    ${address}=    Execute Command    faultFlash LastFaultAddress
    Should Be Equal As Numbers    ${address}    0x08000010

Check F4 Fast Unchanged Monitor Fault
    [Arguments]    ${mode}
    FOR    ${trace}    IN    true    false
        Execute Command    mach clear
        Prepare F4 Program Fault    Fast    ${trace}    2    ${mode}
        FOR    ${index}    IN RANGE    2
            Execute Command    sysbus WriteDoubleWord 0x40023C10 1
            Execute Command    sysbus WriteDoubleWord 0x08000010 0xFFFFFFFF
            Execute Command    sysbus WriteDoubleWord 0x40023C10 0
        END
        ${state}=    Read F4 Program Fault State    fast monitor trace=${trace} mode=${mode}
        Should Start With    ${state}    00000000 True FFFFFFFF FFFFFFFF 2
    END

Check F4 Controller Unchanged Program Fault
    [Arguments]    ${mode}    ${driver}=False
    Prepare F4 Program Fault    Controller    true    2    ${mode}
    Program F4 Fast Word With CPU    0x08000011    0xFF    2    0x2300700A
    ${traced}=    Read F4 Program Fault State    controller trace=true mode=${mode}
    Execute Command    mach clear
    Prepare F4 Program Fault    Controller    false    2    ${mode}
    Program F4 Fast Word With CPU    0x08000011    0xFF    2    0x2300700A
    ${untraced}=    Read F4 Program Fault State    controller trace=false mode=${mode}
    Should Be Equal    ${untraced}    ${traced}
    Should Start With    ${traced}    08000010 True FFFFFFFF FFFFFFFF 2 ${driver}
    Check F4 Controller Unchanged Monitor Fault    ${mode}    ${driver}

Check F4 Controller Unchanged Monitor Fault
    [Arguments]    ${mode}    ${driver}=False
    FOR    ${trace}    IN    false    true
        Execute Command    mach clear
        Prepare F4 Program Fault    Controller    ${trace}    2    ${mode}
        FOR    ${index}    IN RANGE    2
            Execute Command    sysbus WriteDoubleWord 0x40023C10 1
            Execute Command    sysbus WriteByte 0x08000011 0xFF
            Execute Command    sysbus WriteDoubleWord 0x40023C10 0
        END
        ${state}=    Read F4 Program Fault State    controller monitor trace=${trace} mode=${mode}
        Should Start With    ${state}    00000000 True FFFFFFFF FFFFFFFF 2 ${driver}
    END

Run F4 Controller Fault After Monitor Update
    [Arguments]    ${trace}
    Prepare F4 Program Fault    Controller    ${trace}    2    0
    Execute Command    python "c=monitor.Machine['sysbus.faultFlash']; c.BeginFirstReadObservation(monitor.Machine['sysbus.cpu']); c.StopFirstReadObservation()"
    Program F4 Fast Word With CPU    0x08000010    0x44332211
    Execute Command    sysbus WriteDoubleWord 0x08000010 0xAABBCCDD
    Program F4 Fast Word With CPU    0x08000010    0xAABBCCDD
    ${state}=    Read F4 Program Fault State    controller fresh target trace=${trace}
    RETURN    ${state}

Check F4 Controller Program Indexes
    FOR    ${trace}    ${fault_at}    IN    false    0    true    0    false    3
        Execute Command    mach clear
        Prepare F4 Program Fault    Controller    ${trace}    ${fault_at}    0
        Program F4 Fast Word With CPU    0x08000011    0xFF    2    0x2300700A    0x2211D1F8
        ${total}=    Execute Command    faultFlash TotalWordWrites
        Should Be Equal As Integers    ${total}    3
        ${word}=    Execute Command    sysbus ReadDoubleWord 0x08000010
        ${expected}=    Set Variable If    '${fault_at}' == '0'    0xFF11FFFF    0xFFFFFFFF
        Should Be Equal As Numbers    ${word}    ${expected}
    END
    ${address}=    Execute Command    faultFlash LastFaultAddress
    Should Be Equal As Numbers    ${address}    0x08000010

Program F4 Fast Word With CPU
    [Arguments]    ${address}    ${value}    ${count}=1    ${store}=0x2300600A    ${tail}=0xE7FED1F8
    # Firmware toggles PG around each store.
    Execute Command    sysbus WriteDoubleWord 0x20000000 0x60032301
    Execute Command    sysbus WriteDoubleWord 0x20000004 ${store}
    Execute Command    sysbus WriteDoubleWord 0x20000008 0x3D016003
    Execute Command    sysbus WriteDoubleWord 0x2000000C ${tail}
    # Optional tail: one byte program after the repeated-byte loop.
    Execute Command    sysbus WriteDoubleWord 0x20000010 0x23013101
    Execute Command    sysbus WriteDoubleWord 0x20000014 0x700A6003
    Execute Command    sysbus WriteDoubleWord 0x20000018 0x60032300
    Execute Command    sysbus WriteDoubleWord 0x2000001C 0xE7FE
    Execute Command    nvic Reset
    Execute Command    cpu Reset
    Execute Command    cpu SetRegister 0 0x40023C10
    Execute Command    cpu SetRegister 1 ${address}
    Execute Command    cpu SetRegister 2 ${value}
    Execute Command    cpu SetRegister 5 ${count}
    Execute Command    cpu SetRegister 13 0x20040000
    Execute Command    cpu PC 0x20000001
    Execute Command    emulation RunFor "10us"

Create STM32H7 Fast Machine
    ${root}=    Set Variable    ${CURDIR}/..
    Execute Command    include "${root}/peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${root}/peripherals/FlashTiming.cs"
    Execute Command    include "${root}/peripherals/FaultTracker.cs"
    Execute Command    include "${root}/peripherals/TraceReplayEngine.cs"
    Execute Command    include "${root}/peripherals/STM32H7FastFlash.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${root}/platforms/stm32h743_fast.repl

Create STM32F1 Machine
    ${root}=    Set Variable    ${CURDIR}/..
    Execute Command    include "${root}/peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${root}/peripherals/FlashTiming.cs"
    Execute Command    include "${root}/peripherals/FaultTracker.cs"
    Execute Command    include "${root}/peripherals/TraceReplayEngine.cs"
    Execute Command    include "${root}/peripherals/STM32F1FlashController.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${root}/platforms/stm32f103.repl

Create STM32L4 Machine
    ${root}=    Set Variable    ${CURDIR}/..
    Execute Command    include "${root}/peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${root}/peripherals/FlashTiming.cs"
    Execute Command    include "${root}/peripherals/FaultTracker.cs"
    Execute Command    include "${root}/peripherals/TraceReplayEngine.cs"
    Execute Command    include "${root}/peripherals/STM32L4FlashController.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${root}/platforms/stm32l476.repl

Create NRF52 Fast Machine
    [Arguments]    ${platform}=cortex_m4_flash_fast.repl
    ${root}=    Set Variable    ${CURDIR}/..
    Execute Command    include "${root}/peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${root}/peripherals/FlashTiming.cs"
    Execute Command    include "${root}/peripherals/NVMemoryController.cs"
    Execute Command    include "${root}/peripherals/FaultTracker.cs"
    Execute Command    include "${root}/peripherals/NRF52NVMC.cs"
    Execute Command    include "${root}/peripherals/NRF52UARTE.cs"
    Execute Command    include "${root}/peripherals/TraceReplayEngine.cs"
    Execute Command    include "${root}/peripherals/SPINORFlash.cs"
    Execute Command    include "${root}/peripherals/I2CEEPROM.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${root}/platforms/${platform}

Create AN521 Machine
    ${root}=    Set Variable    ${CURDIR}/..
    Execute Command    include "${root}/peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${root}/peripherals/FlashTiming.cs"
    Execute Command    include "${root}/peripherals/NVMemoryController.cs"
    Execute Command    include "${root}/peripherals/GenericNvmController.cs"
    Execute Command    include "${root}/peripherals/FaultTracker.cs"
    Execute Command    include "${root}/peripherals/An521NvmInterceptor.cs"
    Execute Command    include "${root}/peripherals/Sse200MpcStub.cs"
    Execute Command    include "${root}/peripherals/CMSDKAPBWatchdog.cs"
    Execute Command    include "${root}/peripherals/TraceReplayEngine.cs"
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescription @${root}/platforms/mps2_an521.repl

*** Test Cases ***
STM32F4 Controller Warm Hook Window Retains The Final Store PC
    Create STM32F4 Controller Machine
    Execute Command    include @${CURDIR}/fixtures/memory_hook_windows.py
    Execute Command    python "unlocked_hook_window('f4')"

STM32F4 Fast Warm Hook Windows Trace Both Unchanged Programs
    Create STM32F4 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/memory_hook_windows.py
    Execute Command    python "f4_fast_monitor_hook_windows()"

STM32F4 Controller Clock Ready Bits Follow Enable Bits
    Create STM32F4 Controller Machine
    ${reset}=    Execute Command    sysbus ReadDoubleWord 0x40023800
    Should Be Equal As Numbers    ${reset}    0x00000003
    Execute Command    sysbus WriteDoubleWord 0x40023800 0x01010001
    ${enabled}=    Execute Command    sysbus ReadDoubleWord 0x40023800
    Should Be Equal As Numbers    ${enabled}    0x03030003
    Execute Command    sysbus WriteDoubleWord 0x40023800 0x00010001
    ${pll_disabled}=    Execute Command    sysbus ReadDoubleWord 0x40023800
    Should Be Equal As Numbers    ${pll_disabled}    0x00030003

STM32F4 Fast Clock Ready Bits Follow Enable Bits
    Create STM32F4 Fast Machine
    ${reset}=    Execute Command    sysbus ReadDoubleWord 0x40023800
    Should Be Equal As Numbers    ${reset}    0x00000003
    Execute Command    sysbus WriteDoubleWord 0x40023800 0x01010001
    ${enabled}=    Execute Command    sysbus ReadDoubleWord 0x40023800
    Should Be Equal As Numbers    ${enabled}    0x03030003
    Execute Command    sysbus WriteDoubleWord 0x40023800 0x00010001
    ${pll_disabled}=    Execute Command    sysbus ReadDoubleWord 0x40023800
    Should Be Equal As Numbers    ${pll_disabled}    0x00030003

STM32F4 Controller Trace Captures First And Second PG Writes
    Create STM32F4 Controller Machine
    # Force the normal count-only setting to prove trace mode overrides it.
    Execute Command    faultFlash SkipShadowScan true
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    sysbus WriteDoubleWord 0x40023C04 0x45670123
    Execute Command    sysbus WriteDoubleWord 0x40023C04 0xCDEF89AB
    Execute Command    sysbus WriteDoubleWord 0x40023C10 1
    Execute Command    sysbus WriteDoubleWord 0x08000000 0x44332211
    Execute Command    sysbus WriteDoubleWord 0x40023C10 0
    Execute Command    sysbus WriteDoubleWord 0x40023C10 1
    Execute Command    sysbus WriteDoubleWord 0x08000004 0x88776655
    Execute Command    sysbus WriteDoubleWord 0x40023C10 0
    ${count}=    Execute Command    faultFlash WriteTraceCount
    Should Be Equal As Integers    ${count}    2
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    Should Contain    ${trace}    1:0:1144201745:4
    Should Contain    ${trace}    2:4:2289526357:4

STM32F4 Controller Unchanged Program Power Cut Agrees Across Trace Modes
    Check F4 Controller Unchanged Program Fault    0    False

STM32F4 Controller Unchanged Program Bit Corruption Agrees Across Trace Modes
    Check F4 Controller Unchanged Program Fault    1    False

STM32F4 Controller Unchanged Program Silent Failure Agrees Across Trace Modes
    Check F4 Controller Unchanged Program Fault    2    False

STM32F4 Controller Unchanged Program Write Rejection Agrees Across Trace Modes
    Check F4 Controller Unchanged Program Fault    3    False

STM32F4 Controller Unchanged Program Write Disturb Agrees Across Trace Modes
    Check F4 Controller Unchanged Program Fault    4    False

STM32F4 Controller Unchanged Program Driver Error Agrees Across Trace Modes
    Check F4 Controller Unchanged Program Fault    6    True

STM32F4 Controller Unchanged Monitor Program Index Agrees Across Trace Modes
    Check F4 Controller Unchanged Monitor Fault    0

STM32F4 Controller Unchanged Monitor Program Driver Error Agrees Across Trace Modes
    Check F4 Controller Unchanged Monitor Fault    6    True

STM32F4 Controller Program Indexes Agree Across Run Kinds
    Check F4 Controller Program Indexes

STM32F4 Controller Fault Target Uses Fresh State Across Trace Modes
    ${traced}=    Run F4 Controller Fault After Monitor Update    true
    Execute Command    mach clear
    ${untraced}=    Run F4 Controller Fault After Monitor Update    false
    Should Be Equal    ${untraced}    ${traced}
    Should Start With    ${traced}    08000010 True AABBCCDD AABBCCDD 2 False

STM32F4 Controller Fault Reverts Full Aligned Word
    Create STM32F4 Controller Machine
    Execute Command    sysbus WriteDoubleWord 0x08000000 0xFFFFFFFF
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    faultFlash FaultAtWordWrite 1
    Execute Command    sysbus WriteDoubleWord 0x40023C04 0x45670123
    Execute Command    sysbus WriteDoubleWord 0x40023C04 0xCDEF89AB
    Execute Command    sysbus WriteDoubleWord 0x40023C10 1
    Execute Command    sysbus WriteDoubleWord 0x08000000 0x44332211
    Execute Command    sysbus WriteDoubleWord 0x40023C10 0
    ${value}=    Execute Command    sysbus ReadDoubleWord 0x08000000
    ${addr}=     Execute Command    faultFlash LastFaultAddress
    Should Be Equal As Numbers    ${value}    0xFFFFFFFF
    Should Be Equal As Numbers    ${addr}     0x08000000

STM32F4 Fast Trace Carries Reconstructed Word Width
    Create STM32F4 Fast Machine
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    sysbus WriteDoubleWord 0x40023C04 0x45670123
    Execute Command    sysbus WriteDoubleWord 0x40023C04 0xCDEF89AB
    Execute Command    sysbus WriteDoubleWord 0x40023C10 1
    Execute Command    sysbus WriteDoubleWord 0x08000000 0x44332211
    Execute Command    sysbus WriteDoubleWord 0x40023C10 0
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    ${value}=    Execute Command    sysbus ReadDoubleWord 0x08000000
    Should Contain    ${trace}    1:0:1144201745:4
    Should Be Equal As Numbers    ${value}    0x44332211

STM32F4 Fast Trace Includes Unchanged CPU Programs
    Run Repeated F4 Fast Programs
    ${count}=    Execute Command    faultFlash WriteTraceCount
    ${total}=    Execute Command    faultFlash TotalWordWrites
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    Should Be Equal As Integers    ${count}    3
    Should Be Equal As Integers    ${total}    3
    Should Contain    ${trace}    2:0:1144201745:4
    Should Contain    ${trace}    3:0:1144201745:4

STM32F4 Fast Unchanged CPU Program Retains Its Fault Address
    Run Repeated F4 Fast Programs    2
    ${fired}=    Execute Command    faultFlash FaultFired
    ${address}=    Execute Command    faultFlash LastFaultAddress
    ${count}=    Execute Command    faultFlash WriteTraceCount
    Should Be Equal    ${fired.strip()}    True
    Should Be Equal As Numbers    ${address}    0x08000000
    Should Be Equal As Integers    ${count}    2

STM32F4 Fast Unchanged Program Power Cut Agrees Across Trace Modes
    Check F4 Fast Unchanged Program Fault    0    44332211    False

STM32F4 Fast Unchanged Program Bit Corruption Agrees Across Trace Modes
    Check F4 Fast Unchanged Program Fault    1    44332211    False

STM32F4 Fast Unchanged Program Silent Failure Agrees Across Trace Modes
    Check F4 Fast Unchanged Program Fault    2    FFFFFFFF    False

STM32F4 Fast Unchanged Program Write Rejection Agrees Across Trace Modes
    Check F4 Fast Unchanged Program Fault    3    44332211    False

STM32F4 Fast Unchanged Program Write Disturb Agrees Across Trace Modes
    Check F4 Fast Unchanged Program Fault    4    44332211    False

STM32F4 Fast Unchanged Program Wear Corruption Agrees Across Trace Modes
    Check F4 Fast Unchanged Program Fault    5    44332211    False

STM32F4 Fast Unchanged Program Driver Error Agrees Across Trace Modes
    Check F4 Fast Unchanged Program Fault    6    44332211    True

STM32F4 Fast Program Indexes Agree Across Run Kinds
    Check F4 Fast Program Indexes

STM32F4 Fast Trace Clear Captures A Fresh Monitor Baseline
    Run Repeated F4 Fast Programs
    Execute Command    sysbus WriteDoubleWord 0x08000008 0xAABBCCDD
    Execute Command    faultFlash WriteTraceClear
    Execute Command    sysbus WriteDoubleWord 0x40023C10 1
    Execute Command    sysbus WriteDoubleWord 0x08000018 0x11223344
    Execute Command    sysbus WriteDoubleWord 0x40023C10 0
    Program F4 Fast Word With CPU    0x08000018    0x11223344
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    ${count}=    Execute Command    faultFlash WriteTraceCount
    Should Be Equal As Integers    ${count}    2
    Should Contain    ${trace}    4:24:287454020:4
    Should Contain    ${trace}    5:24:287454020:4

STM32F4 Fast Erase Invalidates The Shared Trace Baseline
    Run Repeated F4 Fast Programs
    Execute Command    sysbus WriteDoubleWord 0x40023C10 0x10002
    ${erased}=    Execute Command    sysbus ReadDoubleWord 0x08000000
    Should Be Equal As Numbers    ${erased}    0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord 0x40023C10 1
    Execute Command    sysbus WriteDoubleWord 0x08000010 0x11223344
    Execute Command    sysbus WriteDoubleWord 0x40023C10 0
    Program F4 Fast Word With CPU    0x08000010    0x11223344
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    Should Contain    ${trace}    4:16:287454020:4
    Should Contain    ${trace}    5:16:287454020:4

STM32F4 Fast Monitor Program Between CPU Programs Preserves Indexes
    Run Repeated F4 Fast Programs
    Execute Command    sysbus WriteDoubleWord 0x40023C10 1
    Execute Command    sysbus WriteDoubleWord 0x08000004 0x88776655
    Execute Command    sysbus WriteDoubleWord 0x40023C10 0
    Program F4 Fast Word With CPU    0x08000004    0x88776655
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    ${count}=    Execute Command    faultFlash WriteTraceCount
    Should Be Equal As Integers    ${count}    5
    Should Contain    ${trace}    4:4:2289526357:4
    Should Contain    ${trace}    5:4:2289526357:4

STM32F4 Fast Fault Target Captures Fresh State After Shared Baseline
    Run Repeated F4 Fast Programs
    Execute Command    sysbus WriteDoubleWord 0x08000010 0xAABBCCDD
    Execute Command    faultFlash FaultAtWordWrite 4
    Program F4 Fast Word With CPU    0x08000000    0x44332211
    ${snapshot}=    Execute Command    python "s=monitor.Machine['sysbus.faultFlash'].FaultFlashSnapshot; print(sum(int(s[16+i]) << (8*i) for i in range(4)))"
    ${preserved}=    Execute Command    sysbus ReadDoubleWord 0x08000010
    ${address}=    Execute Command    faultFlash LastFaultAddress
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    Should Be Equal As Numbers    ${snapshot}    0xAABBCCDD
    Should Be Equal As Numbers    ${preserved}    0xAABBCCDD
    Should Be Equal As Numbers    ${address}    0x08000000
    Should Contain    ${trace}    4:0:1144201745:4

STM32H7 Fast Trace Carries Reconstructed Word Width
    Create STM32H7 Fast Machine
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    sysbus WriteDoubleWord 0x52002004 0x45670123
    Execute Command    sysbus WriteDoubleWord 0x52002004 0xCDEF89AB
    Execute Command    sysbus WriteDoubleWord 0x5200200C 2
    Execute Command    sysbus WriteDoubleWord 0x08000000 0x44332211
    Execute Command    sysbus WriteDoubleWord 0x5200200C 0
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    ${value}=    Execute Command    sysbus ReadDoubleWord 0x08000000
    Should Contain    ${trace}    1:0:1144201745:4
    Should Be Equal As Numbers    ${value}    0x44332211

STM32H7 Fast PG Trace Includes Every Changed Aligned Word
    Create STM32H7 Fast Machine
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    sysbus WriteDoubleWord 0x52002004 0x45670123
    Execute Command    sysbus WriteDoubleWord 0x52002004 0xCDEF89AB
    Execute Command    sysbus WriteDoubleWord 0x08000008 0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord 0x5200200C 2
    Execute Command    sysbus WriteDoubleWord 0x08000000 0x44332211
    Execute Command    sysbus WriteDoubleWord 0x08000004 0x88776655
    # This unchanged word must not become a spurious trace event.
    Execute Command    sysbus WriteDoubleWord 0x08000008 0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord 0x5200200C 0
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    Should Contain    ${trace}    1:0:1144201745:4
    Should Contain    ${trace}    2:4:2289526357:4
    Should Not Contain    ${trace}    3:

STM32H7 Fast Warm Hook Window Counts Both Same Page Stores
    Create STM32H7 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/memory_hook_windows.py
    Execute Command    python "unlocked_hook_window('h7_fast')"

STM32H7 Fast Calibration And Live Counts Include Every Word In A Window
    Create STM32H7 Fast Machine
    Execute Command    sysbus WriteDoubleWord 0x52002004 0x45670123
    Execute Command    sysbus WriteDoubleWord 0x52002004 0xCDEF89AB
    Execute Command    sysbus WriteDoubleWord 0x5200200C 2
    Execute Command    sysbus WriteDoubleWord 0x08000000 0x44332211
    Execute Command    sysbus WriteDoubleWord 0x08000004 0x88776655
    Execute Command    sysbus WriteDoubleWord 0x5200200C 0
    ${live}=    Execute Command    faultFlash TotalWordWrites
    Execute Command    faultFlash TotalWordWrites 0
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    sysbus WriteDoubleWord 0x5200200C 2
    Execute Command    sysbus WriteDoubleWord 0x08000000 0x11223344
    Execute Command    sysbus WriteDoubleWord 0x08000004 0x55667788
    Execute Command    sysbus WriteDoubleWord 0x5200200C 0
    ${calibrated}=    Execute Command    faultFlash TotalWordWrites
    ${trace_count}=    Execute Command    faultFlash WriteTraceCount
    Log To Console    STM32H7 fast: calibrated=${calibrated}, live=${live}, trace=${trace_count}
    Should Be Equal As Integers    ${calibrated}    ${live}
    Should Be Equal As Integers    ${calibrated}    2
    Should Be Equal As Integers    ${trace_count}    2

STM32H7 Fast Counts Many CPU Words Without Tracing Or An Armed Fault
    Create STM32H7 Fast Machine
    Execute Command    faultFlash WriteTraceEnabled false
    Execute Command    sysbus WriteDoubleWord 0x52002004 0x45670123
    Execute Command    sysbus WriteDoubleWord 0x52002004 0xCDEF89AB
    # Each of 64 PG windows programs eight different aligned words.
    Execute Command    sysbus WriteDoubleWord 0x20000000 0x60022202
    Execute Command    sysbus WriteDoubleWord 0x20000004 0x600C2308
    Execute Command    sysbus WriteDoubleWord 0x20000008 0x3B013104
    Execute Command    sysbus WriteDoubleWord 0x2000000C 0x2200D1FB
    Execute Command    sysbus WriteDoubleWord 0x20000010 0x3D016002
    Execute Command    sysbus WriteDoubleWord 0x20000014 0xE7FED1F4
    Execute Command    cpu SetRegister 0 0x5200200C
    Execute Command    cpu SetRegister 1 0x08000000
    Execute Command    cpu SetRegister 4 0x11223344
    Execute Command    cpu SetRegister 5 64
    Execute Command    cpu SetRegister 13 0x24010000
    Execute Command    cpu PC 0x20000001
    Execute Command    emulation RunFor "1ms"
    ${count}=    Execute Command    faultFlash TotalWordWrites
    ${trace_count}=    Execute Command    faultFlash WriteTraceCount
    ${fault}=    Execute Command    faultFlash FaultFired
    Should Be Equal As Integers    ${count}    512
    Should Be Equal As Integers    ${trace_count}    0
    Should Be Equal    ${fault.strip()}    False

NRF52 Trace Carries Reconstructed Word Width
    Create NRF52 Fast Machine
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    sysbus WriteDoubleWord 0x4001E504 1
    Execute Command    sysbus WriteDoubleWord 0x0000C000 0x44332211
    Execute Command    sysbus WriteDoubleWord 0x4001E504 0
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    ${value}=    Execute Command    sysbus ReadDoubleWord 0x0000C000
    Should Contain    ${trace}    1:0:1144201745:4
    Should Be Equal As Numbers    ${value}    0x44332211

NRF52 Replays A Store Outside WEN Without Counting Or Cutting It
    FOR    ${trace}    ${fault}    IN    false    0    true    0    false    1
        Execute Command    mach clear
        Create NRF52 Fast Machine    cortex_m0_mapped_faultctrl.repl
        # Restore the original vector inside WEN after corrupting it outside WEN.
        # Load CONFIG, vector, corrupt value and restored value into r0..r3.
        # str r2,[r1]; movs r4,#1; str r4,[r0]; str r3,[r1];
        # movs r4,#0; str r4,[r0]; b .
        Execute Command    sysbus WriteDoubleWord 0x20000000 0x49064805
        Execute Command    sysbus WriteDoubleWord 0x20000004 0x4B074A06
        Execute Command    sysbus WriteDoubleWord 0x20000008 0x2401600A
        Execute Command    sysbus WriteDoubleWord 0x2000000C 0x600B6004
        Execute Command    sysbus WriteDoubleWord 0x20000010 0x60042400
        Execute Command    sysbus WriteDoubleWord 0x20000014 0xBF00E7FE
        Execute Command    sysbus WriteDoubleWord 0x20000018 0x4001E504
        Execute Command    sysbus WriteDoubleWord 0x2000001C 0x10000004
        Execute Command    sysbus WriteDoubleWord 0x20000020 0x10000201
        Execute Command    sysbus WriteDoubleWord 0x20000024 0x10000101
        Execute Command    sysbus WriteDoubleWord 0x10000004 0x10000101
        Execute Command    faultFlash TotalWordWrites 0
        Execute Command    faultFlash WriteTraceClear
        IF    '${trace}' == 'true'
            Execute Command    faultFlash OperationTraceFastMode true
            Execute Command    faultFlash DiffLookahead 32
        ELSE
            Execute Command    faultFlash DiffLookahead 2147483647
        END
        IF    ${fault} == 1
            Execute Command    faultFlash FaultAtWordWrite 1
            Execute Command    faultFlash TornWordMode "untouched"
        END
        Execute Command    faultFlash WriteTraceEnabled ${trace}
        Execute Command    cpu PC 0x20000001
        Execute Command    emulation RunFor "1us"
        ${count}=    Execute Command    faultFlash TotalWordWrites
        ${value}=    Execute Command    sysbus ReadDoubleWord 0x10000004
        Should Be Equal As Integers    ${count}    1
        IF    ${fault} == 0
            Should Be Equal As Numbers    ${value}    0x10000101
        ELSE
            ${live}=    Execute Command    python "c=monitor.Machine['sysbus.faultFlash']; b=c.FaultFlashSnapshot; print(sum(int(b[4+i]) << (8*i) for i in range(4)))"
            Should Be Equal    ${live.strip()}    ${replayed.strip()}
            ${address}=    Execute Command    faultFlash LastFaultAddress
            Should Be Equal As Numbers    ${address}    0x10000004
        END
        ${rows}=    Execute Command    faultFlash WriteTraceCount
        IF    '${trace}' == 'true'
            Should Be Equal As Integers    ${rows}    2
            ${record}=    Execute Command    faultFlash WriteTraceToString
            Should Contain    ${record}    store:0:0:4:268435969:4:536870920
            Should Contain    ${record}    1:4:268435713:4:0x2000000E
            # The clean loop restores its initial flash, so this is also its baseline.
            ${replayed}=    Execute Command    python "import sys; sys.path.insert(0, '${CURDIR}/../scripts'); import writeback_reconstruction as w; c=monitor.Machine['sysbus.faultFlash']; f=monitor.Machine['sysbus.flash']; es=[w.parse_write_trace_record(x) for x in c.WriteTraceToString().splitlines()]; es=[e if isinstance(e,w.PersistentStore) else e[:4] for e in es]; b,_=w.reconstruct_committed_snapshot(bytearray(f.ReadBytes(0,int(c.FlashSize))),es,[],0,int(c.FlashBaseAddress),int(c.PageSize),0,torn_word_mode='untouched'); print(sum(int(b[4+i]) << (8*i) for i in range(4)))"
        ELSE
            Should Be Equal As Integers    ${rows}    0
        END
    END

NRF52 Ready Poll Flushes Consecutive WEN Writes Without REN Toggle
    Create NRF52 Fast Machine
    Execute Command    sysbus WriteDoubleWord 0x20000000 0x49054804
    Execute Command    sysbus WriteDoubleWord 0x20000004 0x4B064A05
    Execute Command    sysbus WriteDoubleWord 0x20000008 0x680C6002
    Execute Command    sysbus WriteDoubleWord 0x2000000C 0x680C6043
    Execute Command    sysbus WriteDoubleWord 0x20000010 0xBF00E7FE
    Execute Command    sysbus WriteDoubleWord 0x20000014 0x0000C000
    Execute Command    sysbus WriteDoubleWord 0x20000018 0x4001E400
    Execute Command    sysbus WriteDoubleWord 0x2000001C 0x44332211
    Execute Command    sysbus WriteDoubleWord 0x20000020 0x88776655
    Execute Command    faultFlash WriteTraceClear
    Execute Command    faultFlash TotalWordWrites 0
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    sysbus WriteDoubleWord 0x4001E504 1
    Execute Command    cpu PC 0x20000001
    Execute Command    emulation RunFor "1us"
    ${count}=    Execute Command    faultFlash WriteTraceCount
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    Should Be Equal As Integers    ${count}    2
    # Each poll must publish the PC and call context of the preceding store.
    Should Contain    ${trace}    1:0:1144201745:4:0x20000008
    Should Contain    ${trace}    2:4:2289526357:4:0x2000000C
    ${contexts}=    Execute Command    faultFlash WriteCallContextToString
    Should Contain    ${contexts}    1:0x20000008@
    Should Contain    ${contexts}    2:0x2000000C@
    Execute Command    sysbus WriteDoubleWord 0x4001E504 2
    ${closed_count}=    Execute Command    faultFlash TotalWordWrites
    Should Be Equal As Integers    ${closed_count}    2

NRF52 Same Page Windows Count Six Programs
    Create NRF52 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
    Execute Command    python "nrf52_windows('same_page')"

NRF52 Two Page Windows Count Six Programs In Store Order
    Create NRF52 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
    Execute Command    python "nrf52_windows('two_pages', trace=True)"

NRF52 Mixed Page Windows Count Nine Programs
    Create NRF52 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
    Execute Command    python "nrf52_windows('three_same_page', trace=True)"
    Execute Command    mach clear
    Create NRF52 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
    Execute Command    python "nrf52_windows('three_same_page', per_window=True)"

NRF52 Previously Translated Windows Count Six Programs
    Create NRF52 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
    Execute Command    python "nrf52_windows('same_page', trace=True, warm=True)"

NRF52 Ready Polls Count All Six Reverse Order Programs
    Create NRF52 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
    Execute Command    python "nrf52_windows('reverse', trace=True, ready=True)"

NRF52 Mixed Observation Cuts Freeze The Second Program
    Create NRF52 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
    Execute Command    python "nrf52_windows('three_same_page', trace=True, cut=2)"

NRF52 Untraced Cuts Freeze The Second Reverse Order Program
    Create NRF52 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
    Execute Command    python "nrf52_windows('reverse', cut=2, warm=True)"

NRF52 Operation Traces Count All Six Window Programs
    Create NRF52 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
    Execute Command    python "nrf52_windows('reverse', trace=True, fast_trace=True)"

NRF52 Empty CPU Windows Avoid Three Closing Flash Scans
    FOR    ${trace}    IN    False    True
        Create NRF52 Fast Machine
        Execute Command    include @${CURDIR}/fixtures/WindowReadCounter.cs
        Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
        Execute Command    python "nrf52_empty_windows('${CURDIR}/..', ${trace})"
        Execute Command    mach clear
    END

NRF52 Cached Windows Count Nine Programs And Preserve Erases And Cuts
    Create NRF52 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
    Execute Command    python "nrf52_windows('three_same_page', cached=True)"
    Execute Command    python "nrf52_windows_after_pause()"
    Execute Command    mach clear
    Create NRF52 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
    # Three programs separated by two page erases.
    Execute Command    python "nrf52_windows('erase_between', cached=True)"
    Execute Command    mach clear
    Create NRF52 Fast Machine
    Execute Command    include @${CURDIR}/fixtures/nrf52_windows.py
    # Freeze at program four, after completing the first two-word window.
    Execute Command    python "nrf52_windows('reverse', cut=4, warm=True, cached=True)"

NRF52 Write Power Cut Stops Guest Before The Next Store
    Create NRF52 Fast Machine
    # r0 = CONFIG, r1 = flash word, r2 = SRAM marker.
    Execute Command    sysbus WriteDoubleWord 0x100 0x49064805
    Execute Command    sysbus WriteDoubleWord 0x104 0x23014A06
    # Open WEN and program 1. Closing WEN detects the cut and ends the basic block.
    Execute Command    sysbus WriteDoubleWord 0x108 0x600B6003
    Execute Command    sysbus WriteDoubleWord 0x10C 0x60042400
    Execute Command    sysbus WriteDoubleWord 0x110 0xBF00E000
    # The next basic block stores 1 in the marker, then loops.
    Execute Command    sysbus WriteDoubleWord 0x114 0xE7FE6013
    Execute Command    sysbus WriteDoubleWord 0x118 0x4001E504
    Execute Command    sysbus WriteDoubleWord 0x11C 0x0000C000
    Execute Command    sysbus WriteDoubleWord 0x120 0x20000000
    Execute Command    sysbus WriteDoubleWord 0x0000C000 0xFFFFFFFF
    Execute Command    faultFlash FaultAtWordWrite 1
    Execute Command    cpu PC 0x101
    Execute Command    emulation RunFor "10us"
    ${address}=    Execute Command    faultFlash LastFaultAddress
    ${word}=       Execute Command    sysbus ReadDoubleWord 0x0000C000
    ${marker}=     Execute Command    sysbus ReadDoubleWord 0x20000000
    Should Be Equal As Integers    ${address}    0xC000
    Should Be Equal As Integers    ${word}       0xFFFFFFFF
    Should Be Equal As Integers    ${marker}     0

NRF52 Ready Poll Stops Guest On The Second Word Of A WEN Window
    Create NRF52 Fast Machine
    # Load flash, READY and SRAM marker addresses into r0, r1 and r2.
    Execute Command    sysbus WriteDoubleWord 0x20000000 0x49074806
    Execute Command    sysbus WriteDoubleWord 0x20000004 0x23014A07
    # Store 1 in the first word and flush it by reading READY.
    Execute Command    sysbus WriteDoubleWord 0x20000008 0x680C6003
    # Store two more words. The next READY read cuts on the second word.
    Execute Command    sysbus WriteDoubleWord 0x2000000C 0x60836043
    Execute Command    sysbus WriteDoubleWord 0x20000010 0xE000680C
    # The branch after the poll starts a new block containing the marker store.
    Execute Command    sysbus WriteDoubleWord 0x20000014 0x6013BF00
    Execute Command    sysbus WriteDoubleWord 0x20000018 0xBF00E7FE
    Execute Command    sysbus WriteDoubleWord 0x2000001C 0x0000C000
    Execute Command    sysbus WriteDoubleWord 0x20000020 0x4001E400
    Execute Command    sysbus WriteDoubleWord 0x20000024 0x20000100
    Execute Command    sysbus WriteDoubleWord 0x0000C000 0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord 0x0000C004 0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord 0x0000C008 0xFFFFFFFF
    Execute Command    faultFlash FaultAtWordWrite 2
    Execute Command    sysbus WriteDoubleWord 0x4001E504 1
    Execute Command    cpu PC 0x20000001
    Execute Command    emulation RunFor "10us"
    ${count}=      Execute Command    faultFlash TotalWordWrites
    ${address}=    Execute Command    faultFlash LastFaultAddress
    ${first}=      Execute Command    sysbus ReadDoubleWord 0x0000C000
    ${second}=     Execute Command    sysbus ReadDoubleWord 0x0000C004
    ${third}=      Execute Command    sysbus ReadDoubleWord 0x0000C008
    ${marker}=     Execute Command    sysbus ReadDoubleWord 0x20000100
    Should Be Equal As Integers    ${count}      2
    Should Be Equal As Integers    ${address}    0xC004
    Should Be Equal As Integers    ${first}      1
    Should Be Equal As Integers    ${second}     0xFFFFFFFF
    Should Be Equal As Integers    ${third}      0xFFFFFFFF
    Should Be Equal As Integers    ${marker}     0

AN521 Trace Uses Canonical Aligned Post-State Words
    Create AN521 Machine
    Execute Command    sysbus WriteDoubleWord 0x10000000 0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord 0x10000004 0xFFFFFFFF
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    sysbus WriteByte 0x10400001 0x12
    Execute Command    sysbus WriteWord 0x10400002 0x3456
    Execute Command    sysbus WriteDoubleWord 0x10400004 0x789ABCDE
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    ${first}=    Execute Command    sysbus ReadDoubleWord 0x10400000
    ${second}=    Execute Command    sysbus ReadDoubleWord 0x10400004
    Should Contain    ${trace}    1:0:4294906623:4
    Should Contain    ${trace}    2:0:878056191:4
    Should Contain    ${trace}    3:4:2023406814:4
    Should Be Equal As Numbers    ${first}    0x345612FF
    Should Be Equal As Numbers    ${second}    0x789ABCDE

AN521 Mapped Write Canonicalizes Cross Word Three Byte Chunk
    Create AN521 Machine
    # Prepare a tiny Thumb loop through the direct backing alias.  Tracing is
    # enabled only after setup so these initialization writes cannot appear in
    # the observed memory-hook trace.
    Execute Command    sysbus WriteDoubleWord 0x10001000 0x49044803
    Execute Command    sysbus WriteDoubleWord 0x10001004 0xE7FE6001
    Execute Command    sysbus WriteDoubleWord 0x10001010 0x10000023
    Execute Command    sysbus WriteDoubleWord 0x10001014 0x78563412
    Execute Command    sysbus WriteDoubleWord 0x10000020 0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord 0x10000024 0xFFFFFFFF
    Execute Command    faultFlash WriteTraceClear
    Execute Command    faultFlash TotalWordWrites 0
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    cpu PC 0x10001001
    Execute Command    emulation RunFor "1us"
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    ${first}=    Execute Command    sysbus ReadDoubleWord 0x10000020
    ${second}=    Execute Command    sysbus ReadDoubleWord 0x10000024
    # The unaligned STR at +0x23 is accounted as a one-byte chunk followed by
    # a three-byte chunk. Both events use canonical aligned post-state dwords
    # so replay preserves the untouched bytes in each containing word.
    Should Contain    ${trace}    1:32:318767103:4
    Should Contain    ${trace}    2:36:4286076468:4
    Should Be Equal As Numbers    ${first}    0x12FFFFFF
    Should Be Equal As Numbers    ${second}    0xFF785634

STM32F1 Trace Carries Half-Word Width
    Create STM32F1 Machine
    # Erase page at 0x08001000 so it is 0xFFFF.
    Execute Command    sysbus WriteDoubleWord 0x40022004 0x45670123
    Execute Command    sysbus WriteDoubleWord 0x40022004 0xCDEF89AB
    Execute Command    sysbus WriteDoubleWord 0x40022010 0x00000002
    Execute Command    sysbus WriteDoubleWord 0x40022014 0x08001000
    Execute Command    sysbus WriteDoubleWord 0x40022010 0x00000042
    Execute Command    sysbus WriteDoubleWord 0x40022010 0x00000001
    # Thumb snippet in SRAM at 0x20000000:
    #   ldr r0, =0x08001000 (0x4802)
    #   ldr r1, =0xABCD     (0x4903)
    #   strh r1, [r0, #0]   (0x8001)
    #   b .                 (0xE7FE)
    Execute Command    sysbus WriteDoubleWord 0x20000000 0x49034802
    Execute Command    sysbus WriteDoubleWord 0x20000004 0xE7FE8001
    Execute Command    sysbus WriteDoubleWord 0x2000000C 0x08001000
    Execute Command    sysbus WriteDoubleWord 0x20000010 0x0000ABCD
    Execute Command    faultFlash WriteTraceClear
    Execute Command    faultFlash TotalWordWrites 0
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    cpu PC 0x20000001
    Execute Command    emulation RunFor "1us"
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    ${val}=      Execute Command    sysbus ReadWord 0x08001000
    Should Contain    ${trace}    1:4096:43981:2
    Should Be Equal As Numbers    ${val}    0xABCD

STM32L4 Trace Carries Double-Word Width
    Create STM32L4 Machine
    # Unlock and erase page 2 (offset 0x1000).
    Execute Command    sysbus WriteDoubleWord 0x40022008 0x45670123
    Execute Command    sysbus WriteDoubleWord 0x40022008 0xCDEF89AB
    Execute Command    sysbus WriteDoubleWord 0x40022014 0x00010012
    Execute Command    sysbus WriteDoubleWord 0x40022014 0x00000001
    # Thumb snippet in SRAM at 0x20000000:
    #   ldr r0, =0x08001000 (0x4802)
    #   ldr r1, =0x44332211 (0x4903)
    #   ldr r2, =0x88776655 (0x4A03)
    #   str r1, [r0, #0]    (0x6001)
    #   str r2, [r0, #4]    (0x6042)
    #   b .                 (0xE7FE)
    Execute Command    sysbus WriteDoubleWord 0x20000000 0x49034802
    Execute Command    sysbus WriteDoubleWord 0x20000004 0x60014A03
    Execute Command    sysbus WriteDoubleWord 0x20000008 0xE7FE6042
    Execute Command    sysbus WriteDoubleWord 0x2000000C 0x08001000
    Execute Command    sysbus WriteDoubleWord 0x20000010 0x44332211
    Execute Command    sysbus WriteDoubleWord 0x20000014 0x88776655
    Execute Command    faultFlash WriteTraceClear
    Execute Command    faultFlash TotalWordWrites 0
    Execute Command    faultFlash WriteTraceEnabled true
    Execute Command    cpu PC 0x20000001
    Execute Command    emulation RunFor "1us"
    ${trace}=    Execute Command    faultFlash WriteTraceToString
    ${lo}=       Execute Command    sysbus ReadDoubleWord 0x08001000
    ${hi}=       Execute Command    sysbus ReadDoubleWord 0x08001004
    Should Contain    ${trace}    1:4096:9833440827789222417:8
    Should Be Equal As Numbers    ${lo}    0x44332211
    Should Be Equal As Numbers    ${hi}    0x88776655
SPINORFlash And I2CEEPROM Emit Explicit Chunk Widths In Write Trace
    ${root}=    Set Variable    ${CURDIR}/..
    Execute Command    include "${root}/peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${root}/peripherals/FaultTracker.cs"
    Execute Command    include "${root}/peripherals/FlashTiming.cs"
    Execute Command    include "${root}/peripherals/NRF52NVMC.cs"
    Execute Command    include "${root}/peripherals/NRF52UARTE.cs"
    Execute Command    include "${root}/peripherals/TraceReplayEngine.cs"
    Execute Command    include "${root}/peripherals/SPINORFlash.cs"
    Execute Command    include "${root}/peripherals/I2CEEPROM.cs"
    Execute Command    mach create "external_nvm_trace_widths"
    Execute Command    machine LoadPlatformDescription @${root}/platforms/nrf52840_external_nvm.repl
    Execute Command    spiNor WriteTraceEnabled true
    Execute Command    i2cEeprom WriteTraceEnabled true
    # SPI NOR: WREN (0x06), then Page Program (0x02) 6 bytes at 0x000010 -> 4-byte chunk + 2-byte chunk.
    Execute Command    python "s=monitor.Machine['sysbus.spiNor']; s.Transmit(0x06); s.FinishTransmission()"
    Execute Command    python "s=monitor.Machine['sysbus.spiNor']; [s.Transmit(b) for b in (0x02, 0x00, 0x00, 0x10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66)]; s.FinishTransmission()"
    ${spi_trace}=    Execute Command    spiNor WriteTraceToString
    Should Contain    ${spi_trace}    1:16:1144201745:4
    Should Contain    ${spi_trace}    2:20:26197:2
    # I2C EEPROM: Page Write 6 bytes at 0x0020 -> 4-byte chunk + 2-byte chunk.
    Execute Command    python "e=monitor.Machine['sysbus.i2cEeprom']; e.Write([0x00, 0x20, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x77]); e.FinishTransmission()"
    ${i2c_trace}=    Execute Command    i2cEeprom WriteTraceToString
    Should Contain    ${i2c_trace}    1:32:3721182122:4
    Should Contain    ${i2c_trace}    2:36:30702:2

Native Writeback Replay Preserves FIFO Barrier And Erase Boundaries
    Create NRF52 Fast Machine
    ${writes}=    Set Variable    ${OUTPUT DIR}/native_writeback_writes.bin
    ${erases}=    Set Variable    ${OUTPUT DIR}/native_writeback_erases.bin
    Execute Command    python "import struct; f=open(r'${writes}', 'wb'); f.write(b''.join(struct.pack('<III', *row) for row in ((1,0,0x11111111),(2,4,0x22222222),(3,8,0x33333333),(4,12,0x44444444),(5,16,0x55555555),(6,20,0x66666666)))); f.close()"
    Execute Command    python "import struct; f=open(r'${erases}', 'wb'); f.write(struct.pack('<III', 3, 4, 8)); f.close()"
    Execute Command    sysbus WriteDoubleWord 0x0000C000 0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord 0x0000C004 0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord 0x0000C008 0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord 0x0000C00C 0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord 0x0000C010 0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord 0x0000C014 0xFFFFFFFF
    Execute Command    python "import System; e=monitor.Machine['sysbus.trace_replay']; b=System.Array.CreateInstance(System.UInt32,1); b[0]=0x0000C010; n=e.ReplayWriteback(r'${writes}',r'${erases}',6,16,0xFF,2,False,b,True); assert int(n)==3; assert e.LastFaultEncountered and int(e.LastFaultAddress)==0x0000C014; assert int(e.LastFaultWordValue)==0; assert int(e.LastWritebackDiscarded)==0; assert len(e.LastWritebackPending)==0; ev=list(e.LastWritebackEvents); assert len(ev)==2; assert str(ev[0].Trigger)=='capacity' and int(ev[0].WriteIndex)==1 and int(ev[0].Address)==0x0000C000 and int(ev[0].FlushedCount)==1; assert str(ev[1].Trigger)=='address' and int(ev[1].WriteIndex)==5 and int(ev[1].Address)==0x0000C010 and int(ev[1].FlushedCount)==2"
    ${word0}=    Execute Command    sysbus ReadDoubleWord 0x0000C000
    ${word1}=    Execute Command    sysbus ReadDoubleWord 0x0000C004
    ${word2}=    Execute Command    sysbus ReadDoubleWord 0x0000C008
    ${word3}=    Execute Command    sysbus ReadDoubleWord 0x0000C00C
    ${word4}=    Execute Command    sysbus ReadDoubleWord 0x0000C010
    ${word5}=    Execute Command    sysbus ReadDoubleWord 0x0000C014
    Should Be Equal As Numbers    ${word0}    0x11111111
    Should Be Equal As Numbers    ${word1}    0xFFFFFFFF
    Should Be Equal As Numbers    ${word2}    0xFFFFFFFF
    Should Be Equal As Numbers    ${word3}    0x44444444
    Should Be Equal As Numbers    ${word4}    0x55555555
    Should Be Equal As Numbers    ${word5}    0xFFFFFFFF

Native Writeback Capacity Zero Commits Every Pre-Fault Write
    Create NRF52 Fast Machine
    ${writes}=    Set Variable    ${OUTPUT DIR}/native_writeback_capacity_zero.bin
    Execute Command    python "import struct; f=open(r'${writes}', 'wb'); f.write(b''.join(struct.pack('<III', *row) for row in ((1,0,0x11111111),(2,4,0x22222222),(3,8,0x33333333)))); f.close()"
    Execute Command    python "import System; e=monitor.Machine['sysbus.trace_replay']; b=System.Array.CreateInstance(System.UInt32,0); n=e.ReplayWriteback(r'${writes}','',3,16,0xFF,0,False,b,True); assert int(n)==2; assert e.LastFaultEncountered; assert int(e.LastWritebackDiscarded)==0; assert len(e.LastWritebackPending)==0; assert [str(x.Trigger) for x in e.LastWritebackEvents]==['capacity','capacity']"
    ${word0}=    Execute Command    sysbus ReadDoubleWord 0x0000C000
    ${word1}=    Execute Command    sysbus ReadDoubleWord 0x0000C004
    ${word2}=    Execute Command    sysbus ReadDoubleWord 0x0000C008
    Should Be Equal As Numbers    ${word0}    0x11111111
    Should Be Equal As Numbers    ${word1}    0x22222222
    Should Be Equal As Numbers    ${word2}    0x00000000
    Execute Command    python "e=monitor.Machine['sysbus.trace_replay']; e.Replay(r'${writes}',2); assert len(e.LastWritebackPending)==0 and len(e.LastWritebackEvents)==0 and int(e.LastWritebackDiscarded)==0"

Native Writeback Rejects Malformed And Sparse-Boundary Input Safely
    Create NRF52 Fast Machine
    ${bad_length}=    Set Variable    ${OUTPUT DIR}/native_writeback_bad_length.bin
    ${bad_order}=    Set Variable    ${OUTPUT DIR}/native_writeback_bad_order.bin
    ${sparse}=    Set Variable    ${OUTPUT DIR}/native_writeback_sparse.bin
    ${late_erase}=    Set Variable    ${OUTPUT DIR}/native_writeback_late_erase.bin
    Execute Command    python "f=open(r'${bad_length}', 'wb'); f.write(b'bad'); f.close()"
    Execute Command    python "import struct; f=open(r'${bad_order}', 'wb'); f.write(struct.pack('<IIIIII',2,0,1,1,4,2)); f.close()"
    Execute Command    python "import struct; f=open(r'${sparse}', 'wb'); f.write(struct.pack('<IIIIII',1,0,0x11111111,100,4,0x22222222)); f.close()"
    Execute Command    python "import struct; f=open(r'${late_erase}', 'wb'); f.write(struct.pack('<III',50,0,4)); f.close()"
    Execute Command    sysbus WriteDoubleWord 0x0000C000 0xAABBCCDD
    Run Keyword And Expect Error    *    Execute Command    python "import System; e=monitor.Machine['sysbus.trace_replay']; b=System.Array.CreateInstance(System.UInt32,0); e.ReplayWriteback(r'${bad_length}','',2,16,0xFF,1,False,b,True)"
    Execute Command    python "e=monitor.Machine['sysbus.trace_replay']; assert not e.LastFaultEncountered and int(e.LastWritesApplied)==0 and int(e.LastWritebackDiscarded)==0 and len(e.LastWritebackPending)==0 and len(e.LastWritebackEvents)==0"
    Run Keyword And Expect Error    *    Execute Command    python "import System; e=monitor.Machine['sysbus.trace_replay']; b=System.Array.CreateInstance(System.UInt32,0); e.ReplayWriteback(r'${bad_order}','',3,16,0xFF,1,False,b,True)"
    ${unchanged}=    Execute Command    sysbus ReadDoubleWord 0x0000C000
    Should Be Equal As Numbers    ${unchanged}    0xAABBCCDD
    Execute Command    python "import System; e=monitor.Machine['sysbus.trace_replay']; b=System.Array.CreateInstance(System.UInt32,0); n=e.ReplayWriteback(r'${sparse}',r'${late_erase}',2,16,0xFF,1,False,b,True); assert int(n)==0; assert not e.LastFaultEncountered; assert int(e.LastWritebackDiscarded)==1"
    ${late_erase_unchanged}=    Execute Command    sysbus ReadDoubleWord 0x0000C000
    Should Be Equal As Numbers    ${late_erase_unchanged}    0xAABBCCDD

Native Writeback Erase Flushes All Pending Writes Before Erase
    Create NRF52 Fast Machine
    ${writes}=    Set Variable    ${OUTPUT DIR}/native_writeback_erase_flush_writes.bin
    ${erases}=    Set Variable    ${OUTPUT DIR}/native_writeback_erase_flush_erases.bin
    Execute Command    python "import struct; f=open(r'${writes}', 'wb'); f.write(b''.join(struct.pack('<III', *row) for row in ((1,0,0x11111111),(2,8,0x22222222),(3,12,0x33333333)))); f.close()"
    Execute Command    python "import struct; f=open(r'${erases}', 'wb'); f.write(struct.pack('<III', 2, 0, 4)); f.close()"
    Execute Command    python "import System; e=monitor.Machine['sysbus.trace_replay']; b=System.Array.CreateInstance(System.UInt32,0); n=e.ReplayWriteback(r'${writes}',r'${erases}',3,16,0xFF,8,True,b,True); assert int(n)==2; assert e.LastFaultEncountered and int(e.LastFaultAddress)==0x0000C00C; assert int(e.LastWritebackDiscarded)==0; assert len(e.LastWritebackPending)==0; ev=list(e.LastWritebackEvents); assert len(ev)==1; assert str(ev[0].Trigger)=='erase_flush' and int(ev[0].WriteIndex)==2 and int(ev[0].Address)==0x0000C000 and int(ev[0].FlushedCount)==2"
    ${erased}=    Execute Command    sysbus ReadDoubleWord 0x0000C000
    ${persisted}=    Execute Command    sysbus ReadDoubleWord 0x0000C008
    ${interrupted}=    Execute Command    sysbus ReadDoubleWord 0x0000C00C
    Should Be Equal As Numbers    ${erased}    0xFFFFFFFF
    Should Be Equal As Numbers    ${persisted}    0x22222222
    Should Be Equal As Numbers    ${interrupted}    0x00000000
