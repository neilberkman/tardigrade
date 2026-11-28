*** Variables ***
${PERIPHERALS}    ${CURDIR}/../peripherals

*** Keywords ***
Create Wear Test Machine
    Execute Command    include "${PERIPHERALS}/ITardigradeFaultInjectable.cs"
    Execute Command    include "${PERIPHERALS}/FlashTiming.cs"
    Execute Command    include "${PERIPHERALS}/NVMemoryController.cs"
    Execute Command    include "${PERIPHERALS}/FaultTracker.cs"
    Execute Command    mach create

Read Equals
    [Arguments]    ${command}    ${expected}
    ${raw}=    Execute Command    ${command}
    Should Be Equal As Integers    ${raw.strip()}    ${expected}

CFI Erase
    [Arguments]    ${address}
    Execute Command    sysbus WriteDoubleWord ${address} 0x20
    Execute Command    sysbus WriteDoubleWord ${address} 0xd0

*** Test Cases ***
NOR Wear Persists Across Reset And Sets Operation Status
    Create Wear Test Machine
    Execute Command    include "${PERIPHERALS}/CFIFlash.cs"
    Execute Command    machine LoadPlatformDescriptionFromString "nor: Tardigrade.CFIFlash @ sysbus 0x04000000 { size: 0x40000 }"
    Execute Command    python "nor=monitor.Machine['sysbus.nor']; wear=nor.Wear; wear.Configure(1, 9)"
    CFI Erase    0x04000000
    Read Equals    sysbus ReadDoubleWord 0x04000000    0x80
    Execute Command    nor Reset
    CFI Erase    0x04000000
    Read Equals    sysbus ReadDoubleWord 0x04000000    0xa0
    Execute Command    sysbus WriteDoubleWord 0x04000000 0x50
    ${before}=    Execute Command    sysbus ReadDoubleWord 0x04000000
    Should Be True    int($before.strip(), 0).bit_count() == 31
    Execute Command    sysbus WriteDoubleWord 0x04000000 0x40
    Execute Command    sysbus WriteDoubleWord 0x04000000 0
    Read Equals    sysbus ReadDoubleWord 0x04000000    0x90
    Execute Command    sysbus WriteDoubleWord 0x04000000 0xff
    Read Equals    sysbus ReadDoubleWord 0x04000000    ${before.strip()}
    CFI Erase    0x04020000
    Read Equals    sysbus ReadDoubleWord 0x04020000    0x90
    Execute Command    sysbus WriteDoubleWord 0x04020000 0xff
    Read Equals    sysbus ReadDoubleWord 0x04020000    0xffffffff
    ${counts}=    Execute Command    python "print(wear.CountsToString())"
    Should Contain    ${counts}    0,131072,0,2
    Should Contain    ${counts}    131072,131072,0,1

Mapped Flash Reports Wear Status When Error Interrupts Are Enabled
    Create Wear Test Machine
    Execute Command    include "${PERIPHERALS}/STM32F4FlashController.cs"
    Execute Command    machine LoadPlatformDescriptionFromString "flash: Memory.MappedMemory @ sysbus 0x08000000 { size: 0x100000 }"
    Execute Command    machine LoadPlatformDescriptionFromString "ctl: Miscellaneous.STM32F4FlashController @ sysbus 0x40023800 { Flash: flash; FlashBaseAddress: 0x08000000; FlashSize: 0x100000 }"
    Execute Command    python "wear=monitor.Machine['sysbus.ctl'].Wear; wear.Configure(1, 9)"
    Execute Command    sysbus WriteDoubleWord 0x40023c04 0x45670123
    Execute Command    sysbus WriteDoubleWord 0x40023c04 0xcdef89ab
    Execute Command    sysbus WriteDoubleWord 0x40023c10 0x02010002
    Read Equals    sysbus ReadDoubleWord 0x40023c0c    0
    Execute Command    sysbus WriteDoubleWord 0x40023c10 0x02010002
    Read Equals    sysbus ReadDoubleWord 0x40023c0c    2
    Execute Command    sysbus WriteDoubleWord 0x40023c0c 2
    Read Equals    sysbus ReadDoubleWord 0x40023c0c    0
    Execute Command    sysbus WriteDoubleWord 0x40023c10 0x00010002
    Read Equals    sysbus ReadDoubleWord 0x40023c0c    0
    ${counts}=    Execute Command    python "print(wear.CountsToString())"
    Should Contain    ${counts}    0,16384,0,3

Count Mode Keeps Erase Data And Does Not Reuse Fault Counters
    Create Wear Test Machine
    Execute Command    machine LoadPlatformDescriptionFromString "nvm: Memory.NVMemory @ sysbus 0x10000000 { size: 8192; EraseFill: 0xff }"
    Execute Command    python "nvm=monitor.Machine['sysbus.nvm']; wear=nvm.Wear; wear.Configure(0, 12)"
    Execute Command    nvm EraseSector 0 4096
    Execute Command    nvm TotalPageErases 0
    Execute Command    nvm Reset
    Execute Command    nvm EraseSector 0 4096
    Read Equals    sysbus ReadDoubleWord 0x10000000    0xffffffff
    Read Equals    python "print(wear.EraseFailures)"    0
    ${counts}=    Execute Command    python "print(wear.CountsToString())"
    Should Contain    ${counts}    0,4096,0,2
