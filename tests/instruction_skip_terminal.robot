*** Settings ***
Library    OperatingSystem
Library    Process

*** Variables ***
${ROOT}    ${CURDIR}/..
${ARTIFACTS}    ${ROOT}/results/ci_artifacts

*** Keywords ***
Observe Patched Return
    [Arguments]    ${core}    ${kind}
    Create Directory    ${ARTIFACTS}
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString 'cpu: CPU.CortexM @ sysbus { cpuType: "${core}"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0 { size: 0x1000 }; sram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x4000 }'
    Execute Command    logFile "${ARTIFACTS}/${kind}.log" true
    Execute Command    include @${ROOT}/tests/fixtures/instruction_skip_terminal/probe.py
    ${start}=    Evaluate    time.monotonic()    modules=time
    Execute Command    python "probe_terminal('${ROOT}', '${kind}')"
    ${elapsed}=    Evaluate    time.monotonic() - $start    modules=time
    Should Be True    ${elapsed} < 9.0    Fetch observation must finish far below the 90s wall limit
    ${bytes}=    Get File Size    ${ARTIFACTS}/${kind}.log
    Should Be True    ${bytes} < 32768    Retry warnings must not flood the emulator log
    ${log}=    Get File    ${ARTIFACTS}/${kind}.log
    ${fetch_lines}=    Evaluate    $log.count('Trying to execute code outside')
    ${read_lines}=    Evaluate    $log.count('non existing peripheral')
    Should Be True    1 <= ${fetch_lines} <= 4
    Should Be True    1 <= ${read_lines} <= 4
    ${status}=    Get File    ${ARTIFACTS}/${kind}.json
    Log    ${status}

Observe Skipped Return Before Priority Write
    [Arguments]    ${address}    ${opcode}
    Create Directory    ${ARTIFACTS}
    Execute Command    mach create
    Execute Command    machine LoadPlatformDescriptionFromString 'cpu: CPU.CortexM @ sysbus { cpuType: "cortex-m0+"; nvic: nvic }; nvic: IRQControllers.NVIC @ sysbus 0xE000E000 { -> cpu@0 }; boot: Memory.MappedMemory @ sysbus 0 { size: 0x1000 }; sram: Memory.MappedMemory @ sysbus 0x20000000 { size: 0x4000 }'
    Execute Command    include @${ROOT}/tests/fixtures/instruction_skip_terminal/probe.py
    Execute Command    python "probe_nvic_priority_write('${ROOT}', ${address}, ${opcode})"

*** Test Cases ***
Cortex M0 Plus Skipped Stack Release Stops Inside Its First Slice
    [Timeout]    100s
    Observe Patched Return    cortex-m0+    stack_return

Cortex M0 Plus Skipped Return Stops Invalid NVIC Priority Stores
    [Timeout]    100s
    [Template]    Observe Skipped Return Before Priority Write
    0xe000e608    0x6011
    0xe000e609    0x7011
    0xe000e60a    0x8011
    0xe000e7ec    0x6011
    0xe000e400    0x6011

Cortex M4 Skipped Pop Stops At The Literal Branch
    [Timeout]    100s
    Observe Patched Return    cortex-m4    literal_branch
