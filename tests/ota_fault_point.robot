*** Settings ***
Library    OperatingSystem
Library    ../scripts/elf_symbols.py
Library    ../scripts/robot_command.py

*** Variables ***
${ROOT}                        ${CURDIR}/..
${FAULT_AT}                    0
${RESULT_FILE}                 /tmp/ota_fault_point.json
${PLATFORM_REPL}               ${ROOT}/platforms/cortex_m0_nvm.repl
${RUNTIME_MODE}                true
${CALIBRATION_MODE}            false
${EVALUATION_MODE}             execute
${EMULATION_ADVANCE_IMMEDIATELY}    true
${BOOTLOADER_ELF}              ${EMPTY}
${BOOTLOADER_ENTRY}            0x10000000
${SRAM_START}                  0x20000000
${SRAM_END}                    0x20020000
${WRITE_GRANULARITY}           8
${BACKEND_BUS_BASE}            ${EMPTY}
${BACKEND_BUS_SIZE}            ${EMPTY}
${RUN_DURATION}                0.005
${INSTRUCTION_SKIP_CONTROL_B64}    ${EMPTY}
${MAX_STEP_LIMIT}              0
${MAX_WRITES_CAP}              512
${SLOT_EXEC_BASE}              0x10000000
${SLOT_EXEC_SIZE}              0x38000
${SLOT_STAGING_BASE}           0x10038000
${SLOT_STAGING_SIZE}           0x38000
${SLOT_TERTIARY_BASE}          ${EMPTY}
${SLOT_TERTIARY_SIZE}          ${EMPTY}
${SLOT_RECOVERY_BASE}          ${EMPTY}
${SLOT_RECOVERY_SIZE}          ${EMPTY}
${IMAGE_EXEC}                  ${EMPTY}
${IMAGE_STAGING}               ${EMPTY}
${IMAGE_TERTIARY}              ${EMPTY}
${IMAGE_RECOVERY}              ${EMPTY}
${IMAGE_EXEC_LOAD_ADDR}        ${SLOT_EXEC_BASE}
${IMAGE_STAGING_LOAD_ADDR}     ${SLOT_STAGING_BASE}
${IMAGE_TERTIARY_LOAD_ADDR}    ${SLOT_TERTIARY_BASE}
${IMAGE_RECOVERY_LOAD_ADDR}    ${SLOT_RECOVERY_BASE}
${PRE_BOOT_STATE_BIN}          ${EMPTY}
${UPDATE_SEQUENCE_FILE}        ${EMPTY}
${SETUP_SCRIPT}                ${EMPTY}
${NOTICE_DIR}                  ${EMPTY}
${SETUP_PHASES}                ${EMPTY}
${SETUP_ON_RECOVERY}           true
${PROFILE_REPO_ROOT}           ${EMPTY}
${STIMULUS_REQUIRE_COMPLETION}    false
${BOUNDARY_SETUP_ENV}         ${EMPTY}
${BOUNDARY_VALUE}             ${EMPTY}
${BOUNDARY_DURABLE_STATE_FILE}    ${EMPTY}
${BOUNDARY_PHASE}             ${EMPTY}
${BOUNDARY_ACCEPTANCE}        ${EMPTY}
${SUCCESS_VTOR_SLOT}           exec
${SUCCESS_VECTOR_OFFSET}       0
${SUCCESS_PC_SLOT}             ${EMPTY}
${SUCCESS_MARKER_ADDR}         0
${SUCCESS_MARKER_VALUE}        0
${MAX_RESET_VECTOR_OFFSET}     ${EMPTY}
${RESIDUAL_IMAGE_SLOT}         ${EMPTY}
${RESIDUAL_IMAGE_PRIOR}        ${EMPTY}
${RESIDUAL_IMAGE_FILL}         ${EMPTY}
${FAULT_POINTS_CSV}            ${EMPTY}
${IMAGE_STAGING_PATH}          ${EMPTY}
${IMAGE_EXEC_PATH}             ${EMPTY}
${IMAGE_TERTIARY_PATH}         ${EMPTY}
${IMAGE_RECOVERY_PATH}         ${EMPTY}
${TRACE_FILE}                  ${EMPTY}
${PROGRAM_TRACE_FILE}          ${EMPTY}
${ERASE_TRACE_FILE}            ${EMPTY}
${TRACE_FILE_BIN}              ${EMPTY}
${ERASE_TRACE_FILE_BIN}        ${EMPTY}
${FAULT_TYPES}                 write
${FAULT_TYPE_CSV}              ${EMPTY}
${BOOT_CYCLES}                 1
${VTOR_SETTLE_ITERS}           0
${TRACKING_START_ADDRESS}      0
${RECOVERY_TRACKING_START_ADDRESS}    ${EMPTY}
${MRAM_TORN_WORD}              half
${MRAM_TORN_WORD_SEED}         0
${MRAM_TORN_WORD_CHOICES}      ${EMPTY}
${MRAM_TORN_WORD_ADJACENT}     false
${TORN_WORD}                   fixed
${TORN_WORD_SEED}              0
${TORN_WORD_CHOICES}           ${EMPTY}
${TORN_WORD_EXPLICIT}          false
${TORN_WORD_POINT_MODES_B64}   ${EMPTY}
${TORN_WORD_POINT_MODES_FILE}  ${EMPTY}
${REQUIRE_TRACE_REPLAY}        false
${MARGINAL_OPERATIONS_B64}     ${EMPTY}
${INCLUDE_ERASE_FAULT_POINTS}    false
${TRACE_REPLAY_CROSS_CHECK_EVERY}    100
${REPORT_UNCORRECTABLE_MARKS}    false
${TRACE_REPLAY_CROSS_CHECK_CUTS_B64}    ${EMPTY}
${HEURISTIC_TRACE_REQUIRED}    false
${CALIBRATION_TRACE_REQUIRED}  false
${CALIBRATION_STOP_ADDRESS}    ${EMPTY}
${CALIBRATION_STOP_ON_SUCCESS}    false
${SUCCESS_TERMINAL_AFTER_RESET}    false
${SUCCESS_ALLOW_FAULT_AFTER_SUCCESS}    false
${CALIBRATION_TIME_SLICE}      ${EMPTY}
${PHASE1_TIME_SLICE}           ${EMPTY}
${PHASE2_TIME_SLICE}           ${EMPTY}
${PHASE1_WALL_TIMEOUT_S}       ${EMPTY}
${PHASE2_WALL_TIMEOUT_S}       30
${POINT_BUDGET_S}              ${EMPTY}
${POINT_BUDGET_LABEL}          ${EMPTY}
${RUNFOR_WATCHDOG_TIMEOUT_S}   300
${TEST_RUNFOR_ERROR_LABEL}     ${EMPTY}
${FAULT_HANDLER_EARLY_STOP_B64}    ${EMPTY}
${SKIP_FOLLOWUP_ON_TERMINAL_FAULT}    false
${BOOT_CYCLE_HOOK_SKIP_ON_TERMINAL_FAULT}    false
${MACHINE_PROPERTIES_B64}        ${EMPTY}
${STIMULUS_EARLY_STOP_B64}       ${EMPTY}
${VOLATILE_REGIONS_B64}        ${EMPTY}
${VOLATILE_REGIONS_AUTO}       false
${RETAINED_REGIONS_B64}        ${EMPTY}
${PERSISTENT_RANGES_B64}       ${EMPTY}
${BOOTLOADER_REGION_BASE}      ${EMPTY}
${BOOTLOADER_REGION_SIZE}      ${EMPTY}
${VBAT_PRESENT}                ${EMPTY}
${ZERO_POINT_EXECUTE_CONTROL}  false
${BOOT_CYCLE_HOOK}            ${EMPTY}
${CONFIRM_CYCLE_ENABLED}      false
${CONFIRM_CYCLE_FUNCTION}     ${EMPTY}
${CONFIRM_CYCLE_ASSERTIONS}   ${EMPTY}
${CONFIRM_CYCLE_RATCHET_VERSION}    ${EMPTY}
${FIRMWARE_RESET_SYMBOL}      ${EMPTY}
${STIMULUS_TICK_COUNTER_SYMBOL}      ${EMPTY}
${STIMULUS_SCHEDULER_STATE_SYMBOL}   ${EMPTY}
${SETUP_ONCE_PER_MACHINE}     false
${EXPECTED_ROLLBACK_AT_CYCLE}    ${EMPTY}
${SUCCESS_IMAGE_HASH}          false
${SUCCESS_IMAGE_HASH_SLOT}     ${EMPTY}
${IMAGE_HASH_EXTENTS}          ${EMPTY}
${IMAGE_EXEC_SHA256}           ${EMPTY}
${IMAGE_STAGING_SHA256}        ${EMPTY}
${EXPECTED_EXEC_SHA256}        ${EMPTY}
${PREVIOUS_IMAGE_SHA256}        ${EMPTY}
${EXPECTED_IMAGE_NAME}         ${EMPTY}
${ALLOWED_IMAGE_HASHES_B64}    ${EMPTY}
${APPROVED_IMAGE_RUNNING_B64}    ${EMPTY}
${IMAGE_PAD_BYTE}              ${EMPTY}
${MEMORY_ERASE_FILL}           ${EMPTY}
${SUCCESS_OTADATA_EXPECT}      ${EMPTY}
${SUCCESS_OTADATA_EXPECT_SCOPE}    always
${SUCCESS_CHECKS_B64}         ${EMPTY}
${METADATA_DELTA_FIELDS}     ${EMPTY}
${SECURITY_ANTI_ROLLBACK}      false
${STATE_PROBE}                 ${EMPTY}
${HASH_BYPASS_SYMBOLS}         ${EMPTY}
${PROGRESS_STALL_TIMEOUT_S}    5
${PROGRESS_STALL_TIMEOUT_CONFIGURED}    false
${NO_BOOT_ZERO_WRITE_SLICES}  10
${NO_BOOT_MIN_EMULATED_S}     0.1
${SWEEP_DIFF_LOOKAHEAD}       2147483647
${EXPECT_CONTROL_OUTCOME}      ${EMPTY}
${POSTMORTEM_DUMP_NO_BOOT}     true
${POSTMORTEM_DUMP_HEADER_BYTES}    4096
${POSTMORTEM_DUMP_TRAILER_BYTES}    4096
${POSTMORTEM_LAYOUT_B64}       ${EMPTY}
${RESUME_TRACE_NO_BOOT}        true
${RESUME_TRACE_MAX_OPS}        1024
${RESUME_TRACE_TIME_SLICE}     0.02
${RESUME_TRACE_WALL_TIMEOUT_S}    30
${EXTRA_PERIPHERALS}           ${EMPTY}
${PERIPHERAL_SOURCES}          ${EMPTY}
${PERIPHERAL_CACHE_DIR}        ${EMPTY}
${PERIPHERAL_CACHE_ENABLED}    true
${PERIPHERAL_COMPILER_OPTIONS}    ${EMPTY}
${WATCHDOG_FREQUENCY}          ${EMPTY}
${FLASH_BACKEND}               ${EMPTY}
${FLASH_TIMING}                ${EMPTY}
${FLASH_TIMING_PROBE}          false
${FLASH_TIMING_PHASE_WALL_S}   0
${FLASH_WEAR_B64}              ${EMPTY}
${WORD_WEAR}                   ${EMPTY}
${NVM_CONTROLLER}              ${EMPTY}
${BOOT_REGISTER_PRE_WRITES}    ${EMPTY}
${BOOT_REGISTERS}              ${EMPTY}
${RESET_MODE}                  warm
${ENABLE_MACHINE_SNAPSHOTS}    false
${PHASE2_FAULT_ENABLED}        false
${PHASE2_FAULT_MAX_POINTS}     0
${PHASE2_STATE_SEARCH_B64}     ${EMPTY}
${PHASE2_STATE_SEARCH_FILE}    ${EMPTY}
${CHAIN_CORPUS_FILE}           ${EMPTY}
${RECOVERY_SYMBOLS_B64}        ${EMPTY}
${RECOVERY_SYMBOLS_FILE}       ${EMPTY}
${STATE_SEARCH_CHECKPOINT}     ${EMPTY}
${STATE_SEARCH_RESUME}         ${EMPTY}
${STATE_SEARCH_PARTIAL_REPORT}    ${EMPTY}
${STATE_SEARCH_GUARD_TIMEOUT_S}    0
${STATE_SEARCH_WORKER_DIR}     ${EMPTY}
${AUDIT_SESSION_DIR}           ${EMPTY}
${RECOVERY_COVERAGE_B64}       ${EMPTY}
${RECOVERY_COVERAGE_FILE}      ${EMPTY}
${SYMBOLS_ELF}                 ${EMPTY}
${FIRMWARE_ELF}                ${EMPTY}
${ELF_SYMBOLS_B64}             ${EMPTY}
${ELF_SYMBOLS_FILE}            ${EMPTY}
${SETUP_ARGS_B64}              ${EMPTY}
${SETUP_ARGS_FILE}             ${EMPTY}
${STIMULUS_FRAMES_B64}         ${EMPTY}
${STIMULUS_FRAMES_FILE}        ${EMPTY}
${STATE_PROBE_CONFIG_B64}      ${EMPTY}
${STATE_PROBE_CONFIG_FILE}     ${EMPTY}
${SUCCESS_CRITERIA_OVERRIDES}    ${EMPTY}
${SUCCESS_CRITERIA_OVERRIDES_FILE}    ${EMPTY}
${OTP_PERIPHERAL}              ${EMPTY}
${NVS_REGION_ADDR}             ${EMPTY}
${NVS_REGION_SIZE}             ${EMPTY}
${NVS_REGION_SNAPSHOT}         ${EMPTY}
${NVS_CORRUPTION_MODES}        ${EMPTY}
${NVS_CORRUPTION_SEED}         0
${NVS_CORRUPTION_VARIANTS_B64}    ${EMPTY}
${I2C_FAULT_PERIPHERAL}        ${EMPTY}
${INSTRUCTION_SKIP_REGIONS}    ${EMPTY}
${INSTRUCTION_SKIP_COUNT}      1
${VERIFICATION_PROBES}         ${EMPTY}
${FUNCTION_RETURN_PROBES}      ${EMPTY}
${TERMINAL_ERROR_PATHS_B64}    ${EMPTY}
${TERMINAL_ERROR_SNAPSHOT_HASH}    ${EMPTY}
${TERMINAL_ERROR_ARTIFACT_HASH}    ${EMPTY}
${RC_INJECTION_SYMBOLS}        flash_area_write
${RC_INJECTION_RETURN_VALUE}   4294967291
${RC_INJECTION_RETURN_REGISTER}    0
${RC_INJECTION_REQUIRE_APPLIED}    true
${READ_FAULT_REGIONS}          ${EMPTY}
${READ_FAULT_BIT_FLIPS}        0
${READ_FAULT_PROBABILITY}      1.0
${READ_FAULT_SEED}             0
${DURABILITY_MODEL}            direct
${WRITEBACK_BUFFER_CAPACITY}   auto
${WRITEBACK_BARRIERS}          ${EMPTY}
${WRITEBACK_ERASE_FLUSHES}     false
${DEBUG_MODE}                  false
${DEBUG_STOP_AT}               recovery-reset
${DEBUG_GDB_PORT}              3333
${DEBUG_READY_FILE}            ${EMPTY}
${DEBUG_TIMEOUT_S}             300
${DEBUG_EXPECTED_STATE_ID}     ${EMPTY}
${DEBUG_EXPECTED_STATE_FILE}    ${EMPTY}
${DEBUG_STATE_SEARCH_GATED}    false
${HOST_LAUNCH_EPOCH_S}         ${EMPTY}
${TEST_TIMEOUT}                2 minutes

*** Keywords ***
Load Runtime Scenario
    [Documentation]    Profile-driven runtime scenario: load peripheral, platform, ELF, and seed images.
    Should Not Be Empty    ${BOOTLOADER_ELF}    BOOTLOADER_ELF is required
    IF    '${PERIPHERAL_SOURCES}' != ''
        Load Resolved Peripherals
    ELSE
        Load Default Bundled Peripherals
        Run Keyword If    '${EXTRA_PERIPHERALS}' != ''    Load Extra Peripherals
    END
    Execute Command    mach create
    Run Keyword If    '${EVALUATION_MODE}' == 'execute'    Execute Command    emulation SetGlobalAdvanceImmediately ${EMULATION_ADVANCE_IMMEDIATELY}
    Execute Command    machine LoadPlatformDescription @${PLATFORM_REPL}
    Run Keyword If    '${WATCHDOG_FREQUENCY}' != ''    Execute Command    watchdogNs ClockFrequency ${WATCHDOG_FREQUENCY}
    Execute Command    python "import sys; sys.path.insert(0, r'${ROOT}/scripts'); from storage_provisioning import load_binary, load_elf, prepare_storage_provisioning; bus=monitor.Machine.SystemBus; observed_image_loads=set(); prepare_storage_provisioning(monitor, '${FLASH_BACKEND}', '${NVM_CONTROLLER}', '${OTP_PERIPHERAL}', '${I2C_FAULT_PERIPHERAL}')"
    Load Slot Image    exec       ${IMAGE_EXEC}        ${IMAGE_EXEC_LOAD_ADDR}
    Load Slot Image    staging    ${IMAGE_STAGING}     ${IMAGE_STAGING_LOAD_ADDR}
    Load Slot Image    tertiary   ${IMAGE_TERTIARY}    ${IMAGE_TERTIARY_LOAD_ADDR}
    Load Slot Image    recovery   ${IMAGE_RECOVERY}    ${IMAGE_RECOVERY_LOAD_ADDR}
    Execute Command    python "load_elf(monitor, r'${BOOTLOADER_ELF}'); observed_image_loads.add(('bootloader', r'${BOOTLOADER_ELF}', None))"

Load Resolved Peripherals
    [Documentation]    Compile or load a cached assembly for only the resolved peripheral sources.
    Execute Command    $peripheral_sources_csv="${PERIPHERAL_SOURCES}"
    Execute Command    $peripheral_cache_dir="${PERIPHERAL_CACHE_DIR}"
    Execute Command    $peripheral_cache_enabled="${PERIPHERAL_CACHE_ENABLED}"
    Execute Command    $peripheral_compiler_options="${PERIPHERAL_COMPILER_OPTIONS}"
    ${peripheral_status}=    Execute Command    include "${ROOT}/scripts/load_peripherals.py"
    Log    ${peripheral_status}    console=True
    Should Contain    ${peripheral_status}    [tardigrade-peripherals]

Load Default Bundled Peripherals
    [Documentation]    Fallback path for standalone Robot invocations without resolved PERIPHERAL_SOURCES.
    Execute Command    include "${ROOT}/peripherals/ITardigradeFaultInjectable.cs"
    Execute Command    include "${ROOT}/peripherals/FlashTiming.cs"
    Execute Command    include "${ROOT}/peripherals/NVMemoryController.cs"
    Execute Command    include "${ROOT}/peripherals/GenericNvmController.cs"
    Execute Command    include "${ROOT}/peripherals/FaultTracker.cs"
    Execute Command    include "${ROOT}/peripherals/CFIFlash.cs"
    Execute Command    include "${ROOT}/peripherals/MappedMRAMTracker.cs"
    Execute Command    include "${ROOT}/peripherals/CustomMemoryFaultTracker.cs"
    Execute Command    include "${ROOT}/peripherals/An521NvmInterceptor.cs"
    Execute Command    include "${ROOT}/peripherals/NRF52NVMC.cs"
    Execute Command    include "${ROOT}/peripherals/NRF52UARTE.cs"
    Execute Command    include "${ROOT}/peripherals/SimpleCacheController.cs"
    Execute Command    include "${ROOT}/peripherals/TraceReplayEngine.cs"
    Execute Command    include "${ROOT}/peripherals/Sse200MpcStub.cs"
    Execute Command    include "${ROOT}/peripherals/CMSDKAPBWatchdog.cs"
    Execute Command    include "${ROOT}/peripherals/STM32F1FlashController.cs"
    Execute Command    include "${ROOT}/peripherals/STM32F4FlashController.cs"
    Execute Command    include "${ROOT}/peripherals/STM32F4FlashInterceptor.cs"
    Execute Command    include "${ROOT}/peripherals/STM32F4FastFlash.cs"
    Execute Command    include "${ROOT}/peripherals/STM32F4RCCStub.cs"
    Execute Command    include "${ROOT}/peripherals/STM32H7FlashController.cs"
    Execute Command    include "${ROOT}/peripherals/STM32H7FastFlash.cs"
    Execute Command    include "${ROOT}/peripherals/STM32H7RCCStub.cs"
    Execute Command    include "${ROOT}/peripherals/STM32H7PWRStub.cs"
    Execute Command    include "${ROOT}/peripherals/STM32L4FlashController.cs"
    Execute Command    include "${ROOT}/peripherals/STM32DummyUSART.cs"
    Execute Command    include "${ROOT}/peripherals/OTPMemory.cs"
    Execute Command    include "${ROOT}/peripherals/I2CFaultProxy.cs"
    Execute Command    include "${ROOT}/peripherals/SPINORFlash.cs"
    Execute Command    include "${ROOT}/peripherals/I2CEEPROM.cs"
    Execute Command    include "${ROOT}/peripherals/PowerResetDomain.cs"

Load Slot Image
    [Arguments]    ${slot}    ${path}    ${address}
    IF    $path != '' and $address != ''
        Execute Command    python "load_binary(monitor, r'${path}', ${address}); observed_image_loads.add(('${slot}', r'${path}', ${address}))"
    END

Load Extra Peripherals
    [Documentation]    Compile additional C# peripherals specified as comma-separated paths.
    @{paths}=    Split String    ${EXTRA_PERIPHERALS}    ,
    FOR    ${path}    IN    @{paths}
        Execute Command    include "${path}"
    END

Run Runtime Fault Point
    [Documentation]    Profile-driven runtime fault sweep. Uses run_runtime_fault_sweep.resc.
    Load Runtime Scenario

    Execute Command    $repo_root="${ROOT}"
    Execute Command    $platform_repl="${PLATFORM_REPL}"
    Run Keyword If    '${WATCHDOG_FREQUENCY}' != ''    Execute Command    $watchdog_frequency="${WATCHDOG_FREQUENCY}"
    Execute Command    $fault_at=${FAULT_AT}
    Execute Command    $result_file="${RESULT_FILE}"
    Execute Command    $calibration_mode=${CALIBRATION_MODE}
    Execute Command    $evaluation_mode="${EVALUATION_MODE}"
    Execute Command    $emulation_advance_immediately="${EMULATION_ADVANCE_IMMEDIATELY}"
    Execute Command    $run_duration="${RUN_DURATION}"
    Execute Command    $instruction_skip_control_b64="${INSTRUCTION_SKIP_CONTROL_B64}"
    Execute Command    $max_step_limit=${MAX_STEP_LIMIT}
    Execute Command    $max_writes_cap=${MAX_WRITES_CAP}
    Execute Command    $bootloader_elf="${BOOTLOADER_ELF}"
    ${symbol_data}=    Set Variable    ${ELF_SYMBOLS_B64}
    IF    '${ELF_SYMBOLS_B64}' == '' and '${ELF_SYMBOLS_FILE}' == ''
        ${symbol_data}=    Encode Runtime Symbol Sources    ${BOOTLOADER_ELF}    ${SYMBOLS_ELF}    ${FIRMWARE_ELF}
    END
    Execute Command    $symbols_elf="${SYMBOLS_ELF}"
    Execute Command    $firmware_elf="${FIRMWARE_ELF}"
    Execute Command    $elf_symbols_b64="${symbol_data}"
    Execute Command    $elf_symbols_file="${ELF_SYMBOLS_FILE}"
    Execute Command    $bootloader_entry=${BOOTLOADER_ENTRY}
    Execute Command    $sram_start=${SRAM_START}
    Execute Command    $sram_end=${SRAM_END}
    Execute Command    $write_granularity=${WRITE_GRANULARITY}
    Execute Command    $backend_bus_base="${BACKEND_BUS_BASE}"
    Execute Command    $backend_bus_size="${BACKEND_BUS_SIZE}"
    Execute Command    $heuristic_trace_required=${HEURISTIC_TRACE_REQUIRED}
    Execute Command    $calibration_trace_required=${CALIBRATION_TRACE_REQUIRED}
    Execute Command    $state_search_checkpoint="${STATE_SEARCH_CHECKPOINT}"
    Execute Command    $state_search_resume="${STATE_SEARCH_RESUME}"
    Execute Command    $state_search_partial_report="${STATE_SEARCH_PARTIAL_REPORT}"
    Execute Command    $state_search_guard_timeout_s="${STATE_SEARCH_GUARD_TIMEOUT_S}"
    Execute Command    $state_search_worker_dir="${STATE_SEARCH_WORKER_DIR}"
    Execute Command    $audit_session_dir="${AUDIT_SESSION_DIR}"
    Execute Command    $phase2_state_search_b64="${PHASE2_STATE_SEARCH_B64}"
    Execute Command    $phase2_state_search_file="${PHASE2_STATE_SEARCH_FILE}"
    Execute Command    $chain_corpus_file="${CHAIN_CORPUS_FILE}"
    Execute Command    $recovery_symbols_b64="${RECOVERY_SYMBOLS_B64}"
    Execute Command    $recovery_symbols_file="${RECOVERY_SYMBOLS_FILE}"
    Execute Command    $recovery_coverage_b64="${RECOVERY_COVERAGE_B64}"
    Execute Command    $recovery_coverage_file="${RECOVERY_COVERAGE_FILE}"
    Execute Command    $volatile_regions_b64="${VOLATILE_REGIONS_B64}"
    Execute Command    $volatile_regions_auto="${VOLATILE_REGIONS_AUTO}"
    Run Keyword If    '${RETAINED_REGIONS_B64}' != ''    Execute Command    $retained_regions_b64="${RETAINED_REGIONS_B64}"
    Run Keyword If    '${PERSISTENT_RANGES_B64}' != ''    Execute Command    $persistent_ranges_b64="${PERSISTENT_RANGES_B64}"
    Run Keyword If    '${BOOTLOADER_REGION_BASE}' != ''    Execute Command    $bootloader_region_base="${BOOTLOADER_REGION_BASE}"
    Run Keyword If    '${BOOTLOADER_REGION_SIZE}' != ''    Execute Command    $bootloader_region_size="${BOOTLOADER_REGION_SIZE}"
    Run Keyword If    '${VBAT_PRESENT}' != ''    Execute Command    $vbat_present="${VBAT_PRESENT}"
    Execute Command    $slot_exec_base=${SLOT_EXEC_BASE}
    Execute Command    $slot_exec_size=${SLOT_EXEC_SIZE}
    Execute Command    $slot_staging_base=${SLOT_STAGING_BASE}
    Execute Command    $slot_staging_size=${SLOT_STAGING_SIZE}
    Run Keyword If    '${SLOT_TERTIARY_BASE}' != ''    Execute Command    $slot_tertiary_base=${SLOT_TERTIARY_BASE}
    Run Keyword If    '${SLOT_TERTIARY_SIZE}' != ''    Execute Command    $slot_tertiary_size=${SLOT_TERTIARY_SIZE}
    Run Keyword If    '${SLOT_RECOVERY_BASE}' != ''    Execute Command    $slot_recovery_base=${SLOT_RECOVERY_BASE}
    Run Keyword If    '${SLOT_RECOVERY_SIZE}' != ''    Execute Command    $slot_recovery_size=${SLOT_RECOVERY_SIZE}
    Execute Command    $pre_boot_state_bin="${PRE_BOOT_STATE_BIN}"
    Run Keyword If    '${UPDATE_SEQUENCE_FILE}' != ''    Execute Command    $update_sequence_file="${UPDATE_SEQUENCE_FILE}"
    Execute Command    $setup_script="${SETUP_SCRIPT}"
    Execute Command    $notice_dir="${NOTICE_DIR}"
    Execute Command    $setup_phases="${SETUP_PHASES}"
    Execute Command    $setup_on_recovery="${SETUP_ON_RECOVERY}"
    Execute Command    $profile_repo_root="${PROFILE_REPO_ROOT}"
    Execute Command    $stimulus_require_completion="${STIMULUS_REQUIRE_COMPLETION}"
    Execute Command    $setup_args_b64="${SETUP_ARGS_B64}"
    Execute Command    $setup_args_file="${SETUP_ARGS_FILE}"
    Execute Command    $stimulus_frames_b64="${STIMULUS_FRAMES_B64}"
    Execute Command    $stimulus_frames_file="${STIMULUS_FRAMES_FILE}"
    Execute Command    $boundary_setup_env="${BOUNDARY_SETUP_ENV}"
    Execute Command    $boundary_value="${BOUNDARY_VALUE}"
    Execute Command    $boundary_durable_state_file="${BOUNDARY_DURABLE_STATE_FILE}"
    Execute Command    $boundary_phase="${BOUNDARY_PHASE}"
    Execute Command    $boundary_acceptance="${BOUNDARY_ACCEPTANCE}"
    Execute Command    $flash_backend="${FLASH_BACKEND}"
    Execute Command    $flash_timing="${FLASH_TIMING}"
    Execute Command    $flash_timing_probe="${FLASH_TIMING_PROBE}"
    Execute Command    $flash_timing_phase_wall_s="${FLASH_TIMING_PHASE_WALL_S}"
    Execute Command    $flash_wear_b64="${FLASH_WEAR_B64}"
    Execute Command    $word_wear="${WORD_WEAR}"
    Run Keyword If    '${NVM_CONTROLLER}' != ''    Execute Command    $nvm_controller="${NVM_CONTROLLER}"
    Execute Command    $enable_machine_snapshots="${ENABLE_MACHINE_SNAPSHOTS}"
    Execute Command    $success_vtor_slot="${SUCCESS_VTOR_SLOT}"
    Execute Command    $success_vector_offset=${SUCCESS_VECTOR_OFFSET}
    Execute Command    $success_pc_slot="${SUCCESS_PC_SLOT}"
    Execute Command    $success_marker_addr=${SUCCESS_MARKER_ADDR}
    Execute Command    $success_marker_value=${SUCCESS_MARKER_VALUE}
    Execute Command    $max_reset_vector_offset="${MAX_RESET_VECTOR_OFFSET}"
    Execute Command    $residual_image_slot="${RESIDUAL_IMAGE_SLOT}"
    Execute Command    $residual_image_prior="${RESIDUAL_IMAGE_PRIOR}"
    Execute Command    $residual_image_fill="${RESIDUAL_IMAGE_FILL}"
    Execute Command    $fault_points_csv="${FAULT_POINTS_CSV}"
    Execute Command    $image_staging_path="${IMAGE_STAGING_PATH}"
    Execute Command    $image_exec_path="${IMAGE_EXEC_PATH}"
    Execute Command    $image_exec_load_addr="${IMAGE_EXEC_LOAD_ADDR}"
    Execute Command    $image_staging_load_addr="${IMAGE_STAGING_LOAD_ADDR}"
    Run Keyword If    '${IMAGE_TERTIARY_LOAD_ADDR}' != ''    Execute Command    $image_tertiary_load_addr="${IMAGE_TERTIARY_LOAD_ADDR}"
    Run Keyword If    '${IMAGE_RECOVERY_LOAD_ADDR}' != ''    Execute Command    $image_recovery_load_addr="${IMAGE_RECOVERY_LOAD_ADDR}"
    Run Keyword If    '${IMAGE_TERTIARY_PATH}' != ''    Execute Command    $image_tertiary_path="${IMAGE_TERTIARY_PATH}"
    Run Keyword If    '${IMAGE_RECOVERY_PATH}' != ''    Execute Command    $image_recovery_path="${IMAGE_RECOVERY_PATH}"
    Execute Command    $trace_file="${TRACE_FILE}"
    Execute Command    $program_trace_file="${PROGRAM_TRACE_FILE}"
    Execute Command    $erase_trace_file="${ERASE_TRACE_FILE}"
    Execute Command    $trace_file_bin="${TRACE_FILE_BIN}"
    Execute Command    $erase_trace_file_bin="${ERASE_TRACE_FILE_BIN}"
    Execute Command    $fault_types="${FAULT_TYPES}"
    Execute Command    $fault_type_csv="${FAULT_TYPE_CSV}"
    Execute Command    $boot_cycles="${BOOT_CYCLES}"
    Execute Command    $vtor_settle_iters="${VTOR_SETTLE_ITERS}"
    Execute Command    $tracking_start_address="${TRACKING_START_ADDRESS}"
    Execute Command    $recovery_tracking_start_address="${RECOVERY_TRACKING_START_ADDRESS}"
    Execute Command    $mram_torn_word="${MRAM_TORN_WORD}"
    Execute Command    $mram_torn_word_seed="${MRAM_TORN_WORD_SEED}"
    Execute Command    $mram_torn_word_choices="${MRAM_TORN_WORD_CHOICES}"
    Execute Command    $mram_torn_word_adjacent="${MRAM_TORN_WORD_ADJACENT}"
    Execute Command    $torn_word="${TORN_WORD}"
    Execute Command    $torn_word_seed="${TORN_WORD_SEED}"
    Execute Command    $torn_word_choices="${TORN_WORD_CHOICES}"
    Execute Command    $torn_word_explicit="${TORN_WORD_EXPLICIT}"
    Execute Command    $torn_word_point_modes_b64="${TORN_WORD_POINT_MODES_B64}"
    Execute Command    $torn_word_point_modes_file="${TORN_WORD_POINT_MODES_FILE}"
    Execute Command    $require_trace_replay="${REQUIRE_TRACE_REPLAY}"
    Execute Command    $marginal_operations_b64="${MARGINAL_OPERATIONS_B64}"
    Execute Command    $include_erase_fault_points="${INCLUDE_ERASE_FAULT_POINTS}"
    Execute Command    $trace_replay_cross_check_every="${TRACE_REPLAY_CROSS_CHECK_EVERY}"
    Execute Command    $report_uncorrectable_marks="${REPORT_UNCORRECTABLE_MARKS}"
    Execute Command    $trace_replay_cross_check_cuts_b64="${TRACE_REPLAY_CROSS_CHECK_CUTS_B64}"
    Execute Command    $calibration_stop_address="${CALIBRATION_STOP_ADDRESS}"
    Execute Command    $calibration_stop_on_success="${CALIBRATION_STOP_ON_SUCCESS}"
    Execute Command    $success_terminal_after_reset="${SUCCESS_TERMINAL_AFTER_RESET}"
    Execute Command    $success_allow_fault_after_success="${SUCCESS_ALLOW_FAULT_AFTER_SUCCESS}"
    Run Keyword If    '${CALIBRATION_TIME_SLICE}' != ''    Execute Command    $calibration_time_slice="${CALIBRATION_TIME_SLICE}"
    Run Keyword If    '${PHASE1_TIME_SLICE}' != ''    Execute Command    $phase1_time_slice="${PHASE1_TIME_SLICE}"
    Run Keyword If    '${PHASE2_TIME_SLICE}' != ''    Execute Command    $phase2_time_slice="${PHASE2_TIME_SLICE}"
    Run Keyword If    '${PHASE1_WALL_TIMEOUT_S}' != ''    Execute Command    $phase1_wall_timeout_s="${PHASE1_WALL_TIMEOUT_S}"
    Execute Command    $phase2_wall_timeout_s="${PHASE2_WALL_TIMEOUT_S}"
    Run Keyword If    '${POINT_BUDGET_S}' != ''    Execute Command    $point_budget_s="${POINT_BUDGET_S}"
    Run Keyword If    '${POINT_BUDGET_LABEL}' != ''    Execute Command    $point_budget_label="${POINT_BUDGET_LABEL}"
    Execute Command    $runfor_watchdog_timeout_s="${RUNFOR_WATCHDOG_TIMEOUT_S}"
    Execute Command    $test_runfor_error_label="${TEST_RUNFOR_ERROR_LABEL}"
    Execute Command    $fault_handler_early_stop_b64="${FAULT_HANDLER_EARLY_STOP_B64}"
    Execute Command    $skip_followup_on_terminal_fault="${SKIP_FOLLOWUP_ON_TERMINAL_FAULT}"
    Execute Command    $boot_cycle_hook_skip_on_terminal_fault="${BOOT_CYCLE_HOOK_SKIP_ON_TERMINAL_FAULT}"
    Execute Command    $machine_properties_b64="${MACHINE_PROPERTIES_B64}"
    Execute Command    $stimulus_early_stop_b64="${STIMULUS_EARLY_STOP_B64}"
    Execute Command    $zero_point_execute_control="${ZERO_POINT_EXECUTE_CONTROL}"
    Run Keyword If    '${BOOT_CYCLE_HOOK}' != ''    Execute Command    $boot_cycle_hook="${BOOT_CYCLE_HOOK}"
    Execute Command    $confirm_cycle_enabled="${CONFIRM_CYCLE_ENABLED}"
    Execute Command    $confirm_cycle_function="${CONFIRM_CYCLE_FUNCTION}"
    ${confirm_cycle_assertions_json}=    Evaluate    json.dumps($CONFIRM_CYCLE_ASSERTIONS)    modules=json
    Execute Command    $confirm_cycle_assertions=${confirm_cycle_assertions_json}
    Execute Command    $confirm_cycle_ratchet_version="${CONFIRM_CYCLE_RATCHET_VERSION}"
    Execute Command    $firmware_reset_symbol="${FIRMWARE_RESET_SYMBOL}"
    Execute Command    $stimulus_tick_counter_symbol="${STIMULUS_TICK_COUNTER_SYMBOL}"
    Execute Command    $stimulus_scheduler_state_symbol="${STIMULUS_SCHEDULER_STATE_SYMBOL}"
    Execute Command    $setup_once_per_machine="${SETUP_ONCE_PER_MACHINE}"
    Run Keyword If    '${EXPECTED_ROLLBACK_AT_CYCLE}' != ''    Execute Command    $expected_rollback_at_cycle=${EXPECTED_ROLLBACK_AT_CYCLE}
    Execute Command    $success_image_hash="${SUCCESS_IMAGE_HASH}"
    Execute Command    $success_image_hash_slot="${SUCCESS_IMAGE_HASH_SLOT}"
    Execute Command    $image_hash_extents="${IMAGE_HASH_EXTENTS}"
    Execute Command    $image_exec_sha256="${IMAGE_EXEC_SHA256}"
    Execute Command    $image_staging_sha256="${IMAGE_STAGING_SHA256}"
    Execute Command    $expected_exec_sha256="${EXPECTED_EXEC_SHA256}"
    Execute Command    $previous_image_sha256="${PREVIOUS_IMAGE_SHA256}"
    Execute Command    $expected_image_name="${EXPECTED_IMAGE_NAME}"
    Execute Command    $allowed_image_hashes_b64="${ALLOWED_IMAGE_HASHES_B64}"
    Execute Command    $approved_image_running_b64="${APPROVED_IMAGE_RUNNING_B64}"
    Execute Command    $image_pad_byte="${IMAGE_PAD_BYTE}"
    Execute Command    $memory_erase_fill="${MEMORY_ERASE_FILL}"
    Execute Command    $success_otadata_expect="${SUCCESS_OTADATA_EXPECT}"
    Execute Command    $success_otadata_expect_scope="${SUCCESS_OTADATA_EXPECT_SCOPE}"
    Execute Command    $success_checks_b64="${SUCCESS_CHECKS_B64}"
    Execute Command    $metadata_delta_fields="${METADATA_DELTA_FIELDS}"
    Execute Command    $security_anti_rollback="${SECURITY_ANTI_ROLLBACK}"
    Execute Command    $state_probe="${STATE_PROBE}"
    Execute Command    $state_probe_config_b64="${STATE_PROBE_CONFIG_B64}"
    Execute Command    $state_probe_config_file="${STATE_PROBE_CONFIG_FILE}"
    Execute Command    $hash_bypass_symbols="${HASH_BYPASS_SYMBOLS}"
    Execute Command    $progress_stall_timeout_s="${PROGRESS_STALL_TIMEOUT_S}"
    Execute Command    $progress_stall_timeout_configured="${PROGRESS_STALL_TIMEOUT_CONFIGURED}"
    Execute Command    $no_boot_zero_write_slices="${NO_BOOT_ZERO_WRITE_SLICES}"
    Execute Command    $no_boot_min_emulated_s="${NO_BOOT_MIN_EMULATED_S}"
    Execute Command    $sweep_diff_lookahead="${SWEEP_DIFF_LOOKAHEAD}"
    Execute Command    $expect_control_outcome="${EXPECT_CONTROL_OUTCOME}"
    Execute Command    $postmortem_dump_no_boot="${POSTMORTEM_DUMP_NO_BOOT}"
    Execute Command    $postmortem_dump_header_bytes="${POSTMORTEM_DUMP_HEADER_BYTES}"
    Execute Command    $postmortem_dump_trailer_bytes="${POSTMORTEM_DUMP_TRAILER_BYTES}"
    Execute Command    $postmortem_layout_b64="${POSTMORTEM_LAYOUT_B64}"
    Execute Command    $resume_trace_no_boot="${RESUME_TRACE_NO_BOOT}"
    Execute Command    $resume_trace_max_ops="${RESUME_TRACE_MAX_OPS}"
    Execute Command    $resume_trace_time_slice="${RESUME_TRACE_TIME_SLICE}"
    Execute Command    $resume_trace_wall_timeout_s="${RESUME_TRACE_WALL_TIMEOUT_S}"
    Run Keyword If    '${SUCCESS_CRITERIA_OVERRIDES}' != ''    Execute Command    $success_criteria_overrides="${SUCCESS_CRITERIA_OVERRIDES}"
    Run Keyword If    '${SUCCESS_CRITERIA_OVERRIDES_FILE}' != ''    Execute Command    $success_criteria_overrides_file="${SUCCESS_CRITERIA_OVERRIDES_FILE}"
    Run Keyword If    '${BOOT_REGISTER_PRE_WRITES}' != ''    Execute Command    $boot_register_pre_writes="${BOOT_REGISTER_PRE_WRITES}"
    Run Keyword If    '${BOOT_REGISTERS}' != ''    Execute Command    $boot_registers="${BOOT_REGISTERS}"
    Execute Command    $reset_mode="${RESET_MODE}"
    Run Keyword If    '${OTP_PERIPHERAL}' != ''    Execute Command    $otp_peripheral="${OTP_PERIPHERAL}"
    Run Keyword If    '${NVS_REGION_ADDR}' != ''    Execute Command    $nvs_region_addr="${NVS_REGION_ADDR}"
    Run Keyword If    '${NVS_REGION_SIZE}' != ''    Execute Command    $nvs_region_size="${NVS_REGION_SIZE}"
    Run Keyword If    '${NVS_REGION_SNAPSHOT}' != ''    Execute Command    $nvs_region_snapshot="${NVS_REGION_SNAPSHOT}"
    Run Keyword If    '${NVS_CORRUPTION_MODES}' != ''    Execute Command    $nvs_corruption_modes="${NVS_CORRUPTION_MODES}"
    Run Keyword If    '${NVS_CORRUPTION_SEED}' != '0'    Execute Command    $nvs_corruption_seed="${NVS_CORRUPTION_SEED}"
    Run Keyword If    '${NVS_CORRUPTION_VARIANTS_B64}' != ''    Execute Command    $nvs_corruption_variants_b64="${NVS_CORRUPTION_VARIANTS_B64}"
    Run Keyword If    '${I2C_FAULT_PERIPHERAL}' != ''    Execute Command    $i2c_fault_peripheral="${I2C_FAULT_PERIPHERAL}"
    Run Keyword If    '${INSTRUCTION_SKIP_REGIONS}' != ''    Execute Command    $instruction_skip_regions="${INSTRUCTION_SKIP_REGIONS}"
    Run Keyword If    '${INSTRUCTION_SKIP_COUNT}' != '1'    Execute Command    $instruction_skip_count="${INSTRUCTION_SKIP_COUNT}"
    Run Keyword If    '${VERIFICATION_PROBES}' != ''    Execute Command    $verification_probes="${VERIFICATION_PROBES}"
    Execute Command    $function_return_probes="${FUNCTION_RETURN_PROBES}"
    Run Keyword If    '${TERMINAL_ERROR_PATHS_B64}' != ''    Execute Command    $terminal_error_paths_b64="${TERMINAL_ERROR_PATHS_B64}"
    Run Keyword If    '${TERMINAL_ERROR_SNAPSHOT_HASH}' != ''    Execute Command    $terminal_error_snapshot_hash="${TERMINAL_ERROR_SNAPSHOT_HASH}"
    Run Keyword If    '${TERMINAL_ERROR_ARTIFACT_HASH}' != ''    Execute Command    $terminal_error_artifact_hash="${TERMINAL_ERROR_ARTIFACT_HASH}"
    Execute Command    $rc_injection_symbols="${RC_INJECTION_SYMBOLS}"
    Execute Command    $rc_injection_return_value="${RC_INJECTION_RETURN_VALUE}"
    Execute Command    $rc_injection_return_register="${RC_INJECTION_RETURN_REGISTER}"
    Execute Command    $rc_injection_require_applied="${RC_INJECTION_REQUIRE_APPLIED}"
    Run Keyword If    '${READ_FAULT_REGIONS}' != ''    Execute Command    $read_fault_regions="${READ_FAULT_REGIONS}"
    Run Keyword If    '${READ_FAULT_BIT_FLIPS}' != '0'    Execute Command    $read_fault_bit_flips="${READ_FAULT_BIT_FLIPS}"
    Run Keyword If    '${READ_FAULT_PROBABILITY}' != '1.0'    Execute Command    $read_fault_probability="${READ_FAULT_PROBABILITY}"
    Run Keyword If    '${READ_FAULT_SEED}' != '0'    Execute Command    $read_fault_seed="${READ_FAULT_SEED}"
    Execute Command    $durability_model="${DURABILITY_MODEL}"
    Execute Command    $writeback_buffer_capacity="${WRITEBACK_BUFFER_CAPACITY}"
    Execute Command    $writeback_barriers="${WRITEBACK_BARRIERS}"
    Execute Command    $writeback_erase_flushes="${WRITEBACK_ERASE_FLUSHES}"
    Execute Command    $debug_mode="${DEBUG_MODE}"
    Execute Command    $debug_stop_at="${DEBUG_STOP_AT}"
    Execute Command    $debug_gdb_port="${DEBUG_GDB_PORT}"
    Execute Command    $debug_ready_file="${DEBUG_READY_FILE}"
    Execute Command    $debug_timeout_s="${DEBUG_TIMEOUT_S}"
    Execute Command    $debug_expected_state_id="${DEBUG_EXPECTED_STATE_ID}"
    Execute Command    $debug_expected_state_file="${DEBUG_EXPECTED_STATE_FILE}"
    Execute Command    $debug_state_search_gated="${DEBUG_STATE_SEARCH_GATED}"
    Execute Command    $host_launch_epoch_s="${HOST_LAUNCH_EPOCH_S}"

    Execute Script    ${ROOT}/scripts/run_runtime_fault_sweep.resc

    File Should Exist    ${RESULT_FILE}

*** Test Cases ***
Run OTA Fault Point
    [Timeout]    ${TEST_TIMEOUT}
    Run Keyword And Ignore Error    Set Crash On Abort    False
    Run Checked Keyword    ${RESULT_FILE}    Run Runtime Fault Point
