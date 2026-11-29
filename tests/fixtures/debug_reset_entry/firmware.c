// Copyright (c) 2026 Neil Berkman
// SPDX-License-Identifier: Apache-2.0
//
// Test image that is entered at reset and faults during recovery.
//
// The first boot installs a four-word routine into the journal page: it marks
// the journal pending, programs the routine one word at a time, then marks it
// committed. Every boot that finds the journal pending calls the installed
// routine. Recovery never looks at the commit word, so a power loss part-way
// through the install leaves erased words in the routine and the recovery
// boot executes them. That is a UsageFault (UNDEFINSTR), which the image
// leaves disabled: Renode 1.17.0 escalates it to HardFault (exception 3, HFSR
// FORCED) and Renode 1.16.1 enters the UsageFault vector (exception 6). Both
// vectors lead to Fault_Handler.
//
// Before the call, recovery spends SETTLE_PASSES passes checksumming the
// image, so the fault arrives long after the first instruction.
#include <stdint.h>

#define REG32(address) (*(volatile uint32_t *)(address))
#define NVMC_CONFIG REG32(0x4001E504u)
#define SCB_VTOR REG32(0xE000ED08u)
#define SCB_CFSR REG32(0xE000ED28u)
#define SCB_HFSR REG32(0xE000ED2Cu)

#define IMAGE_BASE 0x10000000u
#define IMAGE_WORDS 64u
#define JOURNAL_BASE 0x10001000u
#define JOURNAL_STATE REG32(JOURNAL_BASE)
#define JOURNAL_COMMIT REG32(JOURNAL_BASE + 4u)
#define ROUTINE_BASE (JOURNAL_BASE + 0x10u)
#define ROUTINE_WORDS 4u
#define ERASED 0xFFFFFFFFu
#define PENDING 0x50454E44u
#define COMMITTED 0x434F4D4Du

#define BOOT_MARKER REG32(0x20000040u)
#define ROUTINE_RESULT REG32(0x20000044u)
#define FAULT_CFSR REG32(0x20000048u)
#define FAULT_HFSR REG32(0x2000004Cu)
#define SETTLE_SUM REG32(0x20000050u)
#define BOOTED 0xB007C0DEu

#ifndef SETTLE_PASSES
#define SETTLE_PASSES 150000u
#endif

void Reset_Handler(void);
void Fault_Handler(void);
void Default_Handler(void);

__attribute__((used, section(".vectors")))
static const uintptr_t vector_table[16] = {
    0x20002000u,
    (uintptr_t)Reset_Handler,
    (uintptr_t)Default_Handler,   /* NMI */
    (uintptr_t)Fault_Handler,     /* HardFault */
    (uintptr_t)Fault_Handler,     /* MemManage */
    (uintptr_t)Fault_Handler,     /* BusFault */
    (uintptr_t)Fault_Handler,     /* UsageFault */
    0, 0, 0, 0,
    (uintptr_t)Default_Handler,   /* SVCall */
    0, 0,
    (uintptr_t)Default_Handler,   /* PendSV */
    (uintptr_t)Default_Handler,   /* SysTick */
};

/* The journal page starts erased. */
__attribute__((used, section(".journal")))
static const uint32_t journal_page[8] = {
    ERASED, ERASED, ERASED, ERASED, ERASED, ERASED, ERASED, ERASED,
};

/* Position-independent routine that the install copies into the journal:
 *   movs r0, #42 ; bx lr ; then nop padding. */
static const uint32_t routine_image[ROUTINE_WORDS] = {
    0x4770202Au, 0xBF00BF00u, 0xBF00BF00u, 0xBF00BF00u,
};

void Default_Handler(void)
{
    for (;;) {
    }
}

void Fault_Handler(void)
{
    FAULT_CFSR = SCB_CFSR;
    FAULT_HFSR = SCB_HFSR;
    for (;;) {
    }
}

static void program_word(uint32_t address, uint32_t value)
{
    NVMC_CONFIG = 1u;
    REG32(address) = value;
    NVMC_CONFIG = 0u;
}

__attribute__((noinline)) static void install_routine(void)
{
    program_word(JOURNAL_BASE, PENDING);
    for (uint32_t i = 0; i < ROUTINE_WORDS; i++) {
        /* Last word first, so the routine's entry is the last word programmed. */
        uint32_t word = ROUTINE_WORDS - 1u - i;
        program_word(ROUTINE_BASE + word * 4u, routine_image[word]);
    }
    program_word(JOURNAL_BASE + 4u, COMMITTED);
}

__attribute__((noinline)) static void settle(void)
{
    uint32_t sum = 0;
    for (uint32_t pass = 0; pass < SETTLE_PASSES; pass++) {
        for (uint32_t i = 0; i < IMAGE_WORDS; i++) {
            sum += REG32(IMAGE_BASE + i * 4u);
        }
    }
    SETTLE_SUM = sum;
}

__attribute__((noinline)) static void recover_journal(void)
{
    typedef uint32_t (*routine_fn)(void);

    settle();
    /* Bug under test: JOURNAL_COMMIT is never checked. */
    ROUTINE_RESULT = ((routine_fn)(ROUTINE_BASE | 1u))();
}

void Reset_Handler(void)
{
    SCB_VTOR = IMAGE_BASE;
    if (JOURNAL_STATE == ERASED) {
        install_routine();
    }
    if (JOURNAL_STATE == PENDING) {
        recover_journal();
    }
    BOOT_MARKER = BOOTED;
    for (;;) {
    }
}
