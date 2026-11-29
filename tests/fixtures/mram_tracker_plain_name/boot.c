// Copyright (c) 2026 Neil Berkman
// SPDX-License-Identifier: Apache-2.0
//
// Test bootloader for a MappedMRAMTracker registered under a sysbus name
// that does not contain "mram". When an update is pending it clears the
// request and then copies the staging slot over the exec slot one word at a
// time, with no way to resume. Every program in that copy is a fault point.
#include <stdint.h>

#define EXEC_BASE 0x10100000u
#define STAGING_BASE 0x10100100u
#define SLOT_BYTES 0x100u
#define REG32(address) (*(volatile uint32_t *)(address))
#define UPDATE_REQUEST REG32(0x10100200u)
#define SCB_VTOR REG32(0xE000ED08u)
#define SCB_AIRCR REG32(0xE000ED0Cu)

__attribute__((naked, noreturn)) static void start_image(uint32_t vectors)
{
    (void)vectors;
    __asm volatile (
        "ldr r1, [r0]\n"
        "msr msp, r1\n"
        "ldr r1, [r0, #4]\n"
        "bx r1\n"
    );
}

static void reset_handler(void)
{
    if (UPDATE_REQUEST == 1u) {
        UPDATE_REQUEST = 0u;
        for (uint32_t at = 0; at < SLOT_BYTES; at += 4u) {
            REG32(EXEC_BASE + at) = REG32(STAGING_BASE + at);
        }
        SCB_AIRCR = 0x05FA0004u; /* SYSRESETREQ */
        for (;;) {
            __asm volatile ("nop");
        }
    }
    SCB_VTOR = EXEC_BASE;
    start_image(EXEC_BASE);
}

__attribute__((used, section(".vectors")))
static const uintptr_t vector_table[] = { 0x20002000u, (uintptr_t)reset_handler };
