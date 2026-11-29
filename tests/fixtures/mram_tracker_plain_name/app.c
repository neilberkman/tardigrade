// Copyright (c) 2026 Neil Berkman
// SPDX-License-Identifier: Apache-2.0
//
// Test application: records its version in RAM and idles.
#include <stdint.h>

#define STARTED_VERSION (*(volatile uint32_t *)0x20000040u)

static void reset_handler(void)
{
    STARTED_VERSION = IMAGE_VERSION;
    for (;;) {
        __asm volatile ("nop");
    }
}

__attribute__((used, section(".vectors")))
static const uintptr_t vector_table[] = { 0x20002000u, (uintptr_t)reset_handler };
