/* Copyright (c) 2026 Neil Berkman */
/* SPDX-License-Identifier: Apache-2.0 */
ENTRY(Reset_Handler)
SECTIONS
{
    .vectors 0x10000000 : { KEEP(*(.vectors)) }
    .text : { *(.text*) *(.rodata*) }
    .journal 0x10001000 : { KEEP(*(.journal)) }
    /DISCARD/ : { *(.comment) *(.ARM.exidx*) *(.ARM.attributes) }
}
