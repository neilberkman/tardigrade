/* Copyright (c) 2026 Neil Berkman */
/* SPDX-License-Identifier: Apache-2.0 */
SECTIONS
{
    .vectors IMAGE_BASE : { KEEP(*(.vectors)) }
    .text : { *(.text*) *(.rodata*) }
    /DISCARD/ : { *(.comment) *(.ARM.exidx*) *(.ARM.attributes) }
}
