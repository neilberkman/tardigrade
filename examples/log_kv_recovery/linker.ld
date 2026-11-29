/* SPDX-License-Identifier: Apache-2.0 */
ENTRY(reset)
stack_top = 0x20002000;
SECTIONS
{
    . = 0x10000000;
    .vectors : { KEEP(*(.vectors)) }
    .text : { *(.text*) *(.rodata*) }
}
