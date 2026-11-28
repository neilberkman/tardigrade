ENTRY(reset_handler)

MEMORY
{
    BOOT (rx)  : ORIGIN = 0x00000000, LENGTH = 0xC000
    SRAM (rwx) : ORIGIN = 0x20000100, LENGTH = 0x3FF00
}

SECTIONS
{
    .isr_vector : { KEEP(*(.isr_vector)) } > BOOT
    .text : { *(.text*) *(.rodata*) *(.glue_7) *(.glue_7t) } > BOOT
    .data : { *(.data*) } > SRAM AT > BOOT
    .bss (NOLOAD) : { *(.bss*) *(COMMON) } > SRAM
    __stack_top = ORIGIN(SRAM) + LENGTH(SRAM);
}
