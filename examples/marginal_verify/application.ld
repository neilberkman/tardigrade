ENTRY(reset_handler)

MEMORY
{
    IMAGE (rx) : ORIGIN = 0x0000C000, LENGTH = 0x100
    SRAM (rwx) : ORIGIN = 0x20000100, LENGTH = 0x3FF00
}

SECTIONS
{
    .isr_vector : { KEEP(*(.isr_vector)) } > IMAGE
    .text : { *(.text*) *(.rodata*) *(.glue_7) *(.glue_7t) } > IMAGE
    .data : { *(.data*) } > SRAM AT > IMAGE
    .bss (NOLOAD) : { *(.bss*) *(COMMON) } > SRAM
    __stack_top = ORIGIN(SRAM) + LENGTH(SRAM);
}
