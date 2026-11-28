TOOLCHAIN_PREFIX ?= arm-none-eabi-
CC := $(TOOLCHAIN_PREFIX)gcc
OBJCOPY := $(TOOLCHAIN_PREFIX)objcopy
CFLAGS := -mcpu=cortex-m0plus -mthumb -Os -ffreestanding -fno-builtin -fdata-sections -ffunction-sections
LDFLAGS := -nostdlib -Wl,--gc-sections

.PHONY: all clean

all: bootloader.elf application.bin

bootloader.elf: bootloader.c bootloader.ld
	$(CC) $(CFLAGS) $(LDFLAGS) -T bootloader.ld -o $@ $<

application.elf: application.c application.ld
	$(CC) $(CFLAGS) $(LDFLAGS) -T application.ld -o $@ $<

application.bin: application.elf
	$(OBJCOPY) -O binary --gap-fill 0x00 --pad-to 0x0000C100 $< $@

clean:
	rm -f bootloader.elf application.elf application.bin
