TOOLCHAIN_PREFIX ?= arm-none-eabi-
CC := $(TOOLCHAIN_PREFIX)gcc
TOOLCHAIN_ROOT = $(abspath $(dir $(shell $(CC) -print-libgcc-file-name))/../../../..)
SHARED := ../recovery_boot_path_parity

CFLAGS := -mcpu=cortex-m0plus -mthumb -Os -g -ffreestanding -fno-builtin \
	-ffunction-sections -fdata-sections \
	-ffile-prefix-map=$(CURDIR)=. -fdebug-prefix-map=$(CURDIR)=. \
	-ffile-prefix-map=$(TOOLCHAIN_ROOT)=/opt/arm-none-eabi \
	-fdebug-prefix-map=$(TOOLCHAIN_ROOT)=/opt/arm-none-eabi
LDFLAGS := -nostdlib -Wl,--gc-sections -T $(SHARED)/linker.ld

.PHONY: all clean

all: firmware.elf fault_loop.elf

firmware.elf: firmware.c $(SHARED)/linker.ld
	$(CC) $(CFLAGS) -DFAULT_LOOP=0 $(LDFLAGS) -o $@ firmware.c

fault_loop.elf: firmware.c $(SHARED)/linker.ld
	$(CC) $(CFLAGS) -DFAULT_LOOP=1 $(LDFLAGS) -o $@ firmware.c

clean:
	rm -f firmware.elf fault_loop.elf
