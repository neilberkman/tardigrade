TOOLCHAIN_PREFIX ?= arm-none-eabi-
CC := $(TOOLCHAIN_PREFIX)gcc

CFLAGS := -mcpu=cortex-m0plus -mthumb -Os -g -ffreestanding -fno-builtin \
	-ffunction-sections -fdata-sections \
	-ffile-prefix-map=$(CURDIR)=. -fdebug-prefix-map=$(CURDIR)=.
LDFLAGS := -nostdlib -Wl,--gc-sections -T linker.ld

.PHONY: all clean

all: firmware-original.elf firmware-shifted.elf firmware-fixed.elf \
	firmware-regressed.elf firmware-removed.elf

firmware-original.elf: firmware.c linker.ld
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ firmware.c

firmware-shifted.elf: firmware.c linker.ld
	$(CC) $(CFLAGS) $(LDFLAGS) -DSHIFT_WRITES=1 -o $@ firmware.c

firmware-fixed.elf: firmware.c linker.ld
	$(CC) $(CFLAGS) $(LDFLAGS) -DSHIFT_WRITES=1 -DFIX_RECOVERY=1 -o $@ firmware.c

firmware-regressed.elf: firmware.c linker.ld
	$(CC) $(CFLAGS) $(LDFLAGS) -DSHIFT_WRITES=1 -o $@ firmware.c

firmware-removed.elf: firmware.c linker.ld
	$(CC) $(CFLAGS) $(LDFLAGS) -DSHIFT_WRITES=1 -DREMOVE_TARGET_WRITE=1 -o $@ firmware.c

clean:
	rm -f firmware-*.elf firmware.elf
