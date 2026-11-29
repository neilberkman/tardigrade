TOOLCHAIN_PREFIX ?= arm-none-eabi-
CC := $(TOOLCHAIN_PREFIX)gcc
OBJCOPY := $(TOOLCHAIN_PREFIX)objcopy

CFLAGS := -mcpu=cortex-m4 -mthumb -Os -g -ffreestanding -nostdlib \
	-fno-omit-frame-pointer \
	-ffile-prefix-map=$(CURDIR)=. -fdebug-prefix-map=$(CURDIR)=.
LDFLAGS := -T firmware.ld -Wl,--build-id=none

.PHONY: all clean
all: firmware.elf firmware.bin journal.bin

firmware.elf: firmware.c firmware.ld
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

firmware.bin: firmware.elf
	$(OBJCOPY) -O binary -R .journal $< $@

journal.bin: firmware.elf
	$(OBJCOPY) -O binary -j .journal $< $@

clean:
	rm -f firmware.elf firmware.bin journal.bin
