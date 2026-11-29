TOOLCHAIN_PREFIX ?= arm-none-eabi-
CC := $(TOOLCHAIN_PREFIX)gcc
OBJCOPY := $(TOOLCHAIN_PREFIX)objcopy
PYTHON ?= python3

CFLAGS := -mcpu=cortex-m0plus -mthumb -Os -g -ffreestanding -nostdlib \
	-ffile-prefix-map=$(CURDIR)=. -fdebug-prefix-map=$(CURDIR)=.
LDFLAGS := -T firmware.ld -Wl,--build-id=none
SLOT_BYTES := 0x100

.PHONY: all clean
all: boot.elf old.bin update.bin

boot.elf: boot.c firmware.ld
	$(CC) $(CFLAGS) $(LDFLAGS) -Wl,--defsym=IMAGE_BASE=0 -o $@ $<

old.elf: app.c firmware.ld
	$(CC) $(CFLAGS) $(LDFLAGS) -Wl,--defsym=IMAGE_BASE=0x10100000 -DIMAGE_VERSION=1 -o $@ $<

update.elf: app.c firmware.ld
	$(CC) $(CFLAGS) $(LDFLAGS) -Wl,--defsym=IMAGE_BASE=0x10100000 -DIMAGE_VERSION=2 -o $@ $<

old.bin: old.elf pad_image.py
	$(OBJCOPY) -O binary $< $@
	$(PYTHON) pad_image.py $@ $(SLOT_BYTES) 11

update.bin: update.elf pad_image.py
	$(OBJCOPY) -O binary $< $@
	$(PYTHON) pad_image.py $@ $(SLOT_BYTES) 97

clean:
	rm -f boot.elf old.elf update.elf old.bin update.bin
