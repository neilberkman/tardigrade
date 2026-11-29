# SPDX-License-Identifier: Apache-2.0
CROSS_COMPILE ?= arm-none-eabi-

.PHONY: all clean
all: firmware.elf slot.bin

firmware.elf: firmware.c linker.ld
	$(CROSS_COMPILE)gcc -mcpu=cortex-m0plus -mthumb -Os -g -ffreestanding \
		-fno-builtin -fno-tree-loop-distribute-patterns -fno-ipa-cp \
		-fno-optimize-sibling-calls -ffile-prefix-map=$(CURDIR)=. \
		-nostdlib -Wl,--build-id=none -T linker.ld -o $@ firmware.c

slot.elf: slot.S
	$(CROSS_COMPILE)gcc -mcpu=cortex-m0plus -mthumb -nostdlib \
		-ffile-prefix-map=$(CURDIR)=. -Wl,--build-id=none \
		-Wl,-Ttext=0x10100000,-e,app -o $@ slot.S

slot.bin: slot.elf
	$(CROSS_COMPILE)objcopy -O binary -j .text $< $@

clean:
	rm -f firmware.elf slot.elf slot.bin
