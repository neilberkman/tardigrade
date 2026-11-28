from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class Stm32f4PlatformTests(unittest.TestCase):
    def test_stm32f4_clock_ready_bits_follow_enable_bits(self) -> None:
        for relpath in (
            "peripherals/STM32F4FlashController.cs",
            "peripherals/STM32F4RCCStub.cs",
        ):
            with self.subTest(source=relpath):
                text = (ROOT / relpath).read_text(encoding="utf-8")
                self.assertIn("private const uint RCC_HSION", text)
                self.assertIn("private const uint RCC_HSEON", text)
                self.assertIn("private const uint RCC_PLLON", text)
                self.assertIn("return RccCrWithReadyBits();", text)
                self.assertIn("rccCr = value & ~RCC_CR_READY_BITS;", text)
                self.assertIn("if((rccCr & RCC_PLLON) != 0)", text)

    def test_f4_write_traces_are_width_bearing(self) -> None:
        tracker = (ROOT / "peripherals" / "FaultTracker.cs").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "RecordWriteAndCheckFault(int byteOffset, ulong eventValue, int width)",
            tracker,
        )
        self.assertIn(
            "List<Tuple<ulong, int, ulong, int>> writeTrace",
            tracker,
        )
        self.assertIn("width != 1 && width != 2 && width != 4 && width != 8", tracker)
        self.assertIn("sb.Append(entry.Item4);", tracker)

        controller = (ROOT / "peripherals" / "STM32F4FlashController.cs").read_text(
            encoding="utf-8"
        )
        self.assertIn("public bool WriteTraceWidthExplicit => true;", controller)
        self.assertIn(
            "tracker.RecordWriteAndCheckFault(checked((int)offset), value, width)",
            controller,
        )
        self.assertIn(
            "tracker.RecordWriteAndCheckFault(aligned, wordValue, 4)",
            controller,
        )
        self.assertIn(
            "if(WriteTraceEnabled && flashShadow == null",
            controller,
        )
        self.assertIn(
            "if(SkipShadowScan && !WriteTraceEnabled)",
            controller,
        )
        self.assertIn("for(int i = 0; i < 4; i++)", controller)
        self.assertIn("flashShadow[aligned + i] = wordBytes[i];", controller)

        fast = (ROOT / "peripherals" / "STM32F4FastFlash.cs").read_text(
            encoding="utf-8"
        )
        self.assertIn("public bool WriteTraceWidthExplicit => true;", fast)
        self.assertIn(
            "tracker.RecordWriteAndCheckFault(changedOffset, wordValue, 4)",
            fast,
        )

    def test_stm32f4_platforms_expose_2mb_flash(self) -> None:
        for relpath in ("platforms/stm32f4.repl", "platforms/stm32f4_fast.repl"):
            with self.subTest(platform=relpath):
                text = (ROOT / relpath).read_text(encoding="utf-8")
                self.assertIn("size: 0x200000", text)
                self.assertIn("FlashSize: 0x200000", text)
                self.assertIn('Tag <0x00000000 0x200000> "FLASH_LO"', text)
                self.assertIn('Tag <0x08000000 0x200000> "FLASH_HI"', text)

    def test_stm32f4_platforms_stub_hot_boot_mmio_ranges(self) -> None:
        for relpath in ("platforms/stm32f4.repl", "platforms/stm32f4_fast.repl"):
            with self.subTest(platform=relpath):
                text = (ROOT / relpath).read_text(encoding="utf-8")
                self.assertIn("uart6: Miscellaneous.STM32DummyUSART @ sysbus 0x40011400", text)
                self.assertIn("gpioD: Memory.MappedMemory @ sysbus 0x40020C00", text)
                self.assertIn("pwr: Memory.MappedMemory @ sysbus 0x40007000", text)
                self.assertIn("dbgmcu: Memory.MappedMemory @ sysbus 0xE0042000", text)
                self.assertIn('Tag <0x40007000 0x400> "PWR"', text)
                self.assertIn('Tag <0x40020000 0x2400> "GPIO"', text)
                self.assertIn('Tag <0xE0042000 0x400> "DBGMCU"', text)

    def test_stm32f4_peripherals_model_second_bank_sector_geometry(self) -> None:
        for relpath in (
            "peripherals/STM32F4FlashController.cs",
            "peripherals/STM32F4FastFlash.cs",
        ):
            with self.subTest(source=relpath):
                text = (ROOT / relpath).read_text(encoding="utf-8")
                self.assertIn("(0x100000L, 0x04000)", text)
                self.assertIn("(0x104000L, 0x04000)", text)
                self.assertIn("(0x108000L, 0x04000)", text)
                self.assertIn("(0x10C000L, 0x04000)", text)
                self.assertIn("(0x110000L, 0x10000)", text)
                self.assertIn("(0x120000L, 0x20000)", text)
                self.assertIn("(0x1E0000L, 0x20000)", text)

    def test_stm32f429_peripherals_decode_bank_two_sector_encoding(self) -> None:
        for relpath in (
            "peripherals/STM32F4FlashController.cs",
            "peripherals/STM32F4FastFlash.cs",
        ):
            with self.subTest(source=relpath):
                text = (ROOT / relpath).read_text(encoding="utf-8")
                self.assertIn("SNB_MASK  = 0x1FU << 3", text)
                self.assertIn("int sectorNum = DecodeSectorNumber(newCr);", text)
                self.assertIn("encodedSector >= 16 && encodedSector <= 27", text)
                self.assertIn("return encodedSector - 4;", text)
                self.assertIn("return -1;", text)

    def test_f4_controller_aligns_write_faults_to_32bit_trace_words(self) -> None:
        controller = (ROOT / "peripherals" / "STM32F4FlashController.cs").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "int aligned = changedOffset & ~3;\n"
            "            uint oldWord = FaultTracker.ReadU32(flashShadow, aligned);",
            controller,
        )
        self.assertIn(
            "LastFaultAddress = (uint)(FlashBaseAddress + aligned);",
            controller,
        )
        self.assertIn(
            "ApplyWriteFault(aligned, oldWord, wordValue);",
            controller,
        )
        self.assertIn(
            "ApplyWriteFault(aligned, oldWord, curWord);",
            controller,
        )
        self.assertIn(
            "private void ApplyWriteFault(int alignedOffset, uint oldWord, uint newWord)",
            controller,
        )
        self.assertIn(
            "var torn = (uint)FaultTracker.BuildFlashTornProgramValue(\n"
            "                        oldWord, newWord, 4, EraseFill, TornWordMode,\n"
            "                        TornWordSeed, TotalWordWrites, alignedOffset);",
            controller,
        )
        self.assertIn(
            "oldValue, value, width, EraseFill, TornWordMode,\n"
            "                    TornWordSeed, TotalWordWrites, off);",
            controller,
        )
        self.assertIn("for(int i = 0; i < width; i++)", controller)
        self.assertNotIn("ApplyWriteFault(changedOffset, oldValue, newValue);", controller)
        self.assertNotIn("ApplyWriteFault(off, oldByte", controller)
        self.assertNotIn("oldValue, newValue, 1, EraseFill", controller)
