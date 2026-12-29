#!/usr/bin/env python3
"""Per-boot recovery setup: same results as the per-element code, without per-element work."""

from __future__ import annotations

import ast
import functools
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace


from test_runtime_fault_sweep_loader import with_provisioning

ROOT = Path(__file__).resolve().parents[1]
PY_PATH = ROOT / "scripts" / "run_runtime_fault_sweep.py"

PT_LOAD = 1
PT_ARM_EXIDX = 0x70000001
BACKGROUND = 0xA5


def build_elf(segments, truncate_to=None):
    """Return a 32-bit little-endian ELF with the given program headers.

    Each segment is (p_type, vaddr, paddr, data, memsz).
    """
    header_size = 52
    phentsize = 32
    data_offset = header_size + phentsize * len(segments)
    headers = b""
    payload = b""
    for p_type, vaddr, paddr, data, memsz in segments:
        headers += struct.pack(
            "<8I",
            p_type,
            data_offset + len(payload),
            vaddr,
            paddr,
            len(data),
            memsz,
            5,
            1,
        )
        payload += data
    ident = b"\x7fELF" + bytes([1, 1, 1]) + bytes(9)
    header = ident + struct.pack(
        "<HHIIIIIHHHHHH",
        2,
        40,
        1,
        0,
        header_size,
        0,
        0,
        header_size,
        phentsize,
        len(segments),
        0,
        0,
        0,
    )
    image = header + headers + payload
    if truncate_to is not None:
        image = image[:truncate_to]
    return image


@functools.lru_cache(maxsize=None)
def sweep_function_code(name):
    """Compile one top-level function of the sweep script on its own."""
    tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
    functions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == name
    ]
    assert len(functions) == 1, name
    return compile(ast.Module(body=with_provisioning(functions), type_ignores=[]), str(PY_PATH), "exec")


class RecordingBus:
    """Sparse little-endian memory that records every 32-bit write."""

    def __init__(self):
        self.memory = {}
        self.writes = []

    def WriteDoubleWord(self, address, value):
        self.writes.append((int(address), int(value)))
        for index in range(4):
            self.memory[int(address) + index] = (int(value) >> (8 * index)) & 0xFF

    def read(self, address, size):
        return bytes(
            self.memory.get(address + index, BACKGROUND) for index in range(size)
        )

    def ReadBytes(self, address, size):
        return self.read(address, size)


class CountingStruct:
    """struct stand-in that records unpack calls and their buffer types."""

    def __init__(self):
        self.calls = []

    def unpack_from(self, fmt, buffer, offset=0):
        self.calls.append(("unpack_from", type(buffer)))
        return struct.unpack_from(fmt, buffer, offset)

    def unpack(self, fmt, buffer):
        self.calls.append(("unpack", type(buffer)))
        return struct.unpack(fmt, buffer)

    def pack(self, fmt, *values):
        return struct.pack(fmt, *values)


def reference_per_word_load(image, bus):
    """The loader as it was before the bulk unpack: one unpack per word."""
    e_phoff = struct.unpack_from("<I", image, 28)[0]
    e_phentsize = struct.unpack_from("<H", image, 42)[0]
    e_phnum = struct.unpack_from("<H", image, 44)[0]

    def write_segment(address, segment):
        segment = bytearray(segment)
        while len(segment) % 4:
            segment.append(0)
        for offset in range(0, len(segment), 4):
            value = struct.unpack_from("<I", segment, offset)[0]
            bus.WriteDoubleWord(int(address) + offset, value)

    for index in range(e_phnum):
        entry = e_phoff + index * e_phentsize
        if struct.unpack_from("<I", image, entry)[0] != PT_LOAD:
            continue
        file_offset = struct.unpack_from("<I", image, entry + 4)[0]
        vaddr = struct.unpack_from("<I", image, entry + 8)[0]
        paddr = struct.unpack_from("<I", image, entry + 12)[0]
        filesz = struct.unpack_from("<I", image, entry + 16)[0]
        if filesz == 0:
            continue
        segment = image[file_offset:file_offset + filesz]
        write_segment(vaddr, segment)
        if paddr != vaddr:
            write_segment(paddr, segment)


def load_with_sweep_loader(image, struct_module=struct):
    """Run _bus_load_elf from the sweep script against a recording bus."""
    bus = RecordingBus()
    loads = set()
    namespace = {
        "struct": struct_module,
        "monitor": SimpleNamespace(Machine=SimpleNamespace(SystemBus=bus)),
        "observed_image_loads": loads,
    }
    exec(sweep_function_code("_bus_load_elf"), namespace)
    with tempfile.NamedTemporaryFile(suffix=".elf") as elf:
        elf.write(image)
        elf.flush()
        namespace["_bus_load_elf"](elf.name)
        assert loads == {("bootloader", elf.name, None)}
    return bus


def pattern(length, seed):
    return bytes((seed + 37 * index) & 0xFF for index in range(length))


CRAFTED_SEGMENTS = {
    "word_multiple": [(PT_LOAD, 0x1000, 0x1000, pattern(64, 1), 64)],
    "odd_lengths": [
        (PT_LOAD, 0x1000, 0x1000, pattern(1, 2), 1),
        (PT_LOAD, 0x1100, 0x1100, pattern(2, 3), 2),
        (PT_LOAD, 0x1200, 0x1200, pattern(3, 4), 3),
        (PT_LOAD, 0x1300, 0x1300, pattern(5, 5), 5),
        (PT_LOAD, 0x1400, 0x1400, pattern(0xCA, 6), 0xCA),
    ],
    "unaligned_addresses": [
        (PT_LOAD, 0x2001, 0x2001, pattern(16, 7), 16),
        (PT_LOAD, 0x2102, 0x2102, pattern(7, 8), 7),
        (PT_LOAD, 0x2203, 0x2203, pattern(9, 9), 9),
    ],
    "split_load_and_run_address": [
        (PT_LOAD, 0x20030000, 0x6578, pattern(0xCA, 10), 0xCA),
        (PT_LOAD, 0x20031001, 0x7003, pattern(6, 11), 6),
    ],
    "memsz_larger_than_filesz": [
        (PT_LOAD, 0x3000, 0x3000, pattern(10, 12), 64),
        (PT_LOAD, 0x3100, 0x3100, b"", 0x7770),
    ],
    "overlapping_segments": [
        (PT_LOAD, 0x4000, 0x4000, pattern(32, 13), 32),
        (PT_LOAD, 0x4006, 0x4006, pattern(5, 14), 5),
        (PT_LOAD, 0x401E, 0x4002, pattern(3, 15), 3),
    ],
    "non_load_segments_are_skipped": [
        (PT_ARM_EXIDX, 0x5834, 0x5834, pattern(8, 16), 8),
        (PT_LOAD, 0x5000, 0x5000, pattern(12, 17), 12),
        (6, 0x5100, 0x5100, pattern(12, 18), 12),
    ],
    "high_addresses_and_values": [
        (PT_LOAD, 0xFFFFFF00, 0xFFFFFF00, b"\xff" * 8 + b"\x80\x00\x00\x80", 12),
    ],
}


class BootloaderImageReloadTests(unittest.TestCase):
    def test_bus_writes_match_per_word_loader_for_crafted_segments(self) -> None:
        for name, segments in CRAFTED_SEGMENTS.items():
            with self.subTest(name=name):
                image = build_elf(segments)
                expected = RecordingBus()
                reference_per_word_load(image, expected)
                actual = load_with_sweep_loader(image)
                self.assertEqual(actual.writes, expected.writes)
                self.assertEqual(actual.memory, expected.memory)

    def test_bus_writes_match_per_word_loader_for_file_truncated_segment(self) -> None:
        full = build_elf([(PT_LOAD, 0x6000, 0x6100, pattern(40, 19), 40)])
        for cut in (1, 2, 3, 17, 39):
            with self.subTest(cut=cut):
                image = full[: len(full) - cut]
                expected = RecordingBus()
                reference_per_word_load(image, expected)
                actual = load_with_sweep_loader(image)
                self.assertEqual(actual.writes, expected.writes)
                self.assertEqual(actual.memory, expected.memory)

    def test_odd_length_segment_writes_zero_padded_final_word(self) -> None:
        data = pattern(5, 20)
        bus = load_with_sweep_loader(build_elf([(PT_LOAD, 0x7001, 0x7001, data, 5)]))
        self.assertEqual(
            bus.writes,
            [
                (0x7001, int.from_bytes(data[:4], "little")),
                (0x7005, data[4]),
            ],
        )
        self.assertEqual(bus.read(0x7000, 10), bytes([BACKGROUND]) + data + bytes(3) + bytes([BACKGROUND]))

    def test_memsz_tail_is_left_untouched(self) -> None:
        data = pattern(8, 21)
        bus = load_with_sweep_loader(
            build_elf(
                [
                    (PT_LOAD, 0x8000, 0x8000, data, 32),
                    (PT_LOAD, 0x8100, 0x8100, b"", 32),
                ]
            )
        )
        self.assertEqual(bus.read(0x8000, 32), data + bytes([BACKGROUND]) * 24)
        self.assertEqual(bus.read(0x8100, 32), bytes([BACKGROUND]) * 32)

    def test_unpack_count_does_not_grow_with_segment_size(self) -> None:
        counts = []
        for words in (4, 4096):
            counter = CountingStruct()
            load_with_sweep_loader(
                build_elf(
                    [
                        (PT_LOAD, 0x20000000, 0x9000, pattern(words * 4, 22), words * 4),
                        (PT_LOAD, 0xA0000, 0xA0000, pattern(words * 4 - 1, 23), words * 4),
                    ]
                ),
                struct_module=counter,
            )
            counts.append(len(counter.calls))
        self.assertEqual(counts[0], counts[1])

    def test_no_unpack_reads_from_a_bytearray(self) -> None:
        # Renode's embedded Python copies a whole bytearray on every
        # struct.unpack_from call; the loader must hand struct a byte string.
        counter = CountingStruct()
        load_with_sweep_loader(
            build_elf([(PT_LOAD, 0x9001, 0x9001, pattern(13, 24), 13)]),
            struct_module=counter,
        )
        self.assertTrue(counter.calls)
        self.assertNotIn(bytearray, {buffer_type for _, buffer_type in counter.calls})



class ClrArray(list):
    """CLR byte[] stand-in that counts element assignments."""

    assignments = 0

    def __setitem__(self, index, value):
        type(self).assignments += 1
        list.__setitem__(self, index, value)


class _ByteList:
    def __init__(self, source):
        self._items = [int(item) for item in source]

    def ToArray(self):
        return ClrArray(self._items)


class _Latin1:
    @staticmethod
    def GetBytes(text):
        return ClrArray(text.encode("latin-1", "replace"))

    @staticmethod
    def GetString(array):
        return bytes(array).decode("latin-1")


def fake_system(with_bulk_copy=True):
    system = SimpleNamespace(
        Array=SimpleNamespace(
            CreateInstance=lambda _kind, length: ClrArray([None] * length)
        ),
        Byte=object(),
    )
    if with_bulk_copy:
        system.Collections = SimpleNamespace(
            Generic=SimpleNamespace(List={system.Byte: _ByteList})
        )
        system.Text = SimpleNamespace(
            Encoding=SimpleNamespace(GetEncoding=lambda _name: _Latin1)
        )
    return system


def reference_per_element_copy(raw):
    """to_clr_bytes as it was before the single-call copy."""
    if raw is None:
        return None
    array = [None] * len(raw)
    for index, value in enumerate(raw):
        byte_value = ord(value) if isinstance(value, str) else int(value)
        array[index] = byte_value & 0xFF
    return array


def convert_with_sweep_to_clr_bytes(raw, system):
    namespace = {"string_types": (str,)}
    exec(sweep_function_code("to_clr_bytes"), namespace)
    previous = sys.modules.get("System")
    sys.modules["System"] = system
    ClrArray.assignments = 0
    try:
        return namespace["to_clr_bytes"](raw), ClrArray.assignments
    finally:
        if previous is None:
            del sys.modules["System"]
        else:
            sys.modules["System"] = previous


FLASH_COPY_INPUTS = {
    "bytes": pattern(4096, 30),
    "bytearray": bytearray(pattern(4096, 31)),
    "every_byte_value_text": "".join(chr(value) for value in range(256)),
    "text_with_question_marks": "??\xff?\x00",
    "text_above_byte_range": "a\u0100\u1234\xff",
    "empty_bytes": b"",
    "empty_bytearray": bytearray(),
    "empty_text": "",
    "list_of_ints": [0, 1, 128, 255],
    "list_out_of_byte_range": [256, -1, 0x1FF, 70000],
    "tuple_of_ints": (1, 2, 3),
    "list_of_characters": ["a", "\xff", "\x00"],
    "memoryview": memoryview(pattern(64, 32)),
}


class FlashSnapshotCopyTests(unittest.TestCase):
    def test_copy_matches_per_element_copy(self) -> None:
        for with_bulk_copy in (True, False):
            for name, raw in FLASH_COPY_INPUTS.items():
                with self.subTest(name=name, with_bulk_copy=with_bulk_copy):
                    actual, _ = convert_with_sweep_to_clr_bytes(
                        raw, fake_system(with_bulk_copy)
                    )
                    self.assertEqual(list(actual), reference_per_element_copy(raw))
        self.assertIsNone(convert_with_sweep_to_clr_bytes(None, fake_system())[0])

    def test_copy_is_a_new_array(self) -> None:
        source = bytearray(pattern(32, 33))
        copied, _ = convert_with_sweep_to_clr_bytes(source, fake_system())
        expected = list(source)
        source[0] ^= 0xFF
        self.assertEqual(list(copied), expected)

    def test_byte_buffers_are_copied_without_per_element_assignment(self) -> None:
        for name in ("bytes", "bytearray", "every_byte_value_text"):
            with self.subTest(name=name):
                _, assignments = convert_with_sweep_to_clr_bytes(
                    FLASH_COPY_INPUTS[name], fake_system()
                )
                self.assertEqual(assignments, 0)

    def test_other_inputs_keep_the_per_element_copy(self) -> None:
        for name in ("text_above_byte_range", "list_out_of_byte_range", "list_of_characters"):
            with self.subTest(name=name):
                raw = FLASH_COPY_INPUTS[name]
                _, assignments = convert_with_sweep_to_clr_bytes(raw, fake_system())
                self.assertEqual(assignments, len(raw))


if __name__ == "__main__":
    unittest.main()
