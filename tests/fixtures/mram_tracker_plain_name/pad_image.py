#!/usr/bin/env python3
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""Pad a raw image to the slot size with bytes that are never 0x00 or 0xFF.

Every word of the two padded images differs in each byte, so every program in
the copy changes its word and a torn word is distinguishable from both the old
and the new contents under either erase fill.
"""
import sys


def main() -> int:
    path, slot_bytes, seed = sys.argv[1], int(sys.argv[2], 0), int(sys.argv[3], 0)
    with open(path, "rb") as stream:
        image = bytearray(stream.read())
    if len(image) > slot_bytes:
        raise SystemExit("{} is larger than the slot".format(path))
    for offset in range(len(image), slot_bytes):
        image.append(1 + (offset * 37 + seed) % 254)
    with open(path, "wb") as stream:
        stream.write(image)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
