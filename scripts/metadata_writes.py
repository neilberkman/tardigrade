# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Place fuzzer bytes and CBMC byte assignments in pre_boot_state."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

import yaml


def parse_number(value: int | str) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def derive_meta_base(
    template: dict[str, Any], override: int | None, mapped_address: int | None = None
) -> int:
    """Use the override, the matched array address or the highest slot end."""
    if override is not None:
        return parse_number(override)
    if mapped_address is not None:
        return parse_number(mapped_address)
    memory = template.get("memory")
    slots = memory.get("slots") if isinstance(memory, dict) else None
    ends = []
    if isinstance(slots, dict):
        for slot in slots.values():
            if not isinstance(slot, dict) or slot.get("base") is None or slot.get("size") is None:
                continue
            ends.append(parse_number(slot["base"]) + parse_number(slot["size"]))
    if not ends:
        raise ValueError(
            "Cannot infer the metadata base from memory.slots. Supply --meta-base or --address-map."
        )
    return max(ends)


def load_region_map(path: str | None) -> list[dict[str, Any]]:
    if not path:
        return []
    return parse_regions(yaml.safe_load(Path(path).read_text(encoding="utf-8")))


def parse_regions(raw: Any) -> list[dict[str, Any]]:
    """Read a sequence of absolute destinations and byte counts."""
    if not isinstance(raw, dict) or "regions" not in raw:
        raise ValueError("Address map must be a YAML object with a 'regions' list.")
    if not isinstance(raw["regions"], list):
        raise ValueError("'regions' must be a list.")
    regions = []
    for i, entry in enumerate(raw["regions"]):
        if not isinstance(entry, dict):
            raise ValueError(f"regions[{i}]: expected a mapping.")
        name = str(entry.get("name", f"region_{i}"))
        if entry.get("address") is None or entry.get("size") is None:
            raise ValueError(f"regions[{i}] ('{name}'): 'address' and 'size' are required.")
        regions.append({
            "name": name,
            "address": parse_number(entry["address"]),
            "size": parse_number(entry["size"]),
        })
    return regions


def pack_metadata(
    data: bytes | dict[int, int],
    regions: Sequence[dict[str, Any]] = (),
    base_address: int | None = None,
) -> list[dict[str, str]]:
    """Pack bytes or sparse byte assignments, padding each region separately."""
    sparse = isinstance(data, dict)
    if not regions:
        if base_address is None:
            raise ValueError("Flat metadata writes require a base address.")
        size = max(data, default=-1) + 1 if sparse else len(data)
        regions = [{"address": base_address, "size": size}]

    writes = []
    start = 0
    for region in regions:
        end = start + region["size"]
        if sparse:
            # Unassigned bytes within a word are zero. Skip wholly unassigned words.
            offsets = sorted({(i - start) // 4 * 4 for i in data if start <= i < end})
        else:
            offsets = range(0, min(end, len(data)) - start, 4)
        for offset in offsets:
            first = start + offset
            stop = min(first + 4, end)
            chunk = bytes(data.get(i, 0) for i in range(first, stop)) if sparse else data[first:stop]
            writes.append({
                "address": f"0x{region['address'] + offset:08X}",
                "u32": f"0x{int.from_bytes(chunk, 'little'):08X}",
            })
        start = end
    return writes
