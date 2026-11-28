# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Erase-unit accounting shared by the Renode runtime and report writer."""

# Keys are concrete controller types. Configurable storage and erase-free
# models have no part rating. See docs/flash-timing.md for the sources.
RATED_ENDURANCE = {
    "NRF52NVMC": 10000,
    "STM32F1FlashController": 10000,
    "STM32F4FlashController": 10000,
    "STM32F4FastFlash": 10000,
    "STM32L4FlashController": 10000,
    "STM32H7FlashController": 10000,
    "STM32H7FastFlash": 10000,
    "CFIFlash": 100000,
    "SPINORFlash": 100000,
    "I2CEEPROM": 1000000,
}

FAILURE_MODELS = frozenset(RATED_ENDURANCE) | {"NVMemory"}


def run_wear_evidence(payload):
    """Read wear from an audit or a report assembled from raw runtime rows."""
    evidence = payload.get("flash_wear")
    if isinstance(evidence, dict):
        return evidence
    for row in payload.get("runtime_sweep_results", []):
        evidence = row.get("flash_wear")
        if isinstance(evidence, dict):
            return evidence
    return None


def wear_counts(text, base, endurance=None):
    """Return used units sorted by erase count, then device-relative offset."""
    units = {}
    for line in text.splitlines():
        offset, size, pc, count = map(int, line.split(","))
        unit = units.setdefault((offset, size), {
            "offset": offset, "size": size, "address": None if base is None else base + offset,
            "erases": 0, "issuers": [],
        })
        unit["erases"] += count
        unit["issuers"].append({"pc": pc or None, "erases": count})
    for unit in units.values():
        unit["issuers"].sort(key=lambda item: item["pc"] or 0)
        erases = unit["erases"]
        unit["updates_to_endurance"] = (endurance + erases - 1) // erases if endurance else None
    return sorted(units.values(), key=lambda unit: (-unit["erases"], unit["offset"], unit["size"]))


def wear_failure(text, base):
    if not text:
        return None
    operation, offset, size, erases, address, pc = text.split(",")
    offset, size, erases, address, pc = map(int, (offset, size, erases, address, pc))
    return {
        "operation": operation, "offset": offset, "size": size, "erase_count": erases,
        "address": None if base is None else base + offset,
        "operation_address": None if base is None else base + address,
        "pc": pc or None,
    }


def resolve_wear_issuers(evidence, resolve_pc):
    """Attach an ELF function only when the sampled PC resolves to one."""
    def add_function(record):
        pc = record.get("pc")
        if pc is not None:
            resolved = resolve_pc(pc & ~1) or {}
            if resolved.get("function"):
                record["function"] = resolved["function"]

    for name in ("sectors", "cumulative_sectors"):
        for sector in evidence.get(name, []):
            for issuer in sector["issuers"]:
                add_function(issuer)
    if evidence.get("first_failure"):
        add_function(evidence["first_failure"])
    for cycle in evidence.get("cycles", []):
        for phase in cycle["boots"]:
            if phase.get("failure"):
                add_function(phase["failure"])
