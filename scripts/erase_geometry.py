"""Erase-region lookup shared by host tools and IronPython 2.7 runtimes."""
from bisect import bisect_right
from functools import partial


class EraseRegions(list):
    """Priority-ordered records with a disjoint index for repeated lookups."""

    def __init__(self, regions=()):
        list.__init__(self, regions)
        spans = []
        for entry in self:
            if isinstance(entry, dict):
                base = int(entry["base"])
                end = base + int(entry["size"])
                unit = int(entry.get("sector_size", entry.get("erase_size")))
                origin = int(entry.get("sector_base", base))
            elif hasattr(entry, "base"):
                base, end, unit = int(entry.base), int(entry.base + entry.size), int(entry.sector_size)
                origin = base
            else:
                base, end, unit = map(int, entry)
                origin = base
            if unit <= 0:
                continue
            remaining = [(base, end)]
            for lo, hi, _unit, _origin in spans:
                remaining = [(a, b) for start, stop in remaining
                             for a, b in ((start, min(stop, lo)), (max(start, hi), stop)) if a < b]
            spans.extend((lo, hi, unit, origin) for lo, hi in remaining)
        self._spans = sorted(spans)
        self._starts = [span[0] for span in self._spans]


def prepare_erase_regions(regions):
    return regions if isinstance(regions, EraseRegions) else EraseRegions(regions or ())


def erase_geometry_at(address, erase_regions=None, page_size=4096, slot_base=None):
    """Return (unit, sector start), or (None, None) without known geometry.

    Earlier regions have priority. An explicit None fallback supplies no unit;
    this lets hash reserves distinguish unknown geometry from a run default.
    """
    address = int(address)
    regions = prepare_erase_regions(erase_regions)
    index = bisect_right(regions._starts, address) - 1
    if index >= 0 and address < regions._spans[index][1]:
        _lo, _hi, unit, origin = regions._spans[index]
    elif page_size:
        unit, origin = int(page_size), 0
    else:
        return None, None
    start = origin + ((address - origin) // unit) * unit
    return unit, max(int(slot_base), start) if slot_base is not None else start


def bind_erase_geometry(erase_regions, page_size):
    """Bind one prepared geometry to the shared lookup's keyword arguments."""
    return partial(erase_geometry_at, erase_regions=prepare_erase_regions(erase_regions),
                   page_size=page_size)
