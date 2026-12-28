#!/usr/bin/env python3
"""Convert AFL/libFuzzer crash inputs into tardigrade profile YAML files.

Usage::

    python3 fuzz_to_profile.py \\
        --crash-input crashes/id:000000 \\
        --template profiles/naive_bare_copy.yaml \\
        --address-map address_map.yaml \\
        --output profiles/fuzz_crash_000.yaml

The crash input is a raw binary file produced by a fuzzer.  The
*address map* describes how to partition the crash bytes into flash
memory regions so they become ``pre_boot_state`` writes in the
generated profile.

Address map format (YAML)::

    # Each region maps a named area to a flash address + size.
    # Crash bytes are consumed sequentially across regions in order.
    regions:
      - name: metadata
        address: 0x10070000
        size: 16           # consume first 16 bytes of crash input
      - name: header
        address: 0x10038000
        size: 32           # next 32 bytes go here

    # Optional: bytes beyond all regions are ignored.

If no address map is provided, all crash bytes are mapped starting at
the metadata base address derived from the template profile (same
heuristic as ``cbmc_to_profile.py``).
"""

from __future__ import annotations

import argparse
import copy
from pathlib import Path

try:
    import yaml
except ImportError as exc:  # pragma: no cover - runtime dependency check
    raise SystemExit(
        "PyYAML is required for fuzz_to_profile.py (pip install pyyaml)."
    ) from exc

from metadata_writes import derive_meta_base, load_region_map, pack_metadata, parse_number


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Convert AFL/libFuzzer crash inputs into tardigrade profiles."
    )
    parser.add_argument(
        "--crash-input", required=True,
        help="Path to raw binary crash file from the fuzzer.",
    )
    parser.add_argument(
        "--template", required=True,
        help="Template profile YAML to copy.",
    )
    parser.add_argument(
        "--output", required=True,
        help="Output profile path.",
    )
    parser.add_argument(
        "--address-map", default="",
        help="Optional YAML file describing how crash bytes map to flash regions.",
    )
    parser.add_argument(
        "--meta-base",
        type=parse_number,
        default=None,
        help="Metadata base address override (e.g. 0x10070000). "
             "Used when no address map is provided.",
    )
    parser.add_argument(
        "--name-suffix", default="",
        help="Optional suffix appended to the profile name.",
    )
    return parser.parse_args()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    args = parse_args()
    crash_path = Path(args.crash_input)
    template_path = Path(args.template)
    output_path = Path(args.output)

    crash_data = crash_path.read_bytes()
    if not crash_data:
        raise RuntimeError("Crash input file is empty: {}".format(crash_path))

    template_data = yaml.safe_load(template_path.read_text(encoding="utf-8"))
    if not isinstance(template_data, dict):
        raise RuntimeError("Template profile must be a YAML mapping/object.")

    regions = load_region_map(args.address_map)
    base = None if regions else derive_meta_base(template_data, args.meta_base)
    writes = pack_metadata(crash_data, regions, base)
    if not writes:
        raise RuntimeError("No pre_boot_state writes generated from crash input.")

    profile = copy.deepcopy(template_data)
    base_name = str(profile.get("name") or "fuzz_crash")
    suffix = "_{}".format(args.name_suffix) if args.name_suffix else ""
    profile["name"] = "{}_fuzz{}".format(base_name, suffix)
    profile["description"] = (
        "{} (from fuzzer crash input {})".format(
            profile.get("description", "Fuzzer-derived profile"),
            crash_path.name,
        )
    )
    profile["pre_boot_state"] = writes
    expect = profile.setdefault("expect", {})
    if isinstance(expect, dict):
        expect["should_find_issues"] = True

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(yaml.safe_dump(profile, sort_keys=False), encoding="utf-8")
    print(
        "Generated {} with {} pre_boot_state writes from {} ({} bytes).".format(
            output_path,
            len(writes),
            crash_path.name,
            len(crash_data),
        )
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
