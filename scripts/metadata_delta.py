# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Metadata checks shared by Renode's IronPython 2.7 and the host."""


def metadata_delta_violations(fields, deltas, signals):
    """Judge the first recovery boot using its recorded field and marker signals."""
    # A checked image hash takes precedence. Without one, marker_ok alone
    # can just mean that the profile has no content check.
    match = str(signals.get("image_hash_match") or "").strip().lower()
    if match and match != "skipped":
        marker_written = match != "unknown"
    else:
        try:
            actual = int(str(signals.get("marker_actual", 0)), 0)
        except (ValueError, TypeError):
            actual = 0
        marker_written = actual != 0 and bool(signals.get("marker_ok"))

    violations = []
    for name, address, minimum, maximum, when in fields:
        delta = deltas.get(name + "_delta")
        if delta is None:
            continue
        when = when or "always"
        if when == "marker_written" and not marker_written:
            continue
        if when == "marker_not_written" and marker_written:
            continue

        if minimum is not None and delta < minimum:
            if "boot_count" in name:
                category = "boot_count_suppressed"
            elif "rollback" in name or "version" in name:
                category = "rollback_floor_decreased"
            else:
                category = "metadata_delta_below_min"
        elif maximum is not None and delta > maximum:
            if "boot_count" in name:
                category = "boot_count_exhausted"
            else:
                category = "metadata_delta_above_max"
        else:
            continue

        violations.append({
            "field": name,
            "address": "0x{0:08X}".format(address),
            "pre_value": deltas.get(name + "_pre"),
            "post_value": deltas.get(name + "_post"),
            "delta": delta,
            "min_delta": minimum,
            "max_delta": maximum,
            "when": when,
            "finding_category": category,
        })
    return violations
