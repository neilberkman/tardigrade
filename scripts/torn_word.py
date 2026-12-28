# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Torn-word choices shared by the host and Renode's IronPython 2.7."""

VALID_MRAM_TORN_WORD_MODES = (
    "half", "half_retain", "untouched", "erased", "programmed",
    "uncorrectable", "corrupted",
)
VALID_TORN_WORD_MODES = (
    "fixed", "untouched", "programmed", "partial_bits", "uncorrectable",
)
DEFAULT_WEIGHT = 1

try:
    _integer_types = (int, long)
except NameError:
    _integer_types = (int,)


def mode_names(modes):
    return ", ".join(modes[:-1]) + ", or " + modes[-1]


def choice_error(mode, weight, valid_modes, choices):
    """Check a decoded entry, leaving diagnostics to the input adapter."""
    if mode not in valid_modes:
        return "unknown"
    if any(mode == seen for seen, _ in choices):
        return "duplicate"
    if isinstance(weight, bool) or not isinstance(weight, _integer_types) or weight <= 0:
        return "weight"
    return None


def parse_wire_choices(text, field, valid_modes):
    """Decode mode:weight pairs. An empty wire value selects the scalar mode."""
    choices = []
    for item in str(text or "").split(","):
        item = item.strip().lower()
        if not item:
            continue
        mode, _, weight_text = item.partition(":")
        mode = mode.strip()
        weight_text = weight_text.strip() or str(DEFAULT_WEIGHT)
        weight = int(weight_text) if weight_text.isdigit() else None
        error = choice_error(mode, weight, valid_modes, choices)
        if error == "unknown":
            raise ValueError("{}: unknown mode {!r}; valid: {}".format(
                field, mode, ", ".join(valid_modes)
            ))
        if error == "duplicate":
            raise ValueError("{}: duplicate mode {!r}".format(field, mode))
        if error == "weight":
            raise ValueError("{}: weight for {!r} must be a positive integer, got {!r}".format(
                field, mode, weight_text
            ))
        choices.append((mode, weight))
    return choices


def draw_weighted_mode(fault_at, choices, seed, domain):
    """Draw from the weights with a separate SplitMix64 domain per operation."""
    if not choices:
        raise ValueError("choices must be non-empty")
    mask64 = 0xFFFFFFFFFFFFFFFF
    x = (((int(seed) & 0xFFFFFFFF) << 32) | (int(fault_at) & 0xFFFFFFFF)) & mask64
    x ^= domain
    x = (x + 0x9E3779B97F4A7C15) & mask64
    x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & mask64
    x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & mask64
    x = x ^ (x >> 31)
    total = sum(int(weight) for _, weight in choices)
    if total <= 0:
        raise ValueError("choices total weight must be positive")
    pick = x % total
    for mode, weight in choices:
        if pick < int(weight):
            return str(mode)
        pick -= int(weight)
    return str(choices[-1][0])
