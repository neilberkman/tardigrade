# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Expected content for the image and ELF files declared by a profile."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path


def input_entries(data):
    """Enumerate original profile keys and paths, before phase expansion."""
    entries = []

    def add(block, prefix=""):
        if not isinstance(block, dict):
            return
        images = block.get("images") or {}
        if isinstance(images, dict):
            entries.extend({"key": prefix + "images." + str(name), "path": path}
                           for name, path in images.items())
        bootloader = block.get("bootloader") or {}
        if isinstance(bootloader, dict) and bootloader.get("elf"):
            entries.append({"key": prefix + "bootloader.elf", "path": bootloader["elf"]})

    add(data)
    for key in ("symbols_elf", "firmware_elf"):
        if data.get(key):
            entries.append({"key": key, "path": data[key]})
    for index, phase in enumerate(data.get("update_sequence") or ()):
        if isinstance(phase, dict):
            add({"images": phase.get("images")}, "update_sequence[{}].".format(index))
    multi = data.get("multi_component") or {}
    if isinstance(multi, dict):
        for index, component in enumerate(multi.get("components") or ()):
            add(component, "multi_component.components[{}].".format(index))
    return entries


def expected_digests(data):
    """Validate expected digest syntax and bind each digest to a declared file."""
    from profile_loader import ProfileError

    if "input_sha256" not in data:
        return {}
    raw = data["input_sha256"]
    if not isinstance(raw, dict):
        raise ProfileError("input_sha256: expected mapping of profile input key to SHA-256")
    paths = {entry["key"]: entry["path"] for entry in input_entries(data)}
    result = {}
    for key, digest in raw.items():
        context = "input_sha256.{}".format(key)
        if not isinstance(digest, str) or re.fullmatch(r"[a-fA-F0-9]{64}", digest) is None:
            raise ProfileError(context + ": expected 64 hexadecimal SHA-256 characters")
        if key not in paths or not isinstance(paths[key], str) or not paths[key].strip():
            raise ProfileError(context + ": expected a declared image or ELF file entry")
        result[key] = digest.lower()
    return result


def validate_pinned_inputs(profile, repo_root, robot_vars):
    """Check only stated expectations and refuse overrides of those entries."""
    from profile_loader import ProfileError

    expected = getattr(profile, "input_sha256", {})
    if not expected:
        return
    entries = {entry["key"]: entry["path"] for entry in profile.input_entries}
    normalize = lambda name: "".join(ch for ch in name.lower() if ch != "_" and not ch.isspace())
    for key, digest in expected.items():
        variables = set()
        if "images." in key:
            slot = key.rsplit("images.", 1)[1]
            variables.update(("IMAGE_" + slot, "IMAGE_" + slot + "_PATH"))
        if key.endswith("bootloader.elf"):
            variables.add("BOOTLOADER_ELF")
        if key in ("symbols_elf", "firmware_elf"):
            variables.add(key.upper())
        if key.startswith("update_sequence["):
            variables.add("UPDATE_SEQUENCE_FILE")
        for variable in robot_vars:
            name = variable.split(":", 1)[0]
            if normalize(name) in {normalize(value) for value in variables}:
                raise ProfileError("--robot-var {} cannot replace pinned input_sha256.{}".format(name, key))
        raw_path = entries[key]
        path = profile.resolve_input_path(repo_root, raw_path, ctx=key)
        try:
            digest_value = hashlib.sha256()
            with open(path, "rb") as stream:
                for block in iter(lambda: stream.read(1 << 20), b""):
                    digest_value.update(block)
            actual = digest_value.hexdigest()
        except OSError as exc:
            raise ProfileError("input_sha256.{}: cannot digest {!r}: {}".format(key, raw_path, exc)) from exc
        if actual != digest:
            raise ProfileError("input_sha256.{}: {!r}: expected {}, actual {}".format(key, raw_path, digest, actual))


def loaded_pin_errors(profile, repo_root, report):
    """Compare stated pins with existing load records, without hashing files."""
    expected = getattr(profile, "input_sha256", {})
    if not expected:
        return [], []
    root = Path(repo_root)
    loads = list(report.get("image_loads", ()))
    for records in report.get("image_loads_by_component", {}).values():
        loads.extend(records)
    errors, unchecked = [], []
    entries = {entry["key"]: entry["path"] for entry in profile.input_entries}
    for key, digest in expected.items():
        raw_path = entries[key]
        path = Path(profile.resolve_input_path(root, raw_path, ctx=key)).resolve()
        matched = [entry for entry in loads if (root / entry["path"]).resolve() == path]
        if not matched:
            unchecked.append(key)
        for entry in matched:
            actual = entry.get("sha256")
            if actual != digest:
                errors.append("input_sha256.{}: {!r}: expected {}, loaded {}".format(key, raw_path, digest, actual))
    return errors, unchecked
