# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Expected contents of profile images and ELFs."""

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
    """Validate digest syntax before resolving any of the profile inputs."""
    from profile_loader import ProfileError

    if "input_sha256" not in data:
        return {}
    raw = data["input_sha256"]
    if not isinstance(raw, dict):
        raise ProfileError("input_sha256: expected mapping of profile input key to SHA-256")
    result = {}
    for key, digest in raw.items():
        context = "input_sha256.{}".format(key)
        if not isinstance(digest, str) or re.fullmatch(r"[a-fA-F0-9]{64}", digest) is None:
            raise ProfileError(context + ": expected 64 hexadecimal SHA-256 characters")
        result[key] = digest.lower()
    return result


class InputPins:
    """Bind pins to files as the loader selects its image and symbol sources."""

    def __init__(self, data, profile_path, repo_root):
        from profile_loader import _resolve_profile_input_path

        self.expected = expected_digests(data)
        self.entries = {}
        if not self.expected:
            return
        for entry in input_entries(data):
            key, raw = entry["key"], entry["path"]
            if not isinstance(raw, str) or not raw.strip():
                continue
            if key in self.expected:
                path = _resolve_profile_input_path(
                    raw, repo_root=repo_root, profile_path=profile_path, ctx=key
                )
                self.bind(key, raw, path)

    def bind(self, key, raw, path):
        """Keep the profile spelling for diagnostics and the chosen path for reads."""
        if key in self.expected:
            self.entries[key] = {"key": key, "path": raw, "resolved": path,
                                 "digest": self.expected[key]}

    def finish(self, profile, repo_root):
        """Reject pins without an effective input, including unused image ELFs."""
        from profile_loader import ProfileError

        if any(str(key).startswith("offset_image.") for key in self.expected):
            from trigger_discovery import offset_image_input

            entry = offset_image_input(profile, repo_root)
            if entry:
                self.bind(*entry)
        for key in self.expected:
            if key not in self.entries:
                raise ProfileError(
                    "input_sha256.{}: expected a declared image or ELF file entry".format(key)
                )
        profile.input_sha256 = self.expected
        profile.input_entries = list(self.entries.values())


def check_pinned_file(entries, path, *, contents=None, actual=None, source_key=None):
    """Verify the file actually selected, including aliases of a pinned path."""
    if not entries:
        return None
    from profile_loader import InputDigestError

    path = Path(path).resolve()
    for entry in entries:
        if entry["key"] != source_key and entry["resolved"].resolve() != path:
            continue
        key, raw_path, digest = entry["key"], entry["path"], entry["digest"]
        if actual is None:
            try:
                if contents is not None:
                    actual = hashlib.sha256(contents).hexdigest()
                else:
                    digest_value = hashlib.sha256()
                    with path.open("rb") as stream:
                        for block in iter(lambda: stream.read(1 << 20), b""):
                            digest_value.update(block)
                    actual = digest_value.hexdigest()
            except OSError as exc:
                raise InputDigestError("input_sha256.{}: cannot digest {!r}: {}".format(key, raw_path, exc)) from exc
        if actual != digest:
            raise InputDigestError("input_sha256.{}: {!r}: expected {}, actual {}".format(key, raw_path, digest, actual))
    return actual


def read_input_bytes(path, entries, *, source_key=None):
    """Return the verified bytes for a parser that reads the whole file."""
    data = path.read_bytes()
    check_pinned_file(entries, path, contents=data, source_key=source_key)
    return data


def validate_pinned_inputs(profile, repo_root, robot_vars):
    """Check only stated expectations and refuse overrides of those entries."""
    from profile_loader import ProfileError

    expected = getattr(profile, "input_sha256", {})
    if not expected:
        return
    entries = {entry["key"]: entry for entry in profile.input_entries}
    normalize = lambda name: "".join(ch for ch in name.lower() if ch != "_" and not ch.isspace())
    for key in expected:
        variables = set()
        image = re.match(r"(?:update_sequence\[\d+\]\.|multi_component\.components\[\d+\]\.)?"
                         r"(?:images|image_symbols_elf|offset_image)\.(.+)", key)
        if image:
            slot = image.group(1)
            variables.update(("IMAGE_" + slot, "IMAGE_" + slot + "_PATH"))
        elif key.endswith("bootloader.elf"):
            variables.add("BOOTLOADER_ELF")
        if key in ("symbols_elf", "firmware_elf"):
            variables.add(key.upper())
        if key.startswith("update_sequence["):
            variables.add("UPDATE_SEQUENCE_FILE")
        for variable in robot_vars:
            name = variable.split(":", 1)[0]
            if normalize(name) in {normalize(value) for value in variables}:
                raise ProfileError("--robot-var {} cannot replace pinned input_sha256.{}".format(name, key))
        entry = entries[key]
        check_pinned_file([entry], entry["resolved"])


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
    entries = {entry["key"]: entry for entry in profile.input_entries}
    for key, digest in expected.items():
        raw_path = entries[key]["path"]
        path = entries[key]["resolved"].resolve()
        matched = [entry for entry in loads if (root / entry["path"]).resolve() == path]
        if not matched:
            unchecked.append(key)
        for entry in matched:
            actual = entry.get("sha256")
            if actual != digest:
                errors.append("input_sha256.{}: {!r}: expected {}, loaded {}".format(key, raw_path, digest, actual))
    return errors, unchecked
