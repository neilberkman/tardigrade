# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Build-independent cut identities and trace matching, also used in Renode."""

import fnmatch
import hashlib
import json


def _is_declared_driver_function(name, patterns):
    if not name or not patterns:
        return False
    text = str(name).strip()
    if not text:
        return False
    base = text.split(".", 1)[0]
    for raw in patterns:
        pat = str(raw or "").strip()
        if not pat:
            continue
        if (
            text == pat
            or base == pat
            or fnmatch.fnmatchcase(text, pat)
            or fnmatch.fnmatchcase(base, pat)
        ):
            return True
    return False


def strip_driver_frames(names, driver_functions=()):
    """Drop frames matching explicitly declared driver_functions patterns.

    Falls back to the original frame list if every frame matches so a cut
    operation never loses its call-context identity.
    """
    if not names:
        return []
    if not driver_functions:
        return list(names)
    filtered = [
        name for name in names
        if not _is_declared_driver_function(name, driver_functions)
    ]
    return filtered if filtered else list(names)


def normalize_key_driver_functions(key, driver_functions=()):
    """Return a copy of a cut key with declared driver_functions stripped."""
    if not isinstance(key, dict) or not driver_functions:
        return key
    fn = key.get("function")
    if not fn:
        return key
    raw_chain = key.get("call_chain")
    frames = [fn] + (list(raw_chain) if isinstance(raw_chain, (list, tuple)) else [])
    stripped = strip_driver_frames(frames, driver_functions)
    if stripped == frames:
        return key
    normalized = dict(key)
    normalized["function"] = stripped[0]
    normalized["call_chain"] = stripped[1:]
    return normalized


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value):
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()


def cut_identity(key):
    hints = {"index_hint", "group_size_hint", "call_chain_occurrence_hint"}
    return {field: value for field, value in key.items() if field not in hints}


def entry_id(keys):
    return "chain-" + digest([cut_identity(key) for key in keys])[:24]


def cut_keys(operations, frames, flash_base, ranges, driver_functions=()):
    """Count occurrences in the entire boot trace, before search filters."""
    occurrences = {}
    chain_occurrences = {}
    group_sizes = {}
    groups = []
    keys = []
    for operation, raw_names in zip(operations, frames):
        if operation.get('kind') == 'store':
            keys.append(None)
            groups.append(None)
            continue
        names = strip_driver_frames(raw_names, driver_functions)
        if not names:
            keys.append(None)
            groups.append(None)
            continue
        address = flash_base + int(operation["offset"])
        target = {"address": address}
        for name, start, end in ranges:
            if start <= address < end:
                target = {"range": name, "offset": address - start}
                break
        kind = str(operation["kind"])
        function = names[0]
        group = (kind, function, canonical(target))
        occurrence = occurrences.get(group, 0) + 1
        occurrences[group] = occurrence
        call_chain = list(names[1:])
        chain_group = group + (canonical(call_chain),)
        chain_occurrence = chain_occurrences.get(chain_group, 0) + 1
        chain_occurrences[chain_group] = chain_occurrence
        group_sizes[group] = group_sizes.get(group, 0) + 1
        groups.append(group)
        keys.append({
            "kind": kind, "function": function, "call_chain": call_chain,
            "target": target, "occurrence": occurrence,
            "call_chain_occurrence_hint": chain_occurrence,
            "index_hint": int(operation["operation_index"]),
        })
    for key, group in zip(keys, groups):
        if key is not None:
            key["group_size_hint"] = group_sizes[group]
    return keys


def _approximate_differences(
    recorded_key,
    observed_key,
    recorded_size=None,
    current_size=None,
    recorded_chain_occurrence=None,
):
    """Return the actual field differences between a recorded key and an observed match."""
    diffs = []
    if list(observed_key.get("call_chain") or ()) != list(
        recorded_key.get("call_chain") or ()
    ):
        diffs.append("call_chain")
    elif (
        recorded_chain_occurrence is not None
        and observed_key.get("call_chain_occurrence_hint")
        != recorded_chain_occurrence
    ):
        diffs.append("call_chain_occurrence")
    if int(observed_key.get("occurrence", 0)) != int(
        recorded_key.get("occurrence", 0)
    ):
        diffs.append("occurrence")
    elif (
        recorded_size is not None
        and current_size is not None
        and int(current_size) != int(recorded_size)
    ):
        diffs.append("group_size")
    return diffs


class TraceKeys(object):
    def __init__(self, keys):
        self.by_index = {}
        self.by_identity = {}
        self.by_target_occurrence = {}
        self.by_chain_occurrence = {}
        self.group_sizes = {}
        for key in keys:
            if key is None:
                continue
            self.by_index[key["kind"], key["index_hint"]] = key
            identity = cut_identity(key)
            self.by_identity[canonical(identity)] = key
            target_occurrence = dict(identity)
            target_occurrence.pop("call_chain")
            self.by_target_occurrence.setdefault(
                canonical(target_occurrence), []
            ).append(key)
            group = dict(target_occurrence)
            group.pop("occurrence")
            group_key = canonical(group)
            self.group_sizes[group_key] = self.group_sizes.get(group_key, 0) + 1
            chain_occurrence = key.get("call_chain_occurrence_hint")
            if isinstance(chain_occurrence, int) and not isinstance(
                chain_occurrence, bool
            ):
                chain_key = dict(group, call_chain=identity["call_chain"])
                chain_key["call_chain_occurrence_hint"] = chain_occurrence
                self.by_chain_occurrence.setdefault(
                    canonical(chain_key), []
                ).append(key)

    def resolve(self, key):
        identity = cut_identity(key)
        observed = self.by_identity.get(canonical(identity))
        recorded_size = key.get("group_size_hint")
        recorded_chain_occurrence = key.get("call_chain_occurrence_hint")
        has_stability_hints = (
            isinstance(recorded_size, int)
            and not isinstance(recorded_size, bool)
            and recorded_size > 0
            and isinstance(recorded_chain_occurrence, int)
            and not isinstance(recorded_chain_occurrence, bool)
            and recorded_chain_occurrence > 0
        )
        target_occurrence = dict(identity)
        call_chain = target_occurrence.pop("call_chain")
        group = dict(target_occurrence)
        group.pop("occurrence")
        current_size = self.group_sizes.get(canonical(group), 0)
        if not has_stability_hints:
            if observed is not None:
                return {"status": "exact", "observed": observed}
            matches = self.by_target_occurrence.get(canonical(target_occurrence), ())
            if len(matches) == 1:
                return {
                    "status": "approximate",
                    "observed": matches[0],
                    "differences": _approximate_differences(key, matches[0]),
                }
            if matches:
                return {"status": "not_found", "reason": "ambiguous matching operations"}
            operation = "write" if key["kind"] == "write" else "erase"
            return {"status": "not_found", "reason":
                    "The {} this cut landed on no longer happens".format(operation)}

        if (
            observed is not None
            and current_size == recorded_size
            and observed.get("call_chain_occurrence_hint")
            == recorded_chain_occurrence
        ):
            return {"status": "exact", "observed": observed}

        chain_key = dict(group, call_chain=call_chain)
        chain_key["call_chain_occurrence_hint"] = recorded_chain_occurrence
        chain_matches = self.by_chain_occurrence.get(canonical(chain_key), ())
        if len(chain_matches) == 1:
            return {
                "status": "approximate",
                "observed": chain_matches[0],
                "differences": _approximate_differences(
                    key,
                    chain_matches[0],
                    recorded_size=recorded_size,
                    current_size=current_size,
                    recorded_chain_occurrence=recorded_chain_occurrence,
                ),
            }
        if len(chain_matches) > 1:
            return {"status": "not_found", "reason": "ambiguous matching operations"}

        matches = self.by_target_occurrence.get(canonical(target_occurrence), ())
        if current_size == recorded_size and len(matches) == 1:
            return {
                "status": "approximate",
                "observed": matches[0],
                "differences": _approximate_differences(
                    key,
                    matches[0],
                    recorded_size=recorded_size,
                    current_size=current_size,
                    recorded_chain_occurrence=recorded_chain_occurrence,
                ),
            }
        if len(matches) == 1:
            matches = ()
        if len(matches) > 1:
            return {"status": "not_found", "reason": "ambiguous matching operations"}
        operation = "write" if key["kind"] == "write" else "erase"
        reason = "The {} this cut landed on no longer happens".format(operation)
        if current_size and current_size != recorded_size:
            reason += " (operation group changed from {} to {})".format(
                recorded_size, current_size
            )
        return {"status": "not_found", "reason": reason}
