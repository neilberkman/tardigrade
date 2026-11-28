# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Build-independent cut identities and trace matching, also used in Renode."""

import hashlib
import json


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(value):
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()


def cut_identity(key):
    return {field: value for field, value in key.items() if field != "index_hint"}


def entry_id(keys):
    return "chain-" + digest([cut_identity(key) for key in keys])[:24]


def cut_keys(operations, frames, flash_base, ranges):
    """Count occurrences in the entire boot trace, before search filters."""
    occurrences = {}
    keys = []
    for operation, names in zip(operations, frames):
        if not names:
            keys.append(None)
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
        keys.append({
            "kind": kind, "function": function, "call_chain": list(names[1:]),
            "target": target, "occurrence": occurrence,
            "index_hint": int(operation["operation_index"]),
        })
    return keys


class TraceKeys(object):
    def __init__(self, keys):
        self.by_index = {}
        self.by_identity = {}
        self.by_target_occurrence = {}
        for key in keys:
            if key is None:
                continue
            self.by_index[key["kind"], key["index_hint"]] = key
            identity = cut_identity(key)
            self.by_identity[canonical(identity)] = key
            identity.pop("call_chain")
            self.by_target_occurrence.setdefault(canonical(identity), []).append(key)

    def resolve(self, key):
        identity = cut_identity(key)
        observed = self.by_identity.get(canonical(identity))
        if observed is not None:
            return {"status": "exact", "observed": observed}
        identity.pop("call_chain")
        matches = self.by_target_occurrence.get(canonical(identity), ())
        if len(matches) == 1:
            return {"status": "approximate", "observed": matches[0],
                    "differences": ["call_chain"]}
        if matches:
            return {"status": "not_found", "reason": "ambiguous matching operations"}
        operation = "write" if key["kind"] == "write" else "erase"
        return {"status": "not_found", "reason":
                "The {} this cut landed on no longer happens".format(operation)}
