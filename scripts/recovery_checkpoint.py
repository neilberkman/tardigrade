# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""JSON checkpoint helpers shared by the host and Renode's Python runtime."""

import base64
import hashlib
import itertools
import json

from compact_trace import CompactTrace
from recovery_state import PersistentState, RegionState

try:
    from System import Array, Byte, Convert
except ImportError:
    Convert = None


def _encode_bytes(value):
    if Convert is None:
        return base64.b64encode(value).decode("ascii")
    # Renode's Python has the .NET encoder, which yields the same text.
    if hasattr(value, "ToByteArray"):
        return Convert.ToBase64String(value.ToByteArray())
    return Convert.ToBase64String(Array[Byte](bytearray(value)))


def json_digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _write_trace_array(emit, encoder, trace):
    emit("[")
    operations = iter(trace)
    separator = ""
    while True:
        batch = list(itertools.islice(operations, 256))
        if not batch:
            break
        emit(separator + encoder.encode(batch)[1:-1])
        separator = ","
    emit("]")


def trace_json_digest(trace):
    """Hash the same JSON as json_digest without allocating the encoded trace."""
    digest = hashlib.sha256()
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"))
    _write_trace_array(lambda chunk: digest.update(chunk.encode("utf-8")), encoder, trace)
    return digest.hexdigest()


def write_checkpoint_json(stream, data, default=None):
    """Write version 1 JSON without materializing the retained traces."""
    encoder = json.JSONEncoder(default=default, separators=(",", ":"))
    stream.write("{")
    separator = ""
    for key, value in data.items():
        stream.write(separator + encoder.encode(key) + ":")
        if key == "recovery_traces":
            stream.write("[")
            for index, trace in enumerate(value):
                if index:
                    stream.write(",")
                _write_trace_array(stream.write, encoder, trace)
            stream.write("]")
        elif isinstance(value, CompactTrace):
            _write_trace_array(stream.write, encoder, value)
        else:
            for chunk in encoder.iterencode(value):
                stream.write(chunk)
        separator = ","
    stream.write("}")


def validate_checkpoint(data, inputs, host_only=False):
    if data.get("version") != 1:
        raise ValueError("unsupported state search checkpoint version")
    if data.get("final"):
        raise ValueError("state search checkpoint is final")
    recorded = data["inputs"]
    keys = set(inputs) if host_only else set(inputs) | set(recorded)
    mismatches = sorted(key for key in keys if key not in recorded or key not in inputs
                        or recorded[key] != inputs[key])
    if mismatches:
        raise ValueError("state search checkpoint mismatch: " + ", ".join(mismatches))


# Renode's Python parsed and restored checkpoints of 32 MB to 568 MB at
# 6 MB/s or more on a busy host. A third of that, added to the startup
# floor, leaves room for a slower one.
RESUME_BYTES_PER_S = 2.0e6


def resume_allowance_s(size_bytes, floor_s=0.0):
    """Bound the time a resume may spend loading a checkpoint of this size."""
    return float(floor_s) + max(0, int(size_bytes)) / RESUME_BYTES_PER_S


class CheckpointCadence(object):
    """Space recurring saves so writing stays a small share of search time."""

    FLOOR_S = 30.0
    # Nineteen seconds of search per second of writing is one twentieth of
    # wall time spent on saves.
    SEARCH_S_PER_WRITE_S = 19.0

    def __init__(self, write_s=0.0):
        self.started_at = None
        self.saved_at = None
        self.finished_at = None
        self.write_s = float(write_s)
        self.booted = 0
        self.count = 0
        self.total_s = 0.0
        self.longest_s = 0.0

    def next_due(self):
        """Return the earliest time of the next recurring save."""
        ratio = self.SEARCH_S_PER_WRITE_S
        spaced = self.saved_at + max(self.FLOOR_S, ratio * self.write_s)
        # Every save so far and one more like the last must fit in their
        # share of the wall time elapsed when that next save finishes. A
        # save that cost more than the one before it is repaid here.
        afforded = self.started_at + (ratio + 1.0) * self.total_s + ratio * self.write_s
        return max(spaced, afforded)

    def due(self, now, booted):
        if self.saved_at is None:
            if self.started_at is None:
                self.started_at = now
            return True
        # The first boot result is saved at once so that a hang in the
        # second boot still leaves evidence.
        if booted and not self.booted:
            return True
        return now >= self.next_due()

    def saved(self, started, finished, booted=None):
        if self.started_at is None:
            self.started_at = started
        self.write_s = max(0.0, finished - started)
        self.finished_at = finished
        self.count += 1
        self.total_s += self.write_s
        self.longest_s = max(self.longest_s, self.write_s)
        if booted is not None:
            self.saved_at = finished
            self.booted = booted

    def report(self):
        if self.count == 0:
            return {"count": 0, "write_s": 0.0, "longest_write_s": 0.0}
        report = {
            "count": self.count,
            "write_s": round(self.total_s, 3),
            "longest_write_s": round(self.longest_s, 3),
            "wall_s": round(self.finished_at - self.started_at, 3),
        }
        if self.saved_at is not None:
            report["interval_s"] = round(self.next_due() - self.saved_at, 3)
        return report


def partial_report(summary, checkpoint_name, rows, elapsed_s, longest_work_s):
    """Describe an unfinished search and point at the rows in its checkpoint.

    The checkpoint already holds every result row. Repeating only the scalar
    counters keeps this file small however many states have been booted.
    """
    search = dict(
        (key, value) for key, value in summary.items()
        if not isinstance(value, (dict, list, tuple))
    )
    search.update(
        complete=False, stopped_reason="in_progress", elapsed_s=round(elapsed_s, 3),
        checkpoint=checkpoint_name, longest_work_s=dict(longest_work_s),
    )
    return {
        "summary": {"runtime_sweep": {"recovery_state_search": search,
                                      "campaign_complete": False}},
        "runtime_sweep_results_source": {
            "path": checkpoint_name, "key": "results", "rows": rows,
        },
    }


class SnapshotWriter(object):
    """Store each immutable NVM chunk once across all pending states.

    A search calls this between boots. Inside Renode, hashing chunk bytes or
    encoding them with the standard base64 module at that point leaves every
    later bootloader image reload about twice as slow. Chunks are therefore
    recognized by object first and by their encoded text second.
    """

    def __init__(self):
        self.states = {}
        self.chunks = []
        self._chunk_objects = {}
        self._chunk_texts = {}

    def _chunk_index(self, chunk):
        known = self._chunk_objects.get(id(chunk))
        if known is not None:
            return known[0]
        text = _encode_bytes(chunk)
        index = self._chunk_texts.get(text)
        if index is None:
            index = len(self.chunks)
            self.chunks.append(text)
            self._chunk_texts[text] = index
        # Holding the chunk keeps its id from being reused by another one.
        self._chunk_objects[id(chunk)] = (index, chunk)
        return index

    def reference(self, state):
        identity = state.identity_hex()
        if identity not in self.states:
            regions = []
            for region in state.regions:
                indices = [self._chunk_index(chunk) for chunk in region.chunks]
                regions.append([region.name, region.base_address, region.chunk_size, indices])
            self.states[identity] = {
                "regions": regions,
                "uncorrectable_words": sorted(state.uncorrectable_words),
                "persistent_values": dict(
                    (name, _encode_bytes(value))
                    for name, value in state.persistent_values
                ),
            }
        return identity


def _decode_bytes(value):
    raw = base64.b64decode(value)
    if isinstance(raw, bytes):
        return raw
    # IronPython's base64 module returns one character per decoded octet.
    return bytes(bytearray(raw, "latin-1"))


def select_snapshot(data, identity):
    """Return one snapshot with only the chunks it references."""
    entry = data["snapshots"][identity]
    source_chunks = data["chunks"]
    chunks = []
    remapped = {}
    regions = []
    for name, base, size, indices in entry["regions"]:
        selected_indices = []
        for index in indices:
            if index not in remapped:
                remapped[index] = len(chunks)
                chunks.append(source_chunks[index])
            selected_indices.append(remapped[index])
        regions.append([name, base, size, selected_indices])
    snapshot = dict(entry, regions=regions)
    return {"version": 1, "snapshots": {identity: snapshot}, "chunks": chunks}


def restore_snapshots(data):
    chunks = [_decode_bytes(chunk) for chunk in data["chunks"]]
    states = {}
    for identity, entry in data["snapshots"].items():
        regions = [
            RegionState(name, base, [chunks[i] for i in indices], size)
            for name, base, size, indices in entry["regions"]
        ]
        state = PersistentState(
            regions, entry["uncorrectable_words"],
            dict((name, _decode_bytes(value))
                 for name, value in entry["persistent_values"].items()),
        )
        if state.identity_hex() != identity:
            raise ValueError("state search checkpoint snapshot mismatch: " + identity)
        states[identity] = state
    return states
