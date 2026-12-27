# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""JSON checkpoint helpers shared by the host and Renode's Python runtime."""

import base64
import hashlib
import itertools
import json
import os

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
        if key == "_snapshot_order":
            continue
        stream.write(separator + encoder.encode(key) + ":")
        if key in ("recovery_traces", "new_traces"):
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


def partial_report(summary, checkpoint_name, rows, elapsed_s, longest_work_s, notices=None):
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
    report = {
        "summary": {"runtime_sweep": {"recovery_state_search": search,
                                      "campaign_complete": False}},
        "runtime_sweep_results_source": {
            "path": checkpoint_name, "key": "results", "rows": rows,
        },
    }
    if notices is not None:
        report["notices"] = notices
    return report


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
        self._state_order = []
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
            self._state_order.append(identity)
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


JOURNAL_FORMAT = "journal_v1"
_JOURNAL_META_KEYS = frozenset((
    "record_type",
    "version",
    "inputs",
    "chunks_start",
    "new_chunks",
    "new_snapshots",
    "results_start",
    "new_results",
    "updated_results",
    "traces_start",
    "new_traces",
))


def checkpoint_journal_path(checkpoint_path):
    """Return the default delta journal sidecar path for a checkpoint.

    A checkpoint's stub names the journal it reads. A writer whose checkpoint
    path already has a journal on disk starts its own under a numbered name
    (see ``checkpoint_journal_files``).
    """
    return str(checkpoint_path) + ".journal.jsonl"


def _numbered_journal_path(checkpoint_path, index):
    if index == 0:
        return checkpoint_journal_path(checkpoint_path)
    return "{}.journal.{}.jsonl".format(checkpoint_path, index)


def checkpoint_journal_files(checkpoint_path):
    """Return every journal sidecar on disk that belongs to checkpoint_path."""
    path_str = str(checkpoint_path)
    directory = os.path.dirname(os.path.abspath(path_str))
    prefix = os.path.basename(path_str) + ".journal."
    suffix = "jsonl"
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    found = []
    for name in names:
        if not name.startswith(prefix) or not name.endswith(suffix):
            continue
        index = name[len(prefix):len(name) - len(suffix)]
        if index == "" or (index.endswith(".") and index[:-1].isdigit()):
            found.append(os.path.join(directory, name))
    return sorted(found)


def _unused_journal_path(checkpoint_path):
    """Return a journal sidecar path that no file on disk has yet."""
    index = 0
    while True:
        candidate = _numbered_journal_path(str(checkpoint_path), index)
        if not os.path.exists(candidate):
            return candidate
        index += 1


def cleanup_checkpoint_journal(checkpoint_path, keep=None):
    """Remove the incremental journal sidecars associated with checkpoint_path.

    ``keep`` names one journal to leave in place.
    """
    kept = os.path.abspath(str(keep)) if keep else None
    for journal_path in checkpoint_journal_files(checkpoint_path):
        if kept is not None and os.path.abspath(journal_path) == kept:
            continue
        try:
            os.unlink(journal_path)
        except OSError:
            pass


def checkpoint_total_size_bytes(checkpoint_path):
    """Return total serialized bytes for a monolithic or journaled checkpoint."""
    path_str = str(checkpoint_path)
    total = os.path.getsize(path_str) if os.path.isfile(path_str) else 0
    for journal_path in checkpoint_journal_files(path_str):
        if os.path.isfile(journal_path):
            total += os.path.getsize(journal_path)
    return total


def _atomic_write_checkpoint_file(path, payload, default=None):
    path_str = str(path)
    temporary = path_str + ".tmp." + str(os.getpid())
    try:
        with open(temporary, "w") as stream:
            write_checkpoint_json(stream, payload, default=default)
        if hasattr(os, "replace"):
            os.replace(temporary, path_str)
        else:
            from System.IO import File
            if os.path.isfile(path_str):
                File.Replace(temporary, path_str, None)
            else:
                File.Move(temporary, path_str)
    finally:
        if os.path.isfile(temporary):
            try:
                os.unlink(temporary)
            except OSError:
                pass


def _result_row_signature(row):
    if not isinstance(row, dict):
        return (0, 0, 0)
    rss = row.get("recovery_state_search")
    if not isinstance(rss, dict):
        return (0, 0, len(row))
    eq = rss.get("equivalent_chains")
    eq_len = len(eq) if isinstance(eq, (list, tuple)) else 0
    eq_count = rss.get("equivalent_chain_count", eq_len)
    return (eq_len, eq_count, len(row), "_sibling_snapshot_comparison" in row)


class IncrementalCheckpointWriter(object):
    """Append only newly added chunks, snapshots, rows, and traces per save.

    Eliminates O(N^2) full-document JSON re-serialization inside IronPython
    while keeping the checkpoint file atomically resumable after any crash.

    The first save writes its journal under a name no file has yet, switches
    the stub to it atomically, and only then removes the journals of earlier
    writers. A checkpoint already at ``checkpoint_path`` (the one a resumed
    search was restored from, when both use the same path) therefore stays
    loadable until this writer's first save is complete.
    """

    def __init__(self, checkpoint_path, default=None, write_stub=None):
        self.checkpoint_path = str(checkpoint_path)
        self.journal_path = None
        self.default = default
        self._write_stub = write_stub
        self.snapshot_writer = SnapshotWriter()
        self._initialized = False
        self._flushed_chunks = 0
        self._flushed_states = 0
        self._known_snapshots = set()
        self._flushed_results = 0
        self._flushed_traces = 0
        self._row_signatures = []
        self._journal_bytes = 0

    def write_delta(self, data):
        chunks = data.get("chunks") or []
        if len(chunks) < self._flushed_chunks:
            raise ValueError("checkpoint chunks shrank across incremental saves")
        new_chunks = chunks[self._flushed_chunks:]

        snapshots = data.get("snapshots") or {}
        state_order = data.get("_snapshot_order")
        if isinstance(state_order, list) and len(state_order) >= self._flushed_states:
            new_state_ids = state_order[self._flushed_states:]
            new_snapshots = dict(
                (sid, snapshots[sid]) for sid in new_state_ids if sid in snapshots
            )
            next_flushed_states = len(state_order)
        else:
            new_snapshots = dict(
                (sid, entry)
                for sid, entry in snapshots.items()
                if sid not in self._known_snapshots
            )
            next_flushed_states = len(snapshots)

        results = data.get("results") or []
        if len(results) < self._flushed_results:
            raise ValueError("checkpoint results shrank across incremental saves")
        updated_results = {}
        for idx in range(self._flushed_results):
            sig = _result_row_signature(results[idx])
            if sig != self._row_signatures[idx]:
                updated_results[str(idx)] = results[idx]
                self._row_signatures[idx] = sig
        new_results = results[self._flushed_results:]

        traces = data.get("recovery_traces") or []
        if len(traces) < self._flushed_traces:
            raise ValueError("checkpoint recovery_traces shrank across incremental saves")
        new_traces = traces[self._flushed_traces:]

        record = {
            "record_type": "delta" if self._initialized else "base",
            "version": 1,
            "chunks_start": self._flushed_chunks,
            "new_chunks": new_chunks,
            "new_snapshots": new_snapshots,
            "results_start": self._flushed_results,
            "new_results": new_results,
            "traces_start": self._flushed_traces,
            "new_traces": new_traces,
        }
        if not self._initialized:
            record["inputs"] = data["inputs"]
        if updated_results:
            record["updated_results"] = updated_results

        excluded = frozenset((
            "version",
            "inputs",
            "results",
            "recovery_traces",
            "chunks",
            "snapshots",
            "_snapshot_order",
        ))
        for key, value in data.items():
            if key not in excluded:
                record[key] = value

        first_save = not self._initialized
        if first_save:
            self.journal_path = _unused_journal_path(self.checkpoint_path)
        with open(self.journal_path, "w" if first_save else "a") as stream:
            write_checkpoint_json(stream, record, default=self.default)
            stream.write("\n")
            stream.flush()
            journal_bytes = stream.tell()

        self._initialized = True
        self._flushed_chunks = len(chunks)
        self._flushed_states = next_flushed_states
        self._known_snapshots.update(new_snapshots.keys())
        for row in new_results:
            self._row_signatures.append(_result_row_signature(row))
        self._flushed_results = len(results)
        self._flushed_traces = len(traces)
        self._journal_bytes = journal_bytes

        stub = {
            "version": 1,
            "format": JOURNAL_FORMAT,
            "journal": os.path.basename(self.journal_path),
            "journal_bytes": journal_bytes,
            "inputs": data["inputs"],
            "elapsed_s": data["elapsed_s"],
            "limits": data["limits"],
            "counters": data["counters"],
            "checkpoint_write_s": data.get("checkpoint_write_s", 0.0),
        }
        if "notices" in data:
            stub["notices"] = data["notices"]
        if "chain_corpus_write" in data:
            stub["chain_corpus_write"] = data["chain_corpus_write"]
        if "shard" in data:
            stub["shard"] = data["shard"]

        if self._write_stub is not None:
            self._write_stub(self.checkpoint_path, stub)
        else:
            _atomic_write_checkpoint_file(
                self.checkpoint_path, stub, default=self.default
            )
        if first_save:
            # The stub now reads this writer's journal; earlier ones are unused.
            cleanup_checkpoint_journal(self.checkpoint_path, keep=self.journal_path)
        return stub


def load_checkpoint_file(path):
    """Load a canonical version-1 checkpoint, folding any incremental journal."""
    path_str = str(path)
    with open(path_str, "r") as stream:
        data = json.load(stream)
    if not isinstance(data, dict) or data.get("format") != JOURNAL_FORMAT:
        return data

    journal_name = data.get("journal")
    if not journal_name:
        raise ValueError("journal checkpoint is missing 'journal' filename")
    journal_path = os.path.join(
        os.path.dirname(os.path.abspath(path_str)), str(journal_name)
    )
    if not os.path.isfile(journal_path):
        raise ValueError(
            "checkpoint journal file not found: {}".format(journal_path)
        )

    limit_bytes = data.get("journal_bytes")
    if isinstance(limit_bytes, int) and limit_bytes >= 0:
        with open(journal_path, "rb") as raw_stream:
            raw_bytes = raw_stream.read(limit_bytes)
        lines = raw_bytes.decode("utf-8").splitlines()
    else:
        with open(journal_path, "r") as text_stream:
            lines = text_stream.read().splitlines()

    merged = {
        "version": 1,
        "inputs": data.get("inputs"),
        "results": [],
        "recovery_traces": [],
        "chunks": [],
        "snapshots": {},
    }
    records_applied = 0
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            # Ignore a torn trailing record if the process died mid-append
            # before the stub updated journal_bytes.
            break
        if not isinstance(rec, dict):
            raise ValueError("checkpoint journal record must be a JSON object")
        if "inputs" in rec:
            merged["inputs"] = rec["inputs"]
        chunks_start = int(rec.get("chunks_start", len(merged["chunks"])))
        if chunks_start != len(merged["chunks"]):
            raise ValueError(
                "checkpoint journal chunk offset mismatch ({} != {})".format(
                    chunks_start, len(merged["chunks"])
                )
            )
        merged["chunks"].extend(rec.get("new_chunks") or ())
        new_snaps = rec.get("new_snapshots")
        if isinstance(new_snaps, dict):
            merged["snapshots"].update(new_snaps)

        results_start = int(rec.get("results_start", len(merged["results"])))
        if results_start != len(merged["results"]):
            raise ValueError(
                "checkpoint journal results offset mismatch ({} != {})".format(
                    results_start, len(merged["results"])
                )
            )
        merged["results"].extend(rec.get("new_results") or ())
        updated = rec.get("updated_results")
        if isinstance(updated, dict):
            for idx_str, row in updated.items():
                idx = int(idx_str)
                if 0 <= idx < len(merged["results"]):
                    merged["results"][idx] = row

        traces_start = int(rec.get("traces_start", len(merged["recovery_traces"])))
        if traces_start != len(merged["recovery_traces"]):
            raise ValueError(
                "checkpoint journal trace offset mismatch ({} != {})".format(
                    traces_start, len(merged["recovery_traces"])
                )
            )
        merged["recovery_traces"].extend(rec.get("new_traces") or ())

        for key, value in rec.items():
            if key not in _JOURNAL_META_KEYS:
                merged[key] = value
        records_applied += 1

    if records_applied == 0:
        raise ValueError("checkpoint journal contained no valid records")
    return merged


def compact_checkpoint_file(path, default=None):
    """Compact a journal_v1 checkpoint into a single canonical version-1 JSON."""
    path_str = str(path)
    if not os.path.isfile(path_str):
        return False
    with open(path_str, "r") as stream:
        header = json.load(stream)
    if not isinstance(header, dict) or header.get("format") != JOURNAL_FORMAT:
        return False
    merged = load_checkpoint_file(path_str)
    _atomic_write_checkpoint_file(path_str, merged, default=default)
    cleanup_checkpoint_journal(path_str)
    return True
