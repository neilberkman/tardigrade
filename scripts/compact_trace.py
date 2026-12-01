# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Column storage for recovery operation traces held by a state search.

A recovery-state search keeps the operation trace of every booted state that
can still be cut. Held as one dictionary per operation, a 55,000-operation
NuttX nxboot trace occupies about 140 MB inside Renode, mostly dictionary
overhead and a unique stack-context string per operation. ``CompactTrace``
stores the same operations in typed columns and compresses long strings in
blocks, then rebuilds an equal dictionary, with the original key order and
value types, each time an operation is read.

The runtime imports this module inside Renode, so it stays compatible with
the IronPython 2.7 bundled with Renode: no annotations, and arrays limited
to 32-bit items.
"""

from __future__ import division

import json
import os
import pickle
import shutil
import tempfile
import zlib
from array import array
from collections import deque

from recovery_state import _normalize_operation

try:
    _long = long
except NameError:
    _long = int

_INTEGER_TYPES = (int, _long) if _long is not int else (int,)

try:
    _text_type = unicode
except NameError:
    _text_type = str

_U32 = "I" if array("I").itemsize == 4 else "L"
_MISSING = object()
(_READ_LOW, _READ_WIDE, _READ_FLOAT, _READ_TEXT, _READ_EXTRA,
 _READ_ARBITRARY, _READ_JSON) = range(7)
_CHUNK = 4096
# Strings up to this length are interned in a table; longer strings, such as
# per-operation stack contexts, are packed and compressed in blocks.
_INTERN_MAX_LENGTH = 32
# Small blocks keep a random read cheap: real NuttX stack contexts compress
# to about 29 bytes each in blocks of 16, against 17 bytes in blocks of 256.
_BLOB_BLOCK = 16
# Decompressed blocks are cached for the whole process, not per trace, so the
# cache does not grow with the number of retained traces.
_BLOB_CACHE_BLOCKS = 512
_blob_cache = {}
_blob_cache_order = deque()

# Optional spill of large traces to files. A spilled trace keeps only its
# shapes and length in memory and reloads its columns on the next read; at
# most ``resident`` spilled traces hold their columns at once.
_spill = {"directory": None, "resident": 4, "min_operations": 8192}
_resident = deque()


def configure_spill(directory, resident=4, min_operations=8192):
    """Spill traces created from now on with ``min_operations`` or more."""
    _spill["directory"] = directory
    _spill["resident"] = max(1, int(resident))
    _spill["min_operations"] = max(1, int(min_operations))


def discard_spill():
    """Stop spilling and delete the spill directory and its trace files."""
    directory = _spill["directory"]
    _spill["directory"] = None
    _resident.clear()
    _blob_cache.clear()
    _blob_cache_order.clear()
    if directory and os.path.isdir(directory):
        shutil.rmtree(directory, ignore_errors=True)


def _array_bytes(values):
    return values.tobytes() if hasattr(values, "tobytes") else values.tostring()


def _bytes_array(typecode, data):
    values = array(typecode)
    if hasattr(values, "frombytes"):
        values.frombytes(data)
    else:
        values.fromstring(data)
    return values


class _IntegerColumn(object):
    """Non-negative integers of one type, stored in 32-bit limbs.

    IronPython has distinct ``int`` and ``long`` types; a value is read back
    through the type it was stored with. Python 3 has only ``int``.
    """

    __slots__ = ("low", "high", "higher", "kind")

    def __init__(self, kind):
        self.low = array(_U32)
        self.high = None
        self.higher = []
        self.kind = kind

    def append(self, value):
        if value < 0:
            return False
        if value >> 32 or self.high is not None:
            if self.high is None:
                self.high = array(_U32, (0,) * len(self.low))
            self.low.append(int(value & 0xFFFFFFFF))
            self.high.append(int((value >> 32) & 0xFFFFFFFF))
        else:
            self.low.append(int(value))
        required = max(0, (int(value).bit_length() + 31) // 32 - 2)
        while len(self.higher) < required:
            self.higher.append(array(_U32, (0,) * (len(self.low) - 1)))
        for position, values in enumerate(self.higher):
            values.append(int((value >> (64 + 32 * position)) & 0xFFFFFFFF))
        return True

    def pad(self):
        self.low.append(0)
        if self.high is not None:
            self.high.append(0)
        for values in self.higher:
            values.append(0)

    def get(self, index):
        value = self.low[index]
        if self.high is not None:
            high = self.high[index]
            if high:
                value = (_long(high) << 32) | value
        for position, values in enumerate(self.higher):
            word = values[index]
            if word:
                value |= _long(word) << (64 + 32 * position)
        return self.kind(value)


class _FloatColumn(object):
    __slots__ = ("values",)

    def __init__(self):
        self.values = array("d")

    def append(self, value):
        self.values.append(value)
        return True

    def pad(self):
        self.values.append(0.0)

    def get(self, index):
        return self.values[index]


class _TextColumn(object):
    __slots__ = ("refs", "store")

    def __init__(self, store):
        self.refs = array("i")
        self.store = store

    def append(self, value):
        ref = self.store.add(value)
        if ref is None:
            return False
        self.refs.append(ref)
        return True

    def pad(self):
        self.refs.append(0)

    def get(self, index):
        return self.store.get(self.refs[index])


class _JsonColumn(object):
    """JSON-compatible mappings interned in the shared compressed text store."""

    __slots__ = ("refs", "store")

    def __init__(self, store):
        self.refs = array("i")
        self.store = store

    def append(self, value):
        encoded = _encode_json_mapping(value)
        if encoded is None:
            return False
        ref = self.store.add(encoded)
        if ref is None:
            return False
        self.refs.append(ref)
        return True

    def pad(self):
        self.refs.append(0)

    def get(self, index):
        encoded = self.store.get(self.refs[index])
        return None if encoded is None else json.loads(encoded)


def _encode_json_mapping(value):
    """Encode an ordinary mapping only when JSON preserves its value."""
    if type(value) is not dict:
        return None
    try:
        encoded = json.dumps(
            value, separators=(",", ":"), ensure_ascii=True
        )
        if json.loads(encoded) != value:
            return None
    except (TypeError, ValueError):
        return None
    return encoded


class _TextStore(object):
    """Interned short strings and block-compressed long strings."""

    def __init__(self):
        # Reference zero is used to pad rows where a text key is absent.
        self.short = [None]
        self._short_index = {}
        # Compressed blocks, and each long string's end offset in its block.
        self._blocks = []
        self._ends = array(_U32)
        self._pending = []
        self._pending_size = 0
        self._count = 0

    def add(self, value):
        """Return a reference to ``value``, or ``None`` if it has no UTF-8 form."""
        if len(value) <= _INTERN_MAX_LENGTH:
            ref = self._short_index.get(value)
            if ref is None:
                ref = len(self.short)
                self.short.append(value)
                self._short_index[value] = ref
            return ref
        try:
            encoded = value.encode("utf-8")
        except UnicodeError:
            return None
        self._pending.append(encoded)
        self._pending_size += len(encoded)
        self._ends.append(self._pending_size)
        ref = -1 - self._count
        self._count += 1
        if len(self._pending) == _BLOB_BLOCK:
            self._seal()
        return ref

    def _seal(self):
        if not self._pending:
            return
        self._blocks.append(zlib.compress(b"".join(self._pending), 6))
        self._pending = []
        self._pending_size = 0

    def finish(self):
        self._seal()
        self._short_index = None

    def get(self, ref):
        if ref >= 0:
            return self.short[ref]
        position = -1 - ref
        packed = self._blocks[position // _BLOB_BLOCK]
        key = id(packed)
        cached = _blob_cache.get(key)
        # The cache entry keeps ``packed`` alive, so its id cannot be reused
        # by another block while the entry exists.
        if cached is None or cached[0] is not packed:
            cached = (packed, zlib.decompress(packed))
            _blob_cache[key] = cached
            _blob_cache_order.append(key)
            if len(_blob_cache_order) > _BLOB_CACHE_BLOCKS:
                _blob_cache.pop(_blob_cache_order.popleft(), None)
        start = 0 if position % _BLOB_BLOCK == 0 else self._ends[position - 1]
        return cached[1][start : self._ends[position]].decode("utf-8")


class CompactTrace(object):
    """Immutable sequence of trace operations held in typed columns.

    Reading an operation returns a new dictionary equal to the one stored,
    with the same key order and value types. Values that do not fit a column
    (booleans, ``None``, general containers, or objects) are kept by reference.
    Arbitrarily wide non-negative integers use additional typed limbs, while
    recovery-corpus keys use an interned JSON column.
    """

    def __init__(self, operations=()):
        self._shapes = []
        shape_index = {}
        self._shape_ids = array("i")
        self._columns = {}
        self._extras = {}
        self._text = _TextStore()
        self._decoders = []
        self._recent_index = -1
        self._recent = None
        # Operations arrive in chunks so each column is filled with one bulk
        # array operation; under IronPython that is several times faster
        # than storing one value at a time.
        count = 0
        chunk = []
        for operation in operations:
            chunk.append(operation)
            if len(chunk) == _CHUNK:
                self._add_chunk(chunk, count, shape_index)
                count += len(chunk)
                chunk = []
        if chunk:
            self._add_chunk(chunk, count, shape_index)
            count += len(chunk)
        self._length = count
        self._text.finish()
        for keys in self._shapes:
            self._decoders.append(tuple(self._decoder(key) for key in keys))
        self._spill_path = None
        if (
            _spill["directory"]
            and count >= _spill["min_operations"]
        ):
            self._spill_to(_spill["directory"])

    # Spill ------------------------------------------------------------------

    def _spill_to(self, directory):
        columns = []
        for key, column in self._columns.items():
            if type(column) is _IntegerColumn:
                columns.append((key, "int", "long" if column.kind is not int else "int",
                                _array_bytes(column.low),
                                None if column.high is None else _array_bytes(column.high),
                                [_array_bytes(values) for values in column.higher]))
            elif type(column) is _FloatColumn:
                columns.append((key, "float", None, _array_bytes(column.values), None, None))
            elif type(column) is _TextColumn:
                columns.append((key, "text", None, _array_bytes(column.refs), None, None))
            elif type(column) is _JsonColumn:
                columns.append((key, "json", None, _array_bytes(column.refs), None, None))
            else:
                columns.append((key, "object", None, None, None, None))
        state = {
            "shape_ids": _array_bytes(self._shape_ids),
            "columns": columns,
            "short": list(self._text.short),
            "blocks": list(self._text._blocks),
            "ends": _array_bytes(self._text._ends),
            "count": self._text._count,
        }
        handle, path = tempfile.mkstemp(prefix="trace-", suffix=".bin", dir=directory)
        with os.fdopen(handle, "wb") as stream:
            pickle.dump(state, stream, 2)
        self._spill_path = path
        self._release()

    def _release(self):
        self._columns = None
        self._text = None
        self._shape_ids = None
        self._decoders = None
        self._recent_index = -1
        self._recent = None

    def _load(self):
        with open(self._spill_path, "rb") as stream:
            state = pickle.load(stream)
        text = _TextStore()
        text.short = state["short"]
        text._short_index = None
        text._blocks = state["blocks"]
        text._ends = _bytes_array(_U32, state["ends"])
        text._count = state["count"]
        columns = {}
        for key, kind, integer_kind, first, second, third in state["columns"]:
            if kind == "int":
                column = _IntegerColumn(_long if integer_kind == "long" else int)
                column.low = _bytes_array(_U32, first)
                column.high = None if second is None else _bytes_array(_U32, second)
                column.higher = [
                    _bytes_array(_U32, values) for values in (third or ())
                ]
            elif kind == "float":
                column = _FloatColumn()
                column.values = _bytes_array("d", first)
            elif kind == "text":
                column = _TextColumn(text)
                column.refs = _bytes_array("i", first)
            elif kind == "json":
                column = _JsonColumn(text)
                column.refs = _bytes_array("i", first)
            else:
                column = _ObjectColumn()
            columns[key] = column
        self._text = text
        self._columns = columns
        self._shape_ids = _bytes_array("i", state["shape_ids"])
        self._decoders = [tuple(self._decoder(key) for key in keys) for keys in self._shapes]
        _resident.append(self)
        while len(_resident) > _spill["resident"]:
            evicted = _resident.popleft()
            if evicted is not self:
                evicted._release()

    def _add_chunk(self, chunk, start, shape_index):
        shape_ids = []
        for operation in chunk:
            keys = tuple(operation.keys())
            shape = shape_index.get(keys)
            if shape is None:
                shape = len(self._shapes)
                shape_index[keys] = shape
                self._shapes.append(keys)
                for key in keys:
                    if key not in self._columns:
                        self._columns[key] = None
            shape_ids.append(shape)
        self._shape_ids.extend(shape_ids)
        for key in list(self._columns):
            values = [operation.get(key, _MISSING) for operation in chunk]
            column = self._columns[key]
            if column is None:
                for value in values:
                    if value is not _MISSING:
                        column = self._new_column(value, start, key)
                        break
                self._columns[key] = column
            self._extend(column, key, values, start)

    def _extend(self, column, key, values, start):
        kind = type(column)
        if kind is _IntegerColumn:
            integer = column.kind
            filled = [0 if value is _MISSING else value for value in values]
            if (
                all(value is _MISSING or type(value) is integer for value in values)
                and min(filled) >= 0
                and max(filled) < 0x100000000
            ):
                column.low.extend(filled)
                if column.high is not None:
                    column.high.extend([0] * len(filled))
                for higher in column.higher:
                    higher.extend([0] * len(filled))
                return
        elif kind is _FloatColumn:
            if all(value is _MISSING or type(value) is float for value in values):
                column.values.extend(
                    [0.0 if value is _MISSING else value for value in values]
                )
                return
        elif kind is _TextColumn:
            refs = []
            for offset, value in enumerate(values):
                ref = None
                if value is _MISSING:
                    ref = 0
                elif type(value) is _text_type:
                    ref = column.store.add(value)
                if ref is None:
                    ref = 0
                    self._extras[(start + offset, key)] = value
                refs.append(ref)
            column.refs.extend(refs)
            return
        elif kind is _JsonColumn:
            refs = []
            for offset, value in enumerate(values):
                if value is _MISSING:
                    refs.append(0)
                    continue
                encoded = _encode_json_mapping(value)
                ref = None if encoded is None else column.store.add(encoded)
                if ref is None:
                    ref = 0
                    self._extras[(start + offset, key)] = value
                refs.append(ref)
            column.refs.extend(refs)
            return
        for offset, value in enumerate(values):
            if value is _MISSING:
                column.pad()
            elif not self._store(column, value):
                column.pad()
                self._extras[(start + offset, key)] = value

    def _decode_range(self, start, end, fields=None):
        """Return the operations in ``start:end`` as new dictionaries."""
        if self._decoders is None:
            self._load()
        columns = {}
        for key, column in self._columns.items():
            if fields is not None and key not in fields:
                continue
            kind = type(column)
            if kind is _IntegerColumn:
                values = list(map(column.kind, column.low[start:end]))
                if column.high is not None:
                    for offset, high in enumerate(column.high[start:end]):
                        if high:
                            values[offset] = column.kind(
                                (_long(high) << 32) | column.low[start + offset]
                            )
                for position, higher in enumerate(column.higher):
                    for offset, word in enumerate(higher[start:end]):
                        if word:
                            values[offset] = column.kind(
                                values[offset]
                                | (_long(word) << (64 + 32 * position))
                            )
            elif kind is _FloatColumn:
                values = column.values[start:end]
            elif kind is _TextColumn:
                store = column.store
                short = store.short
                values = [
                    short[ref] if ref >= 0 else store.get(ref)
                    for ref in column.refs[start:end]
                ]
            elif kind is _JsonColumn:
                values = [column.get(index) for index in range(start, end)]
            else:
                values = None
            columns[key] = values
        extras = self._extras
        shapes = self._shapes
        shape_ids = self._shape_ids
        operations = []
        for index in range(start, end):
            offset = index - start
            operation = {}
            for key in shapes[shape_ids[index]]:
                if fields is not None and key not in fields:
                    continue
                if extras:
                    value = extras.get((index, key), _MISSING)
                    if value is not _MISSING:
                        operation[key] = value
                        continue
                operation[key] = columns[key][offset]
            operations.append(operation)
        return operations

    def _decoder(self, key):
        column = self._columns[key]
        kind = type(column)
        if kind is _IntegerColumn:
            if column.higher:
                return (
                    key, _READ_ARBITRARY, column.low,
                    (column.high, column.higher), column.kind,
                )
            if column.high is None:
                return (key, _READ_LOW, column.low, None, column.kind)
            return (key, _READ_WIDE, column.low, column.high, column.kind)
        if kind is _FloatColumn:
            return (key, _READ_FLOAT, column.values, None, None)
        if kind is _TextColumn:
            return (key, _READ_TEXT, column.refs, column.store, None)
        if kind is _JsonColumn:
            return (key, _READ_JSON, column.refs, column, None)
        return (key, _READ_EXTRA, None, None, None)

    def _new_column(self, value, count, key=None):
        if key == "corpus_key" and type(value) is dict:
            column = _JsonColumn(self._text)
        elif type(value) in _INTEGER_TYPES:
            column = _IntegerColumn(type(value))
        elif type(value) is float:
            column = _FloatColumn()
        elif isinstance(value, _text_type) and type(value) is _text_type:
            column = _TextColumn(self._text)
        else:
            column = _ObjectColumn()
        for _ in range(count):
            column.pad()
        return column

    @staticmethod
    def _store(column, value):
        kind = type(column)
        if kind is _IntegerColumn:
            if type(value) is not column.kind:
                return False
            return column.append(value)
        if kind is _FloatColumn:
            return type(value) is float and column.append(value)
        if kind is _TextColumn:
            return type(value) is _text_type and column.append(value)
        if kind is _JsonColumn:
            return type(value) is dict and column.append(value)
        return False

    def __len__(self):
        return self._length

    def __bool__(self):
        return self._length > 0

    __nonzero__ = __bool__

    def _operation(self, index):
        # Best-first ordering reads each frame's next operation again on every
        # selection step. The second read of an index keeps a decoded copy
        # that later reads of the same index duplicate.
        if index == self._recent_index:
            recent = self._recent
            if recent is None:
                recent = self._recent = self._decode(index)
            return dict(recent)
        self._recent_index = index
        self._recent = None
        return self._decode(index)

    def _decode(self, index):
        if self._decoders is None:
            self._load()
        extras = self._extras
        operation = {}
        for key, read, first, second, kind in self._decoders[self._shape_ids[index]]:
            if extras:
                value = extras.get((index, key), _MISSING)
                if value is not _MISSING:
                    operation[key] = value
                    continue
            if read == _READ_LOW:
                operation[key] = kind(first[index])
            elif read == _READ_TEXT:
                ref = first[index]
                operation[key] = second.short[ref] if ref >= 0 else second.get(ref)
            elif read == _READ_FLOAT:
                operation[key] = first[index]
            elif read == _READ_WIDE:
                high = second[index]
                value = first[index]
                if high:
                    value = (_long(high) << 32) | value
                operation[key] = kind(value)
            elif read == _READ_ARBITRARY:
                high, higher = second
                value = first[index]
                if high is not None and high[index]:
                    value |= _long(high[index]) << 32
                for position, values in enumerate(higher):
                    if values[index]:
                        value |= _long(values[index]) << (64 + 32 * position)
                operation[key] = kind(value)
            elif read == _READ_JSON:
                operation[key] = second.get(index)
            else:
                raise KeyError(key)
        return operation

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(self._length)
            if step == 1:
                return self._decode_range(start, max(start, stop))
            return [self._operation(i) for i in range(start, stop, step)]
        index = int(index)
        if index < 0:
            index += self._length
        if not 0 <= index < self._length:
            raise IndexError("trace operation index out of range")
        return self._operation(index)

    def iter_fields(self, fields=None, start=0, stop=None):
        """Read a range in batches, decoding only the requested fields."""
        stop = self._length if stop is None else stop
        while start < stop:
            end = min(stop, start + _CHUNK)
            for operation in self._decode_range(start, end, fields):
                yield operation
            start = end

    def __iter__(self):
        return self.iter_fields()

    def __eq__(self, other):
        if not isinstance(other, (CompactTrace, list, tuple)):
            return NotImplemented
        if len(other) != self._length:
            return False
        theirs = iter(other)
        return all(mine == next(theirs) for mine in self)

    def __ne__(self, other):
        equal = self.__eq__(other)
        return equal if equal is NotImplemented else not equal

    __hash__ = None

    def __repr__(self):
        return "CompactTrace({} operations)".format(self._length)


class _ObjectColumn(object):
    """Placeholder column for keys whose first value has no typed storage."""

    __slots__ = ()

    def pad(self):
        pass

    def get(self, index):
        raise KeyError(index)


def compact_trace(operations):
    """Return ``operations`` as a ``CompactTrace`` without copying one twice."""
    if isinstance(operations, CompactTrace):
        return operations
    return CompactTrace(operations)


class _NormalizedTrace(CompactTrace):
    """Compact operations already normalized in sequence order."""


def normalize_compact_trace(operations):
    """Normalize a raw trace as ``normalize_trace`` does, into a ``CompactTrace``.

    Operations are normalized one at a time, so the dictionary form of the
    whole trace never exists at once.
    """
    if isinstance(operations, _NormalizedTrace):
        return operations
    return _NormalizedTrace(
        _normalize_operation(operation, sequence=index)
        for index, operation in enumerate(operations)
    )
