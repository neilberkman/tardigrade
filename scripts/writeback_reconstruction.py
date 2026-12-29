"""Pure write-back durability reconstruction helpers.

The runtime sweep uses these helpers for execute-mode snapshots.  Keeping the
reconstruction independent of Renode makes the ordering and erase semantics
unit-testable.
"""

import csv
from collections import deque

from recovery_state import (
    _partial_bit_value, completed_writes_before_cut, iter_merged_operation_traces,
)
from torn_word import VALID_TORN_WORD_MODES


class PersistentStore(tuple):
    """A store after N programs and M erases, in source order.

    The negative tuple tag cannot be mistaken for a program cut index.
    CSV carries the completed program count and an explicit kind instead.
    """
    def __new__(cls, writes_at, offset, value, width, erases_at=0, pc=0):
        if int(writes_at) < 0 or int(erases_at) < 0 or int(offset) < 0 or int(width) not in (1, 2, 4, 8):
            raise ValueError('invalid persistent store boundary or span')
        if int(value) < 0 or int(value) >= (1 << (8 * int(width))):
            raise ValueError('persistent store value exceeds width')
        obj = tuple.__new__(cls, (-int(writes_at) - 1, int(offset), int(value), int(width)))
        obj.erases_at = int(erases_at)
        obj.pc = int(pc or 0)
        return obj

    def __getnewargs__(self):
        return (-self[0]-1, self[1], self[2], self[3], self.erases_at, self.pc)


def trace_event_operation(event):
    if isinstance(event, PersistentStore):
        return dict(kind='store', writes_at_this_point=-event[0]-1,
                    erases_at=event.erases_at, offset=event[1],
                    value=event[2], width=event[3], pc=event.pc)
    return dict(kind='write', write_index=event[0], offset=event[1],
                value=event[2], width=event[3])


def write_trace_event(row):
    if row.get('kind') == 'store':
        return PersistentStore(row['write_index'], row['flash_offset'],
                               row['value'], row['width'], row['erases_at'], row.get('pc', 0))
    return (row['write_index'], row['flash_offset'], row['value'], row.get('width', 4))


class AmbiguousWriteEvent(ValueError):
    """Raised when an event does not carry a supported program width."""


SUPPORTED_WRITE_WIDTHS = (1, 2, 4, 8)
WRITE_TRACE_BASE_FIELDS = ("write_index", "flash_offset", "value")
ERASE_TRACE_BASE_FIELDS = (
    "erase_index",
    "flash_offset",
    "writes_at_this_point",
    "erase_size",
)
EXACT_PROGRAM_TRACE_BASE_FIELDS = (
    "write_index",
    "program_address",
    "offset",
    "width",
    "intended_hex",
    "pre_program_hex",
    "post_program_hex",
    "faulted",
)


def write_trace_csv_fields(has_width=False, has_pc=False, has_stores=False):
    fields = WRITE_TRACE_BASE_FIELDS
    if has_width:
        fields = fields + ("width",)
    if has_pc:
        fields = fields + ("pc",)
    if has_stores:
        fields += ("kind", "erases_at")
    return fields


def write_trace_csv_header(has_width=False, has_pc=False, has_stores=False):
    return ",".join(write_trace_csv_fields(has_width=has_width, has_pc=has_pc, has_stores=has_stores))


def erase_trace_csv_fields(has_pc=False):
    if has_pc:
        return ERASE_TRACE_BASE_FIELDS + ("pc",)
    return ERASE_TRACE_BASE_FIELDS


def erase_trace_csv_header(has_pc=False):
    return ",".join(erase_trace_csv_fields(has_pc=has_pc))


def exact_program_trace_csv_fields(has_pc=False):
    if has_pc:
        return EXACT_PROGRAM_TRACE_BASE_FIELDS + ("pc",)
    return EXACT_PROGRAM_TRACE_BASE_FIELDS


def exact_program_trace_csv_header(has_pc=False):
    return ",".join(exact_program_trace_csv_fields(has_pc=has_pc))


WRITE_TRACE_CSV_HEADERS = (
    write_trace_csv_fields(has_width=False, has_pc=False),
    write_trace_csv_fields(has_width=True, has_pc=False),
    write_trace_csv_fields(has_width=False, has_pc=True),
    write_trace_csv_fields(has_width=True, has_pc=True),
    write_trace_csv_fields(True, True, True),
)
ERASE_TRACE_CSV_HEADERS = (
    erase_trace_csv_fields(has_pc=False),
    erase_trace_csv_fields(has_pc=True),
)
EXACT_PROGRAM_TRACE_CSV_HEADERS = (
    exact_program_trace_csv_fields(has_pc=False),
    exact_program_trace_csv_fields(has_pc=True),
)


# Calibration CSV is consumed by both the host and IronPython 2.7 in Renode.
try:
    _trace_integer = long
except NameError:
    _trace_integer = int

MAX_EXACT_PROGRAM_WIDTH = 1 << 20


def is_supported_write_trace_width(width):
    """Return whether the width is a bounded power-of-two byte count."""
    return (
        isinstance(width, (int, _trace_integer))
        and not isinstance(width, bool)
        and 1 <= width <= MAX_EXACT_PROGRAM_WIDTH
        and (width & (width - 1)) == 0
    )


def _trace_number(text, label):
    # Leading zeros on decimal exports must not select Python 2 octal.
    prefix = text.lstrip("+-")[:2].lower()
    base = 0 if prefix in ("0x", "0o", "0b") else 10
    try:
        if "_" in text or text.endswith(("l", "L")):
            raise ValueError
        return _trace_integer(text, base)
    except (TypeError, ValueError, OverflowError):
        raise ValueError("{} is malformed".format(label))


def _trace_records(stream, name):
    try:
        for cells in csv.reader(stream, strict=True):
            yield cells
    except csv.Error as exc:
        raise ValueError("{} has malformed CSV: {}".format(name, exc))


def _trace_columns(records, name, required, allowed, aliases, expected_header):
    fields = next(records, None)
    if not fields:
        raise ValueError("{} CSV has no header".format(name))
    if expected_header is not None and tuple(fields) != tuple(expected_header):
        raise ValueError("{} has an unexpected header".format(name))
    if len(fields) != len(set(fields)):
        raise ValueError("{} CSV has duplicate columns".format(name))
    for target, alternatives, label in aliases:
        fields = [target if field in alternatives else field for field in fields]
        if fields.count(target) > 1:
            raise ValueError("{} CSV has conflicting {} columns".format(name, label))
    missing = set(required) - set(fields)
    if missing:
        raise ValueError("{} CSV is missing {}".format(name, ",".join(sorted(missing))))
    unexpected = set(fields) - set(allowed)
    if unexpected:
        raise ValueError("{} CSV has unexpected columns: {}".format(
            name, ",".join(sorted(unexpected))))
    return fields


def _trace_row(cells, fields, label):
    if len(cells) != len(fields):
        raise ValueError("{} has wrong column count".format(label))
    return dict(zip(fields, (cell.strip() for cell in cells)))


def _trace_pc(text, label):
    pc = _trace_number(text, label + " pc")
    if not 1 <= pc <= 0xFFFFFFFF:
        raise ValueError("{} pc exceeds uint32 range".format(label))
    return pc


def _flash_rows(records, fields, kind, require_contiguous, allow_zero_index):
    name = kind + " trace"
    index_field = kind + "_index"
    previous_index = -1 if allow_zero_index else 0
    for position, cells in enumerate(records, 1):
        label = "{} row {}".format(name, position + 1)
        row = _trace_row(cells, fields, label)
        # Only an omitted legacy erase_index column permits a synthetic index.
        index = position
        if index_field in row:
            index = _trace_number(row[index_field], label + " " + index_field)
        if not 0 <= index <= 0xFFFFFFFF:
            raise ValueError("{} index exceeds uint32 range".format(label))
        store = kind == "write" and row.get("kind") == "store"
        if row.get("kind", "write") not in ("write", "store"):
            raise ValueError("unknown write trace kind")
        if store:
            if index != max(0, previous_index):
                raise ValueError("store must follow its completed program count")
        if not allow_zero_index and index == 0 and not store:
            raise ValueError("{} index must be positive".format(label))
        if not store and index <= previous_index:
            raise ValueError("{} indices must be strictly increasing".format(name))
        if require_contiguous and not store and index != previous_index + 1:
            raise ValueError("{} indices must be contiguous from one".format(name))
        previous_index = index
        offset = _trace_number(row["flash_offset"], label + " flash_offset")
        if offset < 0:
            raise ValueError("{} offset is negative".format(label))
        if offset > 0xFFFFFFFF:
            raise ValueError("{} offset exceeds uint32 range".format(label))
        entry = {index_field: index, "flash_offset": offset}
        if store:
            entry["kind"] = "store"
            entry["erases_at"] = _trace_number(row["erases_at"], label + " erases_at")
            if entry["erases_at"] < 0:
                raise ValueError("store erase count is negative")
        if row.get("pc"):
            entry["pc"] = _trace_pc(row["pc"], label)
        if row.get("call_context"):
            entry["call_context"] = row["call_context"]
        yield label, row, entry


def decode_write_trace_rows(stream, allow_width_aliases=False,
                            allow_call_context=False, require_width=False,
                            require_contiguous=False, allow_zero_index=False,
                            expected_header=None, flash_size=None):
    """Yield validated write records, keeping an omitted width unspecified."""
    records = _trace_records(stream, "write trace")
    required = WRITE_TRACE_BASE_FIELDS + (("width",) if require_width else ())
    allowed = write_trace_csv_fields(True, True, True)
    if allow_call_context:
        allowed += ("call_context",)
    aliases = [("width", ("write_width", "length"), "width")] if allow_width_aliases else []
    fields = _trace_columns(
        records, "write trace", required, allowed, aliases, expected_header
    )
    capacity = None if flash_size is None else int(flash_size)
    if capacity is not None and capacity < 0:
        raise ValueError("write trace flash size is negative")
    for label, row, entry in _flash_rows(
        records, fields, "write", require_contiguous, allow_zero_index
    ):
        value = _trace_number(row["value"], label + " value")
        if entry.get("kind") == "store" and "width" not in row:
            raise ValueError("persistent store requires an explicit width")
        if "width" in row:
            width = _trace_number(row["width"], label + " width")
            if not is_supported_write_trace_width(width):
                raise ValueError("{} has unsupported write width {}".format(label, width))
            if value < 0 or value.bit_length() > width * 8:
                raise ValueError("{} value exceeds width {}".format(label, width))
            entry["width"] = width
        elif not 0 <= value <= 0xFFFFFFFF:
            raise ValueError("{} value exceeds uint32 range".format(label))
        entry["value"] = value
        # Without a declared width only the starting offset is known.
        offset = entry["flash_offset"]
        end = offset + entry.get("width", 1)
        if capacity is not None and end > capacity:
            raise ValueError("write trace span [{}, {}) is outside flash size {}".format(
                offset, end, capacity))
        yield entry


def decode_erase_trace_rows(stream, allow_aliases=False, allow_call_context=False,
                            allow_legacy=False, allow_missing_timing=False,
                            require_replay_metadata=False, require_contiguous=False,
                            allow_zero_index=False, expected_header=None,
                            flash_size=None, page_size=4096):
    """Yield erase records with explicit policies for legacy replay and ordering."""
    records = _trace_records(stream, "erase trace")
    required = set(ERASE_TRACE_BASE_FIELDS)
    if allow_legacy:
        required.remove("erase_index")
        if not require_replay_metadata:
            required.remove("erase_size")
    if allow_missing_timing and not require_replay_metadata:
        required.remove("writes_at_this_point")
    allowed = erase_trace_csv_fields(True)
    if allow_call_context:
        allowed += ("call_context",)
    aliases = [
        ("flash_offset", ("offset",), "offset"),
        ("writes_at_this_point", ("writes_at", "write_index", "write_count_at_erase"),
         "write-count"),
    ] if allow_aliases else []
    fields = _trace_columns(
        records, "erase trace", required, allowed, aliases, expected_header
    )
    capacity = None if flash_size is None else int(flash_size)
    if capacity is not None and capacity < 0:
        raise ValueError("erase trace flash size is negative")
    page_size = int(page_size)
    if page_size <= 0:
        page_size = 4096
    previous_writes = None
    for label, row, entry in _flash_rows(
        records, fields, "erase", require_contiguous, allow_zero_index
    ):
        writes = None
        if "writes_at_this_point" in row:
            writes = _trace_number(row["writes_at_this_point"], label + " writes_at_this_point")
            if not 0 <= writes <= 0xFFFFFFFF:
                raise ValueError("{} writes_at_this_point exceeds uint32 range".format(label))
            if previous_writes is not None and writes < previous_writes:
                raise ValueError("{} writes_at_this_point is out of order".format(label))
            previous_writes = writes
        # An absent or blank legacy erase_size denotes the backend page size.
        size_text = row.get("erase_size", "")
        if allow_legacy and not require_replay_metadata and not size_text:
            size = 0
        else:
            size = _trace_number(size_text, label + " erase_size")
        if not 0 <= size <= 0xFFFFFFFF:
            raise ValueError("{} erase_size exceeds uint32 range".format(label))
        if require_replay_metadata and not size:
            raise ValueError("{} replay metadata erase_size must be positive".format(label))
        offset = entry["flash_offset"]
        end = offset + (size or page_size)
        if capacity is not None and end > capacity:
            raise ValueError("erase trace region [{}, {}) is outside flash size {}".format(
                offset, end, capacity))
        entry["writes_at_this_point"] = writes
        entry["erase_size"] = size
        yield entry


def decode_exact_program_trace_rows(stream, source, require_contiguous,
                                    require_whole_unit, program_unit=None):
    """Yield clean exact MRAM records for measurement or prefix replay."""
    records = _trace_records(stream, source)
    fields = tuple(next(records, ()))
    if fields not in EXACT_PROGRAM_TRACE_CSV_HEADERS:
        raise ValueError("{} has an unexpected header".format(source))

    previous_index = 0
    address_base = None
    for line_number, cells in enumerate(records, 2):
        label = "{} row {}".format(source, line_number)
        row = _trace_row(cells, fields, label)
        index = _trace_number(row["write_index"], label + " write_index")
        address = _trace_number(row["program_address"], label + " program_address")
        offset = _trace_number(row["offset"], label + " offset")
        width = _trace_number(row["width"], label + " width")
        if not 1 <= index <= 0xFFFFFFFF:
            raise ValueError("{} index must be a positive uint32".format(label))
        if index <= previous_index:
            raise ValueError("{} indices must be strictly increasing".format(source))
        if require_contiguous and index != previous_index + 1:
            raise ValueError("{} indices must be contiguous from one".format(source))
        previous_index = index

        if not 1 <= width <= MAX_EXACT_PROGRAM_WIDTH:
            raise ValueError("{} width is not positive and bounded".format(label))
        # The last byte may be at 0xffffffff in either address space.
        last_start = (1 << 32) - width
        if not (0 <= address <= last_start and 0 <= offset <= last_start):
            raise ValueError("{} program span is outside uint32".format(label))
        current_base = address - offset
        if current_base < 0 or (address_base is not None and current_base != address_base):
            raise ValueError("{} has contradictory address provenance".format(label))
        address_base = current_base

        if require_whole_unit or program_unit is not None:
            if not is_supported_write_trace_width(width):
                raise ValueError("{} width must be a power of two".format(label))
            if program_unit is not None and width != program_unit:
                raise ValueError("{} requires a whole program unit of {} bytes".format(
                    label, program_unit))
            if offset % width:
                raise ValueError("{} offset is not aligned to the program unit".format(label))

        entry = {
            "write_index": index,
            "program_address": address,
            "offset": offset,
            "program_width": width,
            "faulted": False,
        }
        for field in ("intended", "pre_program", "post_program"):
            text = row[field + "_hex"]
            if len(text) != width * 2:
                raise ValueError(
                    "{} {} has {} hex characters, expected {} for width {}".format(
                        label, field, len(text), width * 2, width))
            if any(ch not in "0123456789abcdefABCDEF" for ch in text):
                raise ValueError("{} {} is not hexadecimal".format(label, field))
            entry[field + "_bytes"] = text.lower()
        marker = row["faulted"].lower()
        if marker not in ("false", "true"):
            raise ValueError("{} has an invalid fault marker".format(label))
        if marker == "true":
            raise ValueError("{} contains a faulted calibration event".format(label))
        if row.get("pc"):
            entry["pc"] = "0x{:08X}".format(_trace_pc(row["pc"], label))
        yield entry


UNSUPPORTED_LIFECYCLE_PREFIXES = (
    "m:", "h:", "cc:", "p2:", "pc:", "mf:", "c:"
)
UNSUPPORTED_ERASE_FAULT_CODES = (
    "e",
    "a",
    "interrupted_erase",
    "multi_sector_atomicity",
)
KNOWN_SIMPLE_FAULT_CODES = (
    "w", "b", "s", "g", "x", "d", "l", "r", "e", "a", "f", "t", "k",
    "i", "op", "os", "od", "oo", "on", "tb", "nv", "in", "it", "ib",
    "ic", "iw",
)


def flash_torn_program_bytes(previous, requested, erase_fill, mode, seed,
                             operation_index, offset):
    """Return the selected flash program result for replay reconstruction."""
    previous = bytearray(previous)
    requested = bytearray(requested)
    if len(previous) != len(requested) or len(previous) not in SUPPORTED_WRITE_WIDTHS:
        raise ValueError("flash torn program values have an unsupported width")
    normalized = str(mode or "fixed").strip().lower()
    if normalized not in VALID_TORN_WORD_MODES:
        raise ValueError("unknown flash torn-word mode {!r}".format(normalized))
    if normalized in ("fixed", "untouched", "uncorrectable"):
        return bytes(previous)
    width = len(previous)
    old_value = sum(int(value) << (8 * index) for index, value in enumerate(previous))
    requested_value = sum(int(value) << (8 * index) for index, value in enumerate(requested))
    value_mask = (1 << (8 * width)) - 1
    fill = sum((int(erase_fill) & 0xFF) << (8 * index) for index in range(width))
    programmed = (
        (fill & old_value & requested_value)
        | ((~fill & value_mask) & (old_value | requested_value))
    ) & value_mask
    if normalized == "partial_bits":
        programmed = _partial_bit_value(
            old_value, programmed, width, seed, operation_index,
            offset, 0x50524F47
        )
    return bytes(bytearray(
        (programmed >> (8 * index)) & 0xFF for index in range(width)
    ))


def flash_torn_erase_bytes(previous, erase_fill, program_unit, mode, seed,
                           operation_index, offset, fixed_erase_behavior="half"):
    """Return the selected flash erase result for replay reconstruction."""
    normalized = str(mode or "fixed").strip().lower()
    result = bytearray(previous)
    if normalized in ("untouched", "uncorrectable"):
        return bytes(result)
    if normalized == "fixed":
        if str(fixed_erase_behavior).strip().lower() == "untouched":
            return bytes(result)
        half = len(result) // 2
        if half <= 0 and result:
            half = len(result)
        for index in range(half):
            result[index] = int(erase_fill) & 0xFF
        return bytes(result)
    if normalized == "programmed":
        return bytes(bytearray((int(erase_fill) & 0xFF,) * len(result)))
    if normalized != "partial_bits":
        raise ValueError("unknown flash torn erase mode {!r}".format(normalized))
    unit = max(1, min(8, int(program_unit)))
    for relative in range(0, len(result), unit):
        width = min(unit, len(result) - relative)
        old_value = sum(
            int(result[relative + index]) << (8 * index) for index in range(width)
        )
        erased_value = sum(
            (int(erase_fill) & 0xFF) << (8 * index) for index in range(width)
        )
        partial = _partial_bit_value(
            old_value, erased_value, width, seed, operation_index,
            int(offset) + relative, 0x45524153
        )
        for index in range(width):
            result[relative + index] = (partial >> (8 * index)) & 0xFF
    return bytes(result)


def is_known_writeback_fault_type(fault_type):
    """Return whether a runtime wire encoding belongs to a known family."""
    token = str(fault_type or "").strip().lower()
    if not token:
        return False
    base = token.split(":", 1)[0]
    if base in KNOWN_SIMPLE_FAULT_CODES:
        return True
    return any(token.startswith(prefix) for prefix in UNSUPPORTED_LIFECYCLE_PREFIXES)


def is_unsupported_writeback_fault_type(fault_type):
    """Return whether a fault encoding cannot be reconstructed safely.

    Lifecycle/compound paths do not provide a single persisted snapshot, and
    erase/atomicity faults capture partial or neighbour-corrupted flash that
    cannot be recreated from the clean baseline.  Both therefore fail closed
    instead of being presented as reconstructed writeback observations.
    """
    token = str(fault_type or "").strip().lower()
    base = token.split(":", 1)[0] if token else ""
    return (
        not is_known_writeback_fault_type(token)
        or any(token.startswith(prefix) for prefix in UNSUPPORTED_LIFECYCLE_PREFIXES)
        or base in UNSUPPORTED_ERASE_FAULT_CODES
    )


def _parse_trace_int(text):
    try:
        integer_parser = long
    except NameError:
        integer_parser = int
    try:
        return integer_parser(text, 0)
    except ValueError:
        # Decimal records with a leading zero are valid exporter output too.
        return integer_parser(text, 10)


def parse_write_trace_record(line):
    """Parse one legacy or width-aware trace line.

    FaultTracker uses colon-separated records, while CFIFlash historically
    emitted comma-separated records.  Calibration normalises either form to
    the CSV format consumed by replay.
    """
    text = str(line).strip()
    if not text:
        return None
    try:
        if text.startswith('store:'):
            parts = text.split(':')
            if len(parts) != 7 or any(not part for part in parts):
                raise ValueError('persistent store requires seven fields')
            event = PersistentStore(*[_parse_trace_int(part) for part in
                (parts[1], parts[3], parts[4], parts[5], parts[2], parts[6])])
            if not 0 <= event.pc <= 0xFFFFFFFFFFFFFFFF:
                raise ValueError('persistent store PC is out of range')
            return event
        delimiter = ':' if ':' in text else ','
        parts = text.split(delimiter)
        if len(parts) not in (3, 4, 5) or any(not part.strip() for part in parts):
            raise ValueError('expected index, offset, value, optional width and PC')
        if len(parts) == 5 and (delimiter != ':' or not parts[4].startswith('0x')):
            raise ValueError('PC requires a colon record and hexadecimal address')
        values = tuple(_parse_trace_int(part) for part in parts)
        if values[0] <= 0 or values[1] < 0 or values[2] < 0:
            raise ValueError('invalid program index, offset or value')
        width = values[3] if len(values) >= 4 else 4
        if not is_supported_write_trace_width(width) or values[2] >= (1 << (8 * min(width, 8))):
            raise ValueError('invalid program width or value')
        if len(values) == 5 and not 0 < values[4] <= 0xFFFFFFFFFFFFFFFF:
            raise ValueError('program PC is out of range')
        return values
    except (ValueError, TypeError) as exc:
        raise AmbiguousWriteEvent('invalid write trace record {!r}: {}'.format(text, exc))


def normalise_write_event(event):
    """Return ``(index, offset, value, width)`` for a trace event.

    Legacy traces have three columns and are treated as explicit four-byte
    events only by callers that have established the backend's event width.
    New traces may carry a fourth width column.
    """
    if len(event) < 3:
        raise AmbiguousWriteEvent("write event has fewer than three fields")
    if len(event) > 4:
        raise AmbiguousWriteEvent("write event has more than four fields")
    try:
        write_index = int(event[0])
        flash_offset = int(event[1])
    except (TypeError, ValueError, IndexError):
        raise AmbiguousWriteEvent("write event index/offset is not an integer")
    if write_index < 0 and not isinstance(event, PersistentStore):
        raise AmbiguousWriteEvent("write event index is negative")
    if flash_offset < 0:
        raise AmbiguousWriteEvent("write event offset is negative")
    width = 4 if len(event) < 4 else int(event[3])
    if width not in SUPPORTED_WRITE_WIDTHS:
        raise AmbiguousWriteEvent("unsupported or ambiguous write width {!r}".format(width))
    value_mask = (1 << (8 * width)) - 1
    if isinstance(event, PersistentStore):
        return event
    return write_index, flash_offset, int(event[2]) & value_mask, width


def validate_write_trace_width(trace_data, legacy_width=None, flash_size=None,
                               baseline_size=None, snapshot_size=None):
    """Normalize a trace only when every event width is unambiguous.

    Three-column traces predate width-aware traces.  They may be accepted only
    when the active backend explicitly declares the operation width.  A
    fourth-column event always carries its own width and is validated directly.
    """
    if legacy_width is not None and int(legacy_width) not in SUPPORTED_WRITE_WIDTHS:
        raise AmbiguousWriteEvent("unsupported legacy write width {!r}".format(legacy_width))
    normalized = []
    previous_index = None
    capacities = []
    for name, value in (
        ("flash", flash_size),
        ("baseline", baseline_size),
        ("snapshot", snapshot_size),
    ):
        if value is None:
            continue
        try:
            value = int(value)
        except (TypeError, ValueError):
            raise ValueError("{} size is not an integer".format(name))
        if value < 0:
            raise ValueError("{} size is negative".format(name))
        capacities.append((name, value))
    for event in trace_data or ():
        if len(event) < 4:
            if legacy_width is None:
                raise AmbiguousWriteEvent("legacy write event has no declared width")
            event = tuple(event[:3]) + (int(legacy_width),)
        normalized_event = normalise_write_event(event)
        write_index, flash_offset, _value, width = normalized_event
        if isinstance(normalized_event, PersistentStore):
            if -write_index - 1 != (previous_index or 0):
                raise ValueError("store program position disagrees with trace")
        elif previous_index is not None and write_index <= previous_index:
            raise ValueError(
                "write trace indices must be strictly increasing: {} after {}".format(
                    write_index, previous_index
                )
            )
        if not isinstance(normalized_event, PersistentStore):
            previous_index = write_index
        for name, capacity in capacities:
            if flash_offset > capacity or width > capacity - flash_offset:
                raise ValueError(
                    "write event span [{}, {}) is outside {} size {}".format(
                        flash_offset, flash_offset + width, name, capacity
                    )
                )
        normalized.append(normalized_event)
    return normalized


def validate_erase_trace_data(trace_data, flash_size=None, page_size=4096,
                              require_monotonic=False,
                              require_replay_metadata=False):
    """Validate and normalize erase records before replay.

    ``erase_size == 0`` retains the legacy meaning of the backend page size.
    Negative offsets/sizes and records outside the replay image are rejected;
    native replay additionally requires chronological ``writes_at`` values.
    """
    page_size = int(page_size)
    if page_size <= 0:
        page_size = 4096
    capacity = None if flash_size is None else int(flash_size)
    if capacity is not None and capacity < 0:
        raise ValueError("erase trace flash size is negative")
    normalized = []
    previous_writes_at = None
    previous_erase_index = None
    for entry in trace_data or ():
        if len(entry) < 3:
            raise ValueError("erase trace record has fewer than three fields")
        if len(entry) > 4:
            raise ValueError("erase trace record has more than four fields")
        offset = int(entry[0])
        writes_at = int(entry[1])
        erase_size = int(entry[2])
        if offset < 0 or writes_at < 0 or erase_size < 0:
            raise ValueError("erase trace contains a negative field")
        if require_replay_metadata and erase_size <= 0:
            raise ValueError(
                "erase trace replay metadata requires a positive erase_size"
            )
        effective_size = erase_size if erase_size > 0 else page_size
        if capacity is not None and (
            offset > capacity or effective_size > capacity - offset
        ):
            raise ValueError(
                "erase trace region [{}, {}) is outside flash size {}".format(
                    offset, offset + effective_size, capacity
                )
            )
        if (require_monotonic and previous_writes_at is not None and
                writes_at < previous_writes_at):
            raise ValueError(
                "erase trace writes_at_this_point is not monotonic: {} after {}".format(
                    writes_at, previous_writes_at
                )
                )
        # Erase tuples historically omit erase_index.  If a caller supplies a
        # fourth field, treat it as the source index and enforce the same
        # strict ordering as writes; equal writes_at values remain valid for
        # multiple erases emitted at one operation boundary.
        if len(entry) >= 4:
            erase_index = int(entry[3])
            if erase_index < 0:
                raise ValueError("erase trace index is negative")
            if previous_erase_index is not None and erase_index <= previous_erase_index:
                raise ValueError(
                    "erase trace indices must be strictly increasing: {} after {}".format(
                        erase_index, previous_erase_index
                    )
                )
            previous_erase_index = erase_index
        previous_writes_at = writes_at
        normalized.append((offset, writes_at, erase_size))
    return normalized


def _apply_write(image, offset, value, width):
    if offset < 0 or offset + width > len(image):
        raise ValueError("write event is outside the baseline image")
    for index in range(width):
        image[offset + index] = (value >> (8 * index)) & 0xFF


def _overlaps(offset, width, erase_offset, erase_size):
    return offset < erase_offset + erase_size and erase_offset < offset + width


class CommittedStateReplay(object):
    """Advance a durable state through completed programs and erases.

    Operations use the normalized recovery trace format. Barrier addresses
    are bus addresses; operation offsets are relative to the flash base.
    The callback returns the state after applying one durable operation.
    """

    def __init__(self, state, apply_operation, capacity, flash_base_addr,
                 barriers=(), erase_flushes_domain=False, on_flush=None):
        self.state = state
        self.apply_operation = apply_operation
        self.capacity = max(0, int(capacity))
        self.flash_base_addr = int(flash_base_addr)
        self.barriers = set(int(address) for address in barriers)
        self.erase_flushes_domain = bool(erase_flushes_domain)
        self.on_flush = on_flush
        self.pending = deque()

    def _commit(self, operation):
        self.state = self.apply_operation(self.state, operation)

    def _flush(self, trigger, write_index, address):
        count = len(self.pending)
        while self.pending:
            self._commit(self.pending.popleft())
        if count and self.on_flush is not None:
            self.on_flush(trigger, write_index, address, count)

    def complete(self, operation):
        offset = int(operation['offset'])
        address = self.flash_base_addr + offset
        if operation['kind'] == 'write':
            self.pending.append(operation)
            if address in self.barriers:
                self._flush('address', operation['write_index'], address)
            else:
                while len(self.pending) > self.capacity:
                    oldest = self.pending.popleft()
                    self._commit(oldest)
                    if self.on_flush is not None:
                        self.on_flush('capacity', oldest['write_index'],
                                      self.flash_base_addr + int(oldest['offset']), 1)
        elif operation['kind'] == 'store':
            self._commit(operation)
        elif operation['kind'] == 'erase':
            if self.erase_flushes_domain:
                self._flush('erase_flush', operation['writes_at_this_point'], address)
            else:
                retained = [write for write in self.pending if not _overlaps(
                    int(write['offset']), int(write['width']),
                    offset, int(operation['erase_size']))]
                self.pending.clear()
                self.pending.extend(retained)
            self._commit(operation)
        else:
            raise ValueError('unsupported committed operation kind')


def iter_committed_prefix(trace_data, erase_trace, fault_at, page_size):
    """Yield completed operations, including erases at the cut's write count.

    An erase at count N follows program N and precedes program N+1. Source
    order resolves erases at the same count, as in first-cut state planning.
    Inputs have already passed width, bounds and chronology validation.
    """
    if int(fault_at) < 0:
        return
    writes = (trace_event_operation(event) for event in trace_data)
    erases = (dict(erase_index=index, offset=offset,
                   writes_at_this_point=writes_at, erase_size=size or page_size)
              for index, (offset, writes_at, size) in enumerate(erase_trace, 1))
    completed = completed_writes_before_cut('write', fault_at)
    for operation in iter_merged_operation_traces(writes, erases):
        boundary = (operation['write_index'] if operation['kind'] == 'write'
                    else operation['writes_at_this_point'])
        if boundary > completed:
            break
        yield operation


def reconstruct_committed_snapshot(
    initial_snapshot,
    trace_data,
    erase_trace,
    fault_at,
    flash_base_addr,
    page_size,
    capacity,
    barriers=(),
    erase_fill=0xFF,
    erase_flushes_domain=False,
    torn_word_mode=None,
    torn_word_seed=0,
):
    """Replay only durable writes into a copy of the initial image.

    Erases are applied at their recorded write count and therefore participate
    in the pre-write state of later events.  Pending events are discarded at
    the fault boundary.  The return value is ``(image, discarded_count)``.
    """
    if int(fault_at) < 0:
        raise ValueError("fault boundary is negative")
    # Validate the complete provenance before making even the first mutation
    # of the replay image.  In particular, do not let _apply_write discover a
    # width/span problem only after earlier writes or erases were applied.
    trace_data = list(trace_data or ())
    normalized_trace = validate_write_trace_width(
        trace_data,
        legacy_width=None,
        baseline_size=len(initial_snapshot),
        snapshot_size=len(initial_snapshot),
    )
    normalized_erases = validate_erase_trace_data(
        list(erase_trace or ()),
        flash_size=len(initial_snapshot),
        page_size=page_size,
        require_monotonic=True,
    )
    image = bytearray(initial_snapshot)
    def apply_operation(state, operation):
        offset = int(operation['offset'])
        if operation['kind'] in ('write', 'store'):
            _apply_write(state, offset, operation.get('completed_value', operation['value']), operation['width'])
        else:
            # Integer indexing also works under IronPython 2.
            for index in range(offset, offset + int(operation['erase_size'])):
                state[index] = int(erase_fill) & 0xFF
        return state

    replay = CommittedStateReplay(image, apply_operation, capacity, flash_base_addr,
        barriers=barriers, erase_flushes_domain=erase_flushes_domain)
    for operation in iter_committed_prefix(
            normalized_trace, normalized_erases, fault_at, page_size):
        replay.complete(operation)
    completed_writes = completed_writes_before_cut("write", fault_at)

    if torn_word_mode is not None:
        target_write_index = completed_writes + 1
        for write_index, offset, value, width in normalized_trace:
            if write_index != target_write_index:
                continue
            previous = bytes(image[offset : offset + width])
            requested = bytes(bytearray(
                (int(value) >> (8 * index)) & 0xFF for index in range(width)
            ))
            torn = flash_torn_program_bytes(
                previous,
                requested,
                erase_fill,
                torn_word_mode,
                torn_word_seed,
                write_index,
                offset,
            )
            image[offset : offset + width] = torn
            break

    # bytearray is usable from both CPython and IronPython and preserves
    # integer indexing for the CLR conversion performed by the runner.
    return bytearray(image), len(replay.pending)


def export_write_trace(stream, events):
    """Write the calibration representation, retaining non-program stores."""
    events = list(events)
    stores = any(isinstance(event, PersistentStore) for event in events)
    has_width = stores or any(len(event) >= 4 and event[3] is not None for event in events)
    has_pc = stores or any(len(event) >= 5 and event[4] for event in events)
    stream.write(write_trace_csv_header(has_width, has_pc, stores) + '\n')
    for event in events:
        store = isinstance(event, PersistentStore)
        index, offset, value = event[:3]
        width = event[3] if len(event) >= 4 else None
        pc = event.pc if store else (event[4] if len(event) >= 5 else None)
        fields = [str(-index-1 if store else index), str(offset), str(value)]
        if has_width:
            fields.append('' if width is None else str(width))
        if has_pc:
            fields.append('0x{:08X}'.format(pc) if pc else '')
        if stores:
            fields.extend(('store' if store else 'write', str(event.erases_at) if store else ''))
        stream.write(','.join(fields) + '\n')


def apply_persistent_store_prefix(image, event, erases, cursor, page_size, fill):
    if not isinstance(event, PersistentStore):
        raise ValueError('invalid persistent store')
    if event.erases_at < cursor:
        raise ValueError('persistent store precedes an already applied erase')
    while cursor < event.erases_at:
        if cursor >= len(erases):
            raise ValueError('persistent store references an unavailable erase')
        # Runtime erase tuples may be (offset, writes_at, size), or reordered
        # (writes_at, offset, size). Callers pass the canonical order here.
        offset, writes_at, size = erases[cursor]
        size = size or page_size
        if offset < 0 or offset + size > len(image):
            raise ValueError('erase outside replay image')
        image[offset:offset+size] = bytearray([fill] * size)
        cursor += 1
    _apply_write(image, event[1], event[2], event[3])
    return cursor
