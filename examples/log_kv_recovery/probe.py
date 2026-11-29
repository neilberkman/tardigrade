# SPDX-License-Identifier: Apache-2.0
"""State probe for the log-structured key-value fixture."""

STORE = 0x10102000
CELLS = STORE + 0x40
OLD_VALUE = 0x222222
NEW_VALUE = 0x2B2B2B


def collect_state(bus=None, monitor=None, context=None):
    def word(address):
        return int(bus.ReadDoubleWord(address))

    key2 = word(0x20000108)
    return {
        "records": {"key1": word(0x20000104), "key2": key2, "key3": word(0x2000010C)},
        "updated_record_ok": key2 in (OLD_VALUE, NEW_VALUE),
        "live_records": word(0x20000110),
        "sequence": word(0x20000114),
    }


def describe_ranges(context=None):
    def cell(index, name):
        return {"start": CELLS + 16 * index, "size": 16, "name": name}

    return [
        {"start": STORE + 0x00, "size": 8, "name": "superblock state"},
        {"start": STORE + 0x08, "size": 8, "name": "superblock directory cell"},
        {"start": STORE + 0x10, "size": 8, "name": "superblock sequence"},
        cell(0, "record key 1"),
        # Cell 1 holds the old record of key 2 until the update tombstones it,
        # and the directory once the update has moved it there.
        cell(1, "record key 2 (old value)"),
        cell(1, "directory (after relocation)"),
        cell(2, "record key 3"),
        cell(3, "record key 2 (new value)"),
        cell(7, "directory (home cell)"),
    ]
