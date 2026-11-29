/* SPDX-License-Identifier: Apache-2.0 */
/*
 * A small log-structured key-value store on word-programmed MRAM, used as a
 * recovery-search fixture. It holds two seeded recovery defects (marked
 * DEFECT below); both leave the device booting normally with wrong contents.
 *
 * Every field is one 32-bit value in its own 8-byte program unit.
 *
 *   superblock   state, directory cell, sequence
 *   cells 0..7   16 bytes each; a cell holds either one record
 *                (kv = key << 24 | value, tag = ~kv or TAG_DELETED)
 *                or the directory (four 16-bit entries, key << 8 | cell)
 *
 * An update appends the new record, tombstones the old one in place, then
 * moves the directory into the tombstoned cell.
 */
#include <stdint.h>

#define REG(address) (*(volatile uint32_t *)(address))

#define STORE          0x10102000u
#define SB_STATE       (STORE + 0x00u)
#define SB_DIR_CELL    (STORE + 0x08u)
#define SB_SEQUENCE    (STORE + 0x10u)
#define CELLS          (STORE + 0x40u)
#define CELL_COUNT     8u
#define HOME_DIR_CELL  7u
#define NO_CELL        0xFFu

#define STATE_CLEAN    0xC1EA0001u
#define STATE_DIRTY    0xD1D70002u
#define TAG_DELETED    0xDE1E7EDDu
#define ENTRY_USED     0x8000u
#define DIR_ENTRIES    4u

/* RAM shared with the profile: request in, lookup results out. */
#define REQUEST        REG(0x20000400u)
#define READY          REG(0x20000100u)
#define OUT_KEY1       REG(0x20000104u)
#define OUT_KEY2       REG(0x20000108u)
#define OUT_KEY3       REG(0x2000010Cu)
#define OUT_LIVE       REG(0x20000110u)
#define OUT_SEQUENCE   REG(0x20000114u)
#define DIRECTORY      ((volatile uint32_t *)0x20000200u)
#define VTOR           REG(0xE000ED08u)

#define NOINLINE __attribute__((noinline))

static NOINLINE void mram_write(uint32_t address, uint32_t value)
{
    REG(address) = value;
}

static uint32_t cell_kv(uint32_t cell)
{
    return REG(CELLS + 16u * cell);
}

static uint32_t cell_tag(uint32_t cell)
{
    return REG(CELLS + 16u * cell + 8u);
}

static uint32_t record_valid(uint32_t cell)
{
    uint32_t kv = cell_kv(cell);
    return kv != 0u && cell_tag(cell) == ~kv;
}

static void dir_clear(void)
{
    for (uint32_t i = 0; i < DIR_ENTRIES; i++) {
        DIRECTORY[i] = 0u;
    }
}

static uint32_t dir_find(uint32_t key)
{
    for (uint32_t i = 0; i < DIR_ENTRIES; i++) {
        uint32_t entry = DIRECTORY[i];
        if ((entry & ENTRY_USED) && ((entry >> 8) & 0x7Fu) == key) {
            return i;
        }
    }
    return DIR_ENTRIES;
}

static void dir_set(uint32_t key, uint32_t cell)
{
    uint32_t slot = dir_find(key);
    for (uint32_t i = 0; slot == DIR_ENTRIES && i < DIR_ENTRIES; i++) {
        if (!(DIRECTORY[i] & ENTRY_USED)) {
            slot = i;
        }
    }
    if (slot < DIR_ENTRIES) {
        DIRECTORY[slot] = ENTRY_USED | (key << 8) | cell;
    }
}

static uint32_t dir_cell_of(uint32_t key)
{
    uint32_t slot = dir_find(key);
    uint32_t cell = slot < DIR_ENTRIES ? (DIRECTORY[slot] & 0xFFu) : NO_CELL;
    if (cell < CELL_COUNT && record_valid(cell) && (cell_kv(cell) >> 24) == key) {
        return cell;
    }
    return NO_CELL;
}

static void dir_read(uint32_t cell)
{
    uint32_t low = cell_kv(cell);
    uint32_t high = cell_tag(cell);
    DIRECTORY[0] = low & 0xFFFFu;
    DIRECTORY[1] = low >> 16;
    DIRECTORY[2] = high & 0xFFFFu;
    DIRECTORY[3] = high >> 16;
}

static NOINLINE void dir_store(uint32_t cell)
{
    mram_write(CELLS + 16u * cell, DIRECTORY[0] | (DIRECTORY[1] << 16));
    mram_write(CELLS + 16u * cell + 8u, DIRECTORY[2] | (DIRECTORY[3] << 16));
}

static NOINLINE void dir_relocate(uint32_t cell)
{
    dir_store(cell);
    mram_write(SB_DIR_CELL, cell);
}

static NOINLINE void sb_set_state(uint32_t state)
{
    mram_write(SB_STATE, state);
}

static NOINLINE void sb_set_sequence(uint32_t sequence)
{
    mram_write(SB_SEQUENCE, sequence);
}

static NOINLINE void log_append(uint32_t cell, uint32_t key, uint32_t value)
{
    uint32_t kv = (key << 24) | (value & 0xFFFFFFu);
    mram_write(CELLS + 16u * cell, kv);
    mram_write(CELLS + 16u * cell + 8u, ~kv);
}

static NOINLINE void log_tombstone(uint32_t cell)
{
    mram_write(CELLS + 16u * cell + 8u, TAG_DELETED);
}

static NOINLINE void kv_put(uint32_t key, uint32_t value)
{
    uint32_t old = dir_cell_of(key);
    uint32_t free_cell = NO_CELL;
    for (uint32_t cell = 0; cell < CELL_COUNT && free_cell == NO_CELL; cell++) {
        if (cell_kv(cell) == 0u && cell_tag(cell) == 0u) {
            free_cell = cell;
        }
    }
    if (free_cell == NO_CELL) {
        return;
    }
    sb_set_state(STATE_DIRTY);
    log_append(free_cell, key, value);
    if (old != NO_CELL) {
        log_tombstone(old);
    }
    sb_set_sequence(REG(SB_SEQUENCE) + 1u);
    dir_set(key, free_cell);
    if (old != NO_CELL) {
        /* Reuse the tombstoned cell for the directory. */
        dir_relocate(old);
    } else {
        dir_store(REG(SB_DIR_CELL));
    }
    sb_set_state(STATE_CLEAN);
}

static NOINLINE void kv_rebuild(void)
{
    uint32_t scanned = 0;
    uint32_t target = REG(SB_DIR_CELL);

    dir_clear();
    for (uint32_t cell = 0; cell < CELL_COUNT; cell++) {
        if (record_valid(cell)) {
            dir_set(cell_kv(cell) >> 24, cell);
        } else if (cell_tag(cell) != TAG_DELETED) {
            /* DEFECT: anything that is not a record or a tombstone ends the
             * scan, including a torn tombstone and the relocated directory
             * in the middle of the log. Records behind it are dropped. */
            break;
        }
        scanned++;
    }
    if (target >= CELL_COUNT) {
        target = HOME_DIR_CELL;
    }
    dir_store(target);
    /* DEFECT: the sequence is recomputed from the cells scanned, which is
     * lower than the stored sequence once older cells have been reused. */
    sb_set_sequence(scanned);
    mram_write(SB_DIR_CELL, target);
    sb_set_state(STATE_CLEAN);
}

static uint32_t kv_get(uint32_t key)
{
    uint32_t cell = dir_cell_of(key);
    return cell == NO_CELL ? 0u : (cell_kv(cell) & 0xFFFFFFu);
}

void reset(void)
{
    uint32_t request = REQUEST;
    uint32_t live = 0;

    REQUEST = 0u;
    if (REG(SB_STATE) == STATE_CLEAN && REG(SB_DIR_CELL) < CELL_COUNT) {
        dir_read(REG(SB_DIR_CELL));
    } else {
        kv_rebuild();
    }
    if (request) {
        kv_put(2u, 0x2B2B2Bu);
    }

    for (uint32_t key = 1; key < 0x80u; key++) {
        if (dir_cell_of(key) != NO_CELL) {
            live++;
        }
    }
    OUT_KEY1 = kv_get(1u);
    OUT_KEY2 = kv_get(2u);
    OUT_KEY3 = kv_get(3u);
    OUT_LIVE = live;
    OUT_SEQUENCE = REG(SB_SEQUENCE);
    READY = 0x4B565244u;
    VTOR = 0x10100000u;
    for (;;) {
        __asm volatile("wfi");
    }
}

extern uint32_t stack_top;

__attribute__((used, section(".vectors")))
const void *const vectors[] = { &stack_top, reset };
