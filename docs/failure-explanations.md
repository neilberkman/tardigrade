# Failure explanations

After classification, each explained failing runtime point (see **Which points
are explained** below) gets a `failure_explanation` in the JSON report. JUnit,
SARIF, the HTML grid and an exported reproducer's README repeat its `message`. An explanation names the cut, the persistent
bytes that separate the failing state from a comparison state when evidence is
available, and where the recovery boot ended. See
[Debug sessions](installed-command.md#open-a-failing-point-in-gdb) for replay.

## Which points are explained

| Point | Explained |
| --- | --- |
| The boot fails: `no_boot`, `hard_fault`, `bus_fault`, `wrong_pc`, `misaligned_vtor`, `wrong_image`, `previous_image`, `memory_checks_unmet`, or a first boot that fails and a later boot that recovers | yes |
| The boot is not one of the above and the point has an `invariant`, `semantic_assertion` or `metadata_delta` finding. State relations are invariants. | yes |
| No finding, control run, skipped point, infrastructure error, timeout | no |
| Fault types whose operation kind is neither program nor erase (such as `instruction_skip`, `reset_at_time`, `read_bit_flip`, `timed_bit_corruption`, `nvs_corruption`, or I2C bus faults) | no |
| Boots that reach the expected outcome and fail only a criterion outside `invariant`, `semantic_assertion`, and `metadata_delta` (such as content, anti-rollback, configuration, success-address, confirm-cycle, or stimulus checks) | no |

A row with `error_kind: missing_power_cut_snapshot` is an infrastructure
failure: a program or erase power cut fired without the storage model's
frozen bytes or required frozen uncorrectable-word table. Its `error` names
the backend and cut. It contributes to an error verdict and is excluded
from firmware findings and their `failure_explanation` entries. Saved reports
preserve this diagnostic through `report --rejudge` and report rendering.

The second row is a boot that reaches the expected image and then fails the
profile's checks, for example a record the interrupted operation never touched
is missing after recovery.

`tardigrade debug` prints the selected point's explanation when available and
includes it as `failure_explanation` in the JSON written by `--output`. When
debugging a state-search checkpoint, it uses the profile's
`expect.control_outcome` to classify the selected result and its siblings,
just as the audit does. New checkpoints retain the calibration operations and
the comparison evidence exposed to the audit, including equivalent cuts
found at the search limit. Older checkpoints can still be opened with the
evidence they recorded.

## Fields

| Field | Content |
| --- | --- |
| `message` | One paragraph for the formats that carry text only. |
| `cuts` | The point's cuts in order (see `cuts[]` below). |
| `passing_sibling` | The comparison cut object (`{operation_index, fault_type, state_identity?, parent_operation_index?}`), or `null`. |
| `state_comparison` | Byte-level comparison against the comparison cut (see `state_comparison` below). |
| `recovery` | Where the recovery boot ended (see `recovery` below). |
| `probe_ranges_error` | Optional string present only if a profile's `describe_ranges` hook raised an error. |
| `failed_checks` | Check failures only. One entry per finding with `rule`, `subject`, `message`. |
| `comparison_reference` | Check failures only. Which comparison was used and why. See below. |

### `cuts[]` and location objects

Each element of `cuts[]` describes one injected cut in order:

| Key | Content |
| --- | --- |
| `operation` | `"write"` or `"erase"` (note: the row's `operation_kind` uses `"program"` / `"erase"` / `"control"` / `"other"`). |
| `operation_index` | Zero-based write or erase index within the traced phase. |
| `fault_type` | Descriptive name matching the point's fault type (such as `"power_loss"`, `"interrupted_erase"`, `"bit_corruption"`, `"silent_write_failure"`, `"write_rejection"`, or `"multi_sector_atomicity"`; the row's `fault_type` uses wire codes such as `"w"`, `"e"`, `"b"`, `"rs"`). |
| `address` | Optional hex string for the faulted persistent address. |
| `pc` | Optional hex string for the CPU program counter that issued the faulted operation. |
| `call_chain` | Optional list of resolved frame objects (writing function first, then callers). Each frame object has `pc`, `resolution` (`"dwarf"`, `"symbol_table"`, or `"address_only"`), `driver` (boolean indicating whether it matched `bootloader.driver_functions`), and optional `function`, `file`, and `line`. |
| `source` | Optional frame object for the first caller outside `bootloader.driver_functions`, or `null`. |

### `passing_sibling`

Either `null` or an object naming the passing cut used as the comparison baseline:

| Key | Content |
| --- | --- |
| `operation_index` | Zero-based index of the passing sibling's final cut. |
| `fault_type` | Descriptive fault type name matching the failing point's fault type (for example `"power_loss"`, `"interrupted_erase"`, or `"bit_corruption"`). |
| `state_identity` | State-search rows only: hex identity digest of the passing sibling state. |
| `parent_operation_index` | Multi-cut non-state-search fallback only: index of the earlier shared cut. |

### `recovery`

| Key | Content |
| --- | --- |
| `outcome` | Recovery outcome string of the boot being explained (for a point that fails initially and recovers on a later boot, this is the failing first boot's outcome; otherwise the effective recovery outcome — for example `"hard_fault"`, `"no_boot"`, `"success"`). |
| `boot_slot` | Name of the booted slot, or `null` when no slot booted. |
| `execution_evidence` | `"observed"` (execute mode with captured CPU state), `"simulated_copy"` (state mode), or `"unavailable"`. |
| `previous_image_evidence` | Optional string (`"matched"`, `"different"`, or `"unavailable"`) when previous-image comparison ran. |
| `last_observed` | Observed execution only: location object (`{pc, resolution, function?, file?, line?}`) for the last observed PC, or `null`. |
| `last_function` | Observed execution only (present when `last_observed` is non-null): location object for the last observed function. |
| `stop_reason` | Observed execution only: stop reason reported by the recovery run (for example `"fault_handler"`, `"success"`, `"budget_exhausted"`). |
| `matched_image` | Observed execution only (optional): name of the declared image matching the booted slot, or `"unknown"`. |
| `exception` | Observed execution only (present when stopped in a fault handler): `"NMI"`, `"HardFault"`, `"MemManage"`, `"BusFault"`, or `"UsageFault"`. |
| `exception_entry` | Observed execution only (optional): location object for the faulting instruction / exception entry. |
| `hang_loop` | Observed execution only (optional): location object when the recovery boot stalled in a tight loop. |
| `copy_completed` | State mode (`execution_evidence: "simulated_copy"`) only: boolean indicating whether the simulated copy finished. |
| `vector_valid` | State mode only: boolean indicating whether the resulting vector table passed SP/reset validation. |
| `completed_writes` | State mode only: integer count of copy writes completed before the cut. |

### `state_comparison`

| Key | Content |
| --- | --- |
| `status` | Comparison status (see table below). |
| `ranges` | When a comparison ran, list of differing byte spans (see `state_comparison.ranges[]` below). |
| `total_ranges` | Total number of differing spans found before truncation. |
| `total_differing_bytes` | Total count of differing bytes across all spans. |
| `truncated` | Boolean indicating whether `ranges` was truncated to the display limit. |
| `uncorrectable_only_in_failing` | Sorted hex addresses marked ECC-uncorrectable only in the failing state. |
| `uncorrectable_only_in_passing` | Sorted hex addresses marked ECC-uncorrectable only in the comparison state. |
| `persistent_values` | Persistent-state comparison only: list of `{name, failing_hex, passing_hex}` for differing non-byte backend values (such as auxiliary counters/registers). |
| `base`, `size` | Identity-slot comparison (`compared_identity_slot`) only: base address and byte size of the compared slot snapshot. |

`state_comparison.status` values:

| Status | Meaning |
| --- | --- |
| `compared_persistent_state` | Compared full recorded persistent-state snapshots of the failing and comparison cuts. |
| `compared_identity_slot` | Compared the identity-slot `fault_snapshot` bytes (fallback when full persistent state was not recorded). |
| `identical_snapshot_bytes` | Both compared snapshots had identical bytes and uncorrectable marks. |
| `no_passing_sibling` | No passing sibling (and, for check failures, no differing cut) was available to compare against. |
| `no_complete_common_extent` | Both cuts had snapshots, but they shared no complete common memory extent to diff. |
| `inconsistent_reference` | Comparison snapshots were inconsistent or malformed for comparison. |
| `corrupt_pre_recovery_state` | The saved pre-recovery state for the failing or comparison cut is corrupt. The explanation reports the boot outcome and omits the byte comparison. |
| `snapshots_unavailable` | Required persistent-state or fault snapshots were unavailable on one or both cuts. |

`debug` and `export-repro` reject corrupt saved states. The state must contain
valid compressed bytes, match the recorded size when given, and place each
uncorrectable word inside the saved region. Persistent values must contain
valid base64 data.

### `state_comparison.ranges[]`

Each entry of `state_comparison.ranges` describes one differing byte range:

| Key | Content |
| --- | --- |
| `address` | Hex start address of the differing range. |
| `failing_hex` | Hex bytes in this failing point's state. |
| `passing_hex` | Hex bytes in the comparison state (`passing_hex` keeps its name when the comparison state is a differing cut; `comparison_reference.kind` says which it is). |
| `region` | Optional persistent-memory region name (present for `compared_persistent_state`). |
| `length` | Optional integer byte length of the full differing range (present when hex display is truncated). |
| `hex_truncated` | Optional boolean (`true` when `failing_hex` / `passing_hex` were shortened for display). |
| `field`, `fields`, `slot` | Optional range-name annotations returned by a profile's `describe_ranges` hook. |
| `operation` | Optional resolved write/erase object (`{operation, operation_index, address, size, pc?, call_chain?, source?}`) identifying the traced operation that wrote that span. |

## Which state a failing point is compared with

Both states are the persistent state at the cut, before the recovery boot
changes anything.

1. **Nearest passing sibling.** A passing cut with the same earlier cuts and
   fault type, closest by index of the last cut. A multi-cut point with no
   such sibling uses a passing point under the nearest earlier cut.
2. **Nearest differing cut**, for check failures with no passing sibling. When
   every state of a search has some finding, there is nothing passing to
   compare with. The comparison is then with the nearest cut whose findings
   or persistent state differ. Candidates have the same number of cuts and the
   same fault types. A cut with the same earlier cuts is preferred, closest by
   index of the last cut; otherwise distance is compared cut by cut from the
   first. Ties go to the lower index. Timed-out boots and boots whose state
   could not be observed are not candidates.
3. **None.** No passing sibling, and no candidate differs in findings or
   persistent state.

Boot-level failures use step 1 only. With no passing sibling their
`state_comparison.status` is `no_passing_sibling`, as before.

`comparison_reference` records the choice:

| Key | Content |
| --- | --- |
| `kind` | `passing_sibling`, `differing_cut` or `none` |
| `reason` | `nearest_passing_sibling`, `no_passing_sibling`, or `no_passing_sibling_or_differing_cut` |
| `differences` | `differing_cut` only: `finding`, `persistent_state`, or both |
| `findings` | `differing_cut` only: the finding messages of the compared cut |
| `cuts` | The compared point's cuts, resolved like the point's own `cuts` |
| `state_identity` | The compared state's identity, for state-search points |

The message says the same in words. With a passing sibling it reads
`leaves <range> holding <bytes> instead of <bytes>` and ends
`Compared with the nearest passing sibling, <cuts>.` With a differing cut the
other state is not known to be correct, so it reads `leaves <range> holding
<bytes> where the compared cut holds <bytes>` and ends `No passing sibling was
observed, so the comparison is with the nearest cut whose <differences>
differ, <cuts>.`

Example, from `examples/log_kv_recovery/profile.yaml`:

```text
cut during sb_set_sequence at examples/log_kv_recovery/firmware.c:140 leaves
directory (home cell) 0x101020B8..0x101020B9 (2 bytes) holding 0000 where the
compared cut holds 0283; recovery ended with success at reset
examples/log_kv_recovery/firmware.c:244. Checks failed after this boot: always
semantic_state.live_records: {"actual": 1, "expected": 3, ...}; state_relations
STATE_RELATION_VIOLATION: State relation 'untouched_record_preserved' rejected
resolved operands. No passing sibling was observed, so the comparison is with
the nearest cut whose persistent state differs, write 7 → write 1 in dir_store
at examples/log_kv_recovery/firmware.c:124.
```

### Where the states come from

Every result row of an execute-mode campaign records the persistent state its
recovery boot started from, including each row of a state search and rows a
resumed search restores from its checkpoint. The explanation step reads the
two states of a comparison from their rows and removes the recorded states
before the report is written. It decodes a state only when a comparison needs
it and keeps the 64 most recent in memory, so host memory does not grow with
the number of rows. Rows without a recorded state are compared through their
`fault_snapshot`, which covers the identity slot only.

A state search also pairs boot-level failures with passing siblings inside
the emulator, before the host runs the profile's checks. Those comparisons
are used as before.

A later cut of a state search indexes the trace of its parent's recovery boot.
The host does not have that trace, so for those points the differing ranges
carry no `operation`. The cuts themselves are still resolved.

For MRAM, relative calibration offsets are resolved against the selected
backend's backing address. A mapped tracker declares it as `FlashBaseAddress`
in the platform description. Direct MRAM memory can supply it through a
single numeric `sysbus` registration. An explicit
`memory.trace_address_map` takes precedence, including when the platform
exposes an alias. If the platform does not identify an MRAM base, trace
addressing uses the existing profile memory layout.

## Range names

A profile's state probe can name persistent address ranges:

```python
def describe_ranges(context=None):
    return [
        {"start": 0x10102050, "size": 16, "name": "record key 2 (old value)"},
        {"start": 0x10102050, "size": 16, "name": "directory (after relocation)"},
        {"start": 0x101020B0, "end": 0x101020C0, "name": "directory (home cell)", "slot": "staging"},
    ]
```

Each entry needs `name`, `start`, and `size` or `end` (exclusive). `slot` is
optional. Ranges may overlap and may repeat the same bytes under different
names.

Every range that contains a differing span is reported:

- `field` is the smallest containing range, the first declared among equals.
- `fields` lists every containing range, smallest first, when there is more
  than one name. The message joins them with ` / `.
- A span that no range contains is named for the one range covering at least
  half of it, if any.

Two ranges can describe the same bytes at different moments: a record until it
is deleted, and an index that compaction later moves over it. A comparison has
two states, and they can sit on opposite sides of that moment, so a condition
evaluated on either state would name one side's bytes wrongly. Listing every
containing range needs no new profile syntax and leaves the reader to match
each side's bytes to a name.

## Reproduction target

`examples/log_kv_recovery` is a small log-structured key-value store on MRAM
with two seeded recovery defects. `profile.yaml` (torn words `untouched`) and
`profile_corrupted.yaml` (`corrupted`) search every first program cut of one
update and every program cut of each recovery. Every boot succeeds. The
findings are a semantic assertion and three state relations.

```bash
make -C examples/log_kv_recovery
python3 scripts/audit_bootloader.py --profile examples/log_kv_recovery/profile.yaml \
  --evaluation-mode execute --no-assert-verdict --output /tmp/log_kv_untouched.json
```
