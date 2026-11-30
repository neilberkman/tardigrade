# Failure explanations

After classification, each failing runtime point gets a `failure_explanation`
in the JSON report. JUnit, SARIF, the HTML grid and an exported reproducer's
README repeat its `message`. An explanation names the cut, the persistent
bytes that separate the failing state from a comparison state when evidence is
available, and where the recovery boot ended. See
[Debug sessions](installed-command.md#open-a-failing-point-in-gdb) for replay.

## Which points are explained

| Point | Explained |
| --- | --- |
| The boot fails: `no_boot`, `hard_fault`, `bus_fault`, `wrong_pc`, `misaligned_vtor`, `wrong_image`, `previous_image`, `memory_checks_unmet`, or a first boot that fails and a later boot that recovers | yes |
| The boot is not one of the above and the point has an `invariant`, `semantic_assertion` or `metadata_delta` finding. State relations are invariants. | yes |
| No finding, control run, skipped point, infrastructure error, timeout | no |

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
| `cuts` | The point's cuts in order. Each has `operation`, `operation_index`, `fault_type`, `address`, and, when the ELF resolves them, `call_chain` (the writing function, then its callers) and `source` (the first caller outside `bootloader.driver_functions`). |
| `passing_sibling` | The passing cut used for the comparison, or `null`. |
| `state_comparison` | `status`, and when two states were compared, `ranges` of differing bytes, uncorrectable-word marks on one side only, and differing backend values. |
| `recovery` | Where the recovery boot ended: outcome, slot, last observed PC, exception. |
| `failed_checks` | Check failures only. One entry per finding with `rule`, `subject`, `message`. |
| `comparison_reference` | Check failures only. Which comparison was used and why. See below. |

Each entry of `state_comparison.ranges` has `address`, `failing_hex` (this
point's bytes) and `passing_hex` (the comparison state's bytes). `passing_hex`
keeps its name when the comparison state is a cut that did not pass;
`comparison_reference.kind` says which it is.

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
