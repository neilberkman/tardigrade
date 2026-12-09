# Power-loss bug benchmark

This document describes the benchmark manifests, uniform search limits,
scoring, and recorded results for known power-loss and interrupted-update
bugs in open-source bootloaders (`benchmark/`).

## Overview

The benchmark packages real upstream power-loss and interrupted-update bugs from
open-source bootloaders (`mcu-tools/mcuboot` and `apache/nuttx-apps`) into
self-contained, machine-readable entries under `benchmark/<entry-id>/entry.yaml`.

Each entry records:

1. **Upstream provenance**: project name, repository URL, bootloader component,
   target board, upstream issue / pull request / commit references, and exact
   40-character hexadecimal `broken` and `fixed` commit SHAs (plus environment
   revisions such as the pinned Zephyr RTOS commit).
2. **Build reproducibility and pinned scripts**: the repository-relative build
   script (`scripts/build_mcuboot_head_matrix.sh`,
   `scripts/bootstrap_mcuboot_matrix_assets.sh`, or
   `targets/nuttx_nxboot/build_public_target.py`), exact build command, and
   tracked firmware assets (`broken_assets`, `fixed_assets`). Entries whose
   target builds or differential failures cannot be reproduced from the
   repository set `build.reproducible: false` and document the exact technical
   reason in `build.unreproducible_reason` so they remain visible in every
   benchmark report rather than being silently omitted.
3. **Evaluation profiles (full-update search, no per-entry windows)**: paired
   `broken` and `fixed` profiles for:
   - `default`: unassisted single-cut runtime fault search across the entire
     calibrated update trace (`fault_sweep.max_writes: auto`, `quick: false`,
     no recovery-state search, no hand-picked multi-cut pairs or chains, and no
     per-entry fault windows).
   - `recovery_state_search`: breadth-first multi-cut recovery-state exploration
     across the entire calibrated update trace
     (`fault_sweep.phase2_fault.state_search.enabled: true`,
     `state_search.order: breadth_first`, `first_cuts.mode: all`, no per-entry
     first-cut index ranges or address windows).
   - `coverage_guided`: coverage-guided multi-cut recovery-state exploration
     across the entire calibrated update trace
     (`fault_sweep.phase2_fault.state_search.enabled: true`,
     `state_search.order: coverage_guided`, `first_cuts.mode: all`, no per-entry
     first-cut index ranges or address windows), using
     [recorded basic-block reachability](writing-profiles.md#recovery-coverage)
     to prioritize recovery states.
   - `best_first`: best-first multi-cut recovery-state exploration across the
     entire calibrated update trace (`state_search.order: best_first`,
     `first_cuts.mode: all`, no per-entry first-cut index ranges or address
     windows). It ranks first cuts and recovery cuts together by storage
     region (metadata, slot boundary, bulk) and by the outcomes of earlier
     boots, so it can take a second cut before the first-cut pass is finished.
     Benchmark `best_first` profiles run without recovery coverage and without
     per-entry region hints; the region tiers come from the slot layout every
     profile already declares.
4. **Uniform search limits**: one uniform limit rule per search mode applied
   identically to all entries and recorded in every benchmark summary, together
   with whether the uniform limit stopped the run (`limit_hit`, `limit_reason`).
5. **Differential correctness oracle**: what counts as finding the bug — the
   broken build fails at an evaluated cut point or cut chain with the expected
   failure class, boot outcome, and issue reason(s), while the fixed build
   passes at the corresponding point (`boot_outcome == "success"` and `0`
   issues).

## Entry Manifest Specification (`benchmark/<entry-id>/entry.yaml`)

Another fault-injection or formal verification tool can consume the same
`benchmark/*/entry.yaml` manifests to produce directly comparable results. Every
manifest uses `schema_version: 1` and validates against the following schema:

<!-- docs-test: skip=true reason="powerloss-benchmark entry.yaml manifest schema, not a profile" -->
```yaml
schema_version: 1
id: mcuboot-pr3011-move

project:
  name: MCUboot
  repository: https://github.com/mcu-tools/mcuboot
  component: boot/bootutil (swap_move)
  target_board: nrf52840dk/nrf52840

bug:
  title: "Short one-line summary of the power-loss defect"
  summary: >
    Detailed technical explanation of the interrupted-update sequence and why
    the broken commit fails while the fixed commit recovers.
  references:
    - kind: issue          # one of: issue, pr, commit
      id: "Issue #3009"
      url: https://github.com/mcu-tools/mcuboot/issues/3009
    - kind: pr
      id: "PR #3011"
      url: https://github.com/mcu-tools/mcuboot/pull/3011

commits:
  broken: cf36068c20053e9802df72096e3f1600ab9af5a0
  fixed: e7114f7b6251830b3d39a1d6fae53b3cc9fa74b3
  environment:
    - name: zephyr
      repository: https://github.com/zephyrproject-rtos/zephyr
      commit: 36940db938a8f4a1e919496793ed439850a221c2

build:
  reproducible: true
  script: scripts/build_mcuboot_head_matrix.sh
  command: "bash scripts/build_mcuboot_head_matrix.sh"
  broken_assets:
    - results/oss_validation/assets/oss_mcuboot_pr3011_move_broken.elf
    - results/oss_validation/assets/zephyr_head_move_nrf52_slot0.bin
    - results/oss_validation/assets/zephyr_head_move_nrf52_slot1.bin
  fixed_assets:
    - results/oss_validation/assets/oss_mcuboot_pr3011_move_fixed.elf
    - results/oss_validation/assets/zephyr_head_move_nrf52_slot0.bin
    - results/oss_validation/assets/zephyr_head_move_nrf52_slot1.bin

profiles:
  default:
    broken: benchmark/mcuboot-pr3011-move/default_broken.yaml
    fixed: benchmark/mcuboot-pr3011-move/default_fixed.yaml
    description: >
      Unassisted single-cut power_loss sweep across the full calibration trace.
  recovery_state_search:
    broken: benchmark/mcuboot-pr3011-move/state_search_broken.yaml
    fixed: benchmark/mcuboot-pr3011-move/state_search_fixed.yaml
    description: >
      Unwindowed breadth-first recovery-state search (order=breadth_first,
      first_cuts.mode=all, max_cuts=2) across all calibrated write and erase
      operations under the uniform search budget.
  coverage_guided:
    broken: benchmark/mcuboot-pr3011-move/coverage_guided_broken.yaml
    fixed: benchmark/mcuboot-pr3011-move/coverage_guided_fixed.yaml
    description: >
      Unwindowed coverage-guided recovery-state search (order=coverage_guided,
      first_cuts.mode=all, max_cuts=2) across all calibrated write and erase
      operations under the uniform search budget.
  best_first:
    broken: benchmark/mcuboot-pr3011-move/best_first_broken.yaml
    fixed: benchmark/mcuboot-pr3011-move/best_first_fixed.yaml
    description: >
      Unwindowed best-first recovery-state search (order=best_first,
      first_cuts.mode=all, max_cuts=2) without recovery coverage or per-entry
      region hints under the uniform search budget.

oracle:
  expected_failure_class: wrong_image
  expected_boot_outcomes:
    - wrong_image
  expected_issue_reasons:
    - boot_outcome
  match_on:
    - cut_chain
    - cut_index
  description: >
    The broken build fails after the two-cut sequence (first cut at write 3 in
    the primary trailer, second cut at recovery write 0 in the secondary
    trailer at 0x00081FD8) with boot_outcome=wrong_image, while the fixed build
    resumes the move swap and boots the upgraded v2.0.0 image.
```

### Field Reference, Refused Window Constructs, and Uniform Limits

`scripts/powerloss_benchmark.py` validates every `entry.yaml` and referenced
profile fail-closed:

- Unknown keys at any nesting level raise `BenchmarkError`.
- `id` must match `^[a-z0-9][a-z0-9_-]*$` and equal the parent directory name.
- `commits.broken`, `commits.fixed`, and `commits.environment[*].commit` must be
  40-character lowercase hexadecimal Git object IDs, and `broken != fixed`.
- `build.script`, `build.broken_assets[*]`, `build.fixed_assets[*]`, and all
  profile paths must be repository-relative paths without `..` segments.
- **No per-entry windows or hand-picked subsets**:
  - `profiles.<mode>.fault_start` and `profiles.<mode>.fault_end` are refused.
  - `profiles.<mode>.quick: true` is refused.
  - `profiles.explicit_pairs` (or any profile declaring `phase2_fault.pairs` or
    `phase2_fault.chains`) is refused.
  - Every referenced profile must set `fault_sweep.max_writes: auto` so the
    search covers the entire calibration trace (any fixed integer `max_writes`
    is refused) and must not set `fault_sweep.calibration_stop.address`.
  - Every `default` profile must load cleanly under `load_profile(..., strict=True)`,
    must not enable `phase2_fault.state_search`, and must not override per-entry
    `fault_sweep.heuristic` windows.
  - Every `recovery_state_search`, `coverage_guided`, and `best_first` profile
    must load cleanly under `load_profile(..., strict=True)`, must enable
    `fault_sweep.phase2_fault.state_search.enabled: true`, must set
    `state_search.order` to `breadth_first`, `coverage_guided`, or `best_first`
    respectively, must set `first_cuts.mode: all` with no `first_cuts.ranges`
    and no `address_ranges`, must not set `plan_only: true`, and must use the
    uniform state-search parameters below, including `shard_count: 4` with
    `shard_index` left unset (the runner assigns the indexes).
  - A `best_first` profile must not enable `fault_sweep.recovery_coverage` and
    must not declare `metadata_fault_regions` or
    `fault_sweep.heuristic.critical_regions`.
- **Uniform search limits (`uniform_limits`)** applied identically to all
  entries:
  - `default`:
    - `max_search_boots_per_build: 1000`
    - `max_wall_time_s_per_build: 3600`
  - `recovery_state_search`, `coverage_guided`, and `best_first` (which differ
    only in `order`, and in `coverage_guided` enabling recovery coverage):
    - `first_cut_mode: "all"`
    - `first_fault_types: ["power_loss", "interrupted_erase"]`
    - `fault_types: ["power_loss", "interrupted_erase"]`
    - `max_cuts: 2`
    - `max_new_states_per_shard: 64`
    - `max_new_states_per_build: 256`
    - `max_wall_time_s_per_shard: 1800.0`
    - `max_wall_time_s_per_build: 1800.0`
    - `shard_count: 4`
    - `max_parallel_shards: 4`
    - `address_ranges: []`

### Sharding and the State-Search Budget

Each build's state search uses four concurrent shards. The runner
writes one overlay profile per shard (`base_profile` plus `shard_index`), runs
an ordinary audit for each, and merges the four reports with
`scripts/merge_state_search.py`. The merged report is what gets scored; the
shard reports stay beside it as `<mode>_<role>.shard-<n>.json`.

- The search budget is **1,800 s per shard**. Calibration, control, and
  report work add wall time, and an in-flight operation can finish past the
  search budget. The separate per-profile audit timeout defaults to 3,600 s.
  See [Budgets and checkpoints](writing-profiles.md#budgets-and-checkpoints).
- `max_new_states: 64` applies to each shard and bounds both retained
  recovery snapshots and work. A search stops on `max_new_states`,
  `max_wall_time_s`, or finishes (`complete`). The cap permits up to 256
  recovery boots across a build. Four concurrent MCUboot shards stay within
  the scoring host's memory budget.
- Shard zero writes its clean calibration into a private temporary cache and
  continues directly into its control and recovery search. The other three
  shards start as soon as the atomic cache appears, validate it, and still run
  their own controls and assigned searches. Shard ownership is excluded from
  the cache identity; firmware, images, platform code, runtime configuration,
  and every other calibration input remain part of it.
- If a valid calibration is too large to serialize into the bounded cache, the
  benchmark falls back to independent per-shard calibration and retains the
  complete control and recovery work.
- Disposable shard repositories hard-link the retained files and omit known
  generated caches, audit runs, logs, snapshots, and dependency checkouts.
  Tracked benchmark firmware under `results/oss_validation` remains available.
- Every shard boots the first-cut states itself; shards divide only the
  second-cut candidates (by the state identity hash). In the two orders that
  finish the first-cut pass before taking a second cut (`breadth_first` and
  `coverage_guided`), four shards that run out of wall time during the
  first-cut pass have all booted the same states, and the merged search is no
  larger than one shard's. `best_first` interleaves the generations, so its
  shards boot different second-cut states.
- State-search profiles set `include_erase_fault_points: true` so calibration
  records the erase trace needed for interrupted-erase first cuts. The planner
  suppresses the standalone erase sweep while state search is active, leaving
  only the `rs` batch; otherwise those unbudgeted points would precede the
  search and violate the runner's state-search batch contract. Explicit
  top-level `interrupted_erase` fault types still request standalone erase
  points outside state-search profiles.

- When `build.reproducible` is `false`:
  - `build.unreproducible_reason` is required and must be a non-empty string.

## Scoring Protocol and Metrics

For each reproducible entry and search mode, the runner executes (or loads via
`--score-only`) the broken and fixed profiles and computes:

1. **Campaign health gate**: Both the broken and fixed reports must have a
   non-empty `runtime_sweep_results` list, zero `infrastructure_error` points,
   and zero `timeout` points, and must not have an `INCONCLUSIVE` verdict. The
   one exception is the verdict the shard merge writes when a shard stopped on
   a search limit (`INCONCLUSIVE -- state search stopped on <limit>`) in a
   state-search mode: that stop is scored as `limit_hit` with its reason. Any
   other violation scores the mode as `status: "infrastructure_error"` and
   `found: false`.
2. **Candidate failure detection on the broken build**: Each evaluated point `r`
   in `broken_report["runtime_sweep_results"]` is tested in execution order:
   - `effective_benchmark_boot_outcome(r)` must belong to
     `oracle.expected_boot_outcomes`.
   - `effective_benchmark_failure_class(r)` must equal
     `oracle.expected_failure_class` (`unrecoverable`, `wrong_image`,
     `semantic_assertion`, `invariant_violation`, `silent_corruption`,
     `rollback_accepted`, `toctou_corruption`, or `recovered_after_failure`).
   - `effective_benchmark_issue_reasons(r)` must contain every token in
     `oracle.expected_issue_reasons`.
3. **Differential pairing with the fixed build**: The candidate broken point is
   matched against `fixed_report["runtime_sweep_results"]` using the categories
   listed in `oracle.match_on` in priority order:
   - `cut_chain`: matches single-cut or multi-cut chains by `(operation_kind,
     operation_index, address)`, `(operation_kind, operation_index)`,
     first-cut `(operation_kind, operation_index)` paired with second-cut
     `(operation_kind, address)`, or `(operation_kind, address)` across all
     cuts. All `equivalent_chains` recorded by `RecoveryStateExplorer`'s
     state-identity cache are indexed.
   - `cut_index`: matches single-cut points by `(operation_kind, fault_at)`.
   - `cut_address`: matches single-cut points by `(operation_kind,
     fault_address)`, handling code diffs (such as PR #2206) where the fixed
     build performs extra erases or writes before the final trailer commit at
     the same flash address.
   - `control`: matches the unfaulted control boot (`is_control: true`) when
     the bug manifests on the initial upgrade attempt before any fault cut is
     injected.
   The matched fixed point must pass (`effective_boot_outcome == "success"`,
   zero issue reasons, and no timeout or infrastructure error).
4. **Metrics reported for each mode**:
   - `found` (`bool | None`): `true` if a failing point on the broken build
     matched the oracle and passed on the fixed build; `false` if not found;
     `null` (`not reproducible` in Markdown) when `build.reproducible: false`.
   - `boots_to_first_failure` (`int | None`) and `total_search_boots` (`int`):
     1-based ordinal of the first failing point among searched fault
     states/points on the broken build in execution order, paired with the
     total number of fault states/points searched on the broken build (rendered
     as `<boots_to_first_failure> / <total_search_boots>` when found, or
     `- / <total_search_boots>` when not found). The JSON summary also records
     `campaign_boots_to_first_failure`, `broken_search_boots`, and
     `fixed_search_boots`. In the state-search modes the boots are the states
     in the merged report, in the order the merge replays the search over the
     four shards' evidence, and `standalone_points` counts the standalone
     erase points that ran beside the search.
   - `wall_time_s` (`float | None`): combined wall-clock seconds for the broken
     and fixed runs (`broken_wall_time_s + fixed_wall_time_s`).
   - `limit_hit` (`bool | None`) and `limit_reason` (`str | None`): whether the
     uniform search limit (`max_new_states`, `max_wall_time_s`, or
     `max_search_boots`) stopped the broken or fixed search run. The Markdown
     table shows `broken_stopped_reason / fixed_stopped_reason`
     (`complete`, `max_wall_time_s`, ...). A merged state search is stopped
     if any of its shards was.
   - `first_failing_point` (`str | None`): canonical descriptor of the first
     failing cut or cut chain (e.g., `write[3]@0x000F7FF4`,
     `write[9085]@0x0007A000`, `erase[0]@0x000F7000`,
     `write[16291]@0x0801FFC0`, `write[0]@0x0801FFA0`).

### How External Tools Can Produce Comparable Scores

An external simulator, hardware-in-the-loop harness, or model checker evaluating
the same `benchmark/*/entry.yaml` entries over the full update should report:

- `found`: whether its unwindowed search strategy discovered a cut or sequence
  of cuts on `commits.broken` that produces `oracle.expected_failure_class` /
  `oracle.expected_boot_outcomes` while `commits.fixed` succeeds at the matched
  cut point or address.
- `boots_to_first_failure` / `total_search_boots`: number of target recovery
  boot executions performed up to and including the first failing state, out of
  the total states booted in that search mode.
- `wall_time_s`: total wall-clock time to evaluate the broken and fixed builds
  for that entry and search mode.
- `limit_hit` / `limit_reason`: whether a uniform search budget applied across
  all entries terminated the search before exhausting the state space.

## Commands

Run manifest and profile validation without invoking Renode:

```bash
python3 scripts/run_powerloss_benchmark.py --validate-only
```

Use Renode 1.17.1 for new measurements and pass its runner with
`--renode-test`. Select one entry with `--entry` or all entries with
`--all`. Omit `--modes` to run all four benchmark modes. Set
`--results-dir` to a separate directory for each scoring round.

Add `--output` for the aggregate JSON and `--markdown-output` for the
rendered table. Add `--resume` to reuse completed per-build reports in
that result directory. Use `--score-only` to score existing reports
without Renode, and supply their measured version with `--renode-version`
to label the new summary. State-search modes run four concurrent shards per
build. `--workers` controls the ordinary audit workers.

## Recorded results

The MCUboot scoring round used **Renode 1.17.0**
(`1.17.0+20260907gitf1dd1b4af`). The NuttX default result was rerun under
**Renode 1.17.1** after rebuilding and replacing its four scored assets from
the corrected clean-checkout command. Ten entries validate, of which four have
complete source build instructions. `default` ran on all four reproducible
entries; the three state modes ran on the three MCUboot entries. NuttX state
search was not run because four shards exceed the scoring host's memory limit.
Four other entries were exercised in the original scoring campaign, but the
subsequent clean-checkout audit found that their declared commands did not
build their PR-specific assets. They are now reported as unreproducible rather
than retaining scores whose binaries cannot be regenerated from the entry.

- `default` found **4 / 4** bugs and completed the full calibrated trace for
  every broken and fixed build.
- Breadth-first `recovery_state_search` found **2 / 3** MCUboot bugs.
- `coverage_guided` found the same **2 / 3** MCUboot bugs.
- `best_first` found **3 / 3** MCUboot bugs.

Every state profile has the same unrestricted first-cut configuration and
per-build budget: four concurrent shards, 1,800 seconds and 64 new states per
shard, and at most two cuts. Four shards use four host cores and provide up to
two CPU-hours of search with a 30-minute search budget per build.
The 30-minute value is the low end of the requested range; it leaves enough
host capacity to run two MCUboot builds concurrently without approaching the
100 GiB process-memory ceiling. In this round, every multi-state MCUboot build
reached `max_new_states` before its wall limit. Single-state searches completed
normally, while the fixed `mcuboot-pr2214` searches reached the state cap after
the broken build completed.

The wall column is broken plus fixed wall time. Stop reasons are shown
separately for the two builds.

### Power-Loss Benchmark Results (Renode 1.17.0; NuttX rerun on 1.17.1)

| Entry | Expected failure | Mode | Found | First failing boot | Boots (broken / fixed) | Wall (broken + fixed) | Stopped by (broken / fixed) | First failing point |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `mcuboot-pr2199` | `semantic_assertion` | default | yes | 1 | 1 / 2 | 101.41s | complete / complete | `erase[0]@0x000F7000` |
| `mcuboot-pr2199` | `semantic_assertion` | recovery_state_search (breadth_first) | yes | 1 | 1 / 1 | 105.00s | complete / complete | `erase[0]@0x000F7000` |
| `mcuboot-pr2199` | `semantic_assertion` | coverage_guided | yes | 1 | 1 / 1 | 121.97s | complete / complete | `erase[0]@0x000F7000` |
| `mcuboot-pr2199` | `semantic_assertion` | best_first | yes | 1 | 1 / 1 | 103.50s | complete / complete | `erase[0]@0x000F7000` |
| `mcuboot-pr2206` | `wrong_image` | default | yes | 852 | 854 / 862 | 2427.70s | complete / complete | `write[16291]@0x0801FFC0` |
| `mcuboot-pr2206` | `wrong_image` | recovery_state_search (breadth_first) | no | - | 64 / 64 | 553.42s | max_new_states / max_new_states | - |
| `mcuboot-pr2206` | `wrong_image` | coverage_guided | no | - | 64 / 64 | 1028.33s | max_new_states / max_new_states | - |
| `mcuboot-pr2206` | `wrong_image` | best_first | yes | 4 | 64 / 64 | 462.46s | max_new_states / max_new_states | `write[16291]@0x0801FFC0` |
| `mcuboot-pr2214` | `wrong_image` | default | yes | 1 | 1 / 821 | 1178.03s | complete / complete | `write[0]@0x0801FFA0` |
| `mcuboot-pr2214` | `wrong_image` | recovery_state_search (breadth_first) | yes | 1 | 1 / 64 | 256.37s | complete / max_new_states | `write[0]@0x0801FFA0` |
| `mcuboot-pr2214` | `wrong_image` | coverage_guided | yes | 1 | 1 / 64 | 387.54s | complete / max_new_states | `write[0]@0x0801FFA0` |
| `mcuboot-pr2214` | `wrong_image` | best_first | yes | 1 | 1 / 64 | 244.88s | complete / max_new_states | `write[0]@0x0801FFA0` |
| `nuttx-nxboot` | `unrecoverable` | default | yes | 1 | 7 / 7 | 375.04s | complete / complete | `write[65536]@0x08060000` |
| `nuttx-nxboot` | `unrecoverable` | recovery_state_search (breadth_first) | not run (memory) | - | - | - | not run / not run | - |
| `nuttx-nxboot` | `unrecoverable` | coverage_guided | not run (memory) | - | - | - | not run / not run | - |
| `nuttx-nxboot` | `unrecoverable` | best_first | not run (memory) | - | - | - | not run / not run | - |

The NuttX default score comes from the rebuilt assets: the broken and fixed
runs took 219.405s and 155.633s, respectively. Its attempted four-shard
best-first job was killed by the host memory cgroup and could not be merged: individual
Renode shards were measured at about 35 GiB and 41 GiB, so four shards exceed
the host's 160 GiB limit. Breadth-first and coverage-guided were therefore not
started, and best-first is reported as not run rather than as a benchmark
failure. The final MCUboot round peaked at 78.571 GiB across this task's Renode
processes.

### Differences Between Modes and the Previous Round

1. The upstream STM32F4 controller now applies torn programs to the aligned
   32-bit trace word. Consequently, `mcuboot-pr2206` and `mcuboot-pr2214`
   score normally in `default`: both broken and fixed campaigns complete, and
   the bugs are found at boots 852 and 1. Their previous infrastructure errors
   are gone.
2. Best-first ordering materially changes discovery. It reaches
   `mcuboot-pr2206` at boot 4, while the other two state modes do not.
3. Breadth-first and coverage-guided find the same two bugs. Coverage
   recording and its parity preflight increase wall time, but do not alter
   the failure coordinates or classes in this round.
4. The previous round used a 300-second wall setting and a high state cap.
   This round uses four concurrent 1,800-second shards with 64 retained states
   each. MCUboot searches stop on the deterministic state bound before the
   wall bound, which makes stop causes and memory use predictable. NuttX state
   modes are omitted after the measured memory failure rather than risking the
   host.

### Unreproducible Entries

| Entry | Project & Reference | Commits (broken -> fixed) | Pinned Build Script | Reason Build Cannot Be Reproduced |
| --- | --- | --- | --- | --- |
| `mcuboot-pr1597` | MCUboot (PR #1597, 2acc3b6a) | `bfdf934e` -> `2acc3b6a` | `scripts/bootstrap_mcuboot_matrix_assets.sh` | The one-sector `0x3D4C` test image never enters the broken `g_last_idx > 0` branch. Transplanting the 2023 `swap_move.c` revisions onto the pinned MCUboot/Zephyr tree also passes integer zero as a null `const struct flash_area *` to the current three-argument `boot_read_swap_size` signature, so both revisions fault on recovery. |
| `mcuboot-pr2100` | MCUboot (PR #2100, 4f393563) | `2ac79767` -> `4f393563` | `scripts/bootstrap_mcuboot_matrix_assets.sh` | The shared slot images are buildable, but the PR-specific ELFs were added without a source build command. The bootstrap script has no build for either commit and never writes the two ELF names. |
| `mcuboot-pr2109` | MCUboot (PR #2109, c50b332b) | `172694ea` -> `c50b332b` | `scripts/bootstrap_mcuboot_matrix_assets.sh` | The PR-specific ELFs and `zephyr_slot1_large.bin` were added without a source build command. The large image's original application payload and build configuration are not recorded. |
| `mcuboot-pr2205` | MCUboot (PR #2205, bbd0ee1e) | `c21c3909` -> `bbd0ee1e` | `scripts/bootstrap_mcuboot_matrix_assets.sh` | Upstream reproduced the out-of-bounds read only in the Linux simulator with poisoned memory. On the ARM target, `boot_data` is in `.bss`; unused `sector_buffers` entries are zero-initialized, and the out-of-range read yields a zero sector size rather than a differential firmware failure across the tested layouts. |
| `mcuboot-pr3011-move` | MCUboot (PR #3011, e7114f7b) | `cf36068c` -> `e7114f7b` | `scripts/build_mcuboot_head_matrix.sh` | The script builds only its pinned HEAD and writes `oss_mcuboot_head_*`; it never checks out the PR pair or writes the listed PR-specific ELFs. |
| `mcuboot-pr3011-offset` | MCUboot (PR #3011, e7114f7b) | `725d63c9` -> `e7114f7b` | `scripts/build_mcuboot_head_matrix.sh` | The PR-specific ELFs and hand-constructed 6 KiB image pair were added without a source build command. The script builds a different revision and different image sizes. |
