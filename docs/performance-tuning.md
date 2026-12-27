# Performance and speed tuning

Tardigrade's default settings prioritize soundness and fail-closed evidence over
raw wall-clock speed. Several optimizations run automatically, while opt-in
knobs fall into two categories:

- **Exact or self-verified knobs** — Parallel worker count (`--workers`,
  `fault_sweep.workers`, `state_search.workers`), `state_search.read_set_reuse`
  with cold-boot verification, native trace replay with live cross-checks,
  persistent emulator sessions, cached flash restore,
  `emulation.advance_immediately`, and range-scoped call-context capture.
- **Knobs that trade fidelity or coverage for speed** —
  `fault_sweep.sweep_hash_bypass_symbols` replaces cryptographic validation on
  faulted runs; `fault_sweep.skip_followup_on_terminal_fault` drops follow-up
  cycles after qualifying cycle-0 faults; `fault_sweep.fault_handler_early_stop:
  any` stops fault handlers that might otherwise reset and recover;
  `state_search.snapshot_start` cold-verifies only every `verify_every` boot
  and retains unverified rows in between; and heuristic pruning /
  `state_search` caps intentionally reduce the tested point set. None of these
  trades is exhaustively cross-checked against unaccelerated cold runs.

Use this guide to see what runs automatically, diagnose where your campaign
spends time, and choose the right speedup knobs for your verification goals.

---

## What runs automatically

Every execute-mode audit already enables these optimizations with no profile
changes:

- **Persistent emulator sessions (`PersistentAuditSession`)** — Calibration,
  clean control (with hash bypass disabled), and chunked fault batches share a
  single warm Renode process instead of paying cold startup and C# peripheral
  compilation on every phase or chunk. For multi-worker `state_search`
  campaigns, the warm session becomes Worker 0 alongside `N - 1` peer workers;
  for parallel ordinary sweeps, it reuses one process across calibration and
  clean control and closes before parallel workers spawn. Set
  `TARDIGRADE_DISABLE_SESSION_REUSE=1` to force separate processes when
  troubleshooting. When several `--profile` arguments share one audit, the
  same Renode process and compiled peripherals serve every profile, and the
  machine is recreated from the platform description before each one, so a
  profile starts from the same RAM, NVM, and peripheral state as in a session
  of its own.
- **Native trace replay (`TraceReplayEngine`)** — For supported flash/MRAM
  backends, single-cut sweeps reconstruct pre-cut flash state directly from the
  calibration trace instead of re-emulating Phase 1 up to every write index.
  Pass `--no-trace-replay` to force full live Phase 1 emulation.
- **Cached flash restore** — Baseline flash is snapshotted once and restored
  with a single bulk `WriteBytes` call instead of per-page erases and image
  reloads.
- **Round-robin worker interleaving** — On parallel ordinary sweeps
  (`--workers N`), fault points are interleaved across workers so slow
  high-index points are balanced evenly.
- **Range-scoped stack-context capture** — During `state_search` recovery boots
  with `address_ranges` configured, flash controllers skip 256-byte SRAM stack
  snapshots (`call_context`) for writes and erases outside `address_ranges`
  while preserving `pc`, offset, width, value, and timestamps. In-range
  candidate cuts and faulted operations retain full stack contexts, slashing
  trace capture overhead, checkpoint size, and worker IPC traffic.
- **Lazy, pipelined live cross-checks** — Passing `state_search` live
  cross-checks defer trace serialization and comparison until a mismatch is
  actually detected, keep persistent flash shadows across WEN windows on
  `NRF52NVMC`, and on multi-worker runs (`--workers N`) pipeline live
  cross-checks asynchronously across all `N` workers alongside frontier boots
  (draining and verifying every cross-check before checkpoints or final results
  are emitted, failing closed on any disagreement).
- **Automatic transient artifact cleanup** — Extracted `.dotnet_bundle` and
  `.tmp` directories are removed automatically after each sweep.

---

## Step 1: Measure where time actually goes

Before turning knobs, inspect an existing report with `tardigrade perf analyze`
(see [Performance measurement and budgets](performance-budgets.md)):

```sh
tardigrade perf analyze \
  --audit-report results/my-campaign/report.json \
  --output results/my-campaign/perf.json
```

Look at two blocks in `perf.json`:

1. **`audit.campaign_wall_time_breakdown.phases_s`** — Splits total wall time
   into `calibration_s`, `control_s`, `determinism_preflight_s`,
   `corpus_replay_s`, `exploration_s`, `live_cross_checks_s`,
   `checkpoint_writes_s`, `snapshot_capture_s`, `snapshot_verification_s`, and
   `report_and_other_s`.
2. **`audit.boot_time_breakdown.steady_state.shares`** — Splits steady-state
   per-boot time into seven mutually exclusive components:
   - `emulator_start_and_load_s`
   - `host_clock_wait_s`
   - `pre_first_persistent_read_s`
   - `cut_boot_s`
   - `followup_boots_s`
   - `state_probe_s`
   - `harness_and_stimulus_waits_s`

   Each row's `boot_time_breakdown` also records its emulation throughput and
   wall-vs-emulated ratio (`executed_instructions`, `emulated_s`,
   `emulation_host_s`, `instructions_per_host_s`, and
   `host_to_emulated_ratio`), and `audit.boot_time_breakdown.emulation_rate`
   reports campaign percentiles for `instructions_per_host_s` and
   `host_to_emulated_ratio` across all booted states.

### Bottleneck-to-knob decision table

| Where time is spent | What to enable / tune | Notes & guardrails |
|---|---|---|
| High `host_clock_wait_s` or `host_to_emulated_ratio >= 1.0` with low `instructions_per_host_s` | Keep `emulation.advance_immediately: true` (default) | Immediate advance removes host-clock pacing when boots finish their compute faster than their emulated length. It does not speed up compute-bound boots where host emulation already runs slower than emulated time. |
| High `calibration_s` across repeated runs | `--reuse-calibration <path>` + `fault_sweep.calibration_stop` / `fault_sweep.calibration_time_slice` | Cache key hashes ELF, images, platform, peripherals, and runtime code. Pin `--reuse-calibration-sha256` in shared CI. |
| High `pre_first_persistent_read_s` (>15% of boot time) | `state_search.snapshot_start: true` | Captures a snapshot right before the first persistent read; self-verifies against cold boots every `verify_every` boots. Skip when early boot is only a few milliseconds (verification overhead can exceed savings). |
| High `cut_boot_s` across many `state_search` states | `state_search.workers` / `--workers N` and `state_search.read_set_reuse: true` | Concurrent workers scale linearly on multi-core hosts with byte-identical commit order. `read_set_reuse` skips boots whose read set is unchanged. |
| High `cut_boot_s` spent inside SHA-256 / signature checks | `fault_sweep.sweep_hash_bypass_symbols` | Applies only to faulted runs (never calibration or control). Automatically disabled when `instruction_skip` is active. |
| High `followup_boots_s` (`boot_cycles > 1`) | `fault_sweep.skip_followup_on_terminal_fault: true` and `snapshot_start.followup_cycles: true` | Only enable `skip_followup_on_terminal_fault` when cycle 1 cannot recover from a cycle-0 terminal fault. |
| High `harness_and_stimulus_waits_s` | `fault_sweep.stimulus_early_stop`, `fault_sweep.fault_handler_early_stop: true`, `fault_sweep.setup_once_per_machine: true` | With `stimulus_early_stop: off`, a recovery boot stops at its first success signal even when frames are queued; with `slice` or `immediate`, success stops wait for queued stimulus and stop once exchanges finish. `fault_handler_early_stop` stops at provable self-branching fault handlers (`true`/`self_branch`) or any handler entry (`mode: any`). |
| Slow tail / hung fault points | `--point-budget-s`, `fault_sweep.phase2_wall_timeout_s`, `fault_sweep.progress_stall_timeout_s`, `fault_sweep.max_step_limit` | Bounds worst-case point runtime cleanly without killing the entire batch or losing earlier point results. |
| Large state space exceeding single-runner budget | `state_search.address_ranges`, `state_search.first_cuts`, `state_search.order`, `--shard-count` / `--shard-index`, `state_search.corpus` | Narrow to mutable persistent regions, prioritize high-value cuts, or fan out shards across CI runners and merge with `tardigrade merge-state-search`. |
| Many profiles in a self-test suite | `python3 scripts/self_test.py --jobs N` | Runs independent profiles concurrently while respecting manifest runtime estimates. |

---

## Parallelism (`--workers`, `state_search.workers`, `--jobs`)

### Single-host parallel workers

Both ordinary sweeps and recovery state searches scale across CPU cores via
`--workers N` (1–64) or profile defaults:

```yaml
fault_sweep:
  workers: auto # or an explicit integer 1-64 for ordinary sweeps
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      workers: auto # memory-aware default, or an explicit integer 1-64
```

CLI precedence:

- Omitting `--workers` (or passing `--workers profile`) defers to
  `state_search.workers` (for state searches) or `fault_sweep.workers` (for
  ordinary sweeps), defaulting to `1`.
- Passing `--workers auto` (or configuring `workers: auto` in the profile)
  enables memory-aware worker sizing after calibration (see
  [Memory per worker and `workers: auto`](#memory-per-worker-and-workers-auto)).
- Passing an explicit integer `--workers N` overrides the profile (including
  `--workers 1` to force serial execution). Explicit integers are always kept as
  requested, with a stderr warning if the projected memory exceeds the limit.
- For `state_search`, one authoritative host coordinator dispatches frontier
  states across `N` persistent Renode workers (reusing the calibration/control
  session as Worker 0) and commits outcomes strictly in canonical serial order.
  Report rows, read-set reuse decisions, shard partitions, and corpus deltas
  match `workers: 1` byte-for-byte.
- **Avoid oversubscription on small searches:** Each extra Renode worker pays
  one startup cost (~10–15 s in Docker). For tiny searches that boot fewer than
  ~10 states, `workers: 1` is usually faster than spawning multiple containers;
  for medium and large searches (30+ states), `workers: 2`–`4` delivers large
  wall-clock wins. Keep `workers <= host_cores` to avoid CPU contention.

### Parallel profile execution (`self_test.py --jobs`)

When running multiple profiles through `scripts/self_test.py`, pass `--jobs N`:

```sh
python3 scripts/self_test.py --quick --jobs 2
```

Each profile runs in its own isolated temporary work directory and reports its
results deterministically.

---

## Memory per worker and `workers: auto`

### Per-worker memory cost and multi-boot RSS growth

Each parallel worker runs its own Renode emulator process. During a single-boot
calibration run, one worker's process tree typically peaks around **1.8–2.2 GiB**
of resident memory (`RSS`). During a sustained multi-boot state search, each
persistent worker's resident set commonly grows **45–90% above its single-boot
calibration peak** (roughly **2.6–3.4 GiB** per worker) as translated code
blocks, snapshots, and managed heaps accumulate across dozens or hundreds of
boots. Running `N` simultaneous workers multiplies that sustained footprint by
roughly `N`, so budgeting from single-boot calibration RSS alone without a
ceiling or growth factor can oversubscribe multi-core containers on long
searches.

### Memory-aware `workers: auto` and bounded ceilings

To size concurrency safely on memory-limited containers and CI runners without
hard-coding runner sizes per profile, set `state_search.workers: auto` (or
`fault_sweep.workers: auto`) or pass `--workers auto`, optionally paired with a
profile ceiling (`max_workers`) and sustained-RSS margin
(`worker_memory_growth_factor` / `worker_memory_headroom`):

```yaml
fault_sweep:
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      workers: auto
      max_workers: 2 # ceiling on large runners; still scales down on small containers
      worker_memory_growth_factor: 1.75 # optional multiplier for sustained multi-boot RSS
      worker_memory_headroom: 0.85 # optional usable fraction of memory limit (default 0.85)
```

You can also express the same bounded auto policy inline as a mapping:

<!-- docs-test: context=state_search_nested -->
```yaml
      workers:
        mode: auto
        max: 2
        growth_factor: 1.75
        headroom: 0.85
```

After calibration finishes, Tardigrade sizes workers automatically:

1. **Measures one worker's peak during calibration** — Samples the calibration
   emulator's process-tree peak RSS and stores it in `calibration.peak_rss_bytes`
   (and preserves it across `--reuse-calibration` cache hits).
2. **Applies any configured growth factor** — Multiplies the calibrated peak by
   `worker_memory_growth_factor` (default `1.0`) to produce
   `adjusted_per_worker_peak_bytes`. For sustained multi-boot searches where
   `memory.max_worker_peak_rss_bytes` exceeds `calibration.peak_rss_bytes`,
   setting `worker_memory_growth_factor` (for example `1.5`–`1.9`) or bounding
   `max_workers` prevents oversubscription on high-vCPU containers.
3. **Reads the active memory limit** — Walks cgroup v2 `memory.max` from the
   process's own cgroup up through every visible ancestor cgroup to the cgroup
   root and takes the tightest bounded limit (recording
   `cgroup_memory_max` when the process's own cgroup sets it, or
   `cgroup_memory_max_ancestor:<relpath>` when a tighter ancestor sets it; an
   explicit `TARDIGRADE_CGROUP_DIR` reads only that directory). Note that
   inside a Linux cgroup namespace, limits configured on host ancestors outside
   the namespace are not visible to the process — pass an explicit `--memory`
   limit to the container in that case. When every visible `memory.max` is
   `max` or outside cgroup v2, falls back to currently available host memory.
   When falling back to host available memory while
   an open calibration session will be reused as worker 0 for a recovery state
   search, Tardigrade adds that session's current process-tree resident memory
   (`reused_worker_resident_bytes`) to the available figure so worker 0 is
   budgeted once rather than twice.
4. **Applies the ceiling and headroom cap** — Computes
   `base = min(requested or CPU count, max_workers)` and runs
   `min(base, floor(limit * headroom / adjusted_per_worker_peak))` workers,
   never fewer than `1`.
5. **Logs a warning when capped** — Whenever the memory cap lowers the worker
   count below `base`, Tardigrade logs a warning to stderr naming both worker
   counts, the memory limit, the headroom, and the calibrated (and adjusted,
   when `growth_factor > 1.0`) per-worker peak.
6. **Keeps explicit integer counts** — Setting an explicit integer (`workers: 3`
   or `--workers 3`) always runs that many workers. When
   `N * adjusted_per_worker_peak` is projected to exceed the memory limit (or
   headroom budget), Tardigrade logs a warning with the projection rather than
   silently lowering your count.

### OOM-kill reporting

If a worker exits with `SIGKILL` (`-9` or `137`) while cgroup v2
`memory.events` `oom_kill` increments, Tardigrade classifies the failure as an
infrastructure error (`error_kind: "worker_oom_kill"`, `oom_kill_points` /
`campaign_integrity.oom_kills`, `security_aggregate.status: "INCONCLUSIVE"`)
whose diagnostic and verdict explicitly name the OOM kill and the active worker
count — never as a security finding or an unclassified crash. A `SIGKILL`
without a matching `oom_kill` increment retains the standard `runner_error` /
`worker_crash` classification.

### Reading memory fields in audit reports

On macOS, Tardigrade asks the system for each process's children when
sampling the audit and its workers. This avoids looking up the parent of
every process on a busy host. If child lookup is unavailable, sampling
falls back to the system-wide process list.

Every search and sweep report records sampled peak memory under top-level
`memory`, `summary.runtime_sweep.memory`, and (for state searches)
`summary.runtime_sweep.recovery_state_search.memory`:

| Report field | Meaning |
|---|---|
| `memory.run_peak_rss_bytes` | Peak resident set size (bytes) sampled across the whole run's process tree (host coordinator plus all active workers). |
| `memory.worker_peak_rss_bytes` | Map of worker ID (`"0"`, `"1"`, ...) to each worker process tree's peak RSS in bytes. |
| `memory.max_worker_peak_rss_bytes` | Highest single-worker peak RSS across all workers in the run. |
| `memory.calibration_peak_rss_bytes` / `calibration.peak_rss_bytes` | Peak RSS measured for one worker during calibration (used by `workers: auto`). |
| `memory.cgroup_memory_peak_bytes` | Value read from cgroup v2 `memory.peak` in bytes when readable, otherwise `null`. |
| `memory.memory_limit_bytes` / `memory.memory_limit_source` | Active memory limit (`cgroup_memory_max`, `cgroup_memory_max_ancestor:<path>`, `host_available`, or `unavailable`). |
| `execution.worker_sizing` | Full sizing record: `mode` (`auto` or `explicit`), `base_workers`, `effective_workers`, `headroom` (`0.85`), `memory_cap_workers`, `capped_by_memory`, `projected_peak_bytes`, `projected_overrun`, `reused_worker_resident_bytes` (when the `host_available` fallback includes a reused worker 0 session), and any `warning`. |

Use `memory.max_worker_peak_rss_bytes` and `memory.run_peak_rss_bytes` (or
`memory.cgroup_memory_peak_bytes` inside Linux containers) to pick CI runner
memory limits: budget at least `ceil(N * max_worker_peak_rss_bytes / 0.85)` for
`N` concurrent workers.

---

## Read-set outcome reuse (`state_search.read_set_reuse`)

When a power cut corrupts or alters persistent bytes that the recovery boot
never reads, the recovery outcome and final persistent-state delta are identical
to a previously booted state that agreed on every read byte. Enabling
`read_set_reuse` records each booted state's persistent-memory read set and
reuses outcomes across read-equivalent states:

```yaml
fault_sweep:
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      read_set_reuse:
        enabled: true
        verify_every: 10 # cold-verify 1st hit and every 10th hit thereafter
        max_entries: 4096
```

Shorthand `read_set_reuse: true` uses the defaults (`verify_every: 10`,
`max_entries: 4096`).

Key safety guarantees and prerequisites:

- **Determinism preflight:** Omitting `determinism_preflight` automatically
  runs 1 preflight sample when `read_set_reuse` is enabled. Explicitly setting
  `determinism_preflight: 0` alongside `read_set_reuse: true` is rejected at
  profile load.
- **Complete read observability:** Only activates when every persistent read
  path is observed by the emulator (`NVMemory`, non-XIP `MappedMRAMTracker`,
  standalone `SPINORFlash`, `I2CEEPROM`, `CFIFlash`, or custom
  `extra_peripherals` implementing `PersistentReadSetTracker`). If the platform
  has unobserved mapped flash reads, DMA bus masters, or secondary untracked
  persistent peripherals (such as an unused `I2CEEPROM` or `OTPMemory` on the
  same platform), Tardigrade refuses reuse and records the exact cause under
  `recovery_state_search.read_set_reuse.refused_reason` rather than risking a
  false hit.
- **XIP-from-NVM targets:** Declare mutable regions under
  `memory.persistent_ranges` (disjoint from executable code) so code fetches
  outside persistent data do not trip `mapped_memory_xip_unobserved`; the
  immutable complement is verified by SHA-256 digest per state.
- **Deeper cuts stay exact:** Reused states still expand depth `< max_cuts`
  children from their own actual persistent bytes so unread differences are
  preserved if a deeper cut later reads them.
- **Self-checking:** Every `verify_every` hits (starting with the first) is
  re-booted live and compared across outcome, slot, fault class, follow-up
  cycles, probe output, recovery operations, and exact final persistent state;
  any mismatch fails closed with `recovery_state_read_set_mismatch`.

See [Read-set outcome reuse](writing-profiles.md#read-set-outcome-reuse-read_set_reuse)
for full field details.

---

## Snapshot-before-first-persistent-read starts (`state_search.snapshot_start`)

If `boot_time_breakdown` shows significant `pre_first_persistent_read_s` (for
example, slow ROM boot, clock PLL stabilization, or peripheral initialization
before the first NVM read), enable `snapshot_start`:

```yaml
fault_sweep:
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      snapshot_start:
        enabled: true
        verify_every: 10
        followup_cycles: true # also accelerate warm-reset follow-up boots
        # address: "0x10000308" # optional explicit PC or ELF symbol
```

Shorthand `snapshot_start: true` enables cycle-0 and follow-up snapshot starts
with automatic first-read discovery and `verify_every: 10`.

When to enable vs skip:

- **Enable** when `pre_first_persistent_read_s` is a meaningful fraction of
  boot time and the platform exposes `ReadObserver` with no secondary untracked
  persistent peripherals or DMA bus masters.
- **Skip** when `pre_first_persistent_read_s` is tiny (< ~50 ms per boot): in
  that case, snapshot save/load serialization plus periodic cold verification
  boots (`snapshot_capture_s` + `snapshot_verification_s` in
  `tardigrade perf analyze`) can outweigh the saved ROM prefix.
- **Sampled verification and fail-closed verdict:** Verification is sampled: the
  first snapshot-started boot and every `verify_every` boots thereafter are
  cross-checked against a cold boot. On any disagreement, the harness uses the
  cold result for that boot and switches remaining boots to cold
  (`fallback_to_cold: true`), **and** marks the campaign verdict `INCONCLUSIVE`
  and fails `--require-complete-state-search`
  (`recovery_state_search.snapshot_start.verifications_failed`) because up to `verify_every - 1`
  earlier snapshot-started boots between the last passing check and the
  mismatch were not verified cold.

See [Snapshot-before-first-persistent-read boot starts](writing-profiles.md#snapshot-before-first-persistent-read-boot-starts-snapshot_start)
for safety-gate details.

---

## Hash bypass on faulted runs (`sweep_hash_bypass_symbols`)

Cryptographic hash and signature verification (SHA-256, ECDSA, RSA) often
dominates emulated CPU cycles during recovery boots. When auditing power-loss
durability rather than signature-check integrity, list the validation function
symbols under `fault_sweep.sweep_hash_bypass_symbols`:

```yaml
fault_sweep:
  sweep_hash_bypass_symbols:
    - bootutil_img_validate
```

- Tardigrade patches those symbols (`movs r0, #0; bx lr` on ARM Thumb) **only**
  on faulted sweep runs; calibration and clean control always execute with full
  unmodified cryptographic validation.
- Pass `--no-hash-bypass` to keep full crypto checks on every fault point.
- Automatically disabled when `instruction_skip` is in `fault_types` (since
  instruction-skip campaigns specifically test whether verification can be
  bypassed).

---

## Early-stop hooks and follow-up pruning

When recovery boots sit in an idle loop or fault handler waiting for
`run_duration` to expire, early-stop hooks cut each boot from seconds to
milliseconds:

### `emulation.advance_immediately` and diagnosing host-paced vs compute-bound boots

By default (`emulation.advance_immediately: true`), Tardigrade enables Renode's
`emulation SetGlobalAdvanceImmediately` so idle wait-for-interrupt intervals
advance virtual time without sleeping on the host clock.

**When immediate time advance helps:** Immediate advance saves wall time only
when a boot finishes its CPU compute faster than its emulated length (for
example, idle or wait-for-interrupt boots, or short busy bursts followed by an
idle wait). On a compute-bound boot—or on a slower host where host emulation
already takes longer than the boot's emulated duration—the emulated clock never
runs ahead of the host clock, so immediate advance cannot save time there.

To tell a host-paced boot from a compute-bound boot without attaching a
profiler, inspect the emulation rate fields in each row's `boot_time_breakdown`
and the campaign percentiles under
`summary.runtime_sweep.boot_time_breakdown.emulation_rate` (also surfaced under
`audit.boot_time_breakdown.emulation_rate` by `tardigrade perf analyze`):

```json
{
  "boot_time_breakdown": {
    "executed_instructions": 42000,
    "emulated_s": 5.0,
    "emulation_host_s": 4.98,
    "instructions_per_host_s": 8433.735,
    "host_to_emulated_ratio": 0.996,
    "components": {
      "host_clock_wait_s": 4.91
    }
  },
  "campaign_summary": {
    "boot_time_breakdown": {
      "emulation_rate": {
        "booted_states_with_rate": 24,
        "booted_states_with_ratio": 24,
        "instructions_per_host_s": { "p50": 8500.0, "p95": 12000.0 },
        "host_to_emulated_ratio": { "p50": 0.995, "p95": 1.01 }
      }
    }
  }
}
```

Each follow-up boot records these rates in its own `boot_time_breakdown`
under `boot_cycles`. A numeric instruction count in text form counts as a
number. An invalid count leaves `executed_instructions` and
`instructions_per_host_s` null. A zero host duration leaves throughput null,
and a zero emulated duration leaves `host_to_emulated_ratio` null.

How to read those fields:

- **Host-paced (idle-bound) boot:** `host_to_emulated_ratio` is near or above
  `1.0`, `instructions_per_host_s` is low, and `components.host_clock_wait_s`
  is high. Enabling `emulation.advance_immediately: true` (the default) removes
  that host-clock wait and drops `host_to_emulated_ratio` well below `1.0`.
- **Compute-bound boot:** `host_to_emulated_ratio` is `>= 1.0`,
  `instructions_per_host_s` is high (at the host's CPU emulation ceiling), and
  `components.host_clock_wait_s` is near `0.0`. Immediate advance will not
  speed up this boot; use parallel workers, `state_search.snapshot_start`,
  `state_search.read_set_reuse`, `stimulus_early_stop`, or
  `sweep_hash_bypass_symbols` instead.
- **Fast idle boot (immediate advance working):** `host_to_emulated_ratio` is
  well below `1.0` and `components.host_clock_wait_s` is `0.0`.

### `fault_handler_early_stop`

```yaml
fault_sweep:
  fault_handler_early_stop: true  # parses to mode: self_branch
```

Accepted `mode` values are `off` (default), `self_branch`, and `any`. `true`
parses to `self_branch`, which installs an early-stop hook only when the vector
table's fault handler is a provable branch-to-self (`b .` / `b.w .` or an
unconditional branch loop). Stopping on arbitrary fault-handler entry (without
proving a self-branch) requires `mode: any`, which can terminate handlers that
would otherwise log or trigger a recovery reset. Optional `symbols` and
`addresses` keys (in mapping form `{mode, symbols, addresses}`) add explicit
stop targets; they are mapping keys, not `mode` values.

### `stimulus_early_stop`

`stimulus_early_stop` controls both whether success stops wait for queued
stimulus and when a boot halts once exchanges finish:

- With `off` (the default), a recovery boot stops at its first success signal
  even when stimulus frames are still queued, so queued frames may never be
  delivered.
- With `slice` or `immediate`, success stops wait for queued stimulus frames
  and unmatched `response_predicate` entries before ending the boot, then stop
  as soon as all queued stimulus finishes and configured success checks hold:

```yaml
fault_sweep:
  stimulus_early_stop:
    mode: immediate
    response_timeout_s: 0.5 # optional emulated-time deadline for unanswered replies
```

- When `response_timeout_s` is omitted, the default response deadline is half
  the boot's slice budget (or the full slice on a single-slice boot), measured
  from each frame's own delivery. When a frame stalls past its deadline—or is
  still pending on the final slice—Tardigrade expires every remaining pending
  item (`status: "response_timeout"`), cancels dependent `handoff: "response"`
  frames, and releases a boot whose success checks already held for normal
  classification (reporting `stimulus_incomplete` when `stimulus_completion`
  is enabled rather than turning the boot into `timeout`).
- Dynamic callable frames that return `None` (or empty bytes with
  `skip_empty=True`) skip delivery cleanly without leaving a dangling response
  wait.
- Standalone reproducer bundles exported via `tardigrade export-repro` mirror
  the exact same `stimulus_early_stop` and `response_timeout_s` semantics.

### `skip_followup_on_terminal_fault`

For multi-cycle campaigns (`boot_cycles > 1`), checked once after cycle 0: skips
remaining follow-up cycles only when cycle 0 wrote and erased nothing (0 writes
and 0 erases), any configured `boot_cycle_hook` has
`boot_cycle_hook_skip_on_terminal_fault: true`, and cycle 0 ended by CPU lockup,
erased-vector lockup, unmapped fetch, `fault_handler_early_stop`, or a provable
terminal self-branch. Plain `hard_fault`, `bus_fault`, `timeout`, and `no_boot`
outcomes — and any cycle 0 that modified NVM — always run every follow-up cycle:

```yaml
fault_sweep:
  boot_cycles: 3
  skip_followup_on_terminal_fault: true
```

**Important:** Only enable this when a subsequent power cycle cannot recover
from a cycle-0 terminal fault. Do **not** enable it on campaigns that
intentionally inject a cycle-0 error (such as `rc_injection`) to verify that
cycle 1 recovers cleanly.

Note also that unresolved follow-up cycle timeouts fail closed by default
(`error_kind: "followup_timeout"`), unless explicitly opted in via
`expect.allow_followup_timeout: true` or `fault_sweep.allow_followup_timeout: true`.

---

## Calibration caching and bounded calibration

### Reuse calibration across runs (`--reuse-calibration`)

Runs with the same calibration inputs and trace requirements can share
calibration across fault subsets, corpus updates and resume checkpoints.
Fault-only settings, hooks and probes do not affect reuse, whether the
settings travel inline or in files.

The key hashes the platform's full `using` chain, the selected reset overlay,
peripheral sources, setup scripts and their statically resolved dependencies.
It includes the hooks and probes that run during clean update phases before
fault injection. Editing an unrelated `.repl` or `.resc` file does not
invalidate the cache.

The runner identity covers files supplied by the Renode installation.
If the audit detects an unknown monitor variable, a computed path, a
remote URL or an unreadable Python script, it identifies the dependency
and skips cache reads and writes. A pinned cache requires a complete key.
Omit `--reuse-calibration` for inputs hidden by user code that may vary.

```sh
# First run creates the cache
tardigrade audit --profile profiles/my_target.yaml \
  --reuse-calibration /tmp/my_target.cal.json \
  --output results/run1.json

# Subsequent local runs under the same user/state key reuse the cached
# write/erase traces automatically via the local HMAC companion
tardigrade audit --profile profiles/my_target.yaml \
  --reuse-calibration /tmp/my_target.cal.json \
  --output results/run2.json
```

For consecutive disposable container runs (`docker run --rm -e HOME=/tmp -v <out>:/out ...`)
sharing an output directory, persist the HMAC signing key in a private host
state mount outside `<out>` via `TARDIGRADE_CALIBRATION_HMAC_KEY_FILE`:

```sh
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -e TARDIGRADE_CALIBRATION_HMAC_KEY_FILE=/state/calibration_hmac.key \
  -v "$PWD":/workspace -w /workspace \
  -v /private/tardigrade-state:/state \
  -v /path/to/out:/out \
  tardigrade-runner:1.17.1 \
  python3 scripts/audit_bootloader.py \
  --profile profiles/my_target.yaml \
  --reuse-calibration /out/my_target.cal.json \
  --output /out/run.json
```

If an external key mount is unavailable in disposable containers, pass
`--recalibrate-on-unauthenticated-cache` so an unauthenticated automatic cache
warns, discards the unverified file, and recalibrates cleanly instead of
aborting (without overriding `--reuse-calibration-sha256`).

In shared CI, pin `--reuse-calibration-sha256 "$TRUSTED_CACHE_SHA256"` (never
`--trust-unsigned-calibration-cache` on untrusted shared paths). See
[Calibration caching](writing-profiles.md#calibration-caching) for cache key
coverage and trust rules.

### Bound calibration (`calibration_stop` and `calibration_time_slice`)

If firmware runs forever in an idle loop after completing an update, declare
`fault_sweep.calibration_stop` (`symbol`, `address`, and/or
`success_criteria: true`) so calibration ends immediately once the persistence
operation finishes instead of running the full `run_duration`. Set
`fault_sweep.calibration_time_slice` explicitly when you need finer or coarser
phase-1 polling than the 1.0 s default.

---

## Per-point budgets, setup reuse, and search scoping

- **Per-point wall budget (`--point-budget-s` / `OTA_RENODE_POINT_TIMEOUT_S`)**:
  `OTA_RENODE_POINT_TIMEOUT_S` defaults to `300` seconds per `renode-test`
  invocation (`<= 0` disables the timeout). When explicitly set (or via
  `--point-budget-s`), it also caps wall-clock time per fault point inside
  batch runners so one pathologically slow or hung point records `wall_timeout`
  cleanly without blowing the entire batch budget or forcing recursive
  bisection across healthy neighbors.
- **Peripheral compilation controls**: by default Tardigrade compiles only the
  needed C# peripheral sources into one cached assembly per work directory. Set
  `TARDIGRADE_DISABLE_PERIPHERAL_CACHE=1` to disable on-disk assembly caching,
  or `TARDIGRADE_DISABLE_PERIPHERAL_BATCH_COMPILE=1` to fall back to per-file
  `include` for bundled and extra peripherals (useful when A/B benchmarking
  per-boot JIT behavior).
- **Once-per-boot-tree setup (`fault_sweep.setup_once_per_machine: true`)**:
  Runs expensive `setup_script` initialization once per emulated machine boot
  tree instead of repeating on every warm reset.
- **Scoped state search (`state_search.address_ranges`, `first_cuts`, `order`)**:
  - When `state_search.address_ranges` is omitted and `memory.persistent_ranges`
    is set, Tardigrade automatically derives `address_ranges` from
    `memory.persistent_ranges`.
  - Use `first_cuts.mode: quick` (or `distinct_states` / `keys`) and
    `order: best_first`, `write_site`, or `coverage_guided` (with
    `max_boots_without_new_coverage`) to focus exploration budgets on unique
    recovery paths.
  - Use `state_search.corpus` with `--replay-only` (and `--corpus-output` to
    keep committed corpora read-only) for fast PR regression gates, reserving
    full exploration and sharding (`--shard-count N --shard-index K`) for
    nightly runs.
- **Quick smoke sweeps (`--quick`, `quick_use_heuristic`, `max_heuristic_points`)**:
  `--quick` tests first/middle/last points per fault family; set
  `fault_sweep.quick_use_heuristic: true` with `max_heuristic_points` to test a
  bounded heuristic sample instead.

---

## Guarding against accidental coverage regressions

Never accept a speedup without confirming the same logical work ran. Pair your
tuned profile with a JSON performance budget checked by `tardigrade perf check`
that locks exact point counts, boot counts, `state_search.complete`, and
`boot_time_breakdown.accounting.all_states_within_tolerance: true` alongside
your wall-time and steady-state latency limits. See
[Performance measurement and budgets](performance-budgets.md) for the complete
budget schema and CI examples.
