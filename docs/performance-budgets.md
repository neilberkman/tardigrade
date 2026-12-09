# Performance measurement and budgets

`scripts/performance_budget.py` records host resources without changing an
audit's profile, arguments, or point plan. Its sampling adds a small amount of
host work, so a campaign stopped by a wall-clock limit can be observer-
perturbed. The script can also summarize an existing audit report and enforce
an explicit JSON budget. For guidance on acting on these breakdowns to speed up
audits without weakening coverage, see
[Performance and speed tuning](performance-tuning.md).

## Record a campaign

```sh
python3 scripts/performance_budget.py record \
  --output results/performance/nxboot.json \
  --audit-report results/nxboot/report.json \
  -- \
  tardigrade audit \
    --profile benchmark/nuttx-nxboot/state_search_broken.yaml \
    --output results/nxboot/report.json
```

The measurement records:

- elapsed wall time;
- child user and system CPU time where the host exposes `getrusage`;
- peak aggregate RSS sampled across the live process tree;
- total, fault, control, failed-infrastructure, timed-out, and skipped points;
- unit-consistent outcome and calibration boot counts under `audit.boots`:
  `outcome` and `total_observed` (`boot_cycles` / `total_boot_cycles`) count
  physical boot cycles consistently across control, fault, state-search
  exploration, and corpus-replay rows, while `booted_states`,
  `total_booted_states`, `state_search`, `state_search_cycles`, and
  `corpus_replay` report state- and cycle-level coverage separately (including
  sharded `corpus.replay_boots` when `replay_boots_counted_in_states_booted` is
  `false` and excluding reused states);
- the sum of Renode `RunFor` time and time spent outside `RunFor` from every
  available phase breakdown; and
- per-boot wall-time breakdowns summarized across the campaign under
  `audit.boot_time_breakdown` (totals, shares, percentiles, follow-up cycle
  percentiles, first-persistent-read observability counts, and wall-time
  reconciliation against a stated tolerance of `max(50 ms, 2% of measured boot
  wall time)`).

Each booted state records seven mutually exclusive wall-time components under
`boot_time_breakdown.components`:

- `emulator_start_and_load_s`: Renode startup (attributed once per emulator
  session) plus per-boot machine reset and persistent-image load;
- `host_clock_wait_s`: host wall time spent inside `emulation RunFor` while no
  CPU instruction retires (for example host-clock pacing waits when
  `emulation.advance_immediately: false` or idle wait-for-interrupt pacing),
  reported separately so host-clock waits never inflate
  `pre_first_persistent_read_s` or `cut_boot_s`;
- `pre_first_persistent_read_s`: ROM and early initialization emulation up to
  the firmware's first read of persistent memory, excluding `host_clock_wait_s`
  (requires the active NVM backend
  to expose `ReadObserver` / `BeginFirstReadObservation` /
  `StopFirstReadObservation`; see *Extra peripherals* in
  [`docs/writing-profiles.md`](writing-profiles.md) to opt custom C# NVM models
  in, and `memory.persistent_ranges` to scope first-read observation on
  XIP-from-NVM chips);
- `cut_boot_s`: the cut boot from the first persistent read until completion
  or fault;
- `followup_boots_s`: follow-up or repeat boots (with each cycle detailed under
  `boot_time_breakdown.followup_boots`);
- `state_probe_s`: semantic state probe execution across all stages;
- `harness_and_stimulus_waits_s`: setup scripts, boot-cycle hooks, host
  stimulus callbacks, settle slices, slice-polling overhead, and post-boot
  harness work.

Because one-time Renode process startup (`details.emulator_start_s`) is
attributed to the first booted row of each session so campaign totals capture
every second, `audit.boot_time_breakdown` also reports:

- `session_startup`: count of sessions (`sessions`) and combined startup wall
  time (`total_s`);
- `steady_state`: `totals_s`, `shares`, and `percentiles_s` computed after
  subtracting `details.emulator_start_s` from each row's `measured_boot_wall_s`
  and `emulator_start_and_load_s`, so per-boot `p95`/`max` budgets stay
  independent of campaign size and cold-start overhead;
- `emulation_rate`: campaign percentiles for per-boot `instructions_per_host_s`
  and `host_to_emulated_ratio` (alongside `booted_states_with_rate`,
  `booted_states_with_ratio`, `total_executed_instructions`,
  `total_emulated_s`, and `total_emulation_host_s`), letting you distinguish
  host-paced idle boots from compute-bound boots directly from reports.

`tardigrade perf analyze` also emits `audit.campaign_wall_time_breakdown`,
which reconciles campaign-level wall time across non-row and row phases:
`calibration_s`, `control_s`, `determinism_preflight_s`, `corpus_replay_s`,
`exploration_s`, `live_cross_checks_s`, `checkpoint_writes_s`,
`snapshot_capture_s`, `snapshot_verification_s`, and `report_and_other_s`
against `observed_wall_s`
(reporting `session_startup_s` separately as an informational subtotal without
double-counting it). When `parallel_workers > 1`, row boot totals sum across
workers while `observed_wall_s` reflects wall clock, so `report_and_other_s` is
omitted (`null`).

Logical-coverage metrics include the point ledger's requested, run, evaluated,
reused, and missing totals; candidate, distinct, planned, tested, duplicate,
and capped first-cut states; state-search completion and stop reason; computed
and reused states; selected first cuts; considered recovery operations; and
calibrated write and erase counts.

CPU time can exceed wall time when workers run concurrently. Likewise, summed
phase time can exceed command wall time. These are workload totals, not an
attempt to serialize parallel execution.

CPU and RSS cover only the host-visible wrapped process tree. If the audit uses
`docker://`, work performed by Renode inside the Docker daemon or Docker
Desktop VM is outside that tree and is **not** included in these CPU/RSS
numbers. The measurement records this limitation under `process.resource_scope`.
Container or VM telemetry is required for full Docker campaign CPU and memory
accounting.

Use `tardigrade perf` (or `python3 scripts/performance_budget.py`) to record,
analyze, and budget a campaign. Use `analyze` when a report already exists:

```sh
tardigrade perf analyze \
  --audit-report results/nxboot/report.json \
  --output results/performance/nxboot-report.json
```

## Protect coverage while checking resources

Budgets have no defaults. A checked metric must be named explicitly under
`equals`, `min`, or `max`. Numeric `min`/`max` entries also accept an optional
top-level `tolerance_pct` (or a per-metric `{"value": <number>,
"tolerance_pct": <pct>}` object) to allow a bounded percentage margin around a
recorded baseline (for example, gating
`audit.boot_time_breakdown.totals_s.pre_first_persistent_read_s` or
`audit.boot_time_breakdown.percentiles_s.pre_first_persistent_read_s.p95`
within 5% of a recorded baseline):

```json
{
  "schema_version": 1,
  "equals": {
    "audit.points.fault": 64,
    "audit.points.timeout": 0,
    "audit.points.infrastructure_error": 0,
    "audit.point_counts.requested": 65,
    "audit.point_counts.run": 65,
    "audit.point_counts.evaluated": 65,
    "audit.point_counts.reused": 0,
    "audit.point_counts.missing": 0,
    "audit.state_search.complete": true,
    "audit.state_search.stopped_reason": "complete",
    "audit.boot_time_breakdown.accounting.all_states_within_tolerance": true,
    "audit.boot_time_breakdown.first_persistent_read.unobservable_states": 0,
    "audit.calibration.writes": 591898,
    "audit.calibration.erases": 0
  },
  "min": {
    "audit.boots.total_observed": 65,
    "audit.run_for.records": 1,
    "audit.first_cut_states.tested_states": 64,
    "audit.state_search.states_computed": 64,
    "audit.state_search.first_cuts_selected": 64,
    "audit.state_search.recovery_operations_considered": 1
  },
  "max": {
    "audit.boot_time_breakdown.shares.pre_first_persistent_read": 0.35,
    "audit.boot_time_breakdown.percentiles_s.measured_boot_wall_s.p95": 16.0,
    "process.wall_time_s": 900,
    "process.cpu_time_s": 3200,
    "process.peak_tree_rss_bytes": 4294967296
  }
}
```

Exact point counts and minimum boot counts should be checked alongside resource
limits. That prevents a faster run caused by accidentally dropping campaign
work from passing the performance gate. Note that `audit.points.fault` and
`audit.boots.total_observed` include points stopped by `--point-budget-s` (or
other timeouts), so always assert `"audit.points.timeout": 0` and
`"audit.points.infrastructure_error": 0` alongside point and boot counts. A
budget with zero checks is refused (exit 2), and any missing named metric fails
closed.

When `audit.boot_time_breakdown.first_persistent_read.unobservable_states > 0`
(for example, when the active NVM backend does not implement first-read
observation), `pre_first_persistent_read_s`, `shares.pre_first_persistent_read`,
and `percentiles_s.pre_first_persistent_read_s` are emitted as `null` rather
than `0.0`, and `tardigrade perf check` fails closed on any budget targeting
`pre_first_persistent_read` metrics. Budgets that gate `pre_first_persistent_read`
should also pair it with
`"audit.boot_time_breakdown.first_persistent_read.unobservable_states": 0` under
`equals`.

```sh
tardigrade perf check \
  --measurement results/performance/nxboot.json \
  --budget benchmark/nuttx-nxboot/performance-budget.json
```

`tardigrade perf check` also accepts `--audit-report <report.json>` directly in
place of `--measurement` when checking audit-only metrics such as boot-time
component shares and percentiles.

`check` exits `0` when every condition holds, `1` for a budget violation, and
`2` for malformed input.

When `record` receives `--audit-report`, that file must be created or refreshed
by the wrapped command. A missing or unchanged pre-existing report is refused,
so stale coverage cannot satisfy a new measurement's budget.

Wall time and peak RSS depend on the runner. Establish them on one documented
runner class and leave deliberate headroom; do not copy a tight threshold from
a developer laptop into CI. Logical requested and planned counts can remain
exact. Executed point and boot counts are exact only when a campaign has no
wall-clock stop condition; otherwise give them an explicit lower bound. Record
CPU and RSS trends even when they are initially advisory.
