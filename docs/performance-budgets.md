# Performance measurement and budgets

`scripts/performance_budget.py` records host resources without changing an
audit's profile, arguments, or point plan. Its sampling adds a small amount of
host work, so a campaign stopped by a wall-clock limit can be observer-
perturbed. The script can also summarize an existing audit report and enforce
an explicit JSON budget.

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
- reported recovery-state and outcome boot counts; and
- the sum of Renode `RunFor` time and time spent outside `RunFor` from every
  available phase breakdown.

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

Use `analyze` when a report already exists:

```sh
python3 scripts/performance_budget.py analyze \
  --audit-report results/nxboot/report.json \
  --output results/performance/nxboot-report.json
```

## Protect coverage while checking resources

Budgets have no defaults. A checked metric must be named explicitly under
`equals`, `min`, or `max`:

```json
{
  "schema_version": 1,
  "equals": {
    "audit.points.fault": 64,
    "audit.point_counts.requested": 65,
    "audit.point_counts.run": 65,
    "audit.point_counts.evaluated": 65,
    "audit.point_counts.reused": 0,
    "audit.point_counts.missing": 0,
    "audit.state_search.complete": true,
    "audit.state_search.stopped_reason": "complete",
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
    "process.wall_time_s": 900,
    "process.cpu_time_s": 3200,
    "process.peak_tree_rss_bytes": 4294967296
  }
}
```

Exact point counts and minimum boot counts should be checked alongside resource
limits. That prevents a faster run caused by accidentally dropping campaign
work from passing the performance gate. A missing named metric fails closed.

```sh
python3 scripts/performance_budget.py check \
  --measurement results/performance/nxboot.json \
  --budget benchmark/nuttx-nxboot/performance-budget.json
```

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
