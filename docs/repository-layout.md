# Repository layout and CI workflows

Where things live in the repository and which workflows run.

## CI workflows

| Workflow                              | Trigger                  | What it does                          |
| ------------------------------------- | ------------------------ | ------------------------------------- |
| `ci.yml`                              | push, PR                 | Robot, pytest, self-test, and demo   |
| `profile-sweep.yml`                   | workflow_dispatch        | On-demand single-profile sweep        |
| `action-validation.yml`               | push, PR                 | Validates the reusable GitHub Action  |
| `oss-validation.yml`                  | path-filtered push to `main`, schedule, dispatch | OSS validation guards |
| `mcuboot-head-exploratory.yml`        | workflow_dispatch        | MCUboot exploratory scenario          |
| `mcuboot-head-zero-day.yml`           | schedule, dispatch       | MCUboot HEAD zero-day fault sweeps    |
| `nuttx-nxboot-real-exploratory.yml`   | workflow_dispatch        | Real NuttX nxboot exploratory sweep   |
| `nuttx-nxboot-revert-canary.yml`      | schedule, dispatch       | NuttX revert property canary          |
| `nuttx-nxboot-multi-fault-canary.yml` | schedule, dispatch       | NuttX nxboot multi-fault sweep canary |
| `renode-latest-canary.yml`            | schedule, dispatch       | Tests against latest Renode build     |
| `tracked-profiles-sweep.yml`          | schedule, dispatch       | Every tracked profile against its recorded outcome |

See [MCUboot canary results](zero-day-results.md) for recorded runs of
`mcuboot-head-zero-day.yml`. The current matrix dispatches eight profiles.

The `renode-tests` job in `ci.yml` discovers `tests/*.robot` on every pull
request and push to `main`. In filename order, ordinary suites alternate
between `peripherals-0` and `peripherals-1`. Each peripheral shard builds the
example firmware, including `examples/reset_cause` for reset and retention
tests. The reproducer-bundle suite has its own `repro-bundle` shard and audit
dependencies. Each job has a 45-minute limit; ordinary Robot runs have a
30-minute limit.

The `nativeaot` shard runs the NVMemory instruction-fetch probe with the
existing upstream-defect check: the built-in mapped-memory control must pass
and the dynamically compiled fetch-path case must fail. Missing reports,
different outcomes and an unexpected success fail the job. Robot records
both cases and retains their logs.

Three parameterized audit entry points are outside standalone discovery:
`ota_fault_point.robot` is the default audit suite, `generic_fault_point.robot`
serves OSS validation, and `audit.robot` is the legacy state-fuzz harness
selected explicitly with `--robot-suite`. They require audit inputs rather
than standalone test setup.

The scheduled and dispatched `renode-latest-canary.yml` uses the same discovery
rule and shards against the latest Renode release. Its reproducer shard also
audits MCUboot. The runtime self-update job in `ci.yml` runs reset-gated
campaigns and live emulator pytest cases; the discovered peripheral shards
cover the STM32H7 platform Robot suite.

OSS validation entries with a managed `source_checkout` can declare
`prepare_commands` for workspace initialization that must happen before the
source repository exists. Preparation runs before the managed detached
worktree is created; any failed command stops validation without accepting an
older worktree. Revision resolution and the ordinary build commands run only
after preparation succeeds. The MCUboot current guard is the sole user of its
full workspace bootstrap, so the workflow does not invoke it a second time.

## Tracked-profile sweep

Defect fixtures must exercise the operation named in their description.
The synthetic copy-in-place firmware overwrites the active payload and
writes a completion marker. It has no slot-selection metadata, version
gate, OTP programming or destination erase, and its source and destination
are adjacent. Profiles claiming metadata-replica failures, premature
metadata switches, overlapping copies, rollback enforcement, OTP fuse
failures or erase-before-copy coverage are excluded when they use this
firmware. Those campaigns require firmware that implements the relevant
operation; ordinary copy-loss findings do not establish that coverage.

`tracked-profiles-sweep.yml` runs `scripts/run_tracked_profiles.py` weekly in
four shards. The script audits every tracked profile under `profiles/` and
`examples/` that is not marked `requires_build`. The current-head SPI NOR
write-site hunt declares that build requirement for its DWARF-bearing ELF.
Its scheduled workflow builds the ELF and runs derived shard profiles directly.
The sweep compares what each run does with what is expected of it:

- A profile without an entry in `scripts/tracked_profile_sweep_manifest.json`
  runs with `--quick` and must exit `0` with a
  [passing verdict](report-formats.md#recognizing-a-passing-verdict).
  A recorded `pass` with invalid verdict text counts as an error.
- A profile with an entry runs in the entry's `mode` (`quick`, or `full` for
  no `--quick`) and must reproduce the entry's `exit_status`, `verdict_status`
  (the report's `summary.verdict_status`) and `verdict_causes`. The causes are
  the identifiers of the report's `summary.verdict_causes`: each cause's `id`,
  followed by its `kind` and `stopped_reason` where it carries them, such as
  `coverage_incomplete:stopped:max_new_states`. `observed` is one line
  stating what the run reports. An entry with `unstable_outcomes` records a
  profile whose runs disagree, and each outcome listed there is accepted too.

The manifest's optional `traces` mapping supplies authorization observations:
each profile path maps to a non-empty list of checkout-relative JSON paths.
Absolute paths, parent-directory traversal, and empty lists are refused.
The sweep passes every listed file with `--trace` in both modes. Trace inputs
are independent of result entries, so a passing profile keeps its observations
when `--write-manifest` removes its result entry. Trace entries for profiles
outside the tracked runnable set are refused before a sweep starts;
`--write-manifest` drops inputs for removed profiles. The audit refuses
missing or malformed traces and traces supplied to a profile without an
`authorization_review` declaration.

A shard fails when any profile differs from its expectation: a profile
without an entry that does not pass, a listed profile that now passes with
`--quick` (remove its entry), a listed profile whose exit status, verdict
status or causes changed, a run that passes the per-profile time limit
(`--time-limit-s`, 60 minutes by default) where the entry does not record
that, or an entry that names no tracked profile. Each shard uploads a
JSON summary as the `tracked-profiles-sweep-summary-<shard>` artifact, whether
it failed or not, with the mode, seconds, exit status, verdict, verdict status
and cause identifiers of each profile and whether and why it differed.

After a change that is meant to alter an outcome, write the manifest from the
summaries of a run instead of editing it:

```bash
gh run download <run-id> --dir sweep-summaries
python3 scripts/run_tracked_profiles.py --write-manifest sweep-summaries/*/summary-*.json
```

Profiles that the summaries do not cover keep their entry. A profile gets
`mode: full` only when the summaries hold a passing run of it without
`--quick`; dispatch the workflow with `mode: full` (and `profiles` naming the
candidates) to measure that. Summaries of several runs can be given together,
and a profile whose runs disagree is written with every outcome seen. The
manifest's `seconds` are the measured runtimes that balance the four shards.
The profile counts in `README.md` come from the manifest and discovery;
`tests/test_tracked_profile_sweep.py` fails when they differ.

## Repository layout

```text
tardigrade/
├── action.yml                        # Reusable GitHub Action
├── scripts/
│   ├── audit_bootloader.py           # Primary CLI entry point
│   ├── run_scenario.py               # Multi-step scenario runner
│   ├── profile_loader.py             # YAML profile parser + validation
│   ├── invariants.py                 # Built-in postcondition invariants
│   ├── self_test.py                  # Self-test across known defect corpus
│   ├── pytest_shards.py              # Duration-balanced pytest CI sharding
│   ├── run_tracked_profiles.py       # Tracked-profile sweep against recorded outcomes
│   ├── run_runtime_fault_sweep.resc  # Renode fault sweep engine
│   ├── write_trace_heuristic.py      # Write-trace classification
│   ├── writeback_reconstruction.py   # Durable snapshot reconstruction
│   ├── authenticated_equivalence.py  # Authenticated-content equivalence campaign
│   ├── preauth_bounds_oracle.py     # Synthetic pre-auth bounds oracle
│   ├── boot_cycle_analysis.py        # Multi-boot convergence analysis
│   ├── fault_inject.py               # Fault injection helpers
│   ├── partial_staging.py            # Partial staging-image simulation
│   ├── render_results_html.py        # HTML report renderer
│   ├── boundary_campaigns.py         # Security-counter boundary expansion
│   ├── security_state_layout.py      # Persistent erase-domain analysis
│   ├── terminal_error_escape.py      # Emitted-ELF terminal-path analysis
│   ├── update_protocol_analyzer.py   # Update gate/content-binding analysis
│   ├── authorization_review_analyzer.py # Reviewed-versus-signed analysis
│   ├── production_assert_analyzer.py # Optimized-build assertion review
│   ├── cbmc_to_profile.py            # CBMC counterexample converter
│   ├── fuzz_crash_to_profile.py      # Fuzzer crash-to-profile converter
│   ├── fuzz_to_profile.py            # Legacy fuzzer bridge
│   └── run_oss_validation.py         # OSS validation runner
├── targets/
│   ├── esp_idf/                      # ESP-IDF model probe + invariants
│   ├── mcuboot/                      # MCUboot probe, invariants, state fuzzer
│   ├── nuttx_nxboot/                 # Real NuttX build + runtime profile gen
│   ├── nxboot/                       # Shared nxboot-style probe + invariants
│   ├── rustboot/                     # rustBoot probe + invariants
│   └── tf_m_bl2/                     # TF-M multi-image probe + evaluator
├── profiles/                         # YAML audit profiles
├── benchmark/                        # Power-loss bug benchmark manifests
├── scenarios/                        # Multi-step scenario definitions
├── examples/                         # Reference firmware, models, and trace fixtures
├── harnesses/                        # Fuzzer harness templates
├── peripherals/                      # Renode C# peripherals with fault hooks
│   ├── NRF52NVMC.cs                  #   NVMC flash with write/erase faults
│   ├── NVMemoryController.cs         #   NVMemory slow-path backend
│   ├── GenericNvmController.cs       #   Command-register NVM controller
│   ├── I2CFaultProxy.cs              #   I2C bus fault injection proxy
│   ├── OTPMemory.cs                  #   OTP fuse-blow fault model
│   ├── STM32F4FlashController.cs     #   STM32F4 flash controller
│   ├── STM32H7FlashController.cs     #   STM32H7 flash controller
│   ├── An521NvmInterceptor.cs        #   AN521 RAM-backed NVM interception
│   ├── CMSDKAPBWatchdog.cs           #   CMSDK watchdog model
│   ├── Sse200MpcStub.cs              #   SSE-200 MPC register model
│   ├── TraceReplayEngine.cs          #   Trace replay for fast Phase 1
│   └── FaultTracker.cs               #   Shared fault-tracking + writeback overlay
├── platforms/                        # Renode platform definitions (.repl)
├── tests/                            # Robot Framework + pytest suites
├── docker/                           # Shared runner (runner.Dockerfile), demo, and OSS build Dockerfiles
├── results/oss_validation/assets/    # Pre-built MCUboot ELFs + slot images
└── docs/
    ├── index.md                      # Documentation index
    ├── writing-profiles.md           # Profile reference + result interpretation
    ├── authenticated-equivalence.md  # Authenticated-content campaign guide
    ├── preauth-bounds-oracle.md      # Synthetic pre-auth bounds guide
    ├── rustboot-target.md            # rustBoot adapter reference
    ├── i2c-fault-model.md            # I2C fault injection model
    └── otp-backend.md                # OTP fuse-blow backend
```
