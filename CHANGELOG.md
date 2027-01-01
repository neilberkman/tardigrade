# Changelog

All notable changes to this project will be documented in this file.

The format follows [common-changelog](https://common-changelog.org/).
Pull requests that add or change a command, option, default, refusal, report
field, or setup/hook interface add their entry under `## [Unreleased]` in the
same PR (CI checks CLI option-set changes via `scripts/check_changelog_cli.py`;
PRs with no user-visible change can opt out with the `no-changelog` PR label
or a `Changelog: none` line in the PR description or commit message).

## [Unreleased]

### Added

- `input_sha256` accepts `image_symbols_elf.<slot>` for the sibling ELF used
  by an image's symbol checks, including phase and component images.
  `offset_image.<slot>` pins the base image used by MCUboot offset discovery.
  See [Pinning image and ELF contents](docs/writing-profiles.md#pinning-image-and-elf-contents).

- Setup scripts can call `record_notice(text)` to carry informational text to
  audit stderr and the bounded top-level `notices` report field. Notices are
  deduplicated and ordered across boots, workers, shard merges and resumed state
  searches, preserved by rejudging, and do not change verdicts or warnings.
  Reports retain up to 64 texts of at most 512 characters and count omitted
  recording calls. The internal notice directory is reserved from boundary
  campaign inputs (`docs/writing-profiles.md`, `docs/report-formats.md`).
  Calibration cache entries preserve those notices. Exported reproducers provide
  the same notice call and validation, and print distinct notices in their own
  output.

- `input_sha256` pins declared image and ELF files by full profile key, including
  inherited, phase and component entries. Audit and both check commands refuse
  mismatches before calibration and refuse Robot overrides of pinned entries.
  Audits compare pins with existing firmware load records and retain rows in an
  ERROR report on a differing loaded digest. Rejudge checks saved load records
  and warns about pins with no record. The report reference describes the
  existing `image_loads` and `image_loads_by_component` digest fields.

- `tardigrade audit --check-only` validates effective audit arguments and all
  host inputs before runner discovery, without writing files. `tardigrade check`
  uses the same preparation, including variable rendering and corpus checks.
  Multi-profile and initial-state audits validate all members before the first
  run, so a refusal in a later member stops the campaign before it starts.

- `memory.word_wear: {correctable_after, uncorrectable_after}`
  (`peripherals/ITardigradeFaultInjectable.cs`,
  `peripherals/NVMemoryController.cs`, `peripherals/MappedMRAMTracker.cs`,
  `peripherals/CustomMemoryFaultTracker.cs`,
  `scripts/run_runtime_fault_sweep.py`, `scripts/profile_loader.py`). The
  word-granular memory models count the completed programs of every program
  unit. Past `correctable_after` programs a CPU read of the unit is counted as
  ECC-corrected; past `uncorrectable_after` the unit is marked uncorrectable
  after every program, and a CPU read of it raises a bus error. Counts start
  at zero at each fault point's baseline and carry across the cut, recovery
  and follow-up boots. Rows record `word_wear` (`corrected_reads`,
  `worn_units`). A profile with the option runs cut prefixes live instead of
  by trace replay and without the cached machine shell. A read that faults
  on a marked unit is not counted as corrected. Off by default; refused with
  state evaluation (in the profile or on the command line),
  `durability_model: writeback`, recovery-state search,
  `sweep_strategy: distinct_states`, `memory.flash_wear`,
  `memory.flash_timing`, operation timing set on the memory model itself
  (`machine_properties` at load; the device, its controller, a separate
  `nvm_controller`, a program clock set on the model and the platform's own
  values at runtime, read again after every setup script and boot-cycle hook
  and before a cold restore), multi-component profiles,
  `fault_sweep.cut_rotation`, `--robot-var`, and anything other than a single
  `power_loss` or `interrupted_erase` cut per point: other fault types (also
  when a faulted `update_sequence` phase sets them), `phase2_fault`,
  `metadata_fault`, `marginal_operations`, `multi_fault`, `hook_fault`,
  `confirm_cycle`, `partial_staging` and `state_fuzzer`, checked at load,
  before calibration, when the plan is built and when a fault list reaches
  the runtime, at startup and on every batch of a persistent worker. A bulk
  image copy by tooling does not count, also when a delay on the model or
  the clock of a separate controller completes its programs after the copy
  has returned, and
  counting stops at a cut until the recovery boot. `export-repro` refuses
  every point of a profile with the option. The counts are a campaign
  control for a plausible failure mode, not a datasheet behaviour.
- `fault_sweep.mram_torn_word_adjacent` (`scripts/recovery_state.py`,
  `scripts/run_runtime_fault_sweep.py`, `scripts/profile_loader.py`). With
  it, an MRAM `power_loss` program cut whose interrupted program directly
  follows a program of the adjoining unit (same width, no erase between them)
  also leaves that earlier unit torn, in a listed `mram_torn_word` mode
  different from the cut's own, picked from the seed and that program's index.
  The earlier unit holds what a cut of its program in that mode leaves. Trace
  replay and live cuts apply the same outcome to the state the recovery boot
  starts from, and the fault point records `mram_torn_word_adjacent`
  (`mode`, `write_index`, `address`, `width`). A live cut derives the pair,
  the erase order and the previous bytes from the programs and erases its own
  run recorded; `debug` applies the neighbour the row records,
  `export-repro` refuses such a row when it has no emulator to replay the
  cut, and both refuse a program cut of such a campaign that has no report
  row behind it.
  Off by default; requires the list form with at least two modes and is
  refused with `durability_model: writeback`, `phase2_fault`, `multi_fault`,
  `marginal_operations`, `sweep_strategy: distinct_states` and, on the
  effective settings, state evaluation.
- `fault_sweep.cut_rotation: {count, index}` with the `tardigrade audit`
  overrides `--rotation-count` and `--rotation-index`, and the
  `tardigrade merge-cut-coverage` command (`scripts/fault_plan.py`,
  `scripts/merge_cut_coverage.py`, `scripts/audit_bootloader.py`,
  `scripts/debug_point.py`, `tardigrade/cli.py`). Run `index` of a
  `count`-run rotation takes the cells (`power_loss` program cut or
  `interrupted_erase` cut, torn-word mode) for which
  `(cut position + mode position) % count == index`: each run takes a cut
  under at most one mode, the runs share no cell, and together they take every
  planned cut under every listed mode. The report records the slice under
  `summary.cut_rotation` with a `plan_sha256` that covers the whole effective
  profile and the contents of the files it names, the modes or the single
  mode in force, every cut and every traced field of the calibrated
  operations, but not the index. `merge-cut-coverage --output FILE
  INPUT...` merges rotation reports and its own earlier summaries into
  per-rotation sets of judged, missing and finding cells, and
  `--require-complete` exits `1` while a cell is missing. Only a row of the
  kind's own fault type at an assigned cut and mode, whose cut state was
  rebuilt from the calibration trace, credits a cell; rows cut live are
  counted in the run's `rows_cut_live`, and a summary whose `version` is not
  `3` is refused and has to be merged again from its audit reports. The
  rotation is refused for a plan holding any other fault mechanism, with
  `--quick`, torn-word overrides, `sweep_strategy: distinct_states`,
  recovery-state search, `marginal_operations`, state evaluation,
  `--robot-var`, `--no-trace-replay`, `memory.retained_regions`,
  `memory.vbat_present`, a memory backend whose cuts run live (refused by
  the runtime before the first fault point), a kind of operation
  calibration did not trace, an
  erase trace that is incomplete or does not place its erases among the
  writes, and multi-component profiles. `debug` and
  `export-repro` replay a cut under the mode its report row records and
  refuse a cut of a rotated run that has no row behind it, and a per-cut
  mode map past 64 KiB reaches the emulator in a file.
- `delivery` on `stimulus.queue_frame()`, `stimulus.queue_exchange()` and
  `stimulus_frames[]` entries, with `operation_symbol` and `after_operations`
  (`scripts/stimulus.py`, `scripts/profile_loader.py`,
  `scripts/run_runtime_fault_sweep.py`, reproducer bundles). `idle`, the
  default, is the existing pacing. `back_to_back` sends a frame as soon as the
  frame before it in its FIFO has been sent, without waiting for a response,
  the idle hook, an idle line or `quiet_gap`. `during_operation` sends it when
  a memory operation is observed after that: the CPU reaches
  `operation_symbol` (after `after_operations` earlier hits), or, without a
  symbol, an idle-hook hit finds the memory backend busy.
  `stimulus.observe_memory_operation()` reports an operation from a script.
  Delivery events record `delivery` and `operation`, and `stimulus_status`
  gains `delivery_modes` (frames sent per release path) on a boot that queued
  a non-default mode. A `during_operation` frame is released only by its
  operation, not by a response handoff, and `require_previous_reset_kind`
  applies on every release path, checked when the frame is released, so a
  frame queued behind one already sent or by a running producer is cancelled
  like any other. A producer that queues frames runs once and its own frame
  is sent once, also when the queued frame has no idle symbol (a plain frame
  queued that way used to run the producer again), and a `during_operation`
  frame that is skipped or cancelled hands the operation hook on to the next
  frame. When several frames of one FIFO await
  responses together, one response completes at most one of them, and an echo
  is dropped once, for the frame it repeats. A bundle reads the busy state of
  the profile's separate controller as the runtime does; `export-repro`
  refuses a row whose frame was released by the busy state under
  `memory.flash_timing`, which `stimulus_status.operation_sources` records
  also on a row without boot-cycle records. A `--reproduction` block passed
  to `debug` or `export-repro` with its audit report resolves to the report's
  row when exactly one row carries the block, so both read the row's
  evidence as with `--point`; without such a row `export-repro` refuses a
  profile that sets `memory.flash_timing` and declares a `during_operation`
  frame or runs a setup script or a boot-cycle hook. A bundle's first boot
  uses the reset kind its report row recorded for RAM, boot role and
  stimulus.
- `fault_sweep.report_uncorrectable_marks`
  (`scripts/result_checks.py`, `scripts/run_runtime_fault_sweep.py`,
  `scripts/success_checks.py`, `scripts/export_repro.py`,
  `scripts/profile_loader.py`). With it, `uncorrectable_marks` is written
  beside every `uncorrectable_words_remaining` list: in a row's `signals`, in
  each boot-cycle record, in `phase2_fault.recovery_boot_signals`, in each
  chain cut's `recovery_boot_signals`, and in reproducer bundle output. Each
  entry gives the address of an uncorrectable-word mark that survived the
  boot, `regions` (every named persistent region containing it, smallest
  first: `slot:`, `range:`, `partition:`, `metadata:`, `persistent:`, `nvs`,
  `bootloader`) and `region` (the first of them, or `null` for a mark outside
  all named regions). The remaining-marks list is then also recorded when
  marks survive a boot whose own cut marked no word. Off by default: without
  the option reports are unchanged.
- `failed_boots` on `invariant_config.reference_state_atomicity`
  (`scripts/invariants.py`, `scripts/profile_loader.py`). A faulted row whose
  final boot is not `success` was not judged at all. With
  `failed_boots: {check_untouched: true}` the invariant judges the untouched
  part of the reference on every recorded boot cycle of such a row: tracked
  leaves the clean control left unchanged, `verify_only` integrity leaves
  categorized `untouched`, and unexpected leaves not classified `rewritten`.
  A missing leaf is a violation with phase `missing`; optional `paths` limits
  the check to named leaves. Violations take the `untouched` finding code and
  check name and record `details.failed_boots`. `repeat` rules apply from the
  first repeat boot, a fault record is accepted only from a boot that itself
  failed, a follow-up boot that never started is not judged, and a boot
  without probe state does not hide a violation on another boot. Rewritten
  paths are still not judged on such a row, and the default
  (`check_untouched: false`) keeps the previous skip.
- `fill` and `fill_file` on `memory.volatile_regions[]` entries
  (`scripts/profile_loader.py`, `scripts/run_runtime_fault_sweep.py`,
  `scripts/export_repro.py`, `scripts/reset_domain.py`). A volatile region is
  cleared to zero before the power-on reset of a point, the reset after a cut
  and every follow-up boot; `fill` names one byte to write instead, and
  `fill_file` a file whose bytes are written from the region base (1 byte up
  to the region size, at most 4096 bytes), the remaining bytes taking `fill`.
  Both default to the zero fill. An explicit entry keeps its fill when it is
  mixed with `auto` or split around a retained range,
  `resolved_volatile_regions` records `fill` on every region and piece that
  states reset contents (an explicit zero and the bytes after a short image
  included) and `fill_data` where an image reaches it, and reproducer bundles
  and the reset-domain include write the same contents. A profile is refused when a filled region writes bytes of
  a success marker's expected value, a fault point in which any reset left
  the marker matched is reported as inconclusive
  (`recovery_marker_written_by_reset`), and a bundle keeps `retained_regions`
  bytes across a warm reset and writes their fill after the power-loss cut.
- `failed_search_bound` shard delta status and `--allow-bounded-search` on
  `tardigrade corpus merge` and `tardigrade corpus publish-shard`
  (`scripts/audit_bootloader.py`, `scripts/chain_corpus.py`,
  `tardigrade/cli.py`). A sharded audit whose state search stopped at its
  configured `state_search.max_new_states` bound records `failed_search_bound`
  (signed with `delta_sha256`) instead of `failed` when
  `summary.verdict_causes` holds that `coverage_incomplete` cause and nothing
  else but sweep finding causes, and the sweep is incomplete for no other
  reason (`require_clean_bounded_state_search_evidence` in
  `scripts/audit_report.py`). Both commands refuse such a delta with the new
  rule `audit_search_bound` unless `--allow-bounded-search` is passed;
  `publish-shard --siblings` gathers such siblings only with the option. With
  it there are two cases. A delta whose only verdict cause is the bound is
  applied in full, as a `passed` delta is: discoveries and replay updates
  (outcomes, streaks, not-found accounting, `last_replayed_generation`,
  `group_size_hint` refreshes), including the final-replay-row conflict check
  against the other shards. A delta that also has finding causes, or that
  records no causes, publishes as a `failed_findings` delta does: its
  exploration discoveries, without its replay updates. The case is read from
  `provenance.audit.verdict_cause_ids`, the identifiers of the report's
  `summary.verdict_causes`, which every delta whose status is not `passed`
  now records; `delta_sha256` covers that list and the status, so editing
  either is refused `delta_payload_mismatch`. `DELTA_AUDIT_STATUSES` in
  `scripts/chain_corpus.py` lists the statuses.
- `skip_echo` option on `stimulus.queue_exchange()` with a session default on
  `UartSession` / `stimulus.uart_session(..., skip_echo=True)`
  (`scripts/stimulus.py`, default off): for every frame an exchange sends, the
  first response equal to that frame (without one trailing session delimiter,
  as the session reports response lines) is recorded as an `echo_skipped` event
  and is not offered to the matcher, so a device that echoes each command
  before answering `OK` completes an exchange whose matcher is `b"OK"`, `"OK"`,
  or `lambda r: r == b"OK"`. Without the option such an echo is still
  `response_rejected`, as documented for a predicate that returns false.
  Exported reproducers embed the same `scripts/stimulus.py`.
- `summary.verdict_causes` (`scripts/audit_report.py`,
  `scripts/audit_bootloader.py`, `scripts/report_schema.py`,
  `scripts/report_enums.py`): a structured list of the independent sources
  that keep a verdict from being `PASS`, each with a stable `id`
  (`sweep_findings`, `unclassified_findings`, `expected_points_mismatch`,
  `control_checks`, `per_mode_expectations`, `required_issue_reason_missing`,
  `coverage_incomplete` with its `stopped_reason`, `no_points_executed`,
  `infrastructure`, `snapshot_verification`, `complete_state_search_policy`
  with the policy's own reason, `chain_corpus_policy`, `chain_corpus_refusal`,
  `auxiliary_findings`, `auxiliary_infrastructure`, `geometry_preflight`,
  `authorization_review`, `terminal_error`, and the others listed in
  `docs/writing-profiles.md`). Each cause is recorded by the code that decides
  it, a source is listed even when another source's text heads the verdict,
  and the list is empty for a `PASS`. Single-component and multi-component
  audit reports and `tardigrade report --rejudge` output carry it.
- `execution.fail_on_unclassified_findings` and
  `execution.require_complete_state_search` in audit reports, recording the
  policy options the audit ran with beside `allow_empty_corpus`,
  `allow_deferred_corpus_replay` and `require_expected_points`.
- `fault_sweep.phase2_fault.state_search.corpus.accept_group_size_change`
  (default `false`) and `summary.chain_corpus.summary.group_size_refreshed`
  (`scripts/chain_corpus.py`, `scripts/profile_loader.py`,
  `scripts/profile_schema.py`, `scripts/audit_bootloader.py`,
  `tardigrade/cli.py`, `scripts/report_schema.py`): when every non-exact cut in
  a chain-corpus replay differs only in `group_size` (with unchanged cut
  identities, occurrences, and `call_chain_occurrence_hint`), `update_corpus`
  treats the replay as exact for outcome and history, refreshes
  `group_size_hint` on the entry's keys (including under `replay_only: true`),
  and reports the old and new group sizes under `group_size_refreshed`.
  `error_on_approximate: true` still fails that run unless
  `accept_group_size_change: true` is enabled, while any combined or
  non-`group_size` difference remains approximate with committed keys
  unchanged.
- `tardigrade bisect` (`tardigrade/verdict_bisect.py` and
  `scripts/record_recovery_trial.py`) now accepts `--torn-word-mode`,
  `--report`, and `--keys` (`BISECT_TORN_WORD_MODE`, `BISECT_POINT_KEYS`) to
  pin recorded torn-word modes into trial override maps, resolve a target cut
  by chain key across revisions whose earlier write counts changed, and emit
  `point_moved` / `point_moved_commits` / `warnings` when a key resolves to a
  shifted index or a raw index lands on a different cut identity.
- Per-boot emulation rate and wall-to-emulated ratio fields
  (`executed_instructions`, `emulated_s`, `emulation_host_s`,
  `instructions_per_host_s`, and `host_to_emulated_ratio`) on
  `boot_time_breakdown` (and follow-up cycle breakdowns), plus campaign
  percentiles under `boot_time_breakdown.emulation_rate` and
  `boot_time_breakdown.followup_boot_cycles.emulation_rate`, along with
  guidance in `docs/performance-tuning.md` on diagnosing host-paced vs
  compute-bound boots for `emulation.advance_immediately`.
- `scripts/check_ci_shard_balance.py` (`check`, `refresh-pytest`,
  `refresh-self-test`, `plan-self-test`) and `--shard` / `--timings-output`
  on `scripts/check_examples_to_study.py` to shard "Examples to study" and
  `nxboot_style` execute-mode checks across all five `self-test` CI shards,
  skip `ci_skip_examples` rows already covered by `pr-differentials`, pin
  `requires_toolchain` pytest modules to shard 1, and enforce complete,
  balanced pytest and self-test runtime manifests in CI.
- Shared cross-process C# peripheral assembly cache and multi-profile session
  reuse (`--peripheral-cache-dir`, `TARDIGRADE_PERIPHERAL_CACHE_DIR`,
  `--output-dir`, and repeatable `--profile` / `--output` on
  `tardigrade audit` and `scripts/audit_bootloader.py`). Compiled peripheral
  assemblies now default to `$XDG_CACHE_HOME/tardigrade/peripherals` (or
  `~/.cache/tardigrade/peripherals`), and multi-profile audits reuse a single
  persistent Renode process across profiles, recreating the machine from the
  platform description for each profile.
- Top-level `emulation.advance_immediately` profile option (boolean, default
  `true`) and report provenance (`emulation.advance_immediately`), running
  `emulation SetGlobalAdvanceImmediately true` for execute-mode sessions
  (calibration, persistent audit sessions, and state-search workers) so idle
  wait-for-interrupt time advances without host-clock pacing while letting
  host-clock-dependent targets opt out with `false`.
- `host_clock_wait_s` boot-time breakdown component (and `host_clock_wait`
  share) in `scripts/boot_time_breakdown.py`, `peripherals/ITardigradeFaultInjectable.cs`,
  and `scripts/run_runtime_fault_sweep.py`, separating host-clock pacing waits
  inside `emulation RunFor` from `pre_first_persistent_read_s` and `cut_boot_s`.
- Added `interrupted_erase` (`e`) to execute-mode trace replay
  (`TRACE_REPLAY_FAULT_TYPES` in `scripts/fault_types.py`,
  `_TRACE_REPLAY_SUPPORTED_FAULT_TYPES` and `_build_trace_replay_erase_snapshot`
  in `scripts/run_runtime_fault_sweep.py`, and erase-only trace support in
  `scripts/sweep.py` and `scripts/renode_runner.py`), reconstructing persistent
  storage at erase cuts from calibration write and erase traces with the same
  interrupted-operation model used by first-cut accounting while retaining live
  `trace_replay_cross_check` verification for selected erase cuts.
- `--quick`, `--fault-start`, and `--fault-end` options on
  `scripts/run_scenario.py`, plus `SIGINT`/`SIGTERM` child process-group
  teardown and temporary directory cleanup.
- Top-level `project_root` report field recording the resolved project root of
  every audit report (and preserved across `rejudge` and `merge-state-search`);
  `tardigrade export-repro`, `tardigrade debug`, and `tardigrade report
  --rejudge` now read the report's recorded `project_root` and `profile_path`
  when `--repo-root` or `--profile` is omitted, and inherited `base_profile`
  inputs resolve against the declaring profile's project before the working
  directory.
- Pre-Renode `memory.erase_fill` validation against the platform `.repl`
  backend's `EraseFill` property, uniform trigger-discovery infrastructure
  error reporting as `ERROR — <cause>` (printed once on stderr,
  `summary.verdict_status: "error"`, exit `3`), and `Robot failure:`
  reordering that puts the raising error line first while hiding `[resc]`
  diagnostics unless `--debug` is set.
- Top-level `requires_build` profile metadata field (`scripts/profile_schema.py`,
  `scripts/profile_loader.py`) so profiles whose target binaries require a local
  build step (such as `examples/*` Makefile fixtures and `profiles/wolfboot_*`)
  print the exact build instruction when declared runtime inputs are absent,
  enforced across all tracked profiles in CI alongside a weekly scheduled
  tracked-profile sweep workflow (`.github/workflows/tracked-profiles-sweep.yml`).
- Optional `tolerance_pct` (top-level or per-metric `{"value", "tolerance_pct"}`)
  in `scripts/performance_budget.py` (`tardigrade perf check`) for percentage
  tolerance gating on metrics such as
  `audit.boot_time_breakdown.totals_s.pre_first_persistent_read_s`, and
  `TARDIGRADE_DISABLE_PERIPHERAL_BATCH_COMPILE=1` in `scripts/renode_runner.py`
  to opt out of batched C# peripheral compilation back to per-file `include`.
- `known_findings` memory-check matchers (`exactly_failed_memory_checks`,
  `none_failed_memory_checks`, and `failed_memory_checks`) in
  `scripts/profile_loader.py` and `scripts/audit_report.py` to match unmet
  effective-boot `success_criteria.memory_checks` explicitly by check
  `name`/`symbol`.
- Shared lightweight Docker runner image (`docker/runner.Dockerfile`, built as
  `tardigrade-runner:1.17.1` with Renode 1.17.1 and hash-locked Python packages
  only, no Arm build toolchain), used by `./demo --docker`, `--renode-test
  docker://tardigrade-runner:1.17.1` audits, and exported reproducer bundles
  (`run.sh` reuses `tardigrade-runner:1.17.1` when present before falling back
  to building `rpx-repro-renode:1.17.1`).
- `--debug` (print full Python tracebacks on profile or infrastructure errors)
  and `--summary-json` (print the run summary JSON block to stdout after
  writing `--output`) on `scripts/audit_bootloader.py`.
- `tardigrade report` now supports `--junit`, `--sarif`, `--html`, and `--elf`
  (forwarding to `scripts/report_formats.py`) so the installed CLI renders
  HTML, JUnit XML, and SARIF reports directly as documented in
  `docs/installed-command.md`.
- Additional installed `tardigrade` subcommands and audit options:
  - `tardigrade check`: validates one or more profiles (`--profile`,
    repeatable, with optional `--strict-profile`, `--allow-unknown-keys`, and
    `--repo-root`) using the audit's exact loader and pre-Renode runtime-input
    checks without launching Renode or writing files.
  - `tardigrade bisect`: finds a change in a repeated point verdict across
    builds (`tardigrade/verdict_bisect.py`).
  - `tardigrade demo`: runs the one-command demo workflow.
  - `tardigrade init`: derives a starter profile from bootloader and firmware
    build artifacts (`tardigrade/cli.py`).
  - `tardigrade merge-state-search`: merges sharded recovery state-search
    reports offline (`scripts/merge_state_search.py`).
  - `tardigrade corpus supersede`: supersedes chain-corpus entries with audited
    history (`scripts/chain_corpus.py`).
  - `tardigrade perf record`: runs a profile and records a structured
    performance measurement alongside `tardigrade perf analyze` and
    `tardigrade perf check` (`scripts/performance_budget.py`).
  - `tardigrade audit` options `--results-dir` (directory for per-run output
    bundles) and `--target-revision` (explicit target firmware revision label
    recorded in report provenance).
- `--allow-unknown-keys` on `scripts/audit_bootloader.py` (and
  `allow_unknown_keys=True` on `load_profile()`) to opt out of default
  unknown-key rejection during local migration (ignored when `--strict-profile`
  or `strict_validation: true` is active).
- `tardigrade corpus ids` (`--keys`, `--corpus`, `--seed-chain`, `--prefix`,
  `--json`) and corpus inventory helpers in `scripts/chain_corpus.py`: computes
  canonical chain IDs from ordered key lists (and optional N-key prefixes) and
  inventories active corpus entries as the audit loads them.
- `tardigrade report --rejudge` (`--profile`, `--repo-root`,
  `--fail-on-unclassified-findings`, `--require-complete-state-search`,
  `--allow-empty-corpus`, `--require-expected-points`, implemented in
  `scripts/rejudge_report.py`): re-evaluates saved audit report rows against a
  profile without booting Renode; `tardigrade report --markdown-summary` (with
  `--fail-on-error`) renders a Markdown summary table across one or more reports
  or directories.
- `tardigrade corpus publish-shard` (including `--siblings` to gather compatible
  passed sibling shard deltas beside the given delta, `--exploration-only`,
  `--working`, `--output`, `--summary`/`--report`, and `--ignore-replay-policy`)
  and non-mutating corpus output via `state_search.corpus.output_path` /
  `--corpus-output` so `corpus.path` / `--corpus` can stay read-only.
- Clean control and shared sweep wall-clock budget options: `--control-budget-s`
  (`OTA_RENODE_CONTROL_TIMEOUT_S`) to bound the clean control boot independently
  from `--point-budget-s`, plus `--sweep-deadline-s` (`OTA_SWEEP_DEADLINE_S`)
  and `--sweep-deadline-reserve-s` (`OTA_SWEEP_DEADLINE_RESERVE_S`, default
  `30s`) to clamp chunk and fallback timeouts and emit synthetic
  `sweep_deadline_exceeded` rows so `report.json` writes cleanly before an
  external CI timeout.
- `--recalibrate-on-unauthenticated-cache` on `scripts/audit_bootloader.py`
  (with `TARDIGRADE_CALIBRATION_HMAC_KEY_FILE` container documentation): warns,
  discards unauthenticated `--reuse-calibration` caches when
  `--reuse-calibration-sha256` is not set, runs a fresh calibration, and writes
  a newly signed cache without ever trusting unverified cache contents.
- Additional CLI options and overrides: `--repo-root` on `tardigrade audit`,
  `tardigrade corpus merge`, `tardigrade corpus publish-shard`,
  `tardigrade debug`, `tardigrade export-repro`, and `tardigrade report --rejudge`;
  `--workers=profile` and `--workers=auto`; `--torn-word-mode`, `--shard-count`,
  `--shard-index`, `--replay-only`, and `--plan-only` on
  `scripts/audit_bootloader.py`; `--full-first-cut-states`
  (`TARDIGRADE_FULL_FIRST_CUT_STATES`) for full sampled `first_cut_states`
  tables; and `--allow-renode-version` on `scripts/export_repro.py` and
  `tardigrade export-repro`.
- Keyed `on_reset` and `on_boot` stimulus callbacks with removal handles in
  `scripts/stimulus.py` (`StimulusAPI`), allowing setup scripts and hooks to
  register, replace by key, and unregister callbacks cleanly; also adds managed
  UART stimulus transport (`UartSession`, `stimulus.uart_session()`,
  `stimulus.queue_exchange()`, `stimulus.on_snapshot_restore()`,
  `stimulus.status()`, `stimulus.exchange_status()`, `stimulus.fail_exchange()`
  / `StimulusExchangeFailure`, configurable `response_timeout_s`, skippable
  callable frames under `skip_empty=True`, and intentional cancellation via
  `cancel_pending(..., intentional=True)`).
- `resolve_symbol` and `resolve_symbols` helpers exposed in `setup_script`,
  `boot_cycle_hook`, and exported standalone reproducer namespaces for ELF
  symbol address resolution.
- Native `.py` `setup_script` support with `setup_phases` / `setup_on_recovery`
  filters and transitive local helper export in standalone reproducers,
  top-level declarative `machine_properties` (alias `peripheral_properties`)
  applied across machine creation, resets, snapshot restores, follow-up cycles,
  and reproducers, and read-only `boot_cycle_hook` metadata (`mutates_state`,
  `skip_on_terminal_fault`).
- New report fields across fault rows, control summaries, provenance, memory
  telemetry, and replay cross-checks:
  - `recovery_skipped_reason` (on `p2_status`, result rows, `signals`, and
    summary projections) and `failure_category: "recovery_skipped_point_budget"`
    when `--point-budget-s` expires before Phase 2 recovery starts.
  - `reused_worker_resident_bytes` in `execution.worker_sizing` (recorded when
    the `host_available` fallback includes an open reused worker 0 session's
    live process-tree RSS), alongside `execution.worker_sizing` (`mode`,
    `profile_max_workers`, `base_workers`, `effective_workers`, `headroom`,
    `growth_factor`, `adjusted_per_worker_peak_bytes`, `memory_cap_workers`,
    `capped_by_memory`, `projected_peak_bytes`, `projected_overrun`, `warning`)
    and peak memory fields (`memory.run_peak_rss_bytes`,
    `memory.worker_peak_rss_bytes`, `memory.max_worker_peak_rss_bytes`,
    `memory.cgroup_memory_peak_bytes`, `memory.memory_limit_bytes`,
    `memory.memory_limit_source`, `calibration.peak_rss_bytes`).
  - `failed_checks_detail` mirrored on the clean control summary
    (`summary.runtime_sweep.control.failed_checks_detail`), per-cut row fields
    (`closest_declared_image`, `differing_bytes`, `failure_category`,
    `failed_checks_detail`), and top-level `summary.verdict_status`,
    `summary.has_warnings`, `summary.unclassified_findings`,
    `summary.chain_corpus.entries_approximate` / `entries_not_found`, and
    `summary.tolerated_followup_timeouts`.
  - `resolved_base_profiles` recorded separately in report provenance while
    keeping `base_profile` path metadata out of profile digests.
  - `report["trace_replay_cross_check"]` and
    `summary.runtime_sweep.trace_replay_cross_check` (`selected`, `checked`,
    `matched`, `status`, `deadline_skipped_cuts`, and
    `trace_replay_cross_check_checked_indices`).
- Bounded memory-aware auto worker sizing knobs on `state_search` and
  `fault_sweep`: `max_workers`, `worker_memory_headroom`, and
  `worker_memory_growth_factor` (or inline
  `workers: {mode: auto, max, headroom, growth_factor}`).
- Built-in `stimulus_completion` invariant and `stimulus.require_completion`
  supporting scoped `require_stimulus_present` and `require_exchanges` rules
  (`clean_phases`, `control_cycle_0`, `control_repeat_cycles`,
  `faulted_cycle_0`, `faulted_repeat_cycles`, plus group shorthands `control`,
  `faulted`, `cycle_0`, `repeat_cycles`, `all`) and faulted outcome filters
  (`only_on_success_boots`, `ignore_boot_outcomes`).
- `reference_state_atomicity` and `semantic_assertions` extensions:
  `repeat.<path>` `append_once` `expected_delta`, `expected_cycle_deltas`,
  `compare_fields`, and `ignore_fields` (while keeping already-persisted prefix
  elements whole-element exact); direct leaf predicates (`valid_pattern`,
  `valid_values`, `invalid_values`) on `verify_only`; field-masked and predicate
  (`$any`, `$ignore`, `$pattern`, `$in`, `$not_in`) matching on
  `control.baseline` / `control.cycle_states` / `control.clean_state`; symbolic
  `control.fault_site` (`{symbol}` or `{file, line}`); and prefix-scoped
  `allowed_keys_under` / `forbidden_prefix_except` in `semantic_assertions`.
- `known_findings` `cut_chain` `replay_positions: observed` and
  `observed_or_recorded` matchers, `fault_sweep.trace_replay_cross_check`
  position-based selection (`first`, `last`, `every_sampled`, `every`), and
  `fault_sweep.require_evaluated_points_per_kind`.
- `CustomMemoryFaultTracker` C# peripheral helper
  (`peripherals/CustomMemoryFaultTracker.cs`) with auto-armed
  `CutCpu`/`HaltOnCut`/`TraceWrites`/`TraceWritePc`, `OperationInterruptedHook`
  (`LastOperationInterrupted`), `QueryUncorrectableReadHook` /
  `CheckAndRecordUncorrectableRead` / `RaiseBusErrorOnUncorrectableRead`, and
  3-tuple per-unit `rewrittenUnits` program/erase hook signatures
  (`LastOperationRewrittenUnits`); `PersistentReadSetTracker` `blindWriteMask`
  and unmasked read tracking.
- Performance tuning guide (`docs/performance-tuning.md`) and CI changelog gate
  (`scripts/check_changelog_cli.py`, wired as `changelog-check` in
  `.github/workflows/ci.yml`) that fails pull requests changing the CLI option
  set without updating `CHANGELOG.md` unless marked with the `no-changelog` PR
  label or a `Changelog: none` line in the PR description or commit message.
- `invariant_config.reference_state_atomicity` now supports
  `control.require_initial_cycle_change: true` and `control.cycle_states` to
  reject missed writes on earlier control boot cycles, plus structured
  `repeat.<path>: {mode: append_once, delta_len: N}` (alias
  `expected_delta_len`) to fail closed on doubled or wrong-length per-cycle
  control append deltas.
- Optional `fault_sweep.stimulus_early_stop` (`off`, `slice`, `immediate` /
  `true`, or `{mode, settle_s}`): defers premature success termination
  (`pc_captured`, `vtor_captured`, `success_terminal`, `approved_image_running`)
  across short `phase2_time_slice` windows while `stimulus` still has
  undelivered frames or unmatched `response_predicate` entries for the current
  boot, and in `immediate` mode halts the CPU mid-slice once the final queued
  stimulus completes and `success_criteria` hold (re-enabling automatically if
  a callback dynamically queues another frame), eliminating worst-case idle
  tails on passing recovery and follow-up boots.
- Warm-reset pre-first-read snapshot starts for follow-up boot cycles
  (`boot_cycles > 1`) under `state_search.snapshot_start` (enabled by default
  via `followup_cycles: true`, `scope: "cycle_0_and_followup"`, or set
  `followup_cycles: false` for cycle-0-only), subject to the same pre-read
  safety gate, sampled `verify_every` cold-boot verification against
  `restore_flash_and_boot(current_flash)`, and automatic cold fallback on
  mismatch.
- Optional `fault_sweep.fault_handler_early_stop` (`self_branch`, `any`, or
  `{mode, symbols, addresses}`) and `fault_sweep.skip_followup_on_terminal_fault`:
  halts faulting boots immediately upon entering a provably terminal fault
  handler self-branch (or configured halt handler) instead of spinning through
  long `phase2_time_slice` slices, and skips follow-up `boot_cycles` when
  cycle 0 terminates in an unrecoverable fault/lockup with zero persistent
  writes or erases.
- Campaign-level wall-time reconciliation (`audit.campaign_wall_time_breakdown`)
  in `tardigrade perf analyze`, breaking observed wall time down across
  `calibration_s`, `control_s`, `determinism_preflight_s`, `corpus_replay_s`,
  `exploration_s`, `live_cross_checks_s`, `checkpoint_writes_s`,
  `snapshot_capture_s`, and `report_and_other_s`. Also preserves Phase 1 coarse
  calibration wall time when Phase 2 fine-trace calibration reruns, records
  `determinism_preflight_wall_s` and `cross_check_wall_s` in
  `recovery_state_search`, and reports `boot_time_breakdown.session_startup`
  and `boot_time_breakdown.steady_state` percentiles separately from one-time
  session startups.
- Declared persistent-range observation (`memory.persistent_ranges`, or
  XIP-disjoint `state_search.address_ranges`) on memory-mapped NVM peripherals:
  `PersistentReadObserver` and `PersistentReadSetTracker` scope read tracking
  and first-read observation to the declared mutable persistent ranges so XIP
  instruction fetches and constant reads from an immutable code range do not
  trip `mapped_memory_xip_unobserved` or `insn_fetch`, enabling both
  `state_search.read_set_reuse` and `state_search.snapshot_start` on
  XIP-from-flash/MRAM layouts. The non-persistent complement (bytes and ECC
  marks) is hashed once as an immutable input (`immutable_region_sha256`) and
  checked per candidate state; writes outside the declared ranges fail closed
  with `write_outside_observed_persistent_ranges`. Also documents the minimal
  C# opt-in contract for custom `extra_peripherals` NVM models.
- Shard-local `state_search.read_set_reuse` (`shard_count > 1`) with offline
  shard merge parity (`scripts/merge_state_search.py`), preserving unread bytes
  across deeper cuts, aggregating verification and hit counts, and keeping
  read-observability diagnostics (`read_tracking_complete`,
  `untracked_regions`) orthogonal to non-observability refusals.
- Recovery state search supports concurrent multi-worker execution on one
  machine (`state_search.workers` or `--workers N`): one host
  `RecoveryStateExplorer` dispatches independent frontier states concurrently
  across `N` persistent Renode worker processes and commits outcomes in
  canonical serial order so report rows, exact and read-set reuse decisions,
  and single-unsharded corpus updates are byte-identical to `workers: 1`.
  Reports and performance summaries record `workers` and `worker_utilization`;
  worker crashes and timeouts terminate peer workers and report infrastructure
  failures identically to serial runs without dropping or duplicating states.
- Recovery state search supports snapshot-before-first-persistent-read boot
  starts (`state_search.snapshot_start`): captures an emulator snapshot once per
  campaign or stimulus/setup variant immediately before the first CPU read of
  persistent memory, then restores that snapshot and overlays each state's
  persistent image and ECC marks without re-running early ROM/boot
  initialization. Early-boot reads before the snapshot point refuse snapshot
  starts and report `earliest_read`; a sampled fraction of boots (`verify_every`,
  always including the first snapshot boot) is verified against cold boots on
  boot results, probe output, recovery operations, and final persistent state,
  falling back automatically to cold boots on any mismatch.
  `RecoveryTraceTimes.Begin` accepts an optional virtual-time offset so
  snapshot-started operation traces preserve reset-relative timestamps.
- Recovery state search supports read-set outcome reuse
  (`state_search.read_set_reuse`): peripherals with complete read observability
  (`NVMemory`, non-XIP `MappedMRAMTracker`, internal `SPINORFlash`, `I2CEEPROM`,
  `CFIFlash`, plus state-probe and boot-cycle-hook reads) record exact read and
  write byte spans during each boot, allowing later states with the same
  stimulus and setup that match on every read byte and overlapping ECC mark to
  reuse the recorded outcome without booting. Reuse is gated on determinism
  preflight passing and complete read observability across all persistent
  regions (refusing unobserved read paths and reporting why), reports
  `states_reused_by_read_set` separately from `states_reused_exact`, preserves
  unread bytes when expanding deeper cuts, and verifies a sampled fraction via
  real boots comparing boot results, probe output, recovery operations, and
  final persistent state.
- Per-boot wall-time breakdowns are recorded for every booted state in audit
  reports (`boot_time_breakdown`) and performance records
  (`audit.boot_time_breakdown`), separating emulator startup and machine load,
  ROM/early initialization up to the first CPU read of persistent memory, the
  cut boot after that read, each follow-up or repeat boot cycle, state probes,
  and harness/stimulus waits, with campaign totals, shares, percentiles, and
  reconciliation against a stated tolerance. Added the `tardigrade perf` CLI
  (`record`, `analyze`, `check`) so performance budgets can gate individual
  boot-time components such as the pre-first-persistent-read share.
- Managed OSS source checkouts can run fail-closed preparation commands before
  their repository is materialized. The MCUboot guard now uses that phase to
  bootstrap its workspace once instead of repeating the full dependency and
  historical-asset build before its revision-bound guard build.
- Reference-derived atomicity checks can retain separate untouched, cut, and
  repeat check identities; classify integrity-only and unexpected probe paths;
  accept explicit string verification states; and tolerate an integrity value
  on the cut without weakening repeat verification. Corpus signatures retain
  every finding code emitted by a multi-category violation.
- Reference-derived atomicity checks can model one non-idempotent append per
  boot, handle a failed first boot followed by successful recovery without
  losing declared crash-record evidence, and opt into fail-closed control
  baseline, clean-state, and fault-site validation. Update-sequence controls
  emit and gate real expected-fault phase outcome and address evidence.
- Sharded corpus campaigns identify equivalent runner-local corpus paths by
  the corpus bytes instead, while retaining semantic search settings in the
  campaign identity and refusing delta sets built from different corpora.
- Recovery-state breadth-first and coverage-guided searches batch completed
  prefixes across excluded operations, while preserving wall-time deadlines,
  resumable cursors, and exact shard evidence.
- Derived persistent states reuse validated immutable region metadata instead
  of coercing every unchanged chunk again, reducing dense-search CPU cost for
  large NVM regions without changing state identities or checkpoint evidence.
- Corpus publication refuses completed replay records missing a resolution or
  resolved key for any committed cut under every policy, and unsharded corpus
  updates classify only final rows with the exact ordered resolved cut keys.
- Shard corpus deltas now carry passing-audit, campaign, firmware, and shard
  identities. Corpus publication refuses interrupted, failed, legacy,
  tampered, or cross-build delta sets atomically, and a rerun invalidates
  stale completed evidence before starting. Overlapping shard runs cannot
  revive an older producer's evidence, and in-place publication refuses a
  concurrent working-corpus change instead of overwriting it.
- Performance measurements can wrap a campaign or analyze an existing report,
  record host-visible wall time, CPU, peak process-tree RSS, boot work, and
  logical coverage, then enforce explicit fail-closed JSON budgets. Docker
  daemon and VM resources are identified as outside the host process scope.
- Recovery-state searches can set `replay_only: true` to boot every active
  corpus chain without exploring or adding entries. Exact legacy keys gain
  group-size and per-call-chain occurrence hints without changing their IDs;
  approximate keys remain unchanged and are reported. The mode is unsharded,
  skips checkpoint and determinism preflight work, and supersession errors now
  direct hint-less entries to the refresh step.
- Setup scripts and state probes accept named profile parameters, so one
  campaign can pass explicit runtime inputs through both stimulus and
  persistent-state inspection without generated wrapper scripts.
- Campaign expectations can validate exact point evidence, while guarded
  corpus publication derives its limits and seeds from the profile, audits
  history transitions, and publishes summaries before replacing a corpus.
- Host stimulus supports boot-indexed handoffs across resets, and strict
  completion evidence checks campaign accounting, corpus replay, and
  unclassified findings before accepting a search.
- Reference atomicity policies can select evidence independently for each
  persistent path and report the exact path whose accepted state transition
  was violated.
- Recovery-chain keys carry group-size and per-call-chain occurrence hints;
  protected entries can be superseded with audited history, and a newly found
  failure can displace the lowest-priority passing boundary in a full corpus.
- A weekly Zephyr settings-on-FCB current-head hunt builds the resolved
  upstream revision, explores all first cuts in `write_site` order across four
  low-concurrency call-context shards, and carries a guarded recovery-chain
  corpus between successful runs. Its ELF retains DWARF function data required
  to resolve call-context keys. Exact known classes cover the documented
  #121749 and #122446 observations, including the header-initialization
  follow-up identified by its observed call chain; new, ambiguous, or moved
  findings fail the novelty policy and retain merged evidence. Each shard runs
  to a 192-state bound with a 25-minute wall ceiling, then a strict gate accepts
  the intentional incomplete verdict only with complete first-cut coverage,
  clean cross-check and control evidence, no corpus regressions, and no
  unclassified findings.
- Known-finding cut-chain positions can require an exact observed function and
  named call-chain members. The matcher requires complete canonical corpus-key
  evidence for every cut and rejects partial or malformed evidence.
- Known-finding cut-chain positions can bind each cut to a canonical one-cut
  ID, exact ordered call chain, or absolute/named target without relying on an
  ordinal. Replay metadata, observed keys, cut-word addresses, per-cycle
  uncorrectable findings, and colliding point identities now fail closed when
  malformed or contradictory. Offline shard merging carries the known classes
  and named regions needed to reproduce unsharded classification totals.
- Known-finding cut-chain positions can bind disjoint ordinal bands to whole
  site alternatives with `any_of`, accept one of several exact call chains,
  constrain named or absolute target intervals, and match exact or bounded
  key occurrences. Replay source IDs are now required and validated, hex
  target addresses use the same parsing as profile addresses, and valid
  cut-word evidence from ordinary non-state-search sweeps remains classifiable.
- Known-finding cut chains can opt exact corpus replays into positional matching
  against the entry's original keys and ordinal hints, including intermediate
  prefixes, while approximate or contradictory replay evidence still fails
  closed. Same-ID replays retain those original ordinals, and unsharded corpus
  updates now enforce the same protected-purpose, passing-history, and resolved
  seed identity rules as guarded shard publication.
- The weekly MCUboot current-head workflow keeps its eight-profile quick
  matrix and adds one rotating, bounded `best_first` recovery-state search
  across swap-move, swap-scratch, and swap-offset revert. The deep lane covers
  every first cut within a three-cut, 48-state, 180-second search budget and
  retains its report and run evidence with the exact MCUboot revision.
- The rotating MCUboot deep lane now keeps a separate guarded recovery-chain
  corpus for move, scratch, and offset. It restores the newest available
  profile artifact even from a workflow run whose other jobs failed, and
  publishes the updated corpus for the next rotation only after the bounded
  search evidence and corpus regression policies pass.
- Recovery-state search order `write_site`, which ranks first and later cuts
  by the function that issued the interrupted operation and its caller and
  takes the least-booted sequence of sites first. Sites are resolved from the
  ELF symbol table and the stack captured with each traced operation, without
  DWARF or frame pointers, and fall back to the program counter and link
  register when no name is available.
- Failure explanations for boots that succeed and then fail an invariant,
  state relation, semantic assertion or metadata-delta check. With no passing
  sibling, the point is compared with the nearest cut whose findings or
  persistent state differ, and `comparison_reference` records which comparison
  was used. A differing span now lists every profile range that contains it in
  `fields`. `examples/log_kv_recovery` reproduces a two-cut search in which
  every finding boots normally. See `docs/failure-explanations.md`.
- The `state_relations` invariant reports every violated relation of a result,
  not only the first. A report written earlier records the first only, so a
  reproducer bundle exported from such a row and checked now lists the other
  relations under "observed failures not in the report row".
- Failure explanation decodes a row's recorded pre-recovery state only when a
  comparison needs it, so host memory no longer grows with the number of rows.
- Recovery-state search now treats a recovery boot that completes before its
  deferred tracking address as an evaluated result with no candidate
  operations. Results and search summaries distinguish deferred gates reached
  from those not reached, while reached-gate traces retain the same exact
  boundary validation and live cross-checking.
- Recovery-state search and trace-replay live cross-checks for MRAM program
  units wider than eight bytes. MRAM search and replay now consume the exact
  program trace, preserve each whole program as one cut, and compare all bytes
  plus uncorrectable-unit marks. The 16-byte parity profiles exercise `half`,
  `uncorrectable`, and `corrupted` outcomes.
- Controller-backed `NVMemory` support for two-cut state campaigns and for
  execute-mode recovery on hybrid platforms, including all three persistent
  segments and qualifying recovery-state searches. Every Renode `RunFor` now
  rejects `NVMemory` instruction fetches known to hang Renode 1.16.1 and has a
  wall watchdog that reports the PC as a per-point infrastructure error.
- An MCUboot PR #3011 swap-offset differential for issue #3010, with tracked
  assertion-enabled v2.5.0 and fixed nRF52840 ELFs, two-sector 6 kB revert
  images, and the exact interrupted-fixup-erase regression pair.
- Explicit phase-two fault pairs and an MCUboot PR #3011 swap-move
  double-power-loss differential for issue #3009, with tracked pre-fix and
  fixed nRF52840 assets and exact trailer-write regression profiles.
- Per-cut torn-word outcomes: `fault_sweep.mram_torn_word` also accepts a list
  of modes with optional integer weights (`- half_retain: 3`, `- untouched`).
  Each fault point draws its mode from a SplitMix64 hash of
  `mram_torn_word_seed` and its fault index, so runs are reproducible and a
  single point replays with the same outcome. The drawn mode is recorded as
  `mram_torn_word` on each point result, categorized failure, and
  `fault_evidence` entry. The string form is unchanged. Works on every backend
  that honors `mram_torn_word` (MRAM and NVMemory program cuts, plus erase cuts
  on the flash controllers). New Robot variable `MRAM_TORN_WORD_CHOICES`.
- Opt-in erase fault points via `fault_sweep.include_erase_fault_points`
  (defaults to `false` so existing profiles' fault indices and outcomes remain
  identical). When enabled, calibration tracks erases and the fault planner
  injects interrupted-erase fault points across built-in NVM and flash backends
  (`MappedMRAMTracker`, `NVMemoryController` / `NVMemory`,
  `GenericNvmController`, `An521NvmInterceptor`, `NRF52NVMC`, `STM32*`, and
  `CFIFlash`). Interrupted erases follow the backend's torn-word modes
  (`half`/`half_retain`, `untouched`, `erased`/`programmed`, `uncorrectable`,
  `corrupted`), and every NVM fault point result, categorized failure, and
  sweep summary now reports `operation_kind` (`program` or `erase`). Added the
  `examples/erase_before_program/` fixture, `tests/erase_fault_points.robot`,
  and `tests/test_erase_fault_points.py`.
- Configurable function-return fault injection and per-call return probes.
- Success-implies-effect, atomic-state, monotonic-state, and cross-component
  security invariants.
- Update artifact authentication/metadata coverage and reviewed-versus-signed
  authorization analyzers.
- Grammar-aware authenticated-equivalence campaigns for supplied parser or
  harness evidence, with authenticated-identity checks and fail-closed
  semantic findings.
- Security-counter boundary campaigns, persistent erase-domain analysis,
  production-assert checks, and emitted-binary terminal-error escape analysis.
- Native TF-M BL2/AN521 target support and supporting Renode peripherals.
- Explicit access-width write traces from the bundled flash backends and
  width-aware, fail-closed writeback snapshot reconstruction for traced
  storage operations.
- Current-head MCUboot STM32F4 scratch and NuttX nxboot
  `sector_boundary_writeback` campaign presets.
- Bounded no-boot postmortem evidence for image slots, non-uniform erase
  geometry, and auxiliary flash partitions.
- Reproducible second-wave NuttX nxboot build and runtime-profile presets.
- Fail-closed source-release license certification with exact file digests and
  tracked-file completeness enforcement in CI.
- Freshness-aware authenticated-metadata campaigns and valid/invalid parser
  harness preflight qualification.
- A generic persistent-state invariant that rejects writes or successful boot
  outcomes after a configured security-state read fails.
- Explicit `target_source` provenance is preserved across audit, scenario,
  self-test, merged, and OSS-validation reports; `expect.mode` supports
  explicit exploratory and hunt campaigns.
- Authenticated-equivalence campaigns can use explicit before/after evidence
  to detect persistent security-state changes caused by rejected mutants.
- Configurable MRAM torn-word modes via `fault_sweep.mram_torn_word` and the
  `MramTornWordMode` peripheral property across live MRAM backends and trace
  replay for `half`, `half_retain`, `untouched`, `erased`, `programmed`,
  `uncorrectable` (marks the interrupted word unreadable so CPU reads raise a
  bus error while tooling reads return stored bytes and report marked words,
  with recovery read-disposition reporting), and `corrupted` (deterministic
  multi-bit flips seeded via `fault_sweep.mram_torn_word_seed`).
- Strict MCUboot PR #2206 align-32 multi-sector swap-scratch trailer erase
  regression pair (`profiles/mcuboot_pr2206_scratch_geom_broken.yaml` at
  commit `66d41e73` vs `profiles/mcuboot_pr2206_scratch_geom_fixed.yaml` at
  PR #2206 head `d00b11dc`), tracked STM32F429 ELFs and signed `0x7D50`
  revert image, `MCUBOOT_BOOTSTRAP_SCOPE=pr2206_geom` rebuild support, and
  inclusion in the default CI self-test corpus.
- Two-cycle recovery and three-cycle oscillating fixture
  (`examples/two_cycle_recovery/`) exercising `boot_cycles: 2` failure-then-
  success recovery, `boot_cycles: 3` alternation, `memory_checks`, and
  non-zero `tracking_start_address` recovery-write accounting.
- Sharded recovery searches can use `shard_partition: call_context` to keep
  unchanged keyed cut chains on the same rotating shard across firmware-byte
  changes. Full persistent-state identities continue to drive state reuse and
  merge deduplication, and the offline merger validates each stable key and
  owner. This mode provisions call-context resolution without requiring a
  chain corpus.

### Changed

- No-boot slot windows store bytes in `raw_base64` once per window and retain
  exact `non_erased_count` totals. `non_ff_preview`,
  `non_ff_preview_truncated`, `status_non_ff_preview` and
  `status_non_ff_preview_truncated` are removed. Windows exceeding the
  raw limit add bounded `non_erased_runs` with offsets and hex bytes, plus
  `non_erased_runs_truncated`. Trailer status bytes share that evidence.
  Streamed partitions use disjoint raw prefixes, run samples and `tail_hex`
  suffixes; `tail_base64`, `tail_base64_bytes` and `tail_base64_truncated`
  are removed. One slot's unindented JSON is bounded below 160 KiB.

- Refuse an explicit `memory.page_size` that differs from the selected storage
  model's page size, naming both byte counts. Resolve omitted sizes from the
  selected model, including platform includes and `machine_properties`.
  Check live model agreement before calibration, naming `memory.page_size`
  and both byte counts.
  See [Memory layout](docs/writing-profiles.md#memory-layout).

- Refuse fault types whose requested effect is absent from the selected bundled
  storage model, including mixed and nested lists, aliases, separate controllers
  and effective inherited or command-line settings. Profile-supplied storage
  retains mode-zero writes and interrupted erase; other native write, erase and
  read effects are refused when their implementation cannot be established.
  Accept unresolved emulator includes when selected peripherals are declared in
  the resolved description. Refuse inactive conditional fault settings, missing
  instruction targets, probes without skips, single-cycle hooks, state image
  hashes, unsupported hook/metadata/sequence paths, mismatched I2C lists and raw
  overrides that bypass validation. Remove `--allow-unknown-keys` and its report
  field; unknown keys are refused with suggestions. Remove the inactive nxboot
  hook profile. Refuse metadata deltas outside runtime execute collection.

- Recovery-search profiles refuse an unreadable function ELF, missing function
  symbols for `order: write_site`, or missing DWARF function ranges for corpus
  keys, key-selected cuts, call-context shards and function-based known findings
  at profile load. Errors name the ELF and the configured setting; `--corpus`
  performs the same validation during command preparation. The current-head
  SPI NOR write-site hunt declares its DWARF build step with `requires_build`
  and is excluded from the tracked-profile sweep.

- The scenario command reports a malformed scenario or replay file as
  `SCENARIO ERROR` and an unreadable or invalid profile as `PROFILE ERROR`.
  It prints one line on stderr and exits 2. It rejects empty, non-numeric
  and unterminated assertion indices before running any steps. Failed
  assertions produce a report and exit 1. Audit infrastructure failures
  (exit 3) take precedence over timeouts (exit 124), and both take
  precedence over failed assertions. If an audit exits with a status other
  than 0 or 2 without a report, the scenario stops with one
  `INFRASTRUCTURE FAILURE` line naming the step and exit status
  ([Scenarios](docs/writing-profiles.md#scenarios)).

- Declared `symbols_elf` inputs are checked at profile load even without a
  configured name. A bootloader ELF without symbols is accepted when no
  symbol lookup is requested; diagnostic context omits its function names.
  Hash bypass refuses any missing configured name, searches the symbols ELF
  before the bootloader ELF, and patches every matching address in audits,
  debugger runs and exported reproducers (`docs/writing-profiles.md`).

- Symbol lookups refuse unreadable ELFs and ELFs without a symbol table,
  naming the file and requested symbol. Configured names are checked at profile
  load; names chosen by setup scripts are checked at lookup. Lookups use the
  supplied ELF tables instead of symbols registered only with Renode. Data
  symbol addresses retain odd byte offsets. Symbol-only ELF inputs have digest
  records in `image_loads`. Relative ELF overrides and Robot variable name
  normalization select the same inputs for symbol data, sessions and cache keys
  (`docs/writing-profiles.md`,
  `docs/report-formats.md`).

- `audit`, `audit --check-only` and `check` report profile, asset and audit
  option refusals as `PROFILE ERROR` (exit 2), including strict containment
  failures. Runner and host failures and refusals based on saved calibration
  caches, checkpoints or corpora report `INFRASTRUCTURE FAILURE` (exit 3).
  Both check modes refuse a compiled flash-map mismatch with exit 2 even
  with `--no-assert-verdict`. A full audit writes its report and exits 1,
  or 0 with `--no-assert-verdict` (`docs/installed-command.md`).

- Commands that resolve symbols or read image headers check the corresponding
  file pins. `report --rejudge` refuses a local mismatch with exit 2 even
  when the saved report has no load record for that file.

- `--reuse-calibration` hashes the platform's full `using` chain, the
  selected reset overlay and files reached through calibration scripts,
  clean update hooks, probes and peripheral includes. Fault-only inputs
  such as the corpus and resume checkpoint stay outside the key. Unrelated
  platform descriptions and monitor scripts no longer invalidate the cache.
  The runner identity covers installed files. The audit names paths it
  cannot evaluate and skips caching, or refuses a pinned cache. Earlier
  keys trigger fresh calibration for unpinned runs
  (`docs/writing-profiles.md`, `docs/performance-tuning.md`).

- Calibration cache schema version 8 requires recorded calibration notices,
  including an explicit empty aggregate. Earlier cache versions are refused
  with a regenerate message because their notice history is unknown
  (`docs/writing-profiles.md`).

- The weekly `tracked-profiles-sweep` workflow
  (`.github/workflows/tracked-profiles-sweep.yml`) now runs
  `scripts/run_tracked_profiles.py`, which compares each tracked profile that
  is not marked `requires_build` with a recorded expectation; it used to
  require every one of them to exit `0` under `--quick`, which about a quarter
  of them do not. A profile absent from
  `scripts/tracked_profile_sweep_manifest.json` runs with `--quick` and must
  exit `0` with a `PASS` verdict. A listed profile runs in its `mode` (`quick`,
  or `full` for no `--quick`) and must reproduce the listed exit status,
  `summary.verdict_status` and `summary.verdict_causes` identifiers (`id`
  with `kind` and `stopped_reason`, such as
  `coverage_incomplete:stopped:max_new_states`). A shard fails when an
  unlisted profile does not pass, a listed profile now passes with `--quick`,
  a listed profile's outcome changes, a profile passes the per-profile time
  limit, or an entry names no tracked profile. Each shard uploads a JSON
  summary of every profile's outcome, shards are balanced by the runtimes the
  manifest records, and `--write-manifest` writes the manifest from such
  summaries. `README.md` now states how many tracked profiles the sweep runs,
  how many pass as shipped with and without `--quick`, and where the others
  are listed, in place of "over 240 runnable profiles checked in CI"
  (`docs/repository-layout.md` describes the sweep).
- `schemas/corpus.schema.json` now accepts on corpus entries and cut keys only
  the fields the loader accepts (`ENTRY_FIELDS`, `KEY_IDENTITY_FIELDS`, and
  `KEY_HINT_FIELDS` in `scripts/chain_corpus.py`). It no longer declares the
  entry fields `history`, `metadata`, `first_seen`, `last_seen`,
  `last_point_ids`, and `last_replay_status`, which the loader refuses as
  unknown keys, and it declares `state_identity`, `coverage_signature`,
  `pass_streak`, `failure_streak`, and `last_replayed_generation`, which the
  tool writes. `schemas/corpus-summary.schema.json` no longer declares
  top-level `working_path` and `output_path`, which no command writes.
- `tardigrade corpus merge` (`tardigrade/cli.py`) now replaces the output
  corpus before it writes `--summary`, matching `corpus publish-shard`. A
  failed output write used to leave a `status: "published"` summary that
  listed added chains beside no output corpus, and exited `2`; it now writes a
  `status: "refused"` summary with rule `write_failed`, prints the refusal,
  and exits `1`. A `--summary` write that fails still exits `2`, now after the
  corpus has been replaced.
- `summary.verdict_causes` lists, after the `coverage_incomplete` cause of a
  state search that stopped at its configured `max_new_states` bound, the cause
  the gathered evidence raises on its own, such as `sweep_findings`,
  `control_checks` or `expected_findings_missing` (`_base_verdict` in
  `scripts/audit_report.py`). The bound hid those sources before. The verdict
  text is unchanged, and other stop reasons list one cause as before.
- `scripts/action_helpers.py require-bounded-state-search-report` reads
  `summary.verdict_causes` instead of the verdict text. It accepts a report
  whose causes are the `max_new_states` bound, with or without sweep finding
  causes, and rejects one that lists any other source, such as a state-fuzz
  campaign that the verdict only appended as a note. Its evidence conditions
  are the ones the audit applies before recording `failed_search_bound`;
  first-cut coverage, the configured bound, replay accounting and the findings
  each evidence policy allows remain the gate's own.
- `summary.verdict_causes` records a failed `--require-complete-state-search`
  policy as `complete_search_unclassified_findings` when the search met every
  requirement except zero unclassified findings, and as
  `complete_state_search_policy` otherwise
  (`complete_state_search_policy_cause` in `scripts/audit_report.py`,
  `scripts/report_enums.py`). One identifier covered both a finding and a
  failed check before. The verdict text is unchanged. State-fuzz
  `auxiliary_infrastructure` causes carry `kind` (`infrastructure_errors` or
  `timeouts`) when scenarios ran without a result.
- The audit exit status for a non-`PASS` verdict (`scripts/audit_bootloader.py`)
  is chosen from `summary.verdict_status` and `summary.verdict_causes` instead
  of substrings of the verdict: `3` for an `ERROR` or `INCONCLUSIVE` verdict
  and for a cause that reports an incomplete or unusable campaign (missing,
  malformed, timed-out or errored results, skipped or unfired points, a
  stopped state search, no requested fault points, a state-fuzz or
  terminal-error campaign without results), `1` otherwise. A verdict whose
  head another source replaced, such as a chain corpus refusal on a campaign
  that is also incomplete, now exits `3` where it exited `1`.
- Sweep warnings stay in an audit verdict when a policy, an auxiliary check or
  the chain corpus replaces its head (`scripts/audit_report.py`). For example
  a passing sweep with a `max_writes_cap` warning that fails
  `--fail-on-unclassified-findings` now reads `FAIL — 1 unclassified finding
  state(s) (WARNING: writes N..M not cut: max_writes_cap)`; the warning was
  dropped before. Verdicts without warnings are unchanged.
- Authenticated-equivalence campaigns (`scripts/authenticated_equivalence.py`)
  now fail closed when a v2 rejected mutant reports a different
  `security_state` than base without explicit
  `security_state_before`/`security_state_after` transition evidence, and
  record `mutations_available`, `mutations_run`, and `truncated` on reports.
- Freshness oracle campaigns (`scripts/freshness_oracle.py`) now support
  top-level `expiry_comparison: ge | gt` (default `ge`), evaluate expired
  scenarios against a fresh twin (same post-event state with non-expired
  metadata) rather than the empty baseline, and always report installed-state
  regressions under `INSTALLED_STATE_REGRESSION`.
- Chain corpus replay now grades approximate-resolution replays against
  committed history (allowing `error_on_regression` and
  `error_on_different_failure` to fire while leaving committed keys and
  history unpoisoned, except refreshing `group_size_hint` when only
  `group_size` shifted outside `exact_replay_keys_only`), classifies
  incomplete replays (`incomplete_replay`) without mutating `ever_passed`
  or discovery candidates, versions corpus failure signatures
  (`signature_version: 2`) so legacy entries compare without false
  `fails_differently` mismatches on row-level `finding_codes`, and reports
  key-based first-cut selection errors under `first_cut_selection_error`
  without `runner_error` or `missing_replay_record` noise.
- **State-mode demo wording, `--evaluation-mode` default, measured chunk ETAs, and interrupt process count:**
  - Updated `scripts/run_demo.py` and `scripts/run_runtime_fault_sweep.py` so state-mode findings report `modelled copy state judged <outcome>` instead of `next boot ...`, and changed `--evaluation-mode` in `scripts/audit_bootloader.py` to `default=None` so help and `docs/cli-reference.md` accurately describe the profile/platform default.
  - Updated `scripts/sweep.py` and `scripts/renode_runner.py` to label upfront sweep estimates as a ceiling (`up to ... ceiling`), print measured `s/point` and remaining ETA after chunks complete, and trigger the >1-hour warning from the measured rate on multi-chunk sweeps.
  - Updated `PersistentAuditSession.close(force=True)` in `scripts/audit_session.py`, `scripts/audit_bootloader.py`, and `tardigrade/cli.py` so interrupt messages include live Renode processes stopped by session close rather than reporting `stopped 0 Renode processes`.
  - Noted `--rejudge` exclusion in `tardigrade report --junit`/`--sarif`/`--html` help, updated `docs/writing-profiles.md`'s scenario example to pass `--quick`, and tightened `docs/getting-started.md`'s bounded sweep runtime wording to `about 15 s`.
- **Profile-load warning formatting, `--allow-unknown-keys` diagnostics, memory-check matcher migration, and platform validation polish:**
  - Added `ProfileWarning` and `format_profile_warnings_as_lines()` in `scripts/profile_loader.py` so CLI entrypoints (`scripts/audit_bootloader.py`, `tardigrade/cli.py`, `scripts/debug_point.py`, `scripts/export_repro.py`, `scripts/rejudge_report.py`) print profile-load warnings as concise `PROFILE WARNING: <message>` lines instead of Python `UserWarning` source paths, while suppressing duplicate warnings in `scripts/sweep.py` workers.
  - Updated `--allow-unknown-keys` (`scripts/profile_loader.py`, `scripts/audit_bootloader.py`, `scripts/sweep.py`, `scripts/rejudge_report.py`, `scripts/report_schema.py`, `docs/writing-profiles.md`) to emit one `PROFILE WARNING:` per unknown key with close-match suggestions, forward `allow_unknown_keys` into parallel sweep workers, and record unknown keys in `summary.unknown_profile_keys`.
  - Moved `kind: "memory_check"` entries in `effective_failed_checks` out of `known_findings` `exactly_failed_checks` / `none_failed_checks` / `failed_checks` comparisons (`scripts/audit_report.py`) so fault-crash classes with `exactly_failed_checks: []` match rows whose faulted boot exited before liveness `memory_checks` were satisfied. **Migration:** classes written against earlier behavior that list a configured memory check in `exactly_failed_checks` (or `none_failed_checks`) must move that check name to `exactly_failed_memory_checks` (or `none_failed_memory_checks`). Loading a profile that still lists a configured `memory_checks` name/symbol under `exactly_failed_checks`, `none_failed_checks`, or `failed_checks` now emits a `PROFILE WARNING:` naming the class and check.
  - Added `MappedMRAMTracker` and `CustomMemoryFaultTracker` to `ERASE_CAPABLE_BACKEND_TYPES` in `scripts/platform_repl.py` (matching `docs/writing-profiles.md`), filtered genuinely unsupported `dropped_fault_types` out of `scripts/fault_plan.py` so dropped fault types plan 0 points, and restricted `summary.runtime_sweep.dropped_fault_types` in `scripts/audit_bootloader.py` to fault types with 0 planned points.
  - Updated the `evaluation_mode: execute` NVMemory refusal in `scripts/profile_loader.py` to suggest `evaluation_mode: state` only for profiles with at most two slots and to name concrete execute-mode platforms (`platforms/cortex_m0_hybrid_nvm.repl`, `platforms/cortex_m4_flash_fast.repl`) and `docs/writing-profiles.md#choosing-a-platform`; added nested `range: { min: ..., max: ... }` suggestions for `config_checks` `range_min`/`range_max` and included `README.md` in `tests/test_docs_yaml_examples.py`.
- **Idle/shutdown search-peer exit detection and peakless calibration-cache worker sizing:**
  - Updated `scripts/concurrent_state_search.py` (`ConcurrentBootCoordinator._poll_all()`, `RenodeStateSearchWorker.poll_idle_exit()`, `RenodeStateSearchWorker.shutdown()`, `run_concurrent_state_search()`), `scripts/sweep.py`, and `scripts/audit_bootloader.py` to detect workers that exit unexpectedly while idle or during shutdown, record `exit_status`, `exited_while_idle`, and cgroup OOM classification in `worker_utilization.per_worker[]` (surfaced under both `summary.runtime_sweep.recovery_state_search.worker_utilization` and `execution.worker_utilization`), and fail the search under existing worker infrastructure failure policy while preserving `worker_utilization`.
  - Added `has_peak_rss` to calibration cache files in `scripts/calibration_cache.py`, added `missing_calibration_peak` fallback handling (`fallback_reason: "missing_calibration_peak"`, sizing to 1 worker with warning) in `scripts/memory_telemetry.py`, and updated `scripts/audit_bootloader.py` so `workers: auto` under a bounded memory limit recalibrates and refreshes unpinned writable peakless caches or falls back safely to 1 worker for pinned/unwritable peakless caches instead of sizing from CPU count alone.
- **Linear fault planning, bisect-indexed failure-explanation attribution, and cached DWARF line indexes:**
  - Replaced list-membership checks in `scripts/fault_plan.py` (`sample_operation_cuts()` and `assign_operation_cut_modes()`) with set lookups, reducing 40,000-candidate-per-kind planning from quadratic to linear time.
  - Added `OperationIndex` and `build_operation_index()` in `scripts/recovery_search.py` using size-bucketed `bisect` overlap queries, reused a single calibration `OperationIndex` across rows in `scripts/recovery_explanation.py` and `scripts/recovery_search.py`, and cached `SourceLocations.index` on disk keyed by ELF SHA-256 under `XDG_CACHE_HOME/tardigrade/dwarf_index` (declaring `XDG_CACHE_HOME` in `scripts/env_options.py`).
- **Generated CLI reference (`docs/cli-reference.md`), complete parser help coverage, option-role checks, and docs CLI lint:**
  - Added `scripts/cli_option_specs.py` providing a single shared help table (`SHARED_AUDIT_OPTION_HELP`) for the 18 options defined on both `tardigrade audit` and `scripts/audit_bootloader.py`, uniform exit-status/environment-variable `--help` epilogs across every `tardigrade` subcommand and `./demo`, and cross-parser option-role consistency enforcement (`input_path`, `output_path`, `flag`, `count`, `value`).
  - Added `tardigrade.cli.build_arg_parser()` and populated help text (stating defaults, ranges/choices, and units) for every previously undocumented option and positional argument across all 12 `tardigrade` subcommands; corrected `--fault-end`, `--evaluation-mode`, and `--keep-run-artifacts` help text in `scripts/audit_bootloader.py`; and removed the broken `scripts/audit_bootloader.py` epilog fallback.
  - Added `scripts/generate_cli_reference.py` (`--write`/`--check`) generating `docs/cli-reference.md` from the live parsers, forwarded `audit_bootloader.py` options, `scripts/env_options.py`, and exit-status tables, and fixed doc inaccuracies across `README.md`, `docs/index.md`, `docs/installed-command.md`, `docs/getting-started.md`, `docs/writing-profiles.md`, `docs/performance-tuning.md`, and `docs/analyzers.md`.
- **CLI path resolution, `tardigrade report` mode enforcement, subcommand error prefixes, option harmonization, and separated exit statuses:**
  - Updated `tardigrade/cli.py` and `scripts/audit_bootloader.py` so `tardigrade audit` resolves every path-valued forwarded option (derived from `audit_bootloader.path_option_strings()`, excluding non-path `--initial-state`) against the caller's working directory before starting the child process, keeping `--output` and `--junit`/`--sarif`/`--html` in the caller directory and enforcing duplicate-path checks consistently.
  - Updated `tardigrade report`, `scripts/report_formats.py`, `scripts/render_results_html.py`, and `scripts/markdown_summary.py` to accept positional report paths in all four modes, add `--clause-map` to `scripts/report_formats.py` so `--html` and `--output` produce identical HTML, refuse `--output` with `.xml`/`.sarif`/`.json` suffixes in default HTML mode, refuse options ignored by the selected mode, and exit `2` with a single-line error (no traceback) on missing or malformed JSON inputs.
  - Updated `tardigrade/cli.py`, `scripts/performance_budget.py`, `scripts/run_demo.py`, `scripts/debug_point.py`, `scripts/export_repro.py`, and `tardigrade/verdict_bisect.py` to set `allow_abbrev=False` and `prog="tardigrade ..."`, report unrecognized arguments through the owning subparser, pre-validate forwarded `audit` arguments in-process with close-match suggestions (`did you mean ...?`), prefix corpus errors with `tardigrade corpus <subcommand>:`, and name only the non-positive option in `bisect`.
  - Harmonized option names and types across CLIs: deprecated `--report` on `corpus` subcommands (preferring `--summary`), deprecated `--input` and `--sarif` on `debug` and `export-repro` (preferring `--report`), renamed `scripts/check_repro_bundle.py compile --json` to `--json-output` (keeping `--json` as a deprecated warning alias), accepted float seconds for `--timeout` across all commands, and accepted `1-64`/`auto`/`profile` for `--workers` in `scripts/self_test.py` and `scripts/run_scenario.py` (mapping `0` to `profile`).
  - Separated `audit_bootloader.py` exit statuses (`0` pass, `1` clean assertion/expectation failure, `2` usage/profile/preflight refusal including missing profile files under `PROFILE ERROR:`, `3` infrastructure failure / `CLEAN CONTROL FAILED:` / `INCONCLUSIVE` / incomplete evidence, `124` `tardigrade audit --timeout` hard-kill backstop), forwarded `--sweep-deadline-s` from `tardigrade audit --timeout` (suppressing the child `interrupted;` banner on parent timeout), clarified `--no-assert-control-boots` help, and documented the complete exit-status table and stdout options (`Verdict:`/`Report:`, `--summary-json`, `--debug`) in `docs/installed-command.md` and `docs/report-formats.md`.
- **Single-source environment variable declarations (`scripts/env_options.py`) and GitHub Action `workers` / arg-builder cleanup:**
  - Added `scripts/env_options.py` declaring every Tardigrade environment
    variable (including `TARDIGRADE_DISABLE_PERIPHERAL_BATCH_COMPILE` and
    `RENODE_REMOTE_SERVER_DIR`) with type, default, command scope, effect, and
    internal flags, plus unified strict boolean (`1/true/yes/on` vs
    `0/false/no/off`) and numeric parsers.
  - Removed parser-build-time environment reads (`OTA_MAX_BATCH_POINTS`,
    `OTA_PROGRESS_STALL_TIMEOUT_S`) from `audit_bootloader.build_arg_parser()`
    so `--help` exits `0` under bad env values, validated audit env vars once
    after argument parsing with exit `2` naming the variable, wired
    `RENODE_REMOTE_SERVER_DIR` into `audit_bootloader.py`, added the audit
    environment-variable epilog, and documented `OTA_RENODE_POINT_TIMEOUT_S`'s
    300 s default and `<= 0` disable behavior in `docs/performance-tuning.md`.
  - Updated `action.yml` so `workers` defaults to `""` (deferring to the
    profile) and accepts `1..64` (including explicit `1`), `auto`, or `profile`;
    moved audit argument assembly into `scripts/action_helpers.py`
    (`normalize-workers`, `build-audit-args`); and generated the complete
    inputs/outputs reference table (including `junit`/`sarif`/`html` and
    no-report fallback values) in `docs/github-action.md`.
- **Versioned report and corpus JSON Schemas, generated field reference (`docs/report-fields.md`), and offline schema validation:**
  - Added `REPORT_SCHEMA_VERSION = 1` in `scripts/report_enums.py` and emitted top-level `report_schema_version` alongside profile `schema_version` across `scripts/audit_bootloader.py`, `scripts/rejudge_report.py`, `scripts/merge_state_search.py`, and `scripts/merge_runtime_sweep_reports.py`, and set `point_counts.sources` in `scripts/merge_runtime_sweep_reports.py`.
  - Added `scripts/report_schema.py` and `scripts/generate_report_reference.py` (`--write`/`--check`) to ship Draft-07 JSON Schemas (`schemas/audit-report.schema.json`, `schemas/corpus-summary.schema.json`, `schemas/corpus.schema.json`) with descriptions, canonical enums, and `additionalProperties: false` on documented contract objects, and generate `docs/report-fields.md` with explicit `stable` vs `diagnostic` commitments.
  - Upgraded `scripts/check_report_formats.py` to validate `--report` against `schemas/audit-report.schema.json`, added `--corpus-summary` and `--corpus` schema validation flags, documented them in `docs/report-formats.md`, linked `docs/report-fields.md` from prose docs, and corrected `docs/writing-profiles.md` to include `skipped` in `point_counts` `missing` accounting.
- **Unified verdict separator, canonical row-field enums, pre-first-record error reports, and failure-explanation docs:**
  - Added `scripts/report_enums.py` defining canonical enumeration constants for
    verdict prefixes/separators/statuses, `security_aggregate.status`,
    `boot_outcome`, `effective_outcome`, `fault_class`, `operation_kind`,
    `status`, `failure_category`, `error_kind`, `state_comparison.status`,
    and `failure_explanation.kind`, plus the single verdict separator `" — "`
    (U+2014).
  - Replaced remaining ASCII `" -- "` verdict literals with `" — "` across
    `scripts/audit_bootloader.py`, `scripts/merge_state_search.py`,
    `scripts/markdown_summary.py`, `scripts/powerloss_benchmark.py`, and
    `scripts/zero_day_results.py`, and serialized `allow_control_only_issues`
    into report `expect` so `security_aggregate` stays consistent with
    control-only `PASS` verdicts.
  - Updated `docs/writing-profiles.md` and `docs/getting-started.md` with
    complete enumeration tables for `verdict` prefixes/suffixes,
    `summary.verdict_status`, `security_aggregate.status`, and all result-row
    fields (correcting `silent_corruption` and `fault_class` definitions).
  - Populated `fault_class: "infrastructure_error"`, `fault_type`, and
    `operation_kind` on synthetic runner-error and `sweep_deadline_exceeded`
    rows in `scripts/renode_runner.py` and `scripts/result_checks.py`.
  - Updated `scripts/audit_bootloader.py` to write a structured JSON report
    (plus requested `--junit`, `--sarif`, and `--html` outputs) with
    `verdict: "ERROR — ..."`, `summary.verdict_status: "error"`, and a
    structured `error` object (`message`, `exit_status`, `error_type`,
    `log_path`) when a runner or infrastructure failure occurs before the
    first record, while preserving `scripts/self_test.py` clean-control timeout
    retry.
  - Updated `docs/failure-explanations.md` to document every emitted
    `failure_explanation` field, location/call-chain frame object,
    `passing_sibling`, `recovery.boot_slot` / `execution_evidence`, and all
    seven `state_comparison.status` values.
- **Canonical corpus/state-search enums, policy `entry_ids`, and unified corpus summary shapes:**
  - Defined canonical enumeration constants in `scripts/chain_corpus.py`
    (`REPLAY_CLASSIFICATIONS`, `ENTRY_CLASSIFICATIONS`,
    `UPDATE_SUMMARY_COUNTERS`, `DEFERRED_REPLAY_REASONS`,
    `SKIPPED_SIBLING_REASONS`, `RETIREMENT_REASONS`, `CORPUS_SUMMARY_STATUSES`,
    `CORPUS_REFUSAL_RULES`, `CORPUS_REPLAY_ROW_KEYS`),
    `scripts/recovery_search.py` (`DEFERRED_REPLAY_REASONS`, `STOPPED_REASONS`),
    and `scripts/merge_state_search.py` (`MERGEABLE_STOPPED_REASONS`), and
    synced all tables in `docs/chain-corpus.md`.
  - Added `entry_ids` to `error_on_regression` and `error_on_different_failure`
    policy refusal objects in `corpus_policy_refusals()`.
  - Unified `summary.chain_corpus.refused` to always be a list of structured
    `{rule, reason, ...}` objects (including `CorpusSizeLimitError` refusals),
    made top-level `retired` in corpus `--summary` JSON consistently hold
    structured `{entry_id, reason, purposes}` objects (keeping `retired_ids`
    for ID strings), wrapped standalone `corpus merge` without `--working` /
    `--profile` in the same full `--summary` structure with `status`, made
    exploration-only `publish-shard` stdout name the validated delta, removed
    stale `.rejected.yaml` files on clean `publish-shard` / `corpus merge`
    writes, and wrote a `status: "refused"` `--summary` for every
    `corpus supersede` refusal.
- **Rejudge state-mode/derived-field/summary parity and durable `fault_snapshot_file` materialization:**
  - Updated `scripts/rejudge_report.py` to support state-mode reports
    (evaluating `vtor_in_slot` and `pc_in_slot` from `signals.vector_base`,
    `signals.vector_reset`, and `signals.vector_valid`, and allowing omitted
    `marker_actual`/`marker_ok` on non-booting state-mode rows), synchronize
    `initial_boot_outcome`, `final_boot_outcome`, `multi_boot_analysis.final_outcome`,
    `effective_outcome`, `fault_class`, and `summary.runtime_sweep.failure_outcomes`
    when rejudging flips `boot_outcome`, read and rejudge
    `summary.multi_fault_runtime_sweep` / `multi_fault_results`, omit
    `known_finding_counts` when `known_findings` is not configured, and share
    `finalize_runtime_sweep_summary()` in `scripts/audit_report.py` with
    `scripts/audit_bootloader.py` so `point_counts.sources` and
    `compatibility_field_scopes` match live audits.
  - Updated `scripts/audit_bootloader.py` to materialize temporary
    `fault_snapshot_file` artifacts into `<report>.snapshots/` beside the
    output report when `--keep-run-artifacts` is not set (and omit any missing
    paths) so every `fault_snapshot_file` in a finished report exists on disk
    after exit, and updated `docs/writing-profiles.md` and
    `docs/report-formats.md` with the exact `mram_fault_evidence` keys and
    single-cut vs state-search/multi-cut scope.
- **JUnit XSD conformance, pinned offline report schemas, SARIF `executionSuccessful`, and coverage-incomplete verdict option names:**
  - Moved per-testcase metadata (`fault_at`, `fault_type`, `operation_kind`,
    `fault_evidence`, `marginal_operations`, `fault_snapshot`) in
    `scripts/report_junit.py` out of non-standard `<testcase>` attributes into
    structured JSON in `<testcase><system-out>` so every generated JUnit XML
    report validates against Jenkins `junit-10.xsd`.
  - Pinned `schemas/junit-10.xsd` and `schemas/sarif-schema-2.1.0.json` in the
    repository and wheel package data and updated `scripts/check_report_formats.py`
    to validate offline (using `lxml`/`jsonschema` when installed or
    `xmllint`/built-in XSD checks and `fastjsonschema` otherwise), accepting
    `--junit` and `--sarif` independently or together.
  - Updated `scripts/report_sarif.py` so `runs[0].invocations[0].executionSuccessful`
    reflects campaign execution health (no runner/infrastructure errors,
    missing results, or setup/control aborts) instead of turning `false` on
    passing audits with non-fatal `security_aggregate.inconclusive_reasons`,
    which are emitted as `level: "note"` `toolExecutionNotifications` and
    mirrored in `runs[0].properties.inconclusive_reasons`.
  - Fixed `STATE_SEARCH_STOPPED_REASON_OPTIONS` in `scripts/audit_report.py` so
    `coverage_plateau` names `fault_sweep.phase2_fault.state_search.max_boots_without_new_coverage`
    and removed nonexistent `max_cuts`, `max_depth`, and `max_total_boots`
    mappings.
- **Sharded corpus identity, undecodable delta handling, owner-scoped stimulus cancellation, `tardigrade check` corpus preflight, and ancestor cgroup memory limits:**
  - Excluded `corpus.output_path` from `_state_search_shard_inputs()` campaign
    digests alongside `corpus.path` and `base_profile` so shards written for
    different output directories share one `campaign_sha256` and publish
    together under `tardigrade corpus publish-shard --siblings`, and documented
    the campaign identity inputs in `docs/chain-corpus.md`.
  - Added optional hashable `owner=` to `StimulusAPI.queue_frame()`,
    `queue_exchange()`, and `cancel_pending()` (recorded on frames,
    cancellation events, and `status()` exchange entries, and preserved across
    snapshot save/restore) so helpers can withdraw only their own pending
    exchanges across boots without cancelling other scripts' frames.
  - Converted `UnicodeDecodeError` to `ChainCorpusError` in `load_delta()` (and
    `load_key_chain_spec()`) so undecodable sibling deltas are recorded in
    `skipped_siblings` with `reason: invalid_delta` instead of aborting
    `publish-shard --siblings`, and undecodable primary deltas emit a refused
    `--summary` with rule `invalid_delta` in `publish-shard` and `merge`.
  - Added `--require-complete-state-search` and `--allow-empty-corpus` to
    `tardigrade check` and `audit_bootloader.check_profile()` so callers can
    catch audit-start empty-corpus refusals before deleting prior shard deltas
    or launching Renode.
  - Updated `scripts/memory_telemetry.py` to walk visible cgroup v2 ancestors
    to the cgroup root and apply the tightest bounded `memory.max` (recording
    `cgroup_memory_max_ancestor:<path>` when a strict ancestor supplies the
    limit while preserving single-directory behavior for explicit
    `TARDIGRADE_CGROUP_DIR`), and documented cgroup namespace behavior in
    `docs/performance-tuning.md`.
- **Profile schema single source of truth, generated key reference, and docs YAML verification:**
  - Added `scripts/profile_schema.py` holding canonical key, type, default,
    condition, alias, and raw-reader metadata for every profile section;
    derived `scripts/profile_loader.py` strict key tables (dropping the
    internal `rc_injection_config_explicit` flag and accepting `license` /
    `license_spdx` at top level, `bootloader`, and `target_source`, plus
    `target_source.build_command`) and `scripts/export_repro.py` license
    lookup paths from it, and named the accepted license keys in
    `docs/installed-command.md`.
  - Added `scripts/generate_profile_reference.py` (`--write` / `--check`) to
    generate and verify the complete profile key reference appendix in
    `docs/writing-profiles.md`, fixed documented-but-refused dotted keys
    (`read_fault_config.target_regions`, `bootloader_region`,
    `writeback.barriers`), and added `tests/test_profile_schema_and_docs_lint.py`
    to verify reference freshness, key-table coverage, exporter license-key
    loading, and backticked dotted profile keys across `docs/*.md`.
  - Fixed broken and incomplete YAML examples across `docs/writing-profiles.md`,
    `docs/performance-tuning.md`, and `docs/rustboot-target.md`, documented
    per-component `multi_component.components[].flash_backend` and inheritance,
    annotated deliberate partial/non-profile YAML snippets with explicit
    `docs-test:` markers, and added `tests/test_docs_yaml_examples.py` to load
    every profile YAML block across `docs/*.md` under both `strict=True` and
    `validate_runtime=True`.
- **Profile scalar typing, defaults, and conditional-block validation:**
  - Routed scalar profile keys through typed parsers (`_parse_int`, `_parse_seed`,
    `_parse_probability`, `_parse_positive_duration_str`, `_parse_non_empty_str`)
    and wrapped `HeuristicConfig` / `FaultDistributionConfig` / `FaultSweepConfig`
    range `ValueError`s into `ProfileError` so wrong-typed scalars (including
    booleans, non-integral floats, and list-typed slot criteria) always raise
    `ProfileError` instead of `TypeError`/`ValueError` or silent coercion.
  - Refused unknown `fault_sweep.reset_mode` and `fault_sweep.mode` values,
    empty `{}` mappings for `fault_handler_early_stop`/`stimulus_early_stop`/
    `workers`, invalid `partial_staging.*` fields at load time, non-boolean
    `skip_self_test`, out-of-range seeds outside `0..0xFFFFFFFF`, undeclared
    `success_criteria.expected_image`, and explicit
    `include_erase_fault_points: false` contradicting erase-first chains, typed
    pairs, or erase `points`; fixed `image_hash_slot: any` digest target-slot
    resolution to cover every declared slot, required `flash_backend` under
    pre-run `validate_runtime=True` on platforms with fault-injection backends,
    and documented derived defaults in `docs/writing-profiles.md`.
  - Unified conditional `fault_sweep` block checks (`read_fault_config`,
    `instruction_skip_config`, `i2c_fault_config`, `rc_injection_config`,
    `timed_bit_corruption_config`, `nvs_corruption`, `fault_distribution`, and
    `max_heuristic_points`) to warn once on default loads and raise `ProfileError`
    under strict validation when their enabling fault type or strategy is absent,
    extended `check_fault_platform_compatibility()` across `phase2_fault`,
    `hook_fault`, and `metadata_fault` fault-type lists, and built erase-support
    error text from the platform's actual backend peripheral type.
- **Profile validation (`shard_partition`, `evaluation_mode`, `invariant_config`, `writeback.barriers`):**
  - `state_search.shard_partition` now defaults to `state_identity` only when
    absent and refuses present falsy/empty/non-string values (`""`, `null`, `0`,
    `false`) with `ProfileError`.
  - `fault_sweep.evaluation_mode` is now parsed, case-normalized, and validated
    once (`execute` or `state`, refusing unknown values such as `banana` or
    `exec` and empty/non-string values) before any execute-only or platform
    compatibility checks run, unifying default/strict/component mode checks.
  - Added strict built-in key validation for `invariant_config` (when
    `invariant_providers` is empty), load-time shape validation and required
    config enforcement for `atomic_state_groups` and `monotonic_state_fields`,
    and load-time validation and ELF symbol resolution for
    `fault_sweep.writeback.barriers[]` (`{address}` or `{symbol}`).
- **Chain-corpus replay preflight and resolution accuracy:**
  - `state_search.replay_only: true` (and `--replay-only`) now refuses a
    configured corpus whose active entry count (after importing `seed_chains`)
    is zero at audit start before calibration unless `--allow-empty-corpus` is
    passed, without requiring `--require-complete-state-search`.
  - `TraceKeys.resolve()` (`scripts/chain_keys.py`) now computes `differences`
    from what actually changed between the recorded key and observed operation:
    unchanged cuts whose operation group grew/shrank report
    `differences: [group_size]` instead of `[occurrence]`, and per-chain
    occurrence shifts at the same call chain and global occurrence (e.g.
    `[A, A]` -> `[B, A]`) report `differences: [call_chain_occurrence]` instead
    of `[call_chain]`; `docs/chain-corpus.md` documents every `(status, differences)`
    pair.
- **Corpus CLI (`ids`, `publish-shard`) and keyed stimulus callback docs:**
  - `tardigrade corpus ids --keys` now accepts inline YAML/JSON key lists in
    addition to file paths and can be repeated to compute multiple chain IDs in
    one call (emitting a JSON list in argument order under `--json` when more
    than one `--keys` is given, while preserving a single JSON object for one
    `--keys`); `tardigrade corpus ids` also accepts `--seed-chain` without
    `--corpus` to inventory first-run seed chains while keeping missing
    `--corpus` paths an error.
  - `tardigrade corpus publish-shard` summaries now record output-relative
    `output_before` and `new_in_output` (`discoveries` minus `output_before`),
    plus per-sibling `siblings` entries (`path`, `shard_index`, `discoveries`,
    `new_in_output`, `already_in_output`) when `--siblings` is passed, and
    `docs/chain-corpus.md` documents the difference between base-relative
    `discoveries` and `new_in_output`.
  - Documented `stimulus.on_boot(callback, key=None)` and
    `stimulus.on_reset(callback, key=None)` replacement, `CallbackHandle.remove()`,
    and snapshot preservation semantics with a shared setup/hook helper example
    in `docs/writing-profiles.md`.
- **Ownership verdict explanation and cleaner reports:**
  - `docs/getting-started.md` now explains `— whole-device layout not assessed`,
    how `ownership_manifest_complete: true` asserts whole-device coverage, and
    the other verdict suffixes; HTML reports (`scripts/render_results_html.py`)
    link `"whole-device layout not assessed"` in the verdict directly to the
    durable-memory ownership panel.
  - Audit and merged reports now emit `rc_injection_config` only when
    `rc_injection_config` is explicitly configured, `rc_injection` /
    `driver_error` is enabled in `fault_types`, or row telemetry is present;
    runtime rows emit ESP-IDF `otadata_*` / `otadata_expect_*` signals only
    when `success_criteria.otadata_expect` is configured; and clause evidence
    sections (`scripts/clause_evidence.py`) record and render explicit
    `omission_reasons` explaining why returned points were omitted.
- Robot Framework failure messages (`robot_output.xml` / `output.xml` `FAIL`
  lines) are now extracted and printed directly in infrastructure failure
  diagnostics (`scripts/process_cleanup.py`, `scripts/renode_runner.py`,
  `scripts/audit_session.py`, `scripts/concurrent_state_search.py`), and
  infrastructure failures preserve non-transient run logs under
  `results/audit_runs/` and print the saved path.
- `SIGINT`, `SIGTERM`, and `tardigrade audit --timeout` now track and
  terminate spawned Renode child process groups (`SIGTERM` -> grace ->
  `SIGKILL`), clean up temporary audit directories, and print a single clean
  interrupt line instead of a `KeyboardInterrupt` traceback.
- `ProfileError` (and runtime mode/platform compatibility errors) now print a
  single `PROFILE ERROR: <message>` line to stderr with exit status 2 and no
  traceback unless `--debug` is passed; `scripts/audit_bootloader.py` now
  prints concise `Verdict:` and `Report:` lines to stdout by default instead
  of dumping summary JSON (opt in with `--summary-json`).
- **GitHub Action default, sweep estimates, and documented command fixes:**
  - `action.yml` now defaults `quick` to `"false"` so copying the `README.md`
    CI snippet runs a full audit rather than a 3-point `--quick` smoke test;
    `README.md` and `docs/github-action.md` both reflect the `quick: false`
    default.
  - `scripts/sweep.py` (`format_duration_estimate`) now formats sweep duration
    estimates in human-readable units (`s`, `m`, `h`, `d`) and warns on stderr
    when the estimated wall time exceeds 1 hour; `docs/getting-started.md` now
    uses a bounded minutes-scale sweep example (`--workers 2 --fault-start 0 --fault-end 40`)
    and removes the incorrect claim that state mode runs a heuristic sweep.
  - Added `--output` to every documented `scripts/audit_bootloader.py` command
    in `docs/writing-profiles.md` and `docs/how-it-works.md`, updated the
    scenario example in `docs/writing-profiles.md` to `schema_version: 1`
    with `base_profile` / `profile_overrides`, replaced the broken
    `tardigrade:latest` Docker command with a valid repository-built image
    command with checkout mount and `--output`, and corrected
    `fault_sweep.heuristic_config` to `fault_sweep.heuristic` in
    `docs/writing-profiles.md` and `docs/powerloss-benchmark.md`.
  - Extended `scripts/check_changelog_cli.py` (`--check-integrity`, enabled in
    `.github/workflows/ci.yml`) to verify that every backticked repository
    path in `CHANGELOG.md` exists and every `tardigrade` subcommand appears in
    `CHANGELOG.md`.
- **Evaluation mode default, banner, and multi-slot refusal:** Profiles that
  omit `fault_sweep.evaluation_mode` now default to `execute` on executable
  platforms and `state` only on pure-NVMemory/OTP platforms (including
  `platforms/cortex_m0_otp.repl`, which is now also rejected in `execute`
  mode); `evaluation_mode: state` refuses multi-slot (`>2` slots) layouts; and
  `scripts/audit_bootloader.py` prints the resolved evaluation mode and its
  meaning in the run banner. Updated `docs/getting-started.md`,
  `docs/writing-profiles.md` (`max_writes: auto` in state mode, platform
  tables with `Execute mode` and `flash_backend` columns and test-only
  fixtures removed, and `Examples to study` replacing failing
  `profiles/nxboot_style_update.yaml` with CI-verified examples), and removed
  ineffective `image_hash` declarations from state-mode tracked profiles so
  every tracked profile loads without warnings.
- **Chain corpus DWARF warning, CLI ergonomics, and artifact hygiene:**
  - Configured chain-corpus runs now record
    `summary.chain_corpus.candidates_without_keys` and emit a stderr warning
    when discovery candidates are dropped for lacking DWARF call-context keys
    (e.g. stripped ELFs built without `-g`); `docs/chain-corpus.md` documents
    the DWARF requirement.
  - `tardigrade corpus ids --corpus` now fails with exit code 2 when the
    specified corpus file does not exist instead of reporting 0 entries;
    `tardigrade corpus merge` without `--profile` now defaults `--output` to
    `--working` (matching `publish-shard`); `corpus merge` and `publish-shard`
    accept either a base profile (`shard_count: 1`, inferring shard count from
    delta provenance) or a shard overlay profile; `tardigrade corpus publish-shard`
    and `tardigrade merge-state-search` print a one-line summary on success;
    and `docs/chain-corpus.md` documents `--working`/`--profile` for
    `--siblings`, base-profile shard inference, and the exact refusal line
    format.
  - State-search audits now remove `<name>.partial.json` once the final report
    is written and remove `<name>.checkpoint.json` (and its journal) when the
    search completes normally (retaining the checkpoint when stopped early or
    when `--keep-run-artifacts` is passed), and atomic corpus, delta, summary,
    and rejudged report writes honor the process umask instead of forcing mode
    `0600`.
- **Rejudge exit status, verdict punctuation, and diagnostic accuracy:**
  - `tardigrade report --rejudge` now prints the rejudged verdict line to
    stdout and exits `1` when the verdict does not start with `PASS` (keeping
    exit `0` on `PASS` and exit `2` on refusals); policy and chain-corpus
    `FAIL` verdicts now use `—` consistently across audits, `merge-state-search`,
    and `--rejudge`.
  - Calibration's zero-NVM-operation warning now lists the real likely causes
    (`flash_backend` mismatch, no update triggered, wrong `bootloader.entry`)
    instead of calling the bootloader "stateless"; `--point-budget-s` timeout
    warnings now name `--point-budget-s` instead of `run_duration`; incomplete
    state-search coverage verdicts append `stopped_reason` and the profile
    option that raises the limit; control `hard_fault` diagnostics and verdicts
    name the triggering execution/fault signal; and `docs/getting-started.md`'s
    "Common issues" headings match the strings actually printed by the tool.
- **Refusal — unknown profile fields by default:** `load_profile()` now rejects
  unknown top-level, nested, and list-item profile keys by default (not only
  under `--strict-profile`) and suggests the closest known field name via
  `did you mean '...'?`. Strict-only asset path containment and observable
  success-criteria requirements remain opt-in via `--strict-profile` /
  `strict_validation: true`.
- **Refusal — pre-Renode input, `.repl`, slot, and fault-type compatibility
  checks:** `load_profile()` now validates `success_criteria` /
  `success_criteria_overrides` slot names against `memory.slots` and checks
  configured `fault_types` against the platform `.repl`'s peripherals
  (`OTPMemory`, `I2CFaultProxy`, `GenericNvmController`, and erase capability),
  refusing at load when every configured fault type is unsupported on the
  platform and surfacing dropped fault types in `summary.runtime_sweep.dropped_fault_types`
  and the verdict warning when some fault types still run. Before launching
  Renode, `scripts/audit_bootloader.py` also resolves all declared input paths
  (listing every candidate checked), validates `flash_backend` against the
  platform `.repl` (listing supported fault-backend peripherals), and verifies
  declared `memory.slots` lie within platform memory regions (`scripts/platform_repl.py`).
- `pyproject.toml` now pins `robotframework==6.1` (and constrains
  `robotframework-retryfailed>=0.2.0,<0.3` and `telnetlib3>=2.0,<2.1`) to
  match Renode 1.17.1's Robot Framework listeners instead of installing
  Robot Framework 7.x, and `requirements-renode-constraints.txt` includes
  `robotframework==6.1`.
- `tardigrade doctor` now verifies that `psutil` and the `robotframework`
  version pinned by the detected Renode 1.17.1 (`<renode>/tests/requirements.txt`,
  default `6.1`) import cleanly in the active Python environment, failing
  with install/fix commands when missing or mismatched; `doctor` and `./demo`
  point missing-Renode errors at `docs/getting-started.md#install-renode`,
  which now documents the pinned Renode 1.17.1 URL, SHA-256, and venv
  installation.
- Installed `tardigrade` subcommands (`audit`, `corpus`, `export-repro`,
  `debug`, and `report --rejudge`) now share one project-root rule
  (`--repo-root` if given, else project root inferred from `--profile`, else
  the current working directory) and never write user state (such as new
  `corpus.path` files or `--keep-run-artifacts`) inside `site-packages`,
  while falling back to packaged read-only assets when resolving existing
  built-in platforms/targets. `pyproject.toml` now bundles `LICENSE` and
  `THIRD_PARTY_NOTICES.md` in `tardigrade.runtime` so installed
  `tardigrade export-repro` includes them, and `working_base` corpus
  refusals print once naming both the working corpus and delta path(s).
- `tardigrade audit --help` now lists all forwarded `audit_bootloader.py`
  options with descriptions, `--workers` help text accurately states
  `(default: the profile's workers, else 1)`, `--keep-run-artifacts` has
  help text, and `tardigrade audit --timeout` no longer sets
  `OTA_RENODE_POINT_TIMEOUT_S` (leaving per-point timeouts decoupled from
  the overall audit wall-clock timeout).
- `./demo --docker` and `tardigrade demo` now render both HTML reports
  (`naive_bare_copy.html` and `demo_mcuboot_offset_upgrade.html`) alongside
  JSON reports and print their paths; Docker-mode summaries omit the host-only
  `scripts/render_results_html.py` command and installed-CLI runs print
  `tardigrade report --input <report.json> --output <report.html>`.
- **Refusal — abbreviated CLI flags (`allow_abbrev=False`):** `tardigrade`
  (`tardigrade/cli.py`) and `scripts/audit_bootloader.py` disable `argparse`
  prefix abbreviation and refuse abbreviated flags cleanly instead of matching
  an unrelated option.
- **Refusal — non-finite and invalid timeout/budget settings:**
  `--point-budget-s`, `--control-budget-s`, `--sweep-deadline-s`,
  `--sweep-deadline-reserve-s`, `--progress-stall-timeout-s`, their environment
  variables (`OTA_RENODE_POINT_TIMEOUT_S`, `OTA_RENODE_CONTROL_TIMEOUT_S`,
  `OTA_SWEEP_DEADLINE_S`, `OTA_SWEEP_DEADLINE_RESERVE_S`,
  `OTA_PROGRESS_STALL_TIMEOUT_S`), and `fault_sweep.progress_stall_timeout_s`
  refuse non-finite values (`nan`, `inf`, `-inf`), positive-only budgets refuse
  `<= 0`, and `--sweep-deadline-reserve-s` refuses `< 0` with a usage or config
  error naming the setting.
- **Refusal — `--sweep-deadline-reserve-s` at or above `--sweep-deadline-s`:**
  whenever the effective reserve (`--sweep-deadline-reserve-s` /
  `OTA_SWEEP_DEADLINE_RESERVE_S`, default `30s`) is greater than or equal to the
  effective sweep deadline (`--sweep-deadline-s` / `OTA_SWEEP_DEADLINE_S`),
  `scripts/audit_bootloader.py` refuses the run at startup before calibration
  runs, exiting with a usage error naming both flags and both values.
- **Clean control decoupled from `--point-budget-s`:** `--point-budget-s`
  (`OTA_RENODE_POINT_TIMEOUT_S`) no longer bounds the clean control boot, which
  is now bounded separately by `--control-budget-s`
  (`OTA_RENODE_CONTROL_TIMEOUT_S`) or a calibration-derived limit with margin
  when `--point-budget-s` is set without an explicit control budget; clean
  control failures write `report.json` with `verdict_status: "error"` naming the
  failure and budget and exit non-zero cleanly without a traceback.
- **Refusal — empty chain corpus before calibration under
  `--require-complete-state-search`:** when `--require-complete-state-search` is
  set without `--allow-empty-corpus` and a configured chain corpus is missing or
  contains zero active entries, `scripts/audit_bootloader.py` refuses the run
  before calibration starts.
- **Refusal — one replay record per active corpus entry on replaying shards:**
  on shards responsible for replaying the chain corpus, `chain_corpus`
  publication (`tardigrade corpus publish-shard` / `merge`),
  `scripts/merge_state_search.py`, and `--require-complete-state-search` refuse
  runs where any active corpus entry has `0` (missing, `missing_replay_record`)
  or more than `1` (duplicate, tracked in `entry_cut_counts`) replay records;
  `--require-complete-state-search` also refuses nonzero
  `summary.chain_corpus.entries_approximate` or `entries_not_found`.
- **Refusal — stricter corpus replay and shard publication checks:**
  `state_search.corpus.error_on_deferred` now defaults to `true` under
  `replay_only` (`--replay-only`), refusing `plan_requires_recovery_trace` and
  incomplete replay records during publication; shard publication refuses
  `.shard-N.delta.yaml` filenames that disagree with `provenance.shard_index`,
  refuses `publish-shard --siblings` when given more than one input delta or
  incompatible sibling deltas, writes the output corpus before `--summary`
  (emitting `status: "refused"` on `OSError` or concurrent working-corpus
  modification), removes stale `.rejected.yaml` on clean write, and unlinks
  stale `report.json` at run start.
- **Refusal — unauthenticated `--reuse-calibration` caches:** local calibration
  caches are authenticated with a per-user private HMAC companion
  (`TARDIGRADE_CALIBRATION_HMAC_KEY_FILE`) and refused when tampered or
  unauthenticated unless `--reuse-calibration-sha256` matches,
  `--trust-unsigned-calibration-cache` is passed, or
  `--recalibrate-on-unauthenticated-cache` is passed (which discards
  unauthenticated caches and recalibrates without overriding
  `--reuse-calibration-sha256`; passing `--recalibrate-on-unauthenticated-cache`
  without `--reuse-calibration` is refused). Calibration cache keys are now
  scoped strictly to calibration-affecting inputs.
- **Refusal — explicit `determinism_preflight: 0` with requiring features:**
  explicitly setting `state_search.determinism_preflight: 0` when
  `read_set_reuse` or `recovery_coverage` is enabled now raises `ProfileError`
  naming the requiring feature instead of silently overriding it to `1`
  (omitting it still auto-enables `1`, and `plan_only` / `replay_only` no longer
  run surprise preflight boots). Explicit `fault_sweep.calibration_time_slice`
  is now honored in Calibration Phase 1 even when `calibration_stop` is omitted.
- **Refusal — follow-up boot cycle timeouts fail closed by default:**
  unresolved timeouts on follow-up `boot_cycles` after a passing cycle 0 now
  mark the row unverified (`verified: false`, `status: "infrastructure_failure"`,
  `error_kind: "followup_timeout"`), count toward `timeout_points`, and fail the
  verdict instead of reporting passing `cut_and_judged`, unless explicitly opted
  in via `expect.allow_followup_timeout` or
  `fault_sweep.allow_followup_timeout`.
- **Refusal — configured trace-replay live cross-checks enforced:** whenever
  trace replay runs or any cross-check result exists, every selected cross-check
  cut must record `checked: true` and match (including interrupted write/erase
  offset, width, intended value, and erase size, failing closed with
  `interrupted_operation_diverged`), failing the verdict with
  `trace_replay_cross_check_missing`,
  `trace_replay_cross_check_point_budget_exceeded`, or
  `trace_replay_cross_check_deadline_exceeded` otherwise. Under default interval
  selection, sampled sweeps with planned cuts after index `0` automatically
  include the final planned cut `> 0` when none matches `cut_index % every == 0`.
- **Refusal — partial checkpoint prefixes rejected as complete state-search
  results on timeout:** `load_partial_batch_checkpoint()` now refuses partial
  checkpoint prefixes for recovery state search (`rs`) batches on timeout so an
  interrupted search is never reported as complete (complete validated batch
  result files are still recovered via `load_complete_batch_result_file()`).
- **Refusal — `semantic_assertions.all_cycles` requires complete distinct
  `boot_cycles`:** when `semantic_assertions.all_cycles` is evaluated with
  `fault_sweep.boot_cycles >= 2` (or `all_cycles.min_cycles >= 2`), missing,
  empty, truncated, malformed, or duplicate `boot_cycles` records now fail
  closed with `semantic_observation_failures` instead of falling back to
  top-level state.
- **Refusal — missing per-cycle `stimulus_status` and producer errors in
  `stimulus_completion`:** non-skipped boot cycles that omit `stimulus_status`
  when presence or `require_exchanges` rules apply now fail closed with
  `missing_stimulus_status`, and `stimulus.fail_exchange()` /
  `StimulusExchangeFailure` from callable frame producers fail closed with their
  reported reason.
- **Refusal — follow-up skip checks Phase-2 `recovery_writes` and fails closed
  when absent:** `fault_sweep.skip_followup_on_terminal_fault` now evaluates
  Phase-2 `recovery_writes` rather than Phase-1 `actual_writes` and treats
  absent `recovery_writes` fail-closed as non-zero so follow-up cycles are not
  skipped.
- **Refusal — invalid worker-sizing profiles, CLI conflicts, and zero evaluated
  fault kinds:** `max_workers` outside `1..64`, `max_workers` paired with
  explicit integer `workers` or disabled `state_search`, conflicting inline and
  sibling `workers` keys, or out-of-range `worker_memory_headroom` /
  `worker_memory_growth_factor` raise `ProfileError`; CLI startup refuses
  `--workers` outside `1..64` (other than `profile`/`auto`), invalid
  `--shard-count`/`--shard-index` bounds, `--replay-only` combined with
  `--plan-only`, `--output` colliding with `--corpus-output`, invalid
  `tardigrade report --rejudge` flag combinations (`--rejudge` with
  `--markdown-summary`, missing `--profile`/`--output`, or `!= 1` report path),
  and invalid `tardigrade corpus ids` combinations (neither or both of
  `--keys`/`--corpus`, non-positive `--prefix`, or `--seed-chain` without
  `--corpus`); `fault_sweep.require_evaluated_points_per_kind` fails the verdict
  when any configured fault kind has zero evaluated points.
- **Refusal — cgroup OOM kills classified as worker infrastructure failures:**
  worker `SIGKILL` exits coinciding with a cgroup v2 `memory.events` `oom_kill`
  increment fail closed as `error_kind: "worker_oom_kill"`
  (`security_aggregate.status: "INCONCLUSIVE"`), never as a security finding or
  unclassified crash.
- **Memory-aware `workers: auto` and single-counted reused worker 0 on
  `host_available`:** `workers: auto` now caps workers to
  `min(base, floor(limit * headroom / adjusted_per_worker_peak))` from cgroup v2
  `memory.max` or host available memory and logs warnings on capping or explicit
  worker overruns. Without a bounded cgroup `memory.max`, when the open
  calibration `PersistentAuditSession` is reused as worker 0 for a recovery
  state search, host-available worker sizing now adds that session's live
  process-tree resident memory (`reused_worker_resident_bytes`) to the available
  figure before dividing (naming it in capping/overrun warnings) so worker 0 is
  budgeted once rather than twice, matching bounded `memory.max`.
- **Profile derivation, execution, and report compaction defaults:**
  `state_search.address_ranges` defaults from `memory.persistent_ranges` and
  erase fault-point settings auto-derive when `fault_sweep.fault_types` requests
  `interrupted_erase`; `driver_functions` frames are stripped from chain keys by
  default (`state_search.chain_keys.strip_driver_functions: false` opts out);
  `chain_corpus.result_signature` includes sorted `affected_paths`;
  `PersistentAuditSession` reuse extends to ordinary execute-mode sweeps and
  `plan_only`/`replay_only` state searches; peripheral C# sources compile only
  needed files in one cached batch per work directory; peer state-search worker
  startup overlaps with preflight/early exploration and independent chain corpus
  replay dispatches across all ready workers; `collect_mram_fault_evidence()`
  omits O(N) `write_trace` and `erase_trace` prefix arrays by default
  (`TARDIGRADE_EMBED_EVIDENCE_WRITE_TRACE` opts in);
  `failure_explanation.state_comparison.ranges` is bounded to 64 runs / 64-byte
  hex previews and omitted from `summary.runtime_sweep.failures`; sampled
  `first_cut_states` in reports drops the duplicate `selected_representatives`
  copy and restricts tables to executed cuts unless `--full-first-cut-states` is
  set; `base_profile` path metadata is excluded from profile digests;
  `CustomMemoryFaultTracker` raises synchronous `BusAccessException` on
  uncorrectable reads by default (`RaiseBusErrorOnUncorrectableRead: false` opts
  out) and binds read hooks only when active consumers exist; `verify_bundle()`
  compares structured custom invariant evidence; PyYAML uses `CSafeLoader` /
  `CSafeDumper` when libyaml is available; `pyproject.toml` relaxes exact `==`
  dependency pins to compatible ranges; and heavy MCUboot OSS state-search
  profiles default to `state_search.workers: 2`.
- `scripts/self_test.py` now supports `--jobs N` to evaluate multiple profiles
  concurrently (longest-estimated-cost-first while preserving deterministic
  output ordering), and GitHub Actions CI runs `ci/self-test` with `--jobs 2`
  and caches verified Renode archives, the pinned Arm GNU toolchain, and pip
  wheels across workflow jobs.
- Single-worker (`workers: 1`) execute-mode state-search audits reuse one
  persistent Renode process (`PersistentAuditSession`) across calibration,
  clean control (with hash bypass disabled and fail-closed control validation
  before fault dispatch), and state search, avoiding redundant `.NET`/Renode
  cold starts, `extra_peripherals` compilations, and multi-phase setup reruns.
- Periodic state-search checkpoints write append-only incremental deltas
  (`IncrementalCheckpointWriter`, reusing a persistent `SnapshotWriter` so
  already-encoded NVM chunks, result rows, and recovery traces are never
  re-serialized inside IronPython) and compact cleanly into a canonical
  version-1 JSON checkpoint on the CPython host after the sweep finishes, while
  keeping uncompacted crash-interrupted journals directly resumable.
- Recovery-search corpus replay suppresses unused recovery-trace capture and
  export on terminal cuts (`depth == max_cuts` when not needed for deeper
  entries or `best_first` shallow promotion) and deduplicates shared
  intermediate `(state_identity, prefix_chain)` boots once determinism
  preflight has passed, reporting saved prefix boots under
  `recovery_state_search.corpus.prefix_boots_reused`.
- CI now runs `pytest` across four duration-balanced shards, splits
  `renode-tests` between peripheral suites and repro-bundle verification, and
  splits `runtime-self-update-e2e` between reset-gated/MRAM campaigns and
  reset-entry debug coverage.
- Reference-derived atomicity checks now validate their reference contract on
  control rows, cover every non-fault setup phase and control boot cycle,
  record real control fault-entry telemetry, accept probe-selected or
  regex-extracted expected-fault PCs, reject forbidden reference leaves,
  constrain recovered fault records by regex, and retain category-specific
  findings when a row violates more than one atomicity class.
- Successful recovery-state live cross-checks stop after proving the exact
  persistent state, leaving the explorer's computed-state result as the
  authoritative verdict. Unreached cuts still execute a live recovery boot to
  retain their diagnostic outcome and fault class.
- Sharded power-loss benchmarks reuse one atomically published calibration
  while retaining each shard's control and assigned recovery search. Their
  disposable repositories omit known generated caches and audit artifacts,
  reducing startup work without changing tracked benchmark inputs.
- Writeback reconstruction uses constant-time FIFO eviction, and an active
  immutable calibration trace is width-validated once instead of being scanned
  and copied again for every fault point.
- Fixed-width fast-flash writeback reconstruction replays FIFO eviction,
  barriers, and erases in the native engine after exact CSV/binary provenance
  validation. Mixed-width and unsupported traces retain the Python path, while
  native failures abort the point as infrastructure errors without retrying a
  partially rebuilt image.
- Self-test CI uses fresh per-profile timings to keep five shards within one
  default profile cost of each other, records elapsed seconds in each result,
  and avoids running CI and action validation twice for pull-request branch
  pushes.
- NuttX nxboot power-loss campaigns now sample the calibrated program and
  erase plan with `--max-cuts` instead of deriving a stride from a fixed write
  estimate. All NuttX canaries record the tested revision, retain isolated run
  artifacts, and enforce their existing 900-second point budget through the
  runner; bit-corruption and instruction-skip legs retain their selector-specific
  stride behavior.
- Report mapping validation requires `fastjsonschema==2.21.2`. Update existing
  environments with `python -m pip install -r requirements.txt`.
- Remove the license-certification CI check and its per-file source inventory.
- The weekly MCUboot HEAD bypass canary for swap-move revert on nRF52 no
  longer runs the payload-corrupting non-power types `bit_corruption`,
  `silent_write_failure`, `write_disturb`, `wear_leveling_corruption`, and
  `write_rejection` (on `NRF52NVMC` it keeps the old word and reports
  success). With `bootutil_img_validate` bypassed, their outcomes are
  artifacts: MCUboot jumps to an image real MCUboot refuses. The profile is
  renamed from `mcuboot_head_move_nrf52_revert_full_fault_coverage` to
  `mcuboot_head_move_nrf52_revert_power_and_controller_faults` and keeps the
  `move-nrf52-revert` slug. The five types now run weekly with validation on
  in `mcuboot_head_move_nrf52_revert_full_fault_coverage_nohashbypass`, added
  to `.github/workflows/mcuboot-head-zero-day.yml` as
  `move-nrf52-revert-nohashbypass` and to `scripts/zero_day_results.py`.
  Artifacts that carry the old profile name still render in the
  `move-nrf52-revert` column.
- A `driver_error` point that reached firmware as a software return code
  (`rc_injection_model: software_return_code`, the `NRF52NVMC` and
  `STM32F4FastFlash` path) is now classified as an `rc_injection` point is.
  Under the default `rc_injection_config.severity_model: security`, a
  fail-closed availability outcome is dismissed as `dos_only`
  (`rc_injection_fail_closed`); under `availability` it stays a finding and a
  brick. A status-flag `driver_error`, or one where the return hook did not
  apply, keeps its earlier classification. This changes `g` counts in
  `mcuboot_head_move_nrf52_revert_power_and_controller_faults`,
  `mcuboot_head_move_nrf52_revert_full_fault_coverage_nohashbypass`, and the
  two `mcuboot_head_move_stm32f4_revert_driver_error` profiles. On MCUboot HEAD
  the move-nrf52-revert `g` points at the final `image_ok` write and, with
  validation on, at the payload midpoint are no longer bricks.
- Multi-fault stages now run as their own fault types instead of all as power
  loss. Each stage takes the fault type of the single-fault result that
  selected its point (`mf:5@b:30@e` is a bit corruption at write 5, then an
  interrupted erase at erase 30 of the recovery boot; a bare index stays power
  loss). Stages support `power_loss`, `bit_corruption`,
  `silent_write_failure`, `driver_error`, `rc_injection`, `write_disturb`,
  `wear_leveling_corruption`, `write_rejection`, `interrupted_erase`,
  `multi_sector_atomicity`, and `read_bit_flip`. A stage the backend cannot
  apply, or whose type multi-fault does not support, fails its sequence as an
  `infra_error` that names the stage and type. Each result's
  `per_fault_states` and each finding's `fault_stages` record every stage's
  fault type and outcome. A point that single-fault runs of several types
  flagged yields one sequence per type combination, capped at `max_pairs`.
  Explicit `sequences` remain power loss, and stage-relative retargeting
  applies only to all-power-loss sequences.
- Re-enabled all four MCUboot PR #2214 swap-offset differential profiles
  (`mcuboot_pr2214_offset_{broken,fixed}.yaml` and
  `mcuboot_pr2214_offset_geom_{broken,fixed}.yaml`) as strict regression
  self-tests in `scripts/self_test_runtime_manifest.json`, regenerated their
  boundary-hitting staging binaries (`swap_size=0x74000` on nRF52840 sector+1
  and `swap_size=0x8000` on mirrored-bank STM32F429) with `imgtool verify`
  enabled for both scopes, and added boundary-drift regression tests modeling
  `find_last_idx` at `429e2fea` versus `90fd59d2`.
- `load_profile` accepts an optional `strict_root` directory boundary for strict
  `base_profile` resolution, permits `..` segments in relative `base_profile`
  paths when the resolved target remains inside that boundary, and
  `audit_bootloader.py` forwards `--repo-root` as `strict_root` when `--repo-root`
  is explicitly passed.
- Fast and direct-MRAM recovery boots now derive the initial SP and PC from a
  restored faulted vector table when it resides in the backend array, exposing
  interrupted vector writes as boot failures instead of retaining clean-ELF
  register values. An all-zero restored vector pair leaves the core halted.
- GitHub Action results now separate assertion status from security status and
  require an explicit regression mode for known-vulnerable profiles.
- Runtime reports include richer fault classification, probe evidence, and
  security-state diagnostics.
- Calibration exports preserve write widths. Writeback preflight rejects
  malformed or invalid traces; valid traces whose widths are unsupported by the
  fixed-width native replay use the width-aware path.
- Writeback replay refuses backends that explicitly declare non-operation-accurate
  write traces instead of reconstructing durability from address differences.
- MCUboot HEAD swap-scratch validation uses mirrored STM32F429 bank geometry
  and dedicated signed slot images.
- Recovery-boot wall-clock budgets are profile-configurable and remain
  distinct from emulated-time stall detection.
- Optional selector coverage no longer makes unrelated campaigns incomplete;
  explicitly configured selectors remain fail-closed.
- Renode-test receives the configured Robot timeout so healthy long-running
  controls are not terminated by its shorter default suite timeout.
- The README states that MCUboot PR #2199 is detected by the control-boot
  state probe rather than by a fault point, documents the four retained MCUboot
  PR differentials and the removal of the PR #1597, PR #2205, and PR #2206
  pairs, and lists which fault types run against real upstream firmware.

### Fixed

- No-boot `postmortem_partition_dump` evidence tests bytes against the owning
  storage's erase value. `erase_fill`, `erase_fill_source` and
  `erase_fill_regions` state the value and whether it came from the model,
  profile or backend default. `all_erased`, `all_erased_count`,
  `non_erased_count` and `status_non_erased_count` replace the literal-`0xFF`
  predicates. Trailer `copy_done_state` and `image_ok_state` distinguish
  erased, set and invalid flag bytes using MCUboot's erase rule. Snapshot
  sector totals and trailer status counts compared character bytes with
  integer `0xFF`, so NOR dumps reported no erased sectors and a full status
  count. Normalized byte comparisons report erased sectors and zero status
  bytes for blank NOR storage.

- Bound no-boot slot sector summaries to 512 `runs` in place of `map`,
  `erased_indices` and `non_erased_indices`, and remove `geometry_regions`
  from the slot summary. Exact `count`, `all_ff_count`
  and `non_ff_count` totals cover every sector; `run_count` and
  `runs_truncated` distinguish complete evidence from a prefix. The names
  describe the `0xFF` test, including on zero-erased MRAM
  ([postmortem evidence](docs/writing-profiles.md)).
- Use the run's resolved page size for write-back buffering and reconstruction,
  sector evidence, replay erase fallbacks and page-scoped corruption, staging
  offset-header probes, and calibration erase exports. Address-specific
  operations and trailer boundaries use declared regions first, modeled
  regions second, and the resolved page outside them. Calibration coverage
  counts operations in a slot contained in one erase sector as slot data.
  Resolve host geometry once with the profile’s repository root and share an
  indexed lookup with the runtime and reproducer. Preserve unknown MRAM hash
  geometry when a declared region covers other addresses. Keep native replay
  for late corruption where its scalar geometry matches the fault address.
  Saved explanations use a declared/default page with one notice if their
  profile geometry cannot be resolved.
  MCUboot execution routing uses the last erase sector for multi-sector slots
  and its status window for slots contained in one sector.
  MRAM uses the declared
  `memory.page_size` or its documented 4096-byte default instead of the program
  word size. Host image and state evaluation honor declared persistent erase
  regions. See [Memory layout](docs/writing-profiles.md#memory-layout).

- Declare `summary.runtime_sweep.verification_bypass_points`,
  `full_bypass_points` and `success_implies_effect_points` as lists of
  fault indices in the published report schema, and `mram_uncorrectable_reads`
  as an object of counters and read observations. Reports carrying these
  fields failed schema validation because they were declared as integers
  ([report fields](docs/report-fields.md)).

- Bound an unanswered state-search live cross-check by the smaller of its
  chain-scaled worker timeout and the configured `max_wall_time_s`, counted
  from request submission; the wait could exceed the search's whole wall cap.
  Record `worker_cross_check_timeout` with request details, elapsed wait,
  process liveness and worker log tails. Count it as an infrastructure error
  and name the unanswered worker in the failure verdict, without advice to
  increase `run_duration`
  ([concurrent search](docs/writing-profiles.md#concurrent-multi-worker-search-workers)).

- Name `fault_sweep.max_step_limit` in instruction-limit timeout warnings
  and report storage operations observed in the final execution slice.
  Warnings previously suggested increasing `run_duration` for every timeout.
  Per-boot signals retain the final slice's program and erase deltas;
  sweep summaries count instruction-limit stops and those with storage
  activity ([report telemetry](docs/report-formats.md#instruction-skip-budget-telemetry)).

- Stop Cortex-M stores beyond Renode 1.17.1's NVIC priority array before
  they abort the emulator process. Record `no_boot` with stop reason
  `invalid_nvic_priority_write` and the attempted access in
  `signals.recovery_execution.invalid_nvic_priority_write`, so an
  instruction-skip sweep whose skipped return corrupts a copy destination
  judges the point under its severity policy. The guard is installed once
  per emulator session, at its first instruction-skip point
  ([execution observations](docs/writing-profiles.md)).

- Extend an instruction-skip boot's wall allowance from its own measured
  instruction rate, within the automatic 600-second ceiling and any larger
  configured floor. Copy and clear loops that run past mapped memory execute
  far slower than the clean control and used up the control-derived
  allowance before the stall period. Rows record both allowances
  ([writing profiles](docs/writing-profiles.md#instruction-skip-voltage-glitch)).

- Order instruction-skip budgets so that a boot making no progress ends at
  the emulated stall period. The instruction ceiling or the wall allowance
  (at most 90 host seconds) could expire first, which left such points as
  `timeout` and the complete campaign incomplete. A stall period that
  `max_step_limit` cannot reach is refused, at profile load when the CPU rate
  is declared and before the first point otherwise. The Phase-1 wall
  allowance follows the clean control's measured instruction rate (10–600
  host seconds, `phase1_wall_timeout_s` as a floor), and batches, workers and
  retries reuse the campaign control's measurement. A clean control stopped
  by its own stall rule is a profile budget error that names the observed
  silent time. Rows record the budgets in `signals.instruction_skip_budget`.
  The MCUboot nRF52 instruction-skip profiles declare stall periods their
  ceilings reach; the revert profile expects the skips that lose the revert
  and runs completely in the tracked sweep
  ([writing profiles](docs/writing-profiles.md#instruction-skip-voltage-glitch),
  [report formats](docs/report-formats.md#instruction-skip-budget-telemetry)).

- Accept wall-time-capped corpus replay in bounded-search report checks when
  the recorded replay-cap reason, effective caps and entry counts agree.
  Reject unexplained deferral, zero completed replays at a wall-time stop,
  and contradictory replay accounting. Reports include the effective replay
  caps and stop reason beside the corpus counts
  ([chain corpus](docs/chain-corpus.md)).

- Observe stores made by code that was translated before a CPU memory-access
  hook was installed, on the flash controllers, the fast flash models, AN521
  and mapped MRAM. Such a store, for example one following the write-enable
  access in the same block, was not counted, traced or cut. An installation
  made by a monitor or script command now discards translated code once; one
  made by a firmware register access keeps it and flushes cached address
  mappings on data accesses to the observed memory instead. Read tracking,
  first-read observation and read faults see reads from such code too. The
  STM32H7 register controller applies a bank LOCK write when its stored bit
  is already set ([how it works](docs/how-it-works.md#fault-injection-model)).

- Stop unmapped instruction-fetch retries at the synchronous BusFault callback
  on Cortex-M0+ and Cortex-M4, retaining the address and observations as a
  `no_boot` outcome. Sample without a polling delay when callbacks are absent,
  and bound emulator calls to 20 ms of emulated time. Use a 0.5-second
  emulated run and stall budget for the ESP-IDF instruction-skip profile.
  `profiles/nxboot_style_instruction_skip_severity.yaml` completes and
  passes with `--quick`.

- Apply recovery halt targets and stimulus early stops after replayed cuts,
  matching live recovery classification and execution evidence. Validate model
  trace records and retain PC metadata outside snapshot reconstruction
  (`docs/writing-profiles.md`).

- Avoid closing full-flash scans for empty nRF52 CPU write windows when
  shadow scanning is disabled and store observation covers the window.
  Reuse unarmed preimages within continuous CPU execution when tracing,
  timing and wear are disabled. Invalidate reuse at pauses, resets,
  erases and shadow changes; retain monitor reconstruction and cut snapshots.
  `profiles/esp_idf_ota_upgrade_instruction_skip.yaml` completes without
  timeouts.

- Count every changed nRF52 flash word in CPU store order within a write
  window, including stores in previously translated code and stores on the
  same page after the write-enable instruction. Preserve that order in
  traces, program cuts and frozen snapshots, including READY polling.

- Require recorded follow-up boots for instruction/read-fault persistence and
  brick labels, restore skipped instructions before fault-free recovery boots,
  and judge boot-slot selection against the matching PC or VTOR criterion.
  Preserve contradictions of named slot criteria across recovery boots.
  Control-slot comparisons are diagnostic evidence. Reports
  distinguish execution without vector-table relocation from failure to reach
  an image and count observed instruction-skip recovery as `dos_recovery`.
  Crash-only skips retain their severity-model finding policy, while
  `dos_persistent_points` and verdict text identify DoS observed again on a
  fault-free boot without changing status. Use the profile's recovery-boot
  budgets for fault-free retries. Record an unresolved automatic retry as
  cycle telemetry without changing the initial judgment or campaign
  completeness when `boot_cycles: 1`; requested cycles retain their timeout
  policy. `profiles/esp_idf_ota_upgrade_instruction_skip.yaml` passes: its two
  handoff points recover on the fault-free boot and are advisories.

- Remove thirteen synthetic copy-firmware profiles that described metadata,
  slot overlap, rollback, OTP or destination-erase operations absent from
  their firmware. Their copy-loss findings did not exercise those defects.

- Align the bounded nRF52840 extended move-upgrade smoke profile with its
  full-size sibling's no-finding expectation. The bounded profile describes
  recovery coverage rather than a defect regression.

- Bound quick nRF52840 scratch writeback audits to 25 heuristic cuts,
  prioritizing the primary status, slot headers and trailer transitions
  that expose lost buffered swap state.

- Remove the two scratch erase-direction defect fixtures whose six-sector
  images never reach the vulnerable erase. No tracked image both fits their
  compiled slots and spans more than one scratch pass.

- Clear storage cut latches and disarm injection before provisioning each
  point or boot, so reused `nvm_ctrl` sessions load the next point's images
  and `pre_boot_state`. Check image loads, fills, cached restores and setup
  and hook storage writes by readback. A failed provisioning write is an
  infrastructure error. Isolate failed commands, keep checkpointed rows and
  record points that fail alone as infrastructure errors. Retain completed
  command failures in the report even when every point passes in isolation;
  the campaign has an error verdict with the command's error and covered points.
  Reports retain `runner_command_failures` and the `runner_command_failure`
  verdict cause.
  Guest programs after a power cut remain suppressed until the next
  provisioning boundary.
  Load files through monitor commands in suites, persistent sessions and
  Python setup or hook handles, so loading also works from imported modules.
  Use monitor file-path tokens for binary and ELF loads, escaping spaces
  without adding filename quotes.
  Capture frozen cascade ECC marks before clearing the cut state for the
  next recovery boot, and check the recovery probe's provisioning writes.

- Raise the safety cap to 1000000 operations on STM32F4 automatic profiles
  whose calibration reached or exceeded 200000. Their former bounds excluded
  the later part of the update. Deliberately bounded self-tests retain their
  small caps (`docs/writing-profiles.md`).

- Give generated NuttX nxboot profiles a 1000000-operation safety cap. Their
  updates program more than the 100000 default, which left the tail of the
  update uncut (`docs/writing-profiles.md`).

- Fast STM32H7 count-only runs count every changed aligned word in a
  programming window, matching traced and armed runs. CPU program windows
  reuse a baseline and read their touched range instead of reading the
  whole flash per program. CPU stores are observed from bank unlock until
  relock (`docs/writing-profiles.md`).

- Record CPU stores that change mapped flash outside a programming window as
  non-program trace entries. Replay and state reconstruction apply them in
  order without adding cut points or program counts. Traced CPU writes through
  the optional STM32F4 interceptor outside PG are refused with address and PC.
  STM32H7 tracing alone records these stores without extending controller
  status handling beyond its PG, timing or read-observation conditions.
  Cross-check failure rows retain the selected cut address instead of zero
  (`docs/writing-profiles.md`, `docs/report-formats.md`).

- Automatic calibration refuses unequal count-only and traced program totals
  and counts explicitly limited by `fault_sweep.max_writes_cap`. Completed
  updates equal to the cap are accepted. Calibration output and cache schema
  version 10 retain `calibration_capped`, distinguishing completed counts from
  cap-limited ones, including trigger-discovery truncation. Automatic and fixed
  bounds use separate calibration cache identities. Reports list actual
  first-cut and uncut index ranges and use measured calibration totals when
  heuristic traces have fewer rows. Document cap warnings for explicit bounds
  and geometry-derived state counts separately from automatic refusals
  (`docs/writing-profiles.md`, `docs/report-formats.md`).

- CFI flash trace indices start at one, matching live program cut targets.

- Default quick power-loss selection samples distinct first-cut states, keeping
  repeated programs from diluting the smoke subset. It ranks states at
  operations whose completion or interruption changes persistent state.
  Writeback grouping accounts for pending
  writes, capacity eviction and erases; calibration caches retain the observed
  buffer capacity in schema version 9.
  Calibration capacity is retained through trigger discovery and component
  planning. Writeback selection, snapshot reconstruction and Python replay use
  one FIFO stepper, including bus-address barriers and erase boundaries.
  Writeback first-cut state identities describe durable storage. The tracked
  move writeback profile on NRF52 passes with `--quick`. The tracked scratch
  writeback profile on STM32F4 finds its defect only without `--quick`: the
  three state samples fall outside the window in which the status write is
  still buffered.

- Power-cut capture and recovery use the storage model's frozen snapshot for
  single cuts, live pairs, chains, cascades and multi-fault stages. A fired
  program or erase cut without that snapshot is an infrastructure error;
  later mapped stores cannot supply the cut state. Empty frozen ECC tables
  remain authoritative. SPI NOR and I2C EEPROM inspection windows discard
  CPU writes while permitting monitor and runner provisioning.

- Explicit cascading write/erase points measure the recovery erase range
  before arming the second cut and refuse unreachable indices. Results
  record the measurement in `cascade.stage_bounds`. Points sharing a first-cut
  prefix and torn-word outcome reuse its completed, uncapped measurement.
  Missing frozen cut snapshots retain their infrastructure error.

- Multi-fault plans measure each stage after its cut prefix, bound generated
  indices by the measured range, and refuse unreachable explicit indices.
  Plan diagnostics record measured counts and caps. Controller-backed state
  evaluation uses modeled copy stages consistently with the main sweep.
  Measurements and sequences honor `--evaluation-mode`.
  A cut missed during execution remains incomplete without retargeting.
  Only completed, uncapped stage probes with the same prefix, fault types,
  torn-word outcome, evaluation mode, phase and baseline supply cached counts.
  Calibration and single-cut recovery counts are measured separately;
  absent measurements are refused with their prefix. Phase operation counts
  are retained in the result signals. The nxboot-style
  multi-fault profile uses the live three-partition tracked platform.
  Measurements use the sequence's first index for its torn-word draw, and
  counts from a different draw are measured separately.

- Hook-fault plans measure the hook's writes before applying `max_points`
  and `--quick` sampling. Reports record the measured count and cap in
  `summary.secondary_stage_bounds`.

- Confirmation-cycle plans measure confirmation writes before applying
  `max_points` and `--quick` sampling. Reports record the measured count and
  cap in `summary.secondary_stage_bounds`.

- Phase-two recovery grids sample within the programs and erases measured
  after each first cut, bounded by `max_points`. Explicit pairs and chains
  refuse indices outside their measured recovery range. Reports include
  `summary.secondary_stage_bounds` with measured counts and caps.
  Quick grids compose first-cut persistent-state sampling with bounded
  recovery sampling. Measurement batches reuse the audit session and cache
  each completed, uncapped prefix measurement within the same context.

- The STM32H743 fast platform connects RCC to the NVIC so clearing reset
  flags through RCC_RSR completes without a null reference.

- The `mram` model suppresses guest programs and erases after a program power
  cut, preserving bytes and ECC marks until the fault state is cleared.
  Continuing corruption, driver errors and wear rejection permit later
  programs. STM32F4 intercepted programs and STM32H7 erases also stop after
  program or erase power cuts.

- Recovery-search chain keys and write sites resolve from function and unwind
  data prepared on the host, including in the Renode runner image. The emulator
  starts no symbol helper. Checkpoint resume includes the prepared input;
  calibration excludes it. Debug launches and reproducer reconstruction carry it.

- STM32F4 flash controller faults retain the CPU store address when a program
  leaves its word unchanged, including skip-scan runs. The configured write
  fault applies to that word. Programs with an empty monitor-write diff occupy
  one program index with either trace setting; a fault there has address zero
  and reports driver error when that mode is selected.
  Fault targets use a fresh pre-write baseline with either trace setting.
  A traced calibration on this controller counts those programs too, so its
  total equals the live program count: firmware that programs one byte at a
  time over erased flash was calibrated at a fraction of its programs, and
  `max_writes: auto` bounded the sweep to that fraction.

- STM32F4 fast flash faults retain the CPU program address with tracing enabled
  or disabled, including programs that leave the word unchanged. Silent write
  failure, neighbor disturb, wear corruption and driver error apply at that
  program using the pre-write flash state.

- Firmware and symbol-input load records use the same path form, retaining
  an absolute path when files are on a different drive (`docs/report-formats.md`).

- Runtime symbol lookup, confirm-cycle lookup and exported reproducers use ELF
  symbol data prepared on the host with `pyelftools`. The runner image resolves
  setup-script and stimulus symbols without `nm` or an Arm toolchain. Host
  symbol lookups share the same reader. Each audit prepares its symbol input
  once and shares the file across launches (`docs/writing-profiles.md`).

- Debug replay and reproducer export preserve two-cut explicit chains in row,
  reproduction and wire selectors, and count multi-fault and cascade recovery
  operations from reset. They refuse unsupported multi-cut fault kinds,
  unreached explicit chains, retargeted multi-fault stages and multi-fault
  points missing MRAM ECC or separate persistent values before starting Renode
  (`docs/installed-command.md`).

- Live two-cut MRAM audits restore and evaluate the snapshot frozen at each
  power-loss or interrupted-erase boundary. They previously read memory after
  the emulator segment returned, which could include later programs on `mram`
  and bytes written after power loss. This also aligns live pairs with single
  cuts and explicit chains
  (`docs/installed-command.md`).
- Bundled-suite launches omitted declared metadata-delta checks, confirmation
  assertions and ratchet checks, function-return probes and write granularity. Single-point, batch,
  initial-session, worker and debug launches deliver these settings,
  matching profile switches in persistent sessions. Robot overrides for backend
  addresses, no-boot thresholds and diff lookahead reach the emulator too.
  Profiles and effective command-line modes refuse checks whose runtime path
  cannot collect their evidence, including metadata deltas in compound sweeps
  or debug runs, confirmation cycles in debug runs and state-copy write
  units other than 4 or 8 bytes.
  Residual fills on MRAM use the storage address even when the bootloader
  resides in a separate mapped region.

- On macOS, audits sample memory by looking up the children of each process
  in the audit. This avoids querying every process on a busy host for each
  sample, including during short fault batches.

- Follow-up boots use the same emulation rates for cold and snapshot starts.
  Numeric instruction counts supplied as text are counted. Invalid counts
  leave the count and throughput unavailable instead of raising an error.

- `mcuboot_head_move_nrf52_seccounter_downgrade_rc_injection.yaml` uses
  the compiled `0x76000` slot sizes and `0x82000` staging base, allowing
  its security-counter downgrade negative control to reach the audit.
  It also includes `interrupted_erase` to cover rejection's staging erases
  when calibration records zero flash programs.

- `firmware_otp_blow_nop_harness.yaml` and `security_otp_blow_nop.yaml`
  execute the OTP advancement harness from mapped firmware storage. Both
  target five fuse blows, observe execution, and require floor advancement
  on the clean control and a bounded graceful abort on faulted rows through
  state-probe assertions. They avoid instruction fetches from non-executable
  storage and an OTA fixture that never programs OTP.

- `profiles/security_toctou_no_protection.yaml` and
  `profiles/security_toctou_with_protection.yaml` now use the committed CRC
  copy bootloaders with tracked direct stores, a pending update, the expected
  staging CRC and an exec-image hash oracle. The unprotected variant checks
  before copying; the protected variant checks after copying and repairs a
  single corrupted copy. The protected profile expects no findings, matching
  its negative-control description, instead of expecting issues from the
  shared non-handoff fixture.

- `profiles/fault_residual_image_naive.yaml` now directs its reset vector into
  retained prior-image bytes. Runtime audits receive the residual-image settings
  and reset-vector bound, and state evaluation enforces that bound instead of
  accepting the copied vectors alone. The erased counterpart retains its
  in-bounds control.

- `profiles/esp_idf_fault_no_fallback_fallback_guard.yaml` now observes settled
  metadata writes during calibration within its configured emulation period.
  Terminal no-boot calibrations capture the requested program trace so replay
  cross-checks run and the fallback guard reports firmware findings.
  The profile expects findings for its described bricked target.

- `profiles/esp_idf_fault_crc_covers_state_crc_schema_guard.yaml`,
  `profiles/esp_idf_fault_no_crc_crc_guard.yaml`, and
  `profiles/esp_idf_fault_single_sector_ss_guard.yaml` now declare their
  described `wrong_image` clean controls. The sweeps run fault points and
  report firmware guard findings instead of aborting with a control error.

- Fuzzer and CBMC converters place metadata at the same addresses for
  mixed numeric slot values and ordered region maps. Flat conversions
  without a usable slot or mapped address require `--meta-base`.
  CBMC checks its variable map before inferring an address from slots.

- Failure explanations identify corrupt saved pre-recovery evidence with
  `state_comparison.status: corrupt_pre_recovery_state` and retain the boot
  outcome. Debugging, reproducer export and explanations use the same checks
  on saved bytes, uncorrectable words and persistent values.

- `tardigrade bisect --report` takes the torn-word mode and cut identity
  from a complete observation of the requested point. It refuses a point
  with no complete observation or conflicting modes or addresses.

- `mcuboot_head_move_stm32f4_fast_revert.yaml`,
  `mcuboot_head_move_stm32f4_fast_upgrade.yaml`,
  `mcuboot_head_offset_stm32f4_fast_revert.yaml`,
  `mcuboot_head_offset_stm32f4_fast_upgrade.yaml`, and
  `mcuboot_head_scratch_stm32f4_fast_upgrade.yaml` retain address-bearing
  traces for CPU programs that leave flash unchanged. The fast controller
  uses observed store addresses and a cached trace baseline, so replay
  cross-checks can compare every indexed program without repeated full-flash
  scans and trigger discovery can calibrate the firmware update.
  The offset-upgrade audit reports one boot mismatch. Its sweep entry records
  that finding while the profile keeps its expectation of no findings.

- `authorization_review_fixed.yaml` and `authorization_review_vulnerable.yaml`
  receive their matching synthetic observations in the tracked-profile sweep.
  The manifest's `traces` mapping passes checkout-relative files with `--trace`
  and preserves those inputs when passing result entries are removed.
  Inputs naming profiles outside the runnable set are refused before a sweep.

- Exact MRAM program traces now reject address and offset spans beyond
  32 bits on both the host and runtime. Replay and cache validation require
  contiguous records from index one and aligned power-of-two program units.
  Coverage can still classify sparse measurements.

- Calibration write and erase CSVs now use the same row checks in host
  analysis, replay, cache validation and distinct-state planning. A blank
  value or write count, a missing field and a value wider than its declared
  write all fail with the same diagnostic across readers. Replay requires
  erase timing, and cache reuse refuses decreasing erase write counts.

- Recovery boot roles now resolve fault names and wire codes from the same
  table as the host (`scripts/fault_types.py`). A name-only cut such as
  `otp_stuck_bit` retains its own code, and an unknown name raises an error.
  Parameterized codes keep their suffix in `preceding_cut.fault_code`.
  The HTML grid uses the same fault names for its point labels.
- JUnit, SARIF, HTML and audit evidence use the runtime's operation labels.
  Nested erase codes and names such as `m:e` and `phase2_interrupted_erase`
  resolve to `erase` when the row omits `operation_kind`. Unknown operations
  resolve to `other` (`scripts/fault_types.py`, `docs/report-formats.md`).
- Planned `command_drop` and OTP points now count under `single_cut_program`
  together with their results. An evaluated point of either type no longer
  fails `fault_sweep.require_evaluated_points_per_kind` for a missing `other`
  point (`scripts/point_counts.py`).

- Report readers, policy checks, the rejudge exit status and CI use the
  same single-line `PASS` token. A trailing newline, leading tab, lowercase
  `pass` or longer token such as `PASSING` no longer passes a prefix or
  whitespace check.

- The self-test, security aggregate, GitHub Action and SARIF now check the
  same flat and nested campaign integrity counters. A nonzero or invalid
  failure count blocks a clean result and marks SARIF execution unsuccessful.
  Confirmed findings remain visible alongside the incomplete evidence.

- `scripts/self_test.py` fails a profile with the audit's `expect.points`
  or `expect.findings_per_mode` error even when the sweep found the expected
  number of bricks (`docs/writing-profiles.md`).

- `scripts/merge_runtime_sweep_reports.py` judges the merged cuts against
  the audit expectations in either input order. Previously a passing first
  slice could hide a brick in a later slice. Merging without the profile also
  checks `expect.findings_per_mode` using the saved configured modes and
  names checks it lacks the configuration to apply. Sweep and state-search
  mergers now compare repeated boots by their judgments and name the
  decision that differs. Host timings, snapshot paths and register samples
  that leave the judgment unchanged can differ (`docs/report-formats.md`).

- `boot_registers_match` compares `success_criteria.boot_register_values`
  with the registers of every boot a row recorded (`scripts/invariants.py`,
  `scripts/rejudge_report.py`). With `fault_sweep.boot_cycles` above 1 each
  boot saves its registers under `boot_cycles[].signals.boot_register_snapshot`,
  and only those of the boot the row is judged by were compared, so a register
  that was wrong on a follow-up boot passed. Each cycle whose own
  `boot_outcome` is `success` is now compared. A wrong value that the row's
  own boot did not have is reported with its cycle, as in `(boot cycle 1)`,
  and `details.mismatches[].boot_cycles` lists the cycles a mismatch was read
  on. `tardigrade report --rejudge` makes the same comparison and refuses a
  successful cycle that holds no snapshot, naming
  `boot_cycles[N].signals.boot_register_snapshot`.
- `success_criteria.terminal_after_reset`,
  `success_criteria.allow_fault_after_success` and
  `fault_sweep.calibration_stop.success_criteria` no longer accept
  `boot_register_values` as the observable success check each of them
  requires (`scripts/profile_loader.py`). The runtime does not read the
  values while a boot runs; the `boot_registers_match` invariant compares
  them afterwards. A profile that sets one of the three with no other
  success check is refused at load with the option's existing message.
- A profile that sets `success_criteria.boot_register_values` is refused at
  load unless a row is compared with the values
  (`scripts/profile_loader.py`). The `boot_registers_match` invariant makes
  the comparison, on a row whose boot was executed, with the registers that
  `boot_registers` names. An audit passed without comparing anything when the
  profile did not select the invariant, declared no `boot_registers`, or ran
  under state evaluation. Each is now a load error: the invariant has to be
  listed by name or through the `strict` preset, each expected value has to
  name a `boot_registers` entry, and `fault_sweep.evaluation_mode` has to be
  `execute`, with `--evaluation-mode state` refused before calibration. Values
  in a `success_criteria` block that no row is judged by are refused as well:
  the own block of a clean `update_sequence` phase, the top-level block when
  the fault-injection phase has its own, and the top-level block of a
  `multi_component` profile. `tardigrade report --rejudge` asks a successful
  row for its saved registers under the `strict` preset too; it asked only
  when `boot_registers_match` was listed by name.
- `tardigrade report --rejudge` rejudges a report whose profile sets
  `success_criteria.boot_register_values` (`scripts/rejudge_report.py`). It
  refused every such report, asking each row for
  `signals.boot_register_values_ok`, which no audit writes. The
  `boot_registers_match` invariant reads the registers a row saved in
  `signals.boot_register_snapshot`, so the rejudge compares them with the
  profile's expected values, including a value changed since the audit. A row
  that the rejudge leaves with `boot_outcome: success` and that holds no
  snapshot is refused by name; no other row is asked for one.
- `order: best_first` state searches skip a recovery trace's filtered-out
  operations in one step. Each one was a separate scheduling step that ranked
  every open frame again, which used up `max_wall_time_s` on traces with many
  operations outside `address_ranges`. Boot order, results and counts are
  unchanged.
- `scripts/action_helpers.py require-bounded-state-search-report` compares
  `max_new_states` with exploration boots. It compared `states_booted`, which
  can include corpus replay boots, so it refused every such search that had
  replayed a corpus entry.
- Trace-replay interrupted-erase `mram_fault_evidence` now matches live
  evidence (`scripts/run_runtime_fault_sweep.py`, `scripts/report_schema.py`,
  `schemas/audit-report.schema.json`, `scripts/audit_report.py`,
  `scripts/rejudge_report.py`, `scripts/merge_runtime_sweep_reports.py`,
  `scripts/merge_state_search.py`). `_build_trace_replay_erase_snapshot` and
  `_deferred_mram_erase_replay_fault_evidence` now record
  `erase_trace_count` up to and including the cut (`fault_at + 1`) instead of
  the calibration total, and emit surviving uncorrectable marks under
  `uncorrectable_words` instead of `uncorrectable_word_addresses`. The audit
  report schema validates `mram_fault_evidence` keys strictly and rejects
  `uncorrectable_word_addresses`, while report rejudge and report/state-search
  merge rename that legacy key to `uncorrectable_words` where present without
  altering recorded counts. Docs and the field reference also note that saved
  trace-replay rows written before cut-prefix clamping carry the calibration
  erase total, clarify per-mode behavior for
  `TARDIGRADE_EMBED_EVIDENCE_WRITE_TRACE=1` (`erase_trace` is emitted on live
  erase rows only), and separate program vs erase semantics for uncorrectable
  mark fields.
- Live recovery boots after non-program cuts now carry the cut's resolved
  `fault_type` name in `boot_role.cut`, `boot_role.preceding_cut`,
  `boot_role.preceding_cuts[]`, and `boot_cycles[].boot_role`
  (`scripts/run_runtime_fault_sweep.py`). `_build_boot_role_cut` resolves
  `fault_type` from the wire-code table when a wire code is supplied and no
  name is given instead of defaulting to `"power_loss"` first (leaving cut
  records with neither field unchanged), and both live recovery call sites in
  `run_execute_fault` (fast/MRAM and slow backends) pass `fault_type`
  explicitly. When a `setup_script` or `state_probe` runs during recovery, the
  cut dict provides `cut`, `cut_index`, `operation`, `operation_index`,
  `fault_at`, `fault_type`, `fault_code`, and `address` (plus optional `pc`,
  `call_context`, `torn_word`, `mram_torn_word`, and `text` when available);
  `point_id` is not present at setup time and is attached later during host
  report annotation. As a visible change on saved live rows and recovery
  setup inputs, `interrupted_erase` (`e`), `swap_progress` (`w:sp`), and
  `multi_sector_atomicity` (`a`) cuts now carry their own `fault_type` name
  and annotated `point_id` (`e[N]`, `w:sp[N]`, `a[N]`) instead of
  `power_loss` / `w[N]`.
- A chain-corpus replay with an approximate resolution involving a difference
  other than `group_size` now keeps a keyed entry's committed ID, keys, and
  outcome history even when the entry has never passed and has neither `seed`
  nor `boundary` purpose. The replay still receives a classification with
  `approximate: true`, and `tardigrade corpus publish-shard` omits the retained
  entry from `rekeyed`.
- The NVS configuration example boots the checked-in MRAM fixture at its
  linked address and checks a seeded record after two simulated interrupted
  updates. Each truncation leaves required fields at the erased value.
- Runtime NVS corruption points convert the faulted data to a CLR byte array
  before writing it to the emulator. Passing a length to IronPython's array
  constructor failed before any NVS variant could boot.
- The nxboot erase and phase-2 update profiles use execute mode and the
  three-slot tracked platform so cuts exercise the firmware's recovery
  partition. The erase profile prioritizes the staging header stores in the
  firmware's word-by-word erase of the consumed update.
- The ESP-IDF copy-guard profile accepts a fallback to staging after a failed
  copy check when the booted slot matches the staging image digest. The clean
  control still requires the staging image in exec.
- The authorization-review examples use the same clean boot control so the
  supplied traces determine their authorization verdicts. The fixed trace
  passes, the vulnerable trace reports a mismatch, and missing trace evidence
  is incomplete.
- Rebuilt the three truncated small-slot secondary images
  (`results/oss_validation/assets/zephyr_head_{move,offset,scratch}_small_slot1.bin`)
  at 37,200 bytes (`ih_img_size=0x8e00`) with all Cortex-M core exception
  vectors inside the signed image (`docs/mcuboot-asset-provenance.md`), and
  updated `scripts/build_mcuboot_head_matrix.sh` to refuse truncating
  `zephyr.bin` when `payload_size` is smaller than the compiled binary and pad
  those three secondary images to `36864` bytes instead of truncating them to
  `16384` bytes.
- Four nRF52 MCUboot security-counter profiles now match the image version
  headers and downgrade-rejection erase behavior of
  `oss_mcuboot_head_move_nrf52_seccounter.elf`
  (`profiles/mcuboot_head_move_nrf52_upgrade_seccounter.yaml`,
  `profiles/mcuboot_head_move_nrf52_upgrade_seccounter_phase2fault.yaml`,
  `profiles/mcuboot_head_move_nrf52_downgrade_rejected_seccounter.yaml`,
  `profiles/mcuboot_head_move_nrf52_downgrade_rejected_seccounter_phase2fault.yaml`).
  Both upgrade profiles now check `marker_value: 0x00000002` (v2.0.0) instead
  of `0x00000001` (v1.0.0) and state in their descriptions that their checks
  verify VTOR and the v2 header version word rather than the protected
  `SEC_CNT` TLV or an image digest. Both downgrade-rejection profiles now
  assert `marker_value: 0x00000002` at `0x0000C014` and enable
  `interrupted_erase` (and erase-to-erase `phase2_fault` with `max_points: 1`
  for the phase-2 profile) so campaigns exercise the 118-sector erase-only
  rejection path instead of planning zero write faults.
- Set explicit `fault_sweep.progress_stall_timeout_s` stall thresholds (each
  at least `run_duration` and well above the clean boot time) on tracked
  instruction-skip profiles that classify stalled non-booting runs as `no_boot`
  (`0.5` s on the nxboot-style profiles and
  `profiles/examples/instruction_skip_symbols.yaml`, `2.0` s on
  `profiles/esp_idf_ota_upgrade_instruction_skip.yaml`, and `20.0` s on the
  MCUboot nRF52 instruction-skip profiles), alongside explicit
  `fault_sweep.phase1_wall_timeout_s` host budgets on slow instruction-skip
  profiles (`profiles/nxboot_style_instruction_skip.yaml` `90.0` s for
  `i:0x1000017E`, `profiles/nxboot_style_instruction_skip_boot_logic.yaml`
  `150.0` s for `i:0x100001D6`, and
  `profiles/esp_idf_ota_upgrade_instruction_skip.yaml` `120.0` s for `i:0x7E`).
- Fixed two broken instruction-skip profiles:
  - `profiles/examples/instruction_skip_symbols.yaml` now uses the
    `platforms/cortex_m0_mapped_faultctrl.repl` / `examples/nxboot_style/`
    layout with mixed `{symbol: validate_image}` and explicit
    `{start: 0x10000110, end: 0x10000120}` targets, instead of pairing a
    Cortex-M0+ `0x10000000` ELF with `platforms/cortex_m4_flash_fast.repl`
    (whose `0x10000000` region is FICR) and omitting the `exec` image.
  - `profiles/nxboot_style_instruction_skip_severity.yaml` now keeps the
    primary-executable `examples/nxboot_style/nxboot_update.bin` in `staging`
    while corrupting its header CRC via `pre_boot_state` (`0x10025008`), checks
    the primary image's version marker (`marker_address: 0x1000201C`,
    `marker_value: 0x00000001`), and targets `validate_image`'s CRC verdict
    window (`0x100000d8..0x100000e6`) so single-instruction skips that bypass
    CRC validation actually install and boot the corrupted update from `exec`
    as `wrong_image` / `security_bypass` findings matching
    `expect.should_find_issues: true`.
- Instruction-skip execute-mode sweeps in `scripts/run_runtime_fault_sweep.py`
  now scale Phase-1 wall-clock budgets from `run_duration`
  (`min(90s, max(10s, 10 * run_duration))`, honoring explicit
  `phase1_wall_timeout_s`), apply the same emulated-time progress-stall rule,
  progress signals, and default `20` s stall timeout as other fault types, and
  carry explicit stall-configuration provenance (`PROGRESS_STALL_TIMEOUT_CONFIGURED`)
  from `scripts/audit_bootloader.py` through Robot/RESC so any configured
  `progress_stall_timeout_s` (including `20` on a short-duration profile or `0`
  to disable) is honored as given without deriving a separate default from
  `run_duration`. Every `emulation RunFor` call (including post-VTOR settling
  slices) is clamped to the remaining wall budget, and wall-deadline or
  step-limit exhaustion stops immediately as `timeout` for instruction-skip
  points without changing ordinary recovery classification. Instruction-skip
  runs no longer stop early on `b .` or `wfi` loops (running to the emulated
  stall period so delayed resets, interrupts, or long computations inside the
  profile's period are observed), evaluate `no_boot_stall` app-slot halts from
  the current PC rather than historic `sticky_pc`, guard halt and budget
  emulator lookups against missing or `None` returns, and disarm the VTOR
  watchpoint inside `finally:`.
- `is_instruction_skip_nonsecurity_wrong_image()` in
  `scripts/fault_classification.py` no longer dismisses an instruction-skip boot
  into a forbidden slot as a non-security rollback when the booted slot's image
  hash matches a known-good image. The known-good hash return now requires
  `not selected_unexpected_boot_slot(result)`, preserving `security_bypass` when
  `vtor_in_slot` pins execution to a different slot while keeping existing
  expected-slot precedence unchanged across all fault types.
- A `SIGINT` or `SIGTERM` that arrives right after a Renode child is launched
  stops that child before the interrupt propagates. `run_renode_subprocess`
  (`scripts/renode_runner.py`) registered the child and took its first
  memory sample, which enumerates the host's processes, before the block
  that stops the child on an error; `PersistentAuditSession.start`
  (`scripts/audit_session.py`) stopped the child only on its own startup
  errors; and `RenodeStateSearchWorker.start`
  (`scripts/concurrent_state_search.py`) only closed its logs. An interrupt
  in those windows left the child running until the audit's exit handler
  stopped it through the process-group registry.
- `scripts/run_scenario.py` stops the Renode processes of the running audit
  step when it receives `SIGINT` or `SIGTERM`. It gave the step 2 s after
  `SIGTERM` and then killed it; Renode runs in a session of its own, so a
  `renode-test` that the step had not stopped by then kept running after the
  scenario runner had exited. The runner now gives its audit steps a
  process-group registry (`TARDIGRADE_PGID_REGISTRY_DIR`, as `tardigrade
  audit` does, or the registry it was started with) and stops every group
  still registered once a step is gone, however the step ended.
- `terminate_registered_process_groups` (`scripts/process_cleanup.py`) keeps
  a process group's registry entry until the group is gone or has been sent
  `SIGKILL`. It removed every entry before it sent the first `SIGTERM`, so an
  audit that was killed during its grace period left a Renode group running
  that `tardigrade audit` could no longer find in the registry.
- `tardigrade bisect` records a build or trial that completed with its own
  exit status when the cleanup of its process group is refused (`execute` in
  `tardigrade/verdict_bisect.py`). After each command the bisector sends
  `SIGKILL` to the command's process group to stop helpers left behind. On
  macOS that call raises `PermissionError` while the group holds only
  unreaped members, and only `ProcessLookupError` was handled: a build or
  trial that had exited `0` was recorded with
  `error: "[Errno 1] Operation not permitted"`, its revision became `skip`,
  and the session ended `ambiguous` or `endpoint_mismatch` with exit status
  `2`. A group that has already exited now leaves the recorded result as it
  is (`signal_process_group` in `scripts/process_cleanup.py`); a command that
  cannot be launched is still recorded as an error. The same refusal after an
  interrupted `git bisect run` no longer replaces the interrupt, so the
  session still exits `130`.
- `profiles/mcuboot_head_move_nrf52_revert.yaml`,
  `profiles/mcuboot_head_move_nrf52_revert_nohashbypass.yaml`, and
  `profiles/mcuboot_head_move_nrf52_upgrade.yaml` now set
  `expect.should_find_issues: false`. All three single-cut power-loss profiles
  audit upstream MCUboot HEAD (`oss_mcuboot_head_move_nrf52.elf`, commit
  `f84b9d3fd019`), which recovers cleanly from single-cut power loss; their
  `should_find_issues: true` flags were leftover flips from earlier expectation
  changes that were not reverted alongside the rest of the MCUboot HEAD
  profiles. `profiles/mcuboot_head_move_nrf52_writeback.yaml`, which inherits
  `mcuboot_head_move_nrf52_upgrade.yaml`, keeps its explicit
  `should_find_issues: true` override.
- `profiles/mcuboot_scratch_fixed.yaml` and
  `profiles/mcuboot_scratch_fixed_discovery.yaml` now set
  `expect.should_find_issues: false`. Both profiles audit the post-fix MCUboot
  build (`oss_mcuboot_scratch_fixed.elf`, commit `f76fba706a66`) after the
  backward scratch-erase fix, but inherited `should_find_issues: true` from
  their pre-fix counterparts and failed whenever zero issues were reported.
- The direct and controller-only MRAM trace examples declare their synthetic
  handoff's `hard_fault` control outcome. The direct example uses heuristic
  tiers in quick runs, and the controller-only example selects points by
  write count without requiring a CLI range or an address trace.
- The seeded initial-state example expects the copy fixture to boot with both
  replicas erased and runs the same three interrupted-copy points per state
  in quick and full runs.
- The free-running counter example injects its two cuts live. Its companion
  plan still demonstrates the computed search for the same completion write.
- The interrupted reset-vector and volatile-marker examples request the
  fixture's single write cut explicitly and preserve the pre-program reset
  vector on interruption. The marker-only variant stops at the terminal
  handler so its marker check has a completed observation.
- The corpus merge of the scheduled `.github/workflows/zephyr-fcb-head-hunt.yml`
  is no longer refused. Its shards stop at `state_search.max_new_states` by
  design, so every shard delta was `failed` and `tardigrade corpus merge`
  refused all four with `audit_failed` after the bounded-search gate had
  accepted their reports. The shards' deltas are now `failed_search_bound`
  and the workflow's merge passes `--allow-bounded-search`. The bound is the
  shards' only verdict cause, so the merge applies their replay results and
  the chains they discovered, and the capped replay window rotates again.
- A shard's chain-corpus delta is marked `failed_findings` only when findings
  are all its verdict rests on (`_chain_corpus_delta_audit_status` in
  `scripts/audit_bootloader.py`). The decision matched substrings of the
  rendered verdict against a list that no expected-points verdict contains, so
  a shard whose verdict was `FAIL — w[5] field result is missing`,
  `FAIL — required issue reason <reason> not found`,
  `FAIL — control checks failed`, an unmet per-mode expectation or a
  multi-fault or partial-staging campaign failure, and that had one finding
  row, was signed `failed_findings` and published by
  `tardigrade corpus publish-shard`. The status is now read from
  `summary.verdict_causes`: every cause must be `sweep_findings`,
  `unclassified_findings` or `complete_search_unclassified_findings`, and any
  other cause, an unrecognized cause, or a missing or empty cause list gives
  `failed`.
- A complete state search that fails `--require-complete-state-search` only
  because it has unclassified findings now records `failed_findings` on its
  shard delta, so the finding's chain reaches the merged corpus with purpose
  `failure`. The policy text in the verdict was on the list of non-finding
  markers, the delta stayed `failed`, and the discovery was never published.
- A sharded audit that writes its verdict report without completing the sweep
  now marks its claimed chain-corpus delta `failed`
  (`_fail_unfinished_chain_corpus_delta` in `scripts/audit_bootloader.py`). A
  geometry preflight mismatch, a failed trigger discovery and an
  infrastructure error each left the delta `pending`, so
  `tardigrade corpus publish-shard` and `corpus merge` refused it as
  `audit_incomplete` although the audit had finished with a verdict; they now
  refuse it as `audit_failed`, bound to that report. An interrupted audit and
  one stopped by a profile error write no report and still leave the delta
  `pending`.
- `tardigrade corpus merge` and `corpus publish-shard` (`publish_deltas` in
  `scripts/chain_corpus.py`) now check what a `failed_findings` shard replayed
  although its replay updates are not applied. With `replay_shard: all`, a
  `failed_findings` shard whose completed replay of an entry failed was dropped
  from the comparison, so the entry was published as passing with a longer
  `pass_streak` on the word of the other shard; the pair is now refused
  `conflicting_final_replay_rows`, as it is when both shards passed. The
  replay policy saw none of that shard's records, so with `error_on_not_found`
  or `error_on_deferred` a `failed_findings` replay shard was refused
  `missing_replay_record` for entries its delta lists; the listing check and
  the policy now read the same records, the delta publishes when they satisfy
  the policy, and a refusal names the record that does not.
- `--require-complete-state-search` no longer fails a chain-corpus replay whose
  only difference is `group_size` when the profile sets
  `corpus.accept_group_size_change: true` (`count_approximate_records` in
  `scripts/chain_corpus.py`, `_finish_chain_corpus` in
  `scripts/audit_bootloader.py`, `scripts/merge_state_search.py`).
  `entries_approximate` counted that replay although the corpus update and
  `error_on_approximate` treat it as exact, so the audit failed on
  `recovery_state_search.corpus.entries_approximate must be zero`; a shard's
  delta was then `failed`, `publish-shard` refused it, the refreshed
  `group_size_hint` never reached the corpus and every later run failed the
  same way. The count now leaves such a replay out in the audit report and in
  the `merge-state-search` report. Without the option the count is unchanged.
- A write cut whose index lies past `fault_sweep.max_writes_cap` is now
  injected live at the write its index names
  (`scripts/run_runtime_fault_sweep.py`). Such cuts come from `swap_progress`
  or `security_state_erase` boundaries in a bounded sweep, from later
  multi-fault stages, and from phase-2, cascading and debug-session cuts. Live
  injection armed write `max_writes_cap + 1` instead and kept the requested
  index on the row, while trace replay rebuilt the state at the requested
  index. The sampled live cross-check of such a replayed cut therefore failed
  with `pre_cut_execution_diverged` (`live pre-cut execution diverged from
  calibration`) and the campaign ended `FAIL — campaign incomplete: 1
  infrastructure error(s)`, as
  `profiles/mcuboot_head_move_nrf52_upgrade_multifault_selftest.yaml` did once
  the default selection added the last planned cut; a cut that ran live only
  was judged at write `max_writes_cap + 1` under the requested index. Trace
  replay, live injection and the cross-check now take the writes that precede a
  cut from one function, `completed_writes_before_cut` in
  `scripts/recovery_state.py`. A cut index past the last write of the boot does
  not fire and is reported as before (`fault_index_beyond_total`, or a
  retargeted or skipped multi-fault stage). Command, I2C and OTP fault indices
  keep their `max_writes_cap` bound.
- The pre-Renode slot check (`scripts/platform_repl.py`) no longer refuses a
  profile whose slots sit in a storage model it has no entry for, such as one
  compiled from `extra_peripherals`: any peripheral registered on the system
  bus with a readable extent (a registration range or a `size` property) now
  counts as backing its range, and a slot at or above a peripheral whose extent
  cannot be read is accepted unless a sized region lies between them. Such
  profiles were refused with `slot ... lies outside every memory region` since
  the check was added. Slots beyond every registered peripheral are still
  refused.
- Aligned `schemas/corpus.schema.json` and `schemas/corpus-summary.schema.json`
  (`scripts/report_schema.py`, `docs/report-fields.md`) with what
  `scripts/chain_corpus.py` writes and loads. The corpus schema now declares
  top-level `replay_generation` (written after a capped replay) and accepts
  the `not_found_for_<N>_runs` retirement reason
  (`NOT_FOUND_RETIREMENT_REASON_PATTERN`); the summary schema declares
  `group_size_refreshed`, which every `publish-shard` / `corpus merge` summary
  carries, and accepts the same retirement reason. Corpora and summaries the
  tool wrote in those cases were rejected by
  `scripts/check_report_formats.py --corpus` / `--corpus-summary`.
- Declared every field the audit writes under `summary.chain_corpus` in
  `schemas/audit-report.schema.json` (`scripts/report_schema.py`,
  `docs/report-fields.md`): `configured`, `plan_only`, `replay_boots`,
  `replay_boots_counted_in_states_booted`, and `prefix_boots_reused` were
  missing, and `runtime_sweep_results[].corpus_replay_step` was typed as an
  integer or object although replay rows carry `true`. Reports from a profile
  with a chain corpus were rejected by
  `scripts/check_report_formats.py --report`; unsharded, shard, plan-only, and
  `merge-state-search` reports now validate.
- Reported a seed resolved to its keyed chain as a re-key in the `--summary`
  and stdout of `tardigrade corpus merge` without `--working` or `--profile`
  (`build_merge_publication_summary` in `scripts/chain_corpus.py`). The summary
  read `from_id` / `to_id` while `update_corpus` writes `from_entry_id` /
  `entry_id`, so the seed appeared under `retired` (`removed_by_merge`) and its
  chain under `added` and `discoveries`. Both forms of the command now list
  the pair under `rekeyed` and `rekeyed_seeds` only.
- Classified a chain-corpus replay as `fails_the_same_way` when an entry
  without `signature_version` stores row-level `finding_codes` in its signature
  and the failure is unchanged (`replay_classification` in
  `scripts/chain_corpus.py`). The comparison stripped row-level codes from the
  current signature for every unversioned entry, so entries recorded after
  those codes joined the signature and before `signature_version` existed
  replayed as `fails_differently`, failed `error_on_different_failure`, and
  never gained a version. An unversioned stored signature now matches the
  current one with or without row-level codes, and the entry is rewritten with
  the current `signature_version`.
- Took the chain-corpus and shard-delta write lock (`_target_lock` in
  `scripts/chain_corpus.py`) as an exclusive `flock` on the directory that
  holds the file instead of on a file under the per-user temp lock directory,
  so the compare-then-replace in `write_delta_atomic_if_unchanged` and
  `write_corpus_atomic_if_unchanged` is exclusive between processes that run
  with different `TMPDIR` values or as different users. The lock still adds no
  file to the corpus directory.
- `tardigrade bisect` (`tardigrade/verdict_bisect.py`) no longer reports
  `point_moved` when the same write stays at the same index and address and
  only unrelated code moved. Cut identities were compared by their raw
  `fault_call_context` string, which holds the PC, link register, stack
  pointer, and stack bytes of the write and therefore changes with any code
  shift. A revision's cut is now compared by `fault_address`, `function`, and
  `call_chain`; `fault_pc` is compared only when neither revision resolved a
  function, and `fault_call_context` is never compared
  (`docs/verdict-bisect.md`).
- `stimulus_completion` (`scripts/invariants.py`) no longer drops a failed
  boot when a later cycle is filtered by `only_on_success_boots` or
  `ignore_boot_outcomes`, or is `skipped` / `unreached`. A cycle whose record
  had no `stimulus_status` was identified by its logical cycle number, and the
  `stimulus_status.by_boot` entry with that number was skipped: with two
  firmware resets inside cycle 0 and a filtered cycle 1, a `response_rejected`
  frame on physical boot 1 produced no finding. A cycle is now identified only
  by the `boot_index` of the status it recorded, a filtered cycle without one
  exempts no boot, the failed boot is reported as `stimulus_incomplete` with
  its `boot_index`, a `by_boot` key that is not a boot index is an
  `invariant_evaluation_error`, and a row status without `by_boot` is checked
  as a whole instead of being skipped (`docs/writing-profiles.md`).
- `reference_state_atomicity` `append_once` rules (`scripts/invariants.py`)
  now judge faulted rows with the boot cycle count of their clean control. The
  per-boot delta was split by the control's real cycle count only on the
  control row and by `2` on every faulted row, so `fault_sweep.boot_cycles: 3`
  turned every faulted row into `invariant_evaluation_error`, and with `4`
  correct rows were reported as violations while a cut boot that appended twice
  passed the cut stage. `scripts/result_checks.py` passes the control row's
  cycle count to the invariant and reproducer bundles carry it as
  `control_cycle_count` (`scripts/repro_bundle_export.py`,
  `scripts/repro_bundle_checks.py`). A faulted row judged without its
  control's cycle count is an `invariant_evaluation_error`.
  `docs/writing-profiles.md` no longer describes `append_once` as a two-cycle
  rule.
- The profile loader (`scripts/profile_loader.py`, `scripts/partial_staging.py`)
  now raises `ProfileError` naming the key for wrong-typed or out-of-range
  values it previously accepted: booleans, floats, non-finite numbers, lists,
  and out-of-range values for
  `fault_sweep.confirm_cycle.post_confirm_assertions[].address` and `.expected`
  (a 32-bit value or a non-empty list of them), which the runtime consumed with
  `int(...)` during the run; values outside `0..0xFFFFFFFF` for
  `bootloader.entry`, `success_criteria.marker_value`, `memory.sram.start`,
  `memory.slots.<name>.base`, `pre_boot_state[].address` and `.u32`,
  `success_criteria.memory_checks[].address`,
  `success_criteria.config_checks[].address`, and `nvs_region.address`
  (`memory.sram.end` is exclusive and may be `0x100000000`); a boolean
  `state_search.corpus.replay_max_wall_time_s`; `update_trigger` trailer fields
  outside their width (`image_ok`, `copy_done`, `swap_info` in `0..255`,
  `image_num` in `0..15`, `swap_size`, `unprotected_tlv_sizes`, and `hdr_len`
  in `0..0xFFFFFFFF`), now typed even when `pre_boot_state` replaces the
  trigger's writes; non-string region, known-finding, probe, and label names
  (`memory.*_regions[].name`, `memory.persistent_ranges[].name`,
  `metadata_fault_regions[].name`, `known_findings[].name`,
  `fault_sweep.verification_probes[].symbol` and `.label`,
  `fault_sweep.verification_bypass_probe.probe_functions[].symbol` and
  `.layer`, `post_confirm_assertions[].label`, `state_probe.format`,
  `initial_states[].description`, and a component `flash_backend`); a list,
  mapping, or boolean `fault_sweep.confirm_cycle.confirm_function`;
  non-path `extra_peripherals` entries at the top level and in
  `multi_component.components[]`; a non-list `fault_sweep.partial_staging.offsets`
  under any `truncation_points` strategy; and a non-mapping
  `invariant_config.zephyr_fcb_durability`. A `known_findings` mapping entry
  whose inner `name` differs from its key is refused instead of having the
  inner name replaced. An `initial_states[].description` or
  `state_probe.format` key left empty keeps its default instead of becoming
  the string `None`. The profile key reference now gives
  `update_trigger.unprotected_tlv_sizes` as a 32-bit integer and documents the
  list form of `post_confirm_assertions[].expected`.
- A YAML syntax error in a profile or in one of its `base_profile` files is
  now a `ProfileError` from `scripts/profile_loader.py` (`load_profile`,
  `load_profile_raw`, and `resolve_base_profiles`) that names the file, line,
  and column on one line. `tardigrade check` prints one `PROFILE ERROR (...)`
  line for it, goes on to the remaining `--profile` arguments, and exits `2`
  instead of ending with a traceback and status `1`; `tardigrade audit` prints
  `PROFILE ERROR:` and exits `2` instead of reporting an infrastructure failure
  with status `3`.
- The profile loader (`scripts/profile_loader.py`) now rejects
  `invariants: [reference_state_atomicity]` when
  `invariant_config.reference_state_atomicity` is absent, with the same
  `invariants includes ... but invariant_config.... is missing` error as the
  other configured invariants. Such a profile previously loaded and the
  invariant returned without judging any state. An empty mapping (`{}`) remains
  a valid configuration (`docs/writing-profiles.md`).
- Corrected the `invariant_config.semantic_state_stage` entry in
  `scripts/profile_schema.py` (rendered in `docs/writing-profiles.md`): the
  reference listed `after_cut` and `after_repeat` with no default, while the
  loader accepts only `final` and `fault_snapshot` and defaults to `final`.
- Stopped the concurrent state search from waiting forever once every worker
  had exited while idle (`ConcurrentBootCoordinator._poll_all` in
  `scripts/concurrent_state_search.py`): idle workers that exited were removed
  from the pool, the error was raised only when something was still in flight
  (which cannot be the case with an empty pool), and the next boot,
  cross-check, or corpus replay step polled an empty pool without end,
  ignoring `state_search.max_wall_time_s`. A search with no live worker left
  now raises that worker's exit error (`worker_oom_kill` or `worker_crash`,
  `exited_while_idle: true`). A worker that exits with a failure status while
  idle now fails the search when the exit is seen, with `worker_utilization`
  (including `unexpected_worker_exits`) attached, instead of running the
  search to its end on the remaining workers and discarding the result at
  shutdown. A worker that exits with status 0 while idle still leaves the
  search to its peers.
- Carried the point-budget truncation of a state search across
  `--resume-state-search` (`checkpoint` / `restore` in
  `scripts/recovery_search.py`). The flag lived only in the running explorer,
  so a search whose boot was stopped by `--point-budget-s` before a checkpoint
  reported `stopped_reason: point_budget_exceeded` when run in one leg and
  `complete: true` when resumed. The checkpoint now saves
  `point_budget_truncated`, and `restore` also recomputes it from the restored
  rows, so checkpoints written earlier resume with the right stop reason.
- Applied the `--point-budget-s` state-search guards to corpus replay boots
  (`_commit_corpus_boot` / `_replay_corpus` in `scripts/recovery_search.py`,
  `run_parallel_corpus_replay` in `scripts/concurrent_state_search.py`,
  `update_corpus` in `scripts/chain_corpus.py`). A replay boot stopped by the
  point budget had its truncated recovery trace expanded by exploration and
  used to resolve the entry's next cut, so the search reported `complete: true`
  and a multi-cut entry was recorded as `not_found` ("The write this cut
  landed on no longer happens") and counted toward retirement. The truncated
  trace is no longer expanded, an entry stopped before its last cut gets a
  `status: budget_exhausted` record with `reason: point_budget_exceeded`
  (counted in `entries_deferred`, graded `incomplete_replay`, history
  unchanged, with its own stderr warning), its stopped boot is not reused as a
  shared prefix by other entries on one or several workers, and the search
  reports `stopped_reason: point_budget_exceeded` (also in place of
  `replay_complete`). `point_budget_exceeded` is now listed in
  `STOPPED_REASONS` and `docs/chain-corpus.md`.
- Kept the previous journal-format state-search checkpoint loadable while a
  resumed search writes its first save to the same checkpoint path
  (`IncrementalCheckpointWriter` in `scripts/recovery_checkpoint.py`). Each
  writer truncated `<name>.checkpoint.json.journal.jsonl` for its first
  record before replacing the stub, so a run killed during that save left
  `checkpoint journal contained no valid records` and nothing to resume. The
  first save now goes to a journal name no file has yet
  (`.journal.jsonl`, `.journal.1.jsonl`, ...), the stub is switched to it
  atomically, and earlier journals are removed afterwards;
  `cleanup_checkpoint_journal`, `checkpoint_total_size_bytes`, and checkpoint
  compaction cover every journal of the checkpoint.
- Replaced an unloadable compiled peripheral assembly in the shared cache
  (`scripts/load_peripherals.py`) with the fresh build instead of scanning the
  same bad `peripherals-<key>.dll` again, which failed every later audit with
  `TypeManager.Instance.ScanFile failed`. The fresh build is loaded and
  atomically renamed over the cache file (logged as `cache=replaced`), and a
  cached assembly is now written and fsynced under a temporary name before it
  becomes visible under the cache name.
- Batch sizing and the batch runtime estimate (`_auto_execute_batch_points` in
  `scripts/sweep.py`, `_is_trace_replay_batch` in `scripts/renode_runner.py`)
  no longer treat a calibration erase trace without a write trace as trace
  replay. Erase cuts that follow writes run live in that case, so their
  batches are sized and timed as live execution again; an erase trace alone
  still gives replay-sized batches when calibration counted zero writes.
- A profile audited second or later in a multi-profile session (repeatable
  `--profile`) now starts from the same machine state as in a session of its
  own. When the next profile had the same platform description, watchdog
  frequency, and machine properties, the session kept the machine and cleared
  only memory named `sram`, `boot`, `boot_alias`, or `flash_boot_alias` and
  the primary NVM backend, so RAM under other names (`ram`, `sram1`..`sram4`,
  `secureRam`) and other persistent regions (`uicr`, `nvm`, OTP) kept
  what the previous profile left. `scripts/run_runtime_fault_sweep.resc` now
  recreates the machine from the platform description on every reconfigure,
  the in-place reset and wipe in `_cleanup_before_reconfigure`
  (`scripts/run_runtime_fault_sweep.py`) are gone, and
  `PersistentAuditSession.reconfigure` no longer takes
  `force_platform_reload`. The emulator process and its compiled peripherals
  are still shared; `platform_reloaded` is `true` for every reused profile.
- `interrupted_erase` trace replay (`run_trace_replay_fault` in
  `scripts/run_runtime_fault_sweep.py`) now rebuilds an erase cut only when the
  calibration write trace holds every write that completed before the erase
  (`writes_at_this_point`). When calibration exported an erase trace without
  such a write trace (a coarse pass ending on `success_terminal`,
  `success_terminal_after_reset`, `stimulus_complete`, or
  `no_boot_settled_writes` with no fine trace pass), the cut was rebuilt as the
  initial image plus erases, without the writes before it. It now runs live
  and records `signals.trace_replay_fallback` (`reason:
  write_trace_does_not_cover_erase_cut`, `writes_before_erase`,
  `writes_in_trace`). `_build_trace_replay_erase_snapshot` and the computed
  `multi_sector_atomicity` cross-check state refuse an uncovered cut with
  `EraseCutWriteTraceError`; a sampled `multi_sector_atomicity` cut then runs
  live without the comparison instead of reporting a false mismatch.
  `docs/writing-profiles.md` and `docs/mcuboot-fault-type-coverage.md` now say
  that `interrupted_erase` points are replayed and only
  `multi_sector_atomicity` keeps the live verdict path.
- `interrupted_erase` trace replay and the computed `multi_sector_atomicity`
  cross-check state (`_build_trace_replay_erase_snapshot` and
  `_computed_erase_cross_check_state` in `scripts/run_runtime_fault_sweep.py`)
  now take the program unit from `ProgramUnitSize`, then `WordSize`, then four
  bytes, as recovery state search already did. On an `NVMemory` backend
  (`WordSize: 8`, no `ProgramUnitSize`) `uncorrectable` erase cuts marked a
  word every four bytes and `corrupted` erase cuts flipped bits per four-byte
  unit, unlike `NVMemory` itself.
- The same two paths now treat `CFIFlash` as the recovery-state `cfi` backend
  and use the flash `torn_word` for it even when the profile sets none, so a
  cut erase in the default `fixed` mode retains the complete sector as
  `CFIFlash` does instead of erasing its first half. For `cfi`,
  `apply_interrupted_operation` (`scripts/recovery_state.py`) now changes
  bytes only in `programmed`, `erased`, and `partial_bits` modes and never
  marks words. The backend kind, program unit, and erase torn-word selection
  come from `_recovery_model_backend_kind`, `_recovery_model_program_unit`,
  and `_recovery_model_erase_torn_word`, shared with recovery state search.
- An `mram_torn_word: untouched` program cut now keeps an uncorrectable mark the
  cut unit already carried in MRAM trace replay
  (`_build_trace_replay_power_loss_snapshot` in
  `scripts/run_runtime_fault_sweep.py`) and in computed recovery states
  (`apply_interrupted_operation` in `scripts/recovery_state.py`), matching
  `CustomMemoryFaultTracker`, `MappedMRAMTracker`, and `NVMemory`. Both
  previously cleared the mark, so a replayed or computed cut state differed
  from the live one and the marked word read back without a bus error.
- `summary.runtime_sweep.trace_replay_cross_check` and
  `report["trace_replay_cross_check"]`
  (`evaluate_replay_cross_check_summary` in `scripts/replay_cross_check.py`)
  now account for every row instead of merging rows that share a cut. An
  `interrupted_erase` and a `multi_sector_atomicity` point at the same erase
  index are both cross-checked as `erase:<index>`; one matched row no longer
  hides a mismatched, point-budget-skipped, not-run, or missing sibling, and a
  failed cross-check on a cut the plan did not select (or without a plan) now
  sets `status: failed`. Each entry of `failed_cuts`, `missing_cuts`,
  `point_budget_skipped_cuts`, and `deadline_skipped_cuts` describes one row
  and carries its `fault_type`, `selected` counts rows, so `selected` equals
  `checked` plus the three not-checked lists and `failed` equals
  `len(failed_cuts)`, and the top-level report now includes `failed_cuts`.
- `success_criteria.allow_fault_after_success: true` no longer suppresses a
  fault that was entered before the success checks first held. `run_until_done`
  in `scripts/run_runtime_fault_sweep.py` now keeps the first such fault of the
  boot (or one triggered by an `uncorrectable` read) in
  `recovery_execution.fault_timing.first_fault_without_checks_held` after its
  handler returns and after a later fault entry replaces `fault_first_active`,
  and also records sticky `CFSR`/`HFSR` seen in thread mode before the checks
  held. A boot that recovers from an early fault leaving `CFSR`/`HFSR` set,
  then reaches success and enters its deliberate crash handler, classifies as
  `hard_fault` with `earlier_fault_not_suppressed: true` again instead of
  `success` with `post_success_fault_suppressed: true`.
- `tardigrade report --rejudge` reproduces the verdict of the audit that wrote
  the report (`scripts/rejudge_report.py`, `scripts/audit_report.py`,
  `scripts/audit_bootloader.py`). The audit and `--rejudge` now assemble the
  verdict with one function, `assemble_audit_verdict`, from inputs the report
  stores. `--rejudge` previously recomputed only the sweep verdict, the two
  command-line policies and `summary.chain_corpus.policy_failure`, so a report
  whose audit printed `FAIL — terminal-error path escaped`,
  `INCONCLUSIVE — terminal-error campaign infrastructure failure`,
  `FAIL — auxiliary campaigns found N issues`,
  `FAIL — fuzz-crash regression failed: ...`,
  `FAIL — authorization review analysis found a mismatch` or
  `FAIL — chain corpus <refusal>` rejudged as `PASS` with exit status `0`.
  Related changes:
  - A policy the audit ran with (`--fail-on-unclassified-findings`,
    `--require-complete-state-search`, `--allow-empty-corpus`,
    `--allow-deferred-corpus-replay`) is read back from `execution` and stays
    in force; the `--rejudge` command line can add one.
  - A shard audit, and an unsharded update without replay records, now store
    a corpus replay policy failure in `summary.chain_corpus.policy_failure`.
    It was returned to the verdict and never written to the report.
  - `summary.chain_corpus.policy_failure` is documented as the string it has
    always held (the joined refusal reasons); the report schema and
    `docs/report-fields.md` declared it boolean.
  - When a saved report does not record an input (result rows of a
    state-fuzz or fuzz-crash summary, the terminal-error campaign or
    authorization analysis of a profile that declares one, or the corpus
    policy outcome of a shard report written before it was stored),
    `--rejudge` reports `INCONCLUSIVE — cannot re-evaluate <field> (...)` and a
    `verdict_input_missing` cause instead of `PASS`.
- Findings from an auxiliary campaign no longer erase other failures
  (`scripts/audit_report.py`). With `should_find_issues: true` and no sweep
  issue points, a state-fuzz or fuzz-crash finding replaced any verdict whose
  text contained "expected to find issues but found none" with a bare `PASS`,
  dropping a failed complete state-search policy and every sweep warning.
  Auxiliary findings now satisfy only the expectation that issues are found:
  a failed policy keeps the verdict failing with its reason
  (`FAIL — complete state-search policy: ...`), a missing
  `expect.required_issue_reasons` entry is still reported, and warnings such
  as `(WARNING: writes N..M not cut: max_writes_cap)` stay in the text. A
  `FAIL — expected to find issues but found none` that carries a policy
  failure is also no longer replaced by an auxiliary `INCONCLUSIVE`. The
  decision is taken from structured verdict state rather than from the
  verdict text.
- `expect.ignored_issue_fault_types` and `expect.required_issue_reasons`
  (`scripts/audit_report.py`, `scripts/audit_bootloader.py`,
  `scripts/self_test.py`):
  - `ignored_issue_fault_types: [instruction_skip]` now matches result rows
    whose `fault_type` carries an address suffix (`i:0x<addr>`; likewise
    `timed_bit_corruption` rows), which it never did.
  - A required issue reason is counted over non-ignored issue points only, in
    the audit verdict and in `scripts/self_test.py`; an ignored point no
    longer satisfies it.
  - Every count in a verdict line is taken over the same non-ignored points.
    `found 2 issue points (10 boot mismatches, ...)` and
    `found 2 issue points (10 bricks, expected)` now report `2` in both
    places, and ignored instruction-skip bypasses no longer turn the line
    into a security-bypass verdict.
  - Multi-component audits apply both keys: issue points of an ignored fault
    type do not fail the verdict (`PASS — 0 non-ignored issue points (...)`),
    and a missing required reason is `FAIL — required issue reason <name> not
    found`.
  `summary.runtime_sweep` gains `fault_type_issue_reasons` and
  `fault_type_issue_breakdown`, the per-fault-type split of `issue_reasons`
  and `issue_breakdown` that these counts are derived from.
- A clean control whose `semantic_assertions.control` path is absent now fails
  the report verdict (`result_issue_reasons` in
  `scripts/fault_classification.py`). The control row already reported
  `effective_outcome: checks_failed`, but `summary.runtime_sweep.control.issue_count`
  stayed `0`, so the verdict was `PASS`, `security_aggregate.status` was
  `CLEAN`, and `tardigrade report --rejudge` exited `0`; only the post-report
  control assertion caught it, and `--no-assert-control-boots` disabled that.
  The control row now carries the `semantic_observation` issue reason and the
  verdict is `FAIL — control checks failed`, as for a control assertion
  mismatch.
- A failing follow-up boot cycle is no longer dropped when the row's effective
  boot passes (`result_recovered_after_failure`, `_effective_boot_result` in
  `scripts/fault_classification.py`; `scripts/result_checks.py`). Any
  concrete failure on a cycle other than the effective one raises the
  `recovered_after_failure` issue reason whatever its position, so
  `[success, hard_fault, success]` (`oscillating`) and
  `[success, no_boot, success, success]` (`converged`) are issue points like
  `[hard_fault, success]`; `multi_boot_analysis.status` labels are unchanged.
  `allow_followup_timeout: true` excuses only the timed-out cycle:
  `[success, hard_fault, timeout]` is an issue point, and
  `[success, timeout, hard_fault]` reports `effective_outcome: hard_fault`.
  A `rollback_converged` row with a crashed cycle is an issue point too;
  slot or image changes without a failing cycle are not.
- `known_findings` classes whose only matcher is empty no longer load
  (`_parse_known_findings` in `scripts/profile_loader.py`). An empty or `null`
  `fault_class` / `fault_classes`, `boot_outcomes` or `cut_index_ranges` is a
  `ProfileError` naming the class and the key, and an empty `none_*` list
  (including `failed_checks: {none: []}`) no longer counts as a matcher.
  Previously such a class loaded and classified every failing state, which
  hid them from `unclassified_findings` and
  `--fail-on-unclassified-findings`. `exactly_*: []` remains a matcher.
- `known_findings` classification (`summarize_known_findings` in
  `scripts/audit_report.py`) reads the finding validator's `finding_stage` /
  `finding_validation.stage` when it excludes dismissed rows from raw
  candidate discovery. A dismissed row that still carries an invariant
  violation is no longer reported as a `finding_without_failure` unclassified
  state and no longer fails `--fail-on-unclassified-findings`.
- Completed the claimed shard chain-corpus delta with empty rows and replay
  records before returning from `_finish_chain_corpus` in
  `scripts/audit_bootloader.py` when a sharded state search stops on
  `first_cut_selection_error`, so `_record_chain_corpus_delta_audit` durably
  marks the delta `failed` (`audit_failed` in `tardigrade corpus publish-shard`)
  instead of crashing with `invalid chain corpus delta transition from
  'campaign_bound'` and hiding the unresolved first-cut key cause in the report.
- Unified trace-replay write/read helpers (`_trace_replay_read_value`,
  `_trace_replay_write_value`, `_trace_replay_flash_torn_value`, and
  `_build_trace_replay_power_loss_snapshot` in
  `scripts/run_runtime_fault_sweep.py`) and clean write-trace CSV/cache loaders
  (`scripts/trace_utils.py`, `scripts/calibration_cache.py`, and
  `load_trace_data` / `parse_write_trace_map` in
  `scripts/run_runtime_fault_sweep.py`) to accept any positive bounded
  power-of-two program width up to 1 MiB (such as 16- and 32-byte
  `CustomMemoryFaultTracker` units) so `interrupted_erase` trace replay, live
  cross-checks, post-sweep trace analysis, and calibration caching succeed on
  wide-unit backends, while reporting unsupported widths separately
  (`unsupported trace write width <N>`) from out-of-bounds image accesses
  (`trace write event is outside the replay image`).
- Preserved real program/erase fault type names (`bit_corruption`,
  `silent_write_failure`, `write_rejection`, `multi_sector_atomicity`, etc.) in
  `failure_explanation.cuts` and passing-sibling grouping
  (`scripts/recovery_explanation.py`, `scripts/fault_types.py`), and documented
  unexplained fault/check cases and `recovery.outcome` semantics in
  `docs/failure-explanations.md`.
- Hashed all local `scripts/*.py` modules transitively imported by
  `scripts/run_runtime_fault_sweep.py` into the calibration cache key
  (`scripts/audit_bootloader.py`) so helper-only upgrades invalidate cached
  calibration traces cleanly.
- Unified Cortex-M fault exception numbers (`FAULT_EXCEPTION_NUMBERS = (2, 3, 4, 5, 6)`,
  including NMI) across `scripts/boot_outcomes.py`,
  `scripts/run_runtime_fault_sweep.py`, `scripts/export_repro.py`,
  `scripts/recovery_explanation.py`, and docs; fixed the `require_on_faulted`
  default (`true`) in `scripts/profile_schema.py` (`docs/writing-profiles.md`);
  classified `computed_vs_live` preflight mismatches (after `recording_on_vs_off`
  passes) as `recovery_state_determinism_preflight`; read `execution.workers` /
  `execution.worker_sizing.effective_workers` in `scripts/performance_budget.py`
  for parallel ordinary sweeps; and documented `replay_positions` opt-in in
  `docs/chain-corpus.md`.
- Aligned `summarize_recovery_coverage` (`scripts/recovery_coverage.py`) with
  `state_search` plateau tracking by seeding `new_units` and
  `consecutive_boots_without_new_coverage` with the control boot's coverage
  when a state-search summary is present, and documented the baseline in
  `docs/writing-profiles.md`.
- Corrected `state_search` profile reference rows (`address_ranges`,
  `plan_only` preflight default, `read_set_reuse.verify_every` / `max_entries`,
  `snapshot_start.verify_every`, `phase2_fault.chains` length `2..8`, and
  `cross_check_every` global boot ordinal) and accepted 2-cut `pc:` chains in
  `scripts/run_runtime_fault_sweep.py` to match `scripts/profile_loader.py`.
- Reported shared-core overlap (`shared_core_count`, `shard_exclusive_count`,
  `sharding_scope: "tier3_only_shared_core"`) for sharded heuristic sweeps,
  printed stderr notes when traceless implicit heuristic or
  `quick_use_heuristic` falls back, applied `--quick` three-point reduction
  when `quick_use_heuristic` lacks an address-bearing trace, and updated
  `docs/writing-profiles.md` for `max_heuristic_points` /
  `preserve_critical_tiers`, `max_distinct_states` phase caps, and
  `trace_replay_cross_check` position mode and boolean `first`/`last` types.
- Capped chain-corpus replay windows now rotate least-recently-replayed entries
  first across runs (`replay_generation` / `last_replayed_generation`), warn on
  stderr when `entries_deferred > 0`, and fail `--require-complete-state-search`
  unless `entries_deferred == 0` or `--allow-deferred-corpus-replay` is passed.
- Protected `seed` and `boundary` corpus entries that remain `not_found` past
  `retain_not_found_runs` now stay active (counting `not_found_runs` and
  reporting `protected: true`) rather than producing a guaranteed
  `protected_purpose_history` refusal, and rediscovering a retired chain kept
  active now merges its retired history (including `ever_passed`) and classifies
  it via `replay_classification` (`fails_again_after_passing`, `now_passes`,
  etc.).
- Exported `CORPUS_PROTECTED_BREAKDOWN_KEYS` (`boundaries`, `seeds`,
  `failure_owners`, `history`) in `scripts/chain_corpus.py` and documented
  `ever_passed`, current-run new signature owners, and all four breakdown
  buckets in `docs/chain-corpus.md`.
- Shards failing strictly on findings (not control, infrastructure, timeout,
  expected-points, or policy errors) now record signed `failed_findings` delta
  provenance so `corpus merge`, `publish_deltas`, and `publish-shard --siblings`
  publish their exploration discoveries without applying replay updates while
  keeping plain `failed` deltas refused.
- Aligned the `state_search.corpus` schema reference in
  `scripts/profile_schema.py` (`docs/writing-profiles.md`) with
  `ChainCorpusConfig` defaults and types (`replay_max_entries` `>= 0` default
  `100`, `max_entries` default `1000`, `replay_shard` `int (>= 0) | all`
  default `0`, `error_on_deferred` default `false` / `true` under
  `replay_only`, `seed_chains` `list<string>`).
- Updated `docs/performance-tuning.md`, `docs/how-it-works.md`, and
  `scripts/profile_schema.py` (`docs/writing-profiles.md`) to separate exact
  or self-verified speed knobs from fidelity/coverage-trading knobs, document
  the exact `fault_handler_early_stop` (`off`, `self_branch`, `any`) and
  `skip_followup_on_terminal_fault` predicates, and clarify the emulated-time
  `progress_stall_timeout_s` early-exit rule.
- `--point-budget-s` now bounds individual `state_search` recovery boots in
  both single-worker and multi-worker runs (recording `wall_timeout` cleanly),
  while guarding read-set donor recording, truncated-trace child expansion,
  and snapshot/preflight/cross-check verification against spurious failures.
- `tardigrade perf check` (and `performance_budget.check_budget`) now refuses
  budgets with zero checks (exit 2), and the example budget in
  `docs/performance-budgets.md` now checks `"audit.points.timeout": 0` and
  `"audit.points.infrastructure_error": 0` and notes that point/boot counts
  include budget-stopped points.
- `stimulus_early_stop` now expires all remaining pending stimulus frames
  (including undelivered frames) at the final slice when success criteria have
  already held, releasing the boot for normal classification (`success` plus
  `stimulus_incomplete`) instead of turning it into a budget `timeout`;
  `docs/performance-tuning.md` and `docs/writing-profiles.md` now state how
  `off` vs `slice`/`immediate` interact with queued frames and the default
  half-budget response deadline.
- `StimulusAPI` (`scripts/stimulus.py`) now records `require_previous_reset_kind`
  mismatches as intentional `reset_cancelled` events (so unused frames pass
  `stimulus_completion`), routes `UartSession` lines only to waiting frames on
  that session/peripheral, and treats a `response_predicate` returning `None`
  as "not mine" (ignoring echoed commands or log lines instead of rejecting).
- Clarified `fault_sweep.reset_mode` in `docs/writing-profiles.md` and
  `scripts/profile_schema.py` (both `warm` and `cold` run `machine Reset` and
  clear `volatile_regions` without recreating peripherals; `cold` also saves
  and restores NVM around the reset) and fixed `prepare_cold_reset` reading
  `slow` flash backends via `.Nvm`.
- Clarified in `docs/how-it-works.md` and `docs/writing-profiles.md` that
  multi-mode `torn_word` / `mram_torn_word` lists assign modes by interleaved
  weight across each concrete plan (with SplitMix64 fallback only for
  standalone single-point replay).
- `CustomMemoryFaultTracker` now captures multi-unit program fault snapshots
  after all units in the write have been resolved, so trailing units reverted
  to their pre-write bytes after an earlier unit cut are not recorded with
  their intended bytes in `FaultMemorySnapshot`.
- Fixed four issues observed against multi-phase Cortex-M targets:
  - In-run CPU resets completed at reset-handler re-entry now record
    `firmware_requested` (when preceded by `fault_sweep.firmware_reset_symbol`)
    or `warm` (when unsolicited) consistently across `boot_cycles[].reset_kind`,
    `reset_kind`, `final_reset_kind`, and `boot_reset_kinds` with or without a
    power domain.
  - Zero-progress stalls in the exception-return range
    (`0xF0000000`–`0xFFFFFFFE`, such as `0xFFFF7FFE`) or outside
    `pc_expected_range` are now stopped early and judged as `cpu_lockup` /
    `hard_fault` (`status: cut_and_judged`) with the stuck PC recorded rather
    than timing out against `--point-budget-s`.
  - `semantic_assertions.phases.<name>` and `stimulus_completion`
    `clean_phases` now fail closed when a required `update_sequence` phase
    record is missing or renamed (`path: phases.<name>`,
    `actual: <missing phase record>`, `reason: missing_phase_record`).
  - `CustomMemoryFaultTracker` now synchronizes outer torn bytes of sub-unit
    program faults to the target backing store (matching
    `LastFaultPostFaultBytes` and the fault snapshot) and binds offset-returning
    `(effectiveOffset, effectiveBytes, ...)` `ProgramHook` signatures.
- Finding-bearing `FAIL` verdicts are now preserved (appending the auxiliary
  incompleteness note without flipping `verdict_status` to `error`) when
  geometry preflight, state-fuzz, fuzz-crash, terminal-error, or
  authorization-review checks are incomplete; `PASS` and zero-finding
  missing-expected-issues `FAIL` verdicts still downgrade to `INCONCLUSIVE`.
- `known_findings` now excludes dismissed and timed-out rows from raw
  candidate-state discovery, counts distinct failure states (not raw points)
  for `summary.runtime_sweep.unclassified_findings` when no classes are
  configured, and documents legacy cross-list OR semantics and all five
  `unclassified_states[].reason` values in `docs/writing-profiles.md`.
- `success_criteria.allow_fault_after_success: true` now suppresses nonzero
  `CFSR`/`HFSR` on ARMv7-M/v8-M cores while the CPU remains in the deliberate
  post-success fault exception (`IPSR` 3-6) and all success checks held before
  and at run end (recovered thread-mode faults and uncorrectable MRAM reads
  remain classified as faults).
- Aligned `docs/how-it-works.md`, `docs/writing-profiles.md`, and generated
  profile/report field references with code for timeout campaign-incomplete
  `FAIL` verdicts, `expect.control_outcome` fault-point comparison, explicitly
  declared `metadata_fault_regions` (`named_metadata_only`) coverage, and
  `update_trigger: auto`-only discovery.
- Parallel sweep `ProcessPoolExecutor` pools (`scripts/sweep.py`) now install
  an `_inherit_environment` initializer so workers under Python 3.14+
  `forkserver` receive the caller's current `os.environ` instead of a stale
  forkserver startup environment.
- Stabilized fake subprocess IPC and `memory.events` writes in
  `tests/test_oom_kill_classification.py` and
  `tests/test_r68_workers_idle_exit_and_cache_peak.py` using atomic temp-file
  renames and `fcntl.flock` serialization.
- Switched CI `self-test`, `.github/actions/setup-oss-validation`, and
  `tracked-profiles-sweep` to the portable Renode 1.17.1 archive (removing
  `actions/setup-dotnet`), and cached `tardigrade-runner:1.17.1` in
  `one-command-demo` with `--cache-from` in `./demo`.
- Instruction-skip finding validation (`scripts/finding_validator.py`) no
  longer dismisses a finding as `defense_in_depth` when skip-model replay fails
  in infrastructure or times out (keeping it reportable as `stage: validated`,
  `disposition: replay_infrastructure_error`), and `candidate_findings > 0` now
  marks `security_aggregate.status` as `INCONCLUSIVE` when no validated
  findings exist (with invalidated `candidate`/`dismissed` rows excluded from
  `security_bypass_points`).
- Fixed `fault_sweep.phase2_fault.state_search.first_cuts` reference docs to
  document its actual `mapping` type and `quick` default, recorded
  `first_cut_mode` in `recovery_state_search` summaries and console output, and
  rejected `first_cut_mode: quick` under `--require-complete-state-search`.
- Generation-two+ recovery state searches with `cross_check_every > 0` now
  cross-check the first generation-two state in addition to every
  `cross_check_every`th boot so small searches run at least one live check, and
  `--require-complete-state-search` now rejects zero live cross-checks without
  a passing `determinism_preflight` when generation-two+ states were booted or
  `cross_check_every: 0`.
- Sampled `snapshot_start` verification mismatches (`verifications_failed > 0`
  or `followup_verifications_failed > 0`) now fail closed: verdicts become
  `INCONCLUSIVE`, `security_aggregate` marks the run inconclusive, and
  `--require-complete-state-search` rejects non-zero mismatch counts even after
  cold-boot fallback because earlier snapshot-started boots were unverified.
- When `fault_sweep.max_writes_cap` truncates calibrated writes, the report now
  records `summary.runtime_sweep.writes_cap: {calibrated, cap}`, sets
  `summary.has_warnings: true`, appends
  `(WARNING: writes M..N-1 not cut: max_writes_cap)` to the verdict, and
  preserves `writes_cap` across `tardigrade report --rejudge`.
- Non-timed-out faulted rows with `semantic_observation_failures` (such as an
  absent semantic assertion path or out-of-range list index) now record the
  `semantic_observation` issue reason and count in `issue_points` and
  `security_aggregate` instead of passing silently while rows report
  `effective_outcome: checks_failed`.
- `expect.allow_control_only_issues: true` now requires concrete control
  finding evidence (non-zero `control.issue_count`, failed checks, control
  finding codes, or passing `semantic_assertions.control`) when
  `control_outcome` is `success`, and runs the clean-verdict calibration
  coverage gate before the control-only `PASS` branch.
- `compute_verdict` now reports actual issue and brick counts on `PASS`
  verdicts with findings under `expect.should_find_issues: true` and
  `expect.mode: exploratory` instead of falling through to
  `PASS — 0 bricks, N resilient rollbacks` or `PASS — 0 security bypass points`.
- `compute_verdict` and `summarize_runtime_sweep` now enforce
  `expect.required_issue_reasons` (exact `issue_reasons` key lookup) and
  `expect.ignored_issue_fault_types` (recording `ignored_issue_points` and
  reporting ignored points on `PASS`), serialize both into `report.expect`, and
  document `allow_semantic_only_issues` and `brick_rate_min` as
  `scripts/self_test.py`-only controls.
- `is_resilient_rollback` now requires an effective `previous_image` outcome
  with a matching previous-image digest (`previous_image_evidence: matched`),
  no anti-rollback rejection, and the previous image allowed by policy —
  `wrong_image` convergence and excluded `previous_image` rollbacks now remain
  issue points.
- Mid-slice `fault_sweep.stimulus_early_stop: immediate` halts now pause the
  active emulation slice instead of letting `emulation RunFor` fast-forward the
  remaining halted virtual time ahead of the host clock, eliminating the
  host-clock repayment carry-over onto the next boot's
  `pre_first_persistent_read_s` when `emulation.advance_immediately` is `false`.
  This resolves the previously investigated `pre_first_persistent_read_s` window
  (item 228), which was host-clock repayment from halted slice remainders with
  immediate advance off rather than early-boot emulation.
- Stopped classifying a CPU idling at a handler shared by both `Reset` and
  `HardFault` with no active fault exception (`IPSR == 0`) as `hard_fault` in
  `scripts/run_runtime_fault_sweep.py`, surfaced `ipsr` and distinct-vector
  context in `describe_hard_fault_signal()` (`scripts/audit_report.py`),
  regenerated `examples/nxboot_style` images with a separate fault handler,
  switched `profiles/nxboot_style_update.yaml` to execute mode on
  `platforms/cortex_m0_nxboot_tracked.repl`, and moved
  `profiles/security_toctou_{no,with}_protection.yaml` to execute mode on
  `platforms/cortex_m0_mapped_faultctrl.repl`.
- Unified audit-start chain-corpus preflight checks between `check_profile()`
  (`tardigrade check`) and `scripts/audit_bootloader.py`, raising `ProfileError`
  (`PROFILE ERROR:` single-line stderr, exit `2`, without `--keep-run-artifacts`)
  for every pre-calibration corpus refusal (empty replay-only or
  `--require-complete-state-search` corpus, unreadable/malformed corpus file,
  corpus configured while `state_search.enabled: false`, `replay_only` without
  `corpus.path`, or multi-component corpus) and documenting the refusals in
  `docs/installed-command.md`.
- Classified unreadable or malformed `--output` / `corpus.output_path` corpora
  in `tardigrade corpus publish-shard` under the dedicated `invalid_output`
  refusal rule (naming the failing output path and loader error without writing
  to `--output`) instead of `invalid_delta`, and added `invalid_output` to
  `CORPUS_REFUSAL_RULES`, generated schemas, and `docs/chain-corpus.md`.
- Replaced `tempfile.NamedTemporaryFile` (`0600`) with umask-honoring atomic
  writes for merged state-search reports (`scripts/merge_state_search.py`) and
  kept checkpoints rewritten by `_write_chain_corpus()`
  (`scripts/audit_bootloader.py`), and moved corpus publication `flock` files
  out of corpus directories into a per-user temp lock directory so corpora and
  deltas leave no hidden `.<name>.lock` sidecars behind.
- Printed the one-line publication summary (`published <path>: added N, kept N,
  retired N`) on stdout for both forms of `tardigrade corpus merge` (matching
  `publish-shard`).
- Skipped redundant per-row `.read_fault_summary.json` sidecar `fsync` writes
  in `scripts/run_runtime_fault_sweep.py` when read faults are inactive or
  unchanged (while preserving per-row checkpoint read-fault summaries and the
  end-of-batch sidecar write).
- Initialized `entries_approximate: 0` in `RecoveryStateExplorer._replay_corpus()`
  (`scripts/recovery_search.py`) so approximate chain-corpus resolutions during
  both serial (`workers: 1`) and concurrent (`workers > 1`) replay no longer
  raise `KeyError: 'entries_approximate'`.
- Scoped `_failed_memory_check_items()` in `scripts/result_checks.py` to the
  effective boot cycle (matching `fault_classification._effective_boot_signals()`)
  so multi-boot rows that fault on cycle 0 and recover cleanly on their final
  boot keep `effective_outcome: "success"` instead of `"checks_failed"`, while
  retaining per-cycle memory check failures in `failed_checks_detail` tagged
  with their integer `cycle` index (`cycle: 0`, etc.); aligned
  `scripts/check_report_formats.py` and `docs/writing-profiles.md`.
- Replaced BuildKit-only `ARG TARGETARCH` and `COPY --chmod=` directives in
  `docker/runner.Dockerfile`, `docker/demo.Dockerfile`, and
  `docker/oss-validation.Dockerfile` with `dpkg --print-architecture` and
  `RUN chmod 755` so Docker images build cleanly under Docker's legacy builder
  (`DOCKER_BUILDKIT=0`) as well as BuildKit.
- `prepare_renode_command()` for `--renode-test docker://IMAGE` now passes
  `--user <uid>:<gid>` and `-e HOME=/tmp` so container runs do not leave
  root-owned files in host temporary directories, and `audit_bootloader.py`
  turns temporary-directory cleanup `OSError` failures into a stderr warning
  naming the path instead of changing a passing audit's exit status.
- Enforced `--point-budget-s` per point inside batch runners, added per-batch
  `.partial.jsonl` checkpoint recovery on timeout (recovering complete validated
  batch result files first, preserving cumulative `read_fault_summary`, and
  retrying a single remaining unreported cut when deadline budget allows), and
  checked point budget before `live_cut_not_injected` on over-budget live
  cross-checks.
- Preserved uncorrectable marks on untouched power-loss program cuts, cleared
  volatile memory in `prepare_clean_phase1_state()`, restored `update_sequence`
  baselines in Calibration Phase 2, preserved `update_sequence` Phase-1 reset
  kind in trace replay, and emitted `mram_fault_evidence` in Python trace replay
  when tracking from reset.
- Aligned sampled multi-mode `first_cut_states` with executed torn-word modes,
  restricted `executed_cuts_only` `first_cut_states` to injected cuts without
  mutating candidate counts, and preserved full span length on `hex_truncated`
  state-comparison ranges.
- Classified unmapped instruction fetches as boot faults and verified vectors on
  Cortex-M lockups; auto-loaded `symbols_elf` in `scripts/debug_point.py` and
  `scripts/report_formats.py`, kept `--stop-at first-fault` active across the
  boot window when paired with image/stimulus checks, and latched interactive
  GDB auto-pauses after user resume.
- Measured `stimulus` `response_timeout_s` per delivered handoff step, mirrored
  `stimulus_early_stop` and response deadlines in exported standalone
  reproducers, preserved clean-phase `stimulus_status` in
  `update_sequence.phase_records`, and exempted pre-reset sub-boots in
  `stimulus_status.by_boot` from `require_exchanges`.
- Excluded verified `verify_only` and tolerated paths from
  `reference_state_atomicity` non-atomic cut violations and judged `append_once`
  repeat cycles against unexpected cut prefixes
  (`rewritten_after_unexpected_cut`).
- Resolved built-in Tardigrade peripherals from `REPO_ROOT` in
  `scripts/export_repro.py` under external `--repo-root`, externalized oversized
  `setup_args` / `stimulus_frames` / `state_probe_config` payloads via
  SHA-256-verified file transport, calibrated execute auto-batching from
  measured calibration speed while honoring `program_trace_file`, preserved
  worker chunks under `--keep-run-artifacts` while always cleaning transient
  `.tmp` / `.dotnet_bundle` directories, and kept parallel corpus replay prefix
  ownership deterministic when later final cuts finish first.
- `run_concurrent_state_search()` now tracks each worker as it starts and
  `RenodeStateSearchWorker.start()` closes log handles on exception, so a
  partial multi-worker launch failure terminates all already-started workers
  (including aborting a reused `audit_session` placed into `rs_worker` mode)
  and leaks no open stdout/stderr log handles.
- Concurrent state search (`workers > 1`) with `recovery_coverage` now
  propagates the qualified `selected_mechanism` from worker 0's parity
  preflight to every worker via an acknowledged `configure_coverage` IPC
  command (and carries `coverage_mechanism` on `boot` requests), failing closed
  with `WorkerInfrastructureError` if any worker refuses or fails to apply the
  selected mechanism.
- `_merge_read_set_segments()` in `scripts/run_runtime_fault_sweep.py` now
  tracks cumulative `written_spans` from earlier boot cycles and subtracts them
  (via `read_set_reuse.subtract_byte_spans()`) from each subsequent cycle's
  `read_spans`, restoring `read_set_reuse` hits on multi-cycle recovery
  campaigns where cycle 0 overwrites storage unread and later cycles read it
  back while preserving soundness for untouched bytes first read on later
  cycles.
- `_structured_checks_hold_mid_slice()` in `scripts/run_runtime_fault_sweep.py`
  now reads the single observations `dict` returned by
  `evaluate_structured_success_checks()` / `evaluate_success_checks()` without
  tuple-unpacking it (which previously raised `ValueError` caught as `False`),
  allowing `fault_sweep.stimulus_early_stop: immediate` to halt the CPU
  mid-slice when configured `memory_checks`, `config_checks`, or
  `bootloader_integrity` hold and reporting the mid-slice virtual halt timestamp
  in `stopped_at_emulated_s`.
- `RecoveryStateExplorer._corpus_boot()` now strips internal
  `_read_set_observation` payloads from corpus-replay result rows (and skips
  recording read-set observations during corpus replay in both single-worker
  and concurrent state search), preventing `TypeError: Object of type bytes is
  not JSON serializable` in `write_audit_report()` under `workers > 1` with
  `read_set_reuse: true` and eliminating leaked internal blobs under
  `workers: 1`.
- `fault_sweep.stimulus_early_stop` now evaluates configured `memory_checks`,
  `config_checks`, `bootloader_integrity`, and markers before mid-slice halt in
  `immediate` mode (and never halts mid-slice on fire-and-forget frame delivery
  without a `response_predicate`), remains active during clean
  `update_sequence` setup and follow-up cycles run under calibration, and stops
  deferring early stop once the CPU enters a Cortex-M fault exception (`IPSR`
  3–6) or lockup instead of looping until `max_step_limit`.
- `state_search.snapshot_start` now proactively refuses `ArrayMemory` XIP
  regions that break Renode `Save`/`Load`, tears down deserialized `Machine`
  instances and recreates a clean cold-boot `Machine` from the `.repl` platform
  (restoring volatile-region bindings, peripheral hooks, and observer targets)
  whenever verification falls back to cold boots or runs a cold reference check
  after loading a snapshot, runs ordinal-1 cold-boot verification on the
  pristine `.repl` machine first, and re-attaches `ReadSetTracker` on freshly
  loaded follow-up snapshot machines when combined with `read_set_reuse: true`.
- Exported standalone reproducer bundles (`reproduce_recovery.py`) now honor
  `success_criteria.allow_fault_after_success` across cycle 0 and follow-up
  boot cycles using the same interrupt-begin and slice-poll fault-timing rules
  as `scripts/run_runtime_fault_sweep.py` (`checks_held_before_fault`,
  `uncorrectable_read_triggered_fault`), reproducing intentional post-success
  fault exceptions as `success` while still classifying pre-success,
  uncorrectable-read, lockup, or post-fault check-breaking exceptions as
  `hard_fault`/`bus_fault`.
- `reference_state_atomicity` now validates worker clean setup
  `update_sequence.phase_records` (`control.baseline`, `control.clean_state`,
  and `forbidden_reference_paths`) before returning early on non-`"success"`
  final boot outcomes, so corrupted worker baselines fail closed even on
  terminal-fault rows while still skipping post-fault boot-cycle comparisons.
- `state_search.workers > 1` now runs true concurrent multi-worker search on
  sharded state searches (`shard_count > 1`) via `ShardedRecoveryStateExplorer`
  with shard-aware frontier prefetching (avoiding speculative boots of foreign
  shards) and reuses the persistent emulator session across calibration, clean
  control, and Worker 0 when `workers > 1` (preventing extra calibration and
  control emulator startups).
- `state_search.snapshot_start` now holds `stimulus` delivery across
  `load_machine_snapshot()` and persistent-memory overlay, re-queues
  fault-phase declarative stimulus frames, re-runs the active recovery
  `setup_script` (re-attaching IronPython peripheral listeners and per-boot
  host stimulus frames on the freshly deserialized `Machine`), and calls
  `stimulus.after_machine_reset()` before starting execution; capture also
  refuses snapshots if stimulus fired before the snapshot point or if snapshot
  serialization fails.
- `state_search.snapshot_start` now gates capture with the same multi-region,
  OTP, secondary persistent peripheral (`OTPMemory`, secondary `NVMemory`,
  `SPINORFlash`, `I2CEEPROM`, `CFIFlash`), multi-CPU, and non-CPU DMA bus
  master safety checks as `read_set_reuse`, restores pending OTP snapshots
  during overlay defense-in-depth, and records `verification_wall_s` in
  `recovery_state_search.snapshot_start` (merged across workers and shards and
  reconciled in `tardigrade perf analyze` under
  `campaign_wall_time_breakdown.phases_s.snapshot_verification_s` and
  `boot_time_breakdown.snapshot_overhead`).
- `tardigrade perf analyze` now reports unit-consistent boot counts under
  `audit.boots` instead of mixing control `boot_cycles` with state-search
  `states_booted` or dropping sharded corpus-replay boots when
  `replay_boots_counted_in_states_booted` is `false`: `outcome` and
  `total_observed` (`boot_cycles` / `total_boot_cycles`, `unit: "boot_cycles"`)
  count physical boot cycles across control, fault, exploration, and
  corpus-replay rows, while `booted_states`, `total_booted_states`,
  `state_search`, `state_search_cycles`, and `corpus_replay` expose state and
  cycle counts separately and exclude reused rows.
- `tardigrade perf check` fails closed on `pre_first_persistent_read` budgets
  whenever `first_persistent_read.unobservable_states > 0` (or calibration
  first-read observation is unobservable), and `summarize_boot_time_breakdowns`
  emits `null` rather than `0.0` for `totals_s.pre_first_persistent_read_s`,
  `shares.pre_first_persistent_read`, and
  `percentiles_s.pre_first_persistent_read_s` when any booted state lacked
  first-read observation.
- Exported standalone reproducer bundles now record per-cycle
  `signals.uncorrectable_read` (`read_observed`, `word_addresses`, clearing the
  read log between boot cycles) and `signals.uncorrectable_words_at_fault` in
  `reproduce_recovery.py`, preserve the row's cut address in bundle inputs, and
  recompute `_annotate_uncorrectable_cut_word()` in `repro_bundle_checks.py` to
  verify `uncorrectable_read_of_cut_word` presence, `finding_address`, and
  per-cycle attribution against the report row (or list it in
  `unchecked_failures` when read-address logging is unavailable).
- `reference_state_atomicity` `repeat: append_once` now reports only the cut
  violation when an unreadable or unexpected cut cycle is followed by a valid
  repeat progression consistent with 0 or 1 cut applications
  (`before + delta * cycle_index` or `before + delta * (1 + cycle_index)`,
  remaining consistent on later cycles), and preserves both valid expectations
  in repeat violation evidence instead of emitting a spurious
  `rewritten_repeat` failure.
- `reference_state_atomicity` now validates every earlier boot cycle
  (`boot_cycles[:-1]`) on multi-cycle control rows for untouched preservation,
  unexpected or `forbidden_reference_paths` leaves, `verify_only` integrity,
  coherent non-append changed paths (all `before` or all `after`), and
  per-cycle `append_once` progression (`before + delta * (k + 1)`), failing
  closed instead of returning after checking only the final control cycle.
- `reference_state_atomicity` with `first_boot_fault.skip_untouched: true` now
  skips transient cycle-0 extra leaves classified as `untouched` on recovered
  faulting boots (recording `phase = "skipped_fault_cycle"`), while continuing
  to report `rewritten` extra leaves on cycle 0 and any extra leaf persisting
  onto repeat cycles.
- `reference_state_atomicity` now validates declared `control.baseline` entries
  and clean-phase `control.clean_state` entries against every fault row's own
  `update_sequence.phase_records` before adopting that worker's last uncut
  phase as `before_state`, so parallel fault workers with incomplete or dirty
  setup phases fail closed instead of silently passing against an invalid
  baseline.
- Exported standalone reproducers (`reproduce_recovery.py`) now honor the
  profile's recorded `phase2_time_slice_s` (`max(0.001, time_slice_s)`) without
  clamping it to `0.05` s when `image_scoped_checks` is false, matching
  `run_runtime_fault_sweep.py`'s `run_until_done()` so queued post-boot host
  stimulus can complete across all boot cycles before `memory_checks` stop the
  boot.
- Standalone reproducers compare expected and observed memory-check failures
  within the boot cycle that produced them, while retaining top-level
  comparison for older single-boot reports.
- Profile-driven corpus publication now enforces regression and changed-failure
  guards, rejects group-size drift as an exact chain-key replay, and keeps an
  approximate substitute from changing the committed chain's result history.
  Publication also refuses completed replay records that lack a matching final
  replay row, while live cross-check failures retain already completed rows.
- CPU-domain firmware resets now complete stimulus boot transitions at reset
  entry even without terminal success criteria, including phase-specific
  update sequences and exported standalone reproducers.
- Reference-derived atomicity checks now skip failed final boots, reject extra
  probe leaves, support integrity-only containers, and expose only violating
  untouched and rewritten evidence without collapsing conflicting repeat
  values. Reproducer checks preserve the initial and final boot outcomes and
  compare the exact cut/repeat path evidence, including missing evidence.
- Corpus replay and publication preserve protected identities, refreshed key
  hints, and same-run boundary history; replay policies now reject deferred or
  approximate shard merges before replacing the working corpus.
- Standalone reproducers preserve live ECC repairs, reference-atomicity boot
  evidence, persistent-memory aliases, package imports, and portable Renode
  includes across export.
- Runtime recovery keeps approved-image dwell evidence, reset and boot-role
  identity, marginal-operation ownership, and live ECC state across follow-up
  boots; CPU-domain firmware resets now complete pending host stimulus at reset
  entry.
- Reproducer bundles preserve their analysis ELF, reset identity, and
  selected state across relocation instead of silently falling back to the
  boot image or a fresh reset context.
- Corpus resolution and emitted checks honor the configured symbol source,
  including a separate analysis ELF, rather than always consulting the
  bootloader image.
- Recovery-coverage source scopes preserve full DWARF paths, preventing files
  with the same basename from being conflated.
- Corpus symbol resolver commands accept and validate a source label, so
  `symbols_elf` failures identify the artifact that actually supplied DWARF.
- The complete-state-search gate falls back to `issue_points` when a profile
  intentionally has no known-finding classes, while retaining strict
  unclassified-finding checks when classified evidence exists.
- Standalone reproducers stage active setup scripts, boot hooks, support files,
  and resolved automatic volatile-memory regions, so their runtime setup
  matches the original campaign after export.
- First-cut coverage accounting credits unique equivalent one-cut chains from
  an evaluated generation-one boot without letting duplicate replay rows
  inflate coverage.
- Offline state-search merging normalizes reported search orders before shard
  agreement and call-context compatibility checks, closing mixed-case and
  surrounding-whitespace bypasses of the dynamic-order rejection.
- Offline state-search merging keeps each live cross-check bound to its exact
  cut chain. A budget-stopped merge reports missing checks as
  `cross_checks_skipped_by_budget` only when that chain belongs to a stopped
  shard; a completed owning shard still rejects missing evidence even when a
  peer stopped.
- Calibration-stop filtering no longer creates or caches an empty binary erase
  trace when no erase survives the stop boundary. Header-only CSV exports stay
  reusable, and stale binary and call-context companions are removed.
- Offline report merging rejects call-context shards that claim a dynamic
  search order, matching profile and live-explorer validation.
- Call-context shard ownership now carries durable collapsed-state assignments
  into stopped-search frontier projection. Because shard-local boot feedback can
  reorder generation-one parents, call-context partitioning rejects
  `coverage_guided` and `best_first`; `breadth_first` and `write_site` retain
  exact merged/unsharded parity.
- Calibration-stop filtering now applies to write, erase, and exact-program
  call-context companions as well as their trace CSVs. Cached calibration no
  longer fails when a time slice recorded later context entries, and empty
  native exports remove stale companion files.
- Intermediate corpus-replay rows now carry their configured prefix identity
  and accumulated resolution evidence, so known-finding classification never
  mistakes them for exploration and requires exact evidence for stable-ID
  acceptance. Prefix and final rows are explicitly distinguished: only final
  rows grade the full corpus entry or satisfy full-entry debug selection, while
  prefix findings remain available to reports. Delta merge and guarded
  publication also select the same deterministic replay record, including when
  a completed replay follows a missing or budget-limited result. Corpus delta
  schema v2 requires the final-row marker and rejects ambiguous v1 shard
  output, which must be regenerated before publication.
- Recovery setup now holds stimulus delivery across every pump path, rebinds
  reset observers and firmware symbol hooks after snapshot replacement, and
  preserves explicit firmware-reset reasons across generation and redundant
  completion callbacks. Unsolicited resets advance the physical boot identity
  with a non-requested reset kind, while logical-cycle records retain stimulus
  events from every physical boot with non-overlapping event bounds.
- Result finalization preserves specific timeout and infrastructure error kinds;
  a timed-out follow-up no longer masks an independent infrastructure failure.
- Known-finding replay identity now requires complete exact resolutions and
  validates named-range and final-row addresses. Explored keyed chains can use
  positional fallback, and cross-disposition path conflicts fail closed.
- Machine resets advance stimulus boot identity monotonically, rebuild paced
  hooks only on the restored CPU, and hold unpaced follow-up frames until
  recovery setup and flash restoration finish.
- Multi-component state search forwards configured torn-word pins, applies
  first-cut pins only to generation one, and uses the same pinned outcome for
  distinct-state reduction. Completed shard replays supersede deferred records
  for the same corpus entry regardless of delta order.
- Known-finding chain IDs are now derived from exact observed corpus keys
  instead of trusting the requested replay ID. Approximate, incomplete, or
  contradictory replay evidence fails closed, while exact keys remain stable
  when operation indices move. Exact path matchers also reject conflicting or
  value-less duplicate observations instead of keeping the last value.
- Corpus replay emits an explicit record for every entry deferred by count or
  wall-time limits. Guarded publication preserves those entries unchanged and
  permits re-keying only for the first completed resolution of an unresolved
  ordinal seed; established keyed seed and boundary IDs remain protected.
- Host stimulus response predicates are scoped to their originating boot,
  follow-up-hook frames wait for the pending reset, and quiet time accumulated
  before an earliest-delivery tick now counts toward the independent quiet
  gate.
- State-search first-cut reduction and application now use the same pinned
  operation-qualified torn-word mode. Quick planning retains in-range override
  points before applying the overall cut cap.
- An unresolved initial budget timeout now keeps timeout outcome and error
  labels even when independent infrastructure evidence is present. A later
  timeout is treated as judged follow-up telemetry only after a concrete
  initial terminal observation.

- Reproducer bundles now check the report row's invariant, state-relation,
  semantic-check and memory-check failures as well as its boot outcome.
  `run.sh` used to exit 0 whenever the boot outcome matched, so a finding that
  boots successfully and then fails a check counted as reproduced after the
  failure had gone. A bundle now carries the profile's state probe, invariant
  providers and the sweep's check modules under `checks/`, lists the recorded
  failures it observed again, the ones it did not, and any the row does not
  record, and exits 1 unless they match. `export-repro` refuses a row with a
  recorded failure that a single recovery boot cannot show again.
  `check_repro_bundle.py reproduce` selects rows that boot and fail a check.
- `tardigrade debug` on a profile whose `pc_in_slot` success slot is entered
  at reset. `--stop-at first-fault` ended its search as soon as the PC was in
  that slot, which is the first instruction, and reported "no fault occurred"
  for states whose report row records a fault. After `--stop-at
  recovery-reset`, GDB's `continue` was interrupted at every 20 ms harness
  poll before it could reach a breakpoint. The search now runs for the whole
  boot window, and `continue` runs to a breakpoint, a fault or the end of the
  window. Targets that reach the success slot through a boot stage are
  unchanged.
- Phase-two fault points on supported `mram` and `fast` backends now run the
  configured follow-up boot cycles and hook, expose per-cycle semantic state
  and multi-boot analysis, and draw a weighted torn-word mode independently
  for each cut. MRAM points also carry uncorrectable-word metadata across both
  reset boundaries and attribute uncorrectable reads to the recovery or final
  boot that made them.
- A `MappedMRAMTracker` registered under a sysbus name without "mram" in it
  (for example `tracker`) is now handled as an MRAM backend by the runtime
  sweep, as the profile loader already did. Such a platform used to run on the
  fast-flash path: trace replay and computed recovery states left an
  interrupted program word untouched whatever `mram_torn_word` selected while
  the live tracker applied the mode, and the tracker's `FaultEverFired` latch
  was never cleared, so after the first live cut in a Renode batch later live
  cuts were not injected and replayed recovery boots stopped after their first
  slice with `fault_fired`. Every trace-replay live cross-check on such a
  platform failed. Results on these platforms can change at cuts where the
  recovery boot reads the interrupted word.
- `tests/nativeaot_runfor_bug.robot` now asserts the loop PC instead of any
  nonzero PC. Renode 1.17.1 raises a BusFault on the NVMemory fetch and locks
  up at `0xeffffffe`, which the old check counted as executing. The fetch path
  is not Native-AOT specific: 1.16.1 (.NET) hangs in `RunFor`, 1.17.0 aborts
  the machine, and 1.17.1 faults. The `renode-latest-canary` step is renamed
  "NVMemory fetch-path RunFor test (expected FAIL)" and still expects the
  control to pass and the fetch-path test to fail.
- The weekly MCUboot-HEAD zero-day job no longer reports
  `mcuboot_head_scratch_stm32f4_writeback.yaml` as `INCONCLUSIVE -- could not
  trigger firmware update.` The job builds against Zephyr `main`, which signs
  STM32 MCUboot applications with a `0x400` header, but the profile pinned
  the Zephyr 3.7 value `vector_table_offset: 0x200`, so every trigger-discovery
  calibration failed the exact VTOR check. `success_criteria.vector_table_offset`
  now accepts `image_header`, which reads `ih_hdr_size` from the expected
  image when the profile loads. `mcuboot_head_scratch_stm32f4_upgrade.yaml` and
  the writeback profile that inherits it use it. The writeback profile's
  `phase2_wall_timeout_s` rises from 90 to 300: recovering from a cut at the
  first write redoes the whole swap, which took 70-86 s wall on a loaded host,
  and one run hit the 90 s limit and left the campaign incomplete.
- ARMv6-M targets (Cortex-M0, M0+, M1 — identified automatically from the
  platform's CPU type via `cpu.Model` and `.repl` `cpuType`, with no new
  profile key) now ignore `CFSR` (`0xE000ED28`) and `HFSR` (`0xE000ED2C`),
  which do not exist on ARMv6-M silicon even though Renode models them. Fault
  classification on ARMv6-M relies on the active exception number (`IPSR`),
  HardFault handler entry, and lockup only, while ARMv7-M and ARMv8-M keep
  full `CFSR`/`HFSR` checks. Simplified `HardFault_Spin` in
  `examples/deliberate_crash_report/app.c` to spin directly on `b .` without
  clearing nonexistent `CFSR`/`HFSR` bits.
- Erased Cortex-M exception vectors (`0xFFFFFFFF`, or `0xFFFFFFF0..0xFFFFFFFF`
  in the `EXC_RETURN` range) no longer trap Renode in an infinite zero-progress
  exception-return loop until wall-clock timeout. `prime_bootloader_entry` and
  `run_until_done` in `scripts/run_runtime_fault_sweep.py` now detect erased
  Reset and runtime exception vectors (as well as architectural `cpu_lockup`
  states on Renode 1.17.0+), halt cleanly, record `lockup_observed` /
  `erased_vector_lockup` evidence, and classify the run as `hard_fault` (the
  same outcome a real lockup gets). Added the erased-vector fixture
  (`examples/recovery_vector_fault/profile_erased_vector.yaml`).
- `analyze_boot_cycles` in `scripts/boot_cycle_analysis.py` now labels a
  single-transition sequence whose initial boot succeeded and whose follow-up
  boot ended in a failure outcome (`hard_fault`, `no_boot`,
  `memory_checks_unmet`, `bus_fault`, `wrong_pc`, `misaligned_vtor`,
  `config_crash`, `config_lost`, `rollback_accepted`, `toctou_corruption`) as
  `failed_after_success` (with `failed_at_cycle`), rather than
  `changed_unconfirmed`. Unconfirmed slot/image reverts (`changed_unconfirmed`)
  and rollback statuses keep their existing treatment.
- `_effective_boot_result`, `_effective_boot_cycle_is_final`, and
  `classify_failure_class` in `scripts/fault_classification.py` now promote
  `failed_after_success` (and `oscillating` sequences that start with `success`
  and end in a failure outcome) to the failing cycle's outcome, slot, signals,
  and failure class so second-boot failures count as bricks or `boot_mismatch`
  issues in the verdict breakdown instead of disappearing behind cycle 0's
  `success`. Added second-boot fault (`profile_fail_second_boot.yaml`) and
  second-boot unmet-checks (`profile_unmet_checks_second_boot.yaml`) companion
  fixtures to `examples/two_cycle_recovery/`.
- `analyze_boot_cycles` in `scripts/boot_cycle_analysis.py` no longer labels a
  two-cycle observation `[X, Y]` with `X != Y` as `oscillating`. Single-transition
  failure-then-success runs (such as `['hard_fault', 'success']`) now report
  `recovered_after_failure` (with `recovered_at_cycle`), other unconfirmed
  single-transition changes report `changed_unconfirmed` (or
  `rollback_observed_unconfirmed` under an expected rollback schedule), and
  `oscillating` is reserved for three or more cycles with at least two
  transitions (`len(pairs) >= 3` and `transitions >= 2`).
- `_effective_boot_result` and `_effective_boot_cycle_is_final` in
  `scripts/fault_classification.py` now check `multi_boot_analysis["status"]`
  before honoring `final_boot_outcome` / `final_boot_slot`, promoting only
  success statuses (`converged`, `rollback_converged`,
  `recovered_after_failure`). Non-success multi-boot statuses (`oscillating`,
  `changed_unconfirmed`, `initial_no_boot_recovered`, `rollback_missing`,
  `rollback_late`, `rollback_observed_unconfirmed`,
  `rollback_observed_oscillating`, `stuck_revert`, `timeout`) are no longer
  promoted to their last cycle's outcome even after `annotate_boot_span_result`
  populates `final_boot_outcome`.
- `scripts/fault_classification.py` and `scripts/audit_report.py` now read
  per-boot criteria signals from the effective boot cycle
  (`_effective_boot_signals`, matching `_effective_boot_result`) instead of
  leaking stale cycle-0 failures onto a promoted final cycle, explicitly
  classify cycle-0 failure followed by final-cycle recovery via
  `result_recovered_after_failure`, and partition every issue point into a
  mutually exclusive `issue_breakdown` (`boot_mismatch`,
  `recovered_after_failure`, `semantic`, `invariant`, `metadata_delta`,
  `confirm_cycle`, `terminal_error_escape`, `other`) so `compute_verdict`
  always sums to `issue_points` (including a `recovered after failure`
  category when present).
- Recovery resets (`prepare_recovery_shell_state`, `reset_nvmc_for_recovery`,
  and slow-path Phase 2 resets in `scripts/run_runtime_fault_sweep.py`) now
  bypass `tracking_start_address` (`TrackingStartAddress = 0` and Python
  tracking-gate hook removed) so `recovery_writes` and Phase 2 write-progress
  observation count NVM writes performed during recovery regardless of the
  profile's Phase 1 tracking gate. Trace-replay fault runners
  (`run_trace_replay_fault_native` and `run_trace_replay_fault`) now also
  record `recovery_writes` in their result payloads.
- Scoped post-success fault suppression in `scripts/run_runtime_fault_sweep.py`
  and `scripts/profile_loader.py` behind an explicit
  `success_criteria.allow_fault_after_success: true` opt-in (default `false`),
  restored content-criteria evaluation (`memory_checks`, `config_checks`,
  `bootloader_integrity`, volatile/non-slot `marker_address`, `image_hash`, and
  `anti_rollback`) on follow-up boot cycles in `_boot_followup_cycle` (skipping
  only cycle-0-only assertions — `otadata_expect`, unconfirmed static in-slot
  header markers, and unconfirmed staging-only hash restrictions — without ever
  letting a skipped criterion count as held), and gated the `HardFault`
  vector-entry PC check in `collect_recovery_execution_evidence` identically to
  the `BusFault` vector-entry and `IPSR` checks when opted in. Uncorrectable
  MRAM reads remain `hard_fault` regardless of `allow_fault_after_success`.
  Updated `examples/deliberate_crash_report` to opt in and added no-opt-in,
  vector-entry-spin, and follow-up-cycle-before-checks fixture variants.
- `run_until_done` and `collect_recovery_execution_evidence` in
  `scripts/run_runtime_fault_sweep.py` now record when success checks first hold
  and when a fault exception (`IPSR` 3–6) becomes active (via an interrupt-begin
  hook and slice-boundary tracking) and compare their ordering. A fault
  exception that becomes active only after the run's success checks have already
  held (and continue to hold at stop, without being triggered by an
  uncorrectable MRAM read) no longer overrides success via `IPSR`, restoring
  pre-`c7c20c0` (`ca02138`) classification for firmware that deliberately enters
  a fault handler to record a crash report while keeping `hard_fault` detection
  (including `IPSR` and `mram_torn_word: uncorrectable`) for runs that fault
  before their success checks hold.
- `_boot_followup_cycle` in `scripts/run_runtime_fault_sweep.py` now passes
  `marked_at_fault=` (with formatted uncorrectable word addresses) and
  `p2_status=status` to `_attach_uncorrectable_read_signals` instead of the
  invalid `marked_offsets=` keyword, preventing a `TypeError` on follow-up boot
  cycles in `mram_torn_word: uncorrectable` mode when a marked word survives
  cycle 0.
- Short-image digest padding (in `ProfileConfig._compute_image_digests`,
  `scripts/sweep.py`, `scripts/trigger_discovery.py`, and writeback
  reconstruction) now supports an optional `memory.erase_fill` byte and
  otherwise classifies MRAM backends via `_is_mram_backend` (`0x00` for MRAM
  backends including `mramTracker`, `0xFF` for non-MRAM backends) instead of
  matching only the literal `flash_backend: mram`. At runtime, before images
  load, `run_runtime_fault_sweep.py` stops with a clear error naming
  `memory.erase_fill` and both values if the padding byte differs from the
  live backend's `EraseFill`.
- `_warn_fault_backend_compat` in `scripts/profile_loader.py` now matches
  platform heuristics against the platform filename (`Path(platform).name`)
  rather than the full path string, preventing spurious MRAM
  backend-compatibility warnings when a non-MRAM platform path passes through a
  directory whose name contains `mram`.
- `scripts/report_security_status.py` no longer appends a spurious
  `summary.runtime_sweep calibration coverage is unavailable` inconclusive
  reason to verified intentional zero-point control-only campaigns
  (`campaign_integrity.intentional_control_only: true`), aligning security
  aggregation with `scripts/audit_report.py` and `scripts/self_test.py`.
- The runtime fault sweep normalizes missing follow-up cycle records to an
  empty sequence before collecting state-probe observations for a single-cycle
  clean update phase.
- `fault_sweep.boot_cycle_hook` and per-phase `update_sequence` `boot_cycle_hook`
  paths now resolve through the shared profile input path helper across
  absolute paths, `repo_root`, the current working directory, and the profile
  directory, and missing hooks raise `ProfileError` at load time listing every
  tried path.
- The clean-control gate requires `image_hash` evidence only from
  `evaluation_mode: execute` controls. State mode copies the staging slot
  itself and judges the vector table alone, so it never produced that
  evidence and the gate rejected the thirteen state-mode profiles that declare
  `image_hash`, five of them in the CI self-test. The loader now warns that
  `image_hash` has no effect outside execute mode.
- The Robot suites that load `platforms/mps2_an521.repl` include
  `peripherals/TraceReplayEngine.cs` first, since the platform now declares a
  `trace_replay` peripheral of that type.
- Generated NuttX nxboot campaigns allow 120 seconds of recovery wall time,
  including clean-control follow-ups; control failures include phase and cycle
  stop reasons while remaining infrastructure failures.
- Heuristic sweeps now fail before planning when their selected backend lacks
  an address-bearing write trace, while direct word-write MRAM-style memory
  supplies width-aware traces for tiered planning and replay. Explicit
  heuristics force fine trace capture on fast backends, controller trace stubs
  are excluded, and direct-MRAM replay preserves the model's torn-word
  power-loss behavior.
- Recovery boots now verify and clear profile-declared volatile memory, and
  report an unmapped range or a volatile success marker that survives clearing
  as inconclusive instead of accepting stale SRAM as recovery evidence.
- Flash/OTP persistence and reset handling across multi-boot fault campaigns.
- Calibration caching and coverage validation for expanded fault plans.
- Probe state isolation between instruction-skip points and normalized,
  fail-closed GitHub Action result accounting.
- Update-protocol commit-path coverage and wildcard terminal-sink propagation.
- Trace-less trigger discovery now requires exact configured target evidence,
  and incomplete recovery observations remain timeouts instead of bricks.
- Removed three trace-less NVMemory writeback profiles that could not produce
  executable durability evidence under the fail-closed runtime contract.
- Clean writeback controls now execute normally without rerouting non-writeback
  state controls, and STM32F4 fine calibration exports complete address-bearing
  write traces.
- MCUboot hybrid evaluation now uses the backing-flash trace base, derives
  vectors from MCUboot image headers, validates secondary-slot images at their
  eventual execution address, and sends scratch or other out-of-slot writes
  through real execute-mode recovery.
- Calibration caches accept the explicit-width write traces emitted by current
  backends while retaining legacy three-column trace compatibility.
- Automatic batching treats writeback recovery replay as expensive work,
  isolating fault points and assigning conservative Robot timeout budgets.
- The experimental MCUboot state evaluator is now disabled for CLI audits
  unless `--allow-mcuboot-state-evaluator` is explicitly supplied; hybrid
  routing accepts only the exact ordinary power-loss wire type `w`, preserves
  per-point fault types, and remains conservative for overlapping trailers.
- Self-test expectation checks reject incomplete or infrastructure-invalid
  campaign reports before evaluating expected findings.
- OSS validation initializes and verifies a clean managed source worktree
  before attributing a built target to its exact revision.
- The MCUboot HEAD matrix build signs each test image with the application's
  `CONFIG_ROM_START_OFFSET` instead of a fixed 0x200 header and fails when the
  vector table at the signed header size is not a real handoff target. Current
  Zephyr links STM32 MCUboot applications at 0x400, so the zero-day STM32F4
  writeback sweep had been branching to address 0 and reporting
  `INCONCLUSIVE -- could not trigger firmware update`. The writeback profile
  again inherits the base VTOR and marker success criteria.
- Verified all four NuttX nxboot canary presets across 12 runs in `docs/nuttx-canary-verification.md`.
- Audited the MCUboot PR differential pairs in `docs/mcuboot-differentials.md`, verified all six profiles in `.github/workflows/mcuboot-head-zero-day.yml` in `docs/zero-day-results.md`, and removed the non-separating PR #1597, PR #2205, and PR #2206 pairs, their dedicated ELFs and images, and their helper scripts.
- Added `scripts/check_mcuboot_swap_tables.py` and `scripts/check_mcuboot_images.py` with `docs/mcuboot-asset-provenance.md` and `docs/mcuboot-pr2214-swap-offset.md`, rebuilt the PR #2214 nRF52840 swap-offset ELFs and `0x74000`-padded slot-1 image so `mcuboot_pr2214_offset_broken.yaml` and `mcuboot_pr2214_offset_fixed.yaml` separate on the control boot, and rebuilt `mcuboot_pr2199_move_{broken,fixed}.elf`, `mcuboot_head_offset.elf`, `mcuboot_pr2214_offset_geom_{broken,fixed}.elf`, and the full-slot offset images.
- Added `targets/tf_m_bl2/build_public_target.sh` and `targets/tf_m_bl2/generate_runtime_profile.py` for upstream `TF-Mv2.3.1` with MCUboot `v2.4.0` on MPS2 AN521, updated `scripts/run_runtime_fault_sweep.py` to preserve non-slot memory regions before Phase 1 when `erase_all_slots` is enabled, and documented the `SWAP_USING_MOVE` unconfirmed, confirmed, and `OVERWRITE_ONLY` findings in `docs/tfm-bl2-an521.md`.
- Updated `scripts/run_runtime_fault_sweep.py` to count `rc_injection` points toward calibration write requirements and route `driver_error` and `rc_injection` through `fault_peripheral`, and recorded runs for all 12 MCUboot fault types in `docs/mcuboot-fault-type-coverage.md`.
- Fixed the `FaultTracker` writeback overlay so erase operations evict overlapping uncommitted buffered writes instead of replaying stale pre-erase bytes, added `mcuboot_head_scratch_nrf52_writeback.yaml`, `mcuboot_head_move_nrf52_writeback.yaml`, and `mcuboot_head_move_stm32f4_writeback.yaml` with `docs/mcuboot-writeback-triage.md`, and ran exhaustive 100-branch sweeps across all 12 MCUboot instruction-skip profiles in `docs/mcuboot-instruction-skip-results.md`.
- Raised `profiles/mcuboot_stm32f4_upgrade.yaml` to `run_duration: "3.3"` and `max_step_limit: 330000000` so STM32F4 128 KB swap-move calibration completes all 393,242 byte-program transitions instead of stopping at 100,000,000 instructions, enabled `quick_use_heuristic: true` on the four PR #2100 profiles, removed `sweep_hash_bypass_symbols` from `mcuboot_pr2109_scratch_broken.yaml` and `mcuboot_pr2109_scratch_fixed.yaml` so `bootutil_img_validate` executes on swap-scratch resume, and gated all 14 remaining `profiles/mcuboot_pr*.yaml` profiles under `--quick --workers 2` in `docs/mcuboot-differentials.md`.
- Write and erase counts no longer restart when the firmware resets the
  machine during a run. Every bundled flash and MRAM peripheral gains
  `PreserveCountersAcrossReset`, which the runtime sweep enables for the run
  and disables around its own `machine Reset` for cold-reset preparation and
  Phase 2 recovery. A fault index past a firmware-initiated reset now names
  the write after the reset; before, the count restarted and the same index
  named an earlier write. Campaigns whose firmware resets mid-run calibrate
  to a larger write count. External peripherals keep the old behavior unless
  they expose the property.
- Reset-gated runtime sweeps (`success_criteria.terminal_after_reset: true`)
  now observe resets directly via Renode's `IMachine.MachineReset` and
  `IMachine.PeripheralReset` events (keeping `boot_entry_reentered` and
  `instruction_counter_reset` as corroboration) and separate decisive content
  evidence from reachable `memory_checks`. Content mismatches after reset
  remain immediately terminal `wrong_image`, whereas unmet `memory_checks`
  continue polling across post-reset slices until everything holds (`success`)
  or the emulation/instruction budget ends with valid content, reporting the
  dedicated `memory_checks_unmet` outcome and naming every failed check.
  Reports now record exact reset virtual time and post-reset check latency in
  `phase1_reset_observation`, `phase2_reset_observation`,
  `calibration.stop.reset_observation`, and `summary.runtime_sweep.control`.
  Added the direct-reset delayed-liveness fixture under
  `examples/runtime_self_update_delayed/`.

## [0.5.0] - 2026-07-10

### Changed

- Explicit `PassthroughMode` controller capability for fast-path peripherals.
- Native STM32H7 trace replay support.
- Slot-relative metadata fault regions in profiles.
- Dynamic Robot timeouts for large batch runs.
- Per-fault-type summary counts and clearer skip-reason reporting.
- Read-fault backend preflight checks and clearer backend capability messages.
- GitHub Action runtime isolation, input validation, and verified dependency downloads.
- Reproducible public validation inputs and firmware-asset builds.

### Added

- Generic Phase 2 recovery fault injection.
- Seeded initial-state expansion for sweep matrices.
- Metadata-write fault injection and metadata-region classification.
- Read-time bit-flip fault injection.
- Multi-fault sweep planning and execution.
- Boot-cycle hooks, rollback-aware multi-boot analysis, and rollback invariants.
- Generic hook-fault coverage for between-boot hook writes.
- Bootloader self-update, NVS/config corruption, partial-staging, and multi-component capability surfaces.
- Real NuttX `nxboot` exploratory and revert-canary workflows.
- Multi-fault plan preview and dry-run explain mode.
- Generic postcondition invariants with profile-level invariant configuration.
- Third-party license and notice inventory for distributed source and firmware assets.

### Removed

- Unsupported RIOTboot standalone, TF-M AN521, and prebuilt rustBoot target bundles.

### Fixed

- Multi-boot verdicting now uses effective final outcomes for converged rollback flows.
- Read-fault runtime wiring, parser mismatches, and peripheral Robot assertions.
- Multi-fault execution path and deterministic fallback planning.
- Metadata-fault timing/reporting gaps.
- Execute-mode follow-up timing unpack regression.
- Calibration JSON serialization failure.

[0.5.0]: https://github.com/neilberkman/tardigrade/releases/tag/v0.5.0
