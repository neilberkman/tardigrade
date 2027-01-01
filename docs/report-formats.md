# Audit reports for CI

Add any combination of `--junit FILE`, `--sarif FILE` and `--html FILE` to a profile audit. Each output needs its own path. The audit writes its usual JSON first and exports the observations even when the profile assertion fails.

```sh
python3 scripts/audit_bootloader.py --profile profiles/mcuboot_head_move_small_upgrade.yaml \
  --quick --output results/audit.json --junit results/audit.xml \
  --sarif results/audit.sarif --html results/audit.html
```

The same options work on `self_test.py`, `run_scenario.py` and `merge_runtime_sweep_reports.py`. Self-test HTML shows the profile assertions. Its XML and SARIF include the underlying audit runs. For an initial-state matrix, request the formats during the audit so that the writers can read the child observations before the runner removes them.

To export existing runtime audit JSON, choose one or more formats from the [report options](cli-reference.md#tardigrade-report). Supply positional report paths or repeat `--input` for each run, and add `--clause-map FILE` to apply a custom clause mapping to HTML output. For raw Renode batches, `--profile` supplies the profile location for SARIF, and `--elf` supplies a relocated copy of the firmware ELF with debug information. Default HTML rendering (`tardigrade report --input results/audit.json --output results/audit.html`) refuses `.xml`, `.sarif`, and `.json` suffixes on `--output` so non-HTML paths are never overwritten with HTML.

```sh
tardigrade report --input results/audit.json \
  --junit results/audit.xml --sarif results/audit.sarif --html results/audit.html
python3 scripts/report_formats.py --input results/audit.json \
  --junit results/audit.xml --sarif results/audit.sarif --html results/audit.html
```

## Audit stdout and exit status

`summary.runtime_sweep.point_counts.calibration.program` and `.erase` record
the calibrated operation totals for the clean boot that receives the first
cut. Their `cut_ranges` and `not_cut_ranges` are
sorted, disjoint half-open ranges `[start, end)` of zero-based cut indices.
The former includes each first-cut index where a fault fired; the latter is its
complement over `[0, calibrated)`. Indices represented by quick or heuristic
sampling belong to `not_cut_ranges` unless they were also cut directly.
Recovery cuts use separate index domains. Combined campaigns retain the
first campaign’s calibrated domain.
`summary.runtime_sweep.writes_cap` identifies an enumeration ceiling applied
to an explicit integer bound or a geometry-derived state-mode count in a
single-profile audit. Its `calibrated` member contains that pre-cap bound,
which need not be a measured calibration total. The verdict warning names
the uncut requested tail's first and last cut indices. Execute-mode automatic
calibration above the cap or truncated by it is refused instead of producing
this field.
Multi-component sweeps retain their pre-cap counts per component and log the
reduction without this single-profile field.

By default, `tardigrade audit` (and `scripts/audit_bootloader.py`) prints `Verdict: <verdict>` and `Report: <path>` on stdout after writing `--output`. Pass `--summary-json` to print the structured summary JSON block on stdout instead, and `--debug` to include Python tracebacks on profile or infrastructure errors.

| Command | `0` | `1` | `2` | `3` / Other |
| --- | --- | --- | --- | --- |
| `tardigrade check` | Checks passed, no report | — | Usage error or `PROFILE ERROR`, including a compiled flash-map mismatch | `3` on `INFRASTRUCTURE FAILURE`, including a rejected corpus |
| `tardigrade audit --check-only` | Checks passed, no report | — | Usage error or `PROFILE ERROR`, including a compiled flash-map mismatch even with `--no-assert-verdict` | `3` on `INFRASTRUCTURE FAILURE`, including a rejected cache, checkpoint or corpus |
| `tardigrade audit` | `PASS` verdict (or `FAIL` or compiled flash-map mismatch with `--no-assert-verdict`) | Clean campaign expectation/assertion `FAIL` or compiled flash-map mismatch | Usage error or `PROFILE ERROR` involving the profile, its files or audit options | `3` on runner, host or saved data failure (`INFRASTRUCTURE FAILURE`), `CLEAN CONTROL FAILED`, other `ERROR`/`INCONCLUSIVE` verdict, or incomplete evidence; `124` on `--timeout` hard kill; `128 + signal` on interrupt |
| `tardigrade report` | Rendered / rejudged `PASS` | `--rejudge` non-`PASS` verdict, or `--markdown-summary --fail-on-error` failure | Usage error, incompatible mode flag, non-HTML `--output` suffix, refusal, or missing/malformed input | — |
| `tardigrade merge-state-search` | Merged without corpus policy failure | Corpus policy failure | Usage error, refusal, or missing input | — |
| `tardigrade corpus` (`merge`, `publish-shard`, `supersede`, `ids`) | Published / validated / printed | Refused (writes `--summary` JSON when requested, including `invalid_delta` for unreadable/missing deltas on `merge`/`publish-shard`) | Usage error, invalid CLI/profile arguments, or missing input on `ids` | — |

See [Exit status](installed-command.md#exit-status) for the full table covering every subcommand and `./demo`.


A clean flash timeline can contain `kind: store` entries for CPU changes
outside a programming window. `fault_window.before` and `fault_window.after`
can describe these entries; `fault_window.at` selects a program or erase.
Their timeline sequence positions include stores, while program and erase
indices count only their respective operations. In
`summary.runtime_sweep.clean_trace`, `writes` and `operations` exclude stores;
`persistent_stores` gives their separate count. Calibration coverage and
planned and cut ranges exclude them. A replay cross-check failure row retains
the selected cut's `fault_address`, including when its first differing byte
lies elsewhere.


## Instruction-skip budget telemetry

Instruction-limit timeouts name `fault_sweep.max_step_limit` in the verdict
warning. `signals.<phase>_last_slice_operation_counts` records `program` and
`erase` counter deltas during the final execution slice, including a settling
slice when one runs. An empty object means no exact delta is available because
the counters reset or the machine aborted. A missing object means this
telemetry was not captured. Cumulative operation counts alone do not establish
activity at the limit.

`summary.runtime_sweep.instruction_limit_timeout_points` counts timeout points
with an instruction-limit stop, excluding point-budget timeouts.
`storage_active_instruction_limit_timeout_points` counts those with positive
program or erase deltas in the final slice of a limited boot. Each count includes
a point at most once across its boots. The verdict states how many such points
performed storage operations in their final execution slice. These observations
do not establish that a boot cannot finish; repeating erases with identical
storage bytes remain an unfinished `timeout` at an execution limit.

`signals.phase1_instruction_skip_control_measurement` records the campaign
control's instruction count, elapsed host seconds and instruction rate. The
`source` in this object and `signals.instruction_skip_budget.control` is
`session_control` for a local control or `campaign_control` when reused from
the campaign. Reused measurements have `additional_boot: false` and zero
`additional_boot_wall_s`.

`signals.<phase>_progress_stall` records `limit_s`, `longest_silent_s` and
`stalled` for `phase1`, `phase2` and `phase_followup`. The longest silent interval
is sampled in emulated seconds at slice boundaries. A true `stalled` identifies
an exhausted stall period independently of the outcome label. A clean control
with that flag fails as a profile budget error before fault dispatch.

`signals.instruction_skip_budget` records `stall_s`, `initial_wall_timeout_s`
(the control-derived faulted-boot allowance), `wall_timeout_s` (the effective
allowance after extensions), `max_iters` and `instruction_limit`. Its `control`
object records `executed_instructions`, `elapsed_s`, `instructions_per_second`,
`additional_boot` and `additional_boot_wall_s`. A true `additional_boot` identifies
a dedicated clean measurement in that emulator session; its wall cost includes
setup. The cached measurement can appear on multiple rows and is not a row or
boot-cycle counter. A normal campaign control supplies the measurement with
`additional_boot: false` and zero additional wall cost.

The measurement does not add a result row, follow-up cycle, semantic observation
or point-budget debit. The faulted boot's `phase1_stop_reason`, `phase1_emulated_s`
and cycle-zero telemetry remain its own observations after original-code recovery.
Recovery records use the profile's Phase-2 budgets. An unfinished automatic
recovery retains the first-boot judgment when `boot_cycles: 1`.

## Recognizing a passing verdict

Read the original `verdict` string and ignore only leading and trailing
ASCII spaces (`0x20`). The remaining text must be exactly `PASS` or the
uppercase token `PASS` followed by an ASCII space and single-line details,
such as `PASS — whole-device layout not assessed`. Reject ASCII control
characters (`0x00`–`0x1F` and `0x7F`) anywhere in the string, including
tabs and trailing newlines. Neither `pass` nor `PASSING` qualifies.
Trim other whitespace only for display.

`summary.verdict_status` records `pass`, `fail` or `error`. The Markdown
summary keeps a recorded `fail` or `error` and derives the status when the
field is absent. Both Markdown and the tracked-profile sweep accept a
recorded `pass` only if the original `verdict` passes the rule above.
For a known-defect profile, the self-test can accept a `FAIL` verdict
when the recorded status is `fail` and the observations meet the profile's
expectations. A passing assertion alone does not establish campaign integrity.

## Boot observations and persistence

In `summary.runtime_sweep`, `verification_bypass_points`, `full_bypass_points`
and `success_implies_effect_points` are lists of the affected rows' `fault_at`
values (integer indices, or `null` when the index is unavailable).
`verification_bypass_points` identifies injected points that bypassed the
first verification layer. `full_bypass_points` identifies full verification
bypasses with reportable issues. Both lists accompany
`verification_probe_classes`, including empty lists when no point qualifies.
`success_implies_effect_points` identifies injected points with that invariant
violation and is omitted when none qualifies. These lists exclude points
with an initial timeout.

`summary.runtime_sweep.mram_uncorrectable_reads` is an object emitted when an
injected point marked an uncorrectable word or observed an uncorrectable-word
read. It contains `marked_points` and `read_points`, plus `handled_points`,
`faulted_points`, `stalled_points` and `other_failed_points` counters for the
read outcomes. Its `observations` list contains one object per point with an
observed read, recording the fault index, point label, operation kind, word
addresses, read count, handling status and boot outcome.

`boot_cycles` records boot attempts, starting at cycle zero. A later cycle
supplies a follow-up observation unless it was skipped because the point
budget was exhausted or is an unresolved automatic persistence retry.
When cycle records are absent,
`signals.multiboot_cycles_run > 0` or, if that counter is absent,
`multi_boot_analysis.completed_cycles > 1` supplies the observation count.
`final_boot_outcome` alone supplies no evidence of another boot: it can copy
the initial outcome. Follow-up timing and reset-kind lists do not establish
another judged boot.

`finding_validation.counterfactuals.multi_boot_replay` is `single_boot_only`
without that evidence. With follow-up evidence it reports the multi-boot
analysis status, or `changed_after_followup` / `persistent_after_followup`
when only initial and final outcomes are available. A timed-out follow-up
does not establish a persistent failure.

Instruction skips, read bit flips and timed read corruption act during the
judged boot. A failed boot gets at least one fault-free follow-up, even with
`boot_cycles: 1`. The instruction bytes are restored before resetting;
persistent storage retains the faulted boot's changes. The terminal-fault
follow-up shortcut does not apply to these faults. The retry uses the ordinary
recovery-boot wall budget (`phase2_wall_timeout_s`), emulated slices
(`phase2_time_slice`) and instruction limit. A cycle added to `boot_cycles: 1`
has `automatic_followup: true`. If that retry has an unresolved timeout, its
cycle retains `boot_outcome: timeout` and the stop reason, while the row keeps
the initial outcome, `single_boot_only` and `single_boot_failure` labels.
Its partial semantic state remains cycle telemetry; semantic assertions and
invariants use the initial judged state. It supplies no completed follow-up
count, persistence or point timeout, and
does not change completeness, verdict status or exit status. Requested
follow-up cycles retain the `allow_followup_timeout` policy. Initial timeouts
and infrastructure failures remain incomplete observations.

For these transient instruction/read faults, `fault_class: single_boot_failure`
means a failure was observed without a failing fault-free follow-up.
`unrecoverable`, `bricks`, `brick_rate`, `fault_type_bricks` and
`operation_kind_bricks` require a failed fault-free boot. Repeated failures
retain their persistent classification. Power-cut, write and erase faults
are judged on their recovery boot after the storage fault.
Instruction-skip `dos_crash` and `dos_recovery` rows are advisories under
`severity_model: security`, including failed vector-table handoffs and
failures observed again after reset. They contribute no issue or brick and
do not change the verdict status or command exit status. Under
`severity_model: availability`, they remain findings; a brick also requires
a failed fault-free boot. The row's persistence classification records the
boot evidence independently of this finding policy.

`severity: dos_recovery` and `dos_recovery_points` require an observed later
successful boot following the instruction skip's denial of service.
`dos_crash` describes a crash or failed handoff without such recovery.
`dos_persistent_points` counts instruction-skip DoS points whose initial boot
failed and whose fault-free boot failed again. It excludes one-boot rows,
successful retries, first failures after a successful initial boot, and
unresolved follow-up timeouts. The counter applies under both severity
models and changes no status. Verdict text includes a positive count as
“DoS points failed again on a fault-free boot”, including alongside other
findings or execution gates.
`recovered_after_failure_points` requires separate failed and acceptable boot
observations. `recoveries` counts acceptable effective boots without issues
or timeouts; the counter also includes clean first boots after a storage
fault, so it does not imply multiple boots. Verdict references to bricks,
recovering DoS points and security bypasses use these same counters.
A final outcome that differs from the initial one counts as recovery only
when a follow-up boot was observed.

A later acceptable boot does not erase a named PC- or VTOR-slot contradiction
observed on the faulted boot. A named-criterion contradiction on any judged
follow-up boot also retains its slot-selection finding.

`signals.pc_expected_slot` records the slot pinned by the PC success criterion,
or null when that criterion is absent. `signals.pc_slot` and
`signals.vtor_slot` identify the declared slots containing
the observed PC and VTOR; either can be null. `signals.vector_table_relocated`
is true when VTOR lies in a declared slot. When execution reached an image
but VTOR lies outside all slots, it is false: execution reached the image
without relocating its vector table. The `vtor_in_slot` check continues to
reject the boot; the severity model determines whether its DoS outcome is
a finding or an advisory.

`boot_slot_comparison` contains `pc` and `vtor` entries for cycle zero, each
with `observed` and `reference` slot names (or null). The reference is the
clean control's cycle zero. This comparison is diagnostic evidence and does
not decide findings. A slot-selection finding requires a known PC-derived
slot that contradicts a named PC criterion, or a known VTOR-derived slot
that contradicts a named VTOR criterion. A criterion of `any`, or no
criterion for that kind of evidence, supplies no slot-selection finding.
VTOR outside every declared slot supplies no VTOR-slot evidence: its
criterion can fail, and the outcome rules judge the boot. An image-hash
slot is not a slot-selection criterion.
Firmware outside the scope of the image checks remains
an issue when it was not checked against declared allowed images.

## Campaign integrity

An attempted Cortex-M store beyond Renode 1.17.1's NVIC priority array
ends the point as `no_boot` with stop reason `invalid_nvic_priority_write`.
`signals.recovery_execution.invalid_nvic_priority_write` records the
attempted `address`, `width` in bytes and `value`, the executing `pc`, the
`peripheral` type, the absolute executed `instructions` count and the
`emulated_s` elapsed within the emulator call before the CPU halted.
`source: nvic_priority_write_watchpoint` identifies the observation, and
`message` describes the rejected access. `firmware_boot_fault: true` and
`error_kind: invalid_nvic_priority_write` identify the firmware stop.
The store is stopped before
delivery to the NVIC model. Instruction-skip severity follows the profile's
`security` or `availability` policy.

For a runtime sweep, check the counters in `summary.runtime_sweep` and in
its `campaign_integrity` object independently. A zero in one column cannot
cancel a failure in the other.

| Flat counter | Counter under `campaign_integrity` |
| --- | --- |
| `incomplete_fault_points` | `incomplete` |
| `missing_result_points` | `missing_results` |
| `extra_result_points` | `extra_results` |
| `protocol_error_points` | `protocol_errors` |
| `runner_error_points` | `runner_errors` |
| `malformed_result_points` | `malformed_results` |
| `malformed_control_points` | `malformed_controls` |
| `infrastructure_error_points` | `infrastructure_errors` |
| `control_infrastructure_error_points` | `control_infrastructure_errors` |
| `timeout_points` | `timeouts` |
| `control_timeout_points` | `control_timeouts` |
| `skipped_fault_points` | `skipped_results` |
| `control_skipped_points` | `control_skipped` |
| — | `not_injected` |
| `faulted_control_points` | `faulted_controls` |
| `oom_kill_points` | `oom_kills` |
| `point_budget_timeout_points` | — |
| `terminal_error_unresolved_points` | — |

The same checks apply to counters directly in `summary`, in
`summary.multi_fault_runtime_sweep`, `summary.combined`,
`summary.terminal_error_campaign`, `summary.partial_staging` and each entry
in `summary.per_component`. Check each child in `initial_state_results`
the same way. Partial staging also has three flat failure counters,
`infrastructure_error`, `timeout` and `complete_image_failed`.

An unanswered state-search live cross-check records
`error_kind: worker_cross_check_timeout`, `infrastructure_error: true` and
`timeout: false` on its failed row. Its `error` includes the worker and request
sequence, chain length, generation, cut, elapsed wait, process liveness and
worker stdout/stderr tails. The search summary sets `complete: false` and
`stopped_reason: worker_cross_check_timeout`. The verdict carries an
`infrastructure` cause of kind `worker_cross_check_timeout` and identifies the
unanswered worker. This failure contributes to `infrastructure_error_points`
and leaves `timeout_points` for boot execution timeouts.

A missing counter alone does not indicate failure. Each counter present
must be a non-negative integer. Booleans, strings, floating-point numbers
and `null` are invalid. Intentional probability skips do not count as
failures. When present, `campaign_integrity` must be an object. A value
of `false` in either `campaign_complete` or `campaign_integrity.complete`
marks the campaign incomplete.

Any nonzero or invalid counter fails the integrity check even when both
completion flags are true and the verdict is `PASS`.

- The self-test rejects the report.
- The GitHub Action fails in both default and regression mode.
- SARIF sets `executionSuccessful` to `false` and retains the findings.
- The security aggregate names each affected field in
  `security_aggregate.inconclusive_reasons`. Its status is `FINDINGS` if
  there are confirmed findings and `INCONCLUSIVE` otherwise. If the report
  lacks an exact count of issues caused by infrastructure failures, the
  aggregate discounts the maximum possible overlap.

## Script notices

An audit that records script notices adds one top-level `notices` object:

```json
{
  "notices": {
    "entries": [{"text": "input not verified", "calls": 1}],
    "omitted_calls": 0
  }
}
```

The field is absent when no notice was recorded. `entries` contains at most 64
texts, each at most 512 Unicode characters, sorted by Unicode code point and
deduplicated by exact text across boots, phases, components and workers.
`calls` counts recordings of the retained text. `omitted_calls` counts recording
calls whose text falls outside the retained set, including repeat recordings of
an omitted text. Merging sums these call counts and applies the same bound;
merging the same source twice counts its calls twice but lists each text once.
The retained set and counts are independent of source order and merge grouping.
Counts are additive source contributions, not identities of individual calls.
Overlapping histories can count a call twice: shards can share cached calibration
history, and a resumed audit can import both its checkpoint aggregate and the
same cached calibration. A fresh warm-cache audit imports its calibration
aggregate once, without also recording a replacement calibration.
Audit stderr prints each retained text once with a `NOTICE:` prefix and JSON
string escaping, followed by an omitted-call count when nonzero.

Notices are informational. They do not change outcomes, verdicts, exit status or
`summary.has_warnings`, which describes timeouts and warnings from audit checks.
State-search checkpoints and their diagnostic partial reports carry the same
bounded aggregate. Checkpoints preserve it for resumption; runtime-slice and
state-search shard mergers carry it to their output, and `report --rejudge`
preserves it. Initial-state matrix reports merge their children's notices.
See [setup-script notices](writing-profiles.md) for the script API and validation.

## Merging runtime sweep slices

Run `python3 scripts/merge_runtime_sweep_reports.py slice-*.json -o merged.json`
to judge all requested cuts together. The merger recomputes the summary
and applies the audit's expectations regardless of slice order. A later
slice can supply a missing finding or expose a failure even when the first
slice passed. A successful merge can write a `FAIL` verdict.

### Expectations and coverage

The merged sweep requires a clean control unless every slice explicitly
used `--no-control`. For the clean verdict coverage check, all slices
must agree on `calibration_coverage` and `configured_fault_types`.

The merger uses the profile at `profile_path` if available, otherwise
the saved `expect` settings. It refuses the merge if required assertion
settings are missing or the profile and saved expectations disagree.

- For `expect.points`, a cut falls outside the requested range only if
  every slice excluded it. Repeated results for a cut must agree on which
  assertions failed.
- For `expect.findings_per_mode`, the merger recounts judged findings
  by torn-word mode across the merged rows. Without the profile, it uses
  `summary.runtime_sweep.point_counts.configured_modes` and rejects missing
  or inconsistent mode lists. A configured mode can require a finding even
  if no returned cut used it.
- If a slice failed `fault_sweep.require_planned_points_per_kind`,
  `fault_sweep.require_evaluated_points_per_kind` or
  `fault_sweep.require_judged_points_per_mode`, the merger needs the
  profile with that check enabled to evaluate coverage across slices.

### Repeated boots

The sweep merger and `tardigrade merge-state-search` compare raw and
effective boot outcomes and slots, fault class, injection, infrastructure
errors, timeouts, skips and issue reasons under the expected control outcome.
They also compare brick and rollback classification, writeback reconstruction
and torn-word mode. A malformed injection flag conflicts with either boolean.
An intentional probability skip differs from a missed injection. Both mergers
reject conflicts and name the row and the first decision that differs.

Host measurements, output paths and raw samples such as register values
can differ without affecting the merge. If only one audit recorded an
invariant failure, the merger reports a disagreement in `issue_reasons`.

If only one slice ran a live replay check, the sweep merger keeps that
row. Skipped and absent checks do not count. Two live checks must agree
on `matched`. For ties, the sweep merger keeps the whole row with the
lexicographically smallest canonical JSON (sorted keys, compact separators).
This keeps measurements and paths from the same run regardless of slice order.

### Calibration and first-cut states

Calibration counts each planned program or erase index once and retains
any wider sampled range recorded by a slice.

First-cut state identities describe the persistent image left by the cut.
With `durability_model: writeback`, they include only durable programs after
FIFO capacity eviction, bus-address barrier flushes and erase interaction.
Buffered programs are discarded at power loss. Repeated programs can evict
older buffered programs and therefore change the durable state. Selection and
the “N of M distinct first-cut states tested” summary use these same identities.
The final calibration identity describes the completed visible image.

The merger keeps identical first-cut state tables. To combine differing
tables, it needs complete, uncapped data with matching trace layouts and
settings. Otherwise merged first-cut state counts are unavailable.
The merger groups cuts by state identity in trace order. If records for
a shared cut conflict, it stops and names the first differing field.

## Rejudging a saved report

To re-evaluate saved report rows against an updated profile without booting
Renode again, use `tardigrade report --rejudge`:

```sh
tardigrade report --rejudge \
  --profile profiles/my_profile.yaml \
  results/audit.json \
  --output results/rejudged.json \
  --fail-on-unclassified-findings
```

`--rejudge` re-applies the profile's `success_criteria`, `invariants` and
`invariant_config`, [finding policies](cli-reference.md#tardigrade-report), and
`known_findings` classification to the saved `runtime_sweep_results` (and
`multi_fault_results`, when present) for both execute-mode and state-mode
reports. For state-mode reports, `vtor_in_slot` and `pc_in_slot` are evaluated
from `signals.vector_base`, `signals.vector_reset`, and `signals.vector_valid`.
`success_criteria.boot_register_values` is compared by the
`boot_registers_match` invariant with each row's saved
`signals.boot_register_snapshot`, so an expected value changed since the audit
is judged against the registers the audit captured. A row that the rejudge
leaves with `boot_outcome: success` has to hold the snapshot, and so does each
of its `boot_cycles` records whose `boot_outcome` is `success`.
When a re-evaluated `success_criteria` check flips a passing row to fail,
`boot_outcome` (along with `initial_boot_outcome`, `final_boot_outcome`,
`effective_outcome`, `fault_class`, and `summary.runtime_sweep.failure_outcomes`)
updates to `memory_checks_unmet` (for `memory_checks`-only failures) or
`criteria_unmet` (for other criteria such as `marker_value`, `vtor_in_slot`, or
`pc_in_slot`).

The output JSON contains the same verdict and summary fields as an
audit (`verdict`, `summary.verdict_status`, `summary.verdict_causes`,
`summary.unclassified_findings`,
`summary.runtime_sweep.point_counts.sources`, `compatibility_field_scopes`,
`issue_points`, `unclassified_findings`, and `known_finding_counts` when
`known_findings` is configured). `tardigrade report --rejudge` prints the
regenerated `verdict` to stdout. It exits `0` if that text meets the
[passing verdict rule](#recognizing-a-passing-verdict) and `1` for any
other verdict.

The audit and `--rejudge` apply the same verdict rules. The report stores
the evidence and policy settings needed to apply them, including the sweep
rows, the multi-fault and partial-staging summaries,
`summary.state_fuzz` with `state_fuzz_results`,
`summary.fuzz_crash` with `fuzz_crash_results`, `summary.geometry_preflight`,
`summary.terminal_error_campaign`, `authorization_review_analysis`,
`summary.chain_corpus` (`refused` and `policy_failure`), and the policy
options the audit ran with (`execution.fail_on_unclassified_findings`,
`execution.require_complete_state_search`, `execution.allow_empty_corpus`,
`execution.allow_deferred_corpus_replay`, `execution.require_expected_points`).
Rejudging a report with its own profile therefore gives the verdict the audit
printed, including one decided by an auxiliary campaign, the terminal-error
campaign, the authorization review or the chain corpus. A policy the audit ran
with stays in force without being repeated; an option on the `--rejudge`
command line adds a policy.

When a saved report does not record an input, `--rejudge` does not assume the
check passed. The verdict is `INCONCLUSIVE — cannot re-evaluate <field>
(<why>)`, or that note is appended to a failing verdict, and
`summary.verdict_causes` carries a `verdict_input_missing` entry naming the
fields. This applies to a report whose `summary.state_fuzz` or
`summary.fuzz_crash` lacks its result rows, to a profile that declares
`terminal_error_paths` or `authorization_review` when the report holds no
campaign summary or analysis, and to a shard report written before
`summary.chain_corpus.policy_failure` was recorded for shard replay. Rejudging
the rejudged report keeps the entry.
If any evaluated row lacks the evidence required by an enabled check (for
example, a row stripped of `signals`), `--rejudge` refuses with exit status `2`
naming the row and the missing field.

## Operation labels

JUnit case metadata, SARIF points, the HTML grid and fault evidence all
use the row's `operation_kind` when present. Clean controls are labelled
`control`.

If a fault row omits `operation_kind`, the report looks for the operation
kind in the MRAM evidence, then in the first marginal operation. If neither
specifies a kind, the report uses the fault code or name. For example,
`m:e` and `phase2_interrupted_erase` both identify an `erase` operation.
If the report cannot identify a `program` or `erase` operation, it uses
`other`.

The HTML grid shows the fault name for each wire code next to the point
ID. For example, it displays `otp_stuck_bit` for `os` and
`hook_command_drop` for `h:0:k`.

## JUnit XML

Each profile run has a suite. Each returned runtime record has a case, including its campaign's clean control. The case class includes the canonical point kind. Explicit pairs, ordered chains and searched states include their cut indices and fault types. For a runtime sweep, the suite's test count is `point_counts.totals.run`. A suite property carries the entire canonical accounting block, including requested, missing and reused counts. Reused paths reference an already evaluated state. Only that state's execution produces a case.

| Observation | JUnit element |
| --- | --- |
| Evaluated point with a finding | `failure` with the finding class and reason |
| Runner or infrastructure error | `error` with the recorded diagnostic |
| Initial timeout, skipped injection or inconclusive observation | `skipped` with a reason |
| Evaluated point with an acceptable outcome | Passing testcase |

A later timeout preserves a concrete finding from the initial boot. With no finding, an incomplete follow-up is skipped. A profile that expects findings can pass its regression assertion even when the affected cases show failures. The suite's `verdict` property and the audit exit status preserve the profile-level assertion, including coverage gates.

Case `time` is wall time in seconds from the point's timing fields, rounded to milliseconds. Suite `time` uses the report's recorded campaign wall time, or sums the timed cases when suite wall time is absent. If a suite or case has no timing data in the report, its `time` attribute is omitted. A setup failure before any records are available produces an error case. Per-point metadata (`fault_at`, `fault_type`, `operation_kind`, `fault_evidence`, `marginal_operations`, `fault_snapshot`) is written as JSON in the testcase `<system-out>` element rather than non-standard `<testcase>` attributes so every JUnit report validates against Jenkins `junit-10.xsd`.

## SARIF 2.1.0

When first-cut state accounting is available, each SARIF run carries it in `properties.first_cut_states`. The `summary` field gives the tested and total distinct states, and `duplicate_cuts` counts the cuts grouped under an earlier representative.

When the audit discovered the update trigger for a profile with `update_trigger: auto`, each SARIF run carries the selected strategy, its trigger fields, image load addresses and any slot rewrite in `properties.update_trigger`. `tardigrade debug` and `tardigrade export-repro` read it to replay a point from the initial state that the sweep used.

The driver registers each observed finding class once. A result groups affected points by class, check or outcome, component and source location. Named invariants and metadata fields retain their identity when they share a profile location. The writer uses the runtime's effective boot outcome and issue classification, including the exclusions for timed-out initial boots and dismissed findings. `invocations[0].executionSuccessful` reflects whether the campaign itself executed without runner/infrastructure errors, missing results, or setup/control aborts; non-fatal inconclusive coverage diagnostics (such as unassessed whole-device ownership or unavailable geometry preflight) appear in `toolExecutionNotifications` with `level: "note"` and in `runs[].properties.inconclusive_reasons` without marking execution failed.

Each result lists its points and reproductions under `properties.points`. Use the original profile, firmware, calibration and seed. For a single point, the reproduction gives the existing Renode Robot point variables. For a pair or chain, replace the profile's `fault_sweep.phase2_fault` with the supplied block, and apply the indicated first-erase setting if present. For state search these selectors identify the operations in the evaluated path. The auxiliary staging, fuzz and authorization-review campaigns retain their own selectors. Pass a SARIF report (`--report results/audit.sarif --point ...`) or an individual `reproduction` block (`--reproduction '...' --profile ...`) to `tardigrade debug` (`scripts/debug_point.py`) to rebuild the persistent state and open the point in Renode's GDB server.

When firmware debug line tables cover a reported code address or symbol, the location contains the source file and line. A stripped ELF or unmapped address uses the profile at line 1. Paths under the checkout are relative to its root. For a saved report with a moved profile, use `--profile` to select its current path.

## GitHub Actions

On the Tardigrade action step, enable the optional boolean inputs and give the step an ID. This example assumes the repository contains the action. For a consumer repository, retain its existing Tardigrade `uses` reference.

<!-- docs-test: skip=true reason="GitHub Actions SARIF upload workflow snippet, not a profile" -->
```yaml
permissions:
  contents: read
  security-events: write
  actions: read

steps:
  - uses: actions/checkout@v6
  - id: audit
    uses: ./
    with:
      profile: profiles/mcuboot_head_move_small_upgrade.yaml
      junit: 'true'
      sarif: 'true'
      html: 'true'
  - uses: github/codeql-action/upload-sarif@v4
    if: ${{ !cancelled() && steps.audit.outputs.sarif-path != '' }}
    with:
      sarif_file: ${{ steps.audit.outputs.sarif-path }}
```

Use `steps.audit.outputs.junit-path` with your JUnit publisher and `steps.audit.outputs.html-path` with an artifact upload step. The action publishes the paths before applying its existing gate. GitHub documents repository eligibility, permissions and upload limits in its [SARIF upload guide](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file).

## Schema validation

Run `scripts/check_report_formats.py` to validate audit JSON reports, corpus `--summary` JSON files, recovery-chain corpus YAML files, JUnit XML, and SARIF 2.1.0 files offline against the shipped schemas under `schemas/` (`audit-report.schema.json`, `corpus-summary.schema.json`, `corpus.schema.json`, `junit-10.xsd`, and `sarif-schema-2.1.0.json`; uses `lxml`/`jsonschema` when installed, or `xmllint`/built-in XSD checks and `fastjsonschema` otherwise):

```sh
python3 scripts/check_report_formats.py --report results/audit.json --sarif results/audit.sarif --junit results/audit.xml
python3 scripts/check_report_formats.py --corpus-summary results/summary.json --corpus chains/corpus.yaml
```

See the generated [Report and Corpus Field Reference](report-fields.md) for every field's type, enum values, `report_schema_version` compatibility rules, and stability commitment (`stable` vs `diagnostic`).

## Flash wear evidence

With [flash wear](writing-profiles.md#flash-wear) enabled, audit JSON carries
`flash_wear` at the run level and on the single control result. JUnit stores the
same run evidence in the `flash_wear` suite property. SARIF stores it in
`runs[].properties.flash_wear` even when there are no findings. HTML shows the
first update's sector table and any repeat-cycle observations.

`sectors` contains device offsets, mapped bus addresses when known, unit sizes,
erase totals and the PCs that issued the erases. An ELF symbol is attached when
the PC resolves to a function. `hottest_offsets` lists all ties for the maximum
count. `updates_to_endurance` is null without an endurance rating. `cycles`
contains upgrade and revert observations for repeat campaigns, and
`first_failure` identifies the first worn operation, phase and cycle.

## Digests of loaded firmware files

`image_loads` lists distinct observed firmware file loads and ELF symbol
inputs. Multi-component audits use `image_loads_by_component`, keyed by
component name. Each entry holds `slot`, `path`, `sha256` and `address` when
known. The runtime records paths and addresses at load time and hashes the
files when it gathers load provenance for its results, after those loads.
The digest describes the file as it is when provenance is gathered: a file
rewritten between its load and that moment is recorded with its later
contents. These file digests are separate from recovered slot-content
hashes.

See [Pinning image and ELF contents](writing-profiles.md#pinning-image-and-elf-contents)
for the supported `input_sha256` keys. The audit checks each pin before
calibration, then compares it with the digest in each matching load record.
If a recorded digest differs, the audit keeps the rows in an ERROR report
and exits with status 3 even with `--no-assert-verdict`. The infrastructure
verdict cause names the key, path, expected digest and loaded digest.
Changes to timestamps or other metadata do not affect the comparison.

A symbol input that is not already represented by a firmware load uses
`slot: symbols_elf`, `bootloader_elf` or `firmware_elf`. Its digest covers
the bytes parsed on the host, even if the file is changed after symbol data
is prepared. An unused phase image or an input replaced by a generated
staging file may have no matching load record. Plan-only and interrupted
runs may have no load records at all.

`image_loads` appears in single-profile audit JSON, including update-sequence
and state-search runs and individual shard reports. Multi-component audit JSON
uses `image_loads_by_component`. Initial-state matrix JSON copies the
corresponding field into each `initial_state_results` entry. Raw worker results
carry `image_loads` on result rows, which the audit aggregates. Partial search
reports and JUnit, SARIF, HTML and Markdown outputs omit both fields.

`report --rejudge` checks the pins on local files it reads to resolve
symbols or image headers. It also compares pins with saved load records.
That comparison alone requires no local firmware files. If either check
finds a mismatch, the command exits with status 2. A single warning on
stderr lists pins without matching records, even if rejudging checked a
local file. Missing records do not prevent rejudging.

Rejudge requires a `runtime_sweep_results` list. Multi-component reports
contain `combined_results` instead and cannot be rejudged.

Saved state-search shard reports retain resolved erase regions in
`state_search_shard.report_context.erase_regions`. Merged failure annotations
use those regions and the recorded page fallback to locate slot trailers.
Each region records `base`, `size` and `sector_size`; `sector_base` preserves
the modeled sector origin when a declared region clips its covered range.
An empty region list uses the recorded page fallback.

Saved-run explanations with a profile file resolve the page fallback from its
storage model, `memory.page_size` declaration and `machine_properties`. Without
a profile file, the fallback is 4096 bytes. If the named profile’s platform
cannot be resolved or its page declaration contradicts the model, the
explanation uses the declared page size, or 4096 when omitted, and prints one
notice line naming the reason.
