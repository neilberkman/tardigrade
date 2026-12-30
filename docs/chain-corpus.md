# Recovery chain corpus

A chain corpus carries useful recovery-state searches across firmware builds. Each audit first replays eligible corpus entries through live recovery boots, then gives exploration its full configured budget, and finally updates the corpus atomically.

The file is deterministic YAML with `schema_version: 1`, active `entries`
and `retired` records ordered by stable ID. The format omits run timestamps,
host names, and absolute paths. It can be committed with a profile or
restored from a CI cache. See the generated
[Report and Corpus Field Reference](report-fields.md) (`schemas/corpus.schema.json`
and `schemas/corpus-summary.schema.json`) for the machine-validated schema of
corpus files and `--summary` outputs.

## Nightly configuration

Enable a corpus under an enabled recovery state search:

```yaml
fault_sweep:
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      first_cuts: { mode: quick }
      max_cuts: 3
      max_new_states: 2000
      max_wall_time_s: 1800
      corpus:
        path: results/recovery-chains.yaml
        replay_shard: 0
        replay_max_entries: 100
        replay_max_wall_time_s: 300
        retain_not_found_runs: 3
        max_entries: 1000
        error_on_regression: true
        error_on_different_failure: false
        error_on_not_found: false
        error_on_deferred: false
        error_on_approximate: false
        accept_group_size_change: false
```

`path` follows the [profile input path rules](writing-profiles.md#profile-inheritance).
Set `corpus.output_path` (or pass `--corpus-output` on the CLI) when `path`
should remain read-only: updated corpora, shard deltas, and rejected updates
write to the output location while leaving the input corpus untouched.
The command-line overrides resolve relative to the current working directory:

```sh
tardigrade audit --profile profiles/nightly.yaml \
  --corpus results/recovery-chains.yaml \
  --corpus-output results/recovery-chains.updated.yaml \
  --output results/nightly.json
```

The replay count limit defaults to 100 entries and accepts zero to disable
live replay. The replay wall-time limit is unset by default. These limits
apply only to replay. Exploration still receives `max_new_states` and
`max_wall_time_s`. The report records `replay_boots`, `exploration_boots`,
elapsed replay time, replayed entries, deferred entries, and entries that
could not be found. Live replay rotates across runs least-recently-replayed
first (using each entry's `last_replayed_generation`, which starts at `0` for
unreplayed and deferred entries), and within the same replay generation runs
entries whose last outcome was a pass first, followed by failing entries and
then the remaining entries, each in ID order. When `entries_deferred > 0`, the
audit prints a warning on stderr so capped replay windows are visible, and
`--require-complete-state-search` requires `entries_deferred == 0` unless
`--allow-deferred-corpus-replay` is explicitly passed. Every whole entry
skipped by a replay count or wall-time limit receives a
`status: deferred` record with the limiting reason. A partially attempted entry
retains `status: budget_exhausted`; later untouched entries are listed as
deferred. A replay boot that `--point-budget-s` stops has a truncated recovery
trace. When that boot is not the entry's last cut, the later cuts are not
resolved in the truncated trace: the entry gets `status: budget_exhausted` with
`reason: point_budget_exceeded`, counts in `entries_deferred`, and is graded
`incomplete_replay`; replay continues with the next entry, and no other entry
reuses the stopped boot as a shared prefix. Exploration never expands the trace
of a stopped boot. Whenever a stopped boot kept a later cut from being replayed
or a trace from being expanded, the search reports
`stopped_reason: point_budget_exceeded` instead of `complete` or
`replay_complete`. These records let guarded publication distinguish budget omissions
from an unexplained missing replay record and preserve the committed entries
without changing their history. When multiple shard deltas mention the same
entry, any completed replay record supersedes a `deferred` or
`budget_exhausted` record regardless of delta order; a budget-only shard cannot
hide another shard's real replay result.

Replay records its effective `replay_max_entries` and
`replay_max_wall_time_s` beside the counts under
`summary.runtime_sweep.recovery_state_search.corpus` and
`summary.chain_corpus`. The wall-time cap is `null` when unset.
`deferred_reason` identifies the replay cap that stopped the run:
`replay_entry_limit` or `replay_wall_time_limit`, including a stop partway
through the last entry. It is `null` when neither replay cap stopped replay.
`replay_elapsed_s` records the time spent replaying. A wall-time stop can
occur before the cap when another boot's estimated duration exceeds the
remaining time. An entry stopped by the point budget has its own per-entry
reason and does not establish a replay-cap stop.

For bounded searches, `scripts/action_helpers.py
require-bounded-state-search-report --corpus-replay-max-entries` accepts
deferral only with a recorded replay-cap reason and a matching reported entry
cap. `replay_entry_limit` requires the replayed count to equal the entry cap.
`replay_wall_time_limit` requires a positive finite reported wall-time cap
and at least one replayed entry, with the replayed count below both the entry
cap and the available count. Both cases require replayed plus deferred to
equal available. Missing or contradictory reasons fail the check. Deferred
entries run before entries replayed in the preceding run.

The audit serializes the replay envelope to a temporary JSON file and gives Renode only that file's path. Docker runners mount the containing directory and use the same path inside the container. Corpus size is therefore not constrained by Linux's per-argument limit; no application-specific envelope byte limit remains. The configured entry-count limits are validated when the profile loads.

For a complete search, derive a profile with `first_cuts.mode: all`,
sufficient exploration budgets, and the same corpus path. The replay
limits still apply. The search contributes discoveries to the same file.

## Keys and resolution

Each cut stores the operation kind, DWARF function and call chain, named memory
range plus offset when available, occurrence within that function and target,
and the old operation index as a hint. New keys also record the number of
operations in that kind/function/target group and the occurrence within the
same call chain. These stability hints and the operation-index hint do not
contribute to the stable entry ID. Program counters are not stored.

Chain keys require DWARF function ranges in `symbols_elf`, or in
`bootloader.elf` when no separate symbol ELF is declared. Compile the ELF with
`-g`. The profile is refused
at load when corpus use, `first_cuts.mode: keys`, `shard_partition: call_context`
or function-based known findings require an unreadable ELF or one without
DWARF function ranges. The error names the file and the configured setting,
and includes the profile's `requires_build` command when declared. `--corpus`
is validated during command preparation.

The host prepares function ranges, inline names, executable code and unwind
rules as run data. Renode resolves the recorded program counter and call context
from those tables without starting a helper or requiring a Python interpreter
where the emulator runs. The prepared data participates in checkpoint identity
and is excluded from calibration runs and their cache keys. A checkpoint, including its corpus replay progress,
refuses changed ELF inputs; a fresh campaign can replay portable corpus keys
against another build. Debugging and reproducer export use the prepared data.
Individual operations without a recorded PC or outside the DWARF ranges can
lack keys; their count is `summary.chain_corpus.candidates_without_keys`.

Replay reports one resolution for each cut:

| Resolution | `differences` | Meaning |
| --- | --- | --- |
| `exact` | *(none)* | Kind, function, call chain, target, global occurrence, and per-chain occurrence all match, and the operation group has the recorded size. The operation index may have changed. |
| `approximate` | `[occurrence]` | The same call chain and per-chain occurrence still exist after another caller's operation shifted the global occurrence. |
| `approximate` | `[group_size]` | The recorded identity and per-chain occurrence are unchanged, but the operation group grew or shrank (for example, an additional write to the same target after the recorded cut). |
| `approximate` | `[call_chain]` | The group size is unchanged (or legacy key without hints) and the unique operation at the recorded global occurrence now has a different call chain. |
| `approximate` | `[call_chain_occurrence]` | The group size, call chain, and global occurrence are unchanged, but the per-chain occurrence shifted (for example, `[A, A]` became `[B, A]`). |
| `not_found` | *(none)* | No safe keyed operation exists in the current trace. Unprotected entries remain for `retain_not_found_runs` and are then moved to `retired` with a reason; protected entries (`seed` or `boundary`) stay active, keep incrementing `not_found_runs`, and are reported with `protected: true` until explicitly superseded. |

A removed program operation is reported as: `The write this cut landed on no
longer happens`. A removed erase uses the corresponding erase wording. When
the operation group changed, the reason includes the old and new group sizes.
Tardigrade does not move a cut to a different caller merely because that
operation inherited the old global occurrence. Older keys without the two
stability hints keep their prior resolution behavior. An exact replay may add
missing stability hints, while preserving the recorded operation-index hint.

`plan_only: true` reads the corpus without writing it or any shard delta. It resolves first cuts against the calibration trace and skips corpus recovery boots. A multi-cut entry with a resolved first cut is marked `plan_requires_recovery_trace`. A single-cut entry can be fully resolved, and a missing first cut is reported as `not_found`. Checkpoint resume requires a live search.

### Refreshing keys recorded before stability hints

Refresh an older committed corpus against the exact firmware revision that
recorded it, before changing that firmware:

```yaml
fault_sweep:
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      replay_only: true
      corpus:
        path: results/recovery-chains.yaml
```

`replay_only: true` runs every active entry through its complete live recovery
chain, including later cuts, but does not explore the first-cut frontier or add
discovery entries. It is unsharded and cannot be combined with `plan_only`.
At audit start, a `replay_only` search whose configured corpus (including
configured `seed_chains`) has zero active entries is refused before calibration
unless `--allow-empty-corpus` is passed (no `--require-complete-state-search`
flag is required).
The entry-count replay cap is ignored so every active entry is selected; a
configured replay wall-time limit can still defer unfinished entries, and
`corpus.error_on_deferred` defaults to `true` under `replay_only` (refusing
`plan_requires_recovery_trace` and incomplete statuses unless explicitly set
`false`). Under `plan_only` or `replay_only`, exploration-only determinism
preflight boots are never run even when the base profile sets
`read_set_reuse`, `workers`, or `recovery_coverage`. The
report uses `stopped_reason: replay_complete`, records ordinary replay outcomes
and classifications, and reports zero `exploration_boots`. It does not satisfy
the opt-in complete-search gate.

An entry receives initial `group_size_hint` and `call_chain_occurrence_hint`
values when every cut resolves `exact`. These fields do not change its ID or
its recorded operation-index hints. When every non-exact cut in a replay
differs only in `group_size` (with identity fields, occurrence, and
`call_chain_occurrence_hint` all unchanged), the replay is treated as exact for
outcome and history, writes the observed `group_size_hint` into the entry's
keys (including under `replay_only: true`), and records the old and new group
sizes under `summary.group_size_refreshed` so reviewers can audit each refresh
and subsequent runs resolve `exact` again. `error_on_approximate: true` still
fails that refreshing run by default; set `corpus.accept_group_size_change:
true` to allow a deliberate group-size refresh to pass and publish while still
refusing any other approximate difference. With the option set, the refresh is
also left out of `entries_approximate`, so `--require-complete-state-search`
passes it, per shard and after `merge-state-search`. Any approximate replay with a
difference other than `group_size` (or `group_size` combined with another
difference) keeps the committed keys and committed outcome history unchanged,
grades the replay against that committed history with `approximate: true` (so
`error_on_regression` and `error_on_different_failure` still fire), and reports
the resolution for review. Replaying an entry that already has both hints with
an exact resolution does not replace its keys.

Without this refresh, a legacy key keeps the pre-hint resolution behavior and
can resolve a removed caller's write onto another caller at the same global
occurrence. After refresh, that removal resolves `not_found`, allowing
`tardigrade corpus supersede` without `--force`. When supersession encounters
legacy keys without an eligible replay, its error names this replay-only
refresh; `--force` remains available with an auditable reason.

## Outcomes and policy

The corpus keeps an outcome signature rather than raw memory bytes. A signature
includes the outcome, fault class, finding codes (from `fault_evidence`,
`invariant_violations`, and top-level `finding_codes`), failed check or
invariant names, and the sorted, value-free `affected_paths` set extracted from
invariant violations, semantic assertion failures, and fault evidence (so an
expanding failure scope classifies as `fails_differently` and triggers
`error_on_different_failure`). Entries record `signature_version` (`2` for the
current derivation); when replaying an older unversioned entry, signature
comparison restricts the current signature to the components computed by the
legacy derivation (leaving out `affected_paths` and row-level `finding_codes`
when absent from the stored signature) and writes the refreshed signature and
`signature_version` for subsequent full comparisons. An unversioned entry may
have been stored with or without row-level `finding_codes`, so it is the same
failure when its stored signature equals the current one in either form.
`summary.chain_corpus` also
exposes canonical `entries_approximate` and `entries_not_found` counts
(enforced under `--require-complete-state-search`, alongside
`entries_deferred == 0` unless `--allow-deferred-corpus-replay` is passed). Replay classification is:

| Classification | Meaning |
| --- | --- |
| `first_replay` | The entry recorded its first pass or failure. |
| `fails_the_same_way` | The entry failed and its signature did not change. |
| `fails_differently` | The entry failed with a different signature. |
| `now_passes` | An entry whose prior outcome failed now passes. It remains as a regression check. |
| `fails_again_after_passing` | An entry that passed on an earlier run fails again. |
| `still_passes` | A passing regression check still passes. |
| `not_found` | The entry could not be resolved in the current firmware trace (unprotected entries remain until `retain_not_found_runs` expires; protected `seed` and `boundary` entries remain active with `protected: true` and keep counting runs until superseded). |
| `retired_not_found` | An unprotected entry exceeded `retain_not_found_runs` without resolving and was retired. |
| `approximate_replay` | Legacy/ungraded approximate-resolution classification; approximate replays are now graded against committed history with `approximate: true` in `summary.chain_corpus.summary.entries[]`. |
| `incomplete_replay` | The replayed row timed out, was invalidated by finding validation, was skipped, or hit an infrastructure error, or a replay boot before the entry's last cut was stopped by `--point-budget-s` (`reason: point_budget_exceeded` in `summary.chain_corpus.summary.entries[]`); committed history and `ever_passed` are left unchanged and counted in `incomplete`. |
| `new` | Entry-level `last_classification` recorded on newly discovered corpus entries. |

Every replay policy refusal (`error_on_regression`, `error_on_different_failure`,
`error_on_not_found`, `error_on_deferred`, `error_on_approximate`) carries an
`entry_ids` list naming the affected corpus entries. On an unsharded audit, a
policy failure leaves the target corpus file unchanged, writes the candidate
corpus to `<corpus_stem>.rejected.yaml`, and sets
`summary.chain_corpus.policy_failure` (joined refusal reasons) and
`summary.chain_corpus.rejected_update` (rejected file basename). A shard audit
that replays the corpus sets `summary.chain_corpus.policy_failure` to the same
joined string when a policy gate fails, so the shard's `FAIL — chain corpus
...` verdict can be reproduced from its report.

Update-summary counters (`summary.chain_corpus.summary` and `merge_summary`):
`known_failing`, `fixed`, `regressed`, `new`, `not_found`, `incomplete`,
`classifications`, `entries`, `discoveries`, `rekeyed`, `group_size_refreshed`,
`retired`, `displaced_by_failure`, `entries_approximate`, and
`entries_not_found`.

Deferred replay record `reason` values (`DEFERRED_REPLAY_REASONS`):
`replay_entry_limit`, `replay_wall_time_limit`. A `budget_exhausted` record
whose replay was stopped by the point budget before its last cut carries
`reason: point_budget_exceeded` (`POINT_BUDGET_REPLAY_REASON`).

State-search `stopped_reason` values (`STOPPED_REASONS` in
`scripts/recovery_search.py`): `complete`, `replay_complete`, `plan_complete`,
`max_wall_time_s`, `max_new_states`, `coverage_plateau`,
`point_budget_exceeded` (a boot whose recovery trace would have been cut
further, or replayed further, was stopped by `--point-budget-s`),
`determinism_preflight`, `first_cut_selection_error`, `in_progress` (checkpoint partial reports), and
cross-check mismatch kinds (`recovery_state_cross_check_mismatch`,
`recovery_state_read_set_mismatch`, `recovery_state_determinism_preflight`,
`recovery_coverage_parity`, `recovery_state_cross_check_cut_not_reached`).
`tardigrade merge-state-search` (`MERGEABLE_STOPPED_REASONS`) accepts shards
stopped with `complete`, `max_new_states`, `max_wall_time_s`, or
`coverage_plateau`.

Per-row `corpus_replay` keys (`CORPUS_REPLAY_ROW_KEYS`): `entry_id`,
`prefix_entry_id`, `final`, `previous_outcome`, `previous_signature`,
`resolutions`, `recorded_keys` or `recorded_point_ids`, `classification`,
`current_outcome`, and `key` (when `not_found`).

Set `error_on_regression` to make `fails_again_after_passing` fail the audit. Set `error_on_different_failure` to do the same for `fails_differently`. `error_on_not_found` and `error_on_deferred` require every selected entry to be replayed, while `error_on_approximate` requires a resolution mapping for every recorded cut and requires each mapping to be exact (unless `accept_group_size_change: true` is also set and every non-exact cut differs only in `group_size` with unchanged identity and `call_chain_occurrence_hint`). Missing, non-list, short, long, or non-mapping resolution evidence fails that policy even when `accept_group_size_change: true`. Policy failures name the affected entry IDs and incomplete resolution counts. A shard that is not responsible for replay (`replayed_here: false`) records the policy but does not enforce it. The summary counts `now_passes` as `fixed` and reports initial outcomes separately in `classifications.first_replay`.

New entries include one representative for each distinct failure signature and resulting persistent state, boots that first reached recovery coverage, and the first and last cut in each adjacent band with the same outcome. Entries are deduplicated by contribution.

## Size limit

`max_entries` defaults to 1,000 and bounds ordinary retention. These
entries are protected from eviction:

- the lowest-ID entry for each distinct outcome signature (computed across both
  existing entries and new discoveries from the current run);
- every entry already in the corpus whose purposes include `seed` (imported
  from `seed_chains`) or `boundary` (kept as the first or last cut of an
  outcome band);
- every entry already in the corpus with `ever_passed: true` (passing
  regression history).

An entry stays protected after replay re-keys it, and protection carries over
when deduplication folds it into another entry during an ordinary update.

Candidates discovered by the current run are not protected for their `boundary` purpose until they are part of the corpus. Protected entries are kept first. The remaining entries, including new candidates, fill only the slots left, in replay order: passing entries, then failing entries, then the rest, each by ID. Everything else is moved to `retired` with `retired_reason: corpus_size_limit`. When no protected entry would fall outside the limit, the selection is the same as without seed and boundary protection.

When a newly discovered failure-signature owner would exceed the limit only
because passing boundaries already fill it, that failure displaces the
lowest-priority passing boundary. The boundary moves to `retired` with
`retired_reason: displaced_by_failure` and `displaced_by` naming the failure
entry. Its history remains intact, and publication history accepts only this
fully recorded transition.

If the protected entries still exceed `max_entries`, the update is refused and
nothing is retired. The error and structured refusal break the protected count
down into the four `CORPUS_PROTECTED_BREAKDOWN_KEYS` buckets: `boundaries`,
`seeds`, `failure_owners` (printed as `failure owners`), and `history`
(`ever_passed` entries and non-failing outcome-signature owners without `seed`
or `boundary`).

```text
refused protected_entries_exceed_max_entries: merge refused: 6 protected entries exceed max_entries 4; raise max_entries to at least 6; protected breakdown: boundaries 3, seeds 1, failure owners 2, history 0
```

`tardigrade corpus merge` exits with status 1 and leaves the corpus output
unchanged. With `--summary` (or `--report`), it still writes a structured
refusal containing the `protected_entries_exceed_max_entries` rule. An
unsharded audit leaves the corpus file unchanged, sets
`summary.chain_corpus.refused` to a structured list of `{rule, reason, ...}`
objects (for both size-limit and publication-history refusals), and fails with
`FAIL — chain corpus merge refused: ...`. A shard audit writes its delta even when its
replay-only summary exceeds the limit. The combined merge applies the limit.

Protection can grow with the number of kept `seed`, `boundary`, and
`ever_passed` entries **and** with the number of new distinct outcome
signatures discovered in a single run (so a run finding many new signatures can
exceed a tight `max_entries`). Each run's own non-signature-owner boundary
candidates still compete for the free slots.

## Superseding a protected keyed entry

When firmware removes or renumbers the write identified by a protected keyed
entry, replace it explicitly instead of editing or deleting its history:

```sh
tardigrade corpus supersede \
  --working results/recovery-chains.yaml \
  --entry chain-0123456789abcdef01234567 \
  --by-keys replacement-keys.yaml \
  --reason "redundant metadata write was removed" \
  --summary results/supersession.json \
  --output results/recovery-chains.yaml
```

`--by-keys` accepts an inline YAML/JSON key list, a file containing that list,
or a mapping with a `keys` list. By default the source's latest replay must be
`not_found` or an approximate occurrence change. `--force` permits another
case and records that decision along with the required reason.

The command moves the source to `retired` with `retired_reason: superseded`,
`superseded_by`, and the reason. The successor receives every seed alias and
protected purpose but no replay or outcome history. The publication-history
guard verifies the source keys and outcome history are unchanged and refuses a
successor missing any protected purpose or seed alias. Summaries list the
transition under `superseded`, separately from additions and ordinary
retirements.

## Retired entries in the result

A corpus update keeps one current record per ID. When a chain is retired again, the latest record and reason replace its previous retirement. When a retired chain is rediscovered and kept active, the update revives it, merges its retired history (including `ever_passed` and prior purposes/streaks), classifies it with `replay_classification` (for example `fails_again_after_passing` or `now_passes`), and removes its retirement record. Older corpus files with the same ID in both lists can still be read.

The update summary lists each entry newly retired and still retired at the end of this update once, sorted by ID, under `retired`. The field is omitted when there are no such entries, even if the corpus already holds retired entries.

```json
"retired": [
  {"entry_id": "chain-...", "reason": "corpus_size_limit", "purposes": ["boundary", "new_coverage"]},
  {"entry_id": "chain-...", "reason": "not_found_for_4_runs", "purposes": ["failure"]}
]
```

The list appears in `summary.chain_corpus.summary.retired` in an unsharded audit report. A shard report's summary covers its replay evidence only, so its list shows what that replay alone would retire; the merge output is authoritative for a sharded run. `tardigrade corpus merge` prints one line per retired entry, such as `retired chain-... (boundary, new_coverage): corpus_size_limit`, followed by the one-line publication summary `published <path>: added N, kept N, retired N` (matching `publish-shard`). `--summary PATH` writes the complete merge summary as JSON.

## Importing an existing fixed list

Seed chains use the established point-ID spelling. They are imported on the first run and replaced with firmware keys after a successful live replay:

<!-- docs-test: context=state_search_nested -->
```yaml
corpus:
  path: results/recovery-chains.yaml
  seed_chains:
    - "w[17] -> w[4]"
    - "e[2], w[9]"
```

The numeric IDs are used only for the initial import. The corpus keeps the seed
ID with the resolved entry, so the seed can stay in the profile while later
builds resolve the stored keys. Protected entries (`seed` and `boundary`) stay active and keep incrementing
`not_found_runs` (reported with `protected: true`) rather than retiring past
`retain_not_found_runs`; publication also refuses any update that directly
removes or retires a protected entry without explicit supersession. A seed is re-keyed only after a replay finishes with
`status: replayed` and resolves every cut. A partial prefix from a `not_found`
or budget-exhausted replay does not change the seed identity; nor does a
`replayed` record whose resolved-key and resolution counts differ. This re-key
exception applies only to the first resolution of an unresolved ordinal seed
that still has `point_ids`. Once an entry has canonical keys, its ID is
established and cannot move merely because its purposes still include `seed`;
an entry carrying both `seed` and `boundary` is likewise immutable.
For an established keyed entry, a replay that resolves to the same canonical
ID leaves the entry's original `keys[*].index_hint` values unchanged. The
current ordinals remain available under `last_resolution[*].observed_key`, so
known-finding profiles can distinguish the recorded cut positions from the
latest firmware's positions.

## Shards and merge

Every shard reads the same base corpus and writes `<corpus>.shard-N.delta.yaml`. At audit start the file is atomically replaced with a pending marker, so a failed or interrupted rerun cannot leave an older publishable delta behind. Later transitions compare and replace the exact prior marker owned by that run, so an older overlapping audit cannot revive evidence after a newer run claims the shard. Each comparison and replacement of a delta or corpus runs under an exclusive advisory lock (`flock`) on the directory that holds the file, shared by every process that writes there whatever its user or temp directory; the lock adds no file to the directory. The audit binds the completed delta to the effective campaign and firmware identities, then marks it `passed` after the JSON report is durable and every enabled audit assertion passes — or `failed_findings` (signed with `delta_sha256`) when the shard failed strictly on findings. That decision is read from the report's `summary.verdict_causes`: the verdict is a `FAIL` and every cause is `sweep_findings`, `unclassified_findings` (`--fail-on-unclassified-findings`) or `complete_search_unclassified_findings` (`--require-complete-state-search` on a search that met every requirement except zero unclassified findings). Any other cause — a control, infrastructure, timeout, coverage, expected-points, expectation, or corpus/search policy failure — a cause the audit does not recognize, and a verdict without causes leave the delta `failed`. `failed_findings` deltas can publish their exploration discoveries (such as new `failure` chains) without applying their replay updates, while plain `failed` deltas remain refused. A shard whose state search stopped at its configured `state_search.max_new_states` bound is marked `failed_search_bound` (also signed with `delta_sha256`): its rows and replay records are complete observations and only exploration was cut short. That status needs the `coverage_incomplete` cause with `stopped_reason: max_new_states` to be the only cause apart from the finding causes above, and sweep evidence that is incomplete for no other reason: every requested point injected and judged, no infrastructure error, timeout, missing or malformed result, every skipped point one the bound excluded, no state excluded by wall time or a coverage plateau, every live cross-check that ran passed, and a clean control that booted with its expectations met (`require_clean_bounded_state_search_evidence` in `scripts/audit_report.py`, the conditions `scripts/action_helpers.py require-bounded-state-search-report` also applies). A search stopped by `max_wall_time_s` or a coverage plateau, a bounded search under `--require-complete-state-search`, and one with any other failing source stay `failed`. `tardigrade corpus merge` and `corpus publish-shard` refuse a `failed_search_bound` delta with `audit_search_bound` unless `--allow-bounded-search` is passed. With the option there are two cases, decided from the verdict causes the delta records. A delta whose only cause is the bound is applied in full, as a `passed` delta is: its discoveries and its replay updates (outcomes, streaks, not-found accounting, `last_replayed_generation`, `group_size_hint` refreshes), so a search that is bounded on purpose still rotates its capped replay window from run to run. A delta with finding causes beside the bound publishes as a `failed_findings` delta does, discoveries without replay updates; so does one that records no causes. Every delta whose status is not `passed` records the identifiers of its report's `summary.verdict_causes`, once each and in the report's order, as `provenance.audit.verdict_cause_ids`. `delta_sha256` covers that list together with the status, so changing either after the audit is refused `delta_payload_mismatch`. The delta statuses (`DELTA_AUDIT_STATUSES`) are `pending`, `failed`, `failed_findings`, `failed_search_bound` and `passed`. Every audit that writes a verdict report records a result on its delta: one that ends before or during the sweep (a geometry preflight mismatch, a failed trigger discovery, an infrastructure error) marks the delta `failed` with that report's digest. The pending marker is left only by an audit that wrote no report, such as one that was interrupted or stopped on a profile error, and is refused `audit_incomplete`. `corpus.replay_shard` chooses the shard that performs live corpus replay, reports its classifications, and enforces the corpus failure policies. It defaults to `0`; an integer must be within `0..shard_count-1`. Shards that do not replay identify the selected index in `summary.chain_corpus.replay_shard`. Each shard explores its assigned states with an independent search budget and frontier, and a replaying shard puts both its replay evidence and exploration discoveries in its single delta.

Set `replay_shard: all` when every independently scheduled shard must check the corpus. Each shard then enforces the failure policy on its own result. When those reports are merged, `merge-state-search` includes one copy of each entry's classification and refuses the merge if the replaying shards disagree about any entry.

`merge-state-search` carries the replay classifications from the selected shard into the merged JSON once. It refuses shard reports with different replay assignments, corpus bases, or policies and exits with status 1 after writing a report when a corpus policy fails. Merge the corpus deltas separately to apply replay and discovery updates to the base file:

```sh
tardigrade corpus merge \
  results/recovery-chains.yaml.shard-0.delta.yaml \
  results/recovery-chains.yaml.shard-1.delta.yaml \
  --profile profiles/my-campaign.yaml \
  --summary results/recovery-chains.publish.json
```

With `--profile`, the command accepts either the base campaign profile or a
shard overlay profile. It reads the working corpus path,
`max_entries`, `retain_not_found_runs`, `seed_chains`, and `replay_shard`
from `fault_sweep.phase2_fault.state_search.corpus`. When `--profile` is a
shard overlay with `shard_count > 1`, the deltas' shard count must match it;
when `--profile` is a base profile without sharding (`shard_count: 1`), the
expected shard count is taken from the deltas' provenance (which must still
agree across all deltas). An explicitly supplied
`--working`, limit, or seed list must agree with the profile. `--output` may
name a staging path; when it differs from the working path, the working corpus
is left byte-for-byte unchanged. The corpus output is replaced before the
summary is written, as in `publish-shard`, so a `status: "published"` summary
always describes a corpus that was written; when the replacement fails, the
summary records `status: "refused"` with rule `write_failed` and the command
exits `1`. The
command also requires the selected replay shard's delta; `replay_shard: all`
requires a delta from every configured shard. A missing delta is refused and
names the missing shard.

`tardigrade corpus publish-shard` publishes a single shard's delta (supporting
both replay shards and exploration-only shards), verifying that the
`.shard-N.delta.yaml` filename matches `provenance.shard_index`, distinguishing
top-level `discoveries` from `rekeyed` and `added` in the `--summary` JSON
(with top-level `retired` holding `{entry_id, reason, purposes}` objects and
`retired_ids` holding the retired entry ID strings), removing any stale
`.rejected.yaml` file on a clean write, and printing a one-line summary
(`published <path>: added N, kept N, retired N` on a write, or
`validated <delta> (exploration-only; no write): discoveries N, kept N, retired 0`
for an exploration-only shard). Pass either `--profile` or `--working`
(required in all modes, including with `--siblings`; when `--output` is omitted
with `--working`, updates are written in place to `--working`). Because
`discoveries` and `added` are computed against the deltas' common working base,
`publish-shard` also records top-level output-relative fields in the `--summary`
JSON: `output_before` (active IDs already in `--output` / `corpus.output_path`
before this publication, or `[]` when the output does not exist yet) and
`new_in_output` (`discoveries` minus `output_before`). Passing `--siblings`
with one delta discovers every `<corpus>.shard-N.delta.yaml` beside it whose
audit is `passed` or `failed_findings` (discoveries-only), or `failed_search_bound` when `--allow-bounded-search` is passed, whose filename index matches `provenance.shard_index`, and whose
firmware identity, campaign identity, shard count, and canonical base match the
given delta, then publishes the gathered set together. Each gathered sibling is
recorded under top-level `siblings` with its `path`, `shard_index`,
`discoveries`, `new_in_output`, and `already_in_output` so callers can tell
which discoveries were already present in the output corpus, while excluded
siblings are recorded under top-level `skipped_siblings` with each delta `path`
and its `reason` (`SKIPPED_SIBLING_REASONS`: `audit_not_passed`,
`firmware_mismatch`, `campaign_mismatch`, `base_mismatch`,
`shard_count_mismatch`, `filename_shard_mismatch`, `invalid_delta`, or
`duplicate_shard_index`).

Retirement reasons reported in `retired[].reason`, in a retired entry's
`retired_reason`, and in stdout lines are the fixed codes in
`RETIREMENT_REASONS` (`corpus_size_limit`, `displaced_by_failure`,
`superseded`, and `removed_by_merge`) and `not_found_for_<N>_runs`, where
`<N>` is the entry's count of consecutive not-found replays
(`NOT_FOUND_RETIREMENT_REASON_PATTERN`). The corpus and corpus-summary schemas
accept no other reason.

Refusal rules (`CORPUS_REFUSAL_RULES` in `scripts/chain_corpus.py`) recorded in
`refused[].rule` across `corpus merge`, `corpus publish-shard`, `corpus supersede`,
and unsharded audits: `audit_delta_identity_missing`, `audit_failed`,
`audit_incomplete`, `audit_report_identity_missing`, `audit_search_bound`,
`campaign_identity_missing`, `complete_replay_listing`,
`conflicting_final_replay_rows`, `corpus_refused`, `deferred_replay_manifest`,
`delta_payload_mismatch`, `delta_provenance_missing`, `duplicate_replay_record`,
`duplicate_shard_identity`, `error_on_approximate`, `error_on_deferred`,
`error_on_different_failure`, `error_on_not_found`, `error_on_regression`,
`ever_passed_history`, `filename_shard_mismatch`, `firmware_identity_missing`,
`incompatible_campaign`, `incompatible_firmware`, `incompatible_shard_count`,
`incomplete_replay_evidence`, `incomplete_replay_status`, `invalid_delta`,
`invalid_output`, `invalid_supersession`, `missing_final_replay_row`, `missing_replay_record`,
`missing_replay_shard`, `plan_requires_recovery_trace`,
`protected_entries_exceed_max_entries`, `protected_purpose_history`,
`recorded_key_history`, `resolved_seed_identity`, `shard_count_mismatch`,
`shard_identity_invalid`, `working_base`, `working_corpus_changed`, and
`write_failed`. Every `corpus merge`, `publish-shard`, and `supersede` refusal
(including invalid key specs or ineligible supersession sources) exits `1`,
leaves `--output` unchanged, and writes a `status: "refused"` `--summary` JSON
when `--summary` is provided.

A shard's campaign identity (`provenance.campaign_sha256`) hashes the resolved
profile's search, fault, memory, and check configuration, the resolved initial
state / boundary parameters, `--robot-var` overrides, `--no-hash-bypass`, the
active corpus policy, and the canonical input corpus bytes. Runner-local
locations and per-runner execution settings do **not** enter the campaign
identity: `base_profile`, `corpus.path`, `corpus.output_path`, `shard_count`,
`shard_index`, `workers`, `max_workers`, `worker_memory_headroom`, and
`worker_memory_growth_factor` are excluded so isolated runners writing to
different output directories remain compatible for `--siblings` publication.

`corpus merge` requires completed audit provenance in every mode. Pending,
infrastructure/policy-`failed`, malformed, tampered, and legacy deltas are refused before any output
corpus is replaced; `failed_findings` deltas (shards that failed strictly on
findings) contribute exploration discoveries only (their replay updates are not
applied). What such a shard replayed is still checked with the other deltas:
a completed replay row that disagrees with another shard's row for the same
entry is refused `conflicting_final_replay_rows`, and the replay listing
(`complete_replay_listing`) and the replay policies (`error_on_not_found`,
`error_on_deferred`, `error_on_approximate`) read the replay records the shard
wrote. A `failed_search_bound` delta (a shard stopped at its configured
`max_new_states` bound) is refused `audit_search_bound` by default. With
`--allow-bounded-search` it is applied like a `passed` delta when the bound is
the only verdict cause it records, and like a `failed_findings` delta when it
also records finding causes or records none.
All supplied deltas must identify the same firmware and effective campaign,
use unique in-range shard indexes, agree on the shard count, and match the
configured count and replay-shard assignment. A structured `--summary` is
still written for these refusals.

The passing-audit record covers a canonical digest of the complete delta, so
editing its base, replay evidence, discoveries, or identities after audit
completion invalidates it. In-place publication also compares the working
corpus with the exact bytes loaded for validation under a publication lock (the
same `flock` on the corpus directory). A concurrent change is refused instead
of being overwritten.

`--working` enables guarded publication: every delta must match the complete
working corpus and list its replay entries. Pass each configured unresolved
seed explicitly with the repeatable `--seed-chain` option. The publisher adds
only those caller-supplied seeds to the working view; it does not trust a seed
that appears only in a delta. The JSON summary lists a seed that completes its
replay and resolves to a firmware-keyed chain under `rekeyed_seeds`, not
`added`.

Publication also preserves committed history. Every existing `seed` and
`boundary` ID must remain; only a completed unresolved ordinal seed replay may
replace its `seed-...` ID with the ID derived from all resolved keys. A
duplicate contribution does not
authorize removal of another protected ID. The `ever_passed` flag is protected
in active and retired history, including when a retired chain is rediscovered.
Any refusal leaves `--output` unchanged and records its rule in the summary.
An unsharded audit applies these same protected-purpose, `ever_passed`, and
resolved-seed identity checks before replacing its corpus. A refusal leaves the
corpus byte-for-byte unchanged, fails the audit, and appears as a structured
list in `summary.chain_corpus.refused`.

The delta merge applies the same selection, deduplication, retention, and
ordering as an unsharded run. Without `--profile`, pass `--working` for guarded
publication (which also serves as the default `--output` when `--output` is
omitted, matching `publish-shard`) or `--output` alone to merge the deltas'
common base directly; both forms write the same full `--summary` JSON structure
(`status`, `added`, `discoveries`, `rekeyed`, `rekeyed_seeds`, `retired`,
`retired_ids`, `superseded`, `kept`, `refused`, `merge_summary`), list a seed
resolved to its keyed chain under `rekeyed` and `rekeyed_seeds` instead of as a
retirement plus a discovery, and remove any stale `.rejected.yaml` beside
`--output` on a clean write. Pass each `--seed-chain`,
and any overridden `--max-entries` or `--retain-not-found-runs` values
explicitly; the limit defaults remain 1,000 and 3. Merge and guarded publication select one replay record per entry before
applying either update or history checks. A complete replay outranks `not_found`, deferred, and
budget-exhausted records regardless of delta order; contradictory complete
key resolutions are rejected. Delta schema v2 records the explicit
`corpus_replay.final` distinction. Version 1 deltas are rejected because a
completed ordinal `seed-*` replay and an intermediate keyed prefix cannot
always be distinguished safely; rerun those shards to regenerate their delta
files.

## Resuming a partial run

Continue with `--resume-state-search` and the same corpus configuration. A checkpoint records the corpus content at the start of the search and recognizes the YAML written by its own partial run. The saved replay results and subsequent discoveries are applied to the original corpus together, so a replay counts once across the run. This is the same for shard 0, another selected replay shard, and every shard under `replay_shard: all`. Resume refuses any corpus content other than the checkpoint's recorded input or output for that write.

## Computing chain IDs and corpus inventories

Use `tardigrade corpus ids` to compute canonical chain IDs (for `known_findings`
`cut_ids` rules or cross-referencing replay output) and to inspect active corpus
entries as an audit would load them.

Compute the canonical chain ID of one or more ordered key lists passed either
inline as YAML/JSON or as a path to a YAML/JSON file (each holding a list of
cut keys or a mapping with a `keys` list). Repeat `--keys` to compute multiple
IDs in one call:

```sh
tardigrade corpus ids --keys cut-keys.yaml
tardigrade corpus ids \
  --keys '[{"kind": "write", "function": "store_word", "call_chain": ["flush_block"], "target": {"range": "journal", "offset": 2048}, "occurrence": 1}]' \
  --keys '[{"kind": "write", "function": "store_word", "call_chain": ["flush_block"], "target": {"range": "journal", "offset": 4096}, "occurrence": 1}]' \
  --json
```

Hint fields (`index_hint`, `group_size_hint`, `call_chain_occurrence_hint`) are
optional in `--keys` inputs and do not affect the printed ID. With `--json`, a
single `--keys` prints `{"id": ..., "key_count": ...}` and multiple `--keys`
print a JSON list of those objects in argument order.

Inspect a corpus file with any configured seed chains normalized the same way
the audit loads them, optionally computing the ID of each keyed entry's first
`N` keys:

```sh
tardigrade corpus ids \
  --corpus results/recovery-chains.yaml \
  --seed-chain "w[0] -> w[5]" \
  --prefix 1 \
  --json
```

An audit whose `corpus.path` does not exist yet starts from its configured
`seed_chains` alone. While `--corpus` fails with exit code 2 if the named file
does not exist, you can pass `--seed-chain` without `--corpus` to inspect that
first-run inventory directly:

```sh
tardigrade corpus ids \
  --seed-chain "w[0] -> w[3]" \
  --prefix 1 \
  --json
```

With `--json`, the command prints:

- `entries_available`: the active entry count the audit reports for that corpus
  and seed configuration.
- `prefix`: included when `--prefix N` is supplied.
- `entries`: one object per active entry in canonical ID order, with `id`,
  `key_count`, and (when `--prefix N` is given) `prefix_id` (`null` if the entry
  is an unresolved ordinal seed or has fewer than `N` keys).

Without `--json`, the same inventory is printed in plain text.

## Reproducing an entry

The audit report attaches the corpus entry ID to each replayed live result.
Each intermediate replay boot also records `prefix_entry_id` for the configured
key prefix, the configured prefix under `recorded_keys`, and the accumulated
resolution evidence observed so far. The final row carries the full configured
key list. These recorded keys are copied before the corpus update, so a
same-run resolution cannot replace the evidence used for classification.
By default, known-finding matching therefore treats every prefix as replay
evidence rather than allowing the positional fallback reserved for exploration,
and accepts a stable ID only when that evidence is exact; a known-finding entry
can explicitly opt replay rows into positional matching with `replay_positions`
(see [Known findings](writing-profiles.md#known-findings)). The `corpus_replay.final` marker is
`false` on those intermediate boots and `true` on the completed replay row.
Corpus grading and full-entry debug selection use only the final row; prefix
rows remain independent finding evidence and cannot replace or shadow the
completed result during delta merge. Use the full entry ID anywhere a state
selector is accepted:

```sh
tardigrade debug --report results/nightly.json \
  --state chain-0123456789abcdef01234567

tardigrade export-repro --report results/nightly.json \
  --state chain-0123456789abcdef01234567 \
  --output results/repro
```

Corpus replay works with all four [search orders](writing-profiles.md#search-orders),
recovery coverage, shards, and checkpoint resume. The audit refuses a
corpus supplied without an enabled state search. Multi-component state
searches are refused because one corpus cannot identify which component
owns a cut.
