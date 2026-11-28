# Recovery chain corpus

A chain corpus carries useful recovery-state searches across firmware builds. Each audit first replays eligible corpus entries through live recovery boots, then gives exploration its full configured budget, and finally updates the corpus atomically.

The file is deterministic YAML. It has a schema version, entries ordered by stable ID, and no run timestamp, host name, or absolute path. It can be committed with a profile or restored from a CI cache.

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
        replay_max_entries: 100
        replay_max_wall_time_s: 300
        retain_not_found_runs: 3
        max_entries: 1000
        error_on_regression: true
        error_on_different_failure: false
```

`path` is resolved like the profile's other inputs. A command-line path overrides it:

```sh
tardigrade audit --profile profiles/nightly.yaml \
  --corpus results/recovery-chains.yaml \
  --output results/nightly.json
```

The replay count and wall-time limits apply only to replay. Exploration still receives `max_new_states` and `max_wall_time_s`. The report records `replay_boots`, `exploration_boots`, elapsed replay time, replayed entries, deferred entries, and entries that could not be found. Entries that passed most recently run first, followed by failing entries and coverage entries.

For a rare complete search, use a profile derived from the nightly profile with `first_cuts.mode: all`, sufficiently large search limits, and the same corpus path. The complete run rechecks prior entries and contributes its discoveries to the same file without a separate import step.

## Keys and resolution

Each cut stores the operation kind, DWARF function and call chain, named memory range plus offset when available, occurrence within that function and target, and the old operation index as a hint. Program counters are not stored.

Replay reports one resolution for each cut:

| Resolution | Meaning |
| --- | --- |
| `exact` | Kind, function, call chain, target, and occurrence all match. The operation index may have changed. |
| `approximate` | The unique kind, function, target, and occurrence match, but the call chain differs. The report names `call_chain` as the difference. |
| `not_found` | No unique keyed operation exists in the current trace. The entry and key remain for the configured retention count and are then moved to `retired` with a reason. |

A removed program operation is reported as: `The write this cut landed on no longer happens`. A removed erase uses the corresponding erase wording. Neither case is silently discarded.

`plan_only: true` resolves first cuts against the calibration trace without running corpus recovery boots. A multi-cut entry whose later key needs a recovery trace is marked `plan_requires_recovery_trace`; a single-cut entry can be fully resolved. `plan_only` remains incompatible with checkpoint resume, as it is without a corpus.

## Outcomes and policy

The corpus keeps an outcome signature rather than raw memory bytes. A signature includes the outcome, fault class, finding codes, and failed check or invariant names that the run supplied. Replay classification is:

| Classification | Meaning |
| --- | --- |
| `fails_the_same_way` | The entry failed and its signature did not change. |
| `fails_differently` | The entry failed with a different signature. |
| `now_passes` | An entry whose prior outcome failed now passes. It remains as a regression check. |
| `fails_again_after_passing` | An entry that passed on an earlier run fails again. |
| `still_passes` | A passing regression check still passes. |

Set `error_on_regression` to make `fails_again_after_passing` fail the audit. Set `error_on_different_failure` to do the same for `fails_differently`. The report summary exposes counts suitable for `known failing N, fixed M, regressed K, new J, not found U` output.

New entries include one representative for each distinct failure signature and resulting persistent state, boots that first reached recovery coverage, and the first and last cut in each adjacent band with the same outcome. Entries are deduplicated by contribution. `max_entries` bounds ordinary retention, but the last representative of a failure signature is protected from eviction.

## Importing an existing fixed list

Seed chains use the established point-ID spelling. They are imported on the first run and replaced with firmware keys after a successful live replay:

```yaml
corpus:
  path: results/recovery-chains.yaml
  seed_chains:
    - "w[17] -> w[4]"
    - "e[2], w[9]"
```

The numeric IDs are used only for that initial import. Later builds resolve the stored keys.

## Shards and merge

Every shard reads the same base corpus. A shard does not overwrite it; it writes `<corpus>.shard-N.delta.yaml`. After all shards complete, merge their deltas:

```sh
tardigrade corpus merge \
  results/recovery-chains.yaml.shard-0.delta.yaml \
  results/recovery-chains.yaml.shard-1.delta.yaml \
  --output results/recovery-chains.yaml
```

The merge applies the same selection, deduplication, retention, and ordering as an unsharded run. Run it alongside `merge-state-search` when both the corpus and state-search report are sharded.

## Reproducing an entry

The audit report attaches the corpus entry ID to each replayed live result. Use that ID anywhere a state selector is accepted:

```sh
tardigrade debug --report results/nightly.json \
  --state chain-0123456789abcdef01234567

tardigrade export-repro --report results/nightly.json \
  --state chain-0123456789abcdef01234567 \
  --output results/repro.yaml
```

Corpus replay is supported with `breadth_first`, `coverage_guided`, and `best_first` search order, recovery coverage, shards, and checkpoint resume. A corpus supplied without an enabled state search is refused. Multi-component state searches are also refused because one corpus cannot identify which component owns a cut.
