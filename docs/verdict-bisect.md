# Bisecting a point verdict

Use `tardigrade bisect` or `python3 scripts/verdict_bisect.py` to locate the
first change in a repeatable application regression test. Supply a source
checkout, a passing and failing revision, a build command, a profile and optionally a
point-test executable. For a source history containing the dual-record MRAM
example, run this command from the Tardigrade checkout. Set `passing` and
`failing` to the revisions where the same record write recovers and fails.

```sh
tardigrade bisect --repo ../record-history --good "$passing" --bad "$failing" --find fix \
  --build 'cd examples/mram_ecc_record_recovery && make -B firmware_handled.elf initial_mram.bin && cp firmware_handled.elf initial_mram.bin "$BISECT_OUT"' \
  --profile examples/mram_ecc_record_recovery/profile_handled.yaml --point w1 \
  --state-dir ../record-search
```

For a fix, pass `--find fix`. The failing commit must then be an ancestor of
the passing commit. Both endpoints undergo the same trials as intermediate
commits, including when the endpoints are adjacent. The search assumes one
transition in the selected history. See `bisect.log` for Git's decisions.

The build command runs in a fresh detached worktree. It writes all files
needed by the test into the empty directory named by `BISECT_OUT`. Each trial
starts in a fresh copy of those files. The trial executable takes two
arguments, the absolute profile path and the point. Points passed to `--point`
are **raw zero-based write or erase indices** (`w1`, `w1,e2`, or `w1,e2,w0`).
If an intermediate revision adds or removes an earlier write or erase, a raw
index refers to a different operation in that revision: the built-in runner
records each revision's observed cut identity (`fault_address`, `fault_pc`,
`fault_call_context`, and the `function` and `call_chain` it resolves from that
revision's ELF) and the bisect report sets `point_moved: true` with a warning
under `warnings` and `point_moved_commits` whenever a revision's
`fault_address`, `function`, or `call_chain` differs from the baseline cut.
`fault_pc` is compared only when no function was resolved for either revision,
and the raw `fault_call_context` is never compared: both change whenever
unrelated code moves, also when the same write stays at the same index.

To track the same logical operation across revisions that add or remove earlier
writes, pass a chain key (the same format used by [chain corpora](chain-corpus.md))
via `--keys <json-or-yaml-file>` (`BISECT_POINT_KEYS`), or supply a custom
`--trial` that locates the write by target address or call chain. With
`--keys`, the built-in runner resolves the key against each revision's clean
calibration trace, injects the cut at the resolved index, records
`resolved_point` on each step, and reports `point_moved: true` when the index
differs from the recorded `index_hint`.

The test executable interprets the point for its application and checks that
the selected point actually ran. On successful execution, it writes one JSON
object to the path in `BISECT_RESULT`. A passing test writes the following verdict.

```json
{"verdict": "pass"}
```

Valid verdicts are `pass`, `fail`, and `skip`. Supply a `reason` on a skip.
Build failures, trial process errors, missing verdicts, timeouts and mixed
verdicts all skip the revision. An endpoint skip or mismatch stops the search.
A failing trial observation should emit `{"verdict":"fail"}` and exit zero.
Nonzero exits from the executable give no usable verdict. A successful build
must export at least one regular file. Symlinks and special files are refused.

Both `tardigrade bisect` and `python3 scripts/verdict_bisect.py` use
`scripts/record_recovery_trial.py` when you omit `--trial`. The installed
command uses the copy packaged under `tardigrade/runtime/scripts/`.
This runner tests a single-state, single-component Tardigrade profile
in Renode at one explicit point: a single write or erase (`w1`, `e51`), a
two-cut `phase2_fault.pairs` point (`w3,w6`, `w484,e3`), or a three-to-eight-cut
`phase2_fault.chains` sequence (`w1,e2,w0`). Because a multi-mode
`torn_word` or `mram_torn_word` list assigns modes across a concrete sweep plan,
narrowing to one point changes its scheduled mode unless pinned; pass
`--report audit.json` to copy the selected point's recorded torn-word mode into
the trial override map automatically, or pass `--torn-word-mode <mode>`
explicitly (`BISECT_TORN_WORD_MODE`). Export the bootloader ELF and slot
images referenced by the profile into `BISECT_OUT` from each build. Use
`RENODE_TEST` to select the Renode installation. To use a custom point runner,
supply its executable with `--trial`.

With `--report`, only observations that injected every requested cut count.
The search ignores controls, skipped points, infrastructure errors and
timeouts. It stops before the first build if the report has no complete
observation of the point or if complete observations disagree on a
torn-word mode or fault address at any cut.

The default is three trials, with 300 seconds per build or trial. Set
`--repeat` and `--timeout` to change those limits. Give each search a new
session directory and any shared cache outside the source checkout. Repeat the
same command to reuse completed trials in that session. The session refuses
changes to the resolved endpoints, command, profile or trial hashes, point,
repetition or timeout settings, and cache location. The JSON report in
`report.json` records the input
revisions, point, build timing and cache key, individual verdicts and times,
skip reasons, and the result. Skipped commits may leave multiple candidates.
A unique answer exits zero. An inconclusive search or invalid input exits two.

`--cache-dir` can share completed build outputs between sessions. Builds are
keyed by the commit and exact command. Include toolchain or external dependency
versions in the build command when sharing a cache. Keep the profile's external
fixtures and the trial's dependencies fixed over a session. Start a new session
and cache when changing such inputs.
