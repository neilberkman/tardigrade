# Install and check Tardigrade

Python 3.10 or later can install the command from a local checkout or a Git URL
(on Debian/Ubuntu, install `python3-venv` first). For the generated complete list
of subcommands, options, forwarded audit flags, environment variables, and
exit statuses, see the [command-line reference](cli-reference.md). Activate a
virtual environment and choose one installation command.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install /path/to/tardigrade
# Or, for a revision containing pyproject.toml
pip install 'git+https://github.com/neilberkman/tardigrade.git@REVISION'
tardigrade doctor
```

`doctor` prints the Python executable and probes Renode, the Python packages
`renode-test` imports (`psutil` and `robotframework==6.1`), and the Docker
server. Renode 1.17.1 is the only supported release — see
[Install Renode](getting-started.md#install-renode) for the pinned download URL
and SHA-256. Set `RENODE_TEST` to the `renode-test` path if it is outside
`PATH`. Exit status 0 means that either the local Renode + Python dependency
checks passed or the Docker daemon answered (with no broken local Renode). To
audit through Docker, build the shared runner image once
(`docker build --platform linux/amd64 -f docker/runner.Dockerfile -t tardigrade-runner:1.17.1 .`,
or run `./demo --docker`) and pass
`--renode-test docker://tardigrade-runner:1.17.1`. See
[Docker sweeps](writing-profiles.md#docker).

## Generate a starter profile

Pass the loader ELF, the current primary image, and the image intended to replace
it. For Zephyr, use the **bootloader** build directory containing
`zephyr/zephyr.dts` and `zephyr/.config`. For the real NuttX nucleo-h743zi
nxboot target, the public target builder
saves the loader's generated `.config` beside `nxboot-loader.elf`. When using an
older build, supply the directory containing the loader configuration.

```sh
tardigrade init --bootloader build/zephyr/zephyr.elf \
  --primary release/current.bin --update release/update.bin \
  --build-dir build --output audit/starter.yaml --control
```

The generator looks beside the ELF for build metadata when `--build-dir` is
omitted. It also recognizes the exact two tracked nRF52840 and STM32F429
MCUboot move ELFs produced by `scripts/build_mcuboot_head_matrix.sh`. Those
ELFs contain their slot IDs, partition table and trailer magic. The build recipe
identifies the board and swap mode. Renaming these artifacts preserves detection.

Zephyr slot labels come from the chosen internal flash's fixed partitions.
The generator checks the flash map compiled into the ELF when present. The
chosen SRAM and flash write block supply the memory settings. A move or scratch
upgrade starts at the staging base. For offset swap, the generator prepares a staging-slot image with one erased
sector before the header. Flash geometry determines the sector length. A
correctly padded staging slot can also be supplied directly. Compressed images, RAM-load images, multi-image upgrades
and unknown boards need a hand-written profile.

For NuttX, the compiled three-entry OTA table must agree with all three
configured slot offsets, sizes and device assignments. The platform uses the
repository's STM32H743/H753 board model. The nxboot header supplies the vector
offset, version marker and CRC. The primary and update must target the same
platform ID.

A completed starter uses an execute-mode sweep with zero fault points. VTOR
must reach the primary slot's application vectors. Ordinary MCUboot starters
also require the staged image digest. A version marker distinguishes an
installed nxboot or offset image.

The output YAML uses relative paths. Inputs outside its parent directory are
copied into a sibling `.inputs` directory for use on another machine. Use a
fresh output name for each generation. An incomplete layout produces a marked
draft, a diagnostic, and exit status 2. Malformed input headers fail before
publication. A completed profile passes the strict loader before any boot.

## Run the commands

```sh
tardigrade check --profile audit/starter.yaml --strict-profile
tardigrade audit --profile audit/starter.yaml --output audit/control.json
tardigrade report --input audit/control.json --output audit/control.html
tardigrade demo --output-dir results/demo
```

[`check`](cli-reference.md#tardigrade-check) validates one or more profile YAML
files. Repeat `--profile` for each file. The command checks the profile, runtime
inputs, `.repl`, slots, evaluation mode and chain corpus just as `tardigrade audit`
does before calibration, without requiring Renode or modifying any files.
In particular,
`check` enforces every audit-start corpus refusal with the same message as
`tardigrade audit`: an empty corpus (no active entries and no `seed_chains`)
when `state_search.replay_only: true`, an empty corpus when
`--require-complete-state-search` is passed (pass `--allow-empty-corpus` to
waive either empty-corpus refusal), an unreadable or malformed `corpus.path`
file, `corpus.path` set while `state_search.enabled: false`,
`state_search.replay_only: true` without `corpus.path`, and chain corpora on
multi-component profiles. It prints `OK <profile.name>` for each valid profile
and exits `0` when all pass. It checks every supplied profile and includes the
profile path in each diagnostic on stderr. If both kinds of refusal occur,
a profile error takes precedence over an infrastructure failure.

`tardigrade audit --check-only --profile profile.yaml` validates the effective
run after applying every audit option. Output paths are optional in this mode;
when supplied, their destinations are validated and left untouched. Success prints
one `OK <profile.name>` line and exits 0. Initial-state matrices validate
every selected child, and multiple profiles validate before a shared session
is created.

`check` uses the audit defaults for Robot variable rendering, corpus and
shard validation, and fault plans that need no emulator observations.
`audit --check-only` also validates any requested checkpoint destinations
and restored notices. Neither check mode creates transport files, corpus
envelopes, process registries, caches, locks, checkpoints, sessions or reports.

`audit`, `audit --check-only` and `check` use the same rules for refusals
during preparation.

- `PROFILE ERROR` (exit 2) identifies a problem with the profile, the files
  it names or the audit options. Examples include a strict asset outside the
  permitted roots, conflicting output paths and a replay-only search without
  a configured corpus path.
- `INFRASTRUCTURE FAILURE` (exit 3) identifies a problem with the runner,
  emulator, host or data from an earlier run. Examples include an invalid
  runner specification, a rejected calibration cache, a checkpoint that
  does not match the search, and an unreadable, malformed or required but
  empty corpus.

Exit 2 means you must change the profile, a file it names or an option,
while exit 3 means the profile and options may be valid and you need to
repair the runner or host or regenerate a cache, checkpoint or corpus.

A compiled flash-map mismatch is a profile error in both check modes.
`audit --check-only` produces no verdict and exits 2 even with
`--no-assert-verdict`. A full audit writes an `INCONCLUSIVE` report for
this mismatch and exits 1, or 0 with `--no-assert-verdict`.

Both check modes validate runner syntax but skip executable and Docker
availability, runner version and Docker image identity probes, and the
calibration-cache key comparison that requires that runner identity. Cache
authentication, pinned content digests and payload validation run when
calibration would reuse a cache, without restoring trace files or discarding an
unauthenticated cache. Emulator-derived checks, including trigger discovery,
timing probes, observed controls and calibration-derived fault plans, require
a real audit.

[`audit`](cli-reference.md#tardigrade-audit) runs the sweep defined by the
profile. See the linked reference or run `tardigrade audit --help` for all
options, including forwarded options. Use `--timeout` to limit the entire audit
and `--point-budget-s` to limit each fault point across all its boot cycles.

Paths on the command line are relative to the current directory.
Pass `--repo-root` to set the project root explicitly. Otherwise,
`export-repro`, `debug` and `report` use the report's `project_root` (and
`profile_path` when `--profile` is omitted). If neither supplies a root,
Tardigrade infers it from `--profile`
(the nearest enclosing checkout containing `.git`, `platforms/`, or
`scripts/audit_bootloader.py`, or the profile's own directory for a standalone
profile outside any checkout, or the current working directory for a profile
bundled inside the installed package). Inputs inherited through `base_profile`
resolve against the project containing the profile that declared them before
falling back to the working directory, and Tardigrade never writes user files
under the installed package directory. Flag parsers set
`allow_abbrev=False` so misspelled or abbreviated flags fail cleanly instead of
matching unrelated options. `init --control` runs the same clean-control path on
the generated starter profile and writes `<stem>.control.json` (for example,
`--output audit/starter.yaml` writes `audit/starter.control.json`).

By default, `tardigrade audit` prints two concise summary lines on stdout after
writing `--output`:

```text
Verdict: <verdict>
Report: <path>
```

Pass `--summary-json` to print the structured summary JSON block to stdout
instead, and pass `--debug` to include full Python tracebacks on `PROFILE ERROR`
or `INFRASTRUCTURE FAILURE` exits. When `--timeout N` is set on
`tardigrade audit` (accepting fractional seconds), Tardigrade forwards
`--sweep-deadline-s` (clamping `--sweep-deadline-reserve-s` when needed) so the
audit stops gracefully and writes its report, keeping a hard-kill backstop that
exits `124` (`audit exceeded Ns; no report written`) without printing an
interrupt banner if the child does not exit in time.

`tardigrade report` supports four distinct output modes, each accepting either
positional report paths or repeatable `--input` paths:

- `--rejudge [--profile FILE] --output FILE`: re-evaluates one saved audit
  report without booting Renode, using the report's recorded `profile_path` and
  `project_root` when `--profile` or `--repo-root` is omitted. See the
  [report options](cli-reference.md#tardigrade-report) for rejudge policies.
- `--markdown-summary` renders a Markdown summary table across one or more
  reports or directories.
- `--junit FILE`, `--sarif FILE`, and `--html FILE` can be combined to write
  multiple formats. Tardigrade resolves `symbols_elf` or `firmware_elf`
  automatically.
- Default HTML mode (`--output FILE`) renders an HTML report identical to
  `--html FILE`. Passing `--output` with a `.xml`,
  `.sarif`, or `.json` suffix is refused with exit status `2` and a hint to use
  `--junit`, `--sarif`, `--html`, or `--rejudge --output`.

Options ignored by the selected `tardigrade report` mode are refused with exit
status `2`, and missing or malformed JSON inputs fail cleanly with exit status
`2` and a single-line error message (no traceback). See
[Performance and speed tuning](performance-tuning.md) for tuning wall-clock
runtime across sweeps and recovery state searches.

## Exit status

Every `tardigrade` subcommand separates clean expectation failures from
usage/profile refusals and infrastructure or incomplete-evidence errors:

| Command and case | Exit | Notes / output |
| --- | ---: | --- |
| `tardigrade doctor` | `0` / `1` / `2` | `0` if local Renode + Python deps pass or Docker answers with no broken local Renode; `1` otherwise; `2` on usage error |
| `tardigrade check` and `tardigrade audit --check-only` | `0` / `2` / `3` | `0` on success, `2` on usage or `PROFILE ERROR` (including a compiled flash-map mismatch), `3` on `INFRASTRUCTURE FAILURE`. Neither command writes a report. |
| `tardigrade init` | `0` / `2` | `0` when profile is written; `2` on usage, bad input, or incomplete layout; with `--control`, returns the clean-control audit's exit status |
| `tardigrade audit` — `PASS` verdict (or `FAIL` with `--no-assert-verdict`) | `0` | Report written; prints `Verdict:` and `Report:` (or JSON with `--summary-json`) |
| `tardigrade audit` — expectation/assertion `FAIL` (complete campaign) | `1` | Report written |
| `tardigrade audit` — compiled flash-map mismatch | `1` / `0` | Writes an `INCONCLUSIVE` report. Returns `0` with `--no-assert-verdict`. |
| `tardigrade audit` — usage error or `PROFILE ERROR` (including a missing profile file) | `2` | Prints `PROFILE ERROR:` (or usage error); no report written |
| `tardigrade audit` — runner, host or saved data failure, `CLEAN CONTROL FAILED`, other `ERROR`/`INCONCLUSIVE` verdict, or incomplete evidence (`campaign_complete: false` / missing results) | `3` | Prints `INFRASTRUCTURE FAILURE:` or `CLEAN CONTROL FAILED:`; writes error report when a runner fails after profile load |
| `tardigrade audit --timeout N` hard-kill backstop | `124` | Prints `tardigrade audit: audit exceeded Ns; no report written` (graceful `--sweep-deadline-s` stops write a report and return the audit's own status) |
| `tardigrade audit` interrupted by `SIGINT` / `SIGTERM` | `128 + sig` | `130` (`SIGINT`) or `143` (`SIGTERM`); prints `interrupted; stopped N Renode process(es)` |
| `tardigrade report --rejudge` | `0` / `1` / `2` | `0` on `PASS`, `1` on non-`PASS` verdict, `2` on refusal or missing/malformed input |
| `tardigrade report --markdown-summary` | `0` / `1` / `2` | `0` on success; `1` with `--fail-on-error` when any report failed/errored; `2` on usage or missing input |
| `tardigrade report --junit` / `--sarif` / `--html` / `--output` | `0` / `2` | `0` on success; `2` on usage error, incompatible mode flag, bad `--output` suffix, or missing/malformed input |
| `tardigrade merge-state-search` | `0` / `1` / `2` | `0` when merged without corpus policy failure; `1` on corpus policy failure; `2` on refusal or missing input |
| `tardigrade corpus merge` / `publish-shard` / `supersede` | `0` / `1` / `2` | `0` published/validated; `1` on policy/provenance/write/`invalid_delta`/`invalid_output` refusal (writes refused `--summary` when requested, including missing/unreadable delta files or unreadable `--output` corpora); `2` on usage or invalid CLI/profile arguments |
| `tardigrade corpus ids` | `0` / `2` | `0` on success; `2` on usage or missing/invalid input |
| `tardigrade demo`, `./demo` | `0` / `1` / `2` | `0` when both profiles match expectations; `1` when a smoke check fails; `2` on usage/setup/Renode error |
| `tardigrade bisect` | `0` / `2` / `130` | `0` when a unique first-changed commit is found; `2` on usage, invalid input, or inconclusive result; `130` on interrupt |
| `tardigrade debug`, `tardigrade export-repro` | `0` / `2` | `0` on success; `2` on usage, missing input, or runtime error |
| `tardigrade perf analyze` / `check` / `record` | `0` / `1` / `2` | `0` on pass; `1` on budget violation; `2` on usage or malformed input (`record` returns the wrapped command's non-zero status) |

Recovery state searches can replay and update a persistent chain corpus with
`--corpus` (and `--corpus-output` to write updated corpora or shard deltas
without mutating a read-only base file). See [Recovery chain corpus](chain-corpus.md)
for profile policy, entry classifications and nightly operation. See
[`tardigrade corpus publish-shard`](cli-reference.md#tardigrade-corpus-publish-shard)
for publication options.

`demo` runs the broken-versus-recovering power-loss demo directly from the
installed package without requiring a checkout. The existing `./demo --docker`
command in a checkout remains available for Docker-only hosts.

## Open a failing point in GDB

`tardigrade debug` (or `python3 scripts/debug_point.py` in a checkout) takes an
audit report (`--report`; `--input` and `--sarif` remain as deprecated aliases
that emit a warning), a state-search checkpoint
(`*.checkpoint.json`), or a SARIF reproduction block (`--reproduction`) together
with a `--point` or `--state` selector, rebuilds the exact persistent state in
Renode (flash or MRAM bytes, uncorrectable or torn-word marks, and peripheral
state), verifies that the restored state matches any recorded state identity,
pre-recovery snapshot, checkpoint chunks, and failure-explanation byte ranges or
ECC marks, starts Renode's GDB server on `--port` (default `3333`), prints the
exact `gdb` command with the profile's ELF (automatically loading `symbols_elf`
or `firmware_elf` when declared separately from `bootloader.elf`, and using
`--gdb` if you want to override the GDB executable) and port, and
keeps Renode running until the debugger detaches or `--timeout` expires.
A `--reproduction` block passed together with the audit report it came from
is resolved to that report's row when exactly one row carries the block, and
is then replayed and verified like `--point`; `export-repro` resolves it the
same way.

Live two-cut MRAM audits and replays use the snapshot frozen when each cut
fires. Guest writes that execute after the cut do not enter the persistent
state restored for the next boot. The same boundary applies to single cuts,
state-search points and explicit chains. Flash-controller live pairs use
that controller's fault snapshot.

Reports from live `mram` pairs that captured memory after the cut can contain
later guest writes. Run the audit again to obtain a state at the power-loss
boundary before debugging or exporting those points.

Two-cut explicit chains retain their recorded chain semantics, whether selected
from a row, a reproduction block or a wire code. Multi-fault and cascade points
count recovery operations from reset, as their campaigns do.

Debug and export refuse these multi-cut points before starting Renode:

- A cut other than `power_loss`, `interrupted_erase` or
  `multi_sector_atomicity`.
- An explicit chain with an unreached cut: its recorded outcome belongs to
  the injected prefix.
- A retargeted multi-fault sequence whose requested indices differ from its
  injected stages.
- A multi-fault sequence on `mram` or `mramTracker`, or with a separate
  `otp_peripheral`: those campaign rows omit the ECC marks or separate
  persistent values needed to rebuild each boundary.

### GDB port

`--port` accepts integers from 0 through 65535. For a native runner,
`--port 0` lets Renode bind an ephemeral port. For a Docker runner, the
host selects an available port first so it can publish the same port in the
container. The ready record and printed GDB command use the bound port. A
bind failure ends the session before it prints the attach command or runs
GDB. Use a different port if the requested one is in use.

### Supported NVM backends

`tardigrade debug` supports every execute-mode NVM backend in the audit runtime:

- **Fast internal flash controllers and interceptors (`kind: fast`)**:
  `NRF52NVMC` (`faultFlash`), `STM32F1FlashController`,
  `STM32F4FlashController`, `STM32F4FastFlash`, `STM32H7FlashController`,
  `STM32H7FastFlash`, `STM32L4FlashController`, `An521NvmInterceptor`, and
  `CFIFlash`.
- **External NVM models (`kind: fast`)**: `SPINORFlash` (`spiNor`, both
  standalone SPI NOR on `nrf52840_external_nvm.repl` and companion-backed SPI
  NOR + internal `NRF52NVMC` sharing a unified `MappedMemory` and `FaultTracker`
  on `nrf52840_mcuboot_spi_nor.repl`) and `I2CEEPROM` (`i2cEeprom`, 24-series
  I2C EEPROM on `nrf52840_external_nvm.repl`).
- **MRAM models (`kind: mram`)**: `MappedMRAMTracker` (`mramTracker`, including
  4/8/16-byte program units, torn-word modes, uncorrectable ECC word marks, and
  deferred tracking-base snapshots) and execute-mode `NVMemory` (`mram` on
  `cortex_m0_mram.repl`).
- **Controller-backed hybrid NVM (`kind: slow`)**: `NVMemoryController` and
  `GenericNvmController` (`nvm_ctrl` with backing `NVMemory` on hybrid
  platforms such as `cortex_m0_hybrid_nvm.repl`, `cortex_m0_otp.repl`, and
  `cortex_m0_traceless.repl`, where code executes from `MappedMemory`).
- **Auxiliary persistent and bus-fault peripherals**: `OTPMemory`
  (`otp_peripheral` fuse state preserved across resets via
  `TestSnapshot`/`TestRestore`) and `I2CFaultProxy` (`i2c_fault_peripheral`
  single-boot bus faults with `--stop-at cut` or `--stop-at first-fault`).

Profiles with `fault_sweep.evaluation_mode: state` (including non-hybrid
`NVMemory` platforms where code cannot execute in `execute` mode) are refused
with an explicit diagnostic because `state` mode simulates word copies without
CPU execution.

Profiles that enable `fault_sweep.metadata_delta` are refused by `debug`:
debug runs do not collect the before-and-after snapshots required by those
checks. Use an audit to evaluate the declared metadata-delta bounds.

Profiles that enable `fault_sweep.confirm_cycle` are refused by `debug`:
debug runs do not inject confirmation-hook faults or evaluate post-confirm
assertions. Use an audit to evaluate confirmation cycles.

### Profiles with `update_trigger: auto`

A profile with `update_trigger: auto` names no trigger. The audit discovers one
before calibration (see [Automatic trigger discovery](writing-profiles.md#automatic-trigger-discovery))
and sweeps with the trailer writes, image placement and slot layout of the
strategy it selected. `tardigrade debug` and `tardigrade export-repro` replay a
point from the same initial state:

- An audit JSON report names the selected strategy in `trigger_discovery`. The
  replay derives that strategy again from the profile and its ELF, without
  running Renode, and boots with it.
- A SARIF report names it in the run's `properties.update_trigger`.
- An audit JSON report without `trigger_discovery` swept the profile as
  written, and the replay does the same.

The replay is refused, before Renode starts, in these cases:

- The input does not say which trigger the sweep used: a bare `--reproduction`
  block, a raw runtime result, or a SARIF report written before
  `properties.update_trigger` existed. Pass the audit JSON report with
  `--report` (a `--reproduction` block may be combined with it), or a profile
  with an explicit `update_trigger`.
- A state-search checkpoint names cuts that have to be replayed from the first
  boot, and the audit report written beside it (`<name>.json` next to
  `<name>.checkpoint.json`) is missing or belongs to another profile. A
  checkpoint does not name the trigger itself; the replay reads it from that
  report. A checkpoint state that is restored from its stored snapshot needs
  no trigger and is replayed without the report.
- The recorded strategy is not one that the profile and ELF now produce, or it
  now derives a different trigger, image load address or slot rewrite than the
  report records. The staging image, the ELF or the profile changed since the
  sweep.

Without the selected trigger the bootloader finds no pending update, performs
no write, and the replay ends with `cut 1 (w[N]) was not injected during
replay`.

Use [`--stop-at`](cli-reference.md#tardigrade-debug) to choose where execution
pauses before GDB attaches.

- `recovery-reset` (default): replay every cut in the point or chain, restore
  the resulting persistent state, and stop at the recovery reset vector before
  the recovery boot executes.
- `cut`: replay any earlier cuts in a chain and stop at the instruction where
  the final cut fires.
- `first-fault`: replay the cuts, boot into recovery (or the faulted single
  boot), and stop at the first CPU exception, lockup, uncorrectable MRAM read,
  or terminal fault loop.

### Where the boot window ends

`first-fault` searches from the recovery reset to the end of the boot window,
and after `recovery-reset` a GDB `continue` runs until a breakpoint or the end
of the boot window. Where the window ends depends on how the profile's success
slot is reached:

- **Through a boot stage** (the reset PC is outside every slot, as with
  MCUboot): the window ends when the boot stage hands off, that is when VTOR
  moves into a slot or the PC enters the `pc_in_slot` slot. A fault after the
  hand-off is outside the `first-fault` search; use `recovery-reset` and a
  breakpoint for it.
- **Entered at reset** (the reset PC is already inside the `pc_in_slot` slot
  and the image runs from its first instruction): the PC being in that slot,
  and the image pointing VTOR at itself, say nothing about boot progress, so
  neither ends the window. `first-fault` watches for fault-handler entry for
  the whole run budget (`fault_sweep.run_duration`, at least 1 s of emulated
  time). After `recovery-reset`, `continue` returns at a breakpoint, at a fault
  (the conditions `first-fault` stops on, sampled every 20 ms, so the stop is
  inside the fault handler rather than at its first instruction), when the CPU
  parks in a self-branch or stops making progress, or when the run budget (at
  least 2 s of emulated time) is spent. The post-detach result records such a stop as
  `gdb_terminal_reason: pc_captured`, the reason the sweep gives for the same
  boot, with what was seen in `gdb_terminal_detail`.

A profile that sets only `vtor_in_slot` and is entered at reset gets the longer
`first-fault` search, and its `continue` still ends when the image writes VTOR.

When the window has ended, the harness interrupts each further `continue` within
one 20 ms poll. GDB reports that stop as `SIGINT` or `SIGTRAP`.
On a fault-handler entry, the harness gives an attached GDB breakpoint a
poll to report its stop before the harness interrupts execution.

For a fault on a Cortex-M3 or later, read the fault at the stop:

```sh
tardigrade debug --report results/audit.json --point 4 --stop-at first-fault \
  --ex "info registers pc sp lr xpsr" \
  --ex "backtrace" \
  --ex "x/2wx 0xE000ED28" \
  --ex "x/8wx \$sp"
```

```text
[debug] stop_at=first-fault port=3333 pc=0x10000046 sp=0x20001FD0 state_identity=af87cada...
Fault_Handler () at firmware.c:88
pc             0x10000046          0x10000046 <Fault_Handler>
sp             0x20001fd0          0x20001fd0
lr             0xfffffff9          4294967289
xpsr           0x61000003          1627389955
#0  Fault_Handler () at firmware.c:88
#1  <signal handler called>
0xe000ed28:     0x00010000      0x40000000
0x20001fd0:     0x10000100      0x00000000      0x20000000      0x10001011
0x20001fe0:     0x00000000      0x10000101      0x10001010      0x61000000
```

`0xE000ED28` and `0xE000ED2C` are CFSR and HFSR (here `UNDEFINSTR`, escalated:
`FORCED`), and the low nine bits of `xpsr` are the exception number (3,
HardFault). GDB does not unwind past `<signal handler called>` on Renode's
Cortex-M target description, so read the stacked frame at `$sp`: `r0`-`r3`,
`r12`, `lr`, the faulting `pc` (`0x10001010`) and `xpsr`.

The transcript was captured with `tests/fixtures/debug_reset_entry` on
Renode 1.17.0. The integration test checks the same exception and registers
on Renode 1.17.1.

### Worked session

Run the MRAM recovery state-search audit and open the state for
`write[2]@0x10100110 -> write[0]@0x10100100` at the recovery reset vector.
The selector `2,0` names the two write indices. The command rebuilds the
state recorded in the report, verifies its identity and passes each `--ex`
command to GDB in order.

```sh
tardigrade audit \
  --profile examples/phase2_mram_parity/profile_deferred_state_search_16_uncorrectable.yaml \
  --output results/mram_state_search.json

tardigrade debug \
  --report results/mram_state_search.json \
  --point "2,0" \
  --stop-at recovery-reset \
  --port 0 \
  --ex "break tracking_gate" \
  --ex "continue" \
  --ex "stepi" \
  --ex "info registers pc sp lr r0 r1" \
  --ex "x/8wx 0x10100100" \
  --ex "continue"
```

#### Recorded transcript

This earlier session was recorded with the same profile and a fixed port.
The transcript appeared in revision `6d585baf`. Its original Renode
version was not recorded. Use the identity and port printed by your run.

```text
arm-none-eabi-gdb examples/phase2_mram_parity/firmware_deferred.elf -ex "target remote :3333"
[debug] stop_at=recovery-reset port=3333 pc=0x10000024 sp=0x20002000 state_identity=601330377439036885f5929df921e7c6de4d7f4a9e990de02ec0b58ccbf7d0fd
```

The earlier session stopped at `tracking_gate`, inspected registers and the
MRAM words, and then continued to the `no_boot` verdict.

```text
Reset_Handler () at firmware.c:85
Breakpoint 1, tracking_gate () at firmware.c:77
0x10000040 in Reset_Handler () at firmware.c:121
pc             0x10000040          0x10000040 <Reset_Handler+28>
sp             0x20001fe0          0x20001fe0
lr             0x10000041          268435521
r0             0x0                 0
r1             0x0                 0
0x10100100:     0x56414c31      0x54524754      0x31444c4f      0x54524754
0x10100110:     0x00000000      0x00000000      0x444f4e45      0x50524f47

Program received signal SIGINT, Interrupt.
Reset_Handler () at firmware.c:127
[debug] verdict: boot_outcome=no_boot boot_slot=None fault_class=unrecoverable
```

## Export a finding as a standalone reproducer

`tardigrade export-repro <report> <point or state id>` (or
`python3 scripts/export_repro.py` in a checkout) exports an audit finding as a
directory or archive. The exported runner uses Docker or local Renode
without an installed copy of Tardigrade. Native runs with bundled checks
also need Python 3:

```sh
tardigrade export-repro results/mram_state_search.json "2,0" --output repro-mram
cd repro-mram
./run.sh
```

The exporter accepts Renode 1.17.1 records by default and records source Renode
version metadata in the bundle. Pass `--allow-renode-version <version>` when
explicitly exporting a finding captured on another validated Renode release;
otherwise run a fresh audit before exporting a finding recorded with an earlier
release. Use `--archive` or an archive output name to export an archive.

For multi-cut points, export uses the same cut snapshots, chain semantics and
early refusals as [debug replay](#open-a-failing-point-in-gdb). When a recorded
snapshot is absent, it replays each cut to reconstruct the final boundary
before writing the bundle.

Each bundle contains:

- `platforms/*.repl` and the `peripherals/*.cs` files the platform needs: the
  files that declare a type the platform description names, and every file
  those files use a type from. See
  [Peripheral sources in a bundle](#peripheral-sources-in-a-bundle).
- `firmware/` containing the bootloader ELF and slot images when export
  policy permits redistribution. For a restricted target with a pinned
  source and build recipe, the bundle supplies `fetch_and_build.sh`.
  `run.sh` calls it if the ELF is missing. Export refuses a restricted
  target when it cannot supply a pinned build. See
  [Firmware handling](#firmware-handling).
- `state/persistent_state.bin` and `state/persistent_state.json` containing the
  reconstructed persistent memory image and any uncorrectable ECC or torn-word
  marks. For a target whose firmware may not be redistributed, the bootloader
  region and the image-holding part of every slot are filled with the erase
  value; see [Firmware handling](#firmware-handling).
- `reproduce.resc` and `reproduce_recovery.py` to load the platform, ELF, and
  reconstructed persistent state and boot the recovery in Renode.
- `hooks/`, when configured, containing the recovery setup script and
  boot-cycle hook, their local Python imports, Python named by `.resc`
  `include` or `python "import ..."` lines, and any declared
  `bundle_support_files`. The standalone run supplies the same `stimulus`,
  `boot_role`, and probe-memory helpers, and executes every judged boot cycle
  recorded by the row. `state/persistent_state.json` lists every staged path
  under `bundle_manifest.runtime_files`.
- `run.sh` and `Dockerfile` so `./run.sh` (or `./run.sh --native`) runs the
  recovery and prints `Observed outcome: <outcome>` and
  `Expected outcome: <outcome>`.
- `checks/`, when the profile has invariants, semantic assertions, a state
  probe or memory checks: the checker `run.sh` runs after the boot, the check
  modules it imports, and the profile's invariant providers and state probe.
  See [What a bundle checks](#what-a-bundle-checks).
- `README.md` with the report's failure explanation, cut chain, upstream commit,
  and exact Renode version.

### What a bundle checks

`run.sh` exits 0 only when the final judged recovery boot gives the report row's boot
outcome and the same check failures the row recorded. A row can boot
successfully and still be a finding, because an invariant, a state relation, a
semantic assertion or a memory check failed after the boot; a bundle that
compared only the boot outcome would call such a finding reproduced after the
failure had gone.

`result.json` includes `boot_cycles` with each cycle's outcome, slot, check
results, semantic state, and delivered stimulus events. Probe contexts expose
`probe_memory`, `read_range`, `raw_read_range`, `bus_read_range`,
`uncorrectable_words`, and `torn_words` (plus the `raw_` aliases), backed by
the restored persistent-memory peripheral rather than CPU reads.

For `memory.volatile_regions: auto`, the exporter first uses the exact
`resolved_volatile_regions` recorded by the audit row or runtime summary. The
standalone reset clears that list and records it in `result.json`. If an older
report has no resolved list, the bundle retains the auto flag and discovers
mapped memory at run time, excluding persistent memory, retained ranges, and
bootloader ELF load ranges. Explicit volatile-region lists are exported
unchanged.

At export, the row's recorded failures go into `state/persistent_state.json`
as `expected_failures`:

| Kind | Taken from the row's | Two failures are the same when they share |
| --- | --- | --- |
| invariant | `invariant_violations` | invariant name, finding code, and the `relation`, `group`, `field`, `path`, `slot` or `check` its details name |
| state relation | `invariant_violations` of `state_relations` | relation name |
| semantic assertion | `semantic_assertion_failures` | scope, path, expected value |
| semantic observation | `semantic_observation_failures` | scope, contract, path |
| memory check | `failed_memory_checks` | index, address, operator, expected value, mask, symbol, image |

The values a failed check read are recorded with it and compared as well: the
operands or tuple of a state relation, the actual value of a semantic
assertion, the word a memory check read. A check that fails again on other
values is listed separately and the run does not count as reproduced. What
other invariants put in their details is printed and not compared.

At run time:

1. `reproduce_recovery.py` restores the state and calls the profile's state
   probe (`collect_state`, stage `fault_snapshot`), boots the recovery,
   evaluates the success criteria and memory checks, and calls the probe again
   (stage `post_boot`). `result.json` holds both states and the failed memory
   checks. Before each call it defines the monitor variables the sweep defines
   and probes read the layout from: `slot_<name>_base` and `slot_<name>_size`
   for every slot, `sram_start`, `sram_end` and `bootloader_entry`. The probe
   context has `stage`, `boot_outcome`, `boot_slot`, `fault_injected`,
   `slot_geometry`, `cycle` 0 and, after the boot, `signals` with the
   success-check observations.
2. `checks/scripts/repro_bundle_checks.py` (Python 3; `REPRO_PYTHON` or
   `python3` on the host, the container's `python3` in Docker mode) evaluates
   the profile's invariants, semantic assertions and state-probe contract on
   that result with the functions the sweep uses (`scripts/result_checks.py`,
   `scripts/invariants.py` and the profile's `invariant_providers`), and
   compares the failures with `expected_failures`.

It prints

```text
Observed outcome: success
Expected outcome: success
Report outcome: success
Recorded failures observed again (1):
  - state relation revert_state_cleared: State relation 'revert_state_cleared' rejected resolved operands.
Recorded failures observed on other values (0):
Recorded failures not observed (0):
Observed failures not in the report row (0):
Reproduced: the report outcome and 1 recorded failure(s) recurred.
```

and exits 1 with `ERROR: not reproduced: ...` when the outcome differs, a
recorded failure was not observed or recurred on other values, a failure was
observed that the row does not record, or the state probe raised.
`result.json` then has `matches_report: false` and the four lists as
`recurred_failures`, `changed_failures`, `missing_failures` and
`unrecorded_failures`.

A bundle boots the recovery once from the state the fault left. It does not
run the interrupted update, so it has no write log, no multi-boot analysis and
no sweep signals other than the success-check observations. The exporter
therefore runs the bundled checker on the row's own recorded observation,
reduced to what a bundle observes, before it writes the bundle:

- A check that gives the row's recorded result from that data is evaluated by
  the bundle (`result_checks.invariants`, `check_semantic_assertions`,
  `check_semantic_observations` in `persistent_state.json`).
- A check that gives a different result, and for which the row records no
  failure, is left out and listed with the reason under
  `result_checks.skipped_checks`, in the README and in the `run.sh` output.
- If the row records a failure that this evaluation does not give, the export
  is refused with `cannot export point ...: a bundle cannot observe N recorded
  failure(s) again`, naming each failure. Nothing is written.

A row with more than one boot cycle had its checks evaluated on the last
cycle's state. The bundle evaluates them when every cycle left that same state;
otherwise the state-dependent checks fall under the two rules above.

`metadata_delta_violations` compare a field before and after the interrupted
update. A bundle does not check them; it lists them as recorded failures it
does not check.

A bundle for a profile with none of these checks has no `checks/` directory
and `run.sh` compares the boot outcome only, with no Python needed.

The bundle carries exact and glob symbol lookups in
`state/persistent_state.json`: `recovery_config.symbol_addresses` contains
the symbols ELF table and `recovery_config.bootloader_symbol_addresses`
contains the bootloader table. `recovery_config.symbol_source_errors`
records unreadable ELF inputs and inputs without a symbol table by role
(`symbols`, `bootloader`, `firmware`). A lookup that needs such an input
refuses with the original file path and requested name. The destination
machine needs neither `nm` nor an Arm toolchain to use these tables.

### Peripheral sources in a bundle

Renode compiles each `include`d `.cs` file on its own, so a file can use a type
from another file only if that file was included first. No list of these
relations is kept by hand. `scripts/peripheral_sources.py` reads every
`peripherals/*.cs` file, takes the types it declares directly in a namespace
and the identifiers it uses (comments and string literals left out), and
derives:

- the file that declares a type a platform description names,
- the files a file needs, transitively,
- an include order in which every file follows the files it needs.

`export-repro` bundles that set and writes `reproduce.resc` in that order. A
profile's `extra_peripherals` come after it; one that is a tracked source, or
an outside source that uses a tracked type, adds the tracked files it needs. A
`.cs` file the platform description includes itself (such as the STM32H7
constructors) is bundled and
left out of `reproduce.resc`.

The exporter refuses to write a bundle, with the reason, when

- the sources need each other in a cycle,
- a file uses a type that two files declare,
- the platform description names a type that two files declare and includes
  neither file itself,
- the platform description includes a `.cs` file that is not in `peripherals/`.

A new shared helper needs no registration: once a peripheral mentions one of
its types, every bundle, and every check below, picks it up.

`tests/test_peripheral_sources.py` holds the other places that list peripheral
sources to the same graph: every `include` list in `tests/*.robot`,
`scripts/*.resc` and the `scripts/boot_*.py` launchers, `extra_peripherals` in
tracked profiles, and the installed package's runtime data.

`scripts/check_repro_bundle.py` checks bundles in Renode itself:

```sh
# Each tracked platform's bundled files load in a Renode process that has
# compiled nothing else.
python3 scripts/check_repro_bundle.py compile --renode /path/to/renode

# Audit a profile, export its first failing point, run the bundle's run.sh and
# compare the outcome and the check failures with the ones the audit recorded.
# A point that boots and fails a check counts as failing.
python3 scripts/check_repro_bundle.py reproduce \
  --profile profiles/mcuboot_pr3011_move_broken.yaml \
  --renode /path/to/renode --renode-test /path/to/renode-test
```

`tests/export_repro_bundle.robot` runs both under `renode-test`.

### Firmware handling

The exporter evaluates declared license metadata (`license` or `license_spdx`
at the profile root, under `target_source`, or under `bootloader`), recognized
target provenance, and markers in the input files and nearby license files
against its bundled redistribution policy. In the absence of a restriction it
bundles the firmware by default.

When the target's license forbids redistributing its binaries, the bundle
carries no firmware files and `persistent_state.bin` carries no firmware
bytes. The exporter fills with the erase value:

- the bootloader region (or, when the profile declares none, the first
  `0x4000` bytes of the device, fewer when the lowest slot starts before
  that), and
- each slot from its base to the end of the longest image any slot can hold.

An update moves images between slots, so the longest configured image sets the
extent for every slot. An image's length is the extent its MCUboot header
describes, otherwise the length of its file; an MCUboot image the exported
state holds in a slot counts as well. When a configured image file cannot be
read, or the profile configures none, the whole slot is filled. An image that
fills its slot therefore leaves no byte of the slot in the bundle.

Bytes of a slot beyond that extent, such as an MCUboot trailer, stay.
`persistent_state.json` lists each filled range under
`persistent_state.scrubbed_code_regions` with `extent_source`: `slot` (the
whole slot), `image_extent`, `bootloader_region` or `first_sector`. At run time
the reproducer loads the locally built firmware and takes the filled ranges
from it.
