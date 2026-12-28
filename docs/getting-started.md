# Getting Started

Get a first power-loss result from a fresh clone with one command. The demo
cuts a deliberately broken direct-copy update and a recovering update at a
small quick selection of operations. It succeeds only when the broken flow has
a finding and the recovering flow has none.

For pip installation, environment checks and generation of a starter profile from
firmware build artifacts, see [Install and check Tardigrade](installed-command.md).
The [documentation index](index.md) links to the complete reference and results.

## Run the demo

Clone the repository, enter it, and choose either Docker or a local Renode.

### Docker only

On Linux x86-64 or macOS arm64 with Docker Desktop:

```bash
./demo --docker
```

The command builds a checksum-pinned Linux x86-64 runner image
(`tardigrade-runner:1.17.1` from `docker/runner.Dockerfile`, compatible with both
BuildKit and Docker's legacy builder). Docker Desktop runs that image under
emulation on Apple silicon. The image contains Renode 1.17.1 and hash-locked
Python packages only (no C compiler toolchain), and can be reused directly for
`--renode-test docker://tardigrade-runner:1.17.1` audits and exported reproducer
bundles.

### Local Renode

Install Renode 1.17.1 and put its `renode-test` on `PATH`:

```bash
./demo --local
```

Or give its location explicitly:

```bash
./demo --renode-test /path/to/renode-test
```

When the required Python packages are not already available, the command
installs their checksum-locked versions in `results/demo/.venv`. With no mode
flag, `./demo` prefers local Renode and falls back to Docker.

### Read the result

The final output is a short text summary. For each profile it reports the
number of points run and findings; for the first finding it also reports the
cut operation, address, and next-boot behavior. Detailed JSON reports, rendered
HTML reports, and run logs are written under `results/demo/`.

The demo uses these tracked inputs:

- `profiles/naive_bare_copy.yaml`: a deliberately broken direct-copy update.
- `profiles/demo_mcuboot_offset_upgrade.yaml`: a power-loss-only demo of an
  MCUboot offset-swap update that recovers.

The same command runs as an independent Linux CI job, so the demo is also a
smoke test.

## Run a profile directly

The rest of this guide walks you through invoking the underlying audit command.
By the end, you will have injected power-loss faults into a reference
bootloader and inspected its detailed report.

## Prerequisites

- **Python 3.10+** (with `python3-venv` installed on Debian/Ubuntu)
- **pip** (inside a virtual environment; system Python on Debian/Ubuntu enforces PEP 668 `externally-managed-environment`)
- **Renode 1.17.1** is the only supported release. See [Install Renode](#install-renode) below or [Installation and runner checks](installed-command.md) for Docker and runner options.

## Install Renode

Download and verify the pinned Renode 1.17.1 Linux x86-64 portable archive:

```bash
curl --fail --location --proto '=https' --tlsv1.2 \
  https://github.com/renode/renode/releases/download/v1.17.1/renode-1.17.1.linux-portable.tar.gz \
  -o /tmp/renode-1.17.1.tar.gz
echo "ac94177678f0ad8f76f0a95bb1b8ad666b448d9a71545b1a06c80b3a847f8d9c  /tmp/renode-1.17.1.tar.gz" | sha256sum -c -
mkdir -p "$HOME/renode-1.17.1"
tar -xzf /tmp/renode-1.17.1.tar.gz -C "$HOME/renode-1.17.1" --strip-components=1
export RENODE_TEST="$HOME/renode-1.17.1/renode-test"
```

Put `$HOME/renode-1.17.1` on `PATH` or pass `--renode-test "$RENODE_TEST"`.

`renode-test` runs Robot Framework using the `python3` on `PATH` and requires
`robotframework==6.1` and `psutil`. Installing Tardigrade with `pip install .`
in a virtual environment installs both automatically. If you install only
`requirements.txt` instead of the package, also install Renode's Python
requirements first and then restore Tardigrade's `pyelftools` pin:

```bash
pip install -c requirements-renode-constraints.txt -r "$HOME/renode-1.17.1/tests/requirements.txt"
pip install -r requirements.txt
```

## Installation

Clone the repository, create a virtual environment, install Tardigrade (which
also installs `robotframework==6.1`, `psutil`, and the rest of Tardigrade's
Python dependencies), and verify the environment:

```bash
git clone https://github.com/neilberkman/tardigrade.git
cd tardigrade
python3 -m venv .venv
. .venv/bin/activate
pip install .
tardigrade doctor
```

`tardigrade doctor` checks Python, Renode 1.17.1, `psutil` and
`robotframework==6.1` import compatibility, and Docker. See
[Installation and runner checks](installed-command.md) for installing outside a
checkout or running via Docker.

## Your first sweep

Tardigrade ships with a deliberately vulnerable bootloader profile, `profiles/naive_bare_copy.yaml`, which runs in `state` mode (`fault_sweep.evaluation_mode: state`) to model a worst-case direct staging-to-exec copy with no validation or recovery. Power loss during the copy bricks the device.

Run it with `--quick` for a 3-point smoke test:

```bash
python3 scripts/audit_bootloader.py \
  --profile profiles/naive_bare_copy.yaml \
  --renode-test /path/to/renode-test \
  --output /tmp/my_first_sweep.json \
  --quick
```

Replace `/path/to/renode-test` with the actual path to your Renode test runner.

### What happens

Every audit prints its active evaluation mode in the run banner:

- **`state` mode** (`profiles/naive_bare_copy.yaml`): models a direct staging-to-exec copy cut after `N` writes without running the bootloader CPU after the cut, and judges the `exec` slot vector table directly. With `--quick`, Tardigrade tests three points (first, middle, last) and classifies corrupted vector tables as bricks.
- **`execute` mode** (the default on executable platforms, e.g. `profiles/demo_mcuboot_offset_upgrade.yaml`):
  1. **Calibration** -- Tardigrade loads the bootloader ELF and firmware images into emulated NVM, runs the bootloader once without faults, and records every NVM write to establish the write trace.
  2. **Fault injection** -- for each fault point, Tardigrade replays the trace up to that cut, injects the fault, resets the device, and executes the bootloader again from the faulted NVM state.
  3. **Verdict** -- Tardigrade checks the configured `success_criteria` (vector table, PC, image hash, markers, invariants) after recovery boot.

Because `naive_bare_copy` has `expect.should_find_issues: true`, tardigrade expects to find bricks. A PASS verdict here means "yes, we found the issues we expected."

### Full sweep

`profiles/naive_bare_copy.yaml` runs in `state` mode, which has no write trace to classify with the heuristic (dropping `--quick` without bounds would test all 28,672 writes). To sweep a bounded range of writes in about 15 s across two workers:

```bash
python3 scripts/audit_bootloader.py \
  --profile profiles/naive_bare_copy.yaml \
  --renode-test /path/to/renode-test \
  --fault-start 1 \
  --fault-end 20 \
  --workers 2 \
  --output /tmp/bounded_sweep.json
```

This tests 19 power-loss points (`fault_at` 1 through 19, since `--fault-end` is exclusive) plus the clean control (about 15 s on 2 workers). Execute-mode profiles that record a write trace (such as `profiles/demo_mcuboot_offset_upgrade.yaml`) apply the heuristic sweep automatically when you drop `--quick`. Add `--workers N` to parallelize across N Renode instances.

## Understanding results

The output JSON report contains a top-level verdict and detailed per-fault-point results.

### Verdict

Start with `summary.runtime_sweep.point_counts`. Its `kinds` entries separate
single-cut programs and erases, state-search cuts, explicit and grid two-cut
points, deeper cuts, multi-fault and cascading runs, instruction skips, read
faults, controls, and other configured mechanisms. Every entry reports
`requested`, `run`, `evaluated`, `skipped`, `infrastructure_error`, `timeout`,
`reused`, `missing`, and `issues`, with `skip_reasons` beside the skipped
count. `point_counts.calibration` says how many calibrated writes and erases
were cut directly, represented by heuristic or quick selection without a cut,
outside the planned range, or neither cut nor represented.
`point_counts.trace_replay_cross_checks` reports sampled replay checks as
`run`, `passed`, and `failed` separately from fault-point totals. A failed
check leaves its point in the matching kind's `run` count and records it as an
`infrastructure_error`, not an evaluated point or product issue.

These older fields remain for consumers of pre-existing reports. They cover
only the main runtime sweep and deliberately exclude its control, the
multi-fault follow-on, and the terminal-error instruction-skip campaign:

| Field                | Compatibility meaning                                                |
| -------------------- | -------------------------------------------------------------------- |
| `total_fault_points` | Main-runtime records where a fault reported that it fired             |
| `bricks`             | Main-runtime injected points with unrecoverable boot outcomes         |
| `issue_points`       | Main-runtime injected points with reportable non-success observations |
| `brick_rate`         | `bricks / total_fault_points` for the main runtime sweep               |

The CLI's top-level `verdict` uses ` — ` between prefix and reason and begins
with `PASS`, `FAIL`, `INCONCLUSIVE`, or `ERROR`. CI must treat only `PASS` as
passing. The verdict evaluates the profile's declared expectation:

- **PASS + `should_find_issues: false`**: The bootloader survived all faults. No bricks, no wrong-image boots, no invariant violations.
- **PASS + `should_find_issues: true`**: Issues were found, as expected for known-vulnerable code (or `allow_control_only_issues: true` matched the expected control outcome).
- **PASS + `expect.mode: exploratory`**: The complete hunt passed even with zero findings; use the default `regression` mode when findings are required.
- **FAIL**: Unexpected result — issues found when none expected, no issues found when expected, policy gate failure, or incomplete single-profile runtime evidence (`summary.verdict_status` is `"error"` when infrastructure errors occurred and `"fail"` otherwise).
- **INCONCLUSIVE**: Auxiliary, merged-shard, or preflight evidence was unavailable or incomplete (for example `INCONCLUSIVE — state search stopped on <limit>` from `tardigrade merge-state-search`).
- **ERROR**: Clean control failed before fault dispatch, the runner failed before the first record, or a report file could not be read (`summary.verdict_status: "error"`).

#### Verdict suffixes and warnings

Tardigrade may append qualifications or warnings to a verdict so important scope limits are never hidden behind a bare `PASS`:

- **`— whole-device layout not assessed`**: Appended to every `PASS` verdict unless the profile sets `ownership_manifest_complete: true` (at the top level of the profile YAML). By default, a minimal profile declares only the bootloader slots it tests, not every durable-memory partition on the chip; setting `ownership_manifest_complete: true` asserts that the profile's `memory.slots`, `metadata_fault_regions`, `memory.persistent_ranges`, and `bootloader_region` form a complete, non-overlapping map of the device's durable memory so Tardigrade can assess whole-device write boundaries and drop this suffix (see [Writing Profiles — Security-state erase domains](writing-profiles.md#security-state-erase-domains)).
- **`— previous_image:` / `(the previous image booted intact)`**: Notes that a faulted point or clean control booted the prior firmware image intact (a rollback rather than the staged image); see [Boot outcomes](writing-profiles.md#boot-outcomes).
- **`(stopped_reason=<reason>; raise <option>)` / `(stopped_reason=<reason>)`**: Explains why a recovery-state search stopped before exhausting the frontier and names the profile key that raises the budget limit when applicable.
- **`(<boot_outcome>: <signal list>)`**: Appended to `FAIL — control checks failed` to name the failing control boot outcome and signal details (for example `(hard_fault: ...)`).
- **`(complete state-search policy: ...)`**: Appended when `--require-complete-state-search` refuses an incomplete or unverified state search.
- **`(chain corpus: ...)`**: Appended to merged state-search verdicts when a chain-corpus summary or policy note applies.
- **`(WARNING: ... points timed out ...)` / `(WARNING: ... points exceeded point budget ...)`**: Flags points that hit `fault_sweep.run_duration` or `--point-budget-s`.
- **`(WARNING: dropped unsupported fault type(s): ...)`**: Names any configured `fault_types` whose required peripheral is absent from the platform `.repl` when other fault types still ran.

The [GitHub Action](github-action.md) applies its own verdict gate and
reports security status separately.

### Per-fault-point detail

The `runtime_sweep_results` array contains individual observations. A record
includes the point's selector and may carry a stable `point_id`. Use
`fault_type` with `fault_at` to interpret the index, which can refer to
an erase or another operation as well as a write. Repeated search paths
that reach the same persistent state can share a single boot result.

See [Boot outcomes](writing-profiles.md#boot-outcomes) and
[Failure explanations](failure-explanations.md) for how to interpret the
observations and investigate a finding.

For a visual report, render the JSON as HTML:

```bash
python3 scripts/render_results_html.py \
  --input /tmp/my_first_sweep.json \
  --output /tmp/report.html
```

For JUnit XML, SARIF, and GitHub Actions upload examples, see [Audit reports for CI](report-formats.md).

## Testing your own bootloader

To test your own bootloader, you need to write a YAML profile that describes your memory layout, slot addresses, firmware images, and success criteria. See [**Writing Profiles**](writing-profiles.md) for the complete guide.

The minimal profile structure:

```yaml
schema_version: 1
name: my_bootloader
description: "Power-loss resilience during firmware upgrade"

platform: platforms/cortex_m4_flash_fast.repl
flash_backend: faultFlash

bootloader:
  elf: path/to/bootloader.elf
  entry: 0x00000000

memory:
  sram: { start: 0x20000000, end: 0x20040000 }
  write_granularity: 4
  slots:
    exec: { base: 0x0000C000, size: 0x76000 }
    staging: { base: 0x00082000, size: 0x76000 }

images:
  exec: path/to/current_firmware.bin
  staging: path/to/new_firmware.bin

success_criteria:
  vtor_in_slot: exec

fault_sweep:
  mode: runtime
  evaluation_mode: execute
  max_writes: auto

expect:
  should_find_issues: false
```

### Choosing a platform

Common platform `.repl` files (see [Writing Profiles](writing-profiles.md#choosing-a-platform) for the full matrix with backend details and write granularity):

| Platform file                         | Execute mode    | `flash_backend` | NVM type              | Use for                         |
| ------------------------------------- | --------------- | --------------- | --------------------- | ------------------------------- |
| `platforms/cortex_m4_flash_fast.repl` | Yes             | `faultFlash`    | NOR flash (NVMC)      | nRF52, generic Cortex-M4 flash  |
| `platforms/stm32f4.repl`              | Yes             | `faultFlash`    | STM32F4 NOR flash     | STM32F4xx parts                 |
| `platforms/stm32h743_tardigrade.repl` | Yes             | `faultFlash`    | STM32H7 dual-bank     | STM32H7xx parts                 |
| `platforms/cortex_m0_mram_tracked.repl` | Yes           | `mramTracker`   | Tracked MRAM          | Direct-write Cortex-M0+ MRAM    |
| `platforms/cortex_m0_copy_tracked.repl` | Yes           | `mramTracker`   | Tracked MRAM          | CRC copy-bootloader fixtures    |
| `platforms/cortex_m0_nvm.repl`        | No (state only) | `nvm_ctrl`      | Generic NVMemory      | State-mode direct-copy modeling |

See [Writing Profiles -- Choosing a platform](writing-profiles.md#choosing-a-platform) for the full table.

### What you need from your bootloader

- **An ELF binary** of the bootloader (with symbols if possible -- enables hash bypass optimization).
- **Raw firmware binaries** for each slot (current and update images).
- **Slot addresses and sizes** from your linker script or partition table.
- **Entry point address** (usually the base of the boot partition or 0x0).

## GitHub Action

See [GitHub Action](github-action.md) for workflow configuration, asset
resolution, and verdicts.

## Common issues

**"renode-test not found" or "not found in PATH"**

Ensure `--renode-test` points to the actual `renode-test` binary, not the `renode` binary. If using a portable download, it is inside the extracted directory. If Renode is installed system-wide, it may be at `/usr/bin/renode-test` or similar.

**"Calibration did not complete cleanly"**

The bootloader did not complete its update within the emulation time budget (or instruction limit). Check that your `fault_sweep.run_duration` is long enough for the bootloader to finish copying firmware. Increase it in the profile YAML (value is in seconds, as a string: `run_duration: "1.0"`), or raise `fault_sweep.max_step_limit` if the message reports an `instruction_limit` stop.

**"WARNING: Calibration found 0 NVM operations"**

The bootloader ran but did not write to the tracked flash backend. This usually means one of:

- `flash_backend` in the profile does not match the sysbus peripheral your bootloader actually writes to.
- The bootloader's entry point (`bootloader.entry`) is wrong and it never reached the update code path.
- No update was triggered (the staging image is missing or at the wrong address, or `update_trigger` / `pre_boot_state` did not mark an update pending).

Double-check your `flash_backend`, `bootloader.entry`, and `memory.slots` addresses against your linker script.

**"Clean control failed"**

The unfaulted (no-fault) run did not boot successfully. This means the bootloader cannot complete a normal update even without faults. Fix your profile configuration (images, addresses, entry point) before running a fault sweep.
