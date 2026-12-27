# GitHub Action

Run a profile in CI with the reusable Action.

<!-- docs-test: skip=true reason="GitHub Actions workflow step snippet, not a profile" -->
```yaml
- id: tardigrade
  uses: neilberkman/tardigrade@<reviewed-commit-sha>
  with:
    profile: path/to/your/profile.yaml
    workers: 2
```

By default, `quick` is `false`, so the Action runs the full configured sweep
(pass `quick: true` for a three-point smoke test per enabled fault family).

Outputs include `verdict` (PASS/FAIL), `security-status` (CLEAN/FINDINGS/
INCONCLUSIVE), `assertion-status`, `issue-points`, `security-bypass-points`,
`point-counts-json`, `report-path`, and `brick-rate`. By default, `verdict` is a fail-safe security
gate: it is PASS only when the profile expects no issues, no issues were found,
the evidence is complete, and the CLI assertion passed.

Known-vulnerable profiles used as regression tests must opt in explicitly with
`regression-mode: true`. In that mode, `verdict` is PASS only when the
regression assertion passes, `security-status` is `FINDINGS`, and the evidence
has no inconclusive reasons. Do not use regression mode as a release security
gate.

Both gates check [campaign integrity](report-formats.md#campaign-integrity)
from the saved evidence. A nonzero or invalid failure count blocks both
gates even if the audit assertion passed.

Relative ELF, image, platform, setup, and hook paths are resolved from the
caller's workspace. Set `asset-root` to a workspace subdirectory when those
assets do not live at the repository root. A custom `renode-url` must be paired
with its exact `renode-sha256`; downloads are rejected before extraction when
the digest does not match. The default pins the official Renode 1.17.1 Linux
portable archive. The Action also enables strict profile validation,
so unknown keys and profiles without observable success criteria are rejected.
The bundled runtime supports Linux x86-64 runners. It uses Renode's verified
portable .NET archive and installs Python packages in a temporary virtual
environment, leaving the caller's Python environment intact.

Profiles are trusted executable input, not a sandbox. Platform definitions,
setup scripts, boot hooks, and invariant providers can execute Renode commands
or host Python. Run only profiles and referenced assets from reviewed,
open-source revisions; do not accept them directly from an untrusted pull
request or artifact.

<!-- docs-test: skip=true reason="GitHub Actions upload-artifact workflow step, not a profile" -->
```yaml
- name: Upload tardigrade report
  if: always()
  uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
  with:
    name: tardigrade-report
    path: ${{ steps.tardigrade.outputs.report-path }}
```

## Inputs and outputs

<!-- BEGIN GENERATED ACTION REFERENCE -->
### Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `profile` | yes | — | Path to profile YAML (relative to caller's workspace) |
| `quick` | no | `false` | Run a quick smoke test instead of the full configured sweep (default: false). When true, selects first/middle/last per enabled fault family unless the profile sets quick_use_heuristic, which uses its configured heuristic set and skips ordinary three-point reductions on other enabled families. |
| `renode-url` | no | `https://github.com/renode/renode/releases/download/v1.17.1/renode-1.17.1.linux-portable.tar.gz` | Renode portable tarball URL |
| `renode-sha256` | no | `ac94177678f0ad8f76f0a95bb1b8ad666b448d9a71545b1a06c80b3a847f8d9c` | SHA-256 of the Renode portable tarball |
| `asset-root` | no | `.` | Directory, relative to the caller workspace, used to resolve profile assets |
| `workers` | no | `""` (use profile) | Parallel Renode worker count: positive integer 1-64 (including 1 to force serial execution), 'auto', 'profile', or empty to defer to the profile setting (default: empty). |
| `junit` | no | `false` | Write a JUnit XML report |
| `sarif` | no | `false` | Write a SARIF 2.1.0 report |
| `html` | no | `false` | Write a HTML report |
| `regression-mode` | no | `false` | Allow expected-finding profiles to pass their regression assertion |

### Outputs

| Output | Description | When no report is written |
| --- | --- | --- |
| `verdict` | PASS only when the default security gate, or explicit regression gate, passes | `FAIL` |
| `assertion-status` | PASS when observed results match the profile expect block | `FAIL` |
| `security-status` | CLEAN, FINDINGS, or INCONCLUSIVE independent of regression expectations | `INCONCLUSIVE` |
| `issue-points` | Security issue points across reliable evaluated report components; per-kind denominators are in point-counts-json | `0` |
| `security-bypass-points` | Instruction-skip points classified as security bypasses | `0` |
| `brick-rate` | Fraction of reliable evaluated injected points that bricked the device across the security aggregate (-1 when no report was written) | `-1` |
| `point-counts-json` | JSON point accounting by kind, including requested, run, evaluated, skipped, infrastructure-error, timeout, reused, missing, and issue counts plus calibration coverage | `{}` |
| `junit-path` | Path to the optional JUnit XML report | unset (empty) |
| `sarif-path` | Path to the optional SARIF 2.1.0 report | unset (empty) |
| `html-path` | Path to the optional HTML report | unset (empty) |
| `report-path` | Path to JSON report for artifact upload | empty string (`""`) |
<!-- END GENERATED ACTION REFERENCE -->

See [`action.yml`](../action.yml) for all inputs and outputs.
