# MRAM trace planning

The checked-in firmware copies staging into MRAM, writes a completion marker,
and sets VTOR to the copied vector table. The reset vector in that table
points back to the fixture bootloader outside both image slots. Both profiles
expect the `hard_fault` classification for this synthetic handoff and use it
as the baseline for their faulted boots.

`profile.yaml` uses the direct MRAM trace to select a bounded set of heuristic
points, including with `--quick`. `profile_traceless.yaml` uses the controller
backend and selects write indices by count. It tests all calibrated indices
within the profile cap in a full run, and the first, middle, and last indices
with `--quick`.

Run from the repository root with `RENODE_TEST` set to your `renode-test`
executable. Both profiles use the checked-in ELF and staging binary.

```sh
for profile in profile profile_traceless; do
  python3 scripts/audit_bootloader.py \
    --profile "examples/heuristic_mram_trace/$profile.yaml" \
    --quick --workers 2 --renode-test "$RENODE_TEST" \
    --output "/tmp/heuristic-mram-$profile.json" || break
done
```

The direct run reports heuristic tiers. Both runs expect the faulted boots
to reproduce the baseline. To exercise the planner refusal, set
`sweep_strategy: heuristic` in a copy of the controller profile and run
without `--quick` or another point bound.
