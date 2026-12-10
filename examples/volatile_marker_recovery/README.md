# Volatile marker at the recovery boundary

The fixture sets a success marker in SRAM before programming its clean reset
vector. Both profiles cut that program at `w[0]`. The interrupted write leaves
a vector pointing at `Brick_Handler`. The audit clears the declared SRAM
before booting that vector. The recovery boot cannot recreate the marker, and
the profiles require a `content_criteria` finding.

`profile.yaml` enables progress-stall detection. `profile_marker_only.yaml`
disables that detection and uses the terminal handler as an explicit stop
for reading the marker.

Run from the repository root with `RENODE_TEST` set to your `renode-test`
executable. Both profiles use the checked-in ELF and staging binary.

```sh
for profile in profile profile_marker_only; do
  python3 scripts/audit_bootloader.py \
    --profile "examples/volatile_marker_recovery/$profile.yaml" \
    --quick --workers 2 --renode-test "$RENODE_TEST" \
    --output "/tmp/volatile-marker-$profile.json" || break
done
```
