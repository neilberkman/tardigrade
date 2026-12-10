# Seeded initial-state matrix

[`seeded_initial_states.yaml`](../seeded_initial_states.yaml) runs the same
three interrupted-copy points for five metadata layouts. The checked-in
copy-in-place fixture boots after an uninterrupted copy in every layout,
including when both metadata replicas are erased. The seeds demonstrate
matrix expansion and are available for a target that implements replica
selection.

Run from the repository root with `RENODE_TEST` set to your `renode-test`
executable.

```sh
python3 scripts/audit_bootloader.py \
  --profile examples/seeded_initial_states.yaml \
  --quick --workers 2 --renode-test "$RENODE_TEST" \
  --output /tmp/seeded-initial-states.json
```

Each state should report the expected interrupted-copy findings. The matrix
passes when all five child runs pass. Inspect `initial_state_results` for
the child verdicts. Use `--initial-state both_invalid` to run only the
erased-metadata case.
