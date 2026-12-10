# Interrupted reset-vector program

The fixture writes a reset vector that points to a terminal loop, then
restores the clean vector in a single NVMC write-enable window. The profile
cuts that program at `w[0]` and keeps the pre-program word with
`torn_word: untouched`. Recovery starts from the persisted reset vector,
so the interrupted boot should produce the expected finding.

Run from the repository root with `RENODE_TEST` set to your `renode-test`
executable. The ELF and staging binary are checked in.

```sh
python3 scripts/audit_bootloader.py \
  --profile examples/recovery_vector_fault/profile.yaml \
  --quick --workers 2 --renode-test "$RENODE_TEST" \
  --output /tmp/recovery-vector-fault.json
```

`profile_erased_vector.yaml` is a separate example that erases the vector
page and then programs the individual vector entries.
