# Detect an interrupted NVS configuration update

Run from the repository root with `renode-test` on `PATH`.

```sh
python3 scripts/audit_bootloader.py --profile examples/nvs_config_migration/profile.yaml --quick --workers 2
```

The profile seeds three configuration fields in an MRAM region outside the
firmware slots. The two truncation points model an update interrupted after
the first or second field. Each leaves the unwritten fields at the platform's
erased value of zero.

The checked-in phase-two MRAM fixture marks its boot and leaves the configuration
region untouched. After boot, Tardigrade checks the record. The clean control
must pass all three checks. The faulted runs should report `config_check`
findings for the missing fields, which is the expected result for this audit.
