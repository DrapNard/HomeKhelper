# Security implementation status

The current backends are pre-alpha foundations.

- SQLite remains the core state database because its SQL/index/transaction capabilities outweigh the small memory savings of replacing it with a KV store.
- Linux secrets use `systemd-creds`: TPM2 when detected, otherwise host-encrypted credentials. Recovery/export policy still needs its dedicated RFC.
- macOS secrets currently use the system `security` command as a bootstrap Keychain backend. A direct Security.framework implementation should replace this before a stable release so secrets never need to appear in process arguments.
- Btrfs snapshots are real read-only subvolume snapshots under a managed snapshot directory.
- APFS currently supports safe local snapshot creation only. Delete/rollback are intentionally not claimed yet.
- `corec` generations now support install, activate, list, and rollback through atomic pointer files. Health-gated activation and SnapshotFS integration are still required before production use.

These implementations must not be described as production hardened until integration tests run on real Linux/Btrfs/TPM2 and macOS/APFS/Keychain hosts.
