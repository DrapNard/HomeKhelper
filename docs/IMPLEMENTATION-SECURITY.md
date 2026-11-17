# Security implementation status

The current backends are pre-alpha foundations.

- SQLite remains the core state database because its SQL/index/transaction capabilities outweigh the small memory savings of replacing it with a KV store.
- Linux secrets use `systemd-creds`: TPM2 when detected, otherwise host-encrypted credentials. When that backend is unavailable or cannot operate as the daemon account, HomeKhelper uses a local XChaCha20-Poly1305 encrypted vault with private file permissions; failure to initialize any backend fails closed. The legacy `homectl secret recovery-export`, `recovery-verify`, `recovery-import`, and `recovery-rotate` flow creates authenticated encrypted snapshots of every decryptable TPM/host credential and encrypted-vault fallback record without plaintext package files or raw TPM material. A separately selected v1 dual-wrapper vault can be created by importing a verified package with `--tpm-wrapped`: secret records use an XChaCha20-Poly1305 DEK wrapped by the local TPM and an independently held recovery key. Live recovery-key rotation authenticates the current recovery wrapper and replacement before atomic replacement, then syncs the parent directory before reporting success; because rotation remains available after source-TPM loss, it deliberately does not require the TPM wrapper to be readable. If the directory sync fails after rename, treat the result as ambiguous and verify with the new key before retiring the prior recovery material. Focused temporary-directory regression tests pass for simulated TPM loss, package restore with a replacement host wrapper, wrapper rotation, wrong recovery material, and no-overwrite behavior (35/35 `homekhelper-secrets` tests). The `homectl` test suite also passes (14/14), including format selection and recovery-key input checks. The production Linux LUKS boot-unlock lifecycle (TPM credential provision, reboot unlock, key rotation, reboot unlock, revocation and refusal after revocation) passed on a disposable Debian 13 guest on 2026-11-17; the guest used a fresh swtpm and guest-only loop device with no external networking. See [SecretStore recovery](security/secrets.md#recovery) for migration, restore, rotation and limitations.
- macOS secrets use Security.framework directly. Secret values are not passed through a command-line process argument.
- Optional OIDC uses discovery, Authorization Code with PKCE S256, a single-use browser-bound
  transaction state, nonce-bound signed ID-token validation against the provider JWKS, and
  non-administrative external identity provisioning. A disposable Debian VM now exercises the
  complete browser flow against real TLS-protected Keycloak and Kanidm providers with private
  CAs. Authentik interoperability still needs equivalent integration coverage before a broad
  provider support claim.
- Optional WebAuthn passkeys require an exact HTTPS relying-party origin. Registration is bound
  to the authenticated browser CSRF token; registration and login state are persisted server-side,
  expire, are single-use, and are bounded. A disposable Debian VM exercises a real HTTPS proxy,
  Chromium's virtual authenticator, registration, logout, and a subsequent passkey login.
- A TLS-terminating proxy does not automatically become an identity authority. Forwarded client
  addresses are ignored unless the direct TCP peer is listed exactly in
  `HOMEKHELPER_TRUSTED_PROXY_IPS`; even then HomeKhelper accepts only one valid
  `X-Forwarded-For` address. Caller-supplied policy context is discarded, including by the
  policy diagnostic endpoint.
- Btrfs snapshots are real read-only subvolume snapshots under a managed snapshot directory.
  A restore creates a writable clone beside the managed state, atomically swaps it into place,
  and removes the old subvolume only after the swap succeeds. An opt-in integration test
  exercises creation, immutable content, restore, and deletion against a disposable real Btrfs
  filesystem; it cannot run against an arbitrary host path.
- APFS path verification is implemented. `tmutil localsnapshot` is deliberately not exposed:
  it snapshots an unscoped system volume, not a managed workload. APFS creation, delete, and
  rollback are intentionally not claimed yet.
- Linux share application has a separate root helper with a bounded typed Unix-socket protocol,
  managed-root confinement, provider configuration validation, and rollback. The Debian 13
  installer validates systemd units and keeps the WebDAV sidecar disabled until a share needs it.
  The installed daemon, helper, and WebDAV sidecar additionally clear IPC on exit, hide unrelated
  processes, and block unused syscall classes; the privileged helper remains root only because
  Samba/NFS application requires it.
  Its authenticated, CSRF-protected WebDAV path and basic Samba/NFS provider flows are covered
  in an isolated Debian VM. Broader protocol, identity-provider, and failure-mode coverage is
  still required before a production support claim.
- `corec` generations verify a trusted Ed25519 signer, every payload hash, and the target OS/architecture before staged installation. Linux `activate-systemd` stops the service for a consistent Btrfs state snapshot, applies only bounded signed KV migrations (never arbitrary SQL or commands), atomically switches the root-owned pointer, restarts the service, checks its loopback health API, and restores both state and pointers on failure. Candidate and recovery probes are independently configured but both are constrained to a plain loopback health endpoint, so a deliberately failed candidate probe cannot falsely fail a restored daemon. systemd resolves the selected immutable daemon before dropping to the service account.

These implementations must not be described as production hardened until integration tests run on real Linux/Btrfs/TPM2 and macOS/APFS/Keychain hosts.
