# Secret Storage

Secrets must never intentionally be persisted in plaintext configuration
or the main SQLite state database.

## SecretStore abstraction

``` text
SecretStore
├── macOS
│   └── Keychain
│
└── Linux
    ├── TPM2-backed protection
    └── encrypted vault fallback
```

The API should provide operations such as:

``` text
put(namespace, key, secret)
get(namespace, key)
delete(namespace, key)
rotate(namespace, key)
```

Access is capability-controlled.

## macOS

The preferred backend uses the system Keychain through Apple's security
APIs.

Unattended macOS LaunchDaemons can explicitly select
`HOMEKHELPER_SECRET_BACKEND=encrypted-vault` when their service account has no
unlocked Keychain session. Set the same value for `homectl secret put` executed
as that service account. Keychain remains the default; a Keychain failure never
automatically switches storage. Unknown backend values fail closed.

This mode uses the existing XChaCha20-Poly1305 vault, a randomly generated
0600 master-key file and 0700 directories owned by the service account. It
protects stored secret payloads, but an attacker who obtains both the vault
and its local master key can decrypt it. Use FileVault and independently kept
vault recovery material; this mode does not claim Secure Enclave protection.
Existing Keychain entries are not migrated automatically.

Examples of stored material:

-   OIDC client secrets;
-   API keys;
-   backup credentials;
-   cloud credentials;
-   remote-access keys;
-   plugin secrets.

## Linux with TPM2

The TPM should normally protect or seal a master key rather than be
treated as bulk secret storage.

``` text
TPM2
  │
  └── unseal master key
          │
          ▼
    encrypted vault
       ├── OIDC secret
       ├── backup credentials
       ├── plugin secrets
       └── service credentials
```

Policy details, PCR binding, recovery, and TPM ownership must be
designed carefully before implementation.

## Linux without TPM

HomeKhelper falls back to an encrypted vault.

Possible protection modes:

-   password-derived key;
-   machine-key protection for unattended systems;
-   externally supplied recovery key.

A password-derived mode should use a modern memory-hard KDF such as
Argon2id. Vault encryption should use a modern authenticated-encryption
construction.

Exact cryptographic formats must be versioned and independently
reviewable.

## Recovery

The design must include recovery before the secret store is considered
production-ready.

Losing a TPM or motherboard must not unexpectedly make all server
configuration permanently unrecoverable when the user has configured
recovery material.

### Current encrypted-vault recovery

The encrypted-vault fallback can create a separate, authenticated recovery envelope for its
32-byte master key. The envelope is encrypted with a caller-provided 256-bit recovery key and is
not useful without that key. The recovery key must be stored independently of the server; it is
never written by HomeKhelper. Recovery only recreates a *missing* local master-key file and
refuses to overwrite an existing vault. This provides an explicit path for a failed host while
avoiding a silent replacement of a live vault.
