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
