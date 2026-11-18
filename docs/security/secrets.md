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

`homectl` can store or rotate a value from standard input and can delete a named key. Run it as
the daemon account so it uses the same Keychain/vault identity as the service. Deletion requires
an explicit acknowledgement because integrations referencing the key will stop working:

```sh
sudo -u homekhelper homectl secret put backup.sftp offsite-key \
  --state-path /var/lib/homekhelper/homekhelper.db < /secure/path/offsite-key
sudo -u homekhelper homectl secret delete backup.sftp offsite-key \
  --state-path /var/lib/homekhelper/homekhelper.db \
  --i-understand-this-deletes-the-secret
```

Never place secret values in command-line arguments, shell history, configuration files, or logs.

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

Linux selects `systemd-creds --with-key=tpm2` when a TPM device is present. TPM-sealed
credential files are bound to that machine's TPM and are not a portable backup format. HomeKhelper
does not export raw TPM keys or raw TPM-sealed `.cred` files, and replacing or clearing the TPM can
make those files unreadable. Do not treat a filesystem copy of `.cred` files as recovery. The
explicit recovery-export procedure below can decrypt the current machine's credentials and create
a separately encrypted portable snapshot before the TPM is lost.

When the TPM backend is unavailable for an individual write, HomeKhelper may store that value in
the encrypted-vault fallback. The fallback is a separate encrypted copy, not a migration or
recovery copy of TPM-encrypted values. A recovery envelope configured directly for the encrypted
vault protects only that vault's master key. For data that must survive TPM or motherboard loss,
create the explicit recovery package below while the source backend can still decrypt the values,
and test its restore procedure. Never export raw TPM keys. TPM-only credentials remain
unrecoverable after loss of their TPM unless an operator previously created a recovery package.

The TPM sealing policy and PCR binding are controlled by systemd's credential backend; HomeKhelper
does not customize PCR policy or manage TPM ownership.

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

Recovery behavior is backend-specific. The encrypted-vault fallback has an explicit recovery
envelope, while current TPM-sealed credentials are not portable. The TPM backend must not imply
recoverability merely because the same server also has a fallback vault.

### Encrypted-vault recovery export and import

`homectl secret recovery-export` makes an explicit portable package from the current Linux
SecretStore. It reads systemd `.cred` records using `systemd-creds decrypt` on the current machine
and includes encrypted-vault `.secret` fallback records. Decrypted values exist only in process
memory and are immediately encrypted into a temporary vault whose random key is also memory-only;
the package contains only encrypted records, an authenticated manifest, and a recovery envelope
for that temporary vault key. It never includes raw `.cred` files, plaintext secrets, the local
vault master-key file, or a TPM key. The caller supplies exactly 32 random bytes on standard input;
keep that recovery key independently of both server and package. HomeKhelper never writes the
recovery key. Because one export includes every decryptable SecretStore record, the command also
requires `--i-understand-this-exports-all-secrets`; this confirmation prevents a routine typo from
silently creating a portable copy of all configured credentials.

Machine credential writes publish through an atomic rename from a private random temporary file.
If the process stops before that rename, the old `.cred` remains the committed value. Recovery
export ignores only temporary filenames matching the store's exact `.cred.tmp-<32 hex digits>`
pattern and exports the committed `.cred`; it does not treat an interrupted, uncommitted update as
the active secret. Re-run the intended `secret put` after recovery if that update had not completed.
Daemon credential encrypt/decrypt requests run in a bounded worker pool (two concurrent jobs) and
have a 30-second process deadline. A timed-out `systemd-creds` process is killed and reaped; a
failed or timed-out write removes its temporary `.cred` and preserves the previously committed
credential.

Create and store a random key offline. Stop HomeKhelper while creating the package so the
inventory stays consistent, then export while running as the daemon account and restart it:

```sh
umask 077
openssl rand 32 > /secure/offline/homekhelper-recovery.key
sudo systemctl stop homekhelperd
sudo -u homekhelper homectl secret recovery-export \
  /secure/backup/homekhelper-recovery \
  --state-path /var/lib/homekhelper/homekhelper.db \
  --i-understand-this-exports-all-secrets \
  < /secure/offline/homekhelper-recovery.key
sudo systemctl start homekhelperd
```

Verify the published package before relying on it or retiring the recovery key. Verification is
read-only: it authenticates the envelope and manifest and decrypts each encrypted record in
memory to confirm integrity, without creating an import destination or printing secret values.
It is also safe to run after an export or key-rotation command returns an ambiguous filesystem
sync error, because the command refuses to overwrite the package and verification determines
whether the published directory is complete:

```sh
sudo -u homekhelper homectl secret recovery-verify \
  /secure/backup/homekhelper-recovery \
  < /secure/offline/homekhelper-recovery.key
```

Restore requires a missing target SecretStore directory. Stop HomeKhelper first and retain the
old encrypted directory under a different name so it remains available for rollback. Import
authenticates the recovery envelope and manifest, verifies every secret record, and refuses to
replace an existing directory:

```sh
sudo systemctl stop homekhelperd
sudo mv /var/lib/homekhelper/secrets /var/lib/homekhelper/secrets-before-recovery
sudo -u homekhelper homectl secret recovery-import \
  /secure/backup/homekhelper-recovery \
  --state-path /var/lib/homekhelper/homekhelper.db \
  < /secure/offline/homekhelper-recovery.key
sudo systemctl start homekhelperd
```

Export can read machine-bound systemd credentials only while the source machine's credential
backend can still decrypt them. It invokes the installed systemd credential decrypt operation, but
does not export raw TPM keys or change TPM ownership, provisioning, or sealing policy. The package
is portable and imports into the encrypted-vault backend on a replacement machine. This recovery
copy is user-requested and does not update automatically when secrets change. A package with its
recovery key grants access to every secret in that package.

On a host where Linux backend selection uses the encrypted vault, import without extra flags
restores secrets into that legacy local encrypted vault. If both `systemd-creds` and a TPM are
detected, import without `--tpm-wrapped` is refused before reading the recovery key or writing the
target: the daemon would otherwise select systemd credentials and silently ignore the restored
vault records. On a TPM host, pass `--tpm-wrapped` to create the versioned recoverable vault below;
the replacement TPM must be usable by `systemd-creds`. The target must be a new, empty path.
Protect both artifacts separately, validate restores in a temporary directory before relying on
them, and preserve the original directory until service health is confirmed. Wrong keys, modified
or missing records, malformed manifests, unsafe paths, and existing import destinations fail
without publishing a restored vault.

Rotate the package key by providing the old 32-byte key followed by the new 32-byte key on stdin.
The command writes a separate replacement package and leaves the source package intact; restore
the replacement with the new key before retiring the original package and key:

```sh
cat /secure/offline/old-recovery.key /secure/offline/new-recovery.key \
  | sudo -u homekhelper homectl secret recovery-rotate \
      /secure/backup/homekhelper-recovery \
      /secure/backup/homekhelper-recovery-rotated
```

### Versioned dual-wrapped TPM vault

An explicit `homectl secret recovery-import --tpm-wrapped` creates format
`.homekhelper-recoverable-v1`. Each secret remains independently authenticated with XChaCha20-Poly1305
under a random 32-byte data-encryption key (DEK). The DEK has two independent wrappers: a TPM-bound
`systemd-creds --with-key=tpm2` credential for normal service startup, and an authenticated wrapper
encrypted with the operator-held 32-byte recovery key. The DEK and secret values are never written
in plaintext. The version marker is separate from legacy `.cred`/`.secret` layouts; `platform_default`
selects the new format only when that marker exists and fails closed if the TPM wrapper cannot open.
Legacy stores remain supported unchanged until an operator explicitly exports and imports them.

To migrate an existing Linux store while its source TPM is still working, first create and verify a
portable package, stop the daemon, preserve the old directory, and import with `--tpm-wrapped`:

```sh
sudo -u homekhelper homectl secret recovery-export \
  /secure/backup/homekhelper-recovery \
  --state-path /var/lib/homekhelper/homekhelper.db \
  --i-understand-this-exports-all-secrets \
  < /secure/offline/homekhelper-recovery.key
sudo -u homekhelper homectl secret recovery-verify \
  /secure/backup/homekhelper-recovery < /secure/offline/homekhelper-recovery.key
sudo systemctl stop homekhelperd
sudo mv /var/lib/homekhelper/secrets /var/lib/homekhelper/secrets-before-dual-wrap
sudo -u homekhelper homectl secret recovery-import \
  /secure/backup/homekhelper-recovery \
  --state-path /var/lib/homekhelper/homekhelper.db --tpm-wrapped \
  < /secure/offline/homekhelper-recovery.key
sudo systemctl start homekhelperd
```

The same import sequence restores a previously verified package on a replacement host with a
working TPM: `recovery-import` writes a new host wrapper for that host before atomically publishing
the vault. It does not need the old TPM. For the dual-wrapped format, `recovery-export` can also
unwrap the live data key using the supplied recovery key when the old TPM is already unavailable,
then produce a fresh portable encrypted package from the remaining vault files. It cannot do this
for legacy TPM-sealed `.cred` files. Keep the legacy directory until daemon health and every
integration using restored values have been checked. Do not delete the external package or its key
until a restore has been verified; neither the live vault nor HomeKhelper automatically uploads a
backup off-host. If TPM loss happens before a package was created and before the store used the
dual-wrapped format, existing TPM-sealed `.cred` values remain unrecoverable.

Rotate the live vault's recovery wrapper while the daemon is stopped. The old recovery key
authenticates the current wrapper and the command verifies the replacement still unwraps the same
DEK before and after atomic publication. It does not need the source TPM, so it remains available
after TPM loss; secret records and any remaining TPM wrapper do not change:

```sh
cat /secure/offline/old-recovery.key /secure/offline/new-recovery.key \
  | sudo -u homekhelper homectl secret recovery-key-rotate \
      --state-path /var/lib/homekhelper/homekhelper.db
```

The package key and live vault key are separate rotations: `recovery-rotate` creates and verifies a
replacement portable package, while `recovery-key-rotate` changes the live dual wrapper in place.
Keep the previously verified portable package until the new live recovery key has been used to
export and verify a replacement package. The old live recovery key stops working after rotation.
A copy of a package or live vault plus its external recovery key grants access to its secrets; keep
them protected separately.

If the live dual-wrapped vault remains on disk but its TPM wrapper is missing or belongs to a lost
TPM, provision the replacement host's TPM wrapper directly from the external recovery key. Stop
the daemon first; this writes only a replacement wrapper and leaves the encrypted secret records
and recovery wrapper untouched:

```sh
sudo systemctl stop homekhelperd
sudo -u homekhelper homectl secret recovery-tpm-rebind \
  --state-path /var/lib/homekhelper/homekhelper.db \
  < /secure/offline/homekhelper-recovery.key
sudo systemctl start homekhelperd
```

The command stages and decrypt-verifies the new TPM credential before atomically publishing it,
then verifies that both wrappers contain the same DEK. A wrong recovery key or unusable replacement
TPM leaves the existing recovery wrapper available. This applies only to the versioned dual-wrapped
format; legacy `.cred` stores still require an earlier recovery export.
