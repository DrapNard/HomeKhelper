# Bootstrap and Validation

## Requirements

- Rust 1.97.1
- Cargo
- Node.js 22+ (only used for lightweight web validation today)
- Btrfs on supported Linux installations
- APFS on supported macOS installations

## Start the daemon

```bash
cargo run -p homekhelperd
```

Open `http://127.0.0.1:9080/`.

This listener is intentionally loopback-only by default. The normal first-run flow creates the
first administrator from the browser; it is not a development bypass.

## Exposing an installation

`homekhelperd` does not terminate TLS itself. To expose it beyond the local machine, put a
correctly configured HTTPS reverse proxy in front of the daemon and explicitly opt in:

```bash
HOMEKHELPER_LISTEN=127.0.0.1:9080 \
HOMEKHELPER_EXTERNAL_TLS=true \
cargo run -p homekhelperd
```

Keep the daemon listener private to the reverse proxy whenever possible. If a non-loopback
listener is required, `HOMEKHELPER_EXTERNAL_TLS=true` is mandatory; otherwise startup fails.
The proxy must terminate HTTPS and must not permit unencrypted public access to the daemon.
This setting enables `Secure` browser-session cookies, so use it only when browsers reach
HomeKhelper through HTTPS.

For a normal service installation, start from the checked-in [systemd and launchd templates](../../packaging/README.md).
They create no privileged daemon: both templates require a dedicated unprivileged `homekhelper`
account and a private state directory.

`HOMEKHELPER_DEV_BOOTSTRAP_AUTH=true` is a test-only identity bypass. It is rejected for
non-loopback listeners and must never be used in a deployed installation.

## Optional container runtimes

Container providers are opt-in and do not add a background worker. On Linux,
enable the Docker adapter only after Docker itself and the
`homekhelper-privileged` service are installed:

```bash
sudo systemctl edit homekhelperd
```

Add:

```ini
[Service]
Environment=HOMEKHELPER_DOCKER_RUNTIME=true
```

Reload and restart the daemon. The plugin appears only if the fixed Docker
binary path exists; an unavailable optional runtime is not exposed in the UI.
Do not grant `containers.manage` broadly: Docker lifecycle actions are
privileged host operations, even though HomeKhelper restricts them to typed
`list`, `start`, `stop`, and `restart` requests.

## Optional OIDC login

OIDC is disabled unless all of these non-secret settings are present:

```bash
HOMEKHELPER_OIDC_PROVIDER_ID=authentik
HOMEKHELPER_OIDC_ISSUER=https://id.example
HOMEKHELPER_OIDC_CLIENT_ID=homekhelper
HOMEKHELPER_OIDC_REDIRECT_URI=https://home.example/api/v1/auth/oidc/authentik/callback
```

For an internal Authentik, Keycloak, or Kanidm deployment using a private PKI, set
`HOMEKHELPER_OIDC_CA_CERTIFICATE` to the absolute path of its PEM-encoded CA certificate. This
adds that CA only to the OIDC client trust store; OIDC endpoints still require HTTPS and every
certificate is still verified. Do not use this setting for a leaf certificate or as a way to
accept invalid certificates.

For a confidential client, set `HOMEKHELPER_OIDC_CLIENT_SECRET_KEY` to the identifier of a value
already stored in the platform SecretStore under the `oidc.client-secret` namespace. Never put a
client secret in an environment variable, TOML file, or SQLite database. The configured issuer is
discovered once at startup; HomeKhelper verifies the signed ID token, issuer, audience, expiry,
nonce, and JWKS key before issuing a normal local browser session.

On a service installation, write the value as the daemon account from standard input only:

```bash
sudo -u homekhelper homectl secret put oidc.client-secret authentik \
  --state-path /var/lib/homekhelper/homekhelper.db < /secure/path/oidc-client-secret
```

The `authentik` key above must match `HOMEKHELPER_OIDC_CLIENT_SECRET_KEY`. `homectl` never accepts
the secret as a command argument and does not print its contents.

For an explicitly opt-in, loopback-only Authentik fixture and its validation procedure, see
[Authentik OIDC fixture](authentik-oidc-fixture.md). It is not part of the ordinary test suite and
does not claim a passing browser integration until it has run in a disposable VM.

## Optional passkeys

Passkeys are disabled unless all relying-party settings are configured together. The public browser
origin must be the exact HTTPS origin served by the reverse proxy; do not point it at the daemon's
loopback HTTP listener.

```bash
HOMEKHELPER_WEBAUTHN_RP_ID=home.example
HOMEKHELPER_WEBAUTHN_ORIGIN=https://home.example
HOMEKHELPER_WEBAUTHN_RP_NAME=HomeKhelper
```

After password or SSO login, open Server settings and choose **Add passkey**. Registration and
removal require the browser's session-bound CSRF token; both registration and login ceremonies
are stored server-side, expire after ten minutes, and are consumed exactly once. A passkey login
issues the same opaque HttpOnly session cookie as password login. Keep at least one local password
account as recovery access.

## CLI

```bash
cargo run -p homectl -- status
cargo run -p homectl -- plugins
cargo run -p homectl -- policy plugins plugin.view
```

Create an opaque API token from the authenticated web session when automation is needed. It is
shown once; supply it to `homectl` through the environment rather than a command-line argument:

```bash
HOMEKHELPER_API_TOKEN='…' cargo run -p homectl -- plugins
```

Changing the account password or disabling the account revokes its tokens along with its sessions.
To revoke the supplied automation token immediately:

```bash
HOMEKHELPER_API_TOKEN='…' cargo run -p homectl -- logout
```

## Build a generation manifest

```bash
make generation SIGNING_KEY=/path/to/ed25519-private-key
```

`corec` requires an explicit 32-byte raw or 64-character hexadecimal Ed25519 private key. The
builder assembles a fresh generation directory from the release daemon and web assets before it is
signed; an existing non-empty output directory is rejected. The resulting artifact is signed and
can be installed only with the matching trusted public key.

An artifact received from a CI or remote builder can be checked without installation:

```bash
cargo run -p corec -- verify dist --trusted-public-key /path/to/ed25519-public-key
```

Linux systemd activation performs its Btrfs state snapshot, applies only signed declarative KV
migrations (`set_if_absent`, `rename`, and `delete`), switches immutable generation pointers
atomically, restarts the daemon, and health-checks its loopback endpoint. A failed post-snapshot
activation restores both the state subvolume and the previous pointer before restarting the prior
generation.

## Validate

```bash
make check
make test
```

CI runs the Rust workspace on both Linux and macOS.

## Debian installer VM integration test

The installer test is opt-in and targets only the disposable loopback-only Debian 13 VM created
by `make vm-provision`. It first proves that ext4 is refused without the development override,
then verifies the installed service accounts, restricted privileged socket, and loopback health
endpoint. It does not format, repartition, mount, or otherwise operate on a host disk.

```bash
make install-vm-e2e
```

`make vm-e2e` includes this check before the policy, share, SecretStore, and browser checks.

### SFTP destination transfer

The SFTP test requires OpenSSH to already be present in that disposable VM; it does not install
packages or use an external network. It creates a short-lived SFTP-only account and a separate
loopback-only daemon with a unique temporary database, stores the generated private key through
SecretStore, and exercises the browser-session and CSRF API path. It verifies host-key pinning and
that each managed source is published under a distinct version path. It runs twice with different
contents and verifies that the first version remains unchanged after the second is published. The
adapter uploads into a unique hidden staging directory and publishes the completed source with a
same-parent SFTP rename. The E2E then makes the third run's unique stage unwritable after creation
and checks that the API reports failure, both earlier version contents remain unchanged, no third
version is published, and the test trap removes the retained stage with the temporary account.
Other interrupted uploads can leave hidden staging data because SFTP has no portable recursive
cleanup operation; server-side rename atomicity and crash durability depend on the remote SFTP
server and filesystem. The temporary daemon, database, SecretStore key, account, sshd restriction
and source are removed afterwards.

The same gate injects a lost final-rename acknowledgement after the local OpenSSH server has
published the signed version. It verifies that staging status records the pending publication,
terminates the daemon with `SIGKILL`, restarts it, and confirms journal reconciliation returns the
existing version exactly once and removes its owned staging record. The injected failure is local
to the disposable guest and does not require a public SFTP endpoint.

```bash
HOMEKHELPER_VM_ROOT=/tmp/homekhelper-debian13 \
HOMEKHELPER_SFTP_VM_E2E=1 \
make sftp-vm-e2e
```

To test the current checkout rather than the daemon installed in the VM, build one daemon binary
and let the script copy it into the disposable guest for this run. The script removes that guest
copy after the test:

```bash
nice -n 19 taskset -c 2 env CARGO_BUILD_JOBS=1 cargo build -p homekhelperd --locked
HOMEKHELPER_VM_ROOT=/tmp/homekhelper-debian13 \
HOMEKHELPER_SFTP_VM_E2E=1 \
HOMEKHELPER_SFTP_VM_DAEMON_BINARY=target/debug/homekhelperd \
make sftp-vm-e2e
```

### Dedicated Btrfs and TPM VM devices

The VM provisioner can additionally create a separate, empty QCOW2 disk and attach an emulated
TPM 2.0. Both are opt-in; neither option can select or modify a host disk:

```bash
HOMEKHELPER_PROVISION_VM=1 \
HOMEKHELPER_VM_ROOT=/tmp/homekhelper-debian13-btrfs-tpm \
HOMEKHELPER_VM_BTRFS_DISK_SIZE=4G \
HOMEKHELPER_VM_ENABLE_TPM2=1 \
tools/provision_debian13_vm.sh
```

The Btrfs test continues to use a loop-backed file by default. To format the provisioner's
dedicated VM disk, name it explicitly; the test rejects mounted and root devices before doing
anything:

```bash
HOMEKHELPER_VM_ROOT=/tmp/homekhelper-debian13-btrfs-tpm \
HOMEKHELPER_RUN_BTRFS_VM_E2E=1 \
HOMEKHELPER_BTRFS_VM_DEVICE=/dev/vdb \
make btrfs-vm-e2e
```

The container-volume lifecycle check mounts that same disposable disk only over the helper's
otherwise-empty root-owned volume directory, creates a Docker workload with a compressed Btrfs
subvolume, deliberately forces a failed duplicate create, and verifies that the newly-created
subvolume is rolled back. It unmounts the disk on exit and never formats a host disk:

```bash
HOMEKHELPER_VM_ROOT=/tmp/homekhelper-debian13-btrfs-tpm \
HOMEKHELPER_RUN_CONTAINER_BTRFS_VM_E2E=1 \
HOMEKHELPER_BTRFS_VM_DEVICE=/dev/vdb \
HOMEKHELPER_VM_ADMIN_PASSWORD='test-only-password' \
make container-btrfs-vm-e2e
```

```bash
HOMEKHELPER_VM_ROOT=/tmp/homekhelper-debian13-btrfs-tpm \
HOMEKHELPER_RUN_TPM_VM_E2E=1 \
make tpm-vm-e2e
```

The TPM test first probes a loopback-only guest with a `systemd-creds --with-key=tpm2` round trip,
before installing a candidate or changing SecretStore state. The recovery gate requires the TPM
implementation to support the AES-128-CFB mode used by systemd's TPM credential backend. Some
`swtpm`/libtpms versions expose TPM2 but do not support that mode; the test then stops with an
explicit prerequisite error and does not fall back to host encryption or plaintext. With a
compatible guest TPM, it encrypts fresh temporary credentials, validates recovery export/import
and dual-wrapper rotation, and never exposes generated secrets in output. It does not modify the
host TPM.

### Signed generation activation and rollback

With the dedicated Btrfs VM disk attached, the following test creates two signed immutable
generations. It activates the first through the real systemd service, then deliberately gives the
second an unreachable loopback health endpoint and proves automatic state/pointer rollback,
including the second generation's signed state migration:

```bash
HOMEKHELPER_VM_ROOT=/tmp/homekhelper-debian13-btrfs-tpm \
HOMEKHELPER_RUN_GENERATION_VM_E2E=1 \
HOMEKHELPER_BTRFS_VM_DEVICE=/dev/vdb \
make generation-vm-e2e
```

The test installs a temporary service override and removes it after completion. It only accepts an
explicit, unmounted, non-root virtual disk and never operates on a host disk.

The activation command accepts a separate recovery health probe. Both candidate and recovery
URLs are limited to an unauthenticated loopback `/api/v1/health` HTTP endpoint; this lets the
test intentionally fail the candidate probe while still proving the restored daemon is healthy.

### Tailnet / Headscale policy integration

`make tailnet-vm-e2e` requires a local Headscale container and an enrolled Tailscale client in the
disposable VM. It validates the real client status format, then checks a `network_node` ACL through
an isolated daemon behind an explicitly trusted loopback proxy. A known Headscale node is allowed;
an unknown Tailnet IP and a forged internal source header are denied.

## Performance budget

```bash
make perf
```

This builds the release daemon and checks startup/RSS against the current pre-alpha hard limits while reporting the stricter architecture targets.

## Btrfs SnapshotFS integration test

The Btrfs integration test is deliberately opt-in because it creates and deletes subvolumes
below the supplied path. Provide only a dedicated disposable Btrfs subvolume:

```bash
HOMEKHELPER_RUN_BTRFS_INTEGRATION=1 \
HOMEKHELPER_BTRFS_TEST_ROOT=/mnt/disposable-btrfs/managed \
cargo test -p homekhelper-snapshotfs --test btrfs_integration
```

It verifies a real read-only snapshot and deletion. It does not test or claim rollback semantics.
