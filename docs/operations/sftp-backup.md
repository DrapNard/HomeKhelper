# SFTP backups

The optional `backup.sftp` plugin stores versioned backups on an SFTP server. It uses the
system OpenSSH `ssh-keyscan`, `ssh-keygen`, and `sftp` tools. If they are unavailable, SFTP
transfers fail closed; install OpenSSH using the Linux distribution's normal package manager.

## Add a destination

Open **Server settings → Backups → SFTP** and choose **Add destination**. Enter a unique
identifier, display name, server host and port, remote account, absolute remote backup folder,
and the SecretStore key reference for the account credential. The editor never accepts the
password or private key itself, and the API rejects unknown fields such as `password` or
`private_key`. Store a credential with `homectl secret put` as described in
[Secret storage](../security/secrets.md), using namespace `backup.sftp`.

The destination also requires a pinned OpenSSH SHA-256 host-key fingerprint. Obtain that
fingerprint through an independent trusted channel, such as the server console or its
administrator. Do not trust a key scan performed over the same network path as the first
connection. The UI saves settings only; it does not connect to the host or transfer data.

HomeKhelper generates and stores a separate signing key for each destination in SecretStore.
That key signs backup manifests so later verification can detect tampering. Back up the
HomeKhelper SecretStore recovery material: losing the destination signing key makes old remote
versions unverifiable.

## Run, inspect, and restore

- **Run backup** uploads a selected managed-data or Files folder into a new version directory.
  Each upload uses a private staging directory and publishes the finished version with a
  same-parent SFTP rename.
- **Versions** lists remote versions. Use **Verify manifest** to check a signed manifest; this
  does not download and hash every payload file.
- **Restore** verifies the signed manifest, downloads to private local staging, checks every
  file's size and SHA-256 digest, checks destination `file.write` permissions, and publishes to
  a new managed folder without overwriting existing data.
- **Edit** changes the saved destination settings. **Remove** deletes only the HomeKhelper plan;
  it leaves remote versions and SecretStore entries untouched.

Backups are subject to the plan's size and path limits. The remote SFTP server controls its own
filesystem, rename semantics, durability, and availability. An interrupted transfer can leave
an incomplete hidden remote staging directory; recovery removes only entries recorded by
HomeKhelper and does not delete published versions. See
[Backup integrity](backup-integrity.md) for managed source and restore rules.

## Testing

The destination editor and interrupted-transfer UI (status, explicit confirmation, and retry after
cleanup failure) are covered by `tools/sftp_backup_recovery_ui_test.mjs`; the API E2E also verifies
reference-only plan creation, listing and removal. A real pinned OpenSSH transfer, version isolation,
failed-upload handling, and staging recovery are exercised by `make sftp-vm-e2e` in a disposable
Debian VM; see [Development bootstrap](../development/bootstrap.md). The VM gate also uses a
one-shot SFTP protocol proxy to suppress the successful final-rename acknowledgement after the
server has committed the rename. It confirms the pending journal, kills the daemon process, then
restarts it and verifies the exact signed remote version is reconciled without a duplicate version
or leftover owned staging directory. This exercises a lost final-rename acknowledgement and a
process-kill restart against the local OpenSSH server; it does not use a public SFTP server.
