# S3-compatible backup provider

`backup.s3` is an optional plugin for S3-compatible object storage. It uses path-style
requests and AWS Signature Version 4, so it can target AWS S3 or compatible services that
support those semantics. TLS certificate validation is enabled, redirects are rejected, and
requests have bounded connection and total timeouts. Plain HTTP is accepted only when the plan
explicitly opts in and the endpoint is a loopback address; that mode is intended for local tests.

## Destination configuration

Create a `backup.s3` destination with the plugin operation `upsert`. Its input contains:

- a portable plan `id` and display `name`;
- an HTTPS endpoint origin, AWS region, bucket, and optional relative object prefix;
- two **SecretStore key references** (`access_key_secret_key` and `secret_key_secret_key`),
  not credential values;
- an enabled flag and optional maximum transfer size (8 GiB by default, capped at 64 GiB);
- optional `keep_versions` in the range 1–10,000. It is disabled when omitted or `null`; when
  configured, a successful upload removes older completed versions beyond the newest configured
  count. This deletes remote backup data from the configured bucket/prefix. The provider requires
  valid service `LastModified` timestamps before deleting anything and removes each old manifest
  first so interrupted cleanup cannot leave a partial version visible as restorable.

Provision the referenced access-key ID and secret-access-key values through the configured
SecretStore before running a transfer. Secret values are never included in the saved plan,
operation output, process arguments, or application logs. The plugin does not create buckets or
change remote bucket policy; prepare a bucket and least-privilege credentials separately.

## Operations

- `list`, `upsert`, and `remove` manage destination plans. Removing a plan does not delete remote
  objects.
- `run` uploads a directory below the configured managed-data root into a new random version
  prefix. Use `files/<path>` to select a directory from the managed file-explorer root; unprefixed
  paths retain their managed-data meaning. Source symlinks and non-regular entries are rejected. Multipart buffers are bounded;
  file-count, depth, per-file part-count, and total-byte limits are enforced.
- Each completed version has a reserved `.homekhelper-manifest.json` object containing SHA-256
  digests and sizes. It is uploaded last, so an interrupted upload does not appear as a complete
  version. This manifest detects accidental corruption but is not an authenticity signature.
- `versions` only lists versions with a valid-looking completed manifest key and orders them by
  the object's service-provided `LastModified` time (newest first). Listings that omit a timestamp
  remain visible after timestamped versions and are ordered by version ID as a deterministic tie
  break; the client never treats a random UUID as a creation time.
- `verify` downloads and hashes each object against its manifest.
- `restore` downloads to a private staging directory below the managed-data root, or to Files when
  given a `files/<name>` destination. It checks every size and digest, then publishes the directory
  atomically without replacing an existing target.
  Existing destinations are never overwritten. Restore preserves file contents and paths, not
  original ownership, ACLs, timestamps, or special filesystem metadata.
- **Versions** also shows interrupted local restores. A restore writes a private ownership receipt
  before downloading; **Discard partial restore** removes only the matching recorded staging
  directory after confirmation. If the directory is missing, the UI asks the administrator to
  inspect the destination before clearing the receipt, because publication may have completed
  before a crash. The destination plan cannot be removed while one of its restore receipts remains.
  S3 backup source inspection refuses to upload these internal staging entries.

All operations are capability-checked by the normal plugin/API authorization boundary. The
implementation has focused signing, path-safety, and manifest tests plus the `s3_loopback`
integration test. That test invokes the plugin against a strict `127.0.0.1` S3 REST fixture using
a temporary encrypted SecretStore and in-memory SQLite state, and covers PUT upload, object
listing, remote verification, verified restore, and refusal to replace an existing directory. A
payload larger than one 8 MiB part exercises multipart initiation, both part uploads, completion,
and manifest publication. The test then corrupts the remote object and asserts both verification
and restore fail without publishing a target or leaving staging behind; it restores the original
object before the successful restore assertion.

For an administrator-operated private S3-compatible TLS endpoint, set the daemon-only
`HOMEKHELPER_S3_CA_CERTIFICATE` environment variable to a PEM CA certificate file. This adds a
trust anchor without disabling normal certificate or hostname validation. The file must be a
non-empty regular file no larger than one MiB. Credentials remain in SecretStore, not this setting.
`make backup-s3-garage-vm-e2e` exercises real SigV4 interoperability against the separately
maintained Garage S3-compatible service inside a disposable Debian VM, including upload, list,
integrity verification, restore, refusal to replace an existing destination, and configured
retention across two real uploads. It uses a
digest-pinned service image, temporary private CA, and ephemeral credentials; its listeners are
bound to guest loopback and it does not contact a public S3 endpoint. Native macOS compilation and
runtime validation are also pending; unsupported targets fail closed for atomic publication.
