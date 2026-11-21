# Signed plugin registry

`corec registry-fetch` downloads one plugin package from a signed registry snapshot. It is a
transport and integrity-verification step; the package still enters HomeKhelper only through the
existing signed-generation build and activation pipeline.

## Registry snapshot

The registry serves a JSON object containing `format_version`, `generated_at_unix`,
`expires_at_unix`, `packages`, and a lowercase-hex Ed25519 `signature`. The signature covers the
UTF-8 bytes produced by compact `serde_json` serialization of the unsigned struct, in this field
order:

```json
{
  "format_version": 1,
  "generated_at_unix": 1793110000,
  "expires_at_unix": 1793196400,
  "packages": [
    {
      "id": "example.notify",
      "version": "1.2.3",
      "manifest_path": "packages/example.notify/1.2.3/plugin.json",
      "manifest_sha256": "<64 lowercase hex characters>",
      "payload_path": "packages/example.notify/1.2.3/plugin.wasm",
      "payload_sha256": "<64 lowercase hex characters>",
      "payload_size_bytes": 12345
    }
  ]
}
```

The signature is not included in those signed bytes. Package `(id, version)` pairs must be unique,
versions must be valid SemVer, and the manifest and payload digests bind the downloaded bytes to
the signed snapshot. The index must be current, cannot claim a generation time more than five
minutes in the future, and cannot be valid for more than 90 days. Registry and manifest responses
are bounded to 4 MiB and 1 MiB; payloads are bounded to 512 MiB.

Package paths are portable relative paths resolved beside the index URL. Requests must remain on
the index origin. HTTPS is required, redirects are refused, and HTTP is allowed only for loopback
tests with the explicit `--allow-insecure-loopback` switch. Registry signing keys are pinned by the
operator and are not learned from the registry itself. `corec registry-fetch` accepts multiple
`--trusted-public-key` arguments. During an operator-managed rotation, provide the old and new key
together, publish a snapshot signed by the new key, then remove the old key from the local trust
arguments. Removing a compromised key revokes it for subsequent fetches. Deliver new trust
material through a separate authenticated administrative channel; the registry cannot rotate its
own trust anchor.

## Publish, fetch and build

The local publisher validates plugin manifests and regular payload files, rewrites each manifest to
the portable registry package path, computes the SHA-256 digests, and writes a signed snapshot into
a new directory. Publication is atomic and refuses to replace an existing directory. The output
contains public artifacts only; the private signing key stays at its input path.

```sh
corec registry-publish \
  --plugin ./plugins/example.notify/plugin.json \
  --signing-key ./registry-ed25519.key \
  --expires-in-secs 86400 \
  --output ./dist/plugin-registry
```

The generated `index.json` and `packages/` tree can be copied to a static HTTPS origin by a separate
deployment process. This command does not upload anything or manage a hosting service.

## Fetch and build

```sh
corec registry-fetch \
  --index-url https://plugins.example.net/stable/index.json \
  --trusted-public-key /etc/homekhelper/trust/registry-old.pub \
  --trusted-public-key /etc/homekhelper/trust/registry-new.pub \
  --plugin example.notify \
  --version '^1.2.0' \
  --output /var/cache/homekhelper/packages/example.notify-1.2

corec build \
  --plugin /var/cache/homekhelper/packages/example.notify-1.2/plugin.json \
  --signing-key /etc/homekhelper/generation-ed25519.key \
  --reproducible
```

`registry-fetch` selects the highest stable SemVer matching the requested range, verifies the
registry signature, manifest digest, manifest identity, payload size and payload digest, then
publishes the package directory with an atomic no-replace rename. It refuses to overwrite an
existing output directory. The fetched manifest can then be given to the existing generation
builder, which revalidates its package metadata and dependency graph. `--reproducible` makes the
generation ID and signed manifest deterministic for identical inputs. It does not attest that the
plugin payload or compiler output was independently reproduced.

For a self-hosted HTTPS registry signed by a private CA, both fetch commands also accept
`--registry-ca-certificate /path/to/registry-root.pem`. The certificate is added to the normal
system trust roots; TLS hostname checks remain enabled. The certificate must be a regular PEM file
no larger than 1 MiB. The builder service has a separate stricter rule requiring its configured CA
file to be root-owned and not group/world-writable.

For a plugin with dependencies, use `registry-fetch-closure` to resolve and stage the full package
closure from one signed index snapshot:

```sh
corec registry-fetch-closure \
  --index-url https://plugins.example.net/stable/index.json \
  --trusted-public-key /etc/homekhelper/trust/registry-new.pub \
  --plugin example.app \
  --version '^2.0.0' \
  --output ./dist/example-app-closure

corec build \
  --plugin-closure ./dist/example-app-closure \
  --signing-key /etc/homekhelper/generation-ed25519.key
```

The closure command chooses the highest compatible stable version for each dependency, verifies
every manifest and payload against the same signed snapshot, and rejects missing packages, version
conflicts, dependency cycles, equal-precedence ambiguous versions, closures over 256 packages, and
aggregate payloads over 512 MiB. It stages a complete package tree and atomically publishes it
without replacing an existing output path. The generated package manifests use relative payload
paths so they can be passed directly to `corec build`; the command prints each resolved manifest
path so the exact dependency versions can be supplied to the builder. `corec build --plugin-closure`
accepts this package tree directly, verifies each `<plugin-id>/<version>/plugin.json` identity and
confined payload, then includes the complete closure in the signed generation. Individual local
manifests can still be added with `--plugin`.

## Generation source identity

`corec` embeds a source-tree SHA-256 into each signed generation when the builder itself is built.
The digest covers sorted relative paths and file bytes under the Cargo workspace, plugin/module
sources, packaging inputs, and web assets. It excludes generated output, VCS metadata, local
frontend dependency trees, and unlisted root-level user files. Symlinks, special files, non-UTF-8
source paths, and individual files over 64 MiB are rejected. `corec` watches the source files and
directories at build time so Cargo rebuilds the tool when the recorded input snapshot changes.

This value identifies the builder's source snapshot; it does not prove that a remote build was
reproducible or independently reproduced. The versioned remote-builder response now includes a
signed attestation for the source digest, pinned Rust toolchain identity, target, generation ID, and
SHA-256 digest of every output file. This records what the trusted builder claims it used and
produced; it is not an independent build comparison or proof of hermetic dependency fetching.

Trust-key rotation and revocation are supported by explicitly overlapping or removing local CLI
trust arguments. Do not treat a valid registry signature as proof that plugin code is benign:
native plugins remain trusted privileged code, and WASM capabilities still need to be reviewed.

## Trusted builder install API

An operator configures a fixed HTTPS builder endpoint and its initial Ed25519 response key locally:

```text
HOMEKHELPER_PLUGIN_BUILDER_URL=https://builder.example.net/api/v1/plugins/build
HOMEKHELPER_PLUGIN_BUILDER_PUBLIC_KEY=/etc/homekhelper/trust/plugin-builder.pub
HOMEKHELPER_PLUGIN_BUILDER_CA_CERTIFICATE=/etc/homekhelper/trust/builder-ca.pem  # optional
```

The URL and public-key path must be configured together. The URL must use HTTPS and cannot contain
credentials, a query or a fragment. The pinned key must be an absolute path to a root-owned regular
file, not writable by group or other users. The optional CA only adds a trust anchor; ordinary TLS
hostname and certificate validation remain enabled. The first start seeds an owner-only public-key
ring beside the daemon state database from this configured key. Once seeded, that persisted ring is
the response-verification authority; changing the bootstrap file does not silently replace keys.
Registry signing keys are independently pinned by the trusted builder.

Administrators with `generation.manage` can view the active and revoked key labels and SHA-256
fingerprints in Server Settings. The browser can add public Ed25519 keys only. Adding a key requires
entering its SHA-256 fingerprint again as an explicit confirmation; the API recomputes and checks
that fingerprint. Rotation is an overlap: add the new key, publish/verify builder responses using
it, then revoke the old key. The last active key cannot be revoked. Every change is audited, and
the API returns no key bytes. Private keys are never imported or shown by this interface. All
plugin install and removal response signatures are checked against the currently active keys, so
revocation takes effect immediately for new requests.

The optional builder exposes `GET http://127.0.0.1:9444/healthz` on its loopback listener for local
monitoring. The response contains only service status, whether a build is busy, and bounded
idempotency-cache usage/headroom; it never includes paths, tokens, keys, plugin IDs, or artifacts.
`ready` means normal capacity, `near_limit` warns when fewer than eight request slots or less than
one maximum response remain, and `full` returns HTTP 503 because new request IDs are refused. A
state-directory, base-cache, or SQLite read failure also returns HTTP 503. The sample Nginx
configuration intentionally does not proxy this endpoint, so it remains host-local.

The cache keeps exact signed response bytes so retries with the same `(operation, request_id)` remain
idempotent across builder restarts. It is bounded to 4,096 entries and 2 GiB; the service refuses
new requests rather than evicting a response and silently changing retry behavior. Monitor
`/healthz` and plan cache maintenance before the service reaches `full`.

After central authorization and CSRF validation, the UI creates a UUID for the install job and
sends that ID with only a plugin ID and SemVer requirement to
`POST /api/v1/generations/plugins/install`. The daemon durably records the ID and selector before
requesting a build. The same durable job UUID is sent to the builder as `request_id`; the daemon
also persists the exact base-generation ID used by the request. Retrying a job therefore replays
the same signed request envelope, including its request ID and base, instead of starting a second
build. Builders must treat `(operation, request_id)` as an idempotency key and return the same
signed result for an identical replay. Reusing a request ID with different request fields must be
rejected. The UI keeps the ID and selector in tab session storage (never credentials) so it can recover job status
through `GET /api/v1/generations/jobs` after activation restarts the daemon. The API sends the
configured builder a separate typed request:

```json
{
  "format_version": 3,
  "request_id": "<uuid>",
  "plugin_id": "example.notify",
  "version_requirement": "^1.2.0",
  "base_generation_id": "<active-generation-uuid-or-null>",
  "target_os": "linux",
  "target_arch": "x86_64"
}
```

The same flow updates an installed plugin: the server-settings UI can select an installed plugin
and submit a new SemVer requirement (default `*`, resolved by the trusted builder). The builder
preserves the other desired plugins from the base generation while replacing the selected plugin
with the matching signed package. Install/update protocol v3 binds the request and attestation.
Older v2 builders and clients are rejected. Plugin removal uses the separately versioned protocol
described below; older builders fail closed.

The builder resolves the signed registry, preserves the base generation's desired plugins,
assembles a target-compatible generation, signs it with the generation key already trusted by the
server, and returns that generation as bounded base64-encoded regular files. Its response also
contains the request selector and ID, generation ID, a SHA-256 digest over the sorted decoded
file set, a builder attestation, its Ed25519 signature, and an envelope signature. Attestation v2
binds the exact source digest copied from `generation.json`, the configured `rust-toolchain.toml`
identity and file digest, the workspace `Cargo.lock` digest, Rust/Cargo versions, rustc host triple,
Cargo profile, running `corec` executable digest, target OS/architecture, generation ID, and a
sorted path-to-SHA-256 map for every output file. The source snapshot hashes included source paths
and bytes; the same digest is embedded by both daemon and `corec`, so a builder from a different
checkout or lockfile fails closed. Its Ed25519 signature is checked against the
locally pinned builder key. The envelope signature also binds the attestation digest and the
request fields. The client compares every attested digest to the downloaded bytes and checks the
toolchain configuration, lockfile digest and HomeKhelper source digest before returning the bundle
for staging. This identifies and signs the declared build inputs; it is not independent
reproduction. The locally
pinned builder key
must authenticate this envelope, and its request ID, selector, target and base generation must
match. The API checks safe relative paths, duplicate names, the generation ID and artifact digest,
and bounds the response to 4096 files, 64 MiB decoded, and 90 MiB encoded.

`tools/reproducible_build_check.sh` builds the daemon and `corec` twice from the same deterministic
source archive in separate local paths. That checks path-independent output on one host only. To
compare a second Linux host with the same Rust/Cargo versions and target triple, set
`HOMEKHELPER_REPRODUCIBLE_SSH_TARGET=user@host`; the script transfers the exact archive over SSH,
requires strict SSH host-key verification and a distinct Linux `/etc/machine-id`, verifies the archive
digest and toolchain identity both before and after transfer, fetches only the locked dependency graph,
then builds offline with the same path remapping and compares the output SHA-256 digests. The remote
build half is also exercised by a local fake-toolchain fixture; this validates transport/build-script
behavior but does not count as a second-host reproduction. Without that variable, or when the target
does not identify a distinct machine, the script explicitly reports that cross-host reproducibility
was not verified. The builder attestation signs
declared inputs and output hashes; it does not independently prove that another builder reproduced
them.

The signed bundle then enters the same daemon-owned staging and fixed privileged deployment path
as a manually imported generation. Before dispatching it, the daemon confirms that the staged
generation contains the requested plugin at a version satisfying the submitted selector and, when
updating an active generation, has not omitted any other active plugin. `homekhelper-buildd`
verifies the generation signer and every payload digest before installation or activation;
activation retains its existing health gate and rollback. A bad builder signature, tampered
response, wrong base generation, selector mismatch, omitted active plugin, unsafe path or invalid
generation is rejected before it can become active. The worker publishes its final result
as a UUID-scoped receipt in a pre-created root-owned directory outside daemon-writable state and
generation payloads. It uses a create-new temporary file, file and directory sync, and atomic
rename; the daemon has read-only access and validates ownership, file type and job ID before using
the receipt. The endpoint responds once the fixed worker has accepted the job; the browser polls
the persisted job ID to observe the final health-gated result. The protocol does not accept
arbitrary commands, registry URLs, trust keys, signing material, or unsigned bundles from the
browser.

## Trusted builder plugin-removal protocol v4

The builder client has a distinct removal operation. It does not encode removal as an empty or
special SemVer request, and it never retries the request as install/update protocol v3. A builder
that does not implement protocol v4 must reject the request or return an incompatible response;
the client fails closed.

Removal requires the exact, non-nil base generation ID. The request body is:

```json
{
  "format_version": 4,
  "operation": "remove_plugin",
  "request_id": "<uuid>",
  "plugin_id": "example.notify",
  "base_generation_id": "<exact-base-generation-uuid>",
  "target_os": "linux",
  "target_arch": "x86_64"
}
```

The `request_id` is the durable generation-job UUID and is reused if the daemon retries after a
restart or a lost HTTPS response. The builder must deduplicate an identical v4 removal request and
return its original signed response; it must reject the same ID with a different operation, plugin,
base generation, or target.

The response uses the same bounded base64 file bundle and signed input attestation as install/update v3,
and adds these envelope fields in order: `format_version` (4), `operation` (`remove_plugin`),
`request_id`, `plugin_id`, `base_generation_id`, `target_os`, `target_arch`, `generation_id`,
`artifact_sha256`, and `attestation_sha256`. The Ed25519 envelope signature covers those fields;
`files`, `attestation`, `attestation_signature`, and `signature` are excluded from that envelope.
The separately signed attestation binds the sorted per-file digests, source digest, pinned toolchain,
target, and generation ID. The client verifies both signatures, every attested file digest, request
identity, exact base ID, manifest target and ID, file paths, count and sizes, and the pinned builder
toolchain configuration. The result must have a different, non-nil generation ID from its base.

The builder contract requires the returned generation to omit the requested plugin while retaining
all other payloads exactly as recorded by the active generation. HomeKhelper rejects removal while
any installed plugin depends on the target. Before staging, the daemon checks the candidate's
generation signature, exact base payload inventory minus the requested plugin manifest and payload,
and the content hash of every retained payload. Only the newly signed generation is installed; the
base and previous generations remain immutable for rollback. The fixed privileged worker still
verifies the generation signing key and all payload hashes and uses the normal health-gated
activation path.

The API exposes removal only to a CSRF-protected administrator with generation-management access,
requires the explicit `REMOVE PLUGIN <plugin-id>` confirmation, and creates a normal recoverable
generation job. The settings UI disables removal while another installed plugin depends on the
target and shows a rollback warning. An older builder that lacks protocol v4 fails closed; it is
never retried as install/update. The builder service must implement this v4 request before removal
can succeed on that installation. No generation directory is edited or deleted in place.
