# Plugin catalogs and installation status

HomeKhelper can publish and fetch plugin packages from an HTTPS catalog. The catalog format is
hash-only: it does not use a signing authority. Each package entry pins its manifest and payload
hashes and identifies a public GitHub repository and immutable source commit. Before publishing or
fetching, `corec` checks the source manifest and payload against that GitHub commit. This proves
which public source bytes the package contains; it does not prove that the plugin is safe or that a
catalog owner reviewed it.

## Catalog format

The catalog is a bounded JSON document with `format_version`, `generated_at_unix`,
`expires_at_unix`, and `packages`. Each package contains its plugin ID and version, relative paths,
SHA-256 hashes, payload size, public GitHub repository, exact commit, and source paths and hashes.
The publisher rejects duplicate package identities, invalid versions, missing or incompatible
dependencies, unsafe paths and oversized inputs. It writes the catalog and package tree into a new
directory and refuses to replace an existing one.

There is no catalog signature or key-rotation process. HTTPS protects the connection to the
configured catalog host. The referenced source commit and hashes bind package contents to public
GitHub files. An administrator must still choose and trust the catalog URL; installing a plugin
grants that code the capabilities allowed by its manifest and HomeKhelper policy. Native plugins
are privileged trusted code. WASM plugins remain constrained by the declared host capabilities and
runtime limits.

## Publish and fetch packages

Create an unsigned catalog from plugin source manifests already bound to public GitHub commits.
For a checked-out package set, place each manifest and its declared payload in one directory and
run the repository wrapper:

```sh
tools/publish_plugin_catalog.sh \
  --manifest-dir ./plugin-catalog/manifests \
  --output ./dist/plugin-catalog
```

The wrapper sorts manifest paths deterministically, refuses empty input and refuses to replace an
existing snapshot. Set `HOMEKHELPER_COREC` if `corec` is not in `target/release`, `target/debug`, or
`PATH`. It delegates all provenance, GitHub Release digest, dependency and payload checks to
`corec registry-publish`. The output contains `index.json` and immutable package files. This command
only creates a local snapshot; an operator must publish it to static HTTPS hosting with redirects
disabled. Keep each snapshot immutable so configured clients can pin the catalog URL to the full
Git commit that contains it. To fetch a package and all of its declared dependencies:

```sh
corec registry-fetch-closure \
  --index-url https://plugins.example.net/stable/index.json \
  --plugin example.notify \
  --version '^1.2.0' \
  --output ./dist/example-notify
```

The fetcher requires HTTPS except for explicitly enabled loopback test fixtures. It refuses
redirects, keeps package requests on the catalog origin, checks catalog expiry and bounds response
sizes. It validates each package entry, manifest hash, payload hash, and public GitHub source commit
before atomically publishing the fetched package tree. The dependency resolver chooses compatible
stable SemVer versions and rejects missing packages, conflicts, cycles, ambiguous versions and
oversized closures. A private registry CA may be added without disabling normal hostname
verification.

`corec build --plugin-closure ./dist/example-notify` can assemble a local hash-only generation.
Generation manifests record SHA-256 for each payload and are verified before installation. This
CLI can prepare an artifact, but `corec install` also checks every included plugin against its
public GitHub source manifest, immutable commit, and release asset digest before installing it.
Consequently, a locally compiled or hand-written plugin cannot be installed by supplying its own
digest and provenance fields. This CLI path is separate from the server's plugin manager.

## Server installation and release digests

The server API and UI can install, update and remove external plugins when the local builder
client is configured. Before staging a returned generation, the daemon's plugin-builder client
checks each plugin manifest and source commit against public GitHub, then checks the corresponding
GitHub Release asset against the SHA-256 digest returned by GitHub's Releases API and the payload
bytes in the generation. The privileged `homekhelper-buildd` worker verifies the generation's
payload hashes and target before installation; it does not fetch plugin URLs. The browser cannot
supply a trusted digest, source URL, shell command, or generation key.

New plugin candidates must use hash-only generation format v3. Every native or WASM plugin
manifest must record its GitHub repository, immutable source commit, source manifest and payload
paths and digests, and exact release tag and asset. At runtime the daemon checks that provenance
metadata is present and that the GitHub release payload digest equals the plugin payload's entry in
the verified generation hash inventory. The installer verifies that the staged generation bytes
match that inventory before handing the candidate to the privileged worker. A local plugin file or
a hand-written v3 manifest with no matching GitHub release digest is refused. No plugin signing key
or signature authority is required. Legacy v2 generations remain readable for upgrades, but the
plugin manager does not create new v2 candidates.

This path deliberately has no release-signing authority: the catalog is unsigned, and generation
manifests are hash-only. The configured catalog URL pins immutable raw GitHub content at a full
commit SHA. The catalog publisher itself checks source files and Release bytes before publishing
entries. HTTPS and GitHub's API establish where those bytes came from; they do not prove that the
plugin author or code is safe. Administrators must choose a catalog they trust, and plugin
capabilities remain subject to HomeKhelper's central policy.

When a local builder is configured, the admin UI requests
`GET /api/v1/generations/plugins/catalog`. The API requires `generation.manage` and fetches only the
root-configured, full-commit-pinned catalog; it does not accept a URL from the browser. The UI lists
the verified plugin ID/version and shows the source repository, commit, release asset and payload
SHA-256 before submission. It sends the selected exact version to the existing install-job API.
That job still resolves against the pinned catalog and repeats source and GitHub Release digest
checks before staging, so a client cannot install an arbitrary ID/version or substitute its own
catalog.

No plugin package manifests or public plugin catalog are currently published by this repository,
so a fresh HomeKhelper installation cannot yet complete a first-party public plugin installation.
To enable it, publish at least one plugin source repository publicly, tag a release containing the
exact payload asset, add its manifest and payload to a catalog input directory, run the publisher,
and host the resulting immutable snapshot through HTTPS. Then configure the root-owned builder with
that snapshot's full-commit raw GitHub URL and run `client-refresh-catalog`. An operator can already
exercise the same pipeline with a catalog they publish from their own public GitHub repository.
This limitation is distinct from the Debian HomeKhelper release archive: its GitHub Release digest
verifies that archive only.
