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

Create an unsigned catalog from plugin source manifests already bound to public GitHub commits:

```sh
corec registry-publish \
  --plugin ./plugins/example.notify/plugin.json \
  --output ./dist/plugin-catalog
```

The output contains `index.json` and immutable package files. Host it through HTTPS with redirects
disabled. To fetch a package and all of its declared dependencies:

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
local CLI path is separate from the server's plugin manager.

## Server installation and release digests

The server API and UI can install, update and remove external plugins when the local builder
client is configured. Before staging a returned generation, the daemon's plugin-builder client
checks each plugin manifest and source commit against public GitHub, then checks the corresponding
GitHub Release asset against the SHA-256 digest returned by GitHub's Releases API and the payload
bytes in the generation. The privileged `homekhelper-buildd` worker verifies the generation's
payload hashes and target before installation; it does not fetch plugin URLs. The browser cannot
supply a trusted digest, source URL, shell command, or generation key.

This path deliberately has no release-signing authority: the catalog is unsigned, and generation
manifests are hash-only. The configured catalog URL pins immutable raw GitHub content at a full
commit SHA. The catalog publisher itself checks source files and Release bytes before publishing
entries. HTTPS and GitHub's API establish where those bytes came from; they do not prove that the
plugin author or code is safe. Administrators must choose a catalog they trust, and plugin
capabilities remain subject to HomeKhelper's central policy.

No public plugin catalog is currently published by this repository, so a fresh HomeKhelper
installation cannot yet complete a live public plugin installation. An operator can exercise the
pipeline with a catalog published from their own public GitHub repository and a local builder
configured by `packaging/homekhelper-builder-setup.sh`. This limitation is distinct from the
Debian HomeKhelper release archive: its GitHub Release digest verifies that archive only.
