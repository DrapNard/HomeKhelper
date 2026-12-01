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

The HomeKhelper UI currently **does not install, update or remove external plugins**. The API
reports installation unavailable, the daemon controller is not wired to a plugin builder, and
`corec builder-serve` returns HTTP 503 for build requests. The server-side installation path stays
disabled because the old remote builder could return generated payloads whose hashes were supplied
by that same builder. Checking those self-reported hashes is not enough to prove the generated
plugin payload matches the public source package.

The Debian installer does verify the HomeKhelper release archive against the SHA-256 digest
advertised by the GitHub Releases API. That digest does not cover plugin registry entries or
builder-generated generations. No official plugin catalog or plugin package release assets are
published in this repository yet, so the installer digest cannot safely enable plugin installs.

To enable the UI path, a future implementation must obtain catalog and payload bytes from a
defined public GitHub provenance source, verify the published asset digest before parsing, bind the
selected plugin and complete dependency closure to exact source commits and payload hashes, verify
the resulting generation against the active base, and only then hand it to the existing
health-gated activation/rollback worker. It must not restore the retired external signing-key
authority or accept a digest supplied by the browser. Until that implementation and a real public
catalog exist, the server must keep installation disabled rather than advertise an unusable
marketplace.
