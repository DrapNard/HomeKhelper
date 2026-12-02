<div align="center">
  <img src="assets/branding/social/homekhelper-social.svg" alt="HomeKhelper — Your home infrastructure, in bloom." width="100%" />

  <h3>Your server. Your services. Your rules.</h3>
  <p>A lightweight, modular platform for self-hosting and personal infrastructure.</p>

  <a href="LICENSE"><img alt="License: AGPL-3.0-or-later" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-B9AFF5?style=flat-square" /></a>
  <img alt="Written in Rust" src="https://img.shields.io/badge/built%20with-Rust-A5CAFA?style=flat-square&logo=rust&logoColor=252535" />
  <img alt="Development stage: pre-alpha" src="https://img.shields.io/badge/stage-pre--alpha-D8B4F4?style=flat-square" />
  <a href="https://github.com/DrapNard/HomeKhelper/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/DrapNard/HomeKhelper?style=flat-square&color=B9AFF5" /></a>

  <p>
    <a href="#experience">Explore</a> ·
    <a href="#features">Features</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#getting-started">Get started</a> ·
    <a href="ROADMAP.md">Roadmap</a>
  </p>
</div>

## A home for your infrastructure

Self-hosting should feel like using your own space, not maintaining a collection of disconnected administration panels.

HomeKhelper brings applications, files, storage, identity and server services together in a unified web experience. It is built around a small Rust daemon and a modular extension system, so your infrastructure can grow without making the core grow with it.

Run only the capabilities you need, keep control over your data, and extend the platform on your own terms.

## Getting started

> [!IMPORTANT]
> HomeKhelper is currently **pre-alpha**. Interfaces and formats may change. The latest published build is [`v0.0.1-alpha.4`](https://github.com/DrapNard/HomeKhelper/releases/tag/v0.0.1-alpha.4); this release remains experimental. Use an isolated development environment and maintain independent backups of important data.

### Install HomeKhelper

For a Debian 13 test server with `/var/lib` already on Btrfs, install the minimal profile from the
latest pre-release:

```bash
curl --proto '=https' --proto-redir '=https' -fsSL \
  https://raw.githubusercontent.com/DrapNard/HomeKhelper/v0.0.1-alpha.4/packaging/bootstrap-linux.sh \
  | sudo bash -s -- --version 0.0.1-alpha.4 --mode binary --profile minimal --enable
```

> [!NOTE]
> Binary mode verifies the archive against the SHA-256 digest returned by GitHub's HTTPS Releases
> API. Source mode installs Rust 1.97.1 in a temporary build account, builds the selected tag,
> installs HomeKhelper, then removes the temporary toolchain and account. Review the
> [bootstrap script](packaging/bootstrap-linux.sh) and [package setup](packaging/linux-package-manager.sh)
> before running them as root.

The bootstrap detects Debian 13, Fedora or Arch and uses `apt`, `dnf` or `pacman` for the required
packages. Debian 13 is the current validation target; Fedora and Arch support in the new bootstrap
is not yet release-qualified. The installer requires Btrfs on `/var/lib` and never formats or
converts a disk. See the [installation guide](packaging/README.md) and
[Linux platform requirements](docs/platforms/linux.md).

### Development

Want to build HomeKhelper from source or contribute? Follow the [development guide](docs/development/getting-started.md).

## Experience

<img src="docs/media/screenshots/home-dashboard.png" alt="HomeKhelper dashboard showing application shortcuts and system widgets" width="100%" />

<div align="center"><sub>A personal dashboard for your applications and server.</sub></div>

<br />

<img src="docs/media/screenshots/apps.png" alt="HomeKhelper application launcher and management interface" width="100%" />

<div align="center"><sub>Manage applications through a shared interface.</sub></div>

### Take a look around

[![HomeKhelper interface tour](docs/media/demos/homekhelper-ui-tour.gif)](docs/media/demos/homekhelper-ui-tour.webm)

[Watch the WebM tour](docs/media/demos/homekhelper-ui-tour.webm) · [Interface media](docs/media/)

<sub>Real development-instance captures with sample applications and files. The tour is assembled from screenshots; it is not a recording of live workload deployment.</sub>

## Features

The following capabilities exist at different stages of implementation and integration testing. See the [implementation status](IMPLEMENTATION_STATUS.md) for precise support boundaries.

| Area | Capabilities |
| :--- | :--- |
| **Applications** | App launcher, Compose workflows, Docker and Podman adapters, catalog foundations and workload management. |
| **Files** | Browser explorer, uploads, downloads, archive support, previews and ACL-checked access. |
| **Storage** | Linux device inventory, Btrfs-managed roots and volumes, snapshots, mounts and LUKS foundations. |
| **Sharing and backup** | SMB, NFS and WebDAV share providers; local and SFTP backup workflows. |
| **Identity** | Local users and groups, resource ACLs, WebAuthn/passkey support and OIDC provider foundations. |
| **Networking** | VPN, DNS and reverse-proxy provider foundations. |
| **Recovery** | Generation staging, health gates, rollback and backup/recovery workflows. |
| **Customization** | Light/dark themes, accent colors, dashboard preferences and plugin UI extensions. |
| **Extensibility** | Rust modules, stable native interfaces, WebAssembly components and declared capabilities. |

## Small by design

HomeKhelper aims to leave your hardware available for the applications you actually want to run.

<div align="center">

| Core daemon memory | Startup time | Compressed web shell |
| :---: | :---: | :---: |
| **19.75 MiB RSS** | **11.38 ms median** | **204,474 bytes gzip** |

</div>

These are the latest measurements recorded in the implementation log, not guarantees for every machine or configuration. Container workloads and optional services consume additional resources. The repository enforces its performance budgets with `make perf`.

[Performance design and targets](docs/architecture/performance.md)

## Architecture

The core is responsible for coordination and shared policy. Feature-specific implementations live outside it, behind explicit interfaces.

```mermaid
flowchart TD
    UI[Web interface] --> API[HTTP / WebSocket API]
    CLI[CLI] --> API
    API --> Core[Rust core daemon]
    Core --> Shared[Identity · ACLs · events · jobs · state]
    Core --> Modules[Modules and plugin runtime]
    Core --> Platform[Platform abstraction]
    Modules --> BuiltIn[Built-in Rust modules]
    Modules --> Native[Trusted native plugins]
    Modules --> WASM[Capability-limited WASM]
    Platform --> Linux[Linux]
    Platform --> Mac[macOS architecture]
```

### A platform, not a monolith

- **Core:** common authorization, lifecycle, configuration, event delivery and persistent state.
- **Modules:** replaceable providers for application management, storage, files and other infrastructure capabilities.
- **Plugins:** versioned native interfaces and WebAssembly execution with bounded resources and declared permissions. The official public plugin catalog is not yet available.
- **Platform adapters:** operating-system-specific integrations without embedding their implementation in generic core libraries.

Applications are managed workloads, not plugins. A plugin extends HomeKhelper itself; an application is a service that HomeKhelper helps you run.

### Security and recoverability

Authorization is enforced by the server, not just the interface. Sensitive operations cross restricted privilege boundaries, and the Linux daemon runs under a dedicated service identity rather than as root.

Core generations use SHA-256 integrity manifests, staged activation and health-gated rollback. On Linux, managed Btrfs storage provides snapshot-based recovery foundations. The release installer verifies assets against GitHub's HTTPS release digest; there is no separate signing authority or independent builder-provenance proof.

[Architecture overview](docs/architecture/overview.md) · [Plugin model](docs/plugins/plugin-model.md) · [Authentication](docs/security/authentication.md) · [Generation system](docs/architecture/core-compiler.md)

## Platform support

| Platform | Current position |
| :--- | :--- |
| **Debian 13 + Btrfs** | Primary single-node installation and validation target; full release qualification is ongoing. |
| **Fedora / Arch Linux** | Package-manager and installer paths are implemented in the current source tree, but have not completed release qualification. Fedora with enforcing SELinux remains blocked pending policy qualification. |
| **macOS + APFS** | Architectural support and partial implementations; currently outside the active release-validation scope. |

## Bloom

<div align="center">
  <img src="assets/branding/logos/bloom.svg" alt="HomeKhelper's four-petal Bloom mark" width="110" />
  <br />
  <img src="assets/branding/logos/homekhelper-horizontal.svg" alt="HomeKhelper wordmark" width="280" />
</div>

Four petals. One connected infrastructure.

Bloom is HomeKhelper's visual language: a soft blue, lavender and mauve identity that adapts to the application's theme. Its motion design reflects real application states rather than simulating activity. The connection indicator already uses Bloom; broader operation-driven animations remain a work in progress.

[Design language](docs/design/bloom.md) · [Brand assets](assets/branding/)

## Documentation

| Learn about | Reference |
| :--- | :--- |
| System design | [Overview](docs/architecture/overview.md) · [Core responsibilities](docs/architecture/core.md) |
| Extensions | [Plugin model](docs/plugins/plugin-model.md) · [Manifest](docs/plugins/manifest.md) · [Web UI](docs/plugins/web-ui.md) |
| Storage and updates | [Filesystem](docs/architecture/filesystem.md) · [Generations](docs/architecture/core-compiler.md) |
| Security | [Authentication and SSO](docs/security/authentication.md) · [Secrets](docs/security/secrets.md) |
| Platforms | [Linux](docs/platforms/linux.md) · [macOS](docs/platforms/macos.md) |
| Development | [Getting started](docs/development/getting-started.md) · [RFCs](rfcs/) · [Performance](docs/architecture/performance.md) |
| Project progress | [Roadmap](ROADMAP.md) · [Implementation status](IMPLEMENTATION_STATUS.md) · [Changelog](CHANGELOG.md) |

## Contributing

HomeKhelper is open source. Feedback, bug reports, documentation improvements and contributions are welcome as the project develops.

```bash
make check  # Lint, formatting, documentation and other checks
make test   # Workspace tests and selected harness tests
make perf   # Performance budget checks
```

See the [contribution guide](CONTRIBUTING.md) for the development process and consult the [roadmap](ROADMAP.md) before proposing a major architectural change.

[Report an issue](https://github.com/DrapNard/HomeKhelper/issues) · [Open a pull request](https://github.com/DrapNard/HomeKhelper/pulls)

## License

HomeKhelper is distributed under the **GNU Affero General Public License v3.0 or later** (`AGPL-3.0-or-later`). See [LICENSE](LICENSE).

---

<div align="center">
  <img src="assets/branding/logos/bloom.svg" alt="Bloom" width="32" />
  <br />
  <strong>Let your infrastructure grow on your own terms.</strong>
  <br />
  <sub>HomeKhelper · Open source · Built with Rust</sub>
</div>
