# HomeKhelper

<p align="center">
  <img src="assets/branding/social/homekhelper-social.svg" alt="HomeKhelper — Your home infrastructure, in bloom." width="100%" />
</p>

<p align="center">
  A modular, open-source home-server platform for managing apps, files, storage and services from one place.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0-or-later" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-8f83e8.svg"></a>
  <img alt="Project stage: pre-alpha" src="https://img.shields.io/badge/stage-pre--alpha-f0c58a.svg">
</p>

HomeKhelper brings everyday home-server administration into one interface while keeping the platform itself small and extensible. A lightweight Rust daemon provides shared services and authorization; modules and plugins add features without turning the daemon into a monolith.

**HomeKhelper is pre-alpha and is not production-ready.** APIs and package formats can change. Installation, recovery and several provider integrations are still being qualified. Do not rely on this project for the only copy of important data.

## What HomeKhelper is for

- Manage self-hosted applications and container workloads.
- Browse and manage files through policy-controlled roots.
- Bring users, groups and resource permissions together in one authorization model.
- Extend the platform through modular Rust and WebAssembly plugins.
- Build toward safe updates with immutable generations, filesystem snapshots and rollback.

HomeKhelper is designed for Linux and macOS. The current installation and operational qualification work prioritizes **single-node Debian 13 with Btrfs**. macOS/APFS support is part of the architecture, but it is not yet a production-support claim.

## Bloom Design Language

The four-petal Bloom mark represents separate modules connected as one personal infrastructure. Its official blue-to-lavender gradient is used for project identity; the application can adapt the same shape to the user's theme and accent color.

See the [Bloom design reference](docs/design/bloom.md) for the mark, palette, motion rules and accessibility requirements.

The repository includes reusable [gradient and monochrome marks](assets/branding/logos/) and a [social preview graphic](assets/branding/social/homekhelper-social.svg). Product screenshots and interaction demos will be added from a running, sanitized build; the social graphic is artwork, not a screenshot of the UI.

## How it is built

```mermaid
flowchart TD
  UI[Web UI] --> API[HTTP / WebSocket API]
  API --> D[Small Rust daemon]
  D --> Core[Shared core services]
  D --> Modules[Optional modules]
  Modules --> Native[Trusted native plugins]
  Modules --> WASM[Capability-limited WASM plugins]
  D --> Platform[Linux / macOS platform adapters]
```

The core owns shared infrastructure such as identity, policy enforcement, plugin lifecycle, events, jobs, configuration and state. Feature providers remain replaceable modules. Apps are workloads managed by the platform; they are not plugins.

## Project status

The repository contains a working development build and foundations for local accounts, groups, central ACL checks, cookie/CSRF sessions, OIDC, app and file workflows, plugin operations, Linux installation and generation management. The exact support level differs by provider and platform; consult the [implementation status](IMPLEMENTATION_STATUS.md) and [roadmap](ROADMAP.md) before relying on a feature.

The Debian installation and update path is being aligned with public GitHub Releases and their published asset digests. Until a release is published and the Debian qualification is complete, this README does not present a one-line production install command.

## Getting started

For source development, use the [development guide](docs/development/getting-started.md). For system installation requirements and recovery details, read the [packaging guide](packaging/README.md) and the [Linux platform guide](docs/platforms/linux.md). Installation requires a managed Btrfs filesystem; the installer must not format or convert a disk for you.

## Documentation

- [Architecture overview](docs/architecture/overview.md)
- [Core responsibilities](docs/architecture/core.md)
- [Plugin model](docs/plugins/plugin-model.md)
- [Plugin manifest](docs/plugins/manifest.md)
- [Web UI plugins](docs/plugins/web-ui.md)
- [Core compiler and generations](docs/architecture/core-compiler.md)
- [Filesystems and snapshots](docs/architecture/filesystem.md)
- [Authentication and SSO](docs/security/authentication.md)
- [Secrets](docs/security/secrets.md)
- [Linux](docs/platforms/linux.md) · [macOS](docs/platforms/macos.md)
- [Performance targets](docs/architecture/performance.md)
- [Roadmap](ROADMAP.md) · [Implementation status](IMPLEMENTATION_STATUS.md)
- [Contributing](CONTRIBUTING.md)

## License

HomeKhelper is licensed under the **GNU Affero General Public License v3.0 or later** (`AGPL-3.0-or-later`). See [LICENSE](LICENSE) and the [full license text](https://www.gnu.org/licenses/agpl-3.0.html).
