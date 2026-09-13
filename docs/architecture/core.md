# HomeKhelper Core

The core should remain deliberately small.

## Required subsystems

### Plugin manager

Responsibilities:

-   discover installed plugins;
-   resolve plugin metadata;
-   enable and disable plugins;
-   validate dependencies;
-   validate platform compatibility;
-   enforce lifecycle state;
-   supervise external plugin processes;
-   expose plugin health.

### Plugin runtime

HomeKhelper supports three backend extension classes:

1.  **Compile-time Rust modules** --- compiled into `homekhelperd`.
2.  **Trusted native plugins** --- dynamically installed privileged
    extensions using a stable boundary.
3.  **Sandboxed WASM plugins** --- portable extensions with
    capability-limited host APIs.

All plugin classes may provide a WASM web UI.

### Event bus

The event bus provides typed or schema-defined asynchronous events.

Examples:

``` text
storage.device.added
storage.smart.warning
container.started
container.crashed
backup.completed
backup.failed
system.update.available
generation.rollback
```

Publishers do not need to know their consumers.

### Service registry and RPC

Plugins can expose services to other plugins through a versioned
interface rather than depending on implementation crates.

Conceptually:

``` rust
let storage = ctx.services().get::<StorageService>().await?;
```

For isolated plugins, the same logical API is transported through
IPC/RPC.

### Scheduler

The current scheduler foundation provides persisted, bounded one-shot jobs, cancellation, atomic
claiming, and an event-driven wait-until-next-job primitive. It starts no worker or polling loop
by itself; the module that owns a job is responsible for execution after claiming it.

Recurring jobs, retries, progress reporting, timeouts, and missed-run semantics are deliberately
not advertised yet. They need explicit policy and time-zone behavior rather than an implicit
background timer.

Plugins should reuse it for backups, scrubs, indexing, updates, health
checks, and synchronization.

### Configuration

Configuration must support:

-   typed schemas;
-   defaults;
-   validation;
-   plugin-specific namespaces;
-   migrations;
-   UI-generated configuration;
-   advanced declarative configuration.

Normal users should not need to edit configuration files manually.

### State

SQLite is the initial preferred state database for:

-   users;
-   sessions;
-   plugin state;
-   settings;
-   jobs;
-   lightweight history;
-   generation metadata.

The operating system remains the source of truth for live hardware and
runtime state.

### Multi-user policy engine

The core includes the shared user/group/role policy model used by the web UI, CLI, plugins, applications, files, dashboards, and API.

It evaluates resource/action permissions server-side and provides the effective policy used to build each user's visible HomeKhelper environment.

The core also exposes a versioned Policy Provider API so plugins can contribute identity, device, network, and ACL context. This is intended for integrations such as Headscale/Tailscale ACL, OIDC groups, trusted-device systems, and optional external policy engines.

All final enforcement remains at HomeKhelper API/service boundaries.


### API gateway

The gateway owns:

-   authentication;
-   authorization;
-   API versioning;
-   plugin route registration;
-   HTTP APIs;
-   WebSocket/SSE event streams;
-   request tracing.

### Logging and diagnostics

The core provides structured logs, per-plugin log streams, tracing,
health information, and exportable diagnostic bundles.

### Generation manager

The generation manager installs and activates complete, coherent
HomeKhelper generations. It integrates with SnapshotFS for safe
activation and rollback.
