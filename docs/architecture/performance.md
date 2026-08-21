# Performance and Resource Budget

HomeKhelper is designed to be fast and extremely lightweight. Resource usage is an architectural constraint, not a cleanup task for a later release.

## Core targets

Initial targets for the core daemon are:

| Metric | Target |
| --- | ---: |
| Idle daemon RSS | < 50 MiB |
| Core startup to healthy API | < 500 ms |
| Idle CPU with no work | approximately 0%, target < 0.5% |
| Initial web shell payload | < 500 KiB compressed |
| Disabled plugin runtime cost | effectively zero |

These are targets rather than stable-release guarantees during pre-alpha. CI also uses slightly wider hard limits on shared runners to detect major regressions without becoming unnecessarily flaky.

## Zero-work idle rule

When HomeKhelper has nothing to do, it should do almost nothing.

The core must not continuously poll CPU, memory, storage, network, or plugin state merely because those metrics can be displayed in the UI.

Collectors should be:

- event-driven when the operating system exposes events;
- demand-driven while there are active subscribers;
- scheduler-driven at the lowest useful frequency for periodic work.

Example:

```text
No dashboard clients
        ↓
No live metrics subscribers
        ↓
No core metrics polling loop
```

## Runtime model

`homekhelperd` initially uses a Tokio current-thread runtime. The administration API and orchestration core do not justify an idle worker pool.

Heavy or blocking work must not be performed directly on the core executor. Modules should use the appropriate isolation mechanism:

- external native process;
- on-demand WASM execution;
- explicit blocking worker when unavoidable;
- operating-system service;
- runtime-specific worker owned by the plugin.

A plugin must not make the core runtime permanently expensive simply because it was installed.

## Plugins

Expected behavior:

```text
Plugin disabled
→ no runtime memory/CPU cost

Scheduled WASM integration
→ load → execute → unload

Plugin UI not visible
→ custom UI module not loaded

No event subscribers
→ no live event consumer work
```

Always-running plugins are acceptable only when their function inherently requires it, such as a network service or runtime supervisor.

## Dependency policy

Core dependencies must be justified.

Prefer:

- Rust standard library primitives where sufficient;
- narrow crate feature sets;
- small bounded queues;
- lazy allocation;
- compact persistent state;
- one shared subsystem instead of multiple overlapping frameworks.

Avoid adding a database server, Redis, Node.js runtime, Python runtime, or other permanent service to the mandatory core.

## State database

SQLite is intentionally used in-process. The bootstrap configures a small cache and WAL mode to keep state reliable without requiring another daemon.

Live hardware state is not duplicated into SQLite as an authoritative copy.

## Web UI

The HomeKhelper shell must remain small and application-first.

Rules:

- no periodic refresh loop by default;
- fetch initial data once;
- use event streams for changes;
- lazy-load plugin UI;
- do not download a plugin's full custom UI just to render a simple declarative widget;
- avoid large frontend frameworks or dependencies without measurable benefit.

Simple plugin UI should be rendered from HomeKhelper's declarative UI model and require no plugin-specific frontend bundle.

## CI budget

`tools/perf_budget.py` starts a release daemon, waits for the health API, and on Linux reads its resident memory directly from `/proc`.

Run locally after building a release daemon:

```bash
cargo build --release -p homekhelperd
python3 tools/perf_budget.py --enforce
```

CI reports the strict architectural targets and fails only when the wider pre-alpha hard limits are exceeded.

The hard limits should converge toward the targets as measurements become stable across supported hardware and runners.

## Regression rule

A change that materially increases idle memory, startup latency, binary size, background wakeups, or frontend payload must be justified in review.

Features that are not used should not impose a meaningful steady-state cost.
