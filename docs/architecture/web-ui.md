# Web UI Architecture

HomeKhelper's web interface is designed as an application-first home screen rather than a traditional administration panel.

Users should normally land directly on their applications and useful widgets.

## Home screen

The default Home view is a customizable grid containing:

- application shortcuts;
- system widgets;
- plugin widgets;
- file/folder shortcuts;
- actions;
- embedded service views;
- user-defined groups and spacers.

Example:

```text
┌─────────────────────────────────────────────────────┐
│ HomeKhelper                                Search ⚙ │
├──────────┬──────────────────────────────────────────┤
│ Home     │ [ Jellyfin ] [ Immich ] [ Nextcloud ]   │
│ Files    │                                          │
│ Media    │ [ CPU ] [ RAM ] [ Storage ]              │
│ Server   │                                          │
│          │ [ Backup Status ] [ Home Assistant ]     │
└──────────┴──────────────────────────────────────────┘
```

## Application presentation

Applications may support multiple presentation modes:

- icon/shortcut;
- widget;
- embedded view.

Embedded views are supported but should only be recommended when the underlying application works safely and correctly inside the HomeKhelper shell.

Applications can advertise a recommended mode.

## Customizable navigation

The side navigation is user-customizable within administrator policy.

Users may be allowed to:

- reorder tabs;
- hide optional tabs;
- create groups;
- pin applications;
- pin plugin pages;
- choose icons and labels;
- create shortcuts.

Example:

```text
Home

Media
├── Jellyfin
├── Immich
└── Downloads

Server
├── Storage
├── Backup
└── Network
```

The navigation model is permission-aware and multi-user.

## Plugin UI development

Plugin development must not require a separate frontend project for normal use cases.

HomeKhelper supports three UI complexity levels.

### Level 1 — Declarative UI

The plugin registers settings, actions, status values, and widgets.

HomeKhelper renders them using the central design system.

A simple plugin may require zero frontend code.

Conceptual example:

```rust
ui.page("DDNS")
    .status("State", "Connected")
    .field("Hostname", text())
    .field("Enabled", toggle())
    .action("Update now");
```

### Level 2 — HomeKhelper component UI

Plugins can build richer interfaces using the HomeKhelper UI SDK.

Conceptual example:

```rust
column![
    card![
        heading!("Tailscale"),
        status_badge!("Connected"),
        button!("Reconnect")
    ]
]
```

The host still controls rendering and styling.

### Level 3 — Custom WASM UI

A separately installed arbitrary custom UI module is not implemented. WASM package manifests can
declare bounded pages, workspace pages, and widgets; ABI v3 operations can return a typed component
tree built with the guest SDK. The shell validates the tree against a fixed component allowlist
and renders it with HomeKhelper components. Contributions follow the plugin's install/enable/
disable/remove lifecycle. Plugins cannot provide browser JavaScript, HTML, CSS, external URLs, or
DOM access.

## Central design system

The shell owns the visual language.

Core components include:

```text
Button
Input
Select
Card
Table
Tabs
Dialog
Drawer
Toast
Badge
Chart
Progress
Code
Terminal
```

Plugins should use design tokens instead of arbitrary global CSS.

## UI contributions

Plugins may contribute:

- pages;
- dashboard widgets;
- settings panels;
- resource actions;
- context menu actions;
- status indicators.

## Widgets

Widgets should support standard sizes such as:

```text
small
medium
large
wide
```

The shell handles responsive layout and breakpoints.

A plugin should not need to implement its own responsive grid.

## Responsive behavior

Desktop:
- sidebar;
- multi-column grid.

Tablet:
- compact sidebar;
- adaptive grid.

Mobile:
- compact or bottom navigation;
- stacked widgets;
- touch-friendly controls.

## Multi-user UI

Dashboard layout, pinned apps, navigation, and preferences are stored per user.

The administrator defines the maximum allowed surface; the user personalizes within it.

See [Multi-User Model](multi-user.md).

## Backend communication

The shell uses:

- HTTP for initial state and CRUD;
- WebSocket/SSE for live events, metrics, logs, and progress;
- typed plugin RPC for plugin UI/backend communication.

## Design goals

The UI should be:

- simple;
- practical;
- attractive;
- fast;
- customizable;
- accessible;
- consistent across plugins.

Frequently used functionality should normally be reachable in one or two interactions.
