# Plugin Web UI

Plugin interfaces are sandboxed and hosted by the HomeKhelper web shell.

## Goals

-   prevent plugins from injecting arbitrary JavaScript into the main
    application;
-   provide a consistent design system;
-   isolate plugin failures;
-   allow plugin pages, widgets, settings, and actions;
-   maintain a stable host/plugin interface.

## Contributions

A plugin may contribute:

-   full pages;
-   dashboard widgets;
-   settings panels;
-   resource actions;
-   dialogs;
-   status indicators.

Example:

``` toml
[[frontend.pages]]
route = "/storage/zfs"
title = "ZFS"
icon = "database"

[[frontend.widgets]]
slot = "dashboard"
component = "pool-health"

[[frontend.actions]]
target = "disk"
id = "create-zfs-pool"
label = "Create ZFS pool"
```

## UI host API

The host should expose controlled primitives such as:

-   buttons;
-   cards;
-   tables;
-   forms;
-   dialogs;
-   charts;
-   navigation;
-   notifications;
-   queries;
-   plugin RPC.

Direct unrestricted DOM access should not be required for normal plugin
development.

## Backend communication

Frontend components communicate with their backend through
authenticated, typed plugin RPC rather than arbitrary private HTTP
endpoints where possible.

WIT / WASM Component Model interfaces are strong candidates for the
stable contract.
