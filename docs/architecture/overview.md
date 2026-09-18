# Architecture Overview

## Goals

HomeKhelper provides a common platform for building a home server
without requiring every feature to live inside one privileged daemon.

The architecture separates:

1.  a minimal trusted core;
2.  platform abstractions;
3.  system modules and plugins;
4.  application runtimes;
5.  a sandboxed extensible web interface;
6.  build and update tooling.

## Core boundary

The core is responsible for infrastructure shared by all extensions:

-   plugin discovery and lifecycle;
-   capability enforcement;
-   event distribution;
-   service/RPC registration;
-   authentication and authorization;
-   secret storage;
-   configuration and schema migrations;
-   state storage;
-   job scheduling;
-   API routing;
-   platform primitives;
-   filesystem snapshot primitives;
-   generation activation and rollback;
-   logging, diagnostics, and supervision.

The core is **not** responsible for implementing Docker, Podman, SMB,
NFS, ZFS, RAID management, QEMU, KVM, Apple Virtualization.framework,
cloud backup providers, media servers, AI services, or remote-access
products.

## Service layout

``` text
Web / CLI
   │
   ▼
HomeKhelper API
   │
   ├── Identity
   ├── Plugin Manager
   ├── Event Bus
   ├── Service Registry
   ├── Scheduler
   ├── Secret Store
   ├── State Store
   ├── SnapshotFS
   ├── vpn.core (policy and shared VPN resources)
   │   ├── vpn.tailnet
   │   ├── vpn.wireguard
   │   ├── vpn.openvpn
   │   ├── vpn.dns
   │   └── vpn.reverse-proxy providers (Caddy, Traefik, ...)
   ├── dns.core (zone and record policy)
   └── Platform API
            │
            ├── Linux backend
            └── macOS backend
```

## Apps are not plugins

A **plugin** extends HomeKhelper itself.

Examples:

-   Docker runtime support;
-   SMB sharing;
-   ZFS management;
-   Tailscale integration;
-   QEMU/KVM support.

An **app** is a workload managed through a runtime plugin.

Examples:

-   Jellyfin;
-   Immich;
-   Nextcloud;
-   Home Assistant;
-   a Minecraft server.

This distinction allows the application model to remain
runtime-independent.

``` text
App Manager
   │
   ├── Docker runtime plugin
   ├── Podman runtime plugin
   ├── Native runtime plugin
   └── VM runtime plugin
```

## Cross-platform rule

Plugins should use HomeKhelper platform services whenever an appropriate
abstraction exists instead of invoking platform-specific commands
directly.

Platform-specific plugins are allowed and must declare their
compatibility explicitly.
