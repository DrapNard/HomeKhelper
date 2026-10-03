# Linux Platform

Linux is a first-class HomeKhelper target.

## Required filesystem

Official installations use Btrfs for HomeKhelper-managed system state.

## Platform backend

The Linux platform implementation may provide abstractions backed by:

-   systemd;
-   udev;
-   netlink;
-   mount APIs;
-   Linux namespaces;
-   cgroups;
-   TPM2;
-   Linux networking APIs.

Plugins should prefer HomeKhelper platform services over shelling out to
system utilities when a stable service exists.

## Secrets

Preferred order:

1.  TPM2-backed master-key protection;
2.  encrypted vault fallback.

## Optional Linux-only plugins

Examples:

-   KVM/QEMU virtualization;
-   VFIO;
-   Linux-specific container runtimes;
-   Linux storage stacks.

Platform-specific functionality must never leak into the cross-platform
core API without capability discovery.

### Docker

`containers.docker` is disabled by default. It is registered only when all of
the following are true:

- `HOMEKHELPER_DOCKER_RUNTIME=true`;
- `HOMEKHELPER_PRIVILEGED_SOCKET` points to the restricted HomeKhelper helper;
- `/usr/bin/docker` exists on the host.

`containers.podman` follows the same rule with `HOMEKHELPER_PODMAN_RUNTIME=true`, a configured
privileged helper socket, and the fixed `/usr/bin/podman` executable. Neither runtime is exposed
when disabled or absent. Both send only typed `list`, `start`, `stop`, and `restart` requests to
the helper; they never forward arbitrary runtime arguments.

For a systemd installation, use a local drop-in rather than editing the
packaged unit:

```ini
[Service]
Environment=HOMEKHELPER_DOCKER_RUNTIME=true
```

Then run `systemctl daemon-reload && systemctl restart homekhelperd`. The
plugin communicates only with the typed HomeKhelper helper protocol; it never
gets a Docker socket or an arbitrary-command interface. Central policy still
controls `containers.view` and `containers.manage` per container resource.
If Docker is uninstalled or the option is disabled, the plugin is absent from
API discovery and the web UI.

### Controlled power actions

Server power actions are intentionally unavailable by default. On Linux, an administrator may
opt in with a systemd drop-in only after the restricted helper is operational:

```ini
[Service]
Environment=HOMEKHELPER_POWER_RUNTIME=true
```

The daemon exposes separate `power.shutdown` and `power.reboot` capabilities. The API checks
central policy before the typed helper request, and the helper independently requires the exact
action-specific confirmation text before invoking its fixed `systemctl poweroff --no-wall` or
`systemctl reboot --no-wall` action. There is no arbitrary command, suspend, or shell endpoint.
On unsupported platforms the configuration is refused rather than exposing a non-functional
control.
