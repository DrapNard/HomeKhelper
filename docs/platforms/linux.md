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
