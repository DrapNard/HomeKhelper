# macOS Platform

macOS is a first-class HomeKhelper target, not a later compatibility
port.

## Filesystem

APFS is the required filesystem for HomeKhelper-managed system state.

## Platform backend

The macOS implementation may use native frameworks and services such as:

-   launchd;
-   Disk Arbitration;
-   IOKit;
-   SystemConfiguration;
-   Security.framework / Keychain;
-   APFS facilities.

The exact APIs will be selected during implementation and may vary by
supported macOS release.

## Secrets

HomeKhelper uses Keychain as the preferred SecretStore backend.

## Virtualization

KVM/VFIO plugins are Linux-only.

A macOS virtualization plugin may instead integrate with Apple's
Virtualization.framework where the required functionality is available.

## Feature discovery

The UI must hide or clearly mark functionality that cannot exist on the
current platform.

HomeKhelper should not expose a Linux-only action and wait until
execution to tell a macOS user that it is unsupported.
