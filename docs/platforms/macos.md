# macOS Platform

macOS is a first-class HomeKhelper target, not a later compatibility
port.

## Filesystem

APFS is the required filesystem for HomeKhelper-managed system state.

Managed workloads should use separately declared APFS volumes for state,
application data, and each managed application/container. This provides the
same isolation objective as Btrfs subvolumes on Linux, while respecting APFS's
different model. HomeKhelper currently verifies managed APFS paths, but does
not advertise snapshot creation: the public `tmutil localsnapshot` command
creates an unscoped whole-system-volume snapshot and cannot safely represent a
managed workload snapshot. Creation, deletion, and rollback remain unsupported
until public, reviewed APIs provide the required managed-volume semantics.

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

The packaged launch daemon has no unlocked interactive login Keychain. It explicitly
selects `HOMEKHELPER_SECRET_BACKEND=encrypted-vault` in its launchd configuration.
The vault and its local encryption key remain in the daemon's owner-private state
directory; this is an encrypted local fallback, not TPM-backed or hardware-bound
protection. Keychain failures never trigger an implicit plaintext or vault downgrade.

## Virtualization

KVM/VFIO plugins are Linux-only.

`virtualization.macos` is an opt-in capability-discovery module for Apple's documented
Virtualization framework. It deliberately does not claim VM creation, deletion, or lifecycle
support until those operations have a typed, reviewed macOS provider.

A macOS virtualization plugin may instead integrate with Apple's
Virtualization.framework where the required functionality is available.

## Apple Container runtime

`containers.apple` is an opt-in compile-time plugin for Apple's
[Container](https://github.com/apple/container) runtime. It is registered only
on macOS when `HOMEKHELPER_APPLE_CONTAINER_RUNTIME=true` is set. The plugin
lists, starts, and stops existing workloads on demand; it does not start a
background poller, install software, or automatically start the Container
system service.

Apple documents Container as requiring Apple Silicon and macOS 26. The runtime
must therefore be installed and initialized by the administrator before it is
enabled in HomeKhelper. Calls use the documented `/usr/local/bin/container`
binary with fixed argument shapes and validated container IDs. Authorization
continues to be enforced by HomeKhelper capabilities (`containers.view` and
`containers.manage`) before the plugin is invoked.

After installing Container and starting its service with `container system start`, add the
following entry to the `EnvironmentVariables` dictionary in the reviewed launchd plist, then
reload the daemon. It is deliberately absent from the shipped template:

```xml
<key>HOMEKHELPER_APPLE_CONTAINER_RUNTIME</key>
<string>true</string>
```

The plugin remains absent if either this explicit opt-in or the fixed Container executable is
missing.

This adapter has unit coverage but has not yet been validated on supported
Apple hardware; it is not a production-support claim.

On a disposable HomeKhelper installation with the runtime already enabled and a local test
administrator, the repository includes a real browser/API verification for the complete
pull/deploy/network/stack/remove flow:

```bash
HOMEKHELPER_APPLE_CONTAINER_E2E=true \
HOMEKHELPER_UI_PASSWORD='temporary test password' \
HOMEKHELPER_UI_CONTAINER_IMAGE='registry.example/service@sha256:<64-hex-digest>' \
tools/apple_container_ui_e2e.sh
```

It refuses to run below macOS 26, requires the documented fixed Container executable, and removes
its temporary workload and network. It does not format disks or alter host network configuration.

## Feature discovery

The UI must hide or clearly mark functionality that cannot exist on the
current platform.

HomeKhelper should not expose a Linux-only action and wait until
execution to tell a macOS user that it is unsupported.
