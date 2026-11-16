# Security Model

HomeKhelper assumes that plugins have different trust requirements.

## Capability model

Plugins request explicit capabilities.

Examples:

``` text
filesystem.read
filesystem.write
network.client
network.listen
process.spawn
block.devices.read
storage.manage
filesystem.mount
secrets.read
secrets.write
events.publish
events.subscribe
```

Capabilities should be scoped to resources whenever possible.

Example:

``` toml
[capabilities.filesystem]
read = ["/srv/media"]
write = ["/var/lib/homekhelper/apps/example"]
```

## Native plugins

Native plugins may execute privileged code and must be treated
accordingly.

The UI must clearly communicate:

-   publisher;
-   signature status;
-   requested capabilities;
-   native execution status.

Unsigned native plugins are disabled by default in normal security mode.

## WASM plugins

WASM plugins receive only explicitly exposed host functions.

The sandbox is part of the security boundary and must not be bypassed by
convenience APIs.

## Web UI

Plugins currently return bounded JSON component trees; the shell creates their elements from a
fixed allowlist using text nodes. There is no plugin browser runtime or DOM access. The optional
Linux component worker also validates component-tree output; actions still use normal API routes
and centralized authorization.

## Central API authorization

Capability checks for plugins and user authorization checks are enforced at the HomeKhelper API/service boundary.

Every sensitive action is evaluated by the core authorization layer before execution.

Plugins may contribute policy through the supported Policy Provider API, but they do not bypass the core Policy Enforcement Point.

This enables integrations such as Headscale/Tailscale ACL, OIDC group mapping, trusted-device policies, or external authorization engines while preserving centralized enforcement.

See [Authorization Policy Architecture](authorization-policy.md).

## Least privilege

HomeKhelper should eventually combine application-level capabilities
with operating-system isolation mechanisms where practical.

Potential platform mechanisms include:

-   Linux namespaces;
-   seccomp;
-   Linux capabilities;
-   systemd sandboxing;
-   macOS sandbox/service isolation.

These mechanisms are implementation targets, not guarantees until
completed and audited.

## Signing

Plugin and generation signing provides provenance and integrity, not
proof that software is safe.

Users must remain able to use community and local software while
receiving clear trust information.
