# Authorization Policy Architecture

HomeKhelper enforces authorization centrally at the API and service boundaries while allowing plugins to contribute policy information and external authorization integrations.

The core principle is:

> Plugins may extend authorization policy, but they may not bypass HomeKhelper authorization.

## Enforcement points

Every sensitive operation must pass through a HomeKhelper Policy Enforcement Point (PEP).

Examples include:

- HTTP API requests;
- WebSocket subscriptions;
- plugin RPC calls;
- CLI requests;
- file access;
- application actions;
- dashboard resource queries;
- automation actions;
- administrative operations.

Conceptually:

```text
Request
  ↓
Authentication
  ↓
Policy Enforcement Point
  ↓
Policy Decision
  ↓
allow / deny
```

Frontend visibility is never an authorization boundary.

## Policy Decision Point

The core owns the Policy Decision Point (PDP).

A policy decision evaluates:

```text
subject
resource
action
context
```

Example:

```text
subject:
  user = alice
  groups = [family]
  roles = [member]

resource:
  app = jellyfin

action:
  app.open

context:
  source_ip = 100.64.0.12
  device = alice-macbook
  network = tailnet
```

The result may include:

```text
allow
deny
reason
obligations
effective constraints
```

## Policy sources

The PDP may combine multiple policy sources:

```text
HomeKhelper local policy
        +
SSO / OIDC claims
        +
Plugin-provided policy context
        +
External ACL providers
        ↓
Effective policy
```

HomeKhelper remains responsible for the final decision unless an explicitly configured external policy provider is delegated authority for a specific policy domain.

## Policy provider plugin API

Plugins may implement a `PolicyProvider` interface.

Conceptually:

```rust
trait PolicyProvider {
    async fn enrich_subject(
        &self,
        subject: SubjectContext
    ) -> Result<SubjectContext>;

    async fn evaluate(
        &self,
        request: PolicyRequest
    ) -> Result<PolicyContribution>;
}
```

A policy contribution may:

- add groups;
- add roles;
- add device/network attributes;
- add resource attributes;
- return additional constraints;
- return allow/deny advice;
- return a deny decision when configured as authoritative.

The exact interface will be versioned.

## Policy domains

Providers should declare which domains they influence.

Examples:

```text
identity.groups
network.access
app.visibility
resource.tags
device.trust
share.access
```

This avoids a network ACL plugin unexpectedly controlling unrelated storage administration.

## Headscale / Tailscale integration

A Headscale/Tailscale policy plugin is a primary use case.

When enabled, the built-in bridge resolves a Tailnet source only through the local Tailscale
client's `status --json` output. It is compatible with either the hosted Tailscale control plane
or Headscale because both use that client interface. Resolution is bounded by a short timeout and
a 30-second cache; it does not poll while idle. A missing client, timed-out status call, or unknown
Tailnet source contributes no identity and therefore cannot grant access.

The plugin may expose or consume:

- tailnet identity;
- device identity;
- node tags;
- user ownership;
- groups;
- ACL tags;
- subnet-router state;
- network policy;
- source device/network context.

Example:

```text
Tailscale / Headscale ACL
        ↓
HomeKhelper policy provider
        ↓
subject attributes

user = alice
device = alice-macbook
tags = [tag:family]
network = tailnet
```

HomeKhelper may then apply local rules such as:

```text
if subject.tags contains "tag:family":
    allow app.open on jellyfin

if subject.tags contains "tag:admin":
    allow storage.view

if network != "tailnet":
    deny admin.api
```

## Policy synchronization

Some integrations may synchronize HomeKhelper policy outward instead of only consuming external policy.

For example, a Headscale integration could optionally generate or update network ACL fragments from HomeKhelper groups/resources.

This must be explicit and capability-controlled.

```text
HomeKhelper groups
      ↓
Policy sync plugin
      ↓
Headscale ACL policy
```

Read-only policy integration and write/sync integration are separate capabilities.

Example capabilities:

```text
policy.read
policy.contribute
policy.authoritative
policy.sync.external
network.headscale.acl.read
network.headscale.acl.write
```

## Identity administration

Managing ordinary local accounts and groups is separate from granting administrative authority.
`users.manage` does not by itself allow an operator to create an administrator, promote an account,
or change or remove an administrator account. Those operations also require
`users.roles.manage` on `users`. Both the account-management permission and this protected
permission are checked by the API for state-changing requests.

Membership changes are also checked for indirect privilege grants. Adding a user to a group whose
local allow rules grant account, group, or policy administration requires
`groups.privileged-membership.manage` on that group. This applies to both single membership changes
and whole-user membership replacement. Removing membership from such a group remains available to
an operator authorized to manage that group. Administrator-role subjects continue to be authorized
through the normal central policy evaluation.

## Resource tags

HomeKhelper resources may expose authorization tags.

Examples:

```text
app:jellyfin
  tags = [media, family]

share:photos
  tags = [family, private-data]

plugin:storage.zfs
  tags = [admin-only, storage]
```

Policy providers can use these tags without hard-coding every resource identifier.

## Dynamic context

Policy decisions may use runtime context where appropriate.

Possible attributes:

- source IP;
- network interface;
- Tailscale node ID;
- device identity;
- device tags;
- current authentication method;
- MFA/passkey state;
- time;
- session age;
- local/remote connection;
- plugin-defined attributes.

Sensitive dynamic checks must remain server-side.

## Persistent ACL subjects

The built-in ACL store persists rules for local users, groups, roles, and everyone, plus optional
network-aware subjects:

- `network_login` for a verified network identity;
- `network_node` for a verified node identifier;
- `network_tag` for one verified tag among a request's network tags;
- `context` for an exact trusted context key/value pair.

Missing context never matches a contextual rule. Context is resolved by the daemon or a verified
identity provider; raw caller-controlled headers and request bodies must not populate it. Normal
ACL priority and deny precedence apply to these subjects exactly as they do to local subjects.

## Obligations

A policy provider may return obligations in addition to allow/deny.

Examples:

```text
require_mfa
read_only
hide_secrets
limit_to_paths
require_local_network
require_confirm
```

Example:

```text
allow app.open
but:
  require_mfa = true
```

The PEP must enforce obligations before the operation proceeds.

## External authorization

HomeKhelper may support external policy engines in the future, but they must integrate through the same policy model.

Possible adapters could include:

- OPA-style policy engines;
- Cedar-style policy engines;
- external identity-aware proxies;
- Headscale/Tailscale policy sources.

External policy engines are optional integrations, not required core dependencies.

## Failure behavior

Authorization integrations must fail safely.

Examples:

- if an authoritative external provider is unavailable, protected operations default to deny;
- if a non-authoritative enrichment provider is unavailable, local policy continues without its attributes;
- cached external policy must have explicit expiry rules.

Plugins must declare whether they are:

```text
advisory
enrichment
authoritative
synchronizing
```

## Audit trail

Policy decisions should be auditable.

A security audit event may record:

```text
subject
resource
action
decision
policy providers involved
reason
obligations
timestamp
request/session identifier
```

Sensitive secrets must not be written into audit logs.

## Principle

HomeKhelper authorization is centralized and mandatory.

Plugins can make the policy system more powerful and better connected to external infrastructure, but no plugin may turn an unauthorized API operation into an authorized one by bypassing the Policy Enforcement Point.
