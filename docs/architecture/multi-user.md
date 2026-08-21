# Multi-User Model

HomeKhelper is a multi-user platform by design.

Multi-user support is not limited to authentication. Each user may have a different application set, dashboard, navigation layout, file visibility, permissions, widgets, and HomeKhelper capabilities.

Administrators control the boundaries of what each user or group is allowed to access.

## Goals

The multi-user model must support:

- multiple local or SSO-backed users;
- groups and roles;
- per-user and per-group permissions;
- per-user application visibility and access;
- per-user navigation and dashboard layouts;
- administrator-controlled dashboard policies;
- per-user file and share visibility;
- per-user plugin access;
- per-user actions and administrative capabilities;
- personal preferences without exposing unauthorized resources.

## User experience

Two users connected to the same HomeKhelper server may see completely different interfaces.

Example:

```text
Administrator
├── Home
├── Apps
├── Files
├── Storage
├── Network
├── Backups
├── Virtualization
├── Plugins
└── Settings

Family user
├── Home
├── Jellyfin
├── Immich
└── Files

Guest user
├── Home
└── Jellyfin
```

The interface is generated from both:

1. administrator policy;
2. user personalization within the allowed policy.

A user cannot make a hidden or forbidden resource visible by modifying their layout.

## Application access

Applications are first-class permission targets.

Administrators may grant application access to:

- individual users;
- groups;
- roles;
- everyone;
- nobody except administrators.

Example policy:

```text
Jellyfin
  allowed: family, guests

Immich
  allowed: family

Home Assistant
  allowed: adults

Portainer
  allowed: administrators
```

Application permissions may separately control actions such as:

```text
app.view
app.open
app.start
app.stop
app.restart
app.configure
app.logs.read
app.manage
```

A user may therefore be allowed to open Jellyfin without being allowed to restart or configure its container.

## Dashboard policy

The dashboard is personalized per user, but administrators may define constraints.

An administrator may:

- force a widget to be visible;
- make a widget optional;
- hide a widget from selected users/groups;
- define default layouts;
- lock selected dashboard items;
- restrict embedded application views;
- restrict external URL widgets;
- decide which system information is visible.

Example:

```text
Dashboard policy

Storage health
  admins: visible + locked
  users: hidden

Jellyfin
  family: visible by default
  guests: visible + locked

CPU/RAM
  admins: visible
  users: optional
```

## Navigation and tabs

Sidebar/navigation entries are also permission-aware.

Administrators may decide which tabs are available to a user or group.

Examples:

```text
Storage
Network
Backups
Virtualization
Plugins
System Settings
```

may be completely absent from a normal user's interface.

Users may reorder, group, pin, or hide entries only when permitted by policy.

The effective navigation model is:

```text
System capabilities
        │
        ▼
Admin policy
        │
        ▼
User permissions
        │
        ▼
User personalization
        │
        ▼
Rendered navigation
```

## Files and storage visibility

File access must use real authorization rules rather than frontend hiding.

Administrators may expose:

- a user's private home area;
- shared family folders;
- application-specific folders;
- selected datasets;
- selected network shares;
- read-only folders;
- upload-only locations where appropriate.

Example:

```text
/srv/data/
├── family/          family group: read/write
├── photos/          family group: read/write
├── movies/          family + guests: read
├── backups/         admins only
└── private/
    ├── alice/       Alice + admins
    └── bob/         Bob + admins
```

The file manager must only return resources the authenticated user is allowed to access.

Frontend filtering alone is never considered an authorization boundary.

## Widgets

Widgets inherit authorization from the resources they expose.

A widget must not reveal information that the user could not retrieve through the underlying API.

Examples:

- a storage-health widget requires permission to read storage health;
- a backup widget requires access to the selected backup job;
- an application widget requires access to that application;
- an embedded view requires access to the application or URL policy that provides it.

## Embedded application views

Embedded service views are permission-aware.

Administrators may control:

- whether an application may be embedded;
- which users/groups may embed it;
- whether SSO/session forwarding is allowed;
- whether the embedded view is mandatory, optional, or forbidden.

Embedded views must never be used as a workaround around application authorization.

## Plugins

Plugins register their own permission resources and actions with HomeKhelper.

Example:

```text
plugin.storage.zfs.view
plugin.storage.zfs.manage
plugin.tailscale.view
plugin.tailscale.configure
```

HomeKhelper remains responsible for evaluating the authenticated user's authorization before exposing the plugin operation.

Plugins should not invent unrelated user databases unless their underlying external service requires one.

## Roles and groups

The initial model should support:

- users;
- groups;
- roles;
- resource permissions;
- action permissions.

Possible built-in roles may include:

```text
Administrator
Member
Guest
```

These should remain customizable rather than becoming hard-coded assumptions throughout the codebase.

## SSO identity mapping

When an external identity provider is used, HomeKhelper maps external identities and claims to internal users, groups, roles, and policies.

Possible inputs include:

- subject identifier;
- email;
- groups;
- roles;
- custom OIDC claims.

The authorization decision remains local to HomeKhelper unless a future policy provider explicitly changes that model.

## Per-user preferences

Within administrator-defined boundaries, users may customize:

- dashboard layout;
- widget placement;
- navigation ordering;
- pinned applications;
- theme;
- accent color;
- preferred landing page;
- display density;
- selected default folders.

## Landing page

The default landing page is the application-oriented Home dashboard.

Administrators may define defaults per role/group and users may override them when policy allows.

## API enforcement

Every sensitive API request must be authorized server-side.

Conceptually:

```text
Request
  ↓
Authenticated identity
  ↓
Resource
  ↓
Requested action
  ↓
RBAC / policy evaluation
  ↓
allow / deny
```

The same authorization layer is used by:

- Web UI;
- CLI;
- plugin UI;
- WebSocket subscriptions;
- automation;
- external API clients.

## Principle

HomeKhelper must never treat "not shown in the UI" as equivalent to "not accessible".

Visibility is presentation.

Authorization is security.

## External policy integrations

User and group authorization may be enriched by policy-provider plugins.

Examples include:

- Headscale/Tailscale users, devices, tags, and ACL metadata;
- OIDC claims and groups;
- external device-trust systems;
- network location and source attributes.

These integrations do not replace server-side API authorization. They provide additional context or policy decisions to the HomeKhelper policy engine.

An administrator may, for example, map a Tailscale tag to a HomeKhelper group or restrict administrative APIs to trusted tailnet devices.

See [Authorization Policy Architecture](../security/authorization-policy.md).
