# Roadmap

HomeKhelper remains pre-alpha. This document records major planned work that is not represented
as a shipped capability elsewhere in the repository.

## Federated nodes

Introduce an optional `nodes.core` service for HomeKhelper instances that cooperate across
machines. It must remain absent from a minimal installation and must not turn the daemon into a
permanent high-overhead cluster runtime.

- Node identity and enrollment: per-node signing keys, bounded single-use enrollment tokens,
  mutual TLS, revocation, audit records, and explicit administrator approval.
- Mesh mode: no master/slave role. Each node owns its local dashboard, local resources, and local
  policy rules; peers exchange only explicitly shared resources and signed discovery metadata.
- Controller mode: one administrator-designated controller distributes signed policy/resource
  assignments to enrolled workers. Workers must authenticate the controller, retain a bounded
  last-known valid assignment, and fail closed for commands that cannot be authorized locally.
- Client locality: a client may select its nearest authorized node only after the central policy
  has approved the requested resource on that specific node. Geographic or network proximity is
  routing metadata, never an authorization bypass.
- Conflict and availability semantics must be specified before state replication is implemented;
  SQLite databases are not to be synchronized as opaque files.

## Optional network transports

Node connectivity is separate from node policy. It will be supplied by optional, independently
enabled plugins rather than the core daemon:

- `network.wireguard` for administrator-managed WireGuard peers and routes;
- `network.openvpn` for environments that require OpenVPN compatibility;
- `network.tailnet-policy` for Tailscale/Headscale identity enrichment and ACL context.

Tailscale/Headscale remains optional and does not become a required control plane. None of these
transports grants filesystem, share, app, or administrative access by itself; every request must
continue through HomeKhelper's centralized authorization boundary.
