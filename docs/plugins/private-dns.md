# Private DNS intent and providers

`dns.core` and `vpn.dns` store desired state. Creating or editing an intent does not change a
resolver, VPN server/client, router, or public DNS zone. Applying an intent is a separate,
explicit provider operation.

## Current application paths

| Intent | Provider | What `apply` does | Scope and limits |
| --- | --- | --- | --- |
| `dns.core` records and `dns.filter` rules | `dns.dnsmasq` | Replaces the HomeKhelper-owned dnsmasq include, validates it, then reloads dnsmasq. | Linux only; enabled with `HOMEKHELPER_DNSMASQ_RUNTIME=true`, the privileged helper socket, and an installed dnsmasq. The administrator must configure dnsmasq to include `/etc/dnsmasq.d/homekhelper.conf`. The base resolver configuration and upstreams remain administrator-owned. |
| `dns.core` records, `dns.filter` rules, and `vpn.dns` assignments with transport `any` | `dns.unbound` | Replaces the HomeKhelper-owned Unbound include, validates it, then reloads Unbound. | Linux only; enabled with `HOMEKHELPER_UNBOUND_RUNTIME=true`, the privileged helper socket, and Unbound. The administrator must explicitly include `/etc/unbound/unbound.conf.d/homekhelper.conf`. The base configuration, listeners, access controls, root hints, and DNSSEC policy remain administrator-owned. |
| `vpn.dns` assignments with transport `wireguard` and an exact interface binding | `vpn.wireguard` | Includes the assignment's resolvers and split-DNS route domains in that interface's typed apply request. The privileged helper applies them to that WireGuard link with `resolvectl`. | Linux only; requires a helper-owned interface and systemd-resolved. Explicitly run `vpn.wireguard.apply_plan` after creating, editing, or removing assignments. Stopping the interface reverts its per-link resolver settings. |
| `vpn.dns` assignments with transport `openvpn` and an exact client binding | `vpn.openvpn` | `apply_client_dns` applies only the assignments bound to that client, using its deterministic helper-owned tunnel link and `resolvectl`. | Linux only; requires an active helper-owned client tunnel and systemd-resolved. Explicitly run `vpn.openvpn.apply_client_dns` after creating, editing, or removing assignments. Stopping the client clears its per-link resolver settings. |
| `vpn.dns` assignments with transport `tailnet` | `vpn.dns` local Tailnet provider | `apply_tailnet_local` applies all stored Tailnet assignments to the fixed `tailscale0` link through the privileged helper; `clear_tailnet_local` restores the exact prior resolver/domain snapshot. | Linux only; requires a running local Tailscale identity, a matching Tailnet address on the active `tailscale0` link, systemd-resolved, and the privileged helper. Explicitly run `vpn.dns.apply_tailnet_local` after creating or editing assignments. After removing the final assignment, run `vpn.dns.clear_tailnet_local`. It never changes global resolver settings or Tailscale/Headscale control-plane DNS. If the Tailnet identity or managed link DNS changed, clear fails closed and preserves the ownership record for manual recovery. |
| `dns.core` records | `dns.cloudflare` | Synchronizes records in one explicitly configured Cloudflare zone. | Optional; configure it from **Network & access → Public DNS** after placing its token in SecretStore. Synchronization remains an explicit operation, not an automatic reaction to editing `dns.core`. See [Cloudflare DNS](cloudflare-dns.md) for setup, ownership, limits, and partial-failure behavior. |

`dns.dnsmasq` does not consume `vpn.dns`. Unbound cannot determine which VPN transport carried a
query, so it applies only `any` assignments; it deliberately excludes `tailnet`, `wireguard`, and
`openvpn` assignments from its global local resolver configuration. WireGuard and OpenVPN
assignments are delivered only by their explicitly invoked tunnel provider operations; an `upsert`
does not change a live tunnel or resolver. Tailnet assignments have two separate explicit paths:
`vpn.dns.apply_tailnet_local` applies to this Linux host's verified `tailscale0` link, while
`vpn.dns.apply_tailscale` changes the configured Tailscale control plane. The latter does not
configure Headscale and is not required for local link DNS.

The `vpn.dns` list reports `delivery_last_applied_matches_intent` when the provider's last
successful apply matches the current assignment. It deliberately leaves `delivery_applied` false
for local Tailnet, WireGuard, and OpenVPN delivery because `vpn.dns` does not probe whether the
interface is currently active. Stopping a managed WireGuard interface or OpenVPN client clears
that last-applied marker. Tailnet local clear removes its marker only after the helper restores the
captured resolver state. Local Tailnet apply and clear write an SQLite transition marker before
calling the helper. A failed helper call restores the prior marker set; a failed final state update
uses the helper's persisted snapshot for compensation and leaves a recovery marker if compensation
also fails. The list then reports `tailnet_local_recovery_required` instead of claiming a completed
apply. Removing a Tailnet assignment keeps its last marker until explicit local clear or a
successful apply of the remaining assignments.

## Validation and rollback

The dnsmasq and Unbound providers send typed snapshots through the restricted privileged helper.
The helper rejects requests unless the administrator-owned main configuration includes the exact
HomeKhelper include. It renders only supported records and rules, validates a temporary file
before publication, and atomically replaces the generated include. If the service reload fails,
the helper restores the previous include and retries the reload against that restored file. A
failed rollback reload is reported as an error; inspect the service and include before retrying.

For local Tailnet split DNS, the helper accepts no interface name. It verifies that `tailscale
status --json` reports a running local identity and that one of that identity's Tailnet addresses
is assigned to the active `tailscale0` link. It snapshots the existing link DNS and route domains
in root-owned mode-0600 state, then applies only to `tailscale0` with fixed `resolvectl` calls.
Reapply and clear require the current link settings to still match HomeKhelper's last applied
snapshot. Clear restores the exact pre-apply values; external changes or a changed Tailnet identity
leave the record intact and require manual review. The helper does not update global resolver
configuration or the Tailnet control plane.

No provider is enabled merely because its package is present. With no provider configured,
`dns.core` and `vpn.dns` remain inert and safe to use as policy stores.
