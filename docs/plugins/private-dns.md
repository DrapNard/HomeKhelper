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
| `dns.core` records | `dns.cloudflare` | Synchronizes records in one explicitly configured Cloudflare zone. | Optional; configured by the three `HOMEKHELPER_DNS_CLOUDFLARE_*` settings. This is an explicit remote API operation, not an automatic reaction to editing `dns.core`. See [Cloudflare DNS](cloudflare-dns.md) for token, ownership, limits, and partial-failure behavior. |

`dns.dnsmasq` does not consume `vpn.dns`. Unbound cannot determine which VPN transport carried a
query, so it applies only `any` assignments; it deliberately excludes `tailnet`, `wireguard`, and
`openvpn` assignments from its global local resolver configuration. WireGuard and OpenVPN
assignments are delivered only by their explicitly invoked tunnel provider operations; an `upsert`
does not change a live tunnel or resolver. Tailnet assignments are delivered separately by the
explicit `vpn.dns.apply_tailscale` operation when its provider is configured; this updates the
Tailscale control plane and does not configure Headscale.

The `vpn.dns` list reports `delivery_last_applied_matches_intent` for WireGuard and OpenVPN when
the provider's last successful apply matches the current assignment. It deliberately leaves
`delivery_applied` false because `vpn.dns` does not probe whether the tunnel is currently active.
Stopping a managed WireGuard interface or OpenVPN client clears that last-applied marker.

## Validation and rollback

The dnsmasq and Unbound providers send typed snapshots through the restricted privileged helper.
The helper rejects requests unless the administrator-owned main configuration includes the exact
HomeKhelper include. It renders only supported records and rules, validates a temporary file
before publication, and atomically replaces the generated include. If the service reload fails,
the helper restores the previous include and retries the reload against that restored file. A
failed rollback reload is reported as an error; inspect the service and include before retrying.

No provider is enabled merely because its package is present. With no provider configured,
`dns.core` and `vpn.dns` remain inert and safe to use as policy stores.
