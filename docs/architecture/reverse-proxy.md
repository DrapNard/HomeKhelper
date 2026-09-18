# Reverse Proxy and Published Applications

Reverse proxying is an optional provider capability. It is not part of
`homekhelperd`: when no provider is installed, it consumes no daemon runtime
and the UI does not show publishing controls.

## Exposure modes

The UI presents one unified publication record per application/service. A
record has one local upstream and one or more explicit exposures, so the same
service can safely be published to the VPN and to the Internet at the same
time. Each exposure has its own hostname, bind address, TLS policy, and access
rules; changing the external route cannot silently widen the VPN route, or the
reverse.

The two initial exposure modes are:

- **`vpn_only`:** the listener is bound only to an administrator-selected VPN
  interface/address. It is intended for WireGuard, Tailscale, Headscale, or
  OpenVPN clients. It is still HTTPS; an encrypted tunnel does not justify
  sending browser sessions over plaintext HTTP.
- **`external_tls`:** the listener can be reached from an external network.
  A valid DNS hostname and TLS configuration are mandatory. There is no
  plaintext public HTTP mode. Certificate issuance, DNS, and firewall/NAT
  forwarding remain administrator-controlled infrastructure.

Both modes may target only explicitly configured local application endpoints.
The provider must reject arbitrary URLs, shell fragments, paths, headers, and
unbounded proxy options. It must never turn a route into an ambient SSRF
primitive.

For example, `jellyfin` may have a `vpn_only` route at
`jellyfin.tailnet.example` and an `external_tls` route at
`media.example.net`; both route to the same private local upstream but are
separately auditable and revocable.

## Authorization and identity

Creating, changing, or deleting an exposure requires `proxy.manage` on
`proxy:<publication-id>`. Viewing it requires `proxy.view`. Routing does not
grant access to the application:
HomeKhelper authorization, application authentication, and any Tailnet policy
remain independently enforced.

For HomeKhelper itself, a TLS-terminating proxy is trusted only when the TCP
peer is an exact configured `HOMEKHELPER_TRUSTED_PROXY_IPS` entry. Forwarded
client headers from other peers are ignored. A Tailnet or Headscale address is
policy context, not a replacement for HomeKhelper login.

## Privileged application boundary

The provider persists declarative routes in SQLite, but it may apply them only
through `homekhelper-privileged`. The helper must:

1. validate every route again;
2. render a complete provider-owned configuration atomically;
3. validate the candidate configuration using the fixed proxy binary;
4. reload the named proxy service;
5. restore the old configuration and service state if validation or reload
   fails.

It must not expose arbitrary command execution, arbitrary configuration-file
writes, or arbitrary firewall changes. HomeKhelper does not automatically open
WAN ports, configure NAT, alter DNS records, or acquire a public certificate
without an explicit future provider for those actions.

## Provider selection

`vpn.reverse-proxy.caddy` is the first concrete Linux provider. It accepts only
the validated publication model, renders an isolated include, validates it with
`/usr/bin/caddy`, reloads the named `caddy` service, and rolls back both the
file and live service state if reload fails. The administrator must explicitly
import `/etc/caddy/Caddyfile.d/homekhelper.caddy` from `/etc/caddy/Caddyfile`.
The provider remains absent until Caddy is installed and
`HOMEKHELPER_CADDY_RUNTIME=true` is set with the restricted helper socket.

VPN-only publications use Caddy's internal CA and a private/Tailnet bind. An
external-TLS publication is delegated to Caddy's normal certificate behavior;
it never implies firewall, NAT, DNS, or domain-ownership automation. Nginx and
Traefik adapters can therefore remain independent providers consuming the same
core desired state.
