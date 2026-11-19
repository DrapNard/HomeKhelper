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

Compose route edits use `vpn.reverse-proxy.replace_if_unchanged` when no
cross-provider exposure coordinator is installed. Its JSON input must contain
exactly two fields:

```json
{
  "expected": {
    "id": "media-caddy",
    "app_id": "media-app",
    "provider_id": "vpn.reverse-proxy.caddy",
    "hostname": "media.example.test",
    "bind_address": "100.64.0.2",
    "upstream_port": 8096,
    "mode": "vpn_only"
  },
  "next": {
    "id": "media-caddy",
    "app_id": "media-app",
    "provider_id": "vpn.reverse-proxy.caddy",
    "hostname": "media.example.test",
    "bind_address": "100.64.0.2",
    "upstream_port": 8181,
    "mode": "vpn_only"
  }
}
```

`expected: null` means create only if the identifier is unused; `next: null`
means delete only if the stored publication still equals `expected`. At least
one side must contain a publication, and both sides must use the same route ID.
The operation checks `proxy.manage` for that ID, compares and writes in one
SQLite transaction, and rejects stale state without mutation. Replaying an
already committed `next` state is an idempotent success, so a lost response
does not make a retry overwrite another administrator's later edit. When the
`network.external-exposure` coordinator is installed, Compose replaces the full
per-app publication and exposure snapshot through its journaled
`replace_compose_state` operation instead; that path also compensates Caddy,
DNS, NAT, and firewall provider failures.

Before stopping or replacing a workload, Compose should call
`preflight_replace_if_unchanged` with the same object. It requires the same
`proxy.manage` capability and route resource, and verifies the observed state
is still `expected` (or already `next` after an uncertain prior response).
This preflight avoids beginning a disruptive workload update when its route
permission is denied or the plan is already stale; the subsequent CAS remains
the authoritative write because another actor can still change state after
preflight returns.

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
