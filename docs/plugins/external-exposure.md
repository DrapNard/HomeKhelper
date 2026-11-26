# External exposure

External exposure coordinates one reviewed DNS record, reverse-proxy route, and optional PCP
mapping. It is disabled until a public DNS provider is selected with
`HOMEKHELPER_EXTERNAL_DNS_PROVIDER`; the default NAT mode only shows the exact TCP 443 forwarding
intent for manual router setup.

The configured DNS adapter must be installed and implement `dns.public.publish`. The current
optional adapter is `dns.cloudflare`. Caddy and Traefik are supported as reverse-proxy adapters.
The coordinator validates and authorizes the DNS core, selected public DNS adapter, reverse-proxy
core, and proxy adapter before applying changes. If `HOMEKHELPER_EXTERNAL_NAT=pcp` is configured,
it also validates the complete desired mapping set before the Compose workload changes.

For a new Compose publication, preflight receives both the exposure intent and proposed proxy
route, so it can validate schemas, provider availability, ACLs, and firewall readiness without
requiring the route to be installed. Preflight does not publish DNS, apply a proxy route, create a
PCP mapping, or change the host firewall. Compose creates the upstream workload first, then the
external exposure operation writes the desired `dns.core` record, synchronizes the selected public
DNS provider, changes the route to external HTTPS, applies that proxy provider, applies the optional
PCP mapping, and finally applies the managed host firewall bindings. Failures trigger compensation
for DNS, proxy, PCP, and firewall state; Compose also removes a newly created workload and its route
when publication fails.

IPv4 router forwarding remains manual unless PCP is explicitly enabled. IPv6 is direct: the public
address must exactly match a stable global IPv6 address assigned to the proxy host, and no NAT
mapping is created. Each IPv6 intent also stores a separate private or VPN bind address. Apply
switches from that VPN listener to the public IPv6 listener; disable and rollback restore the
explicit VPN address, never the global address in VPN-only mode. Missing or invalid fallback
addresses are rejected. The privileged helper checks the live address inventory before changing
the firewall; wildcard, temporary, tentative, deprecated, dynamic, link-local, ULA and unassigned
addresses are refused. External HTTPS requires a configured host firewall provider: on Linux enable the
privileged iptables or nftables adapter with
`iptables` or `nftables` in **Server settings → Network**, or use the legacy
`HOMEKHELPER_EXTERNAL_FIREWALL=iptables` / `nftables` daemon setting to lock the selection. Saving
the UI selection does not change host rules; applying or rolling back firewall rules remains a
separate operation with fresh administrator elevation. Preflight refuses external publication with
an actionable error while the provider is unavailable. The coordinator applies the complete HomeKhelper-managed
firewall binding set; failures restore the previous set and preserve existing exposure bindings.
Disabling an exposure restores its proxy route to VPN-only mode, removes only that exposure’s
firewall binding and DNS record, and removes its PCP mapping when PCP is enabled. Other DNS records
and proxy routes are preserved.

Applying requires `network.exposure.apply` for the exposure, `dns.manage` for the owned record,
`dns.public.publish` for the selected public DNS adapter, and the relevant `proxy.manage` and
`proxy.apply` grants. The UI requests fresh administrator elevation for preflight, apply, disable,
and explicit firewall operations. No public DNS provider is contacted during plan or preflight.

IPv4 exposure validation excludes non-routable and special-purpose ranges, including shared
100.64.0.0/10, documentation, benchmarking, and reserved address space. Configure the actual
public IPv4 address assigned to the router; an address behind carrier-grade NAT cannot be made
reachable through a local PCP mapping.
