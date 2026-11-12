# Cloudflare DNS provider

`dns.cloudflare` is an optional provider for `dns.core`. It is disabled unless all three
server-side settings are present:

```text
HOMEKHELPER_DNS_CLOUDFLARE_ZONE_ID
HOMEKHELPER_DNS_CLOUDFLARE_ZONE_NAME
HOMEKHELPER_DNS_CLOUDFLARE_TOKEN_KEY
```

The zone ID must be 32 hexadecimal characters. The zone name is the exact DNS suffix the
provider may manage. The token key is only a SecretStore reference; do not put the token in the
service environment or SQLite. Store it through the local CLI, for example:

```sh
sudo -u homekhelper homectl secret put dns.cloudflare public-zone-token \
  --state-path /var/lib/homekhelper/homekhelper.db
```

Configure only the non-secret zone ID, zone name, and SecretStore key name in a protected
systemd drop-in, then restart `homekhelperd` so the optional plugin is registered:

```ini
[Service]
Environment=HOMEKHELPER_DNS_CLOUDFLARE_ZONE_ID=0123456789abcdef0123456789abcdef
Environment=HOMEKHELPER_DNS_CLOUDFLARE_ZONE_NAME=example.org
Environment=HOMEKHELPER_DNS_CLOUDFLARE_TOKEN_KEY=public-zone-token
```

All three settings must be present together; a partial configuration prevents daemon startup.

Create a Cloudflare API token with DNS edit access limited to this zone, then provide its value
to the command on standard input. Grant the applying user both `dns.public.publish` on
`plugin:dns.cloudflare` and `secret.use` on `secret:dns.cloudflare/public-zone-token`.

To select Cloudflare for the explicit external-exposure publication transaction, set
`HOMEKHELPER_EXTERNAL_DNS_PROVIDER=dns.cloudflare`. Provider selection is opt-in. The transaction
uses only the selected provider's `dns.public.publish` operation contract; another public DNS
adapter can implement the same capability without changing the exposure coordinator.

The provider synchronizes records only when its `apply` operation is requested. It reads desired
records from `dns.core`, up to 256 per run, refuses any owner name outside the configured zone,
and always disables Cloudflare proxying (`proxied: false`). A synchronization is capped at two
minutes. It records only remote record IDs created by HomeKhelper.
Updates and deletions re-read the remote record and require the exact ownership comment before
changing it. Stale records are removed only after every desired record has been applied
successfully. A provider/API failure can leave some desired records updated; retrying `apply` is
safe for records whose remote IDs were saved. A process interruption between a successful remote
create and its local ID save can leave a marked orphan that requires manual cleanup in the
Cloudflare dashboard.

Cloudflare's general API accepts TTL values from 60 seconds upward (30 seconds only for
Enterprise zones); this adapter refuses shorter `dns.core` values rather than silently changing
the requested TTL.

The Cloudflare adapter itself does not configure router port forwarding, host firewall rules, or
TLS certificates. The optional external-exposure coordinator can synchronize a selected
`dns.cloudflare` record and Caddy or Traefik route as one compensating transaction. Router
forwarding remains manual unless PCP is explicitly selected, and host firewall rules remain a
separate, opt-in Linux operation. See [External exposure](external-exposure.md) for the full flow.
