# Optional PCP router provider

The daemon's router mapping remains manual by default. On Linux, PCP is enabled only when
`HOMEKHELPER_EXTERNAL_NAT=pcp` is explicitly set. Configuration must also provide exact
private IPv4 addresses and a stable installation owner ID:

```text
HOMEKHELPER_PCP_GATEWAY=192.168.1.1
HOMEKHELPER_PCP_CLIENT=192.168.1.10
HOMEKHELPER_PCP_OWNER_ID=home-server-a
```

With PCP enabled, the elevated, ACL-checked external exposure `apply` and `disable` operations
include the complete desired port-forward set. Apply prepares and validates mappings before any
provider changes, then reconciles PCP after the proxy is applied. If a later proxy or DNS step
fails, HomeKhelper restores the previous complete PCP mapping set. Disable removes only mappings
that are no longer represented by active external exposures. When the environment setting is
absent, the end-to-end flow leaves router mappings untouched and the operator configures them
manually.

PCP leases are not renewed in the background. The external-exposure plan reports each managed
mapping as `active`, `renewal_required`, or `expiry_unknown` with the last gateway-confirmed
expiration time. Use the **Renew router mappings** operation (`apply_nat`) to renew/reconcile the
complete desired set manually. It uses the same `network.exposure.apply` ACL capability and is
audited by the normal plugin-operation boundary. A lost or malformed gateway acknowledgement
marks the affected expiry unknown; the provider does not present stale lease metadata as current.

There is no gateway discovery. The provider binds to the configured client address and sends
PCP v2 to UDP 5351 on the configured gateway. It refuses anything except HomeKhelper exposure
IDs mapped as TCP 443 to TCP 443 on that exact client address. It never requests a port range or
maps a different service. The requested and returned public IPv4 address must exactly match the
address that HomeKhelper will publish in DNS; shared carrier-grade NAT, documentation,
benchmarking, and other non-routable IPv4 ranges are rejected before sending a request. A
mismatched gateway response is rejected and the provider attempts to delete that mapping
immediately; failed cleanup remains recorded for the next reconciliation. Each exposure has a
stable PCP nonce, and each explicit apply renews mappings with a requested lease of one hour (the
gateway may grant a shorter lease). There is no background renewal loop: a mapping can expire
while HomeKhelper is idle, is stopped, or cannot reach the gateway. Reapply the external exposure
plan to renew or recreate an expired mapping. Removing an exposure sends a PCP lifetime-0 delete
for only its recorded HomeKhelper mapping.

The provider retries one timed-out MAP request with the exact same nonce and tuple. If both replies
are lost, it keeps the mapping in durable reconciliation state and reports an ambiguous outcome;
it does not send a speculative delete that could remove a mapping whose renewal actually succeeded.
An explicit response proving that the gateway assigned a different public address is still cleaned
up immediately. A later complete apply or transaction compensation retries the saved mapping set.

Applying and removing exposure state still requires HomeKhelper's central `network.exposure.apply`
authorization and fresh administrator elevation. Invalid configuration, malformed replies,
timeouts, unsupported router responses, and partial operations fail closed. Mapping state is
retained for reconciliation after failures.

The implementation does not support UPnP IGD, NAT-PMP, router-vendor APIs, or arbitrary listener
ports. Those require separate explicitly reviewed providers. Automated protocol tests use only a
loopback fake gateway; they do not discover or contact a real router.
