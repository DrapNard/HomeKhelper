# Node routing, app proxy, and authorization

`nodes.core` endpoint advertisements are signed reachability/latency hints. They do not grant
access. The `select_authorized_app_endpoint` plugin operation combines selection of a currently
valid remote endpoint with a short-lived signed handoff for the same `app:<id>` resource.
Both the generic API boundary and the source plugin invocation require `app.open` for that exact
resource.

## Handoff contract v1

The issuer signs the versioned `AppOpenAuthorizationHandoff` fields with its enrolled Ed25519 node
identity. The signature is domain-separated and binds issuer node, destination audience, source
subject ID and canonical username, app resource, the destination's advertised app URL, the fixed
`app.open` action, issue/expiry times, and a random 32-byte nonce. The lifetime is at most 30
seconds. Destination validation rejects revoked or unknown issuers, wrong audience/resource/action,
invalid signatures, malformed claims, expired handoffs, and URLs that do not match its own current
signed advertisement.

The handoff cannot carry source roles, groups, or capabilities into the destination. The destination
maps the signed canonical username to an enabled local account, evaluates `app.open` against that
local subject and its own groups, roles, policy providers and ACLs, then atomically records the nonce
in SQLite. The unique key prevents concurrent reuse, and expired entries are removed during
consumption. The replay cache is bounded to 4,096 active tokens and fails closed at capacity.

## Current integration boundary

The browser app-open flow checks the source user's `app.open` ACL, resolves the installed launcher,
selects an enrolled node, and receives a handoff bound to that node's advertised app URL. The browser
submits the handoff to the destination's HTTPS redemption endpoint in a POST body; it is never put in
the URL, browser history, or referrer. The destination checks its local `app.open` ACL, consumes the
nonce once, then redirects to the locally advertised app URL. The source session cookie and node
transport bearer credential are never sent to the browser or destination app.

When node routing is unavailable or no remote endpoint can be selected, the source returns the
already-authorized local launcher URL. The destination must have a matching local account and policy
rule. This handoff flow does **not** proxy application traffic or create a persistent destination
session.

## Remote node power controls

Remote restart and shutdown are separate from app routing. The source checks the requesting user's
`power.reboot` or `power.shutdown` permission on the target `node:<id>`, then sends a 30-second,
one-use Ed25519 handoff over the enrolled HTTPS transport. The signed fields bind issuer and
audience nodes, the source subject UUID, exact target confirmation, action, request UUID, and nonce.
The request carries no browser session or node transport bearer token.

Node user UUIDs are local to each HomeKhelper database. Before a remote user can control power on a
destination, an administrator must create a local identity mapping for `(issuer node, source user
UUID)` to an enabled local account. The mapping is bound to the issuer's currently enrolled public
key; it does not copy source roles or groups. Manage mappings through `POST
/api/v1/nodes/identity-mappings` and `DELETE
/api/v1/nodes/identity-mappings/{issuer_node_id}/{source_subject_id}` with the `nodes.manage` ACL.
The destination resolves the mapping by UUID, rechecks that the local account is enabled, evaluates
its own `node:<local-id>` power ACL and `host:power` ACL, atomically consumes the request nonce and
request UUID, records an audit event, and only then invokes its local `system.core` action. Missing
or stale mappings, revoked peers, denied ACLs and replayed tickets fail closed.

## Primary-secondary policy authority and outage behavior

Primary-secondary mode does not elect a replacement after an outage. It supports an explicit,
voluntary online handover through `nodes.core`: every active enrolled member must durably prepare
the same membership digest, authority epoch, and canonical ACL digest, then sign an acknowledgement.
The current primary freezes ACL writes at prepare time, persists its signed all-member commit and
new role in one SQLite transaction, and only then sends the certificate to every member. A member
applies the new role, epoch, and commit journal atomically and idempotently. Any member that received
the certificate can retry propagation with `repair_graceful_handover`; an interrupted prepare can be
retried with the same pending request while the old primary remains active. Prepared state expires
after its signed 600-second window. Members with a different membership, epoch, or ACL snapshot
refuse to acknowledge. If commit delivery is incomplete, the old primary stays demoted and the
cluster may be temporarily unavailable until repair succeeds.

A secondary applies only a valid, newer, primary-signed ACL snapshot and keeps
its last accepted snapshot if the primary becomes unreachable. That retained policy continues to
authorize local requests, including explicit deny rules. Ordinary ACL create, update, delete, and
provider replacement writes are rejected on a secondary. A secondary also cannot locally change
its configured primary or switch itself into mesh/primary mode. The operator must restore the
configured primary before changing cluster authority or delivering a newer policy snapshot.

An anchored primary can rotate its Ed25519 identity only while the cluster has no active peers and
no quorum, fencing, activation, or observer provider configured. The operation stages the new key
in SecretStore, writes an immediate signed membership successor that is cross-signed by both the old
and new keys, then updates the local trust anchor. If the daemon exits between the database commit
and SecretStore promotion, the next identity use completes the promotion from the staged key. This
does not rotate a multi-member cluster: those peers need a unanimous distributed rotation protocol
before they can safely trust a replacement primary key. It also does not enable crash failover.

The primary exports the current signed member/key snapshot through `nodes.core`'s
`get_membership_revision` query. Each node imports that document through
`trust_primary_membership`. On first import, the administrator must provide the primary
public key from a separately trusted channel. The node verifies the revision signature and digest,
checks that its configured primary and its own local identity key appear in the snapshot, and
stores the signed revision plus its signer high-water in SQLite. Later imports must be the immediate
signed successor; key rollover requires the existing cross-signature. Activation proposals derive
acknowledgement-verification keys from this stored signed revision, so callers can no longer pair
member IDs with an unrelated key map. This is an explicit per-node trust/import step today: there is
no runtime distribution protocol that proves every cluster member has accepted the same revision.
The SQLite copy is rollbackable, and this membership proof does not provide a quorum lease,
external fencing, or failover authority.

Application endpoint failover is a separate mechanism: an unreachable advertised app endpoint can
be withdrawn and another authorized route selected, but this does not transfer primary authority.
If the primary is permanently lost, the cluster remains fail-closed for policy administration.
The voluntary protocol requires the old primary to be online and to persist its demotion before
the replacement can activate; it is not crash failover and cannot promote a node from a stale
snapshot. There is a crash window after the old primary persists its local commit but before any peer
receives the certificate; no peer can repair from its own state in that case. Recovery requires
restoring the old primary's durable state or a separately fenced procedure. `nodes.primary-secondary`
reports `graceful_handover_supported = true`,
`graceful_handover_mode = online_unanimous_prepare_commit`, and
`crash_failover_supported = false`. `automatic_transfer` remains false. If the primary is lost
before it commits, recovery is to restore that primary. If it demoted but delivery was interrupted,
the durable certificate can be re-sent from any member that received it. A lost or rolled-back
primary disk is outside this voluntary protocol's safety model.

`homekhelper-module-nodes` also retains the separate quorum/fencing provider contracts for crash
failover. Linux startup registers their registry with the core `PolicyEngine`; when provider leases
are configured, ACL writes and replicated snapshot replacement call the synchronous authority
guard inside the same SQLite transaction. The policy decision point also checks the persisted
authority lease, current quorum, and fence state before evaluating ACL rules, then repeats the
check after asynchronous identity enrichment. A missing/expired lease, unavailable quorum,
partial provider configuration, or fenced authority denies the central policy decision. Version 2
snapshots bind an optional provider-authenticated authority lease and epoch into the primary
signature. An optional Consul observer can now be registered for explicit, read-only lease
inspection, but it is kept separate from the enforcement provider registry. No production
quorum/fencing or cluster-activation provider is registered, so automatic/crash failover remains
unsupported. The voluntary handover rejects clusters with enforcing provider leases configured
rather than mixing authority models.

Each node now stores the highest verified cluster activation epoch, activation ID, and membership
revision/digest in its own SQLite state before exposing the activation to policy checks. This
prevents a stale provider response from moving one node backwards across an ordinary daemon
restart, and rejects conflicting activations at the same epoch or a membership revision rollback.
The record intentionally excludes provider proof material. Since SQLite can itself be restored or
cloned, this is only a local replay guard; it is not the external rollback-resistant activation
log required for cross-host transfer or crash failover. The provider must still own the committed
activation and verify that it remains current at every policy boundary.

The primary-secondary status response keeps `crash_failover_supported` and `transfer_supported`
false and includes `crash_failover_blockers` so the UI/API names the missing safety conditions.
Provider registration alone is not sufficient: the reported blockers include cluster-wide policy
rollout, a majority lease whose expiry resists rollback across daemon restarts, a runtime adapter
that invokes and verifies the privileged persistent fence, and detection of restored Consul KV
history. This is diagnostic only; it does not change promotion behavior or claim partial failover
support.

This gap cannot be closed by treating peer reachability, signed acknowledgements, or replicated
SQLite rows as a quorum. The current NodeTransport authenticates and moves requests but does not
provide a linearizable, durable cluster-wide epoch log. During a network partition, a reachable
secondary cannot distinguish a crashed primary from a primary that can still serve its local
clients. Promoting based on a timeout or local majority view could therefore create two policy
authorities. A usable crash-failover provider must supply both (1) durable quorum-backed monotonic
epoch/lease decisions and a recovery/activation protocol that survives a crash between fencing and
replication. A quorum lease can reject stale control-plane writes only when every relevant operation
checks the current epoch at its commit point. `PolicyMutationAuthorityGuard` runs for ACL rule writes
and replicated ACL snapshot replacement, while the evaluation guard checks quorum and fencing at
the central policy decision point. For generic plugin commands, the API now re-evaluates the command
permission and every declared nested/file permission after asynchronous preflight, immediately
before dispatching `invoke_with_context`; a refusal prevents plugin invocation. This narrows the
authorization race and has a regression for a lease/fence guard that expires after preflight. It is
not an atomic epoch token held through a plugin's actual effect: a plugin may await, perform several
mutations, or call the privileged helper after that final dispatch check. The helper does not yet
validate a quorum epoch on ordinary mutating requests. Host-service mutations and already-running
local applications are also not universally guarded. A former primary could therefore act after a
dispatch check or continue serving local applications. This is a fail-closed improvement at the API
command boundary, not proof of cluster-wide fencing or failover safety.

`modules/nodes/src/consul_quorum.rs` contains a bounded, HTTPS-only Consul KV client that reads
signed authority records consistently, renews the current epoch with `ModifyIndex` CAS, and stores
transfer receipts containing enrolled-member acknowledgements. The enforcing provider can create
and re-read a durable transfer-quorum receipt only when it has a fresh signed authority/membership
view, the local node is the current primary, and enrolled members provide a signed strict majority.
The operation ID is immutable in Consul; a retry may reuse the stored receipt only with the exact
same acknowledgements. This does not commit a new epoch, prove a fence, or make policy activation
rollback resistant by itself. A completed authority-transfer transaction now stores the exact
quorum and fencing receipts in its signed immutable commit record. A replacement node can
explicitly recover its local high-water after a restart only when that record is current, its
membership is unchanged, and the fence provider independently verifies its persistent receipt.
This recovers only after the new Consul epoch has committed; a crash after fencing but before that
commit still requires manual recovery. This does not make policy activation rollback resistant.
An administrator may enable a read-only observer with the complete
`HOMEKHELPER_NODES_CONSUL_*` environment settings. It requires an
owner-controlled JSON membership-anchor file (no symlinks, at most 64 KiB, not group/world
writable), independently pinned membership and authority public keys, a nonzero initial authority
epoch, and a SecretStore reference for the Consul bearer. The `refresh_quorum_observation` operation
performs one explicit linearizable HTTPS read and reports the signed lease; it does not persist an
ACL authority lease, renew or promote a primary, or register the provider for policy enforcement.
The read-only instance contains no authority signing key. Restoring the Consul history and this
node's SQLite high-water together is still not detected. The signed Consul commit binds the exact
fencing receipt, and the libvirt adapter verifies its root-trusted helper record when asked; the
daemon does not yet register either provider as an enforcing runtime pair. No cross-node Consul
service or crash-failover path is enabled.

The required settings are `HOMEKHELPER_NODES_CONSUL_API_ORIGIN` (bare HTTPS origin),
`HOMEKHELPER_NODES_CONSUL_KEY_PREFIX`, `HOMEKHELPER_NODES_CONSUL_TOKEN_SECRET_KEY`,
`HOMEKHELPER_NODES_CONSUL_CLUSTER_ID`, `HOMEKHELPER_NODES_CONSUL_LOCAL_NODE_ID`,
`HOMEKHELPER_NODES_CONSUL_AUTHORITY_PUBLIC_KEY`,
`HOMEKHELPER_NODES_CONSUL_MEMBERSHIP_PUBLIC_KEY`,
`HOMEKHELPER_NODES_CONSUL_MEMBERSHIP_ANCHOR_FILE`, and
`HOMEKHELPER_NODES_CONSUL_INITIAL_AUTHORITY_EPOCH`. The bearer value must already exist under
SecretStore namespace `nodes.quorum.consul` and the configured key. Any partial set is rejected at
startup; `HOMEKHELPER_NODES_ENABLED=true` is required as well.

A purely software quorum protocol could replace physical fencing only for a deliberately narrower
service whose complete state and effects are all mediated by an epoch-enforcing resource gateway. It
would need durable majority decisions, a monotonically increasing epoch, fail-closed checks on every
authorization and mutation, and commit-time rejection of stale epochs by every storage/service target.
Expiring leases additionally need a proven bound on clock drift and pauses, or a lease mechanism that
does not depend on unsynchronized wall clocks. HomeKhelper does not currently provide this universal
gate, and application/container processes can be reached or mutate local resources outside it. A
majority lease alone therefore cannot safely replace fencing for the present primary-secondary mode.

For the current product scope, deployment needs an independent durable quorum (an odd number of
members across failure domains or an independent witness) plus an out-of-band persistent fence such
as BMC/IPMI, a managed PDU, or hypervisor/cloud power control on a separate failure domain. The
fence must prevent the old primary from serving after reboot until an authorized release, and the
quorum log must recover the committed epoch after coordinator crashes. A root-owned privileged
helper already has a narrowly allowlisted libvirt VM fencing primitive with a durable receipt, and
the signed Consul transfer commit now binds that exact fence receipt alongside the quorum receipt.
The provider pair is still not registered or exercised by daemon runtime code, so this does not
currently make cluster authority transfer safe. Where operators
cannot provision and wire the quorum and fence through the central policy path, recovery remains
manual: restore the configured primary or have an administrator establish that it is stopped and
isolated before reconfiguring authority. No production quorum provider or universal side-effect
gate exists in the current Linux implementation, so the API keeps crash failover disabled instead
of inferring safety from the existing node mesh or ACL transaction guard. Docker and Podman
container commands now revalidate their container, managed-volume, and referenced-secret policy
immediately before privileged-helper dispatch, including after asynchronous SecretStore reads.
That narrows a revocation race for those providers only; it does not fence a running workload or
cover other host mutations, and cannot be used as a cluster-wide failover gate.

## Same-origin HTTP and WebSocket application proxy

For browser clients that cannot directly reach the selected node, the API exposes a same-origin
HTTP proxy at `/api/v1/apps/{app_id}/proxy/{path}`. The browser endpoint accepts only cookie-backed
sessions, checks `app.open` for every request, and applies the normal CSRF check to unsafe methods.
It bounds request bodies to 64 MiB and request headers to 64 entries / 32 KiB. HomeKhelper session
and CSRF credentials are removed before forwarding; hop-by-hop and `x-homekhelper-*` headers are
filtered.

When routing to another node, the source signs a one-use Ed25519 ticket for that request. Version 2
tickets bind the enrolled issuer, destination audience, user ID and canonical username, app resource,
HTTP method, exact path and query, SHA-256 of the bounded request body, issue/expiry time, and nonce.
Their lifetime is at most 30 seconds. The API buffers at most two proxy request bodies at once, with
a 64 MiB per-request limit; the digest is carried only as an internal request extension and cannot
be supplied by the browser. The source signs the digest, and the destination recomputes it before
accepting the ticket or resolving the upstream app. Version 1 tickets remain valid only for
bodyless `GET`, `HEAD`, or `OPTIONS` requests. The destination validates and consumes the ticket,
maps the username to an enabled local account, and checks that node's own `app.open` policy before
resolving the upstream from its local app catalog.
Source roles and ACLs do not override destination policy. Upstream selection is never accepted from
a client-supplied URL.

Node transport uses HTTPS with the configured private node CA. Request bodies are bounded and
buffered to bind their digest into the ticket; response bodies remain streamed. The proxy scopes
application cookies under the proxy path and does not forward the
HomeKhelper browser session to the application. If no remote route is selected, the same boundary
uses the locally catalogued app URL. New authenticated sessions are assigned to the lowest
active-affinity load relative to the endpoint's signed `capacity_weight`, among eligible endpoints
within a 2× + 25 ms latency envelope of the best candidate. The bounded weight ranges from 1 to
100 and defaults to 1; operators supply it when publishing an endpoint. It is a relative placement
hint, not observed CPU, memory, request rate or queue depth. Fresh measured
endpoints are preferred; advertised latency is used when no fresh measurement exists. Ties resolve
by latency, then a stable subject/node hash. The selected endpoint stays sticky per subject and app
for 15 minutes, with a fixed expiry from first selection. A withdrawn, revoked, expired or unreachable
route is dropped immediately and the session fails over to another eligible endpoint. An active
session remains on any still-valid, reachable route even if a later latency measurement moves it
outside the envelope used for new sessions. Affinity records are stored in SQLite, survive daemon
restarts, expire lazily, and are capped at 4,096 entries. The proxy is initialized only when
`nodes.core` is enabled.

For an authorized app open, the source now refreshes endpoint discovery and runs bounded peer
latency probes when it has no valid route or no fresh measured route. The first route can therefore
be selected from current reachability/latency without a separate manual discovery step. Fresh
measurements are reused for up to 30 seconds; discovery and probing remain request-triggered, with
no background polling. A peer failure is recorded as unreachable and excluded from new assignments,
while an existing affinity is retained only when its signed hint and reachability observation remain
valid. Failed probes have a 10-second retry cooldown: after that, the signed hint can trigger a new
on-demand probe even while another peer remains healthy, allowing a recovered nearby node to rejoin
selection without waiting for all healthy-route measurements to expire.

If an enrolled peer signs different endpoint contents with the same revision sequence, that
node/resource route is removed and quarantined through the conflicting advertisements' expiry.
Replays at that sequence remain rejected; a strictly newer signed sequence clears the quarantine.
Quarantine records are persisted and bounded to 4,096 entries. This resolves endpoint revision
equivocation without choosing either signed value as authoritative.

WebSocket upgrades use the same app route. The API requires an exact same-origin `Origin`, a valid
browser session and the source node's `app.open` permission before opening an upstream connection.
The upstream handshake is completed before the browser receives `101 Switching Protocols`. A
remote-node handshake uses a single-use ticket bound to `GET` and the exact WebSocket path/query;
the destination validates the signed ticket, matching local account, and resolves the app through
its own enabled catalog before connecting. In mesh mode, the source ticket is authoritative for this
exact `app.open` request; primary-secondary mode also requires the destination's replicated ACL
allow. The ticket is audience-bound, short-lived and single-use. HomeKhelper credentials and the dashboard `Origin` are stripped. The app receives
its own origin, and any negotiated WebSocket subprotocol is echoed to the browser. Frame and message
sizes are capped at 4 MiB, with at most 32 app WebSockets active per daemon.

The disposable three-node Debian E2E verifies the browser-session → Node A source ACL → signed
ticket → Node B local account and enabled app catalog path. In mesh mode, direct HTTP and WebSocket
requests succeed when the source allows and destination policy differs, then both return 403 when
the source denies. A separate redirect handoff still requires a destination ACL allow. The WebSocket
check verifies an echoed frame; the HTTP check verifies path/query/body forwarding plus cookie
isolation and cookie path rewriting. The test uses only guest QCOW2 storage; host CPU work is pinned
to one logical CPU.

The proxy supports HTTP and WebSockets, but it is not a general TCP proxy or full traffic manager.
New sessions use weighted active-affinity placement inside the latency envelope, while active
subjects keep their route until expiry or failover. Version 3 endpoint advertisements include the
bounded capacity weight in the node signature; version 1 and 2 signatures remain verifiable and
receive the default weight of 1. Operators control the weight through endpoint publication. There
is no live capacity telemetry or polling yet. Retry/replay policy for non-idempotent HTTP requests
is also not implemented. WebSocket handshakes use a signed empty-body digest and retain the existing
upgrade behavior. The three-node WebSocket check exercises the same-origin browser handshake and an echoed frame,
including when the destination has no matching local ACL grant. Broader load and fault testing
remains necessary.
