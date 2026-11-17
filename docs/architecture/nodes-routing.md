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

## Primary-secondary policy authority and outage behavior

Primary-secondary mode has one fixed policy authority; it does not currently elect or promote a
replacement primary. A secondary applies only a valid, newer, primary-signed ACL snapshot and keeps
its last accepted snapshot if the primary becomes unreachable. That retained policy continues to
authorize local requests, including explicit deny rules. Ordinary ACL create, update, delete, and
provider replacement writes are rejected on a secondary. A secondary also cannot locally change
its configured primary or switch itself into mesh/primary mode. The operator must restore the
configured primary before changing cluster authority or delivering a newer policy snapshot.

Application endpoint failover is a separate mechanism: an unreachable advertised app endpoint can
be withdrawn and another authorized route selected, but this does not transfer primary authority.
If the primary is permanently lost, the cluster remains fail-closed for policy administration;
automatic leadership transfer and conflict resolution between competing primaries are not yet
implemented. The `nodes.primary-secondary` status response reports this explicitly with
`leadership.authority_model = fixed_primary`, `automatic_transfer = false`, and
`transfer_state = blocked_provider_or_coordinator_missing`; quorum and fencing availability are
reported separately from transfer support. The status identifies the `PrimaryFencingProvider`
contract, says manual transfer must be fencing-first, and requires every configured member to
acknowledge the transition. Recovery is to restore the configured primary. A future transfer must
include an independently enforced quorum, persistent fencing, and a coordinator; SQLite state on
individual nodes cannot prevent a partitioned former primary from continuing to act as an authority.

`homekhelper-module-nodes` defines the typed request/receipt, injectable quorum/fencing registry,
and `PrimaryFencingProvider` adapter contract. Linux startup registers the registry with the core
`PolicyEngine`; ACL writes and primary-snapshot replacement call its synchronous guard inside the
same SQLite transaction. Version 2 snapshots bind an optional provider-authenticated authority
lease and epoch into the primary signature. Once a provider/lease is provisioned, missing, stale,
expired, or fenced authority rejects both local writes and replicated snapshots. With neither a
provider nor a lease configured, existing fixed-primary writes and policy replication continue.
A provider must fence a node persistently across provider/host reboot and validate a quorum-backed
current epoch. The interface is injectable, but no concrete quorum/fencing provider or transfer
coordinator is registered; automatic and manual leadership transfer remain unsupported.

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
