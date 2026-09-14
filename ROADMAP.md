# Roadmap

The roadmap is intentionally staged to avoid rebuilding an entire NAS
ecosystem before the architecture is proven.

## Phase 0 --- Foundation

-   Rust workspace
-   `homekhelperd`
-   configuration system
-   SQLite state
-   event bus
-   service registry
-   scheduler
-   structured logging
-   platform detection
-   basic Linux backend
-   basic macOS backend
-   Windows platform contract and capability discovery (future target; unsupported system
    mutations must remain absent rather than emulated)
-   initial API
-   initial CLI

## Phase 1 --- Security and plugins

-   local authentication
-   sessions and RBAC
-   SecretStore abstraction
-   macOS Keychain backend
-   Linux encrypted vault
-   Linux TPM2 integration
-   capability manager
-   compile-time module model
-   native plugin model
-   WASM backend runtime
-   plugin manifests
-   signing/provenance

## Phase 2 --- Snapshot-safe system

-   Btrfs SnapshotFS backend
-   APFS SnapshotFS backend
-   generation format
-   `corec`
-   generation activation
-   health checks
-   rollback
-   configuration migrations

## Phase 3 --- Extensible UI

-   web shell
-   plugin UI WASM runtime
-   UI SDK
-   plugin pages
-   widgets
-   settings contributions
-   typed frontend/backend RPC

## Phase 4 --- Home-server essentials

-   storage module
-   file manager
-   network module
-   monitoring
-   notifications
-   application abstraction
-   Docker/Podman plugin
-   application store
-   SMB/NFS plugins
-   backup framework

## Phase 5 --- Advanced server features

-   RAID/storage plugins
-   ZFS plugin where supported
-   cloud backup providers
-   synchronization
-   remote access
-   Linux virtualization
-   macOS virtualization
-   UPS integration
-   richer device management

## Phase 6 --- Optional multi-node networking

HomeKhelper nodes remain independently useful. Multi-node support must be an optional module
layer: disabling it must add no persistent network control plane or background work to
`homekhelperd`.

-   stable node identities and mutually authenticated enrollment
-   explicit node membership, revocation, and audit records
-   optional `network.wireguard` and `network.openvpn` provider plugins; neither protocol is
    built into the core daemon
-   peer health based on event-driven tunnel/link state, not continuous polling
-   client endpoint selection that prefers the closest healthy node using explicit policy and
    measured/advertised reachability; endpoint advertisements must be signed, expire quickly,
    and be authorized for the requested resource. It must fail over rather than silently proxy
    arbitrary traffic through a distant node

The initial `nodes.core` implementation stores public identities and validates peer-signed,
short-lived HTTPS endpoint advertisements locally. It can select the lowest advertised latency
from a non-revoked peer, but does not yet perform enrollment, peer health measurement, transport
configuration, policy replication, or remote forwarding.

### Mesh mode

-   no master and no slave nodes
-   all enrolled nodes are peers and may form direct encrypted links
-   each node keeps its own local policy and administrative authority
-   a node never treats a peer's local ACL as its own without an explicit shared-policy rule
-   shared resources and policy replication, if enabled later, require conflict handling,
    signatures, and revocation semantics rather than last-writer-wins configuration

### Master/slave mode

-   one explicitly elected/configured master and enrolled slave nodes
-   all enrolled nodes are interconnected through the configured encrypted network provider
-   the master is the authority for enrollment, shared policy, and replicated node configuration
-   slaves fail closed for master-governed actions when the master policy cannot be verified;
    their independently configured local recovery access remains available
-   clients use the nearest healthy slave or master endpoint, while authorization is evaluated
    against the master-governed policy for replicated resources; node proximity is routing
    preference only and never grants access or bypasses the master policy

## Later possibilities

-   distributed storage integrations
-   GPU resource management
-   local AI integrations
-   remote builders
-   reproducible public generation infrastructure

No phase is a release promise. Priorities should follow architecture
maturity and real-world testing.

## Windows preparation

Windows is a future first-class platform target, not a compatibility claim today. Generic core,
state, policy, plugin manifest, API, UI, and generation formats must remain OS-neutral. Plugins
must declare supported platforms and HomeKhelper must not expose a Linux/macOS-only operation on
Windows. Future Windows integrations belong in optional modules, for example a Windows container
runtime, Storage Spaces, SMB service management, Hyper-V, DPAPI/Windows Credential Manager, and
VSS snapshot support. Until each capability has a reviewed implementation and integration tests,
the platform layer reports it as unsupported and the UI hides it.

CI also compiles the OS-neutral core and explicitly portable modules on a Windows runner. This is
a portability regression gate only: it does not claim a Windows service, privileged helper, VSS,
or host-management provider exists yet.

The configuration loader also rejects Linux-only provider settings on non-Linux builds. This
prevents an administrator from believing that Docker, Podman, KVM, LVM, SMART, ZFS, NUT, or
WireGuard support has silently been enabled on Windows or macOS.
