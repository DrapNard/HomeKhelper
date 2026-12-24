//! Plugin impl.

use super::*;

#[async_trait]
impl Plugin for NodesPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "nodes.core".into(),
            name: "Nodes".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("node state lock is poisoned"))? = Some(context.state);
        *self
            .events
            .write()
            .map_err(|_| anyhow!("node event bus lock is poisoned"))? = Some(context.events);
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        let event_bus = self
            .events
            .read()
            .map_err(|_| anyhow!("node event bus lock is poisoned"))?
            .clone()
            .context("nodes plugin was not initialized with an event bus")?;
        let state = self.store()?;
        let (shutdown_sender, shutdown_receiver) = tokio::sync::oneshot::channel();
        let mut current = self
            .sync_worker
            .lock()
            .map_err(|_| anyhow!("node sync worker lock is poisoned"))?;
        if current.is_some() {
            bail!("nodes background worker is already running")
        }
        let worker = Self {
            state: RwLock::new(Some(state)),
            events: RwLock::new(Some(event_bus.clone())),
            secrets: self.secrets.clone(),
            transport: self.transport.clone(),
            authority_registry: Arc::clone(&self.authority_registry),
            probe_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ENDPOINT_PROBES)),
            identity_key_lock: tokio::sync::Mutex::new(()),
            handover_lock: tokio::sync::Mutex::new(()),
            policy_snapshot_lock: Mutex::new(()),
            sync_worker: Mutex::new(None),
        };
        let task = tokio::spawn(
            worker.automatic_policy_sync_loop(event_bus.subscribe(), shutdown_receiver),
        );
        *current = Some(NodesSyncWorker {
            shutdown: shutdown_sender,
            task,
        });
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        let worker = self
            .sync_worker
            .lock()
            .map_err(|_| anyhow!("node sync worker lock is poisoned"))?
            .take();
        if let Some(worker) = worker {
            let _ = worker.shutdown.send(());
            worker
                .task
                .await
                .context("join nodes background discovery and replication worker")?;
        }
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/nodes".into(),
            title: "Nodes".into(),
            icon: "network".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "status".into(),
                title: "Read node configuration".into(),
                description: "List configured node membership and revocation state without network activity. Includes safe primary-recovery guidance; it never promotes a node."
                    .into(),
                kind: OperationKind::Query,
                capability: "nodes.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "primary_recovery_status".into(),
                title: "Check primary recovery readiness".into(),
                description: "Read authority-provider readiness and the safe next action for a primary outage or interrupted graceful handover. This operation cannot promote a node or change policy authority."
                    .into(),
                kind: OperationKind::Query,
                capability: "nodes.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "configure".into(),
                title: "Configure node mode".into(),
                description: "Configure mesh or master/slave policy authority; this does not create a tunnel."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"mode":"mesh","local_node_id":"home-a","master_node_id":null}),
            },
            PluginOperation {
                id: "provision_cluster_anchor".into(),
                title: "Provision cluster trust anchor".into(),
                description: "Persist an administrator-approved cluster ID and primary identity key locally. Peer enrollment, revocation, and removal then update the signed membership snapshot and anti-rollback high-water mark in the same SQLite transaction. This does not enable crash failover.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"cluster_id":"home-cluster"}),
            },
            PluginOperation {
                id: "get_membership_revision".into(),
                title: "Export signed membership revision".into(),
                description: "Return this node's verified primary-signed membership document so an administrator can import the same proof on other nodes. This does not distribute it or enable failover.".into(),
                kind: OperationKind::Query,
                capability: "nodes.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "trust_primary_membership".into(),
                title: "Trust signed cluster membership".into(),
                description: "Import a primary-signed membership revision after verifying the administrator-approved primary key out of band. This node checks that its own identity key is present, persists the signed revision and monotonic successor state, and does not enable quorum, transfer, or failover.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({
                    "bootstrap_primary_public_key":"<64 hex chars, approved out of band>",
                    "revision":{
                        "version":1,
                        "cluster_id":"home-cluster",
                        "authority_node_id":"home-a",
                        "revision":1,
                        "members":[
                            {"node_id":"home-a","identity_public_key":"<64 hex chars>"},
                            {"node_id":"home-b","identity_public_key":"<64 hex chars>"}
                        ],
                        "membership_digest":"<sha256>",
                        "signature":"<128 hex chars>"
                    }
                }),
            },
            PluginOperation {
                id: "rotate_isolated_primary_identity".into(),
                title: "Rotate isolated primary identity".into(),
                description: "Rotate the anchored primary signing key using a cross-signed membership successor. This is allowed only when no peer is active and no external quorum, fencing, activation, or observer provider is configured; multi-node key rotation still requires a unanimous distributed protocol.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert_peer".into(),
                title: "Add or update node peer".into(),
                description: "Persist a peer's public identity and membership state; no peer is contacted."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b","identity_public_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revoked":false}),
            },
            PluginOperation {
                id: "accept_enrollment".into(),
                title: "Accept node enrollment".into(),
                description: "Verify and accept a self-signed peer enrollment request once. This is a local, authorized approval; transports only carry the request.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"version":1,"node_id":"home-b","identity_public_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","issued_at_unix_seconds":1900000000,"expires_at_unix_seconds":1900000300,"nonce":"<64 hex characters>","signature":"<128 hex characters>"}),
            },
            PluginOperation {
                id: "create_enrollment_request".into(),
                title: "Create enrollment request".into(),
                description: "Create a short-lived self-signed request using the daemon SecretStore. Send it through a separately authenticated transport for administrator approval on the peer.".into(),
                kind: OperationKind::Command,
                capability: "nodes.enroll".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "revoke_peer".into(),
                title: "Revoke node peer".into(),
                description: "Mark a peer revoked. Future transport plugins must fail closed for revoked peers."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b"}),
            },
            PluginOperation {
                id: "remove_peer".into(),
                title: "Remove node peer".into(),
                description: "Remove an enrolled peer record without changing any tunnel provider."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b"}),
            },
            PluginOperation {
                id: "map_remote_user".into(),
                title: "Link a peer user to a local account".into(),
                description: "Create an explicit, locally approved identity mapping for remote node power ACL checks. The mapping is bound to the peer's current public key and does not copy roles or groups.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"issuer_node_id":"home-a","source_subject_id":"<source user UUID>","target_user_id":"<local user UUID>"}),
            },
            PluginOperation {
                id: "unmap_remote_user".into(),
                title: "Remove a peer user link".into(),
                description: "Remove an explicit local mapping used by signed remote power requests.".into(),
                kind: OperationKind::Command,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({"issuer_node_id":"home-a","source_subject_id":"<source user UUID>"}),
            },
            PluginOperation {
                id: "list_remote_user_mappings".into(),
                title: "List linked peer users".into(),
                description: "List administrator-approved source-to-local user UUID mappings. This inventory is restricted to nodes.manage and is not included in nodes.view status.".into(),
                kind: OperationKind::Query,
                capability: "nodes.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "remote_reboot".into(),
                title: "Restart another node".into(),
                description: "Send a short-lived, one-use node-signed request. The destination resolves its local user, checks its own node and host power ACLs, audits, and schedules the restart.".into(),
                kind: OperationKind::Command,
                capability: "power.reboot".into(),
                input_example: serde_json::json!({"node_id":"home-b","request_id":"c7b03278-02f9-4a92-9c13-56054e2a19f4","confirmation":"REBOOT NODE home-b"}),
            },
            PluginOperation {
                id: "remote_shutdown".into(),
                title: "Shut down another node".into(),
                description: "Send a short-lived, one-use node-signed request. The destination resolves its local user, checks its own node and host power ACLs, audits, and schedules shutdown.".into(),
                kind: OperationKind::Command,
                capability: "power.shutdown".into(),
                input_example: serde_json::json!({"node_id":"home-b","request_id":"c7b03278-02f9-4a92-9c13-56054e2a19f4","confirmation":"SHUT DOWN NODE home-b"}),
            },
            PluginOperation {
                id: "publish_endpoint".into(),
                title: "Publish signed node endpoint".into(),
                description: "Accept a peer-signed, short-lived HTTPS endpoint hint and relay a newly learned revision once across configured enrolled peers; duplicate revisions stop mesh cycles and the hint never grants resource access."
                    .into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.manage".into(),
                input_example: serde_json::json!({"version":3,"node_id":"home-b","resource":"app:jellyfin","endpoint":"https://home-b.example.test/jellyfin","latency_millis":12,"capacity_weight":2,"sequence":1,"issued_at_unix_seconds":1900000000,"expires_at_unix_seconds":1900000300,"signature":"<128 hex characters>"}),
            },
            PluginOperation {
                id: "select_endpoint".into(),
                title: "Select nearest valid endpoint".into(),
                description: "Choose a reachable signed endpoint using fresh measured latency where available; advertised latency is only a fallback. Authorization remains at the selected endpoint."
                    .into(),
                kind: OperationKind::Query,
                capability: "nodes.endpoints.view".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin"}),
            },
            PluginOperation {
                id: "create_app_open_handoff".into(),
                title: "Authorize app routing to a node".into(),
                description: "After source-node app.open authorization, issue a 30-second, destination-bound, one-use signature. The destination still needs a local authenticated user and its own ACL allow.".into(),
                kind: OperationKind::Command,
                capability: "app.open".into(),
                input_example: serde_json::json!({"audience_node_id":"home-b","resource":"app:jellyfin","endpoint":"https://home-b.example.test/jellyfin"}),
            },
            PluginOperation {
                id: "select_authorized_app_endpoint".into(),
                title: "Select an authorized app node".into(),
                description: "Select a nearest valid signed endpoint authorized by app.open. Bounded transport failover may exclude previously failed candidates; callers can omit the handoff when issuing a request ticket instead. The destination still requires a local authenticated session and its own ACL allow.".into(),
                kind: OperationKind::Command,
                capability: "app.open".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin","excluded_node_ids":[],"issue_handoff":true}),
            },
            PluginOperation {
                id: "validate_app_open_handoff".into(),
                title: "Validate app routing authorization".into(),
                description: "Validate a peer-signed, one-use handoff for the authenticated local username and re-check this destination's app.open ACL before routing.".into(),
                kind: OperationKind::Command,
                capability: "app.open".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin","action":"app.open","handoff":{"version":1,"issuer_node_id":"home-a","audience_node_id":"home-b","subject_id":"<source user UUID>","subject_username":"alice","resource":"app:jellyfin","endpoint":"https://home-b.example.test/jellyfin","action":"app.open","issued_at_unix_seconds":1900000000,"expires_at_unix_seconds":1900000030,"nonce":"<64 lowercase hex characters>","signature":"<128 hex characters>"}}),
            },
            PluginOperation {
                id: "create_app_proxy_ticket".into(),
                title: "Authorize one proxied app request".into(),
                description: "Issue a short-lived, one-use node signature bound to the exact application, method, request target and bounded HTTP body digest after source-node app.open authorization.".into(),
                kind: OperationKind::Command,
                capability: "app.open".into(),
                input_example: serde_json::json!({"audience_node_id":"home-b","resource":"app:jellyfin","method":"POST","path_and_query":"/api/item","body_sha256":"<64 lowercase hex characters>"}),
            },
            PluginOperation {
                id: "validate_app_proxy_ticket".into(),
                title: "Validate one proxied app request".into(),
                description: "Validate and consume a peer-signed app proxy request, including its bounded body digest. Legacy v1 tickets are accepted only for bodyless safe requests. In mesh mode the source grant is authoritative after matching the local username; primary-secondary mode also enforces this node's app.open ACL.".into(),
                kind: OperationKind::Command,
                capability: "app.open".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin","method":"GET","path_and_query":"/web/index.html?theme=dark","ticket":{"version":1,"issuer_node_id":"home-a","audience_node_id":"home-b","subject_id":"<source user UUID>","subject_username":"alice","resource":"app:jellyfin","action":"app.open","method":"GET","path_and_query":"/web/index.html?theme=dark","issued_at_unix_seconds":1900000000,"expires_at_unix_seconds":1900000030,"nonce":"<64 lowercase hex characters>","signature":"<128 hex characters>"}}),
            },
            PluginOperation {
                id: "list_endpoint_advertisements".into(),
                title: "List trusted endpoint advertisements".into(),
                description: "Return fresh signed endpoint hints learned from enrolled, non-revoked peers for one resource. The result grants no access and is bounded.".into(),
                kind: OperationKind::Query,
                capability: "nodes.endpoints.view".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin"}),
            },
            PluginOperation {
                id: "discover_endpoints".into(),
                title: "Discover endpoints from peers".into(),
                description: "On demand, fetch endpoint hints from configured peers, verify each hint against enrolled identity keys, and merge valid routes. No background polling is started.".into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.discover".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin"}),
            },
            PluginOperation {
                id: "measure_endpoint_latencies".into(),
                title: "Measure endpoint latency".into(),
                description: "Probe active signed endpoints on demand, using authenticated HTTPS requests. Results are cached for 30 seconds; no background polling is started.".into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.measure".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin"}),
            },
            PluginOperation {
                id: "probe".into(),
                title: "Verify node transport".into(),
                description: "Internal authenticated health probe used by a trusted peer to measure reachability. It does not expose node inventory or grant resource access.".into(),
                kind: OperationKind::Query,
                capability: "nodes.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "report_endpoint_failure".into(),
                title: "Report unreachable node endpoint".into(),
                description: "Withdraw one peer endpoint hint after an observed connection failure so selection can fail over to another valid peer. It does not revoke the peer or change ACLs.".into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b","resource":"app:jellyfin"}),
            },
            PluginOperation {
                id: "apply_policy_snapshot".into(),
                title: "Apply primary policy snapshot".into(),
                description: "Verify and import a monotonic, signed policy snapshot from the configured primary. Local break-glass ACL rules remain untouched.".into(),
                kind: OperationKind::Command,
                capability: "nodes.policy.sync".into(),
                input_example: serde_json::json!({"version":1,"authority_node_id":"home-primary","sequence":1,"issued_at_unix_seconds":1900000000,"expires_at_unix_seconds":1900000300,"rules":[],"signature":"<128 hex characters>"}),
            },
            PluginOperation {
                id: "configure_transport".into(),
                title: "Configure node HTTPS transport".into(),
                description: "Store an explicit HTTPS peer origin and an opaque SecretStore credential reference. This never contacts the peer or stores the credential value in SQLite.".into(),
                kind: OperationKind::Command,
                capability: "nodes.transport.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b","endpoint":"https://home-b.tailnet.example/","credential_secret_key":"home-b-api-token"}),
            },
            PluginOperation {
                id: "send_enrollment".into(),
                title: "Send signed enrollment request".into(),
                description: "Deliver this node's self-signed enrollment request to an explicitly configured peer over HTTPS. The receiving peer's normal API authorization still decides acceptance.".into(),
                kind: OperationKind::Command,
                capability: "nodes.enroll".into(),
                input_example: serde_json::json!({"node_id":"home-b"}),
            },
            PluginOperation {
                id: "sync_policy_to_peer".into(),
                title: "Synchronize primary policy".into(),
                description: "Create a signed policy snapshot and deliver it to a configured secondary. Only the configured primary may use this operation.".into(),
                kind: OperationKind::Command,
                capability: "nodes.policy.sync".into(),
                input_example: serde_json::json!({"node_id":"home-secondary","sequence":1}),
            },
            PluginOperation {
                id: "sync_policy_to_secondaries".into(),
                title: "Synchronize policy to all secondaries".into(),
                description: "Allocate the next persistent policy revision and deliver one signed snapshot to every enrolled secondary with a configured transport. Results show partial failures for retry. Only the configured primary may use this operation.".into(),
                kind: OperationKind::Command,
                capability: "nodes.policy.sync".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "start_graceful_handover".into(),
                title: "Hand over primary leadership".into(),
                description: "Voluntary online handover. Every active enrolled member must prepare and sign the same membership epoch. The old primary commits its demotion before sending the certificate. If it crashes before any peer receives that certificate, recovery requires restoring its durable state. This does not provide crash failover. Handover is refused after cluster-anchor provisioning until the primary-key rotation protocol is implemented.".into(),
                kind: OperationKind::Command,
                capability: "nodes.handover.manage".into(),
                input_example: serde_json::json!({"replacement_primary_id":"home-secondary"}),
            },
            PluginOperation {
                id: "prepare_graceful_handover".into(),
                title: "Prepare primary handover".into(),
                description: "Internal peer operation that durably records a signed unanimous-handover proposal and returns this node's identity-signed acknowledgement.".into(),
                kind: OperationKind::Command,
                capability: "nodes.handover.manage".into(),
                input_example: serde_json::json!({"version":1,"operation_id":"<32 hex chars>","current_primary_id":"home-primary","replacement_primary_id":"home-secondary","previous_epoch":0,"next_epoch":1,"policy_revision":12,"policy_digest":"<sha256>","membership":[],"membership_digest":"<sha256>","issued_at_unix_seconds":1900000000,"signature":"<128 hex chars>"}),
            },
            PluginOperation {
                id: "commit_graceful_handover".into(),
                title: "Commit primary handover".into(),
                description: "Internal peer operation that validates unanimous signed acknowledgements and atomically applies the new authority, epoch, and durable commit journal.".into(),
                kind: OperationKind::Command,
                capability: "nodes.handover.manage".into(),
                input_example: serde_json::json!({"prepare":{},"acknowledgements":[],"committed_at_unix_seconds":1900000001,"primary_signature":"<128 hex chars>"}),
            },
            PluginOperation {
                id: "repair_graceful_handover".into(),
                title: "Repair handover propagation".into(),
                description: "Idempotently re-send the durable commit certificate to members that did not receive it. A node can repair only if it retained that certificate; if the old primary crashed before any peer received it, restore the old primary's durable state first.".into(),
                kind: OperationKind::Command,
                capability: "nodes.handover.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "publish_endpoint_to_peer".into(),
                title: "Publish endpoint to peer".into(),
                description: "Sign and deliver a short-lived HTTPS endpoint hint with a bounded operator-configured capacity weight to one configured peer. Endpoint selection never bypasses authorization.".into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.manage".into(),
                input_example: serde_json::json!({"node_id":"home-b","resource":"app:jellyfin","endpoint":"https://home-a.tailnet.example/jellyfin","latency_millis":10,"capacity_weight":2}),
            },
            PluginOperation {
                id: "publish_endpoint_to_mesh".into(),
                title: "Broadcast endpoint to mesh peers".into(),
                description: "Sign and send this node's endpoint hint with a bounded operator-configured capacity weight to every active peer with an explicit transport. Delivery is reported per peer and never bypasses authorization.".into(),
                kind: OperationKind::Command,
                capability: "nodes.endpoints.manage".into(),
                input_example: serde_json::json!({"resource":"app:jellyfin","endpoint":"https://home-a.tailnet.example/jellyfin","latency_millis":10,"capacity_weight":2}),
            },
            PluginOperation {
                id: "create_policy_snapshot".into(),
                title: "Create primary policy snapshot".into(),
                description: "Export the current primary ACL set as a signed, short-lived snapshot. Only the configured primary can perform this operation.".into(),
                kind: OperationKind::Command,
                capability: "nodes.policy.sync".into(),
                input_example: serde_json::json!({"sequence":1}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "status"
            | "primary_recovery_status"
            | "configure"
            | "create_enrollment_request"
            | "probe" => Ok("plugin:nodes.core".into()),
            "trust_primary_membership" => {
                let _: TrustPrimaryMembershipInput = serde_json::from_value(input.clone())?;
                Ok("plugin:nodes.core".into())
            }
            "get_membership_revision" => {
                if *input != serde_json::json!({}) {
                    bail!("get_membership_revision accepts no input")
                }
                Ok("plugin:nodes.core".into())
            }
            "provision_cluster_anchor" => {
                let cluster_id = input
                    .get("cluster_id")
                    .and_then(serde_json::Value::as_str)
                    .context("cluster_id is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("provision_cluster_anchor accepts only cluster_id")
                }
                validate_node_id(cluster_id)?;
                Ok("plugin:nodes.core".into())
            }
            "rotate_isolated_primary_identity" => {
                if *input != serde_json::json!({}) {
                    bail!("rotate_isolated_primary_identity accepts no input")
                }
                Ok("plugin:nodes.core".into())
            }
            "start_graceful_handover"
            | "prepare_graceful_handover"
            | "commit_graceful_handover"
            | "repair_graceful_handover" => Ok("node-handover:cluster".into()),
            "upsert_peer"
            | "revoke_peer"
            | "remove_peer"
            | "accept_enrollment"
            | "configure_transport"
            | "send_enrollment"
            | "sync_policy_to_peer"
            | "sync_policy_to_secondaries"
            | "publish_endpoint_to_peer" => {
                if operation == "sync_policy_to_secondaries" {
                    if *input != serde_json::json!({}) {
                        bail!("sync_policy_to_secondaries does not accept input")
                    }
                    return Ok("node-policy:primary".into());
                }
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                Ok(format!("node:{id}"))
            }
            "publish_endpoint" | "report_endpoint_failure" => {
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                Ok(format!("node:{id}"))
            }
            "publish_endpoint_to_mesh" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("resource is required"))?;
                validate_resource(resource)?;
                Ok(format!("node-endpoint:{resource}"))
            }
            "select_endpoint"
            | "list_endpoint_advertisements"
            | "discover_endpoints"
            | "measure_endpoint_latencies" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("resource is required"))?;
                validate_resource(resource)?;
                Ok(format!("node-endpoint:{resource}"))
            }
            "create_app_open_handoff"
            | "validate_app_open_handoff"
            | "create_app_proxy_ticket"
            | "validate_app_proxy_ticket"
            | "select_authorized_app_endpoint" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("resource is required"))?;
                validate_app_resource(resource)?;
                Ok(resource.into())
            }
            "remote_reboot" | "remote_shutdown" => {
                let request: RemotePowerRequest = serde_json::from_value(input.clone())?;
                validate_node_id(&request.node_id)?;
                uuid::Uuid::parse_str(&request.request_id)
                    .map_err(|_| anyhow!("remote power request id must be a UUID"))?;
                let action = if operation == "remote_reboot" {
                    "power.reboot"
                } else {
                    "power.shutdown"
                };
                if request.confirmation != remote_power_confirmation(action, &request.node_id)? {
                    bail!("remote power action requires its exact target confirmation")
                }
                Ok(format!("node:{}", request.node_id))
            }
            "map_remote_user" | "unmap_remote_user" => {
                let issuer_node_id = input
                    .get("issuer_node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("issuer_node_id is required")?;
                validate_node_id(issuer_node_id)?;
                Ok(format!("node:{issuer_node_id}"))
            }
            "list_remote_user_mappings" => {
                if input != &serde_json::json!({}) {
                    bail!("list_remote_user_mappings accepts no input")
                }
                Ok("nodes".into())
            }
            "apply_policy_snapshot" => {
                let authority = input
                    .get("authority_node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("authority_node_id is required"))?;
                validate_node_id(authority)?;
                Ok(format!("node-policy:{authority}"))
            }
            "create_policy_snapshot" => Ok("node-policy:primary".into()),
            _ => bail!("unknown nodes operation"),
        }
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        match operation {
            "remote_reboot" | "remote_shutdown" => {
                self.invoke_remote_power(operation, input, &context).await
            }
            "authorize_remote_power_handoff" => {
                let handoff: RemotePowerAuthorizationHandoff = serde_json::from_value(
                    input
                        .get("handoff")
                        .cloned()
                        .context("remote power handoff is required")?,
                )?;
                self.authorize_remote_power_handoff(handoff, &context).await
            }
            "consume_remote_power_handoff" => {
                let handoff: RemotePowerAuthorizationHandoff = serde_json::from_value(
                    input
                        .get("handoff")
                        .cloned()
                        .context("remote power handoff is required")?,
                )?;
                self.consume_authorized_remote_power_handoff(handoff, &context)
                    .await
            }
            // Internal host signal: deliberately omitted from `operations()` so users and
            // untrusted plugin callers cannot quarantine a peer by directly invoking an API
            // endpoint. The daemon calls this only after classifying a node transport error.
            "record_app_proxy_transport_failure" => {
                let request: ReportAppProxyTransportFailureRequest = serde_json::from_value(input)?;
                validate_app_resource(&request.resource)?;
                if !context.can(&request.resource, "app.open").await? {
                    bail!("transport failure report was denied")
                }
                let recorded =
                    self.report_app_proxy_transport_failure(&request.node_id, &request.resource)?;
                Ok(serde_json::json!({
                    "node_id": request.node_id,
                    "resource": request.resource,
                    "recorded": recorded,
                    "retry_after_seconds": MAX_FAILED_ENDPOINT_RETRY_SECONDS,
                }))
            }
            "select_authorized_app_endpoint" => {
                let request: SelectAuthorizedAppEndpointRequest = serde_json::from_value(input)?;
                validate_app_resource(&request.resource)?;
                if !context.can(&request.resource, "app.open").await? {
                    bail!("app endpoint selection was denied")
                }
                if request.excluded_node_ids.len() > MAX_ENDPOINT_SELECTION_EXCLUSIONS {
                    bail!("too many excluded app endpoint nodes")
                }
                let mut excluded_node_ids = BTreeSet::new();
                for node_id in request.excluded_node_ids {
                    validate_node_id(&node_id)?;
                    if !excluded_node_ids.insert(node_id) {
                        bail!("excluded app endpoint node IDs must be unique")
                    }
                }
                // Refresh only on demand when route hints or probe results need updating. This
                // also retries a recovered peer after its bounded failure cooldown.
                self.refresh_endpoint_routes_if_needed(&request.resource)
                    .await?;
                let selection = self
                    .select_sticky_endpoint_excluding_for_client(
                        &request.resource,
                        context.subject.id,
                        now_unix_seconds()?,
                        &excluded_node_ids,
                        context.trusted_context().get("source_ip"),
                    )?
                    .context("no valid remote endpoint is available for this application")?;
                let audience_node_id = selection
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("selected endpoint has no node identity")?
                    .to_owned();
                let endpoint = selection
                    .get("endpoint")
                    .and_then(serde_json::Value::as_str)
                    .context("selected endpoint has no URL")?
                    .to_owned();
                let node_api_origin = self.transport_endpoint(&audience_node_id)?;
                let handoff = if request.issue_handoff {
                    Some(
                        self.create_app_open_authorization_handoff(
                            CreateAppOpenHandoffRequest {
                                audience_node_id,
                                resource: request.resource,
                                endpoint: endpoint.clone(),
                            },
                            &context,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                let mut result = serde_json::json!({
                    "endpoint": selection.get("endpoint"),
                    "node_id": selection.get("node_id"),
                    "node_api_origin": node_api_origin,
                });
                if let Some(handoff) = handoff {
                    result["handoff"] = serde_json::to_value(handoff)?;
                }
                Ok(result)
            }
            "create_app_open_handoff" => {
                let request: CreateAppOpenHandoffRequest = serde_json::from_value(input)?;
                let handoff = self
                    .create_app_open_authorization_handoff(request, &context)
                    .await?;
                Ok(serde_json::to_value(handoff)?)
            }
            "validate_app_open_handoff" => {
                let request: ValidateAppOpenHandoffRequest = serde_json::from_value(input)?;
                self.validate_app_open_authorization_handoff(request, &context)
                    .await
            }
            "create_app_proxy_ticket" => {
                let request: CreateAppProxyTicketRequest = serde_json::from_value(input)?;
                let ticket = self
                    .create_app_proxy_authorization_ticket(request, &context)
                    .await?;
                Ok(serde_json::to_value(ticket)?)
            }
            "validate_app_proxy_ticket" => {
                let request: ValidateAppProxyTicketRequest = serde_json::from_value(input)?;
                self.validate_app_proxy_authorization_ticket(request, &context)
                    .await
            }
            _ => self.invoke(operation, input).await,
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "validate_remote_power_handoff_claims" => {
                let handoff: RemotePowerAuthorizationHandoff = serde_json::from_value(
                    input
                        .get("handoff")
                        .cloned()
                        .context("remote power handoff is required")?,
                )?;
                let configuration = self
                    .configuration()?
                    .context("nodes.core must be configured before remote power control")?;
                let issuer = self.peer(&handoff.issuer_node_id)?;
                validate_remote_power_handoff(
                    &handoff,
                    &issuer,
                    &configuration.local_node_id,
                    now_unix_seconds()?,
                )?;
                Ok(serde_json::json!({
                    "issuer_node_id": handoff.issuer_node_id,
                    "audience_node_id": handoff.audience_node_id,
                    "subject_id": handoff.subject_id,
                    "subject_username": handoff.subject_username,
                    "resource": handoff.resource,
                    "action": handoff.action,
                    "request_id": handoff.request_id,
                    "confirmation": handoff.confirmation,
                }))
            }
            "resolve_remote_power_user" => {
                let issuer_node_id = input
                    .get("issuer_node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("issuer_node_id is required")?;
                let source_subject_id = input
                    .get("source_subject_id")
                    .and_then(serde_json::Value::as_str)
                    .context("source_subject_id is required")?;
                let target_user_id =
                    self.resolve_remote_user_mapping(issuer_node_id, source_subject_id)?;
                Ok(serde_json::json!({"target_user_id":target_user_id}))
            }
            "probe" => {
                if input != serde_json::json!({}) {
                    bail!("probe does not accept input")
                }
                Ok(serde_json::json!({"reachable": true}))
            }
            "status" => {
                let policy_snapshot_quarantine = self.policy_snapshot_quarantine()?;
                let policy_snapshot_quarantine_active = !policy_snapshot_quarantine.is_null();
                Ok(serde_json::json!({
                    "configuration": self.configuration()?,
                    "peers": self.peers()?,
                    "cluster_anchor": self.cluster_anchor()?,
                    "transports": self.transport_status()?,
                    "primary_recovery": self.primary_recovery_status()?,
                    "policy_snapshot_quarantine": policy_snapshot_quarantine,
                    "policy_snapshot_quarantine_recovery": policy_snapshot_quarantine_active.then_some(
                        "verify one primary writer, remove the primary peer, then explicitly re-enroll it; this clears replicated ACLs"
                    ),
                    "remote_power_supported": self.transport.is_some(),
                    "remote_power_identity_mapping_required": true,
                }))
            }
            "primary_recovery_status" => {
                if input != serde_json::json!({}) {
                    bail!("primary_recovery_status accepts no input")
                }
                Ok(serde_json::to_value(self.primary_recovery_status()?)?)
            }
            "get_membership_revision" => {
                if input != serde_json::json!({}) {
                    bail!("get_membership_revision accepts no input")
                }
                Ok(serde_json::to_value(self.signed_membership_for_export()?)?)
            }
            "list_remote_user_mappings" => {
                if input != serde_json::json!({}) {
                    bail!("list_remote_user_mappings accepts no input")
                }
                Ok(serde_json::to_value(self.remote_user_mappings()?)?)
            }
            "provision_cluster_anchor" => {
                let cluster_id = input
                    .get("cluster_id")
                    .and_then(serde_json::Value::as_str)
                    .context("cluster_id is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("provision_cluster_anchor accepts only cluster_id")
                }
                let anchor = self.provision_cluster_anchor(cluster_id).await?;
                self.publish_nodes_changed();
                Ok(serde_json::to_value(anchor)?)
            }
            "trust_primary_membership" => {
                let trust: TrustPrimaryMembershipInput = serde_json::from_value(input)?;
                let result = self.trust_primary_membership(trust).await?;
                self.publish_nodes_changed();
                Ok(result)
            }
            "rotate_isolated_primary_identity" => {
                if input != serde_json::json!({}) {
                    bail!("rotate_isolated_primary_identity accepts no input")
                }
                let anchor = self.rotate_isolated_primary_identity().await?;
                self.publish_nodes_changed();
                Ok(serde_json::json!({
                    "rotated": true,
                    "cluster_id": anchor.cluster_id,
                    "primary_node_id": anchor.primary_node_id,
                    "primary_public_key": anchor.primary_public_key,
                    "membership_revision": anchor.membership_revision,
                    "membership_digest": anchor.membership_digest,
                    "multi_member_rotation_supported": false,
                    "crash_failover_enabled": false
                }))
            }
            "configure" => {
                let configuration: NodeConfiguration = serde_json::from_value(input)?;
                Self::validate_configuration(&configuration)?;
                let previous = self.configuration()?;
                Self::validate_configuration_transition(previous.as_ref(), &configuration)?;
                if let Some(anchor) = self.cluster_anchor()?
                    && (configuration.mode != NodeMode::MasterSlave
                        || configuration.local_node_id != anchor.primary_node_id
                        || configuration.master_node_id.as_deref()
                            != Some(anchor.primary_node_id.as_str()))
                {
                    bail!(
                        "configured node identity cannot change after cluster anchor provisioning"
                    )
                }
                if let Some(previous) = previous {
                    let previous_primary = if previous.mode == NodeMode::MasterSlave
                        && previous.master_node_id.as_deref()
                            != Some(previous.local_node_id.as_str())
                    {
                        previous.master_node_id.clone()
                    } else {
                        None
                    };
                    let next_primary = if configuration.mode == NodeMode::MasterSlave
                        && configuration.master_node_id.as_deref()
                            != Some(configuration.local_node_id.as_str())
                    {
                        configuration.master_node_id.clone()
                    } else {
                        None
                    };
                    if let Some(previous_primary) = previous_primary
                        && Some(&previous_primary) != next_primary.as_ref()
                    {
                        self.clear_replicated_policy(&previous_primary)?;
                    }
                }
                let serialized = serde_json::to_string(&configuration)?;
                self.store()?.transaction(|transaction| {
                    let anchor: String = transaction.query_row(
                        "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
                        (CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY),
                        |row| row.get(0),
                    )?;
                    if !anchor.is_empty() {
                        let anchor: NodeClusterAnchor = serde_json::from_str(&anchor)?;
                        validate_cluster_anchor(&anchor)?;
                        if configuration.mode != NodeMode::MasterSlave
                            || configuration.local_node_id != anchor.primary_node_id
                            || configuration.master_node_id.as_deref()
                                != Some(anchor.primary_node_id.as_str())
                        {
                            bail!("configured node identity cannot change after cluster anchor provisioning")
                        }
                    }
                    transaction.execute(
                        "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                        (CONFIG_NAMESPACE, CONFIG_KEY, serialized),
                    )?;
                    Ok(())
                })?;
                self.publish_nodes_changed();
                Ok(serde_json::to_value(configuration)?)
            }
            "upsert_peer" => {
                let mut peer: NodePeer = serde_json::from_value(input)?;
                self.validate_peer(&peer)?;
                peer.identity_public_key.make_ascii_lowercase();
                let signing_key = self.membership_signing_key_if_anchored().await?;
                persist_peer_transition(&self.store()?, &peer, signing_key.as_ref())?;
                self.publish_nodes_changed();
                Ok(serde_json::to_value(peer)?)
            }
            "accept_enrollment" => {
                let request: NodeEnrollmentRequest = serde_json::from_value(input)?;
                let now = now_unix_seconds()?;
                validate_enrollment_request(&request, now)?;
                self.validate_enrollment_target(&request)?;
                let peer = NodePeer {
                    node_id: request.node_id.clone(),
                    identity_public_key: request.identity_public_key.to_ascii_lowercase(),
                    revoked: false,
                };
                let signing_key = self.membership_signing_key_if_anchored().await?;
                accept_enrollment_once(&self.store()?, &request, &peer, now, signing_key.as_ref())?;
                self.publish_nodes_changed();
                Ok(serde_json::to_value(peer)?)
            }
            "create_enrollment_request" => {
                if input != serde_json::json!({}) {
                    bail!("create_enrollment_request does not accept input")
                }
                Ok(serde_json::to_value(
                    self.create_enrollment_request().await?,
                )?)
            }
            "revoke_peer" => {
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                let mut peer: NodePeer = self
                    .store()?
                    .get(PEERS_NAMESPACE, id)?
                    .ok_or_else(|| anyhow!("node peer does not exist"))
                    .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
                if self.clear_policy_for_removed_authority(id, false)? {
                    peer = self.peer(id)?;
                } else {
                    peer.revoked = true;
                    let signing_key = self.membership_signing_key_if_anchored().await?;
                    persist_peer_transition(&self.store()?, &peer, signing_key.as_ref())?;
                }
                self.publish_nodes_changed();
                Ok(serde_json::to_value(peer)?)
            }
            "remove_peer" => {
                let id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("node_id is required"))?;
                validate_node_id(id)?;
                self.clear_policy_for_removed_authority(id, true)?;
                let signing_key = self.membership_signing_key_if_anchored().await?;
                self.remove_peer_state(id, signing_key.as_ref())?;
                self.publish_nodes_changed();
                Ok(serde_json::json!({"removed": id}))
            }
            "map_remote_user" => {
                let issuer_node_id = input
                    .get("issuer_node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("issuer_node_id is required")?;
                let source_subject_id = input
                    .get("source_subject_id")
                    .and_then(serde_json::Value::as_str)
                    .context("source_subject_id is required")?;
                let target_user_id = input
                    .get("target_user_id")
                    .and_then(serde_json::Value::as_str)
                    .context("target_user_id is required")?;
                let mapping = self.set_remote_user_mapping(
                    issuer_node_id,
                    source_subject_id,
                    target_user_id,
                )?;
                Ok(serde_json::to_value(mapping)?)
            }
            "unmap_remote_user" => {
                let issuer_node_id = input
                    .get("issuer_node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("issuer_node_id is required")?;
                let source_subject_id = input
                    .get("source_subject_id")
                    .and_then(serde_json::Value::as_str)
                    .context("source_subject_id is required")?;
                Ok(serde_json::json!({
                    "removed": self.remove_remote_user_mapping(issuer_node_id, source_subject_id)?
                }))
            }
            "publish_endpoint" => {
                let advertisement: NodeEndpointAdvertisement = serde_json::from_value(input)?;
                let peer = self.peer(&advertisement.node_id)?;
                validate_advertisement(&advertisement, &peer, now_unix_seconds()?)?;
                let imported = self.upsert_endpoint_advertisement(advertisement.clone())?;
                let mut result = serde_json::to_value(&advertisement)?;
                if imported {
                    // A newly accepted signed route is fanned out once to configured peers.
                    // Recipients deduplicate exact revisions before relaying, which bounds a
                    // cyclic mesh without trusting an unsigned hop count or weakening identity
                    // validation.
                    result["propagation"] =
                        self.relay_endpoint_advertisement(&advertisement).await?;
                } else {
                    result["propagation"] = serde_json::json!({
                        "attempted": 0,
                        "delivered": 0,
                        "skipped_capacity": 0,
                        "complete": true,
                        "results": [],
                        "duplicate": true,
                    });
                }
                Ok(result)
            }
            "select_endpoint" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("resource is required"))?;
                self.refresh_endpoint_routes_if_needed(resource).await?;
                Ok(serde_json::to_value(
                    self.select_endpoint(resource, now_unix_seconds()?)?,
                )?)
            }
            "list_endpoint_advertisements" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .context("resource is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("list_endpoint_advertisements accepts only resource")
                }
                Ok(serde_json::to_value(self.valid_endpoint_advertisements(
                    resource,
                    now_unix_seconds()?,
                )?)?)
            }
            "discover_endpoints" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .context("resource is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("discover_endpoints accepts only resource")
                }
                self.discover_endpoint_advertisements(resource).await
            }
            "measure_endpoint_latencies" => {
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .context("resource is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("measure_endpoint_latencies accepts only resource")
                }
                self.measure_endpoint_latencies(resource).await
            }
            "report_endpoint_failure" => {
                let node_id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("node_id is required")?;
                let resource = input
                    .get("resource")
                    .and_then(serde_json::Value::as_str)
                    .context("resource is required")?;
                if input.as_object().is_none_or(|object| object.len() != 2) {
                    bail!("report_endpoint_failure accepts node_id and resource")
                }
                Ok(serde_json::json!({
                    "node_id": node_id,
                    "resource": resource,
                    "withdrawn": self.report_endpoint_failure(node_id, resource)?,
                }))
            }
            "apply_policy_snapshot" => {
                let snapshot: NodePolicySnapshot = serde_json::from_value(input)?;
                let applied = self.apply_policy_snapshot(snapshot.clone(), now_unix_seconds()?)?;
                Ok(serde_json::json!({
                    "authority_node_id": snapshot.authority_node_id,
                    "sequence": snapshot.sequence,
                    "applied_rules": snapshot.rules.len(),
                    "applied": applied,
                    "duplicate": !applied,
                }))
            }
            "create_policy_snapshot" => {
                let sequence = input
                    .get("sequence")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| anyhow!("sequence is required"))?;
                let sequence = self.reserve_policy_export_sequence(Some(sequence))?;
                Ok(serde_json::to_value(
                    self.create_policy_snapshot(sequence).await?,
                )?)
            }
            "configure_transport" => {
                let configuration: NodeTransportConfiguration = serde_json::from_value(input)?;
                self.validate_transport_configuration(&configuration)?;
                self.store()?.put(
                    TRANSPORT_CONFIG_NAMESPACE,
                    &configuration.node_id,
                    &serde_json::to_string(&configuration)?,
                )?;
                self.publish_nodes_changed();
                Ok(serde_json::json!({
                    "node_id": configuration.node_id,
                    "endpoint": configuration.endpoint,
                    "credential_configured": true,
                }))
            }
            "send_enrollment" => {
                let node_id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("node_id is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("send_enrollment accepts only node_id")
                }
                let request = self.create_enrollment_request().await?;
                self.send_to_peer(node_id, "accept_enrollment", serde_json::to_value(request)?)
                    .await
            }
            "sync_policy_to_peer" => {
                let node_id = input
                    .get("node_id")
                    .and_then(serde_json::Value::as_str)
                    .context("node_id is required")?;
                let sequence = input
                    .get("sequence")
                    .and_then(serde_json::Value::as_u64)
                    .context("sequence is required")?;
                if input.as_object().is_none_or(|object| object.len() != 2) {
                    bail!("sync_policy_to_peer accepts node_id and sequence")
                }
                let sequence = self.reserve_policy_export_sequence(Some(sequence))?;
                let snapshot = self.create_policy_snapshot(sequence).await?;
                self.send_to_peer(
                    node_id,
                    "apply_policy_snapshot",
                    serde_json::to_value(snapshot)?,
                )
                .await
            }
            "sync_policy_to_secondaries" => {
                if input != serde_json::json!({}) {
                    bail!("sync_policy_to_secondaries does not accept input")
                }
                self.sync_policy_to_secondaries().await
            }
            "start_graceful_handover" => {
                let target = input
                    .get("replacement_primary_id")
                    .and_then(serde_json::Value::as_str)
                    .context("replacement_primary_id is required")?;
                if input.as_object().is_none_or(|object| object.len() != 1) {
                    bail!("start_graceful_handover accepts only replacement_primary_id")
                }
                self.start_graceful_handover(target).await
            }
            "prepare_graceful_handover" => {
                let prepare: GracefulHandoverPrepare = serde_json::from_value(input)?;
                self.receive_graceful_prepare(prepare).await
            }
            "commit_graceful_handover" => {
                let commit: GracefulHandoverCommit = serde_json::from_value(input)?;
                self.receive_graceful_commit(commit).await
            }
            "repair_graceful_handover" => {
                if input != serde_json::json!({}) {
                    bail!("repair_graceful_handover accepts no input")
                }
                let results = self.repair_graceful_handover().await?;
                let complete = results
                    .iter()
                    .all(|result| result["committed"].as_bool() == Some(true));
                Ok(serde_json::json!({"complete":complete,"results":results}))
            }
            "publish_endpoint_to_peer" => {
                #[derive(Deserialize)]
                struct Input {
                    node_id: String,
                    resource: String,
                    endpoint: String,
                    latency_millis: u32,
                    #[serde(default = "default_endpoint_capacity_weight")]
                    capacity_weight: u16,
                }
                let request: Input = serde_json::from_value(input)?;
                self.publish_endpoint_to_peer(
                    &request.node_id,
                    request.resource,
                    request.endpoint,
                    request.latency_millis,
                    request.capacity_weight,
                )
                .await
            }
            "publish_endpoint_to_mesh" => {
                #[derive(Deserialize)]
                struct Input {
                    resource: String,
                    endpoint: String,
                    latency_millis: u32,
                    #[serde(default = "default_endpoint_capacity_weight")]
                    capacity_weight: u16,
                }
                let request: Input = serde_json::from_value(input)?;
                self.publish_endpoint_to_mesh(
                    request.resource,
                    request.endpoint,
                    request.latency_millis,
                    request.capacity_weight,
                )
                .await
            }
            _ => bail!("unknown nodes operation"),
        }
    }
}
