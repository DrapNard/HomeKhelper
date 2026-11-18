//! Linux libvirt fencing adapter.
//!
//! This adapter can fence only nodes explicitly declared local to one hypervisor and its
//! root-owned helper allowlist. It is not a cross-host fencing mechanism, and it does not make
//! primary-secondary crash failover ready by itself.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_privileged::{
    LibvirtAuthorityCheckCommand, LibvirtFenceCommand, LibvirtFenceGrantClaims,
    LibvirtFenceReceipt, MAX_REQUEST_BYTES, PrivilegedRequest, PrivilegedResponse,
    SignedLibvirtFenceGrant,
};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use super::{PrimaryFencingProvider, PrimaryTransferFenceReceipt, PrimaryTransferFenceRequest};

const LIBVIRT_PROVIDER_ID_PREFIX: &str = "fence.libvirt.";
const GRANT_MAX_LIFETIME_SECONDS: u64 = 300;
const SOCKET_TIMEOUT: Duration = Duration::from_secs(2);

/// Supplies an administrator/quorum-authorized grant. The implementation must not mint a grant
/// merely because this daemon requested one; the privileged helper independently checks the
/// threshold signatures against its root-owned trust file.
#[async_trait]
pub trait LibvirtFenceGrantSource: Send + Sync {
    async fn issue_grant(
        &self,
        claims: &LibvirtFenceGrantClaims,
    ) -> Result<SignedLibvirtFenceGrant>;
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LibvirtFenceProof {
    command: LibvirtFenceCommand,
    helper_receipt: LibvirtFenceReceipt,
}

/// Primary fence for VMs hosted by one local Linux libvirt system connection.
///
/// Both the old and replacement primaries must be in `local_nodes`, which prevents this adapter
/// from presenting a local VM stop as a universal fence for a remote hypervisor. The privileged
/// helper remains authoritative for the actual node-to-domain mapping.
pub struct LibvirtPrimaryFencingProvider {
    provider_id: String,
    cluster_id: String,
    local_nodes: BTreeSet<String>,
    socket: PathBuf,
    grant_source: Arc<dyn LibvirtFenceGrantSource>,
}

impl LibvirtPrimaryFencingProvider {
    pub fn new(
        hypervisor_id: impl Into<String>,
        cluster_id: impl Into<String>,
        local_nodes: BTreeSet<String>,
        socket: impl Into<PathBuf>,
        grant_source: Arc<dyn LibvirtFenceGrantSource>,
    ) -> Result<Self> {
        let hypervisor_id = hypervisor_id.into();
        let cluster_id = cluster_id.into();
        validate_portable_id(&hypervisor_id, "hypervisor")?;
        validate_portable_id(&cluster_id, "cluster")?;
        if local_nodes.len() < 2 {
            bail!("libvirt local fencing requires at least two explicitly local cluster nodes")
        }
        for node in &local_nodes {
            validate_portable_id(node, "node")?;
        }
        let provider_id = format!("{LIBVIRT_PROVIDER_ID_PREFIX}{hypervisor_id}");
        if provider_id.len() > 128 {
            bail!("libvirt hypervisor identifier is too long for a provider ID")
        }
        let socket = socket.into();
        if !socket.is_absolute() {
            bail!("privileged helper socket path must be absolute")
        }
        Ok(Self {
            provider_id,
            cluster_id,
            local_nodes,
            socket,
            grant_source,
        })
    }

    fn ensure_local_pair(&self, request: &PrimaryTransferFenceRequest) -> Result<()> {
        request.validate()?;
        if request.cluster_id != self.cluster_id {
            bail!("libvirt fencing provider is configured for another cluster")
        }
        if !self.local_nodes.contains(&request.current_primary_id)
            || !self.local_nodes.contains(&request.replacement_primary_id)
        {
            bail!("libvirt fencing target is remote or not proven local to this hypervisor")
        }
        Ok(())
    }

    fn check_local_authority(&self, node_id: &str, authority_epoch: u64) -> Result<()> {
        if !self.local_nodes.contains(node_id) {
            bail!("node is remote or not allowlisted on this libvirt hypervisor")
        }
        let command = LibvirtAuthorityCheckCommand {
            cluster_id: self.cluster_id.clone(),
            node_id: node_id.to_owned(),
            authority_epoch,
        };
        match helper_request(
            &self.socket,
            PrivilegedRequest::CheckLibvirtAuthority { command },
        )? {
            PrivilegedResponse::LibvirtAuthorityValid {
                cluster_id,
                node_id: checked_node,
                authority_epoch: checked_epoch,
            } if cluster_id == self.cluster_id
                && checked_node == node_id
                && checked_epoch == authority_epoch =>
            {
                Ok(())
            }
            PrivilegedResponse::Rejected { message } => {
                bail!("privileged libvirt authority check rejected: {message}")
            }
            _ => bail!("privileged helper returned an unexpected authority-check response"),
        }
    }
}

#[async_trait]
impl PrimaryFencingProvider for LibvirtPrimaryFencingProvider {
    fn provider_id(&self) -> &str {
        // Provider IDs are constructed from a validated portable hypervisor identifier.
        &self.provider_id
    }

    async fn fence_primary(
        &self,
        request: &PrimaryTransferFenceRequest,
    ) -> Result<PrimaryTransferFenceReceipt> {
        self.ensure_local_pair(request)?;
        // The root-owned helper allowlist is the final authority on whether both VMs really
        // belong to this hypervisor. A caller-supplied local-node hint alone cannot authorize a
        // local stop followed by a remote promotion.
        self.check_local_authority(
            &request.current_primary_id,
            request.next_authority_epoch.saturating_sub(1),
        )?;
        self.check_local_authority(
            &request.replacement_primary_id,
            request.next_authority_epoch,
        )?;
        let now = unix_time_seconds()?;
        let claims = LibvirtFenceGrantClaims {
            version: 1,
            cluster_id: request.cluster_id.clone(),
            node_id: request.current_primary_id.clone(),
            authority_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            issued_at_unix_seconds: now,
            expires_at_unix_seconds: now
                .checked_add(GRANT_MAX_LIFETIME_SECONDS)
                .ok_or_else(|| anyhow!("libvirt grant expiry overflow"))?,
        };
        let grant = self.grant_source.issue_grant(&claims).await?;
        if grant.claims != claims {
            bail!("libvirt grant source returned claims for another fencing request")
        }
        let command = LibvirtFenceCommand {
            cluster_id: request.cluster_id.clone(),
            node_id: request.current_primary_id.clone(),
            authority_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            grant,
        };
        let helper_receipt = match helper_request(
            &self.socket,
            PrivilegedRequest::FenceLibvirtNode {
                command: command.clone(),
            },
        )? {
            PrivilegedResponse::LibvirtNodeFenced { receipt } => receipt,
            PrivilegedResponse::Rejected { message } => {
                bail!("privileged libvirt fence rejected: {message}")
            }
            _ => bail!("privileged helper returned an unexpected fencing response"),
        };
        let verified = self.verify_helper_fence(&command)?;
        if verified != helper_receipt {
            bail!("libvirt fence changed before its durable verification")
        }
        let receipt = PrimaryTransferFenceReceipt {
            version: 1,
            provider_id: self.provider_id().to_owned(),
            cluster_id: helper_receipt.cluster_id.clone(),
            fenced_node_id: helper_receipt.node_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            authority_epoch: helper_receipt.authority_epoch,
            operation_id: helper_receipt.operation_id.clone(),
            issued_at_unix_seconds: unix_time_seconds()?,
            provider_proof: serde_json::to_string(&LibvirtFenceProof {
                command,
                helper_receipt,
            })?,
        };
        receipt.validate_binding(request, self.provider_id())?;
        Ok(receipt)
    }

    async fn verify_receipt(
        &self,
        request: &PrimaryTransferFenceRequest,
        receipt: &PrimaryTransferFenceReceipt,
    ) -> Result<()> {
        self.ensure_local_pair(request)?;
        receipt.validate_binding(request, self.provider_id())?;
        let proof: LibvirtFenceProof = serde_json::from_str(&receipt.provider_proof)
            .context("decode privileged libvirt fence proof")?;
        if proof.command.cluster_id != request.cluster_id
            || proof.command.node_id != request.current_primary_id
            || proof.command.authority_epoch != request.next_authority_epoch
            || proof.command.operation_id != request.operation_id
            || proof.helper_receipt.cluster_id != receipt.cluster_id
            || proof.helper_receipt.node_id != receipt.fenced_node_id
            || proof.helper_receipt.authority_epoch != receipt.authority_epoch
            || proof.helper_receipt.operation_id != receipt.operation_id
        {
            bail!("libvirt fence proof is not bound to the transfer receipt")
        }
        let persisted = self.verify_helper_fence(&proof.command)?;
        if persisted != proof.helper_receipt {
            bail!("libvirt helper's durable fence record no longer matches the receipt")
        }
        Ok(())
    }

    fn validate_node_policy_authority(&self, node_id: &str, authority_epoch: u64) -> Result<()> {
        self.check_local_authority(node_id, authority_epoch)
    }

    async fn ensure_node_unfenced(&self, node_id: &str, authority_epoch: u64) -> Result<()> {
        self.check_local_authority(node_id, authority_epoch)
    }
}

impl LibvirtPrimaryFencingProvider {
    fn verify_helper_fence(&self, command: &LibvirtFenceCommand) -> Result<LibvirtFenceReceipt> {
        match helper_request(
            &self.socket,
            PrivilegedRequest::VerifyLibvirtFence {
                command: command.clone(),
            },
        )? {
            PrivilegedResponse::LibvirtFenceVerified { receipt } => Ok(receipt),
            PrivilegedResponse::Rejected { message } => {
                bail!("privileged libvirt fence verification rejected: {message}")
            }
            _ => bail!("privileged helper returned an unexpected fence-verification response"),
        }
    }
}

fn helper_request(socket: &Path, request: PrivilegedRequest) -> Result<PrivilegedResponse> {
    let mut stream = UnixStream::connect(socket).context("connect to privileged libvirt helper")?;
    stream.set_read_timeout(Some(SOCKET_TIMEOUT))?;
    stream.set_write_timeout(Some(SOCKET_TIMEOUT))?;
    let bytes = serde_json::to_vec(&request).context("serialize privileged libvirt request")?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        bail!("privileged libvirt request exceeds the helper protocol limit")
    }
    stream
        .write_all(&bytes)
        .context("write privileged libvirt request")?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut response_bytes = Vec::new();
    stream
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut response_bytes)
        .context("read privileged libvirt response")?;
    if response_bytes.len() as u64 > MAX_REQUEST_BYTES {
        bail!("privileged libvirt response exceeds the helper protocol limit")
    }
    serde_json::from_slice(&response_bytes).context("decode privileged libvirt response")
}

fn validate_portable_id(value: &str, name: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("libvirt fencing {name} identifier is invalid")
    }
    Ok(())
}

fn unix_time_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock predates the Unix epoch")?
        .as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use homekhelper_privileged::{LibvirtFenceGrantSignature, PrivilegedRequest};
    use std::{
        os::unix::net::UnixListener,
        sync::atomic::{AtomicUsize, Ordering},
        thread,
    };

    struct TestGrantSource {
        key: SigningKey,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl LibvirtFenceGrantSource for TestGrantSource {
        async fn issue_grant(
            &self,
            claims: &LibvirtFenceGrantClaims,
        ) -> Result<SignedLibvirtFenceGrant> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut bytes = b"HomeKhelper-LibvirtFenceGrant-v1\0".to_vec();
            bytes.extend(serde_json::to_vec(claims)?);
            Ok(SignedLibvirtFenceGrant {
                claims: claims.clone(),
                signatures: vec![LibvirtFenceGrantSignature {
                    key_id: "test-key".into(),
                    signature_hex: hex(&self.key.sign(&bytes).to_bytes()),
                }],
            })
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn provider(socket: &Path, grant_calls: Arc<AtomicUsize>) -> LibvirtPrimaryFencingProvider {
        LibvirtPrimaryFencingProvider::new(
            "host-a",
            "cluster-a",
            BTreeSet::from(["node-old".into(), "node-new".into()]),
            socket,
            Arc::new(TestGrantSource {
                key: SigningKey::from_bytes(&[27; 32]),
                calls: grant_calls,
            }),
        )
        .unwrap()
    }

    fn request() -> PrimaryTransferFenceRequest {
        PrimaryTransferFenceRequest {
            version: 1,
            cluster_id: "cluster-a".into(),
            current_primary_id: "node-old".into(),
            replacement_primary_id: "node-new".into(),
            next_authority_epoch: 2,
            operation_id: "planned-transfer-2".into(),
        }
    }

    fn serve_requests(socket: &Path, count: usize) -> thread::JoinHandle<()> {
        let listener = UnixListener::bind(socket).unwrap();
        thread::spawn(move || {
            for index in 0..count {
                let (mut stream, _) = listener.accept().unwrap();
                let request: PrivilegedRequest = serde_json::from_reader(&mut stream).unwrap();
                let response = match request {
                    PrivilegedRequest::CheckLibvirtAuthority { command } if index < 2 => {
                        PrivilegedResponse::LibvirtAuthorityValid {
                            cluster_id: command.cluster_id,
                            node_id: command.node_id,
                            authority_epoch: command.authority_epoch,
                        }
                    }
                    PrivilegedRequest::FenceLibvirtNode { command } if index == 2 => {
                        let receipt = LibvirtFenceReceipt {
                            cluster_id: command.cluster_id,
                            node_id: command.node_id,
                            domain_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
                            authority_epoch: command.authority_epoch,
                            operation_id: command.operation_id,
                        };
                        PrivilegedResponse::LibvirtNodeFenced { receipt }
                    }
                    PrivilegedRequest::VerifyLibvirtFence { command } => {
                        PrivilegedResponse::LibvirtFenceVerified {
                            receipt: LibvirtFenceReceipt {
                                cluster_id: command.cluster_id,
                                node_id: command.node_id,
                                domain_uuid: "12345678-abcd-90ef-1234-567890abcdef".into(),
                                authority_epoch: command.authority_epoch,
                                operation_id: command.operation_id,
                            },
                        }
                    }
                    other => panic!("unexpected privileged request: {other:?}"),
                };
                serde_json::to_writer(&mut stream, &response).unwrap();
            }
        })
    }

    #[tokio::test]
    async fn local_libvirt_provider_fences_verifies_and_rechecks_helper_ledger() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-fence-provider-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir(&root).unwrap();
        let socket = root.join("helper.sock");
        let grant_calls = Arc::new(AtomicUsize::new(0));
        let provider = provider(&socket, Arc::clone(&grant_calls));
        let server = serve_requests(&socket, 5);
        let request = request();

        let receipt = provider.fence_primary(&request).await.unwrap();
        assert_eq!(receipt.provider_id, "fence.libvirt.host-a");
        provider.verify_receipt(&request, &receipt).await.unwrap();
        assert_eq!(grant_calls.load(Ordering::SeqCst), 1);

        server.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn libvirt_provider_refuses_remote_or_ambiguous_transfer_targets_before_helper_call() {
        let root =
            std::env::temp_dir().join(format!("homekhelper-fence-remote-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let grant_calls = Arc::new(AtomicUsize::new(0));
        let provider = provider(&root.join("missing.sock"), Arc::clone(&grant_calls));
        let remote_request = PrimaryTransferFenceRequest {
            replacement_primary_id: "remote-node".into(),
            ..request()
        };

        assert!(provider.fence_primary(&remote_request).await.is_err());
        assert_eq!(grant_calls.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn local_authority_check_uses_helper_and_denies_remote_nodes() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-authority-provider-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir(&root).unwrap();
        let socket = root.join("helper.sock");
        let grant_calls = Arc::new(AtomicUsize::new(0));
        let provider = provider(&socket, grant_calls);
        let server = serve_authority_check(&socket);

        provider
            .validate_node_policy_authority("node-old", 2)
            .unwrap();
        assert!(
            provider
                .validate_node_policy_authority("remote-node", 2)
                .is_err()
        );
        server.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    fn serve_authority_check(socket: &Path) -> thread::JoinHandle<()> {
        let listener = UnixListener::bind(socket).unwrap();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            match serde_json::from_reader::<_, PrivilegedRequest>(&mut stream).unwrap() {
                PrivilegedRequest::CheckLibvirtAuthority { command } => {
                    serde_json::to_writer(
                        &mut stream,
                        &PrivilegedResponse::LibvirtAuthorityValid {
                            cluster_id: command.cluster_id,
                            node_id: command.node_id,
                            authority_epoch: command.authority_epoch,
                        },
                    )
                    .unwrap();
                }
                other => panic!("unexpected privileged authority request: {other:?}"),
            }
        })
    }
}
