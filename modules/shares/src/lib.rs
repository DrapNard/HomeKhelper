use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_privileged::{
    PrivilegedRequest, PrivilegedResponse, SambaAccountApply, ShareDefinition, ShareProvider,
};
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    net::IpAddr,
    path::{Component, Path, PathBuf},
    sync::{Arc, RwLock},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

const SHARES_NAMESPACE: &str = "shares";
const SAMBA_ACCOUNTS_NAMESPACE: &str = "shares.samba.accounts";
const HELPER_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_ALLOWED_CLIENTS: usize = 64;
const MAX_SMB_USERS: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShareProtocol {
    Smb,
    Nfs,
    Webdav,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Share {
    pub id: String,
    pub name: String,
    /// A relative directory below HomeKhelper's managed share root.
    pub path: String,
    pub protocol: ShareProtocol,
    pub read_only: bool,
    #[serde(default)]
    pub allowed_clients: Vec<String>,
    /// Existing Samba account names allowed to authenticate to this SMB share. Passwords are
    /// deliberately not part of a share definition and are never persisted in SQLite.
    #[serde(default)]
    pub allowed_users: Vec<String>,
}

/// Persistent desired Samba identity. Its password is an opaque SecretStore key, never SQLite
/// state and never returned by list operations.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SambaAccountPlan {
    pub username: String,
    pub password_secret_key: String,
    #[serde(default = "samba_account_enabled")]
    pub enabled: bool,
}

fn samba_account_enabled() -> bool {
    true
}

/// A normalized definition passed across the share-core/transport boundary. The transport never
/// receives an untrusted relative path; it gets the canonical managed directory selected by core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedShare {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub protocol: ShareProtocol,
    pub read_only: bool,
    pub allowed_clients: Vec<String>,
    pub allowed_users: Vec<String>,
}

/// Implemented by the narrow privileged transport client. It applies the complete desired share
/// set atomically; individual plugins never edit provider configuration files directly.
#[async_trait]
pub trait ShareApplier: Send + Sync {
    async fn apply(&self, shares: Vec<AppliedShare>) -> Result<()>;
}

#[async_trait]
pub trait SambaAccountApplier: Send + Sync {
    async fn apply_account(&self, account: SambaAccountApply) -> Result<()>;
    async fn remove_account(&self, username: String) -> Result<()>;
    async fn set_account_enabled(
        &self,
        username: String,
        previous_enabled: bool,
        enabled: bool,
    ) -> Result<()>;
}

/// Typed client for the separately deployed privileged helper. The daemon never executes a
/// privileged command itself; it can only send a complete, bounded share configuration over the
/// administrator-protected local socket.
pub struct UnixSocketShareApplier {
    socket: PathBuf,
}

impl UnixSocketShareApplier {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    fn request(shares: Vec<AppliedShare>) -> PrivilegedRequest {
        PrivilegedRequest::ApplyShares {
            shares: shares
                .into_iter()
                .map(|share| ShareDefinition {
                    id: share.id,
                    name: share.name,
                    path: share.path,
                    provider: match share.protocol {
                        ShareProtocol::Smb => ShareProvider::Smb,
                        ShareProtocol::Nfs => ShareProvider::Nfs,
                        ShareProtocol::Webdav => ShareProvider::Webdav,
                    },
                    read_only: share.read_only,
                    allowed_clients: share.allowed_clients,
                    allowed_users: share.allowed_users,
                })
                .collect(),
        }
    }
}

fn validate_share_apply_response(response: PrivilegedResponse) -> Result<()> {
    match response {
        PrivilegedResponse::Applied => Ok(()),
        PrivilegedResponse::Containers { .. } => {
            bail!("privileged share helper returned an unexpected container response")
        }
        PrivilegedResponse::HostFilesystemEntries { .. }
        | PrivilegedResponse::HostFilesystemText { .. }
        | PrivilegedResponse::HostFilesystemWritten { .. }
        | PrivilegedResponse::HostFilesystemArchiveCreated { .. } => {
            bail!("privileged share helper returned an unexpected host filesystem response")
        }
        PrivilegedResponse::StorageFormatted { .. }
        | PrivilegedResponse::StorageMounted { .. }
        | PrivilegedResponse::StorageUnmounted { .. }
        | PrivilegedResponse::StorageMountRecovered { .. }
        | PrivilegedResponse::StorageMounts { .. }
        | PrivilegedResponse::BtrfsMountDiagnostics { .. }
        | PrivilegedResponse::MdRaidCreated { .. }
        | PrivilegedResponse::MdRaidAssembled { .. }
        | PrivilegedResponse::LuksFormatted { .. }
        | PrivilegedResponse::LuksOpened { .. }
        | PrivilegedResponse::LuksMounted { .. }
        | PrivilegedResponse::LuksClosed { .. }
        | PrivilegedResponse::LuksStatus { .. }
        | PrivilegedResponse::LuksKeyRotated { .. }
        | PrivilegedResponse::LuksRecoveryKeyEnrolled { .. }
        | PrivilegedResponse::LuksRecoveryKeyRemoved { .. }
        | PrivilegedResponse::LuksRecoveryKeyRotated { .. }
        | PrivilegedResponse::LuksBootUnlockEnabled { .. }
        | PrivilegedResponse::LuksBootUnlockDisabled { .. }
        | PrivilegedResponse::ApfsVolumeManaged { .. }
        | PrivilegedResponse::ManagedVolumeRoots { .. }
        | PrivilegedResponse::ManagedVolumesPurged { .. }
        | PrivilegedResponse::ManagedVolumePurgeAcknowledged { .. }
        | PrivilegedResponse::ManagedVolumeCopies { .. }
        | PrivilegedResponse::ManagedVolumeCopied { .. }
        | PrivilegedResponse::ManagedVolumeCopyPreflight { .. }
        | PrivilegedResponse::ManagedVolumeCopiesRecovered { .. }
        | PrivilegedResponse::ManagedVolumeCopyRolledBack { .. }
        | PrivilegedResponse::ManagedVolumeRetired { .. }
        | PrivilegedResponse::ManagedStateBackupSnapshotCreated { .. }
        | PrivilegedResponse::ManagedStateBackupSnapshotReleased { .. }
        | PrivilegedResponse::ManagedBackupSnapshotCreated { .. }
        | PrivilegedResponse::ManagedBackupSnapshotReleased { .. }
        | PrivilegedResponse::ManagedBackupSnapshots { .. }
        | PrivilegedResponse::ManagedBackupSnapshotOrphans { .. }
        | PrivilegedResponse::ManagedBackupSnapshotCleaned { .. }
        | PrivilegedResponse::ManagedBackupVolumeRestorePrepared { .. }
        | PrivilegedResponse::ManagedBackupVolumeRestoreCommitted { .. }
        | PrivilegedResponse::ManagedBackupVolumeRestoreFinalized { .. }
        | PrivilegedResponse::ManagedBackupVolumeRestoreAborted { .. }
        | PrivilegedResponse::ManagedBackupVolumeRestoreResumed { .. }
        | PrivilegedResponse::ManagedBackupVolumeRestores { .. } => {
            bail!("privileged share helper returned an unexpected storage response")
        }
        PrivilegedResponse::PowerScheduled { .. } => {
            bail!("privileged share helper returned an unexpected power response")
        }
        PrivilegedResponse::LibvirtNodeFenced { .. }
        | PrivilegedResponse::LibvirtFenceVerified { .. } => {
            bail!("privileged share helper returned an unexpected fencing response")
        }
        PrivilegedResponse::LibvirtAuthorityValid { .. } => {
            bail!("privileged share helper returned an unexpected authority response")
        }
        PrivilegedResponse::TpmCredential { .. } => {
            bail!("privileged share helper returned an unexpected TPM response")
        }
        PrivilegedResponse::SystemPackages { .. }
        | PrivilegedResponse::SystemPackageInventory { .. } => {
            bail!("privileged share helper returned an unexpected package response")
        }
        PrivilegedResponse::GenerationJobStarted { .. } => {
            bail!("privileged share helper returned an unexpected generation response")
        }
        PrivilegedResponse::CoreReleaseRefreshed { .. } => {
            bail!("privileged share helper returned an unexpected core release response")
        }
        PrivilegedResponse::CoreReleaseCandidatePrepared { .. } => {
            bail!("privileged share helper returned an unexpected core release candidate response")
        }
        PrivilegedResponse::Rejected { message } => {
            bail!("privileged share apply rejected: {message}")
        }
    }
}

#[async_trait]
impl SambaAccountApplier for UnixSocketShareApplier {
    async fn apply_account(&self, account: SambaAccountApply) -> Result<()> {
        let request = Zeroizing::new(serde_json::to_vec(
            &PrivilegedRequest::ApplySambaAccounts {
                accounts: vec![account],
            },
        )?);
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("Samba account request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_REQUEST_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|error| anyhow!("connect to privileged Samba helper: {error}"))?;
            stream.write_all(request.as_slice()).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            match serde_json::from_slice(&response)
                .map_err(|error| anyhow!("invalid privileged Samba response: {error}"))?
            {
                PrivilegedResponse::Applied => Ok(()),
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged Samba account apply rejected: {message}")
                }
                _ => bail!("privileged Samba helper returned an unexpected response"),
            }
        })
        .await
        .context("privileged Samba helper did not respond within five seconds")?
    }

    async fn remove_account(&self, username: String) -> Result<()> {
        let request = serde_json::to_vec(&PrivilegedRequest::RemoveSambaAccounts {
            usernames: vec![username],
        })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("Samba account removal request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_REQUEST_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|error| anyhow!("connect to privileged Samba helper: {error}"))?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            match serde_json::from_slice(&response)
                .map_err(|error| anyhow!("invalid privileged Samba response: {error}"))?
            {
                PrivilegedResponse::Applied => Ok(()),
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged Samba account removal rejected: {message}")
                }
                _ => bail!("privileged Samba helper returned an unexpected response"),
            }
        })
        .await
        .context("privileged Samba helper did not respond within five seconds")?
    }

    async fn set_account_enabled(
        &self,
        username: String,
        previous_enabled: bool,
        enabled: bool,
    ) -> Result<()> {
        let request = serde_json::to_vec(&PrivilegedRequest::SetSambaAccountEnabled {
            username,
            previous_enabled,
            enabled,
        })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("Samba account state request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_REQUEST_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|error| anyhow!("connect to privileged Samba helper: {error}"))?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            match serde_json::from_slice(&response)
                .map_err(|error| anyhow!("invalid privileged Samba response: {error}"))?
            {
                PrivilegedResponse::Applied => Ok(()),
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged Samba account state change rejected: {message}")
                }
                _ => bail!("privileged Samba helper returned an unexpected response"),
            }
        })
        .await
        .context("privileged Samba helper did not respond within five seconds")?
    }
}

#[async_trait]
impl ShareApplier for UnixSocketShareApplier {
    async fn apply(&self, shares: Vec<AppliedShare>) -> Result<()> {
        let request = serde_json::to_vec(&Self::request(shares))?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("share transport request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_REQUEST_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|error| anyhow!("connect to privileged share helper: {error}"))?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("privileged helper response exceeds 1 MiB")
            }
            let helper_response = serde_json::from_slice(&response)
                .map_err(|error| anyhow!("invalid privileged helper response: {error}"))?;
            validate_share_apply_response(helper_response)
        })
        .await
        .context("privileged share helper did not respond within five seconds")?
    }
}

pub struct SharesPlugin {
    root: PathBuf,
    state: RwLock<Option<StateStore>>,
    applier: Option<Arc<dyn ShareApplier>>,
    secrets: Option<Arc<dyn SecretStore>>,
    samba_account_applier: Option<Arc<dyn SambaAccountApplier>>,
    mutation_gate: tokio::sync::Mutex<()>,
}

impl Default for SharesPlugin {
    fn default() -> Self {
        Self::new("data/shares")
    }
}

impl SharesPlugin {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            state: RwLock::new(None),
            applier: None,
            secrets: None,
            samba_account_applier: None,
            mutation_gate: tokio::sync::Mutex::new(()),
        }
    }

    pub fn with_applier(root: impl Into<PathBuf>, applier: Arc<dyn ShareApplier>) -> Self {
        Self {
            root: root.into(),
            state: RwLock::new(None),
            applier: Some(applier),
            secrets: None,
            samba_account_applier: None,
            mutation_gate: tokio::sync::Mutex::new(()),
        }
    }

    pub fn with_share_and_samba_appliers(
        root: impl Into<PathBuf>,
        shares: Arc<dyn ShareApplier>,
        secrets: Arc<dyn SecretStore>,
        samba_accounts: Arc<dyn SambaAccountApplier>,
    ) -> Self {
        Self {
            root: root.into(),
            state: RwLock::new(None),
            applier: Some(shares),
            secrets: Some(secrets),
            samba_account_applier: Some(samba_accounts),
            mutation_gate: tokio::sync::Mutex::new(()),
        }
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .expect("shares state lock poisoned")
            .clone()
            .ok_or_else(|| anyhow!("plugin not initialized"))
    }

    fn list(&self) -> Result<Vec<Share>> {
        let mut shares: Vec<Share> = self
            .store()?
            .list(SHARES_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        shares.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(shares)
    }

    fn list_samba_accounts(&self) -> Result<Vec<SambaAccountPlan>> {
        let mut accounts: Vec<SambaAccountPlan> = self
            .store()?
            .list(SAMBA_ACCOUNTS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        accounts.sort_by(|left, right| left.username.cmp(&right.username));
        Ok(accounts)
    }

    fn validate_samba_account(plan: &SambaAccountPlan) -> Result<()> {
        if !samba_username(&plan.username) {
            bail!("Samba account username is invalid")
        }
        if !secret_key_reference(&plan.password_secret_key) {
            bail!("Samba account password secret reference is invalid")
        }
        Ok(())
    }

    fn validate_samba_share_accounts(&self, share: &Share) -> Result<()> {
        if !matches!(share.protocol, ShareProtocol::Smb) {
            return Ok(());
        }
        let store = self.store()?;
        for username in &share.allowed_users {
            let value = store
                .get(SAMBA_ACCOUNTS_NAMESPACE, username)?
                .ok_or_else(|| {
                    anyhow!(
                        "Samba account {username} must be configured before granting it share access"
                    )
                })?;
            let plan: SambaAccountPlan = serde_json::from_str(&value)?;
            Self::validate_samba_account(&plan)?;
            if plan.username != *username {
                bail!("Samba account plan does not match the requested username")
            }
        }
        Ok(())
    }

    async fn provision_samba_account(
        &self,
        username: &str,
        context: Option<&InvocationContext>,
    ) -> Result<()> {
        if !samba_username(username) {
            bail!("Samba account username is invalid")
        }
        let value = self
            .store()?
            .get(SAMBA_ACCOUNTS_NAMESPACE, username)?
            .ok_or_else(|| anyhow!("Samba account plan does not exist"))?;
        let plan: SambaAccountPlan = serde_json::from_str(&value)?;
        Self::validate_samba_account(&plan)?;
        let secrets = self
            .secrets
            .as_ref()
            .ok_or_else(|| anyhow!("Samba SecretStore access is unavailable"))?;
        let password = secrets
            .get("shares.samba", &plan.password_secret_key)
            .await?
            .ok_or_else(|| anyhow!("Samba password is not present in SecretStore"))?;
        let password = samba_secret_string(password, "Samba password")?;
        if let Some(context) = context {
            require_samba_secret_permissions(
                context,
                username,
                std::slice::from_ref(&plan.password_secret_key),
            )
            .await?;
        }
        self.samba_account_applier
            .as_ref()
            .ok_or_else(|| anyhow!("Samba account privileged provider is unavailable"))?
            .apply_account(SambaAccountApply {
                username: plan.username,
                password: password.as_str().to_owned(),
                // This operation converges the passdb to the currently configured secret. If a
                // prior call completed but its response was lost, retrying remains safe and the
                // helper can restore the declared credential after a reload failure.
                previous_password: Some(password.as_str().to_owned()),
                enabled: plan.enabled,
                previous_enabled: Some(plan.enabled),
            })
            .await
    }

    async fn rotate_samba_account(
        &self,
        username: &str,
        new_secret_key: &str,
        context: Option<&InvocationContext>,
    ) -> Result<bool> {
        if !samba_username(username) {
            bail!("Samba account username is invalid")
        }
        if !secret_key_reference(new_secret_key) {
            bail!("Samba password secret reference is invalid")
        }
        let store = self.store()?;
        let value = store
            .get(SAMBA_ACCOUNTS_NAMESPACE, username)?
            .ok_or_else(|| anyhow!("Samba account plan does not exist"))?;
        let previous: SambaAccountPlan = serde_json::from_str(&value)?;
        Self::validate_samba_account(&previous)?;
        if previous.password_secret_key == new_secret_key {
            bail!("choose a new SecretStore key before rotating a Samba password")
        }
        // Determine ownership before changing passdb. The serialized mutation gate ensures no
        // other share-core account can begin referencing this key during the rotation.
        let previous_secret_is_shared = store
            .list(SAMBA_ACCOUNTS_NAMESPACE)?
            .into_iter()
            .filter(|(other_username, _)| other_username != username)
            .map(|(_, value)| serde_json::from_str::<SambaAccountPlan>(&value))
            .collect::<std::result::Result<Vec<_>, _>>()?
            .iter()
            .any(|other| other.password_secret_key == previous.password_secret_key);
        let secrets = self
            .secrets
            .as_ref()
            .ok_or_else(|| anyhow!("Samba SecretStore access is unavailable"))?;
        let mut previous_bytes = Zeroizing::new(
            secrets
                .get("shares.samba", &previous.password_secret_key)
                .await?
                .ok_or_else(|| anyhow!("current Samba password is not present in SecretStore"))?,
        );
        let mut next_bytes = Zeroizing::new(
            secrets
                .get("shares.samba", new_secret_key)
                .await?
                .ok_or_else(|| anyhow!("new Samba password is not present in SecretStore"))?,
        );
        let previous_password = samba_secret_string(
            std::mem::take(&mut *previous_bytes),
            "current Samba password",
        )?;
        let next_password =
            samba_secret_string(std::mem::take(&mut *next_bytes), "new Samba password")?;
        if let Some(context) = context {
            require_samba_secret_permissions(
                context,
                username,
                &[
                    previous.password_secret_key.clone(),
                    new_secret_key.to_owned(),
                ],
            )
            .await?;
        }
        let applier = self
            .samba_account_applier
            .as_ref()
            .ok_or_else(|| anyhow!("Samba account privileged provider is unavailable"))?;
        applier
            .apply_account(SambaAccountApply {
                username: username.to_owned(),
                password: next_password.as_str().to_owned(),
                previous_password: Some(previous_password.as_str().to_owned()),
                enabled: previous.enabled,
                previous_enabled: Some(previous.enabled),
            })
            .await?;
        let next = SambaAccountPlan {
            username: username.to_owned(),
            password_secret_key: new_secret_key.to_owned(),
            enabled: previous.enabled,
        };
        if let Err(state_error) = store.put(
            SAMBA_ACCOUNTS_NAMESPACE,
            username,
            &serde_json::to_string(&next)?,
        ) {
            let rollback = applier
                .apply_account(SambaAccountApply {
                    username: username.to_owned(),
                    password: previous_password.as_str().to_owned(),
                    previous_password: Some(next_password.as_str().to_owned()),
                    enabled: previous.enabled,
                    previous_enabled: Some(previous.enabled),
                })
                .await;
            return match rollback {
                Ok(()) => Err(state_error).context("restore Samba account after state commit failure"),
                Err(rollback_error) => Err(state_error).context(format!(
                    "Samba account state commit failed and password compensation failed: {rollback_error:#}"
                )),
            };
        }
        // Keep the old SecretStore value only if another managed Samba account still uses it.
        // A cleanup failure must not turn a committed password rotation into an apparent
        // failure: callers could otherwise retry with the same key and be told it is already
        // active. Report the pending cleanup in the operation result instead.
        if previous_secret_is_shared {
            return Ok(false);
        }
        let cleanup_pending = secrets
            .delete("shares.samba", &previous.password_secret_key)
            .await
            .is_err();
        Ok(cleanup_pending)
    }

    async fn set_samba_account_enabled(&self, username: &str, enabled: bool) -> Result<()> {
        if !samba_username(username) {
            bail!("Samba account username is invalid")
        }
        let store = self.store()?;
        let value = store
            .get(SAMBA_ACCOUNTS_NAMESPACE, username)?
            .ok_or_else(|| anyhow!("Samba account plan does not exist"))?;
        let mut plan: SambaAccountPlan = serde_json::from_str(&value)?;
        Self::validate_samba_account(&plan)?;
        if plan.enabled == enabled {
            return Ok(());
        }
        let applier = self
            .samba_account_applier
            .as_ref()
            .ok_or_else(|| anyhow!("Samba account privileged provider is unavailable"))?;
        applier
            .set_account_enabled(username.to_owned(), plan.enabled, enabled)
            .await?;
        let previous = plan.enabled;
        plan.enabled = enabled;
        if let Err(state_error) = store.put(
            SAMBA_ACCOUNTS_NAMESPACE,
            username,
            &serde_json::to_string(&plan)?,
        ) {
            let rollback = applier
                .set_account_enabled(username.to_owned(), enabled, previous)
                .await;
            return match rollback {
                Ok(()) => Err(state_error).context("restore Samba account after state commit failure"),
                Err(rollback_error) => Err(state_error).context(format!(
                    "Samba account state commit failed and enable-state compensation failed: {rollback_error:#}"
                )),
            };
        }
        Ok(())
    }

    async fn remove_samba_account(&self, username: &str, confirmation: &str) -> Result<()> {
        if !samba_username(username) {
            bail!("Samba account username is invalid")
        }
        if confirmation != format!("remove-samba-account:{username}") {
            bail!("Samba account removal confirmation does not match the username")
        }
        let store = self.store()?;
        let value = store
            .get(SAMBA_ACCOUNTS_NAMESPACE, username)?
            .ok_or_else(|| anyhow!("Samba account plan does not exist"))?;
        let plan: SambaAccountPlan = serde_json::from_str(&value)?;
        Self::validate_samba_account(&plan)?;
        let password_reference_is_shared = store
            .list(SAMBA_ACCOUNTS_NAMESPACE)?
            .into_iter()
            .filter(|(other_username, _)| other_username != username)
            .map(|(_, value)| serde_json::from_str::<SambaAccountPlan>(&value))
            .collect::<std::result::Result<Vec<_>, _>>()?
            .iter()
            .any(|other| other.password_secret_key == plan.password_secret_key);
        if self.list()?.iter().any(|share| {
            matches!(share.protocol, ShareProtocol::Smb)
                && share.allowed_users.iter().any(|user| user == username)
        }) {
            bail!("Samba account is still authorized for one or more SMB shares")
        }

        // Remove the authentication identity first. If SecretStore or SQLite cleanup fails, the
        // desired account plan remains available for an idempotent retry, while no further share
        // definition can authorize this user. The narrow helper never removes the Unix identity.
        self.samba_account_applier
            .as_ref()
            .ok_or_else(|| anyhow!("Samba account privileged provider is unavailable"))?
            .remove_account(plan.username.clone())
            .await?;
        if !password_reference_is_shared {
            self.secrets
                .as_ref()
                .ok_or_else(|| anyhow!("Samba SecretStore access is unavailable"))?
                .delete("shares.samba", &plan.password_secret_key)
                .await?;
        }
        store.delete(SAMBA_ACCOUNTS_NAMESPACE, username)?;
        Ok(())
    }

    fn managed_path(&self, value: &str) -> Result<PathBuf> {
        let relative = Path::new(value);
        if value.is_empty()
            || relative.is_absolute()
            || relative.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            bail!("share path must be a relative path inside the managed share root")
        }
        fs::create_dir_all(&self.root)?;
        let root = fs::canonicalize(&self.root)?;
        let candidate = root.join(relative);
        if !candidate.exists() {
            bail!("share path does not exist")
        }
        let canonical = fs::canonicalize(candidate)?;
        if !canonical.starts_with(&root) || !canonical.is_dir() {
            bail!("share path escapes the managed share root or is not a directory")
        }
        Ok(canonical)
    }

    fn validate(share: &Share) -> Result<()> {
        if !portable_identifier(&share.id) {
            bail!("share id must be a portable identifier")
        }
        if share.name.trim().is_empty()
            || share.name.len() > 80
            || share.name.contains(['\n', '\r', '[', ']', '"'])
        {
            bail!("share name contains unsafe characters")
        }
        if share.allowed_clients.len() > MAX_ALLOWED_CLIENTS {
            bail!("share has too many allowed clients")
        }
        if share.allowed_users.len() > MAX_SMB_USERS {
            bail!("share has too many allowed Samba users")
        }
        if !matches!(share.protocol, ShareProtocol::Smb) && !share.allowed_users.is_empty() {
            bail!("Samba account restrictions only apply to SMB shares")
        }
        let mut users = std::collections::BTreeSet::new();
        for user in &share.allowed_users {
            if !samba_username(user) || !users.insert(user) {
                bail!("share has an invalid or duplicate Samba username")
            }
        }
        for client in &share.allowed_clients {
            validate_client(&share.protocol, client)?;
        }
        if matches!(share.protocol, ShareProtocol::Nfs) && share.allowed_clients.is_empty() {
            bail!("NFS shares require at least one explicit client")
        }
        Ok(())
    }

    fn applied_shares(&self) -> Result<Vec<AppliedShare>> {
        self.list()?
            .into_iter()
            .map(|share| {
                Ok(AppliedShare {
                    path: self.managed_path(&share.path)?,
                    id: share.id,
                    name: share.name,
                    protocol: share.protocol,
                    read_only: share.read_only,
                    allowed_clients: share.allowed_clients,
                    allowed_users: share.allowed_users,
                })
            })
            .collect()
    }

    async fn synchronize(&self) -> Result<()> {
        let Some(applier) = &self.applier else {
            return Ok(());
        };
        applier.apply(self.applied_shares()?).await
    }

    async fn compensate_failed_apply(
        &self,
        id: &str,
        previous: Option<String>,
        previous_applied: Option<Vec<AppliedShare>>,
        apply_error: anyhow::Error,
    ) -> anyhow::Error {
        let state_result = self.restore(id, previous);
        let runtime_result = match (&self.applier, previous_applied) {
            (Some(applier), Some(previous_applied)) => applier.apply(previous_applied).await,
            (None, None) => Ok(()),
            _ => Err(anyhow!(
                "previous share configuration was not available for compensation"
            )),
        };
        match (state_result, runtime_result) {
            (Ok(()), Ok(())) => {
                apply_error.context("share apply failed; previous definition was restored")
            }
            (Err(state_error), Ok(())) => apply_error.context(format!(
                "share apply failed; runtime was restored but database rollback failed: {state_error:#}"
            )),
            (Ok(()), Err(runtime_error)) => apply_error.context(format!(
                "share apply failed; previous definition was restored but runtime compensation failed: {runtime_error:#}"
            )),
            (Err(state_error), Err(runtime_error)) => apply_error.context(format!(
                "share apply failed; database rollback and runtime compensation also failed: {state_error:#}; {runtime_error:#}"
            )),
        }
    }

    fn restore(&self, id: &str, previous: Option<String>) -> Result<()> {
        let store = self.store()?;
        match previous {
            Some(previous) => store.put(SHARES_NAMESPACE, id, &previous),
            None => store.delete(SHARES_NAMESPACE, id),
        }
    }

    async fn upsert(&self, share: Share) -> Result<Share> {
        Self::validate(&share)?;
        self.validate_samba_share_accounts(&share)?;
        self.managed_path(&share.path)?;
        let previous_applied = self
            .applier
            .as_ref()
            .map(|_| self.applied_shares())
            .transpose()?;
        let store = self.store()?;
        let previous = store.get(SHARES_NAMESPACE, &share.id)?;
        store.put(SHARES_NAMESPACE, &share.id, &serde_json::to_string(&share)?)?;
        if let Err(error) = self.synchronize().await {
            return Err(self
                .compensate_failed_apply(&share.id, previous, previous_applied, error)
                .await);
        }
        Ok(share)
    }

    async fn remove(&self, id: &str) -> Result<()> {
        let previous_applied = self
            .applier
            .as_ref()
            .map(|_| self.applied_shares())
            .transpose()?;
        let store = self.store()?;
        let previous = store.get(SHARES_NAMESPACE, id)?;
        store.delete(SHARES_NAMESPACE, id)?;
        if let Err(error) = self.synchronize().await {
            return Err(self
                .compensate_failed_apply(id, previous, previous_applied, error)
                .await);
        }
        Ok(())
    }
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Samba's account name grammar is intentionally kept smaller than the daemon/user model. It
/// prevents whitespace and configuration syntax from crossing the provider boundary.
fn samba_username(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value != "root"
        && value
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn samba_secret_string(bytes: Vec<u8>, description: &str) -> Result<Zeroizing<String>> {
    match String::from_utf8(bytes) {
        Ok(value) => Ok(Zeroizing::new(value)),
        Err(error) => {
            let mut invalid_bytes = error.into_bytes();
            invalid_bytes.fill(0);
            bail!("{description} is not valid UTF-8")
        }
    }
}

async fn require_samba_secret_permissions(
    context: &InvocationContext,
    username: &str,
    secret_keys: &[String],
) -> Result<()> {
    if !context
        .revalidate(&format!("samba-account:{username}"), "share.manage")
        .await?
    {
        bail!("Samba account permission was revoked before helper dispatch")
    }
    for key in secret_keys {
        let resource = format!("secret:shares.samba/{key}");
        if !context.revalidate(&resource, "secret.use").await? {
            bail!("Samba secret permission was revoked before helper dispatch")
        }
    }
    Ok(())
}

fn secret_key_reference(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_client(protocol: &ShareProtocol, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 253
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':' | b'/' | b'-'))
    {
        bail!("share client is not a safe hostname or CIDR")
    }
    if matches!(protocol, ShareProtocol::Nfs) && matches!(value, "*" | "0.0.0.0/0" | "::/0") {
        bail!("broad NFS exports are refused by default")
    }
    if matches!(protocol, ShareProtocol::Webdav) && !ip_or_cidr(value) {
        bail!("WebDAV clients must be IP addresses or CIDRs")
    }
    Ok(())
}

fn ip_or_cidr(value: &str) -> bool {
    let (address, prefix) = value
        .split_once('/')
        .map_or((value, None), |(address, prefix)| (address, Some(prefix)));
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    match prefix {
        None => true,
        Some(prefix) => prefix
            .parse::<u8>()
            .is_ok_and(|prefix| prefix <= if address.is_ipv4() { 32 } else { 128 }),
    }
}

#[async_trait]
impl Plugin for SharesPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "shares.core".into(),
            name: "Shares".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self.state.write().expect("shares state lock poisoned") = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/shares".into(),
            title: "Shares".into(),
            icon: "folder".into(),
        }]
    }

    fn status(&self) -> serde_json::Value {
        // Definitions are deliberately separate from transport providers. Until the privileged
        // deployment path and SMB/NFS/WebDAV providers are installed, reporting this module as
        // healthy would falsely imply that a configured share is actually being served.
        serde_json::json!({
            "state": if self.applier.is_some() { "applying" } else { "configuration_only" },
            "shares":self.list().map(|shares| shares.len()).unwrap_or(0),
            "reason": if self.applier.is_some() { "share transport application is configured" } else { "no share transport provider is deployed" },
        })
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List shares".into(),
                description: "List configured HomeKhelper shares.".into(),
                kind: OperationKind::Query,
                capability: "share.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert".into(),
                title: "Add or update share".into(),
                description: "Validate and persist a managed share definition.".into(),
                kind: OperationKind::Command,
                capability: "share.manage".into(),
                input_example: serde_json::json!({"id":"family-media","name":"Family Media","path":"family-media","protocol":"smb","read_only":false,"allowed_clients":[],"allowed_users":["family"]}),
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove share".into(),
                description: "Remove a share definition; this does not delete its files.".into(),
                kind: OperationKind::Command,
                capability: "share.manage".into(),
                input_example: serde_json::json!({"id":"family-media"}),
            },
            PluginOperation {
                id: "list_samba_accounts".into(),
                title: "List Samba account plans".into(),
                description: "List Samba account names and opaque SecretStore references; passwords are never returned.".into(),
                kind: OperationKind::Query,
                capability: "share.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert_samba_account".into(),
                title: "Configure Samba account".into(),
                description: "Store an existing local account name with an opaque SecretStore password reference. This does not send a password to Samba.".into(),
                kind: OperationKind::Command,
                capability: "share.manage".into(),
                input_example: serde_json::json!({"username":"family","password_secret_key":"family-password"}),
            },
            PluginOperation {
                id: "provision_samba_account".into(),
                title: "Create or apply Samba password".into(),
                description: "Resolve the configured SecretStore value transiently and apply it through the privileged helper. Failed first-time application removes a partially created passdb entry.".into(),
                kind: OperationKind::Command,
                capability: "share.manage".into(),
                input_example: serde_json::json!({"username":"family"}),
            },
            PluginOperation {
                id: "rotate_samba_account".into(),
                title: "Rotate Samba password".into(),
                description: "Apply a new SecretStore reference. The prior password remains available to the helper for rollback until the new password and Samba service reload succeed.".into(),
                kind: OperationKind::Command,
                capability: "share.manage".into(),
                input_example: serde_json::json!({"username":"family","password_secret_key":"family-password-next"}),
            },
            PluginOperation {
                id: "set_samba_account_enabled".into(),
                title: "Enable or disable Samba login".into(),
                description: "Disable or re-enable only this Samba passdb identity. The Unix account and files remain unchanged; helper failures restore the previous state.".into(),
                kind: OperationKind::Command,
                capability: "share.manage".into(),
                input_example: serde_json::json!({"username":"family","enabled":false}),
            },
            PluginOperation {
                id: "remove_samba_account".into(),
                title: "Remove Samba account".into(),
                description: "Remove the Samba passdb identity and its stored password reference. The local Unix user and files are not removed; accounts still allowed by a share cannot be removed.".into(),
                kind: OperationKind::Command,
                capability: "share.manage".into(),
                input_example: serde_json::json!({"username":"family","confirmation":"remove-samba-account:family"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "list_samba_accounts" => Ok("plugin:shares.core".into()),
            "upsert" | "remove" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("share id is required"))?;
                Ok(format!("share:{id}"))
            }
            "upsert_samba_account"
            | "provision_samba_account"
            | "rotate_samba_account"
            | "set_samba_account_enabled"
            | "remove_samba_account" => {
                let username = input
                    .get("username")
                    .and_then(serde_json::Value::as_str)
                    .filter(|username| samba_username(username))
                    .ok_or_else(|| anyhow!("Samba account username is required"))?;
                Ok(format!("samba-account:{username}"))
            }
            _ => bail!("unknown operation {operation}"),
        }
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if matches!(
            operation,
            "provision_samba_account" | "rotate_samba_account"
        ) {
            let username = input
                .get("username")
                .and_then(serde_json::Value::as_str)
                .filter(|username| samba_username(username))
                .ok_or_else(|| anyhow!("Samba account username is required"))?;
            let account_resource = format!("samba-account:{username}");
            if !context.can(&account_resource, "share.manage").await? {
                bail!("not authorized to manage this Samba account")
            }
            let _mutation_guard = self.mutation_gate.lock().await;
            let value = self
                .store()?
                .get(SAMBA_ACCOUNTS_NAMESPACE, username)?
                .ok_or_else(|| anyhow!("Samba account plan does not exist"))?;
            let plan: SambaAccountPlan = serde_json::from_str(&value)?;
            Self::validate_samba_account(&plan)?;
            let mut secret_keys = vec![plan.password_secret_key];
            if operation == "rotate_samba_account" {
                let next_key = input
                    .get("password_secret_key")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("new Samba password secret reference is required"))?;
                if !secret_key_reference(next_key) {
                    bail!("Samba password secret reference is invalid")
                }
                secret_keys.push(next_key.to_owned());
            }
            for key in &secret_keys {
                let resource = format!("secret:shares.samba/{key}");
                if !context.can(&resource, "secret.use").await? {
                    bail!("not authorized to use this Samba password secret")
                }
            }

            return match operation {
                "provision_samba_account" => {
                    self.provision_samba_account(username, Some(&context))
                        .await?;
                    Ok(serde_json::json!({"provisioned": username}))
                }
                "rotate_samba_account" => {
                    let next_key = secret_keys
                        .last()
                        .context("Samba rotation is missing its new SecretStore reference")?;
                    let cleanup_pending = self
                        .rotate_samba_account(username, next_key, Some(&context))
                        .await?;
                    Ok(serde_json::json!({
                        "rotated": username,
                        "old_secret_cleanup_pending": cleanup_pending
                    }))
                }
                _ => unreachable!("operation was checked above"),
            };
        }
        if Self::uses_mutation_gate(operation) {
            // The API authorizes before plugin dispatch, but a prior share/provider mutation can
            // hold this gate while policy changes. Revalidate only after waiting so a revoked
            // administrator cannot apply a stale authorization decision once the operation runs.
            let _mutation_guard = self.mutation_gate.lock().await;
            let resource = self.operation_resource(operation, &input)?;
            if !context.revalidate(&resource, "share.manage").await? {
                bail!("share management permission was revoked before mutation")
            }
            return self.invoke_unlocked(operation, input).await;
        }
        if operation != "list" {
            return self.invoke(operation, input).await;
        }
        let mut visible = Vec::new();
        for share in self.list()? {
            if context
                .can(&format!("share:{}", share.id), "share.view")
                .await?
            {
                visible.push(share);
            }
        }
        Ok(serde_json::to_value(visible)?)
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        let _mutation_guard = if SharesPlugin::uses_mutation_gate(operation) {
            Some(self.mutation_gate.lock().await)
        } else {
            None
        };
        self.invoke_unlocked(operation, input).await
    }
}

impl SharesPlugin {
    fn uses_mutation_gate(operation: &str) -> bool {
        matches!(
            operation,
            "upsert"
                | "remove"
                | "upsert_samba_account"
                | "provision_samba_account"
                | "rotate_samba_account"
                | "set_samba_account_enabled"
                | "remove_samba_account"
        )
    }

    async fn invoke_unlocked(
        &self,
        operation: &str,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => Ok(serde_json::to_value(
                self.upsert(serde_json::from_value(input)?).await?,
            )?),
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .ok_or_else(|| anyhow!("share id is required"))?;
                self.remove(id).await?;
                Ok(serde_json::json!({"removed": id}))
            }
            "list_samba_accounts" => Ok(serde_json::to_value(self.list_samba_accounts()?)?),
            "upsert_samba_account" => {
                let plan: SambaAccountPlan = serde_json::from_value(input)?;
                Self::validate_samba_account(&plan)?;
                let store = self.store()?;
                if let Some(value) = store.get(SAMBA_ACCOUNTS_NAMESPACE, &plan.username)? {
                    let previous: SambaAccountPlan = serde_json::from_str(&value)?;
                    if previous.password_secret_key != plan.password_secret_key {
                        bail!("use rotate_samba_account to change a Samba password reference")
                    }
                    let mut plan = plan;
                    plan.enabled = previous.enabled;
                    store.put(
                        SAMBA_ACCOUNTS_NAMESPACE,
                        &plan.username,
                        &serde_json::to_string(&plan)?,
                    )?;
                    return Ok(serde_json::to_value(plan)?);
                }
                let mut plan = plan;
                plan.enabled = true;
                store.put(
                    SAMBA_ACCOUNTS_NAMESPACE,
                    &plan.username,
                    &serde_json::to_string(&plan)?,
                )?;
                Ok(serde_json::to_value(plan)?)
            }
            "provision_samba_account" => {
                let username = input
                    .get("username")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("Samba account username is required"))?;
                self.provision_samba_account(username, None).await?;
                Ok(serde_json::json!({"provisioned": username}))
            }
            "rotate_samba_account" => {
                let username = input
                    .get("username")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("Samba account username is required"))?;
                let password_secret_key = input
                    .get("password_secret_key")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("new Samba password secret reference is required"))?;
                let old_secret_cleanup_pending = self
                    .rotate_samba_account(username, password_secret_key, None)
                    .await?;
                Ok(serde_json::json!({
                    "rotated": username,
                    "old_secret_cleanup_pending": old_secret_cleanup_pending
                }))
            }
            "set_samba_account_enabled" => {
                let username = input
                    .get("username")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("Samba account username is required"))?;
                let enabled = input
                    .get("enabled")
                    .and_then(serde_json::Value::as_bool)
                    .ok_or_else(|| anyhow!("Samba account enabled state is required"))?;
                self.set_samba_account_enabled(username, enabled).await?;
                Ok(serde_json::json!({"username": username, "enabled": enabled}))
            }
            "remove_samba_account" => {
                let username = input
                    .get("username")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("Samba account username is required"))?;
                let confirmation = input
                    .get("confirmation")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("Samba account removal confirmation is required"))?;
                self.remove_samba_account(username, confirmation).await?;
                Ok(serde_json::json!({"removed": username, "unix_identity_preserved": true}))
            }
            _ => bail!("unknown mutation operation {operation}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_auth::Subject;
    use homekhelper_events::EventBus;
    use homekhelper_plugin_api::InvocationAuthorizer;
    use homekhelper_secrets::SecretBackendKind;
    use std::{
        collections::BTreeMap,
        sync::Arc,
        sync::Mutex,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    struct FamilyOnly;

    struct SambaPolicy {
        denied_secret: Option<String>,
    }

    struct RevokingSambaPolicy {
        secret_checks: AtomicUsize,
    }

    struct ToggleSharePolicy(AtomicBool);

    struct RejectingApplier;

    #[derive(Default)]
    struct CommitThenLoseReplyApplier {
        calls: Mutex<Vec<Vec<AppliedShare>>>,
        active: Mutex<Vec<AppliedShare>>,
        fail_next: AtomicBool,
    }

    struct TestSecrets(Mutex<BTreeMap<(String, String), Vec<u8>>>, AtomicBool);

    struct CountingSecrets {
        values: Mutex<BTreeMap<(String, String), Vec<u8>>>,
        reads: AtomicUsize,
    }

    #[tokio::test]
    async fn share_and_samba_account_mutations_share_one_serialization_gate() {
        let plugin = Arc::new(SharesPlugin::new(root()));
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();

        let held = plugin.mutation_gate.lock().await;
        let mutation = Arc::clone(&plugin);
        let pending = tokio::spawn(async move {
            mutation
                .invoke(
                    "remove_samba_account",
                    serde_json::json!({
                        "username": "family",
                        "confirmation": "remove-samba-account:family"
                    }),
                )
                .await
        });
        tokio::task::yield_now().await;
        assert!(
            !pending.is_finished(),
            "Samba account removal must wait for any share/account mutation"
        );

        drop(held);
        let error = pending.await.unwrap().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Samba account plan does not exist")
        );
    }

    #[tokio::test]
    async fn share_permission_is_revalidated_after_waiting_for_mutation_gate() {
        let root = root();
        fs::create_dir_all(root.join("media")).unwrap();
        let plugin = Arc::new(SharesPlugin::new(&root));
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        let policy = Arc::new(ToggleSharePolicy(AtomicBool::new(true)));
        let held = plugin.mutation_gate.lock().await;
        let mutation = Arc::clone(&plugin);
        let mutation_policy = Arc::clone(&policy);
        let pending = tokio::spawn(async move {
            mutation
                .invoke_with_context(
                    "upsert",
                    serde_json::to_value(share(ShareProtocol::Smb)).unwrap(),
                    InvocationContext::new(samba_subject(), mutation_policy),
                )
                .await
        });
        tokio::task::yield_now().await;
        assert!(!pending.is_finished(), "share mutation waits on its gate");
        policy.0.store(false, Ordering::SeqCst);
        drop(held);

        let error = pending.await.unwrap().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("share management permission was revoked before mutation")
        );
        assert!(plugin.list().unwrap().is_empty());
    }

    #[async_trait]
    impl SecretStore for TestSecrets {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::EncryptedVault
        }
        async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .insert((namespace.into(), key.into()), secret.into());
            Ok(())
        }
        async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&(namespace.into(), key.into()))
                .cloned())
        }
        async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
            if self.1.load(Ordering::SeqCst) {
                bail!("injected SecretStore delete failure")
            }
            self.0
                .lock()
                .unwrap()
                .remove(&(namespace.into(), key.into()));
            Ok(())
        }
    }

    #[async_trait]
    impl SecretStore for CountingSecrets {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::EncryptedVault
        }
        async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()> {
            self.values
                .lock()
                .unwrap()
                .insert((namespace.into(), key.into()), secret.into());
            Ok(())
        }
        async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .values
                .lock()
                .unwrap()
                .get(&(namespace.into(), key.into()))
                .cloned())
        }
        async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
            self.values
                .lock()
                .unwrap()
                .remove(&(namespace.into(), key.into()));
            Ok(())
        }
    }

    struct CapturingSambaAccountApplier(Mutex<Vec<SambaAccountApply>>);

    #[derive(Default)]
    struct CapturingSambaAccountLifecycle {
        provisioned: Mutex<Vec<SambaAccountApply>>,
        removed: Mutex<Vec<String>>,
        active: Mutex<BTreeMap<String, String>>,
        fail_next_provision_before_commit: AtomicBool,
        fail_next_provision_after_commit: AtomicBool,
        fail_next_remove_before_commit: AtomicBool,
        fail_next_remove_after_commit: AtomicBool,
        enabled: Mutex<BTreeMap<String, bool>>,
        fail_next_state_before_commit: AtomicBool,
        fail_next_state_after_commit: AtomicBool,
    }

    #[async_trait]
    impl SambaAccountApplier for CapturingSambaAccountApplier {
        async fn apply_account(&self, account: SambaAccountApply) -> Result<()> {
            self.0.lock().unwrap().push(account);
            Ok(())
        }

        async fn remove_account(&self, _: String) -> Result<()> {
            bail!("account removal was not expected in this test")
        }

        async fn set_account_enabled(&self, _: String, _: bool, _: bool) -> Result<()> {
            bail!("account state update was not expected in this test")
        }
    }

    #[async_trait]
    impl SambaAccountApplier for CapturingSambaAccountLifecycle {
        async fn apply_account(&self, account: SambaAccountApply) -> Result<()> {
            if self
                .fail_next_provision_before_commit
                .swap(false, Ordering::SeqCst)
            {
                bail!("injected provision failure before helper commit")
            }
            self.provisioned.lock().unwrap().push(account.clone());
            self.active
                .lock()
                .unwrap()
                .insert(account.username.clone(), account.password.clone());
            if self
                .fail_next_provision_after_commit
                .swap(false, Ordering::SeqCst)
            {
                if let Some(previous) = account.previous_password.as_ref() {
                    self.active
                        .lock()
                        .unwrap()
                        .insert(account.username.clone(), previous.clone());
                } else {
                    self.active.lock().unwrap().remove(&account.username);
                }
                bail!("injected provision response loss after helper commit")
            }
            Ok(())
        }

        async fn remove_account(&self, username: String) -> Result<()> {
            if self
                .fail_next_remove_before_commit
                .swap(false, Ordering::SeqCst)
            {
                bail!("injected removal failure before helper commit")
            }
            self.removed.lock().unwrap().push(username.clone());
            self.active.lock().unwrap().remove(&username);
            if self
                .fail_next_remove_after_commit
                .swap(false, Ordering::SeqCst)
            {
                bail!("injected removal response loss after helper commit")
            }
            Ok(())
        }

        async fn set_account_enabled(
            &self,
            username: String,
            previous_enabled: bool,
            enabled: bool,
        ) -> Result<()> {
            if self
                .fail_next_state_before_commit
                .swap(false, Ordering::SeqCst)
            {
                bail!("injected enable-state failure before helper commit")
            }
            let mut states = self.enabled.lock().unwrap();
            let current = states.entry(username.clone()).or_insert(previous_enabled);
            if *current != previous_enabled {
                bail!("stale Samba enabled state")
            }
            *current = enabled;
            drop(states);
            if self
                .fail_next_state_after_commit
                .swap(false, Ordering::SeqCst)
            {
                self.enabled
                    .lock()
                    .unwrap()
                    .insert(username, previous_enabled);
                bail!("injected enable-state response loss after helper commit")
            }
            Ok(())
        }
    }

    #[async_trait]
    impl ShareApplier for RejectingApplier {
        async fn apply(&self, _: Vec<AppliedShare>) -> Result<()> {
            bail!("intentional transport apply failure")
        }
    }

    #[async_trait]
    impl ShareApplier for CommitThenLoseReplyApplier {
        async fn apply(&self, shares: Vec<AppliedShare>) -> Result<()> {
            self.calls.lock().unwrap().push(shares.clone());
            *self.active.lock().unwrap() = shares;
            if self.fail_next.swap(false, Ordering::SeqCst) {
                bail!("injected provider commit with lost response")
            }
            Ok(())
        }
    }

    #[async_trait]
    impl InvocationAuthorizer for FamilyOnly {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(resource == "share:family-media" && action == "share.view")
        }
    }

    #[async_trait]
    impl InvocationAuthorizer for SambaPolicy {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(match action {
                "share.manage" => resource.starts_with("samba-account:"),
                "secret.use" => self.denied_secret.as_deref() != Some(resource),
                _ => false,
            })
        }
    }

    #[async_trait]
    impl InvocationAuthorizer for RevokingSambaPolicy {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(match action {
                "share.manage" => resource == "samba-account:family",
                "secret.use" => self.secret_checks.fetch_add(1, Ordering::SeqCst) == 0,
                _ => false,
            })
        }
    }

    #[async_trait]
    impl InvocationAuthorizer for ToggleSharePolicy {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(resource == "share:family-media"
                && action == "share.manage"
                && self.0.load(Ordering::SeqCst))
        }
    }

    fn samba_subject() -> Subject {
        Subject {
            id: uuid::Uuid::nil(),
            username: "share-admin".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        }
    }

    async fn samba_secret_acl_fixture(
        secrets: Arc<CountingSecrets>,
        accounts: Arc<CapturingSambaAccountLifecycle>,
    ) -> (SharesPlugin, StateStore) {
        let state = StateStore::open(":memory:").unwrap();
        state
            .put(
                SAMBA_ACCOUNTS_NAMESPACE,
                "family",
                &serde_json::to_string(&SambaAccountPlan {
                    username: "family".into(),
                    password_secret_key: "current-key".into(),
                    enabled: true,
                })
                .unwrap(),
            )
            .unwrap();
        secrets
            .put("shares.samba", "current-key", b"current-password")
            .await
            .unwrap();
        secrets
            .put("shares.samba", "next-key", b"next-password")
            .await
            .unwrap();
        let plugin = SharesPlugin::with_share_and_samba_appliers(
            root(),
            Arc::new(RejectingApplier),
            secrets,
            accounts,
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        (plugin, state)
    }

    fn counting_secrets() -> Arc<CountingSecrets> {
        Arc::new(CountingSecrets {
            values: Mutex::new(BTreeMap::new()),
            reads: AtomicUsize::new(0),
        })
    }

    #[tokio::test]
    async fn samba_provision_and_rotation_require_secret_use_before_reading_credentials() {
        for (operation, input, denied_secret) in [
            (
                "provision_samba_account",
                serde_json::json!({"username":"family"}),
                "secret:shares.samba/current-key",
            ),
            (
                "rotate_samba_account",
                serde_json::json!({"username":"family","password_secret_key":"next-key"}),
                "secret:shares.samba/next-key",
            ),
        ] {
            let secrets = counting_secrets();
            let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
            let (plugin, _) = samba_secret_acl_fixture(secrets.clone(), accounts.clone()).await;

            let error = plugin
                .invoke_with_context(
                    operation,
                    input,
                    InvocationContext::new(
                        samba_subject(),
                        Arc::new(SambaPolicy {
                            denied_secret: Some(denied_secret.into()),
                        }),
                    ),
                )
                .await
                .unwrap_err();

            assert!(
                error
                    .to_string()
                    .contains("not authorized to use this Samba password secret")
            );
            assert_eq!(secrets.reads.load(Ordering::SeqCst), 0);
            assert!(accounts.provisioned.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn samba_secret_permission_revocation_blocks_helper_dispatch_after_secret_read() {
        let secrets = counting_secrets();
        let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
        let (plugin, _) = samba_secret_acl_fixture(secrets.clone(), accounts.clone()).await;

        let error = plugin
            .invoke_with_context(
                "provision_samba_account",
                serde_json::json!({"username":"family"}),
                InvocationContext::new(
                    samba_subject(),
                    Arc::new(RevokingSambaPolicy {
                        secret_checks: AtomicUsize::new(0),
                    }),
                ),
            )
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("Samba secret permission was revoked")
        );
        assert_eq!(secrets.reads.load(Ordering::SeqCst), 1);
        assert!(accounts.provisioned.lock().unwrap().is_empty());
    }

    fn root() -> PathBuf {
        std::env::temp_dir().join(format!(
            "homekhelper-shares-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn share(protocol: ShareProtocol) -> Share {
        Share {
            id: "family-media".into(),
            name: "Family Media".into(),
            path: "media".into(),
            protocol,
            read_only: false,
            allowed_clients: vec![],
            allowed_users: vec![],
        }
    }

    #[test]
    fn rejects_share_name_and_client_injection() {
        let mut item = share(ShareProtocol::Smb);
        item.name = "media]\ninclude = /etc/passwd".into();
        assert!(SharesPlugin::validate(&item).is_err());
        item = share(ShareProtocol::Smb);
        item.allowed_clients = vec!["host;rm".into()];
        assert!(SharesPlugin::validate(&item).is_err());
        item = share(ShareProtocol::Smb);
        item.allowed_clients = vec!["192.0.2.1".into(); MAX_ALLOWED_CLIENTS + 1];
        assert!(SharesPlugin::validate(&item).is_err());
    }

    #[test]
    fn validates_smb_account_restrictions_without_storing_credentials() {
        let mut item = share(ShareProtocol::Smb);
        item.allowed_users = vec!["family".into(), "media-reader_2".into()];
        assert!(SharesPlugin::validate(&item).is_ok());

        item.allowed_users = vec!["family\ninclude = /etc/shadow".into()];
        assert!(SharesPlugin::validate(&item).is_err());
        item.allowed_users = vec!["root".into()];
        assert!(SharesPlugin::validate(&item).is_err());

        item = share(ShareProtocol::Nfs);
        item.allowed_clients = vec!["192.0.2.0/24".into()];
        item.allowed_users = vec!["family".into()];
        assert!(SharesPlugin::validate(&item).is_err());

        assert!(
            SharesPlugin::validate_samba_account(&SambaAccountPlan {
                username: "-option".into(),
                password_secret_key: "password".into(),
                enabled: true,
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn smb_share_users_must_match_configured_samba_account_plans() {
        let root = root();
        fs::create_dir_all(root.join("media")).unwrap();
        let state = StateStore::open(":memory:").unwrap();
        let plugin = SharesPlugin::new(&root);
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();

        let mut share = share(ShareProtocol::Smb);
        share.allowed_users = vec!["family".into()];
        let error = plugin.upsert(share.clone()).await.unwrap_err();
        assert!(
            error.to_string().contains(
                "Samba account family must be configured before granting it share access"
            )
        );
        assert!(state.get(SHARES_NAMESPACE, &share.id).unwrap().is_none());

        let account = SambaAccountPlan {
            username: "family".into(),
            password_secret_key: "family-password".into(),
            enabled: true,
        };
        state
            .put(
                SAMBA_ACCOUNTS_NAMESPACE,
                &account.username,
                &serde_json::to_string(&account).unwrap(),
            )
            .unwrap();
        let applied = plugin.upsert(share.clone()).await.unwrap();
        assert_eq!(applied.allowed_users, share.allowed_users);
        assert!(state.get(SHARES_NAMESPACE, &share.id).unwrap().is_some());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn samba_secret_conversion_rejects_invalid_utf8_without_leaking_text() {
        let secret = samba_secret_string(b"correct horse".to_vec(), "Samba password").unwrap();
        assert_eq!(secret.as_str(), "correct horse");
        assert!(samba_secret_string(vec![0xff, 0xfe], "Samba password").is_err());
    }

    #[tokio::test]
    async fn samba_account_plan_keeps_password_out_of_state_and_resolves_it_only_on_provision() {
        let state = StateStore::open(":memory:").unwrap();
        let secrets = Arc::new(TestSecrets(
            Mutex::new(BTreeMap::new()),
            AtomicBool::new(false),
        ));
        let account_applier = Arc::new(CapturingSambaAccountApplier(Mutex::new(Vec::new())));
        let plugin = SharesPlugin::with_share_and_samba_appliers(
            root(),
            Arc::new(RejectingApplier),
            secrets.clone(),
            account_applier.clone(),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        plugin
            .invoke(
                "upsert_samba_account",
                serde_json::json!({"username":"family","password_secret_key":"family-password"}),
            )
            .await
            .unwrap();
        let persisted = state
            .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
            .unwrap()
            .unwrap();
        assert!(persisted.contains("family-password"));
        assert!(!persisted.contains("correct horse"));
        assert!(
            plugin
                .invoke(
                    "provision_samba_account",
                    serde_json::json!({"username":"family"}),
                )
                .await
                .is_err()
        );

        secrets
            .put(
                "shares.samba",
                "family-password",
                b"correct horse battery staple",
            )
            .await
            .unwrap();
        plugin
            .invoke(
                "provision_samba_account",
                serde_json::json!({"username":"family"}),
            )
            .await
            .unwrap();
        let applied = account_applier.0.lock().unwrap();
        assert_eq!(applied.len(), 1);
        assert_eq!(applied[0].username, "family");
        assert_eq!(applied[0].password, "correct horse battery staple");
        assert!(!format!("{:?}", applied[0]).contains("correct horse battery staple"));
    }

    #[tokio::test]
    async fn samba_rotation_uses_both_secretstore_values_and_commits_plan_only_after_helper() {
        let state = StateStore::open(":memory:").unwrap();
        let secrets = Arc::new(TestSecrets(
            Mutex::new(BTreeMap::new()),
            AtomicBool::new(false),
        ));
        secrets
            .put("shares.samba", "old-key", b"old-password")
            .await
            .unwrap();
        secrets
            .put("shares.samba", "new-key", b"new-password")
            .await
            .unwrap();
        let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
        accounts
            .active
            .lock()
            .unwrap()
            .insert("family".into(), "old-password".into());
        let previous = SambaAccountPlan {
            username: "family".into(),
            password_secret_key: "old-key".into(),
            enabled: false,
        };
        state
            .put(
                SAMBA_ACCOUNTS_NAMESPACE,
                "family",
                &serde_json::to_string(&previous).unwrap(),
            )
            .unwrap();
        let plugin = SharesPlugin::with_share_and_samba_appliers(
            root(),
            Arc::new(RejectingApplier),
            secrets.clone(),
            accounts.clone(),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();

        accounts
            .fail_next_provision_after_commit
            .store(true, Ordering::SeqCst);
        assert!(
            plugin
                .invoke(
                    "rotate_samba_account",
                    serde_json::json!({"username":"family","password_secret_key":"new-key"}),
                )
                .await
                .is_err()
        );
        assert_eq!(
            accounts
                .active
                .lock()
                .unwrap()
                .get("family")
                .map(String::as_str),
            Some("old-password")
        );
        let stored: SambaAccountPlan = serde_json::from_str(
            &state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(stored.password_secret_key, "old-key");

        plugin
            .invoke(
                "rotate_samba_account",
                serde_json::json!({"username":"family","password_secret_key":"new-key"}),
            )
            .await
            .unwrap();
        assert_eq!(
            accounts
                .active
                .lock()
                .unwrap()
                .get("family")
                .map(String::as_str),
            Some("new-password")
        );
        let stored: SambaAccountPlan = serde_json::from_str(
            &state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(stored.password_secret_key, "new-key");
        assert!(!stored.enabled);
        assert!(
            secrets
                .get("shares.samba", "old-key")
                .await
                .unwrap()
                .is_none(),
            "unreferenced prior Samba credentials should be removed after a committed rotation"
        );
        let request = accounts.provisioned.lock().unwrap().last().unwrap().clone();
        assert_eq!(request.previous_password.as_deref(), Some("old-password"));
        assert_eq!(request.password, "new-password");
        assert!(!request.enabled);
        assert_eq!(request.previous_enabled, Some(false));
    }

    #[tokio::test]
    async fn samba_rotation_reports_secret_cleanup_failure_without_reverting_password() {
        let state = StateStore::open(":memory:").unwrap();
        let secrets = Arc::new(TestSecrets(
            Mutex::new(BTreeMap::new()),
            AtomicBool::new(false),
        ));
        secrets
            .put("shares.samba", "old", b"old-pass")
            .await
            .unwrap();
        secrets
            .put("shares.samba", "new", b"new-pass")
            .await
            .unwrap();
        let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
        accounts
            .active
            .lock()
            .unwrap()
            .insert("family".into(), "old-pass".into());
        state
            .put(
                SAMBA_ACCOUNTS_NAMESPACE,
                "family",
                &serde_json::to_string(&SambaAccountPlan {
                    username: "family".into(),
                    password_secret_key: "old".into(),
                    enabled: true,
                })
                .unwrap(),
            )
            .unwrap();
        let plugin = SharesPlugin::with_share_and_samba_appliers(
            root(),
            Arc::new(RejectingApplier),
            secrets.clone(),
            accounts.clone(),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();

        secrets.1.store(true, Ordering::SeqCst);
        let result = plugin
            .invoke(
                "rotate_samba_account",
                serde_json::json!({"username":"family","password_secret_key":"new"}),
            )
            .await
            .unwrap();
        assert_eq!(result["old_secret_cleanup_pending"], true);
        assert_eq!(
            accounts
                .active
                .lock()
                .unwrap()
                .get("family")
                .map(String::as_str),
            Some("new-pass")
        );
        let stored: SambaAccountPlan = serde_json::from_str(
            &state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(stored.password_secret_key, "new");
        assert!(secrets.get("shares.samba", "old").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn samba_rotation_keeps_previous_secret_while_another_account_references_it() {
        let state = StateStore::open(":memory:").unwrap();
        let secrets = Arc::new(TestSecrets(
            Mutex::new(BTreeMap::new()),
            AtomicBool::new(false),
        ));
        secrets
            .put("shares.samba", "shared-old", b"old-pass")
            .await
            .unwrap();
        secrets
            .put("shares.samba", "family-new", b"new-pass")
            .await
            .unwrap();
        let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
        accounts
            .active
            .lock()
            .unwrap()
            .insert("family".into(), "old-pass".into());
        for (username, password_secret_key) in [("family", "shared-old"), ("other", "shared-old")] {
            state
                .put(
                    SAMBA_ACCOUNTS_NAMESPACE,
                    username,
                    &serde_json::to_string(&SambaAccountPlan {
                        username: username.into(),
                        password_secret_key: password_secret_key.into(),
                        enabled: true,
                    })
                    .unwrap(),
                )
                .unwrap();
        }
        let plugin = SharesPlugin::with_share_and_samba_appliers(
            root(),
            Arc::new(RejectingApplier),
            secrets.clone(),
            accounts,
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();

        let result = plugin
            .invoke(
                "rotate_samba_account",
                serde_json::json!({
                    "username": "family",
                    "password_secret_key": "family-new"
                }),
            )
            .await
            .unwrap();
        assert_eq!(result["old_secret_cleanup_pending"], false);
        assert!(
            secrets
                .get("shares.samba", "shared-old")
                .await
                .unwrap()
                .is_some()
        );
        let other: SambaAccountPlan = serde_json::from_str(
            &state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "other")
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(other.password_secret_key, "shared-old");
    }

    #[tokio::test]
    async fn samba_enable_state_failure_keeps_desired_state_and_helper_state_aligned() {
        let state = StateStore::open(":memory:").unwrap();
        let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
        accounts
            .enabled
            .lock()
            .unwrap()
            .insert("family".into(), true);
        state
            .put(
                SAMBA_ACCOUNTS_NAMESPACE,
                "family",
                &serde_json::to_string(&SambaAccountPlan {
                    username: "family".into(),
                    password_secret_key: "family-password".into(),
                    enabled: true,
                })
                .unwrap(),
            )
            .unwrap();
        let plugin = SharesPlugin::with_share_and_samba_appliers(
            root(),
            Arc::new(RejectingApplier),
            Arc::new(TestSecrets(
                Mutex::new(BTreeMap::new()),
                AtomicBool::new(false),
            )),
            accounts.clone(),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();

        accounts
            .fail_next_state_after_commit
            .store(true, Ordering::SeqCst);
        assert!(
            plugin
                .invoke(
                    "set_samba_account_enabled",
                    serde_json::json!({"username":"family","enabled":false}),
                )
                .await
                .is_err()
        );
        assert!(*accounts.enabled.lock().unwrap().get("family").unwrap());
        let stored: SambaAccountPlan = serde_json::from_str(
            &state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(stored.enabled);

        plugin
            .invoke(
                "set_samba_account_enabled",
                serde_json::json!({"username":"family","enabled":false}),
            )
            .await
            .unwrap();
        assert!(!*accounts.enabled.lock().unwrap().get("family").unwrap());
        let stored: SambaAccountPlan = serde_json::from_str(
            &state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(!stored.enabled);
    }

    #[tokio::test]
    async fn samba_account_lifecycle_retries_after_commit_and_secret_cleanup_failures() {
        let state = StateStore::open(":memory:").unwrap();
        let secrets = Arc::new(TestSecrets(
            Mutex::new(BTreeMap::new()),
            AtomicBool::new(false),
        ));
        secrets
            .put("shares.samba", "family-password", b"secret")
            .await
            .unwrap();
        let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
        let plugin = SharesPlugin::with_share_and_samba_appliers(
            root(),
            Arc::new(RejectingApplier),
            secrets.clone(),
            accounts.clone(),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let plan = SambaAccountPlan {
            username: "family".into(),
            password_secret_key: "family-password".into(),
            enabled: true,
        };
        state
            .put(
                SAMBA_ACCOUNTS_NAMESPACE,
                "family",
                &serde_json::to_string(&plan).unwrap(),
            )
            .unwrap();

        // A rejection before commit must leave no active identity and preserve retry inputs.
        accounts
            .fail_next_provision_before_commit
            .store(true, Ordering::SeqCst);
        assert!(
            plugin
                .invoke(
                    "provision_samba_account",
                    serde_json::json!({"username":"family"}),
                )
                .await
                .is_err()
        );
        assert!(!accounts.active.lock().unwrap().contains_key("family"));
        assert!(
            state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .is_some()
        );
        assert!(
            secrets
                .get("shares.samba", "family-password")
                .await
                .unwrap()
                .is_some()
        );

        // Simulate the helper committing the Samba identity while its response is lost.
        accounts
            .fail_next_provision_after_commit
            .store(true, Ordering::SeqCst);
        assert!(
            plugin
                .invoke(
                    "provision_samba_account",
                    serde_json::json!({"username":"family"}),
                )
                .await
                .is_err()
        );
        assert_eq!(
            accounts
                .active
                .lock()
                .unwrap()
                .get("family")
                .map(String::as_str),
            Some("secret")
        );
        assert!(
            state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .is_some()
        );
        assert_eq!(
            secrets
                .get("shares.samba", "family-password")
                .await
                .unwrap()
                .as_deref(),
            Some(b"secret".as_slice())
        );
        plugin
            .invoke(
                "provision_samba_account",
                serde_json::json!({"username":"family"}),
            )
            .await
            .unwrap();
        assert_eq!(accounts.provisioned.lock().unwrap().len(), 2);

        // A rejected removal must preserve the active identity, plan, and secret.
        accounts
            .fail_next_remove_before_commit
            .store(true, Ordering::SeqCst);
        let remove = serde_json::json!({
            "username":"family",
            "confirmation":"remove-samba-account:family"
        });
        assert!(
            plugin
                .invoke("remove_samba_account", remove.clone())
                .await
                .is_err()
        );
        assert!(accounts.active.lock().unwrap().contains_key("family"));
        assert!(
            state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .is_some()
        );
        assert!(
            secrets
                .get("shares.samba", "family-password")
                .await
                .unwrap()
                .is_some()
        );

        // A remove can also commit in the helper and lose its reply. The desired plan and
        // password reference must survive so cleanup is retryable and idempotent.
        accounts
            .fail_next_remove_after_commit
            .store(true, Ordering::SeqCst);
        assert!(
            plugin
                .invoke("remove_samba_account", remove.clone())
                .await
                .is_err()
        );
        assert!(!accounts.active.lock().unwrap().contains_key("family"));
        assert!(
            state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .is_some()
        );
        assert!(
            secrets
                .get("shares.samba", "family-password")
                .await
                .unwrap()
                .is_some()
        );

        // Then make SecretStore cleanup fail after the helper confirms removal.
        secrets.1.store(true, Ordering::SeqCst);
        assert!(
            plugin
                .invoke("remove_samba_account", remove.clone())
                .await
                .is_err()
        );
        assert!(
            state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .is_some()
        );
        assert!(
            secrets
                .get("shares.samba", "family-password")
                .await
                .unwrap()
                .is_some()
        );

        secrets.1.store(false, Ordering::SeqCst);
        plugin.invoke("remove_samba_account", remove).await.unwrap();
        assert!(
            state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .is_none()
        );
        assert!(
            secrets
                .get("shares.samba", "family-password")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            &*accounts.removed.lock().unwrap(),
            &["family", "family", "family"]
        );
    }

    #[tokio::test]
    async fn samba_account_removal_requires_confirmation_and_revokes_only_unreferenced_accounts() {
        let state = StateStore::open(":memory:").unwrap();
        let secrets = Arc::new(TestSecrets(
            Mutex::new(BTreeMap::new()),
            AtomicBool::new(false),
        ));
        secrets
            .put("shares.samba", "family-password", b"secret")
            .await
            .unwrap();
        let accounts = Arc::new(CapturingSambaAccountLifecycle::default());
        let plugin = SharesPlugin::with_share_and_samba_appliers(
            root(),
            Arc::new(RejectingApplier),
            secrets.clone(),
            accounts.clone(),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let plan = SambaAccountPlan {
            username: "family".into(),
            password_secret_key: "family-password".into(),
            enabled: true,
        };
        state
            .put(
                SAMBA_ACCOUNTS_NAMESPACE,
                "family",
                &serde_json::to_string(&plan).unwrap(),
            )
            .unwrap();

        assert!(
            plugin
                .invoke(
                    "remove_samba_account",
                    serde_json::json!({"username":"family","confirmation":"wrong"}),
                )
                .await
                .is_err()
        );
        assert!(accounts.removed.lock().unwrap().is_empty());

        state
            .put(
                SHARES_NAMESPACE,
                "family-media",
                &serde_json::to_string(&Share {
                    id: "family-media".into(),
                    name: "Family media".into(),
                    path: "media".into(),
                    protocol: ShareProtocol::Smb,
                    read_only: false,
                    allowed_clients: Vec::new(),
                    allowed_users: vec!["family".into()],
                })
                .unwrap(),
            )
            .unwrap();
        assert!(plugin
            .invoke(
                "remove_samba_account",
                serde_json::json!({"username":"family","confirmation":"remove-samba-account:family"}),
            )
            .await
            .unwrap_err()
            .to_string()
            .contains("still authorized"));
        assert!(accounts.removed.lock().unwrap().is_empty());
        assert!(
            state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .is_some()
        );

        state.delete(SHARES_NAMESPACE, "family-media").unwrap();
        state
            .put(
                SAMBA_ACCOUNTS_NAMESPACE,
                "family-friend",
                &serde_json::to_string(&SambaAccountPlan {
                    username: "family-friend".into(),
                    password_secret_key: "family-password".into(),
                    enabled: true,
                })
                .unwrap(),
            )
            .unwrap();
        let result = plugin
            .invoke(
                "remove_samba_account",
                serde_json::json!({"username":"family","confirmation":"remove-samba-account:family"}),
            )
            .await
            .unwrap();
        assert_eq!(result["unix_identity_preserved"], true);
        assert_eq!(&*accounts.removed.lock().unwrap(), &["family"]);
        assert!(
            state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family")
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .get(SAMBA_ACCOUNTS_NAMESPACE, "family-friend")
                .unwrap()
                .is_some()
        );
        assert!(
            secrets
                .get("shares.samba", "family-password")
                .await
                .unwrap()
                .is_some()
        );
        plugin
            .invoke(
                "remove_samba_account",
                serde_json::json!({"username":"family-friend","confirmation":"remove-samba-account:family-friend"}),
            )
            .await
            .unwrap();
        assert_eq!(
            &*accounts.removed.lock().unwrap(),
            &["family", "family-friend"]
        );
        assert!(
            secrets
                .get("shares.samba", "family-password")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejects_unsafe_nfs_wildcard_exports() {
        for client in ["*", "0.0.0.0/0", "::/0"] {
            assert!(validate_client(&ShareProtocol::Nfs, client).is_err());
        }
        assert!(SharesPlugin::validate(&share(ShareProtocol::Nfs)).is_err());
    }

    #[test]
    fn rejects_webdav_hostnames_and_invalid_cidrs_before_apply() {
        let mut item = share(ShareProtocol::Webdav);
        item.allowed_clients = vec!["files.example.test".into()];
        assert!(SharesPlugin::validate(&item).is_err());
        item.allowed_clients = vec!["192.0.2.0/33".into()];
        assert!(SharesPlugin::validate(&item).is_err());
        item.allowed_clients = vec!["2001:db8::/64".into()];
        assert!(SharesPlugin::validate(&item).is_ok());
    }

    #[test]
    fn mutations_target_the_individual_share_resource() {
        let plugin = SharesPlugin::default();
        assert_eq!(
            plugin
                .operation_resource("upsert", &serde_json::json!({"id":"family-media"}))
                .unwrap(),
            "share:family-media"
        );
        assert!(
            plugin
                .operation_resource("remove", &serde_json::json!({"id":"../unsafe"}))
                .is_err()
        );
    }

    #[test]
    fn share_path_cannot_escape_the_managed_root() {
        let root = root();
        let plugin = SharesPlugin::new(&root);
        for path in ["../outside", "/etc", "nested/../../outside"] {
            assert!(plugin.managed_path(path).is_err());
        }
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn list_filters_share_definitions_through_central_policy() {
        let state = StateStore::open(":memory:").unwrap();
        let plugin = SharesPlugin::default();
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let family = share(ShareProtocol::Smb);
        let other = Share {
            id: "private-documents".into(),
            name: "Private Documents".into(),
            path: "documents".into(),
            protocol: ShareProtocol::Smb,
            read_only: true,
            allowed_clients: vec![],
            allowed_users: vec![],
        };
        state
            .put(
                SHARES_NAMESPACE,
                &family.id,
                &serde_json::to_string(&family).unwrap(),
            )
            .unwrap();
        state
            .put(
                SHARES_NAMESPACE,
                &other.id,
                &serde_json::to_string(&other).unwrap(),
            )
            .unwrap();
        let subject = Subject {
            id: uuid::Uuid::nil(),
            username: "family-user".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        };
        let visible = plugin
            .invoke_with_context(
                "list",
                serde_json::json!({}),
                InvocationContext::new(subject, Arc::new(FamilyOnly)),
            )
            .await
            .unwrap();
        assert_eq!(visible, serde_json::json!([family]));
    }

    #[tokio::test]
    async fn failed_transport_apply_restores_the_previous_definition() {
        let root = root();
        fs::create_dir_all(root.join("media")).unwrap();
        let state = StateStore::open(":memory:").unwrap();
        let plugin = SharesPlugin::with_applier(&root, Arc::new(RejectingApplier));
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let existing = share(ShareProtocol::Smb);
        state
            .put(
                SHARES_NAMESPACE,
                &existing.id,
                &serde_json::to_string(&existing).unwrap(),
            )
            .unwrap();
        let original_json = state.get(SHARES_NAMESPACE, &existing.id).unwrap();
        let replacement = Share {
            read_only: true,
            ..existing.clone()
        };
        assert!(plugin.upsert(replacement).await.is_err());
        assert_eq!(
            state.get(SHARES_NAMESPACE, &existing.id).unwrap(),
            original_json
        );
        assert_eq!(plugin.list().unwrap()[0].read_only, existing.read_only);
        assert!(plugin.remove(&existing.id).await.is_err());
        assert_eq!(
            state.get(SHARES_NAMESPACE, &existing.id).unwrap(),
            original_json
        );
        assert_eq!(plugin.list().unwrap()[0].id, existing.id);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn lost_share_apply_response_replays_the_previous_live_configuration() {
        let root = root();
        fs::create_dir_all(root.join("media")).unwrap();
        let state = StateStore::open(":memory:").unwrap();
        let applier = Arc::new(CommitThenLoseReplyApplier::default());
        let plugin = SharesPlugin::with_applier(&root, applier.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: state.clone(),
            })
            .await
            .unwrap();
        let existing = share(ShareProtocol::Smb);
        state
            .put(
                SHARES_NAMESPACE,
                &existing.id,
                &serde_json::to_string(&existing).unwrap(),
            )
            .unwrap();
        let previous_live = plugin.applied_shares().unwrap();

        applier.fail_next.store(true, Ordering::SeqCst);
        let replacement = Share {
            name: "Updated family media".into(),
            ..existing.clone()
        };
        assert!(plugin.upsert(replacement).await.is_err());
        assert_eq!(
            state.get(SHARES_NAMESPACE, &existing.id).unwrap(),
            Some(serde_json::to_string(&existing).unwrap())
        );
        assert_eq!(*applier.active.lock().unwrap(), previous_live);
        {
            let calls = applier.calls.lock().unwrap();
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0][0].name, "Updated family media");
            assert_eq!(calls[1], previous_live);
        }

        applier.fail_next.store(true, Ordering::SeqCst);
        assert!(plugin.remove(&existing.id).await.is_err());
        assert_eq!(
            state.get(SHARES_NAMESPACE, &existing.id).unwrap(),
            Some(serde_json::to_string(&existing).unwrap())
        );
        assert_eq!(*applier.active.lock().unwrap(), previous_live);
        assert_eq!(applier.calls.lock().unwrap().len(), 4);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn share_apply_transport_rejects_unexpected_storage_responses() {
        let responses = [
            PrivilegedResponse::ManagedVolumeCopies { copies: Vec::new() },
            PrivilegedResponse::ManagedBackupVolumeRestoreResumed {
                restore_id: "restore-1".into(),
            },
            PrivilegedResponse::ManagedBackupVolumeRestores {
                restores: Vec::new(),
            },
        ];
        for response in responses {
            let error = validate_share_apply_response(response).unwrap_err();
            assert_eq!(
                error.to_string(),
                "privileged share helper returned an unexpected storage response"
            );
        }
    }

    #[test]
    fn socket_applier_constructs_only_a_typed_full_share_set() {
        assert_eq!(
            UnixSocketShareApplier::request(vec![AppliedShare {
                id: "family-media".into(),
                name: "Family Media".into(),
                path: PathBuf::from("/managed/media"),
                protocol: ShareProtocol::Webdav,
                read_only: true,
                allowed_clients: vec!["192.168.1.0/24".into()],
                allowed_users: vec![],
            }]),
            PrivilegedRequest::ApplyShares {
                shares: vec![ShareDefinition {
                    id: "family-media".into(),
                    name: "Family Media".into(),
                    path: PathBuf::from("/managed/media"),
                    provider: ShareProvider::Webdav,
                    read_only: true,
                    allowed_clients: vec!["192.168.1.0/24".into()],
                    allowed_users: vec![],
                }],
            }
        );
    }

    #[tokio::test]
    async fn socket_applier_fails_closed_when_the_helper_is_not_running() {
        let socket = root().with_extension("missing.sock");
        let error = UnixSocketShareApplier::new(socket)
            .apply(Vec::new())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("connect to privileged share helper")
        );
    }

    #[test]
    fn status_does_not_claim_uninstalled_transport_providers_are_healthy() {
        let status = SharesPlugin::default().status();
        assert_eq!(status["state"], "configuration_only");
        assert_eq!(status["reason"], "no share transport provider is deployed");
    }
}
