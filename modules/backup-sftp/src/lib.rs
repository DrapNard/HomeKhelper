//! Optional SFTP backup destination planning.
//!
//! This plugin deliberately does not open a network connection or spawn `sftp`/`ssh`.  It owns
//! only a validated desired-state record.  A future transfer adapter must consume the plan with
//! a pinned host fingerprint and read the credential transiently from `SecretStore`.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, path::Path, sync::RwLock};

const PLANS_NAMESPACE: &str = "backup.sftp.plans";

/// An SFTP destination. `credential_secret_key` is an opaque SecretStore reference, never a
/// password, private key, URI userinfo value, or arbitrary SSH option.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SftpBackupPlan {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Absolute path within the SFTP account's chroot; `..` is never accepted.
    pub remote_path: String,
    /// OpenSSH SHA-256 host-key fingerprint, pinned before any future connection.
    pub host_fingerprint: String,
    pub credential_secret_key: String,
    pub enabled: bool,
}

pub struct BackupSftpPlugin {
    state: RwLock<Option<StateStore>>,
}

impl Default for BackupSftpPlugin {
    fn default() -> Self {
        Self {
            state: RwLock::new(None),
        }
    }
}

impl BackupSftpPlugin {
    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("SFTP backup state lock is poisoned"))?
            .clone()
            .context("SFTP backup plugin is not initialized")
    }

    fn list(&self) -> Result<Vec<SftpBackupPlan>> {
        let mut plans = self
            .store()?
            .list(PLANS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str::<SftpBackupPlan>(&value).map_err(Into::into))
            .collect::<Result<Vec<_>>>()?;
        plans.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(plans)
    }
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_hostname(value: &str) -> bool {
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn valid_username(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_fingerprint(value: &str) -> bool {
    let Some(encoded) = value.strip_prefix("SHA256:") else {
        return false;
    };
    !encoded.is_empty()
        && encoded.len() <= 64
        && encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

/// Validate an inert SFTP plan without resolving DNS, opening a socket, or reading a secret.
pub fn validate_plan(plan: &SftpBackupPlan) -> Result<()> {
    if !portable_identifier(&plan.id) {
        bail!("SFTP backup plan id must be a portable identifier")
    }
    if plan.name.trim().is_empty() || plan.name.len() > 128 {
        bail!("SFTP backup plan name must contain between 1 and 128 characters")
    }
    if !valid_hostname(&plan.host) {
        bail!("SFTP host must be a DNS name or IP address")
    }
    if plan.port == 0 || !valid_username(&plan.username) {
        bail!("SFTP port or username is invalid")
    }
    let remote = Path::new(&plan.remote_path);
    if plan.remote_path.len() > 512
        || !remote.is_absolute()
        || remote
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        bail!("SFTP remote path must be an absolute path without parent traversal")
    }
    if !valid_fingerprint(&plan.host_fingerprint) {
        bail!("SFTP host fingerprint must be a pinned OpenSSH SHA-256 fingerprint")
    }
    if !portable_identifier(&plan.credential_secret_key) {
        bail!("SFTP credential must be an opaque SecretStore key")
    }
    Ok(())
}

#[async_trait]
impl Plugin for BackupSftpPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "backup.sftp".into(),
            name: "SFTP backup destinations".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("SFTP backup state lock is poisoned"))? = Some(context.state);
        Ok(())
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/backups/sftp".into(),
            title: "SFTP destinations".into(),
            icon: "server".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List SFTP backup destinations".into(),
                description: "List validated, pinned SFTP destination plans.".into(),
                kind: OperationKind::Query,
                capability: "backup.sftp.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert".into(),
                title: "Create or update SFTP destination".into(),
                description: "Store a pinned SFTP plan. This does not connect or transfer data."
                    .into(),
                kind: OperationKind::Command,
                capability: "backup.sftp.manage".into(),
                input_example: serde_json::json!({"id":"offsite","name":"Offsite","host":"backup.example.test","port":22,"username":"homekhelper","remote_path":"/backups/home","host_fingerprint":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","credential_secret_key":"backup.sftp.offsite.key","enabled":true}),
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove SFTP destination".into(),
                description: "Remove a saved SFTP plan without contacting the remote server."
                    .into(),
                kind: OperationKind::Command,
                capability: "backup.sftp.manage".into(),
                input_example: serde_json::json!({"id":"offsite"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" => Ok("plugin:backup.sftp".into()),
            "upsert" | "remove" => input
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| portable_identifier(id))
                .map(|id| format!("backup.sftp:{id}"))
                .context("SFTP backup plan id is required"),
            _ => bail!("unknown SFTP backup operation {operation}"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => Ok(serde_json::to_value(self.list()?)?),
            "upsert" => {
                let plan: SftpBackupPlan = serde_json::from_value(input)?;
                validate_plan(&plan)?;
                self.store()?
                    .put(PLANS_NAMESPACE, &plan.id, &serde_json::to_string(&plan)?)?;
                Ok(serde_json::to_value(plan)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .context("SFTP backup plan id is required")?;
                self.store()?.delete(PLANS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed": id}))
            }
            _ => bail!("unknown SFTP backup operation {operation}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> SftpBackupPlan {
        SftpBackupPlan {
            id: "offsite".into(),
            name: "Offsite".into(),
            host: "backup.example.test".into(),
            port: 22,
            username: "homekhelper".into(),
            remote_path: "/backups/home".into(),
            host_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            credential_secret_key: "backup.sftp.offsite.key".into(),
            enabled: true,
        }
    }

    #[test]
    fn plans_are_inert_but_validate_all_network_and_secret_boundaries() {
        assert!(validate_plan(&plan()).is_ok());
        for mutate in [
            |plan: &mut SftpBackupPlan| plan.host = "backup;rm".into(),
            |plan: &mut SftpBackupPlan| plan.username = "root user".into(),
            |plan: &mut SftpBackupPlan| plan.remote_path = "/backups/../etc".into(),
            |plan: &mut SftpBackupPlan| plan.host_fingerprint = "ssh-ed25519 arbitrary".into(),
            |plan: &mut SftpBackupPlan| plan.credential_secret_key = "private key contents".into(),
        ] {
            let mut invalid = plan();
            mutate(&mut invalid);
            assert!(validate_plan(&invalid).is_err());
        }
    }

    #[test]
    fn resources_require_portable_plan_ids() {
        let plugin = BackupSftpPlugin::default();
        assert_eq!(
            plugin
                .operation_resource("upsert", &serde_json::json!({"id":"offsite"}))
                .unwrap(),
            "backup.sftp:offsite"
        );
        assert!(
            plugin
                .operation_resource("upsert", &serde_json::json!({"id":"../offsite"}))
                .is_err()
        );
    }
}
