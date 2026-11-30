//! Optional Linux LUKS provider. It stores no plans or passphrases: each key is fetched by its
//! opaque SecretStore reference immediately before the helper request and then zeroized.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use homekhelper_privileged::{
    LuksBootUnlockProvisionCommand, LuksBootUnlockRevokeCommand, LuksCloseCommand,
    LuksEnrollRecoveryKeyCommand, LuksFormatCommand, LuksKeyMaterial, LuksOpenAndMountCommand,
    LuksOpenCommand, LuksRemoveRecoveryKeyCommand, LuksRotateKeyCommand,
    LuksRotateRecoveryKeyCommand, LuksStatusCommand, PrivilegedRequest, PrivilegedResponse,
    StorageMountCommand,
};
use homekhelper_secrets::SecretStore;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

// LUKS operations may trigger several Argon2 keyslot checks (especially recovery-key rotation).
// Keep this work on-demand, but allow slow single-core hosts enough time to finish without
// returning a false timeout while the privileged helper is still safely processing the request.
const HELPER_TIMEOUT: Duration = Duration::from_secs(180);
const SECRET_NAMESPACE: &str = "storage.luks";

#[async_trait]
pub trait LuksManager: Send + Sync {
    async fn format(&self, command: LuksFormatCommand) -> Result<()>;
    async fn open(&self, command: LuksOpenCommand) -> Result<bool>;
    async fn open_and_mount(
        &self,
        command: LuksOpenAndMountCommand,
    ) -> Result<(PathBuf, bool, bool)>;
    async fn close(&self, command: LuksCloseCommand) -> Result<bool>;
    async fn status(&self, command: LuksStatusCommand) -> Result<bool>;
    async fn rotate_key(&self, command: LuksRotateKeyCommand) -> Result<()>;
    async fn provision_boot_unlock(&self, command: LuksBootUnlockProvisionCommand) -> Result<()>;
    async fn revoke_boot_unlock(&self, command: LuksBootUnlockRevokeCommand) -> Result<()>;
    async fn enroll_recovery_key(&self, command: LuksEnrollRecoveryKeyCommand) -> Result<()>;
    async fn remove_recovery_key(&self, command: LuksRemoveRecoveryKeyCommand) -> Result<()>;
    async fn rotate_recovery_key(&self, command: LuksRotateRecoveryKeyCommand) -> Result<()>;
}

pub struct UnixSocketLuksManager {
    socket: PathBuf,
}

impl UnixSocketLuksManager {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    async fn request(&self, request: PrivilegedRequest) -> Result<PrivilegedResponse> {
        let request = Zeroizing::new(serde_json::to_vec(&request)?);
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("LUKS helper request exceeds the transport limit")
        }
        tokio::time::timeout(HELPER_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .map_err(|error| anyhow!("connect to privileged LUKS helper: {error}"))?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("LUKS helper response exceeds the transport limit")
            }
            let response: PrivilegedResponse =
                serde_json::from_slice(&response).context("decode privileged LUKS response")?;
            if let PrivilegedResponse::Rejected { message } = &response {
                bail!("privileged LUKS request rejected: {message}")
            }
            Ok(response)
        })
        .await
        .context("privileged LUKS helper timed out")?
    }
}

#[async_trait]
impl LuksManager for UnixSocketLuksManager {
    async fn format(&self, command: LuksFormatCommand) -> Result<()> {
        match self
            .request(PrivilegedRequest::LuksFormat { command })
            .await?
        {
            PrivilegedResponse::LuksFormatted { .. } => Ok(()),
            _ => bail!("privileged helper returned an unexpected LUKS format response"),
        }
    }

    async fn open(&self, command: LuksOpenCommand) -> Result<bool> {
        match self
            .request(PrivilegedRequest::LuksOpen { command })
            .await?
        {
            PrivilegedResponse::LuksOpened { already_open, .. } => Ok(already_open),
            _ => bail!("privileged helper returned an unexpected LUKS open response"),
        }
    }

    async fn open_and_mount(
        &self,
        command: LuksOpenAndMountCommand,
    ) -> Result<(PathBuf, bool, bool)> {
        match self
            .request(PrivilegedRequest::LuksOpenAndMount { command })
            .await?
        {
            PrivilegedResponse::LuksMounted {
                mount_path,
                already_open,
                already_mounted,
                ..
            } => Ok((mount_path, already_open, already_mounted)),
            _ => bail!("privileged helper returned an unexpected LUKS mount response"),
        }
    }

    async fn close(&self, command: LuksCloseCommand) -> Result<bool> {
        match self
            .request(PrivilegedRequest::LuksClose { command })
            .await?
        {
            PrivilegedResponse::LuksClosed { already_closed, .. } => Ok(already_closed),
            _ => bail!("privileged helper returned an unexpected LUKS close response"),
        }
    }

    async fn status(&self, command: LuksStatusCommand) -> Result<bool> {
        match self
            .request(PrivilegedRequest::LuksStatus { command })
            .await?
        {
            PrivilegedResponse::LuksStatus { open, .. } => Ok(open),
            _ => bail!("privileged helper returned an unexpected LUKS status response"),
        }
    }

    async fn rotate_key(&self, command: LuksRotateKeyCommand) -> Result<()> {
        match self
            .request(PrivilegedRequest::LuksRotateKey { command })
            .await?
        {
            PrivilegedResponse::LuksKeyRotated { .. } => Ok(()),
            _ => bail!("privileged helper returned an unexpected LUKS rotation response"),
        }
    }

    async fn provision_boot_unlock(&self, command: LuksBootUnlockProvisionCommand) -> Result<()> {
        match self
            .request(PrivilegedRequest::EnableLuksBootUnlock { command })
            .await?
        {
            PrivilegedResponse::LuksBootUnlockEnabled { .. } => Ok(()),
            _ => bail!("privileged helper returned an unexpected LUKS boot-enable response"),
        }
    }

    async fn revoke_boot_unlock(&self, command: LuksBootUnlockRevokeCommand) -> Result<()> {
        match self
            .request(PrivilegedRequest::DisableLuksBootUnlock { command })
            .await?
        {
            PrivilegedResponse::LuksBootUnlockDisabled { .. } => Ok(()),
            _ => bail!("privileged helper returned an unexpected LUKS boot-disable response"),
        }
    }

    async fn enroll_recovery_key(&self, command: LuksEnrollRecoveryKeyCommand) -> Result<()> {
        match self
            .request(PrivilegedRequest::LuksEnrollRecoveryKey { command })
            .await?
        {
            PrivilegedResponse::LuksRecoveryKeyEnrolled { .. } => Ok(()),
            _ => bail!("privileged helper returned an unexpected LUKS recovery response"),
        }
    }

    async fn remove_recovery_key(&self, command: LuksRemoveRecoveryKeyCommand) -> Result<()> {
        match self
            .request(PrivilegedRequest::LuksRemoveRecoveryKey { command })
            .await?
        {
            PrivilegedResponse::LuksRecoveryKeyRemoved { .. } => Ok(()),
            _ => bail!("privileged helper returned an unexpected LUKS recovery removal response"),
        }
    }

    async fn rotate_recovery_key(&self, command: LuksRotateRecoveryKeyCommand) -> Result<()> {
        match self
            .request(PrivilegedRequest::LuksRotateRecoveryKey { command })
            .await?
        {
            PrivilegedResponse::LuksRecoveryKeyRotated { .. } => Ok(()),
            _ => bail!("privileged helper returned an unexpected LUKS recovery rotation response"),
        }
    }
}

pub struct StorageLuksPlugin {
    secrets: Arc<dyn SecretStore>,
    manager: Arc<dyn LuksManager>,
}

impl StorageLuksPlugin {
    pub fn new(secrets: Arc<dyn SecretStore>, manager: Arc<dyn LuksManager>) -> Self {
        Self { secrets, manager }
    }

    fn selected_device(input: &serde_json::Value) -> Result<(PathBuf, String, String)> {
        let device = input
            .get("device")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("device is required"))?;
        let path = PathBuf::from(device);
        let name = path.file_name().and_then(|part| part.to_str());
        if path.parent() != Some(std::path::Path::new("/dev"))
            || !path.is_absolute()
            || !name.is_some_and(|name| {
                !name.is_empty()
                    && name.len() <= 48
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            })
        {
            bail!("device must be one direct portable /dev path")
        }
        let identity = input
            .get("device_identity")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("live device_identity major:minor is required"))?;
        let mut parts = identity.split(':');
        if !parts.next().is_some_and(|part| part.parse::<u32>().is_ok())
            || !parts.next().is_some_and(|part| part.parse::<u32>().is_ok())
            || parts.next().is_some()
        {
            bail!("device_identity must be a major:minor pair")
        }
        let mapper = format!(
            "hkh-{}",
            name.expect("portable device name").to_ascii_lowercase()
        );
        Ok((path, identity.to_owned(), mapper))
    }

    fn secret_key<'a>(input: &'a serde_json::Value, field: &str) -> Result<&'a str> {
        let key = input
            .get(field)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("SecretStore key reference is required"))?;
        if key.is_empty()
            || key.len() > 128
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("SecretStore key reference is invalid")
        }
        Ok(key)
    }

    fn mount_command(input: &serde_json::Value) -> Result<StorageMountCommand> {
        let allowed = [
            "device",
            "device_identity",
            "secret_key",
            "mount_id",
            "filesystem_uuid",
            "filesystem",
        ];
        if !input.is_object()
            || input.as_object().is_some_and(|object| {
                object.len() != allowed.len()
                    || object.keys().any(|key| !allowed.contains(&key.as_str()))
            })
        {
            bail!(
                "unlock and mount accepts only the typed device, key reference, and filesystem fields"
            )
        }
        let command = StorageMountCommand {
            id: input
                .get("mount_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("mount_id is required"))?
                .to_owned(),
            filesystem_uuid: input
                .get("filesystem_uuid")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("filesystem_uuid is required"))?
                .to_owned(),
            filesystem: serde_json::from_value(
                input
                    .get("filesystem")
                    .cloned()
                    .ok_or_else(|| anyhow!("filesystem is required"))?,
            )?,
        };
        command.validate()?;
        Ok(command)
    }

    fn boot_mount_command(input: &serde_json::Value) -> Result<StorageMountCommand> {
        let mut mount_input = input.clone();
        mount_input
            .as_object_mut()
            .context("LUKS boot enrollment input must be an object")?
            .remove("confirmation");
        Self::mount_command(&mount_input)
    }

    async fn load_key(&self, input: &serde_json::Value, field: &str) -> Result<LuksKeyMaterial> {
        let key = Self::secret_key(input, field)?;
        let mut bytes = self
            .secrets
            .get(SECRET_NAMESPACE, key)
            .await?
            .ok_or_else(|| anyhow!("LUKS key was not found in SecretStore"))?;
        if !(8..=4096).contains(&bytes.len()) || bytes.contains(&0) {
            bytes.zeroize();
            bail!("LUKS SecretStore value must contain 8 to 4096 non-NUL bytes")
        }
        Ok(LuksKeyMaterial(std::mem::take(&mut bytes)))
    }
}

#[async_trait]
impl Plugin for StorageLuksPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "storage.luks".into(),
            name: "Encrypted volumes".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/storage/encryption".into(),
            title: "Encrypted volumes".into(),
            icon: "lock".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "status".into(),
                title: "Check encrypted volume".into(),
                description: "Check whether this HomeKhelper mapper is open. This is read-only and does not expose key material.".into(),
                kind: OperationKind::Query,
                capability: "storage.luks.view".into(),
                input_example: serde_json::json!({"device":"/dev/vdb","device_identity":"252:16"}),
            },
            PluginOperation {
                id: "format".into(),
                title: "Create LUKS2 encrypted volume".into(),
                description: "Destructively initialize one live, unmounted block device with LUKS2 after administrator elevation and exact confirmation. The key is resolved from SecretStore and sent to the helper only for this operation.".into(),
                kind: OperationKind::Command,
                capability: "storage.luks.manage".into(),
                input_example: serde_json::json!({"device":"/dev/vdb","device_identity":"252:16","secret_key":"storage-disk-key","confirmation":"FORMAT LUKS /dev/vdb"}),
            },
            PluginOperation {
                id: "open".into(),
                title: "Open encrypted volume".into(),
                description: "Open the selected LUKS volume using its SecretStore key and fixed HomeKhelper mapper. Repeating an already-open request is safe.".into(),
                kind: OperationKind::Command,
                capability: "storage.luks.manage".into(),
                input_example: serde_json::json!({"device":"/dev/vdb","device_identity":"252:16","secret_key":"storage-disk-key"}),
            },
            PluginOperation {
                id: "open_and_mount".into(),
                title: "Unlock and mount encrypted volume".into(),
                description: "Unlock this device and mount its verified Btrfs, ext4, or NTFS3 filesystem under HomeKhelper's fixed storage directory. Requires storage.manage and secret.use; the key is resolved from SecretStore only for this elevated request.".into(),
                kind: OperationKind::Command,
                capability: "storage.manage".into(),
                input_example: serde_json::json!({
                    "device":"/dev/vdb",
                    "device_identity":"252:16",
                    "secret_key":"storage-disk-key",
                    "mount_id":"encrypted-media",
                    "filesystem_uuid":"12345678-abcd-90ef-1234-567890abcdef",
                    "filesystem":"btrfs"
                }),
            },
            PluginOperation {
                id: "close".into(),
                title: "Close encrypted volume".into(),
                description: "Close only this HomeKhelper mapper when it is active for the selected device. Repeating a closed request is safe.".into(),
                kind: OperationKind::Command,
                capability: "storage.luks.manage".into(),
                input_example: serde_json::json!({"device":"/dev/vdb","device_identity":"252:16"}),
            },
            PluginOperation {
                id: "rotate_key".into(),
                title: "Rotate LUKS key".into(),
                description: "Add a replacement SecretStore key, verify it against the closed volume, and remove the old key only after verification. If an earlier step fails, the old key remains usable.".into(),
                kind: OperationKind::Command,
                capability: "storage.luks.manage".into(),
                input_example: serde_json::json!({"device":"/dev/vdb","device_identity":"252:16","old_secret_key":"disk-key-old","new_secret_key":"disk-key-new","confirmation":"ROTATE LUKS KEY /dev/vdb"}),
            },
            PluginOperation {
                id: "enable_boot_unlock".into(),
                title: "Enable TPM-backed boot unlock".into(),
                description: "Enroll a verified SecretStore key as a systemd TPM-encrypted credential for this registered LUKS mount. Requires storage and secret-use ACLs, administrator step-up, and exact confirmation.".into(),
                kind: OperationKind::Command,
                capability: "storage.manage".into(),
                input_example: serde_json::json!({
                    "device":"/dev/vdb",
                    "device_identity":"252:16",
                    "secret_key":"disk-key",
                    "mount_id":"encrypted-media",
                    "filesystem_uuid":"12345678-abcd-90ef-1234-567890abcdef",
                    "filesystem":"btrfs",
                    "confirmation":"ENABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media"
                }),
            },
            PluginOperation {
                id: "disable_boot_unlock".into(),
                title: "Disable TPM-backed boot unlock".into(),
                description: "Disable the fixed per-volume systemd unit and remove its encrypted credential. The currently mounted volume remains available; the SecretStore entry is preserved.".into(),
                kind: OperationKind::Command,
                capability: "storage.manage".into(),
                input_example: serde_json::json!({
                    "device":"/dev/vdb",
                    "device_identity":"252:16",
                    "mount_id":"encrypted-media",
                    "confirmation":"DISABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media"
                }),
            },
            PluginOperation {
                id: "enroll_recovery_key".into(),
                title: "Enroll recovery key".into(),
                description: "Add a separate SecretStore recovery key without replacing the current passphrase. The current and recovery keys must be distinct; retries are safe if the response is lost.".into(),
                kind: OperationKind::Command,
                capability: "storage.luks.manage".into(),
                input_example: serde_json::json!({"device":"/dev/vdb","device_identity":"252:16","current_secret_key":"disk-key","recovery_secret_key":"disk-recovery-key","confirmation":"ENROLL LUKS RECOVERY KEY /dev/vdb"}),
            },
            PluginOperation {
                id: "remove_recovery_key".into(),
                title: "Remove recovery key".into(),
                description: "Remove only LUKS2 keyslots accepted by the selected recovery credential. HomeKhelper confirms a distinct current credential still opens the volume before and after each removal. Repeating a completed removal is safe.".into(),
                kind: OperationKind::Command,
                capability: "storage.luks.manage".into(),
                input_example: serde_json::json!({"device":"/dev/vdb","device_identity":"252:16","current_secret_key":"disk-key","recovery_secret_key":"disk-recovery-key","confirmation":""}),
            },
            PluginOperation {
                id: "rotate_recovery_key".into(),
                title: "Replace recovery key".into(),
                description: "Add and verify the replacement recovery key before removing the old recovery key. The current key is verified throughout; a retry is safe after a lost response. The operation is not atomic if the device fails during keyslot removal.".into(),
                kind: OperationKind::Command,
                capability: "storage.luks.manage".into(),
                input_example: serde_json::json!({"device":"/dev/vdb","device_identity":"252:16","current_secret_key":"disk-key","old_recovery_secret_key":"disk-recovery-old","new_recovery_secret_key":"disk-recovery-new","confirmation":"ROTATE LUKS RECOVERY KEY /dev/vdb"}),
            },
        ]
    }

    fn operation_input_schema(&self, operation: &str) -> Option<serde_json::Value> {
        let string =
            |description: &str| serde_json::json!({"type":"string","description":description});
        match operation {
            "enable_boot_unlock" => Some(serde_json::json!({
                "type":"object",
                "required":["device","device_identity","secret_key","mount_id","filesystem_uuid","filesystem","confirmation"],
                "additionalProperties":false,
                "properties":{
                    "device":string("Live /dev device name reported by Storage."),
                    "device_identity":string("Current Linux major:minor identity."),
                    "secret_key":string("Opaque SecretStore reference; never enter a key value here."),
                    "mount_id":string("Already registered HomeKhelper storage mount id."),
                    "filesystem_uuid":string("Filesystem UUID registered for this mount."),
                    "filesystem":{"type":"string","enum":["btrfs","ext4","ntfs3"]},
                    "confirmation":string("Exact phrase displayed in the guided confirmation.")
                }
            })),
            "disable_boot_unlock" => Some(serde_json::json!({
                "type":"object",
                "required":["device","device_identity","mount_id","confirmation"],
                "additionalProperties":false,
                "properties":{
                    "device":string("Live /dev device name reported by Storage."),
                    "device_identity":string("Current Linux major:minor identity."),
                    "mount_id":string("HomeKhelper storage mount id whose boot credential is removed."),
                    "confirmation":string("Exact phrase displayed in the guided confirmation.")
                }
            })),
            _ => None,
        }
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if !matches!(
            operation,
            "status"
                | "format"
                | "open"
                | "open_and_mount"
                | "close"
                | "rotate_key"
                | "enroll_recovery_key"
                | "remove_recovery_key"
                | "rotate_recovery_key"
                | "enable_boot_unlock"
                | "disable_boot_unlock"
        ) {
            bail!("unknown LUKS operation")
        }
        let (device, _, _) = Self::selected_device(input)?;
        if matches!(
            operation,
            "format" | "open" | "open_and_mount" | "enable_boot_unlock"
        ) {
            Self::secret_key(input, "secret_key")?;
        }
        if matches!(operation, "open_and_mount" | "enable_boot_unlock") {
            let mount = if operation == "enable_boot_unlock" {
                Self::boot_mount_command(input)?
            } else {
                Self::mount_command(input)?
            };
            if operation == "enable_boot_unlock" {
                let confirmation = input
                    .get("confirmation")
                    .and_then(serde_json::Value::as_str)
                    .context("exact boot-unlock confirmation is required")?;
                let expected = format!(
                    "ENABLE LUKS BOOT UNLOCK {} ON {} MOUNT {}",
                    mount.id,
                    device.display(),
                    mount.id
                );
                if confirmation != expected {
                    bail!("LUKS boot-unlock confirmation does not match the selected volume")
                }
            }
            return Ok(format!("storage:volume:{}", mount.id));
        }
        if operation == "disable_boot_unlock" {
            let mount_id = input
                .get("mount_id")
                .and_then(serde_json::Value::as_str)
                .context("mount_id is required to disable boot unlock")?;
            homekhelper_privileged::validate_storage_mount_id(mount_id)?;
            let confirmation = input
                .get("confirmation")
                .and_then(serde_json::Value::as_str)
                .context("exact boot-unlock confirmation is required")?;
            let expected = format!(
                "DISABLE LUKS BOOT UNLOCK {mount_id} ON {} MOUNT {mount_id}",
                device.display()
            );
            if confirmation != expected {
                bail!("LUKS boot-unlock confirmation does not match the selected volume")
            }
            return Ok(format!("storage:volume:{mount_id}"));
        }
        if matches!(
            operation,
            "rotate_key" | "enroll_recovery_key" | "remove_recovery_key" | "rotate_recovery_key"
        ) {
            let fields: &[&str] = match operation {
                "rotate_key" => &["old_secret_key", "new_secret_key"],
                "enroll_recovery_key" | "remove_recovery_key" => {
                    &["current_secret_key", "recovery_secret_key"]
                }
                _ => &[
                    "current_secret_key",
                    "old_recovery_secret_key",
                    "new_recovery_secret_key",
                ],
            };
            let refs = fields
                .iter()
                .map(|field| Self::secret_key(input, field))
                .collect::<Result<Vec<_>>>()?;
            if refs
                .iter()
                .enumerate()
                .any(|(index, first)| refs.iter().skip(index + 1).any(|second| first == second))
            {
                bail!("LUKS key references must differ")
            }
        }
        Ok(format!("storage-device:{}", device.display()))
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if matches!(
            operation,
            "format"
                | "open"
                | "open_and_mount"
                | "enable_boot_unlock"
                | "rotate_key"
                | "enroll_recovery_key"
                | "remove_recovery_key"
                | "rotate_recovery_key"
        ) {
            bail!("LUKS secret access requires an authorized invocation context")
        }
        self.invoke_authorized(operation, input).await
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        if matches!(
            operation,
            "format"
                | "open"
                | "open_and_mount"
                | "enable_boot_unlock"
                | "rotate_key"
                | "enroll_recovery_key"
                | "remove_recovery_key"
                | "rotate_recovery_key"
        ) {
            let fields: &[&str] = match operation {
                "rotate_key" => &["old_secret_key", "new_secret_key"],
                "enroll_recovery_key" | "remove_recovery_key" => {
                    &["current_secret_key", "recovery_secret_key"]
                }
                "rotate_recovery_key" => &[
                    "current_secret_key",
                    "old_recovery_secret_key",
                    "new_recovery_secret_key",
                ],
                _ => &["secret_key"],
            };
            let mut refs = Vec::with_capacity(fields.len());
            for field in fields {
                refs.push(Self::secret_key(&input, field)?);
            }
            if refs
                .iter()
                .enumerate()
                .any(|(index, first)| refs.iter().skip(index + 1).any(|second| first == second))
            {
                bail!("LUKS key references must differ")
            }
            for key in refs {
                let resource = format!("secret:{SECRET_NAMESPACE}/{key}");
                if !context.can(&resource, "secret.use").await? {
                    bail!("not authorized to use the LUKS key")
                }
            }
        }
        self.invoke_authorized(operation, input).await
    }
}

impl StorageLuksPlugin {
    async fn invoke_authorized(
        &self,
        operation: &str,
        input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        let (device, device_identity, mapper) = Self::selected_device(&input)?;
        match operation {
            "status" => {
                let open = self
                    .manager
                    .status(LuksStatusCommand {
                        device: device.clone(),
                        device_identity,
                        mapper,
                    })
                    .await?;
                Ok(serde_json::json!({"device":device,"open":open}))
            }
            "format" => {
                let confirmation = input
                    .get("confirmation")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("exact destructive confirmation is required"))?
                    .to_owned();
                if confirmation != format!("FORMAT LUKS {}", device.display()) {
                    bail!("LUKS format confirmation does not match the selected device")
                }
                let key = self.load_key(&input, "secret_key").await?;
                self.manager
                    .format(LuksFormatCommand {
                        device: device.clone(),
                        device_identity,
                        key,
                        confirmation,
                    })
                    .await?;
                Ok(serde_json::json!({"device":device,"formatted":"luks2"}))
            }
            "open" => {
                let key = self.load_key(&input, "secret_key").await?;
                let already_open = self
                    .manager
                    .open(LuksOpenCommand {
                        device: device.clone(),
                        device_identity,
                        mapper,
                        key,
                    })
                    .await?;
                Ok(serde_json::json!({"device":device,"opened":true,"already_open":already_open}))
            }
            "open_and_mount" => {
                let key = self.load_key(&input, "secret_key").await?;
                let mount = Self::mount_command(&input)?;
                let (mount_path, already_open, already_mounted) = self
                    .manager
                    .open_and_mount(LuksOpenAndMountCommand {
                        device: device.clone(),
                        device_identity,
                        mapper,
                        key,
                        mount,
                    })
                    .await?;
                Ok(serde_json::json!({
                    "device": device,
                    "mounted": true,
                    "mount_path": mount_path,
                    "already_open": already_open,
                    "already_mounted": already_mounted
                }))
            }
            "close" => {
                let already_closed = self
                    .manager
                    .close(LuksCloseCommand {
                        device: device.clone(),
                        device_identity,
                        mapper,
                    })
                    .await?;
                Ok(
                    serde_json::json!({"device":device,"closed":true,"already_closed":already_closed}),
                )
            }
            "rotate_key" => {
                let confirmation = input
                    .get("confirmation")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("exact key rotation confirmation is required"))?
                    .to_owned();
                if confirmation != format!("ROTATE LUKS KEY {}", device.display()) {
                    bail!("LUKS key rotation confirmation does not match the selected device")
                }
                let old_key = self.load_key(&input, "old_secret_key").await?;
                let new_key = self.load_key(&input, "new_secret_key").await?;
                let old_secret_key = input
                    .get("old_secret_key")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("old SecretStore reference is required"))?
                    .to_owned();
                let new_secret_key = input
                    .get("new_secret_key")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("new SecretStore reference is required"))?
                    .to_owned();
                self.manager
                    .rotate_key(LuksRotateKeyCommand {
                        device: device.clone(),
                        device_identity,
                        old_secret_key,
                        new_secret_key,
                        old_key,
                        new_key,
                        confirmation,
                    })
                    .await?;
                Ok(serde_json::json!({"device":device,"rotated":true}))
            }
            "enable_boot_unlock" => {
                let mount = Self::boot_mount_command(&input)?;
                let confirmation = input
                    .get("confirmation")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("exact boot-unlock confirmation is required"))?
                    .to_owned();
                let expected = format!(
                    "ENABLE LUKS BOOT UNLOCK {} ON {} MOUNT {}",
                    mount.id,
                    device.display(),
                    mount.id
                );
                if confirmation != expected {
                    bail!("LUKS boot-unlock confirmation does not match the selected volume")
                }
                let command = LuksBootUnlockProvisionCommand {
                    id: mount.id.clone(),
                    device: device.clone(),
                    device_identity,
                    mapper,
                    secret_key: Self::secret_key(&input, "secret_key")?.to_owned(),
                    key: self.load_key(&input, "secret_key").await?,
                    mount,
                    confirmation,
                };
                self.manager.provision_boot_unlock(command).await?;
                Ok(serde_json::json!({"device":device,"boot_unlock_enabled":true}))
            }
            "disable_boot_unlock" => {
                let mount_id = input
                    .get("mount_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("mount_id is required"))?
                    .to_owned();
                let confirmation = input
                    .get("confirmation")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("exact boot-unlock confirmation is required"))?
                    .to_owned();
                let expected = format!(
                    "DISABLE LUKS BOOT UNLOCK {mount_id} ON {} MOUNT {mount_id}",
                    device.display()
                );
                if confirmation != expected {
                    bail!("LUKS boot-unlock confirmation does not match the selected volume")
                }
                self.manager
                    .revoke_boot_unlock(LuksBootUnlockRevokeCommand {
                        id: mount_id.clone(),
                        mount_id,
                        device: device.clone(),
                        device_identity,
                        confirmation,
                    })
                    .await?;
                Ok(serde_json::json!({"device":device,"boot_unlock_enabled":false}))
            }
            "enroll_recovery_key" => {
                let confirmation = input
                    .get("confirmation")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("exact recovery enrollment confirmation is required"))?
                    .to_owned();
                if confirmation != format!("ENROLL LUKS RECOVERY KEY {}", device.display()) {
                    bail!(
                        "LUKS recovery enrollment confirmation does not match the selected device"
                    )
                }
                let current_key = self.load_key(&input, "current_secret_key").await?;
                let recovery_key = self.load_key(&input, "recovery_secret_key").await?;
                self.manager
                    .enroll_recovery_key(LuksEnrollRecoveryKeyCommand {
                        device: device.clone(),
                        device_identity,
                        current_key,
                        recovery_key,
                        confirmation,
                    })
                    .await?;
                Ok(serde_json::json!({"device":device,"recovery_key_enrolled":true}))
            }
            "remove_recovery_key" => {
                let confirmation = input
                    .get("confirmation")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("exact recovery removal confirmation is required"))?
                    .to_owned();
                if confirmation != format!("REMOVE LUKS RECOVERY KEY {}", device.display()) {
                    bail!("LUKS recovery removal confirmation does not match the selected device")
                }
                let current_key = self.load_key(&input, "current_secret_key").await?;
                let recovery_key = self.load_key(&input, "recovery_secret_key").await?;
                self.manager
                    .remove_recovery_key(LuksRemoveRecoveryKeyCommand {
                        device: device.clone(),
                        device_identity,
                        current_key,
                        recovery_key,
                        confirmation,
                    })
                    .await?;
                Ok(serde_json::json!({"device":device,"recovery_key_removed":true}))
            }
            "rotate_recovery_key" => {
                let confirmation = input
                    .get("confirmation")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| anyhow!("exact recovery rotation confirmation is required"))?
                    .to_owned();
                if confirmation != format!("ROTATE LUKS RECOVERY KEY {}", device.display()) {
                    bail!("LUKS recovery rotation confirmation does not match the selected device")
                }
                let current_key = self.load_key(&input, "current_secret_key").await?;
                let old_recovery_key = self.load_key(&input, "old_recovery_secret_key").await?;
                let new_recovery_key = self.load_key(&input, "new_recovery_secret_key").await?;
                if current_key.0 == old_recovery_key.0
                    || current_key.0 == new_recovery_key.0
                    || old_recovery_key.0 == new_recovery_key.0
                {
                    bail!("current and old/new recovery LUKS keys must all differ")
                }
                self.manager
                    .rotate_recovery_key(LuksRotateRecoveryKeyCommand {
                        device: device.clone(),
                        device_identity,
                        current_key,
                        old_recovery_key,
                        new_recovery_key,
                        confirmation,
                    })
                    .await?;
                Ok(serde_json::json!({"device":device,"recovery_key_rotated":true}))
            }
            _ => bail!("unknown LUKS operation"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_secrets::SecretBackendKind;
    use std::sync::Mutex;

    struct TestSecrets {
        value: Vec<u8>,
        gets: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl SecretStore for TestSecrets {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::Unavailable
        }

        async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
            bail!("unused")
        }

        async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
            self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(namespace, SECRET_NAMESPACE);
            let value = match key {
                "disk-key" => self.value.clone(),
                "old-key" => b"old test passphrase".to_vec(),
                "new-key" => b"new test passphrase".to_vec(),
                "recovery-key" => b"recovery test passphrase".to_vec(),
                "old-recovery-key" => b"old recovery passphrase".to_vec(),
                "new-recovery-key" => b"new recovery passphrase".to_vec(),
                "duplicate-key" => b"old test passphrase".to_vec(),
                _ => return Ok(None),
            };
            Ok(Some(value))
        }

        async fn delete(&self, _: &str, _: &str) -> Result<()> {
            bail!("unused")
        }
    }

    #[derive(Default)]
    struct TestManager(Mutex<Vec<String>>);

    struct AllowSecretUse(bool);

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for AllowSecretUse {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(self.0
                && matches!(
                    resource,
                    "secret:storage.luks/disk-key"
                        | "secret:storage.luks/old-key"
                        | "secret:storage.luks/new-key"
                        | "secret:storage.luks/recovery-key"
                        | "secret:storage.luks/old-recovery-key"
                        | "secret:storage.luks/new-recovery-key"
                        | "secret:storage.luks/duplicate-key"
                )
                && action == "secret.use")
        }
    }

    struct AllowOnlyOldKey;

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for AllowOnlyOldKey {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(resource == "secret:storage.luks/old-key" && action == "secret.use")
        }
    }

    fn context(allow: bool) -> InvocationContext {
        InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            Arc::new(AllowSecretUse(allow)),
        )
    }

    fn context_allowing_old_key_only() -> InvocationContext {
        InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            Arc::new(AllowOnlyOldKey),
        )
    }

    fn context_allowing_current_and_old_recovery_only() -> InvocationContext {
        struct AllowTwoRecoveryKeys;
        #[async_trait]
        impl homekhelper_plugin_api::InvocationAuthorizer for AllowTwoRecoveryKeys {
            async fn can(&self, resource: &str, action: &str) -> Result<bool> {
                Ok(matches!(
                    resource,
                    "secret:storage.luks/old-key" | "secret:storage.luks/old-recovery-key"
                ) && action == "secret.use")
            }
        }
        InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            Arc::new(AllowTwoRecoveryKeys),
        )
    }

    #[async_trait]
    impl LuksManager for TestManager {
        async fn format(&self, command: LuksFormatCommand) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .push(format!("format:{}", command.device.display()));
            assert_eq!(command.key.0, b"test passphrase");
            assert!(!format!("{command:?}").contains("test passphrase"));
            Ok(())
        }

        async fn open(&self, command: LuksOpenCommand) -> Result<bool> {
            self.0.lock().unwrap().push("open".into());
            assert_eq!(command.key.0, b"test passphrase");
            assert!(!format!("{command:?}").contains("test passphrase"));
            Ok(true)
        }

        async fn open_and_mount(
            &self,
            command: LuksOpenAndMountCommand,
        ) -> Result<(PathBuf, bool, bool)> {
            self.0.lock().unwrap().push("open-and-mount".into());
            assert_eq!(command.key.0, b"test passphrase");
            assert!(!format!("{command:?}").contains("test passphrase"));
            assert_eq!(command.mount.id, "encrypted-media");
            assert_eq!(
                command.mount.filesystem_uuid,
                "12345678-abcd-90ef-1234-567890abcdef"
            );
            Ok((
                PathBuf::from("/mnt/homekhelper/storage/encrypted-media"),
                false,
                false,
            ))
        }

        async fn close(&self, _: LuksCloseCommand) -> Result<bool> {
            self.0.lock().unwrap().push("close".into());
            Ok(true)
        }

        async fn status(&self, _: LuksStatusCommand) -> Result<bool> {
            self.0.lock().unwrap().push("status".into());
            Ok(false)
        }

        async fn rotate_key(&self, command: LuksRotateKeyCommand) -> Result<()> {
            self.0.lock().unwrap().push("rotate".into());
            assert_eq!(command.old_key.0, b"old test passphrase");
            assert_eq!(command.new_key.0, b"new test passphrase");
            assert!(!format!("{command:?}").contains("old test passphrase"));
            assert!(!format!("{command:?}").contains("new test passphrase"));
            Ok(())
        }

        async fn provision_boot_unlock(
            &self,
            command: LuksBootUnlockProvisionCommand,
        ) -> Result<()> {
            self.0.lock().unwrap().push("enable-boot-unlock".into());
            assert_eq!(command.key.0, b"test passphrase");
            assert_eq!(command.secret_key, "disk-key");
            assert_eq!(command.mount.id, "encrypted-media");
            assert!(!format!("{command:?}").contains("test passphrase"));
            Ok(())
        }

        async fn revoke_boot_unlock(&self, command: LuksBootUnlockRevokeCommand) -> Result<()> {
            self.0.lock().unwrap().push("disable-boot-unlock".into());
            assert_eq!(command.mount_id, "encrypted-media");
            Ok(())
        }

        async fn enroll_recovery_key(&self, command: LuksEnrollRecoveryKeyCommand) -> Result<()> {
            self.0.lock().unwrap().push("enroll-recovery".into());
            assert_eq!(command.current_key.0, b"old test passphrase");
            assert_eq!(command.recovery_key.0, b"recovery test passphrase");
            assert!(!format!("{command:?}").contains("recovery test passphrase"));
            Ok(())
        }

        async fn remove_recovery_key(&self, command: LuksRemoveRecoveryKeyCommand) -> Result<()> {
            self.0.lock().unwrap().push("remove-recovery".into());
            assert_eq!(command.current_key.0, b"old test passphrase");
            assert_eq!(command.recovery_key.0, b"recovery test passphrase");
            assert!(!format!("{command:?}").contains("recovery test passphrase"));
            Ok(())
        }

        async fn rotate_recovery_key(&self, command: LuksRotateRecoveryKeyCommand) -> Result<()> {
            self.0.lock().unwrap().push("rotate-recovery".into());
            assert_eq!(command.current_key.0, b"old test passphrase");
            assert_eq!(command.old_recovery_key.0, b"old recovery passphrase");
            assert_eq!(command.new_recovery_key.0, b"new recovery passphrase");
            assert!(!format!("{command:?}").contains("old recovery passphrase"));
            assert!(!format!("{command:?}").contains("new recovery passphrase"));
            Ok(())
        }
    }

    fn input(operation: &str) -> serde_json::Value {
        let mut input = serde_json::json!({
            "device":"/dev/vdb",
            "device_identity":"252:16"
        });
        if matches!(operation, "format" | "open" | "open_and_mount") {
            input["secret_key"] = serde_json::json!("disk-key");
        }
        if operation == "open_and_mount" {
            input["mount_id"] = serde_json::json!("encrypted-media");
            input["filesystem_uuid"] = serde_json::json!("12345678-abcd-90ef-1234-567890abcdef");
            input["filesystem"] = serde_json::json!("btrfs");
        }
        if operation == "format" {
            input["confirmation"] = serde_json::json!("FORMAT LUKS /dev/vdb");
        }
        input
    }

    fn boot_unlock_input(enable: bool) -> serde_json::Value {
        serde_json::json!({
            "device":"/dev/vdb",
            "device_identity":"252:16",
            "secret_key":"disk-key",
            "mount_id":"encrypted-media",
            "filesystem_uuid":"12345678-abcd-90ef-1234-567890abcdef",
            "filesystem":"btrfs",
            "confirmation": if enable {
                "ENABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media"
            } else {
                "DISABLE LUKS BOOT UNLOCK encrypted-media ON /dev/vdb MOUNT encrypted-media"
            }
        })
    }

    fn rotation_input() -> serde_json::Value {
        serde_json::json!({
            "device":"/dev/vdb",
            "device_identity":"252:16",
            "old_secret_key":"old-key",
            "new_secret_key":"new-key",
            "confirmation":"ROTATE LUKS KEY /dev/vdb"
        })
    }

    fn recovery_input() -> serde_json::Value {
        serde_json::json!({
            "device":"/dev/vdb",
            "device_identity":"252:16",
            "current_secret_key":"old-key",
            "recovery_secret_key":"recovery-key",
            "confirmation":"ENROLL LUKS RECOVERY KEY /dev/vdb"
        })
    }

    fn recovery_removal_input() -> serde_json::Value {
        serde_json::json!({
            "device":"/dev/vdb",
            "device_identity":"252:16",
            "current_secret_key":"old-key",
            "recovery_secret_key":"recovery-key",
            "confirmation":"REMOVE LUKS RECOVERY KEY /dev/vdb"
        })
    }

    fn recovery_rotation_input() -> serde_json::Value {
        serde_json::json!({
            "device":"/dev/vdb",
            "device_identity":"252:16",
            "current_secret_key":"old-key",
            "old_recovery_secret_key":"old-recovery-key",
            "new_recovery_secret_key":"new-recovery-key",
            "confirmation":"ROTATE LUKS RECOVERY KEY /dev/vdb"
        })
    }

    #[test]
    fn selected_device_rejects_arbitrary_paths_and_stale_identity_shapes() {
        assert!(
            StorageLuksPlugin::selected_device(&serde_json::json!({
                "device":"/dev/disk/by-id/drive", "device_identity":"252:16"
            }))
            .is_err()
        );
        assert!(
            StorageLuksPlugin::selected_device(&serde_json::json!({
                "device":"/dev/vdb", "device_identity":"252:16:1"
            }))
            .is_err()
        );
        assert!(
            StorageLuksPlugin::selected_device(&serde_json::json!({
                "device":"/dev/../sda", "device_identity":"8:0"
            }))
            .is_err()
        );
    }

    #[tokio::test]
    async fn secrets_are_resolved_transiently_and_sent_only_for_key_operations() {
        let manager = Arc::new(TestManager::default());
        let secrets = Arc::new(TestSecrets {
            value: b"test passphrase".to_vec(),
            gets: std::sync::atomic::AtomicUsize::new(0),
        });
        let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());
        for operation in ["format", "open", "close", "status"] {
            plugin
                .invoke_with_context(operation, input(operation), context(true))
                .await
                .unwrap();
        }
        assert_eq!(
            *manager.0.lock().unwrap(),
            ["format:/dev/vdb", "open", "close", "status"]
        );
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(format!("{:?}", LuksKeyMaterial(b"test passphrase".to_vec())).contains("REDACTED"));
    }

    #[tokio::test]
    async fn unlock_mount_requires_secret_use_and_scopes_storage_manage_to_mount_id() {
        let manager = Arc::new(TestManager::default());
        let secrets = Arc::new(TestSecrets {
            value: b"test passphrase".to_vec(),
            gets: std::sync::atomic::AtomicUsize::new(0),
        });
        let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());
        let input = input("open_and_mount");

        let operation = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "open_and_mount")
            .expect("unlock-and-mount operation is registered");
        assert_eq!(operation.capability, "storage.manage");
        assert_eq!(
            plugin.operation_resource("open_and_mount", &input).unwrap(),
            "storage:volume:encrypted-media"
        );
        assert!(
            plugin
                .invoke("open_and_mount", input.clone())
                .await
                .is_err()
        );
        let mut invalid_mount = input.clone();
        invalid_mount["mount_id"] = serde_json::json!("../outside");
        assert!(
            plugin
                .operation_resource("open_and_mount", &invalid_mount)
                .is_err()
        );
        let mut unsupported_filesystem = input.clone();
        unsupported_filesystem["filesystem"] = serde_json::json!("xfs");
        assert!(
            plugin
                .operation_resource("open_and_mount", &unsupported_filesystem)
                .is_err()
        );
        let mut unexpected_field = input.clone();
        unexpected_field["mount_path"] = serde_json::json!("/etc");
        assert!(
            plugin
                .operation_resource("open_and_mount", &unexpected_field)
                .is_err()
        );
        let denied = plugin
            .invoke_with_context(
                "open_and_mount",
                input.clone(),
                context_allowing_old_key_only(),
            )
            .await;
        assert!(denied.is_err());
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        let result = plugin
            .invoke_with_context("open_and_mount", input, context(true))
            .await
            .unwrap();
        assert_eq!(result["mounted"], true);
        assert_eq!(result["already_open"], false);
        assert_eq!(result["already_mounted"], false);
        assert_eq!(
            result["mount_path"],
            "/mnt/homekhelper/storage/encrypted-media"
        );
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(*manager.0.lock().unwrap(), ["open-and-mount"]);
    }

    #[tokio::test]
    async fn boot_unlock_operations_are_volume_scoped_secret_checked_and_step_up_ready() {
        let manager = Arc::new(TestManager::default());
        let secrets = Arc::new(TestSecrets {
            value: b"test passphrase".to_vec(),
            gets: std::sync::atomic::AtomicUsize::new(0),
        });
        let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());
        let operations = plugin.operations();
        let enable = operations
            .iter()
            .find(|operation| operation.id == "enable_boot_unlock")
            .unwrap();
        let disable = operations
            .iter()
            .find(|operation| operation.id == "disable_boot_unlock")
            .unwrap();
        assert_eq!(enable.capability, "storage.manage");
        assert_eq!(disable.capability, "storage.manage");
        assert!(
            plugin
                .operation_input_schema("enable_boot_unlock")
                .is_some()
        );
        assert!(
            plugin
                .operation_input_schema("disable_boot_unlock")
                .is_some()
        );

        let input = boot_unlock_input(true);
        assert_eq!(
            plugin
                .operation_resource("enable_boot_unlock", &input)
                .unwrap(),
            "storage:volume:encrypted-media"
        );
        let mut invalid_confirmation = input.clone();
        invalid_confirmation["confirmation"] =
            serde_json::json!("ENABLE LUKS BOOT UNLOCK other ON /dev/vdb MOUNT other");
        assert!(
            plugin
                .operation_resource("enable_boot_unlock", &invalid_confirmation)
                .is_err()
        );
        let denied = plugin
            .invoke_with_context(
                "enable_boot_unlock",
                input.clone(),
                context_allowing_old_key_only(),
            )
            .await;
        assert!(denied.is_err());
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        plugin
            .invoke_with_context("enable_boot_unlock", input, context(true))
            .await
            .unwrap();
        let mut disable_input = boot_unlock_input(false);
        disable_input.as_object_mut().unwrap().remove("secret_key");
        disable_input
            .as_object_mut()
            .unwrap()
            .remove("filesystem_uuid");
        disable_input.as_object_mut().unwrap().remove("filesystem");
        assert_eq!(
            plugin
                .operation_resource("disable_boot_unlock", &disable_input)
                .unwrap(),
            "storage:volume:encrypted-media"
        );
        plugin
            .invoke_with_context("disable_boot_unlock", disable_input, context(true))
            .await
            .unwrap();
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            *manager.0.lock().unwrap(),
            ["enable-boot-unlock", "disable-boot-unlock"]
        );
    }

    #[tokio::test]
    async fn recovery_enrollment_checks_both_acl_rules_before_secret_lookup() {
        let manager = Arc::new(TestManager::default());
        let secrets = Arc::new(TestSecrets {
            value: b"test passphrase".to_vec(),
            gets: std::sync::atomic::AtomicUsize::new(0),
        });
        let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());

        let mut same_reference = recovery_input();
        same_reference["recovery_secret_key"] = serde_json::json!("old-key");
        assert!(
            plugin
                .operation_resource("enroll_recovery_key", &same_reference)
                .is_err()
        );

        let mut bad_confirmation = recovery_input();
        bad_confirmation["confirmation"] = serde_json::json!("ENROLL RECOVERY KEY /dev/vdb");
        assert!(
            plugin
                .invoke_with_context("enroll_recovery_key", bad_confirmation, context(true))
                .await
                .is_err()
        );
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        let denied = plugin
            .invoke_with_context(
                "enroll_recovery_key",
                recovery_input(),
                context_allowing_old_key_only(),
            )
            .await;
        assert!(denied.is_err());
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        plugin
            .invoke_with_context("enroll_recovery_key", recovery_input(), context(true))
            .await
            .unwrap();
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(*manager.0.lock().unwrap(), ["enroll-recovery"]);
    }

    #[tokio::test]
    async fn recovery_removal_checks_both_acl_rules_and_confirmation_before_secret_lookup() {
        let manager = Arc::new(TestManager::default());
        let secrets = Arc::new(TestSecrets {
            value: b"recovery test passphrase".to_vec(),
            gets: std::sync::atomic::AtomicUsize::new(0),
        });
        let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());

        let removal_example = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "remove_recovery_key")
            .expect("recovery removal operation should be declared")
            .input_example;
        assert_eq!(removal_example["confirmation"], "");

        let mut same_reference = recovery_removal_input();
        same_reference["recovery_secret_key"] = serde_json::json!("old-key");
        assert!(
            plugin
                .operation_resource("remove_recovery_key", &same_reference)
                .is_err()
        );

        assert!(
            plugin
                .invoke("remove_recovery_key", recovery_removal_input())
                .await
                .is_err()
        );
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        let mut bad_confirmation = recovery_removal_input();
        bad_confirmation["confirmation"] = serde_json::json!("REMOVE RECOVERY KEY /dev/vdb");
        assert!(
            plugin
                .invoke_with_context("remove_recovery_key", bad_confirmation, context(true))
                .await
                .is_err()
        );
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        let denied = plugin
            .invoke_with_context(
                "remove_recovery_key",
                recovery_removal_input(),
                context_allowing_old_key_only(),
            )
            .await;
        assert!(denied.is_err());
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        let result = plugin
            .invoke_with_context(
                "remove_recovery_key",
                recovery_removal_input(),
                context(true),
            )
            .await
            .unwrap();
        assert_eq!(result["recovery_key_removed"], true);
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(*manager.0.lock().unwrap(), ["remove-recovery"]);
    }

    #[tokio::test]
    async fn recovery_rotation_checks_three_acl_rules_and_confirmation_before_secret_lookup() {
        let manager = Arc::new(TestManager::default());
        let secrets = Arc::new(TestSecrets {
            value: b"unused passphrase".to_vec(),
            gets: std::sync::atomic::AtomicUsize::new(0),
        });
        let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());

        let rotation_example = plugin
            .operations()
            .into_iter()
            .find(|operation| operation.id == "rotate_recovery_key")
            .expect("recovery rotation operation should be declared")
            .input_example;
        assert_eq!(
            rotation_example["confirmation"],
            "ROTATE LUKS RECOVERY KEY /dev/vdb"
        );

        let mut same_reference = recovery_rotation_input();
        same_reference["new_recovery_secret_key"] = serde_json::json!("old-key");
        assert!(
            plugin
                .operation_resource("rotate_recovery_key", &same_reference)
                .is_err()
        );

        assert!(
            plugin
                .invoke("rotate_recovery_key", recovery_rotation_input())
                .await
                .is_err()
        );
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        let mut bad_confirmation = recovery_rotation_input();
        bad_confirmation["confirmation"] = serde_json::json!("ROTATE RECOVERY KEY /dev/vdb");
        assert!(
            plugin
                .invoke_with_context("rotate_recovery_key", bad_confirmation, context(true))
                .await
                .is_err()
        );
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        let denied = plugin
            .invoke_with_context(
                "rotate_recovery_key",
                recovery_rotation_input(),
                context_allowing_current_and_old_recovery_only(),
            )
            .await;
        assert!(denied.is_err());
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        let result = plugin
            .invoke_with_context(
                "rotate_recovery_key",
                recovery_rotation_input(),
                context(true),
            )
            .await
            .unwrap();
        assert_eq!(result["recovery_key_rotated"], true);
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(*manager.0.lock().unwrap(), ["rotate-recovery"]);
    }

    #[tokio::test]
    async fn recovery_rotation_rejects_distinct_references_with_duplicate_key_bytes() {
        let manager = Arc::new(TestManager::default());
        let secrets = Arc::new(TestSecrets {
            value: b"unused passphrase".to_vec(),
            gets: std::sync::atomic::AtomicUsize::new(0),
        });
        let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());
        let mut input = recovery_rotation_input();
        input["new_recovery_secret_key"] = serde_json::json!("duplicate-key");

        assert!(
            plugin
                .invoke_with_context("rotate_recovery_key", input, context(true))
                .await
                .is_err()
        );
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert!(manager.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn format_requires_exact_confirmation_and_a_secret_store_reference() {
        let secrets = Arc::new(TestSecrets {
            value: b"test passphrase".to_vec(),
            gets: std::sync::atomic::AtomicUsize::new(0),
        });
        let plugin = StorageLuksPlugin::new(secrets.clone(), Arc::new(TestManager::default()));
        let mut bad_confirmation = input("format");
        bad_confirmation["confirmation"] = serde_json::json!("FORMAT /dev/vdb");
        assert!(
            plugin
                .operation_resource("format", &bad_confirmation)
                .is_ok()
        );
        assert!(
            plugin
                .invoke_with_context("format", bad_confirmation, context(true))
                .await
                .is_err()
        );
        let denied = plugin
            .invoke_with_context("open", input("open"), context(false))
            .await;
        assert!(denied.is_err());
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);
        let mut no_secret = input("format");
        no_secret.as_object_mut().unwrap().remove("secret_key");
        assert!(plugin.operation_resource("format", &no_secret).is_err());
    }

    #[tokio::test]
    async fn key_rotation_authorizes_both_secrets_before_read_and_forwards_typed_request() {
        let secrets = Arc::new(TestSecrets {
            value: b"unused passphrase".to_vec(),
            gets: std::sync::atomic::AtomicUsize::new(0),
        });
        let manager = Arc::new(TestManager::default());
        let plugin = StorageLuksPlugin::new(secrets.clone(), manager.clone());
        let input = rotation_input();

        let denied = plugin
            .invoke_with_context("rotate_key", input.clone(), context(false))
            .await;
        assert!(denied.is_err());
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        let denied_new = plugin
            .invoke_with_context("rotate_key", input.clone(), context_allowing_old_key_only())
            .await;
        assert!(denied_new.is_err());
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        assert!(plugin.invoke("rotate_key", input.clone()).await.is_err());
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 0);

        let result = plugin
            .invoke_with_context("rotate_key", input, context(true))
            .await
            .unwrap();
        assert_eq!(result["rotated"], true);
        assert_eq!(secrets.gets.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(*manager.0.lock().unwrap(), ["rotate"]);
    }
}
