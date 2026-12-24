//! Luks types.

use super::*;

/// Filesystem types that the optional Linux storage-mount provider can attach by stable UUID.
/// There is deliberately no arbitrary `mount` option or target path in this protocol.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ManagedStorageFilesystem {
    Btrfs,
    Ext4,
    Ntfs3,
}

/// Request to mount one filesystem below HomeKhelper's fixed mount root. Both the stable volume
/// identifier and filesystem UUID are independently checked by the privileged helper.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageMountCommand {
    pub id: String,
    pub filesystem_uuid: String,
    pub filesystem: ManagedStorageFilesystem,
}

/// Request to unmount one previously mounted HomeKhelper volume by its opaque registered id.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageUnmountCommand {
    pub id: String,
}

/// Explicitly re-establish one previously registered mount after a daemon/systemd restart.
/// The helper takes every other field from its root-owned record and accepts no source path,
/// filesystem, mountpoint, option, credential, or unlock request from the caller. If an encrypted
/// device is closed, its filesystem UUID is unavailable and recovery fails closed until an
/// administrator opens it through the separate LUKS operation.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StorageMountRecoveryCommand {
    pub id: String,
}

impl StorageMountCommand {
    pub fn validate(&self) -> Result<()> {
        validate_storage_mount_id(&self.id)?;
        let uuid = &self.filesystem_uuid;
        if !(8..=64).contains(&uuid.len())
            || !uuid
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || uuid.starts_with('-')
            || uuid.ends_with('-')
        {
            bail!("storage filesystem UUID is invalid")
        }
        Ok(())
    }
}

impl StorageUnmountCommand {
    pub fn validate(&self) -> Result<()> {
        validate_storage_mount_id(&self.id)
    }
}

impl StorageMountRecoveryCommand {
    pub fn validate(&self) -> Result<()> {
        validate_storage_mount_id(&self.id)
    }
}

pub fn validate_storage_mount_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 48
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("storage mount id is invalid")
    }
    Ok(())
}

impl ManagedStorageFilesystem {
    pub fn systemd_type(&self) -> &'static str {
        match self {
            Self::Btrfs => "btrfs",
            Self::Ext4 => "ext4",
            Self::Ntfs3 => "ntfs3",
        }
    }
}

/// One persisted HomeKhelper volume-mount intent, with its current host mount state verified by
/// the privileged helper rather than inferred from SQLite or plugin configuration.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManagedStorageMount {
    pub id: String,
    pub filesystem_uuid: String,
    pub filesystem: ManagedStorageFilesystem,
    pub mount_path: PathBuf,
    pub mounted: bool,
}

/// Bounded, read-only evidence collected for a verified registered Btrfs mount. The output is
/// intentionally raw command text: it is diagnostic evidence, not a health verdict or repair plan.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BtrfsMountDiagnostics {
    pub id: String,
    pub filesystem_uuid: String,
    pub mount_path: PathBuf,
    pub filesystem_usage: String,
    pub device_stats: String,
    pub subvolumes: String,
}

/// Secret material supplied transiently by the daemon from SecretStore. The helper serializes
/// this only over its local typed request channel and passes it to cryptsetup via stdin.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksKeyMaterial(pub Vec<u8>);

impl std::fmt::Debug for LuksKeyMaterial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("LuksKeyMaterial([REDACTED])")
    }
}

impl Drop for LuksKeyMaterial {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksFormatCommand {
    pub device: PathBuf,
    /// Expected Linux block major:minor captured from the live storage inventory.
    pub device_identity: String,
    pub key: LuksKeyMaterial,
    pub confirmation: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksOpenCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub mapper: String,
    pub key: LuksKeyMaterial,
}

/// Unlock one LUKS device and mount the filesystem inside its fixed HomeKhelper mapper. The
/// helper verifies that the requested UUID and filesystem type belong to this mapper before
/// mounting; callers cannot supply a device source, target path, or mount options.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LuksOpenAndMountCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub mapper: String,
    pub key: LuksKeyMaterial,
    pub mount: StorageMountCommand,
}

/// Provision one TPM-sealed systemd credential for a managed LUKS mount. The password is sent
/// only over the local privileged socket and is encrypted by the helper before it reaches disk.
/// `secret_key` is an opaque reference used to synchronize future SecretStore rotations.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LuksBootUnlockProvisionCommand {
    pub id: String,
    pub device: PathBuf,
    pub device_identity: String,
    pub mapper: String,
    pub secret_key: String,
    pub key: LuksKeyMaterial,
    pub mount: StorageMountCommand,
    pub confirmation: String,
}

impl std::fmt::Debug for LuksBootUnlockProvisionCommand {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LuksBootUnlockProvisionCommand")
            .field("id", &self.id)
            .field("device", &self.device)
            .field("device_identity", &self.device_identity)
            .field("mapper", &self.mapper)
            .field("secret_key", &self.secret_key)
            .field("key", &"[REDACTED]")
            .field("mount", &self.mount)
            .field("confirmation", &self.confirmation)
            .finish()
    }
}

impl Drop for LuksBootUnlockProvisionCommand {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret_key.zeroize();
    }
}

impl LuksBootUnlockProvisionCommand {
    pub fn confirmation_phrase(&self) -> String {
        format!(
            "ENABLE LUKS BOOT UNLOCK {} ON {} MOUNT {}",
            self.id,
            self.device.display(),
            self.mount.id
        )
    }

    pub fn credential_name(&self) -> Result<String> {
        validate_luks_boot_unlock_id(&self.id)?;
        Ok(format!("homekhelper-luks-{}", self.id))
    }

    pub fn validate(&self) -> Result<()> {
        validate_luks_boot_unlock_id(&self.id)?;
        validate_luks_device(&self.device, &self.device_identity, &self.mapper)?;
        validate_luks_key(&self.key)?;
        self.mount.validate()?;
        if self.mapper != luks_mapper_for_device(&self.device)? {
            bail!("LUKS boot-unlock mapper does not match the selected device")
        }
        if !valid_secret_reference(&self.secret_key) {
            bail!("LUKS boot-unlock SecretStore reference is invalid")
        }
        if self.confirmation != self.confirmation_phrase() {
            bail!("LUKS boot-unlock confirmation does not match the selected volume")
        }
        Ok(())
    }
}

/// Revoke only the future-boot credential associated with an exact managed LUKS device.
/// An already mounted filesystem is left available until it is separately unmounted.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LuksBootUnlockRevokeCommand {
    pub id: String,
    pub mount_id: String,
    pub device: PathBuf,
    pub device_identity: String,
    pub confirmation: String,
}

impl LuksBootUnlockRevokeCommand {
    pub fn confirmation_phrase(&self) -> String {
        format!(
            "DISABLE LUKS BOOT UNLOCK {} ON {} MOUNT {}",
            self.id,
            self.device.display(),
            self.mount_id
        )
    }

    pub fn validate(&self) -> Result<()> {
        validate_luks_boot_unlock_id(&self.id)?;
        validate_storage_mount_id(&self.mount_id)?;
        validate_luks_device(
            &self.device,
            &self.device_identity,
            &luks_mapper_for_device(&self.device)?,
        )?;
        if self.confirmation != self.confirmation_phrase() {
            bail!("LUKS boot-unlock revocation confirmation does not match the selected volume")
        }
        Ok(())
    }
}

pub fn validate_luks_boot_unlock_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 32
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || !id.as_bytes()[0].is_ascii_lowercase()
    {
        bail!("LUKS boot-unlock id is invalid")
    }
    Ok(())
}

/// Validate the non-secret parts of a boot enrollment when reading its root-owned registry.
pub fn validate_luks_boot_record_fields(
    device: &Path,
    device_identity: &str,
    mapper: &str,
    mount: &StorageMountCommand,
) -> Result<()> {
    validate_luks_device(device, device_identity, mapper)?;
    if mapper != luks_mapper_for_device(device)? {
        bail!("LUKS boot-unlock mapper does not match the selected device")
    }
    mount.validate()
}

pub(crate) fn valid_secret_reference(reference: &str) -> bool {
    !reference.is_empty()
        && reference.len() <= 128
        && reference
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub fn luks_mapper_for_device(device: &Path) -> Result<String> {
    let name = device
        .file_name()
        .and_then(|name| name.to_str())
        .context("LUKS device must have a portable name")?;
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        bail!("LUKS device name is invalid")
    }
    Ok(format!("hkh-{}", name.to_ascii_lowercase()))
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksCloseCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub mapper: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksStatusCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub mapper: String,
}

/// Replace one LUKS passphrase only after the replacement key has been added and verified.
/// Both secrets are transient SecretStore values; the helper never writes key material to disk.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksRotateKeyCommand {
    pub device: PathBuf,
    pub device_identity: String,
    /// Opaque SecretStore references let the privileged helper rotate any enrolled boot
    /// credential in the same transaction without retaining either plaintext key.
    pub old_secret_key: String,
    pub new_secret_key: String,
    pub old_key: LuksKeyMaterial,
    pub new_key: LuksKeyMaterial,
    pub confirmation: String,
}

/// Add a separately managed recovery credential without replacing the active passphrase.
/// The helper verifies both credentials and treats a lost-response retry as success.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksEnrollRecoveryKeyCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub current_key: LuksKeyMaterial,
    pub recovery_key: LuksKeyMaterial,
    pub confirmation: String,
}

/// Remove only keyslots accepted by the recovery credential, after confirming that a distinct
/// current credential still opens the same LUKS2 device.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksRemoveRecoveryKeyCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub current_key: LuksKeyMaterial,
    pub recovery_key: LuksKeyMaterial,
    pub confirmation: String,
}

/// Replace a recovery credential without risking the current or replacement credential. The
/// helper adds and verifies the replacement before removing any keyslot accepted by the old one.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LuksRotateRecoveryKeyCommand {
    pub device: PathBuf,
    pub device_identity: String,
    pub current_key: LuksKeyMaterial,
    pub old_recovery_key: LuksKeyMaterial,
    pub new_recovery_key: LuksKeyMaterial,
    pub confirmation: String,
}
