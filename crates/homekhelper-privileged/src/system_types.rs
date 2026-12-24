//! System types.

use super::*;

/// The helper recognizes only these two host-power transitions. It intentionally has no generic
/// systemctl, command, sleep, or suspend escape hatch.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
    Poweroff,
    Reboot,
}

/// A reviewed capability-oriented package bundle. Callers cannot pass arbitrary package names
/// or command-line arguments across the privileged boundary.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SystemPackageSet {
    Docker,
    Podman,
    Wireguard,
    Openvpn,
    Tailscale,
    Headscale,
    Dnsmasq,
    Unbound,
    Samba,
    NfsServer,
    Btrfs,
    Luks,
}

impl SystemPackageSet {
    pub fn id(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Wireguard => "wireguard",
            Self::Openvpn => "openvpn",
            Self::Tailscale => "tailscale",
            Self::Headscale => "headscale",
            Self::Dnsmasq => "dnsmasq",
            Self::Unbound => "unbound",
            Self::Samba => "samba",
            Self::NfsServer => "nfs_server",
            Self::Btrfs => "btrfs",
            Self::Luks => "luks",
        }
    }

    /// Debian archive package names. This mapping is compiled into the helper and is never
    /// supplied by the unprivileged daemon or a browser.
    pub fn debian_packages(self) -> &'static [&'static str] {
        match self {
            Self::Docker => &["docker.io", "docker-compose"],
            Self::Podman => &["podman", "uidmap", "slirp4netns", "fuse-overlayfs"],
            Self::Wireguard => &["wireguard-tools"],
            Self::Openvpn => &["openvpn"],
            Self::Tailscale => &["tailscale"],
            Self::Headscale => &["headscale"],
            Self::Dnsmasq => &["dnsmasq"],
            Self::Unbound => &["unbound"],
            Self::Samba => &["samba"],
            Self::NfsServer => &["nfs-kernel-server"],
            Self::Btrfs => &["btrfs-progs"],
            Self::Luks => &["cryptsetup"],
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SystemPackageAction {
    Install,
    Remove,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SystemPackageSetStatus {
    pub id: SystemPackageSet,
    pub installed: Vec<String>,
    pub missing: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SystemPackageInfo {
    pub name: String,
    pub version: Option<String>,
    pub description: String,
    pub installed: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SystemPackageLog {
    pub output: String,
    pub finished: bool,
    pub succeeded: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LibvirtFenceGrantClaims {
    pub version: u32,
    pub cluster_id: String,
    pub node_id: String,
    pub authority_epoch: u64,
    pub operation_id: String,
    pub issued_at_unix_seconds: u64,
    pub expires_at_unix_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LibvirtFenceGrantSignature {
    pub key_id: String,
    /// Lowercase or uppercase hexadecimal Ed25519 signature. The public key is never supplied
    /// by the daemon and is resolved from the helper's root-owned trust configuration.
    pub signature_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedLibvirtFenceGrant {
    pub claims: LibvirtFenceGrantClaims,
    pub signatures: Vec<LibvirtFenceGrantSignature>,
}

/// A request to fence a previously provisioned VM through the local libvirt system connection.
/// It contains node identities and a signed, expiring grant only: the daemon cannot select a
/// hypervisor URI, domain name, executable, domain UUID, key, or filesystem path. The privileged
/// helper resolves the exact domain and trusted keys from root-owned configuration.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LibvirtFenceCommand {
    pub cluster_id: String,
    pub node_id: String,
    pub authority_epoch: u64,
    pub operation_id: String,
    pub grant: SignedLibvirtFenceGrant,
}

/// Evidence returned only after libvirt reports the allowlisted domain shut off, reports
/// autostart disabled, and the helper has durably recorded that state.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LibvirtFenceReceipt {
    pub cluster_id: String,
    pub node_id: String,
    pub domain_uuid: String,
    pub authority_epoch: u64,
    pub operation_id: String,
}

/// Local-only check used by the Nodes policy guard. The helper resolves the VM from its
/// root-owned allowlist and denies authority if any durable fence record exists or the VM is not
/// actively running with autostart enabled. It never accepts a libvirt URI or domain identifier.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LibvirtAuthorityCheckCommand {
    pub cluster_id: String,
    pub node_id: String,
    pub authority_epoch: u64,
}

/// Base64 wire representation for transient credential bytes. Debug output is redacted and the
/// in-memory encoding is zeroized when dropped; callers cannot pass filenames or command args.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct TpmCredentialPayload(pub(crate) String);

impl TpmCredentialPayload {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(BASE64.encode(bytes))
    }

    pub fn decode(&self, max_bytes: usize) -> Result<Vec<u8>> {
        let mut decoded = zeroize::Zeroizing::new(
            BASE64
                .decode(&self.0)
                .context("decode TPM credential payload")?,
        );
        if decoded.len() > max_bytes {
            bail!("TPM credential payload exceeds its size limit")
        }
        Ok(std::mem::take(&mut *decoded))
    }
}

impl fmt::Debug for TpmCredentialPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TpmCredentialPayload([REDACTED])")
    }
}

impl Drop for TpmCredentialPayload {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}
