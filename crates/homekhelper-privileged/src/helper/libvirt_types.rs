//! Libvirt types.

use super::*;

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LibvirtFencingConfig {
    pub(crate) clusters: BTreeMap<String, BTreeMap<String, String>>,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LibvirtFencingTrust {
    pub(crate) threshold: usize,
    pub(crate) keys: BTreeMap<String, String>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct LibvirtFenceRecord {
    pub(crate) cluster_id: String,
    pub(crate) node_id: String,
    pub(crate) domain_uuid: String,
    pub(crate) authority_epoch: u64,
    pub(crate) operation_id: String,
    /// A pending record is written and synced before changing hypervisor state. It blocks
    /// authority after a crash in the stop/disable window, and a retry may complete only the
    /// exact same operation. Records written before this field existed were committed only
    /// after fencing, so they deserialize as `Fenced`.
    #[serde(default = "default_libvirt_fence_record_state")]
    pub(crate) state: LibvirtFenceRecordState,
}

#[cfg(target_os = "linux")]
pub(crate) fn default_libvirt_fence_record_state() -> LibvirtFenceRecordState {
    LibvirtFenceRecordState::Fenced
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LibvirtFenceRecordState {
    Pending,
    Fenced,
}

#[cfg(target_os = "linux")]
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LibvirtFenceLedger {
    pub(crate) fences: BTreeMap<String, LibvirtFenceRecord>,
}

#[cfg(target_os = "linux")]
pub(crate) struct LibvirtFenceBackend<'a> {
    pub(crate) config_path: &'a Path,
    pub(crate) ledger_path: &'a Path,
    pub(crate) lock_path: &'a Path,
    pub(crate) trust_path: &'a Path,
    pub(crate) virsh: &'a Path,
    pub(crate) owner_uid: u32,
    pub(crate) now_unix_seconds: u64,
}
