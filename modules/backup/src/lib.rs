use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_backup_source::{
    AppVolumeRestoreManager, AppVolumeRestoreTarget, AppVolumeSnapshotManager, BackupSource,
    ManagedTreeSnapshotManager,
};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(unix)]
use std::{
    ffi::{CStr, CString},
    os::fd::{AsRawFd, FromRawFd},
};
use uuid::Uuid;

mod manifest;
mod models;
mod operations;
mod plugin_impl;
mod staging;
mod tree_copy;

#[allow(unused_imports)]
pub(crate) use manifest::*;
pub use models::*;
#[allow(unused_imports)]
pub(crate) use operations::*;
#[allow(unused_imports)]
pub(crate) use plugin_impl::*;
#[allow(unused_imports)]
pub(crate) use staging::*;
#[allow(unused_imports)]
pub(crate) use tree_copy::*;

#[cfg(test)]
mod tests;
