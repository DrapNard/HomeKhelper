use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    io::{Read, Write},
    net::IpAddr,
    path::{Component, Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

pub mod apfs;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod hostfs;
pub mod podman_runtime;

mod actions;
mod apply_identity_and_plan;
mod apply_network;
mod apply_shares_and_io;
mod container_types;
mod dispatch;
mod limits;
mod luks_types;
mod network_types;
mod protocol;
mod raid_types;
mod storage_types;
mod system_types;
mod validate_containers;
mod validate_storage;

pub use actions::*;
pub use apply_identity_and_plan::*;
pub use apply_network::*;
#[allow(unused_imports)]
pub(crate) use apply_shares_and_io::*;
pub use container_types::*;
pub use dispatch::*;
pub use limits::*;
pub use luks_types::*;
pub use network_types::*;
pub use protocol::*;
pub use raid_types::*;
pub use storage_types::*;
pub use system_types::*;
pub use validate_containers::*;
pub use validate_storage::*;

#[cfg(test)]
mod tests;
