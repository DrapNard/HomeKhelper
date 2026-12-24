//! Safe coordination for externally published services.
//!
//! This plugin stores reviewed intent and builds an explicit plan. Apply/disable coordinate the
//! selected proxy provider and the configured DNS provider through the daemon's ACL-checked
//! plugin dispatcher. Router port-forward changes remain manual unless an explicit NAT provider
//! such as PCP is selected; the default NAT provider is read-only.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_module_reverse_proxy::{
    ExposureMode, NAMESPACE as PROXY_NAMESPACE, Publication, load_publications,
    validate as validate_publication,
};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginOperationScheduleRequest, PluginTier, ScheduledPluginOperationStatus, UiContribution,
};
use homekhelper_privileged::{ExternalFirewallBinding, PrivilegedRequest, PrivilegedResponse};
use homekhelper_state::StateStore;
use rusqlite::{OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod compose_recovery;
mod plugin_impl;
mod plugin_methods;
mod providers;
mod validation;

pub use compose_recovery::*;
#[allow(unused_imports)]
pub(crate) use plugin_impl::*;
pub use plugin_methods::*;
pub use providers::*;
pub use validation::*;

#[cfg(test)]
mod tests;
