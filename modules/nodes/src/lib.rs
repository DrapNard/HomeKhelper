use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
pub use homekhelper_core::PolicyAuthorityState;
use homekhelper_core::{AclRule, PolicyEngine};
use homekhelper_core::{
    NODE_AUTHORITY_STATE_KEY, NODE_AUTHORITY_STATE_NAMESPACE, PolicyEvaluationAuthorityContext,
    PolicyEvaluationAuthorityGuard, PolicyMutationAuthorityContext, PolicyMutationAuthorityGuard,
    PolicyReplicaAuthority,
};
use homekhelper_events::{Event, EventBus};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use rusqlite::{OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::{
    path::Path,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub mod consul_quorum;
mod handover;
#[cfg(target_os = "linux")]
mod libvirt_fencing;
use consul_quorum::{ConsulMembershipMember, ConsulMembershipRevision};
use handover::{Commit as GracefulHandoverCommit, Prepare as GracefulHandoverPrepare};
#[cfg(target_os = "linux")]
pub use libvirt_fencing::{LibvirtFenceGrantSource, LibvirtPrimaryFencingProvider};

mod constants;
mod endpoints;
mod membership;
mod messages;
mod plugin_impl;
mod policy_types;
mod primary_transfer;
mod sync;
mod transport;
mod validation;

pub use constants::*;
#[allow(unused_imports)]
pub(crate) use endpoints::*;
pub use membership::*;
pub use messages::*;
#[allow(unused_imports)]
pub(crate) use plugin_impl::*;
pub use policy_types::*;
pub use primary_transfer::*;
pub use sync::*;
pub use transport::*;
pub use validation::*;

#[cfg(test)]
mod tests;
