use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_state::StateStore;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Digest as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::RwLock,
};

mod compose_migrations;
mod compose_parser;
mod compose_types;
mod models;
mod plugin_impl;
mod plugin_methods;
mod validation;

pub use compose_migrations::*;
pub use compose_parser::*;
pub use compose_types::*;
pub use models::*;
#[allow(unused_imports)]
pub(crate) use plugin_impl::*;
pub use plugin_methods::*;
pub use validation::*;

#[cfg(test)]
mod tests;
