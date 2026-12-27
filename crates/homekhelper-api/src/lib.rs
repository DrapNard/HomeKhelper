#[rustfmt::skip]
mod web_assets;

use anyhow::Context;
use async_trait::async_trait;
use axum::{
    Form, Json, Router,
    body::Body,
    extract::{
        ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, Request, State,
        WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, header::CACHE_CONTROL},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{any, delete, get, patch, post, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use homekhelper_auth::{
    AuthService, BrowserSession, HostAccessPolicy, HostAccessToken, SecondFactorRequirement,
    Session, Subject, UserUpdate, validate_password,
};
use homekhelper_core::{
    AclRule, AclSubject, Core, PolicyRequest, ScheduledJob, ScheduledJobStatus,
};
use homekhelper_oidc::{OidcHttpClient, OidcProviderConfig, OidcService};
use homekhelper_oidc_provider::{
    AuthorizationRequest as ProviderAuthorizationRequest, OidcProviderService, RegisterClient,
    TokenRequest as ProviderTokenRequest,
};
use homekhelper_plugin_api::{
    FileOpenAccess, FileOpenTarget, InvocationAuthorizationDecision,
    InvocationAuthorizationRequest, InvocationAuthorizer, InvocationContext,
    MAX_INVOCATION_AUTHORIZATION_REQUESTS, OperationKind, Plugin, PluginOperationScheduleRequest,
    ScheduledPluginOperation, ScheduledPluginOperationStatus, TrustedPolicyContext, UiContribution,
};
use homekhelper_webauthn::PasskeyService;
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

mod app_open;
mod app_proxy;
mod authentication;
mod authorizer;
mod catalog_volumes;
mod controllers;
mod device_grants;
mod directory;
mod file_spaces;
mod generation;
mod http_security;
mod limits;
mod login_throttle;
mod nodes;
mod oidc;
mod opener_policy;
mod openvscode;
mod operation_policy;
mod plugin_operations;
mod plugin_status;
mod preferences;
mod routes;
mod sessions;
mod ssh_terminal;
mod state;
#[cfg(test)]
mod tests;
mod types;
mod web;

pub(crate) use app_open::*;
pub(crate) use app_proxy::*;
pub(crate) use authentication::*;
pub use authorizer::*;
pub(crate) use catalog_volumes::*;
pub use controllers::*;
pub(crate) use device_grants::*;
pub(crate) use directory::*;
pub(crate) use file_spaces::*;
pub(crate) use generation::*;
pub(crate) use http_security::*;
pub(crate) use limits::*;
pub(crate) use nodes::*;
pub(crate) use oidc::*;
pub use opener_policy::*;
pub(crate) use openvscode::*;
pub(crate) use operation_policy::*;
pub(crate) use plugin_operations::*;
pub(crate) use plugin_status::*;
pub(crate) use preferences::*;
pub use routes::*;
pub(crate) use sessions::*;
pub(crate) use ssh_terminal::*;
pub use state::*;
pub(crate) use types::*;
pub(crate) use web::*;
