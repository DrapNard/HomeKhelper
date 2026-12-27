//! Request limits, timeouts and login throttle types.

use super::*;

pub(crate) const LOGIN_FAILURE_LIMIT: u8 = 5;
pub(crate) const LOGIN_THROTTLE_DELAY: Duration = Duration::from_secs(30);
pub(crate) const MAX_LOGIN_THROTTLE_ENTRIES: usize = 1024;
/// Ordinary JSON APIs are intentionally small. Signed-generation intake has its own route limit:
/// its independently checked 64 MiB raw payload needs room for base64 and JSON framing.
pub(crate) const MAX_REQUEST_BODY_BYTES: usize = 17 * 1024 * 1024;
pub(crate) const MAX_GENERATION_REQUEST_BODY_BYTES: usize = 90 * 1024 * 1024;
pub(crate) const UI_PREFERENCES_NAMESPACE: &str = "ui.preferences";
pub(crate) const GLOBAL_THEMES_NAMESPACE: &str = "ui.global-themes";
pub(crate) const GLOBAL_WIDGETS_NAMESPACE: &str = "ui.global-widgets";
pub(crate) const HOST_ACCESS_POLICY_VERSION: u8 = 1;
pub(crate) const MAX_GLOBAL_THEME_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_GROUP_PHOTO_BYTES: usize = 180 * 1024;
pub(crate) const MAX_GENERATION_ARTIFACT_FILES: usize = 4096;
pub(crate) const MAX_GENERATION_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_PROXY_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_CONCURRENT_PROXY_BODY_BUFFERS: usize = 2;
pub(crate) static PROXY_BODY_BUFFER_SLOTS: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| {
        Arc::new(tokio::sync::Semaphore::const_new(
            MAX_CONCURRENT_PROXY_BODY_BUFFERS,
        ))
    });
pub(crate) const MAX_APP_WEBSOCKET_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_PROXY_HEADER_COUNT: usize = 64;
pub(crate) const MAX_PROXY_HEADER_BYTES: usize = 32 * 1024;
pub(crate) const PROXY_SERVICE_TIMEOUT: Duration = Duration::from_secs(120);
pub(crate) const MAX_SCHEDULED_JOBS_PER_USER: usize = 64;
pub(crate) const MAX_SCHEDULE_AHEAD_SECONDS: u64 = 366 * 24 * 60 * 60;
pub(crate) const MAX_SCHEDULED_OPERATION_INPUT_BYTES: usize = 8 * 1024;
// This header is stripped and rebuilt by `trusted_request_context` for every routed request. It
// is never accepted from the network as evidence of client identity.
pub(crate) const TRUSTED_SOURCE_IP_HEADER: &str = "x-homekhelper-trusted-source-ip";
// Request middleware rebuilds this from the transport socket for transport-only decisions. It is
// not forwarded into policy context and is never accepted from a client-supplied header.
pub(crate) const VERIFIED_PEER_IP_HEADER: &str = "x-homekhelper-verified-peer-ip";

#[derive(Default)]
pub(crate) struct LoginThrottle {
    pub(crate) entries: Mutex<HashMap<String, LoginThrottleEntry>>,
    pub(crate) overflow_blocked_until: Mutex<Option<Instant>>,
}

pub(crate) struct LoginThrottleEntry {
    pub(crate) failures: u8,
    pub(crate) blocked_until: Option<Instant>,
}

#[derive(Clone)]
pub(crate) struct ApiInvocationAuthorizer {
    pub(crate) core: Arc<Core>,
    pub(crate) subject: Subject,
}
