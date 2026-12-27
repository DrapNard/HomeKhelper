//! Request and response types.

use super::*;

#[derive(Serialize)]
pub(crate) struct ApiError {
    pub(crate) error: String,
}

#[derive(Deserialize)]
pub(crate) struct BootstrapRequest {
    pub(crate) username: String,
    pub(crate) display_name: String,
    pub(crate) password: String,
}

#[derive(Deserialize)]
pub(crate) struct LoginRequest {
    pub(crate) username: String,
    pub(crate) password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChangeOwnPasswordRequest {
    pub(crate) current_password: String,
    pub(crate) new_password: String,
}

#[derive(Deserialize)]
pub(crate) struct BrowserRecoveryRequest {
    pub(crate) username: String,
    pub(crate) recovery_code: String,
    pub(crate) new_password: String,
}

#[derive(Deserialize)]
pub(crate) struct BrowserRecoveryChallengeRequest {
    pub(crate) username: String,
    pub(crate) recovery_code: String,
}

#[derive(Deserialize)]
pub(crate) struct HostAccessChallengeRequest {
    pub(crate) password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContainerDeviceGrantChallengeRequest {
    pub(crate) password: String,
    pub(crate) app_id: String,
    pub(crate) devices: Vec<ScopedContainerDevice>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContainerDeviceGrantFinishRequest {
    pub(crate) ceremony_id: String,
    pub(crate) app_id: String,
    pub(crate) devices: Vec<ScopedContainerDevice>,
    pub(crate) credential: webauthn_rs::prelude::PublicKeyCredential,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScopedContainerDevice {
    pub(crate) host_path: String,
    #[serde(default = "device_read_only_default")]
    pub(crate) read_only: bool,
}

pub(crate) fn device_read_only_default() -> bool {
    true
}

#[derive(Clone)]
pub(crate) struct PendingContainerDeviceChallenge {
    pub(crate) user_id: uuid::Uuid,
    pub(crate) session_hash: String,
    pub(crate) app_id: String,
    pub(crate) device_plan_hash: String,
    pub(crate) expires_at: Instant,
}

#[derive(Clone)]
pub(crate) struct ContainerDeviceGrant {
    pub(crate) user_id: uuid::Uuid,
    pub(crate) session_hash: String,
    pub(crate) app_id: String,
    pub(crate) device_plan_hash: String,
    pub(crate) expires_at: Instant,
}

#[derive(Default)]
pub(crate) struct ContainerDeviceAccessState {
    pub(crate) challenges: HashMap<String, PendingContainerDeviceChallenge>,
    pub(crate) grants: HashMap<String, ContainerDeviceGrant>,
    pub(crate) scoped_ceremonies: HashMap<String, Instant>,
}

#[derive(Serialize)]
pub(crate) struct HostAccessChallengeResponse {
    pub(crate) requires_passkey: bool,
    pub(crate) ceremony_id: Option<String>,
    pub(crate) public_key: Option<webauthn_rs::prelude::RequestChallengeResponse>,
    pub(crate) token: Option<String>,
    pub(crate) expires_at_unix: Option<u64>,
}

#[derive(Deserialize)]
pub(crate) struct AppOpenRedemptionForm {
    /// The signed, one-use handoff is submitted in the POST body and never placed in a URL.
    pub(crate) handoff: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeIdentityMappingRequest {
    pub(crate) issuer_node_id: String,
    pub(crate) source_subject_id: String,
    pub(crate) target_user_id: String,
}

#[derive(Deserialize)]
pub(crate) struct PasskeyLoginStartRequest {
    pub(crate) username: String,
}

#[derive(Deserialize)]
pub(crate) struct PasskeyRegistrationFinishRequest {
    pub(crate) ceremony_id: String,
    pub(crate) credential: webauthn_rs::prelude::RegisterPublicKeyCredential,
}

#[derive(Deserialize)]
pub(crate) struct PasskeyLoginFinishRequest {
    pub(crate) ceremony_id: String,
    pub(crate) credential: webauthn_rs::prelude::PublicKeyCredential,
}

#[derive(Serialize)]
pub(crate) struct PasskeyCeremonyResponse<T> {
    pub(crate) ceremony_id: String,
    pub(crate) public_key: T,
}

#[derive(Deserialize)]
pub(crate) struct CreateUserRequest {
    pub(crate) username: String,
    pub(crate) display_name: String,
    pub(crate) password: String,
    #[serde(default)]
    pub(crate) administrator: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateUserRequest {
    pub(crate) display_name: Option<String>,
    pub(crate) enabled: Option<bool>,
    pub(crate) password: Option<String>,
    pub(crate) administrator: Option<bool>,
}
#[derive(Deserialize)]
pub(crate) struct CreateGroupRequest {
    pub(crate) name: String,
    pub(crate) display_name: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UpdateGroupRequest {
    pub(crate) display_name: String,
    pub(crate) icon: Option<String>,
    pub(crate) color: Option<String>,
    pub(crate) photo_data_url: Option<String>,
}
#[derive(Deserialize)]
pub(crate) struct MembershipRequest {
    pub(crate) username: String,
    pub(crate) member: bool,
}
#[derive(Deserialize)]
pub(crate) struct GroupsRequest {
    pub(crate) groups: std::collections::BTreeSet<String>,
}

#[derive(Serialize)]
pub(crate) struct SessionResponse {
    pub(crate) csrf_token: String,
    pub(crate) expires_at_unix: u64,
    pub(crate) subject: Subject,
}

#[derive(Serialize)]
pub(crate) struct ApiTokenResponse {
    pub(crate) token: String,
    pub(crate) expires_at_unix: u64,
}

#[derive(Serialize)]
pub(crate) struct HostAccessTokenResponse {
    pub(crate) token: String,
    pub(crate) expires_at_unix: u64,
}

#[derive(Serialize)]
pub(crate) struct AuthenticationStatus {
    pub(crate) has_users: bool,
    pub(crate) passkeys_configured: bool,
}

#[derive(Deserialize)]
pub(crate) struct OidcCallbackQuery {
    pub(crate) state: Option<String>,
    pub(crate) code: Option<String>,
    pub(crate) error: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct OidcProviderSummary {
    pub(crate) id: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CustomWidgetConfig {
    pub(crate) id: String,
    pub(crate) title: String,
    #[serde(default)]
    pub(crate) subtitle: String,
    pub(crate) source_type: String,
    #[serde(default)]
    pub(crate) url: String,
    #[serde(default)]
    pub(crate) plugin_id: String,
    #[serde(default)]
    pub(crate) operation: String,
    #[serde(default)]
    pub(crate) json_path: String,
    #[serde(default)]
    pub(crate) suffix: String,
    #[serde(default)]
    pub(crate) refresh_seconds: u32,
    #[serde(default)]
    pub(crate) iframe_height: u16,
    #[serde(default)]
    pub(crate) pass_access_token: bool,
    #[serde(default)]
    pub(crate) scoped_token: String,
    #[serde(default)]
    pub(crate) forced: bool,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct GlobalWidgetsPayload {
    pub(crate) can_create_local: bool,
    pub(crate) can_manage_global: bool,
    pub(crate) forced_widgets: Vec<CustomWidgetConfig>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct UiPreferences {
    pub(crate) nav: BTreeMap<String, bool>,
    #[serde(default = "default_nav_order")]
    pub(crate) nav_order: Vec<String>,
    pub(crate) widget_order: Vec<String>,
    #[serde(default = "default_widget_visibility")]
    pub(crate) widget_visibility: BTreeMap<String, bool>,
    pub(crate) theme: String,
    #[serde(default = "default_accent")]
    pub(crate) accent: String,
    /// Personal visual-motion preference. The browser's OS accessibility preference always
    /// remains the stronger restriction.
    #[serde(default = "default_motion")]
    pub(crate) motion: String,
    #[serde(default)]
    pub(crate) profile_photo: Option<String>,
    #[serde(default)]
    pub(crate) custom_widgets: Vec<CustomWidgetConfig>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredHostAccessPolicy {
    pub(crate) version: u8,
    pub(crate) elevation_ttl_seconds: u64,
    pub(crate) require_second_factor: bool,
}

impl StoredHostAccessPolicy {
    pub(crate) fn new(policy: HostAccessPolicy) -> Self {
        Self {
            version: HOST_ACCESS_POLICY_VERSION,
            elevation_ttl_seconds: policy.lifetime_seconds(),
            require_second_factor: policy.second_factor() == SecondFactorRequirement::Required,
        }
    }

    pub(crate) fn policy(&self) -> anyhow::Result<HostAccessPolicy> {
        HostAccessPolicy::new(
            self.elevation_ttl_seconds,
            if self.require_second_factor {
                SecondFactorRequirement::Required
            } else {
                SecondFactorRequirement::WhenAvailable
            },
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostAccessPolicyUpdateRequest {
    pub(crate) elevation_ttl_seconds: u64,
    pub(crate) require_second_factor: bool,
}

#[derive(Serialize)]
pub(crate) struct HostAccessPolicyResponse {
    pub(crate) elevation_ttl_seconds: u64,
    pub(crate) require_second_factor: bool,
    pub(crate) passkey_verifier_configured: bool,
}

impl HostAccessPolicyResponse {
    pub(crate) fn new(policy: HostAccessPolicy, passkey_verifier_configured: bool) -> Self {
        Self {
            elevation_ttl_seconds: policy.lifetime_seconds(),
            require_second_factor: policy.second_factor() == SecondFactorRequirement::Required,
            passkey_verifier_configured,
        }
    }
}

/// Deliberately data-only global theme package. CSS, JavaScript and remote URLs are never
/// accepted through this API; generation packages own executable/static theme assets.
#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct GlobalThemePackage {
    pub(crate) id: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) colors: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) wallpaper_data_url: Option<String>,
}

pub(crate) fn default_accent() -> String {
    "violet".into()
}

pub(crate) fn default_motion() -> String {
    "full".into()
}

pub(crate) fn default_nav_order() -> Vec<String> {
    ["home", "network", "files", "apps", "management"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

pub(crate) fn default_widget_visibility() -> BTreeMap<String, bool> {
    ["load", "memory", "uptime", "platform"]
        .into_iter()
        .map(|widget| (widget.into(), true))
        .collect()
}

impl Default for UiPreferences {
    fn default() -> Self {
        Self {
            nav: BTreeMap::from([
                ("home".into(), true),
                ("network".into(), true),
                ("files".into(), true),
                ("apps".into(), true),
                ("management".into(), true),
            ]),
            nav_order: default_nav_order(),
            widget_order: vec![
                "load".into(),
                "memory".into(),
                "uptime".into(),
                "platform".into(),
            ],
            widget_visibility: default_widget_visibility(),
            theme: "light".into(),
            accent: default_accent(),
            motion: default_motion(),
            profile_photo: None,
            custom_widgets: Vec::new(),
        }
    }
}

pub(crate) struct ApiErrorResponse {
    pub(crate) status: StatusCode,
    pub(crate) error: String,
}

impl ApiErrorResponse {
    pub(crate) fn new(status: StatusCode, error: impl Into<String>) -> Self {
        Self {
            status,
            error: error.into(),
        }
    }
}

impl IntoResponse for ApiErrorResponse {
    fn into_response(self) -> Response {
        (self.status, Json(ApiError { error: self.error })).into_response()
    }
}
