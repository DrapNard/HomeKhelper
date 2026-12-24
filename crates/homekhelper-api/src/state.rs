//! Shared API state and provider configuration.

use super::*;

#[derive(Clone)]
pub struct ApiState {
    pub core: Arc<Core>,
    pub dev_bootstrap_auth: bool,
    pub secure_cookies: bool,
    pub(crate) trusted_proxy_ips: Arc<Vec<IpAddr>>,
    pub(crate) login_throttle: Arc<LoginThrottle>,
    pub(crate) identity_acl_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) host_access_policy: Arc<Mutex<HostAccessPolicy>>,
    pub(crate) oidc: Option<Arc<OidcApiConfiguration>>,
    pub(crate) oidc_provider: Option<Arc<OidcProviderApiConfiguration>>,
    pub(crate) passkeys: Option<Arc<PasskeyApiConfiguration>>,
    pub(crate) container_device_access: Arc<Mutex<ContainerDeviceAccessState>>,
    pub(crate) external_plugins: Option<Arc<dyn ExternalPluginController>>,
    pub(crate) generation_jobs: Option<Arc<dyn GenerationJobController>>,
    pub(crate) application_proxy: Option<Arc<dyn ApplicationProxyService>>,
    pub(crate) openvscode: Option<Arc<dyn OpenVsCodeApiController>>,
    pub(crate) ssh_terminal: Option<Arc<dyn SshTerminalController>>,
}

#[derive(Clone)]
pub struct OidcApiConfiguration {
    pub service: Arc<OidcService>,
    pub provider: OidcProviderConfig,
    pub http: Arc<dyn OidcHttpClient>,
}

/// Configuration for HomeKhelper acting as an OIDC authorization server. This stays distinct
/// from `OidcApiConfiguration`, which is HomeKhelper acting as a relying party to an optional
/// external provider such as Authentik.
#[derive(Clone)]
pub struct OidcProviderApiConfiguration {
    pub service: Arc<OidcProviderService>,
}

#[derive(Clone)]
pub struct PasskeyApiConfiguration {
    pub service: Arc<PasskeyService>,
}

impl ApiState {
    pub fn new(core: Arc<Core>, dev_bootstrap_auth: bool, secure_cookies: bool) -> Self {
        Self {
            core,
            dev_bootstrap_auth,
            secure_cookies,
            trusted_proxy_ips: Arc::new(Vec::new()),
            login_throttle: Arc::new(LoginThrottle::default()),
            identity_acl_lock: Arc::new(tokio::sync::Mutex::new(())),
            host_access_policy: Arc::new(Mutex::new(HostAccessPolicy::default())),
            oidc: None,
            oidc_provider: None,
            passkeys: None,
            container_device_access: Arc::new(Mutex::new(ContainerDeviceAccessState::default())),
            external_plugins: None,
            generation_jobs: None,
            application_proxy: None,
            openvscode: None,
            ssh_terminal: None,
        }
    }

    pub fn with_trusted_proxy_ips(mut self, addresses: Vec<IpAddr>) -> Self {
        self.trusted_proxy_ips = Arc::new(addresses);
        self
    }

    pub fn with_oidc(mut self, oidc: OidcApiConfiguration) -> Self {
        self.oidc = Some(Arc::new(oidc));
        self
    }

    pub fn with_oidc_provider(mut self, provider: OidcProviderApiConfiguration) -> Self {
        self.oidc_provider = Some(Arc::new(provider));
        self
    }

    pub fn with_passkeys(mut self, passkeys: PasskeyApiConfiguration) -> Self {
        self.passkeys = Some(Arc::new(passkeys));
        self
    }

    pub fn with_host_access_policy(mut self, policy: HostAccessPolicy) -> Self {
        self.host_access_policy = Arc::new(Mutex::new(policy));
        self
    }

    /// Apply the last administrator-saved host elevation policy on top of the startup baseline.
    /// Corrupt persisted settings fail startup rather than silently weakening the baseline.
    pub fn with_persisted_host_access_policy(self) -> anyhow::Result<Self> {
        if let Some(value) = self.core.state.get(
            AuthService::HOST_ACCESS_POLICY_NAMESPACE,
            AuthService::HOST_ACCESS_POLICY_KEY,
        )? {
            let stored: StoredHostAccessPolicy =
                serde_json::from_str(&value).context("stored host access policy is invalid")?;
            if stored.version != HOST_ACCESS_POLICY_VERSION {
                anyhow::bail!("stored host access policy version is unsupported")
            }
            let policy = stored.policy()?;
            *self
                .host_access_policy
                .lock()
                .map_err(|_| anyhow::anyhow!("host access policy lock is poisoned"))? = policy;
        }
        Ok(self)
    }

    pub(crate) fn current_host_access_policy(&self) -> anyhow::Result<HostAccessPolicy> {
        self.host_access_policy
            .lock()
            .map(|policy| *policy)
            .map_err(|_| anyhow::anyhow!("host access policy lock is poisoned"))
    }

    /// Serialize the final policy check and token creation with policy updates. Without this
    /// critical section, a challenge that read an older policy could mint a token after an update
    /// had already revoked all tokens issued under that policy.
    pub(crate) fn issue_host_access_token(
        &self,
        user_id: uuid::Uuid,
        session_token: &str,
        second_factor_verified: bool,
    ) -> std::result::Result<HostAccessToken, HostAccessTokenIssueError> {
        let policy = self
            .host_access_policy
            .lock()
            .map_err(|_| HostAccessTokenIssueError::Internal)?;
        if policy.second_factor() == SecondFactorRequirement::Required && !second_factor_verified {
            return Err(HostAccessTokenIssueError::SecondFactorRequired);
        }
        self.core
            .auth
            .issue_host_access_token_with_lifetime(
                user_id,
                session_token,
                policy.lifetime_seconds(),
            )
            .map_err(|_| HostAccessTokenIssueError::Internal)
    }

    pub fn with_external_plugins(
        mut self,
        external_plugins: Arc<dyn ExternalPluginController>,
    ) -> Self {
        self.external_plugins = Some(external_plugins);
        self
    }

    pub fn with_generation_jobs(
        mut self,
        generation_jobs: Arc<dyn GenerationJobController>,
    ) -> Self {
        self.generation_jobs = Some(generation_jobs);
        self
    }

    pub fn with_application_proxy(
        mut self,
        application_proxy: Arc<dyn ApplicationProxyService>,
    ) -> Self {
        self.application_proxy = Some(application_proxy);
        self
    }

    pub fn with_openvscode(mut self, controller: Arc<dyn OpenVsCodeApiController>) -> Self {
        self.openvscode = Some(controller);
        self
    }

    pub fn with_ssh_terminal(mut self, controller: Arc<dyn SshTerminalController>) -> Self {
        self.ssh_terminal = Some(controller);
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HostAccessTokenIssueError {
    SecondFactorRequired,
    Internal,
}
