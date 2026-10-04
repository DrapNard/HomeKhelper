use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub listen: SocketAddr,
    pub state_path: PathBuf,
    pub dev_bootstrap_auth: bool,
    /// Set only when an HTTPS reverse proxy is the public endpoint. The daemon itself remains
    /// plain HTTP, but browser session cookies are marked Secure.
    pub external_tls: bool,
    /// Exact TCP peers allowed to supply a single client address through X-Forwarded-For.
    /// This is empty by default: headers alone are never a network identity source.
    pub trusted_proxy_ips: Vec<IpAddr>,
    /// Directory tree the daemon is allowed to expose through share providers. Development uses
    /// a local relative directory; installed systems must configure an administrator-owned root.
    pub managed_share_root: PathBuf,
    /// Optional restricted Unix socket served by `homekhelper-privileged` on Linux. Leaving it
    /// unset keeps share definitions configuration-only rather than pretending they are live.
    pub privileged_socket: Option<PathBuf>,
    pub docker_runtime: bool,
    /// Podman is optional and has no daemon cost unless explicitly enabled.
    pub podman_runtime: bool,
    /// ZFS management is an optional provider and requires both explicit enablement and the
    /// locally installed fixed-path ZFS tools.
    pub zfs_runtime: bool,
    /// LVM discovery is optional and read-only. It requires a fixed local `lvs` binary.
    pub lvm_runtime: bool,
    /// Explicit block-device paths queried by the optional, read-only SMART provider.
    pub smart_devices: Vec<PathBuf>,
    /// NUT endpoint identifier such as `ups@127.0.0.1`; without it the UPS plugin is absent.
    pub ups_target: Option<String>,
    /// Multi-node state and providers are fully optional; the nodes plugin is absent unless this
    /// is explicitly enabled by the administrator.
    pub nodes_enabled: bool,
    /// Optional PEM private CA for explicitly configured node HTTPS peers. It augments normal
    /// certificate validation; nodes never support an insecure TLS mode.
    pub nodes_transport_ca_certificate: Option<PathBuf>,
    /// WireGuard discovery is optional and only reads secret-free local status views.
    pub wireguard_runtime: bool,
    /// Absolute local OpenVPN management socket. Its presence enables the status-only provider.
    pub openvpn_management_socket: Option<PathBuf>,
    pub kvm_runtime: bool,
    /// Apple's Virtualization framework is an opt-in macOS provider, independent from Apple's
    /// Container runtime. It currently performs capability discovery only.
    pub macos_virtualization_runtime: bool,
    /// Apple Container is a separately installed macOS runtime. It is never enabled implicitly.
    pub apple_container_runtime: bool,
    /// Optional privileged host-filesystem provider. It remains absent unless explicitly enabled.
    pub host_files_runtime: bool,
    /// Controlled host power actions are opt-in and require the restricted helper socket.
    pub power_runtime: bool,
    /// Destructive disk formatting remains an explicit optional provider. It requires the same
    /// restricted helper socket as other system mutations and is disabled by default.
    pub storage_format_runtime: bool,
    /// Optional Caddy provider for validated reverse-proxy publications. It requires the narrow
    /// privileged helper socket and remains absent until explicitly enabled.
    pub caddy_runtime: bool,
    /// Optional Traefik provider. Static listeners and TLS configuration stay administrator-owned.
    pub traefik_runtime: bool,
    /// Optional dnsmasq provider. The helper owns all configuration writes and the daemon only
    /// registers this plugin when explicitly enabled.
    pub dnsmasq_runtime: bool,
    /// Optional Unbound provider. Its base resolver configuration and listener remain
    /// administrator-owned; HomeKhelper can only render an explicitly included fragment.
    pub unbound_runtime: bool,
    /// Optional OpenVSCode sidecar. It remains absent until explicitly enabled and requires a
    /// container runtime plus the restricted privileged-helper socket.
    pub openvscode_runtime: bool,
    /// The Tailnet policy bridge is optional. It remains completely absent from the runtime and
    /// web UI until a real identity source is configured by an administrator.
    pub tailnet_policy: bool,
    /// Absolute path to the local Tailscale CLI. The client may use either Tailscale's hosted
    /// control plane or Headscale; HomeKhelper consumes only its authenticated local status API.
    pub tailnet_status_command: Option<PathBuf>,
    /// Optional generic OIDC relying-party configuration. The client secret itself is referenced
    /// by key and belongs in SecretStore, never in this environment configuration or SQLite.
    pub oidc: Option<OidcSettings>,
    /// Optional HomeKhelper authorization-server configuration.  This is intentionally distinct
    /// from `oidc`: it turns HomeKhelper into an OIDC provider rather than making it a relying
    /// party of a third-party identity provider.
    pub oidc_provider: Option<OidcProviderSettings>,
    /// Optional WebAuthn relying-party configuration. Passkeys are unavailable unless all three
    /// values are configured, keeping the dependency and ceremony state dormant by default.
    pub webauthn: Option<WebauthnSettings>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OidcSettings {
    pub provider_id: String,
    pub issuer: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub client_secret_key: Option<String>,
    /// Optional PEM-encoded private certificate authority used solely for the OIDC provider.
    /// This permits securely connecting to an internal IdP without disabling HTTPS validation.
    pub ca_certificate: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OidcProviderSettings {
    /// Public HTTPS issuer advertised in discovery and embedded in signed ID tokens.
    pub issuer: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebauthnSettings {
    pub rp_id: String,
    pub origin: String,
    pub rp_name: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9080),
            state_path: PathBuf::from("./homekhelper.db"),
            dev_bootstrap_auth: false,
            external_tls: false,
            trusted_proxy_ips: Vec::new(),
            managed_share_root: PathBuf::from("data/shares"),
            privileged_socket: None,
            docker_runtime: false,
            podman_runtime: false,
            zfs_runtime: false,
            lvm_runtime: false,
            smart_devices: Vec::new(),
            ups_target: None,
            nodes_enabled: false,
            nodes_transport_ca_certificate: None,
            wireguard_runtime: false,
            openvpn_management_socket: None,
            kvm_runtime: false,
            macos_virtualization_runtime: false,
            apple_container_runtime: false,
            host_files_runtime: false,
            power_runtime: false,
            storage_format_runtime: false,
            caddy_runtime: false,
            traefik_runtime: false,
            dnsmasq_runtime: false,
            unbound_runtime: false,
            openvscode_runtime: false,
            tailnet_policy: false,
            tailnet_status_command: None,
            oidc: None,
            oidc_provider: None,
            webauthn: None,
        }
    }
}

impl Config {
    /// Read only non-secret daemon settings from the environment. `HOMEKHELPER_DEV_BOOTSTRAP_AUTH`
    /// remains off unless it is explicitly set to `true` or `1`; it must never be enabled on an
    /// exposed production service.
    pub fn from_environment() -> Result<Self> {
        let mut config = Self::default();
        if let Ok(listen) = std::env::var("HOMEKHELPER_LISTEN") {
            config.listen = parse_listen(&listen)?;
        }
        if let Ok(path) = std::env::var("HOMEKHELPER_STATE_PATH") {
            if path.trim().is_empty() {
                bail!("HOMEKHELPER_STATE_PATH cannot be empty")
            }
            config.state_path = PathBuf::from(path);
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_DEV_BOOTSTRAP_AUTH") {
            config.dev_bootstrap_auth = parse_bool("HOMEKHELPER_DEV_BOOTSTRAP_AUTH", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_EXTERNAL_TLS") {
            config.external_tls = parse_bool("HOMEKHELPER_EXTERNAL_TLS", &enabled)?;
        }
        if let Ok(value) = std::env::var("HOMEKHELPER_TRUSTED_PROXY_IPS") {
            config.trusted_proxy_ips = parse_trusted_proxy_ips(&value)?;
        }
        if let Ok(path) = std::env::var("HOMEKHELPER_MANAGED_SHARE_ROOT") {
            if path.trim().is_empty() {
                bail!("HOMEKHELPER_MANAGED_SHARE_ROOT cannot be empty")
            }
            config.managed_share_root = PathBuf::from(path);
        }
        if let Ok(path) = std::env::var("HOMEKHELPER_PRIVILEGED_SOCKET") {
            if path.trim().is_empty() {
                bail!("HOMEKHELPER_PRIVILEGED_SOCKET cannot be empty")
            }
            config.privileged_socket = Some(PathBuf::from(path));
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_DOCKER_RUNTIME") {
            config.docker_runtime = parse_bool("HOMEKHELPER_DOCKER_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_PODMAN_RUNTIME") {
            config.podman_runtime = parse_bool("HOMEKHELPER_PODMAN_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_ZFS_RUNTIME") {
            config.zfs_runtime = parse_bool("HOMEKHELPER_ZFS_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_LVM_RUNTIME") {
            config.lvm_runtime = parse_bool("HOMEKHELPER_LVM_RUNTIME", &enabled)?;
        }
        if let Ok(devices) = std::env::var("HOMEKHELPER_SMART_DEVICES") {
            config.smart_devices = parse_smart_devices(&devices)?;
        }
        if let Ok(target) = std::env::var("HOMEKHELPER_UPS_TARGET") {
            validate_ups_target(&target)?;
            config.ups_target = Some(target);
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_NODES_ENABLED") {
            config.nodes_enabled = parse_bool("HOMEKHELPER_NODES_ENABLED", &enabled)?;
        }
        if let Ok(path) = std::env::var("HOMEKHELPER_NODES_TRANSPORT_CA_CERTIFICATE") {
            if path.trim().is_empty() {
                bail!("HOMEKHELPER_NODES_TRANSPORT_CA_CERTIFICATE cannot be empty")
            }
            config.nodes_transport_ca_certificate = Some(PathBuf::from(path));
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_WIREGUARD_RUNTIME") {
            config.wireguard_runtime = parse_bool("HOMEKHELPER_WIREGUARD_RUNTIME", &enabled)?;
        }
        if let Ok(socket) = std::env::var("HOMEKHELPER_OPENVPN_MANAGEMENT_SOCKET") {
            config.openvpn_management_socket = Some(parse_openvpn_management_socket(&socket)?);
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_KVM_RUNTIME") {
            config.kvm_runtime = parse_bool("HOMEKHELPER_KVM_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_MACOS_VIRTUALIZATION_RUNTIME") {
            config.macos_virtualization_runtime =
                parse_bool("HOMEKHELPER_MACOS_VIRTUALIZATION_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_APPLE_CONTAINER_RUNTIME") {
            config.apple_container_runtime =
                parse_bool("HOMEKHELPER_APPLE_CONTAINER_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_HOST_FILES_RUNTIME") {
            config.host_files_runtime = parse_bool("HOMEKHELPER_HOST_FILES_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_POWER_RUNTIME") {
            config.power_runtime = parse_bool("HOMEKHELPER_POWER_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_STORAGE_FORMAT_RUNTIME") {
            config.storage_format_runtime =
                parse_bool("HOMEKHELPER_STORAGE_FORMAT_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_CADDY_RUNTIME") {
            config.caddy_runtime = parse_bool("HOMEKHELPER_CADDY_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_TRAEFIK_RUNTIME") {
            config.traefik_runtime = parse_bool("HOMEKHELPER_TRAEFIK_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_DNSMASQ_RUNTIME") {
            config.dnsmasq_runtime = parse_bool("HOMEKHELPER_DNSMASQ_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_UNBOUND_RUNTIME") {
            config.unbound_runtime = parse_bool("HOMEKHELPER_UNBOUND_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_OPENVSCODE_RUNTIME") {
            config.openvscode_runtime = parse_bool("HOMEKHELPER_OPENVSCODE_RUNTIME", &enabled)?;
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_TAILNET_POLICY") {
            config.tailnet_policy = parse_bool("HOMEKHELPER_TAILNET_POLICY", &enabled)?;
        }
        if let Ok(path) = std::env::var("HOMEKHELPER_TAILNET_STATUS_COMMAND") {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                bail!("HOMEKHELPER_TAILNET_STATUS_COMMAND must be an absolute path")
            }
            config.tailnet_status_command = Some(path);
        }
        config.oidc = oidc_from_environment()?;
        config.oidc_provider = oidc_provider_from_environment()?;
        config.webauthn = webauthn_from_environment()?;
        validate_security(&config)?;
        Ok(config)
    }
}

fn parse_trusted_proxy_ips(value: &str) -> Result<Vec<IpAddr>> {
    let mut addresses = Vec::new();
    for raw in value.split(',') {
        let address = raw.trim().parse::<IpAddr>().with_context(
            || "HOMEKHELPER_TRUSTED_PROXY_IPS must be a comma-separated list of IP addresses",
        )?;
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        bail!("HOMEKHELPER_TRUSTED_PROXY_IPS cannot be empty")
    }
    Ok(addresses)
}

fn validate_ups_target(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 255
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'-' | b'@' | b':' | b'[' | b']')
        })
    {
        bail!("HOMEKHELPER_UPS_TARGET is not a portable NUT endpoint identifier")
    }
    Ok(())
}

fn parse_smart_devices(value: &str) -> Result<Vec<PathBuf>> {
    let mut devices = Vec::new();
    for raw in value.split(',') {
        let path = PathBuf::from(raw.trim());
        let name = path.file_name().and_then(|name| name.to_str());
        if !path.is_absolute()
            || path.parent() != Some(std::path::Path::new("/dev"))
            || !name.is_some_and(|name| {
                !name.is_empty()
                    && name.len() <= 64
                    && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
            })
        {
            bail!("HOMEKHELPER_SMART_DEVICES must be comma-separated direct /dev device paths")
        }
        if !devices.contains(&path) {
            devices.push(path);
        }
    }
    if devices.is_empty() {
        bail!("HOMEKHELPER_SMART_DEVICES cannot be empty")
    }
    Ok(devices)
}

fn parse_openvpn_management_socket(value: &str) -> Result<PathBuf> {
    let socket = PathBuf::from(value);
    if !socket.is_absolute() {
        bail!("HOMEKHELPER_OPENVPN_MANAGEMENT_SOCKET must be absolute")
    }
    Ok(socket)
}

fn webauthn_from_environment() -> Result<Option<WebauthnSettings>> {
    let present = [
        "HOMEKHELPER_WEBAUTHN_RP_ID",
        "HOMEKHELPER_WEBAUTHN_ORIGIN",
        "HOMEKHELPER_WEBAUTHN_RP_NAME",
    ]
    .into_iter()
    .filter(|name| std::env::var(name).is_ok())
    .count();
    if present == 0 {
        return Ok(None);
    }
    if present != 3 {
        bail!(
            "HOMEKHELPER_WEBAUTHN_RP_ID, HOMEKHELPER_WEBAUTHN_ORIGIN, and HOMEKHELPER_WEBAUTHN_RP_NAME must be configured together"
        )
    }
    let required = |name: &str| -> Result<String> {
        let value = std::env::var(name).expect("WebAuthn environment variable was checked");
        if value.trim().is_empty() {
            bail!("{name} cannot be empty")
        }
        Ok(value)
    };
    Ok(Some(WebauthnSettings {
        rp_id: required("HOMEKHELPER_WEBAUTHN_RP_ID")?,
        origin: required("HOMEKHELPER_WEBAUTHN_ORIGIN")?,
        rp_name: required("HOMEKHELPER_WEBAUTHN_RP_NAME")?,
    }))
}

fn oidc_from_environment() -> Result<Option<OidcSettings>> {
    let Ok(issuer) = std::env::var("HOMEKHELPER_OIDC_ISSUER") else {
        return Ok(None);
    };
    let required = |name: &str| -> Result<String> {
        let value = std::env::var(name)
            .with_context(|| format!("{name} is required with HOMEKHELPER_OIDC_ISSUER"))?;
        if value.trim().is_empty() {
            bail!("{name} cannot be empty")
        }
        Ok(value)
    };
    Ok(Some(OidcSettings {
        provider_id: required("HOMEKHELPER_OIDC_PROVIDER_ID")?,
        issuer,
        client_id: required("HOMEKHELPER_OIDC_CLIENT_ID")?,
        redirect_uri: required("HOMEKHELPER_OIDC_REDIRECT_URI")?,
        client_secret_key: std::env::var("HOMEKHELPER_OIDC_CLIENT_SECRET_KEY")
            .ok()
            .filter(|value| !value.trim().is_empty()),
        ca_certificate: std::env::var("HOMEKHELPER_OIDC_CA_CERTIFICATE")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(PathBuf::from),
    }))
}

fn oidc_provider_from_environment() -> Result<Option<OidcProviderSettings>> {
    let Ok(issuer) = std::env::var("HOMEKHELPER_OIDC_PROVIDER_ISSUER") else {
        return Ok(None);
    };
    if issuer.trim().is_empty() {
        bail!("HOMEKHELPER_OIDC_PROVIDER_ISSUER cannot be empty")
    }
    Ok(Some(OidcProviderSettings { issuer }))
}

fn validate_security(config: &Config) -> Result<()> {
    if config.dev_bootstrap_auth && !config.listen.ip().is_loopback() {
        bail!(
            "HOMEKHELPER_DEV_BOOTSTRAP_AUTH may only be enabled while listening on a loopback address"
        )
    }
    if config.tailnet_policy && config.tailnet_status_command.is_none() {
        bail!("HOMEKHELPER_TAILNET_POLICY requires HOMEKHELPER_TAILNET_STATUS_COMMAND")
    }
    if !config.listen.ip().is_loopback() && !config.external_tls {
        bail!(
            "a non-loopback listener requires HOMEKHELPER_EXTERNAL_TLS=true behind an HTTPS reverse proxy"
        )
    }
    if !config.trusted_proxy_ips.is_empty() && !config.external_tls {
        bail!("HOMEKHELPER_TRUSTED_PROXY_IPS requires HOMEKHELPER_EXTERNAL_TLS=true")
    }
    if let Some(socket) = &config.privileged_socket
        && !socket.is_absolute()
    {
        bail!("HOMEKHELPER_PRIVILEGED_SOCKET must be an absolute Unix socket path")
    }
    if config.docker_runtime && config.privileged_socket.is_none() {
        bail!("container runtimes require HOMEKHELPER_PRIVILEGED_SOCKET")
    }
    if config.podman_runtime && !cfg!(target_os = "macos") && config.privileged_socket.is_none() {
        bail!("Podman requires HOMEKHELPER_PRIVILEGED_SOCKET on this platform")
    }
    if config.host_files_runtime && config.privileged_socket.is_none() {
        bail!("HOMEKHELPER_HOST_FILES_RUNTIME requires HOMEKHELPER_PRIVILEGED_SOCKET")
    }
    if config.power_runtime && config.privileged_socket.is_none() {
        bail!("HOMEKHELPER_POWER_RUNTIME requires HOMEKHELPER_PRIVILEGED_SOCKET")
    }
    if config.storage_format_runtime && config.privileged_socket.is_none() {
        bail!("HOMEKHELPER_STORAGE_FORMAT_RUNTIME requires HOMEKHELPER_PRIVILEGED_SOCKET")
    }
    if config.caddy_runtime && config.privileged_socket.is_none() {
        bail!("HOMEKHELPER_CADDY_RUNTIME requires HOMEKHELPER_PRIVILEGED_SOCKET")
    }
    if config.traefik_runtime && config.privileged_socket.is_none() {
        bail!("HOMEKHELPER_TRAEFIK_RUNTIME requires HOMEKHELPER_PRIVILEGED_SOCKET")
    }
    if config.dnsmasq_runtime && config.privileged_socket.is_none() {
        bail!("HOMEKHELPER_DNSMASQ_RUNTIME requires HOMEKHELPER_PRIVILEGED_SOCKET")
    }
    if config.unbound_runtime && config.privileged_socket.is_none() {
        bail!("HOMEKHELPER_UNBOUND_RUNTIME requires HOMEKHELPER_PRIVILEGED_SOCKET")
    }
    if config.wireguard_runtime && config.privileged_socket.is_none() {
        bail!("HOMEKHELPER_WIREGUARD_RUNTIME requires HOMEKHELPER_PRIVILEGED_SOCKET")
    }
    if config.openvscode_runtime
        && (!config.docker_runtime && !config.podman_runtime || config.privileged_socket.is_none())
    {
        bail!(
            "HOMEKHELPER_OPENVSCODE_RUNTIME requires Docker or Podman and HOMEKHELPER_PRIVILEGED_SOCKET"
        )
    }
    if config.apple_container_runtime && !cfg!(target_os = "macos") {
        bail!("HOMEKHELPER_APPLE_CONTAINER_RUNTIME is supported only on macOS")
    }
    if config.macos_virtualization_runtime && !cfg!(target_os = "macos") {
        bail!("HOMEKHELPER_MACOS_VIRTUALIZATION_RUNTIME is supported only on macOS")
    }
    if !cfg!(target_os = "linux") && linux_only_runtimes_requested(config) {
        bail!("configured runtime provider is supported only on Linux")
    }
    if let Some(oidc) = &config.oidc
        && let Some(certificate) = &oidc.ca_certificate
        && !certificate.is_absolute()
    {
        bail!("HOMEKHELPER_OIDC_CA_CERTIFICATE must be an absolute path")
    }
    if let Some(provider) = &config.oidc_provider {
        let issuer = url::Url::parse(&provider.issuer)
            .context("HOMEKHELPER_OIDC_PROVIDER_ISSUER must be a valid URL")?;
        if issuer.scheme() != "https"
            || issuer.host_str().is_none()
            || issuer.path() != "/"
            || issuer.query().is_some()
            || issuer.fragment().is_some()
        {
            bail!(
                "HOMEKHELPER_OIDC_PROVIDER_ISSUER must be an HTTPS origin without a path, query, or fragment"
            )
        }
    }
    if let Some(certificate) = &config.nodes_transport_ca_certificate
        && !certificate.is_absolute()
    {
        bail!("HOMEKHELPER_NODES_TRANSPORT_CA_CERTIFICATE must be an absolute path")
    }
    if let Some(webauthn) = &config.webauthn {
        let origin = url::Url::parse(&webauthn.origin)
            .context("HOMEKHELPER_WEBAUTHN_ORIGIN must be a valid URL")?;
        if origin.scheme() != "https"
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            bail!(
                "HOMEKHELPER_WEBAUTHN_ORIGIN must be an HTTPS origin without a path, query, or fragment"
            )
        }
        if webauthn.rp_id.trim().is_empty() || webauthn.rp_name.trim().is_empty() {
            bail!("WebAuthn relying-party values cannot be empty")
        }
    }
    Ok(())
}

fn linux_only_runtimes_requested(config: &Config) -> bool {
    config.docker_runtime
        || config.zfs_runtime
        || config.lvm_runtime
        || !config.smart_devices.is_empty()
        || config.ups_target.is_some()
        || config.wireguard_runtime
        || config.power_runtime
        || config.kvm_runtime
        || config.storage_format_runtime
        || config.caddy_runtime
        || config.traefik_runtime
        || config.dnsmasq_runtime
        || config.unbound_runtime
}

fn parse_listen(value: &str) -> Result<SocketAddr> {
    value
        .parse()
        .with_context(|| "HOMEKHELPER_LISTEN must be an IP address and port")
}

fn parse_bool(name: &str, value: &str) -> Result<bool> {
    match value.trim() {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        _ => bail!("{name} must be one of true, false, 1, or 0"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_and_boolean_values_are_strictly_validated() {
        assert_eq!(parse_listen("127.0.0.1:9080").unwrap().port(), 9080);
        assert!(parse_listen("localhost:9080").is_err());
        assert!(parse_listen("127.0.0.1").is_err());
        assert!(parse_bool("test", "yes").is_err());
        assert!(parse_bool("test", "1").unwrap());
        assert!(!parse_bool("test", "false").unwrap());
    }

    #[test]
    fn development_bootstrap_is_refused_on_an_exposed_listener() {
        let exposed = Config {
            listen: "0.0.0.0:9080".parse().unwrap(),
            state_path: PathBuf::from("state.db"),
            dev_bootstrap_auth: true,
            external_tls: false,
            trusted_proxy_ips: Vec::new(),
            managed_share_root: PathBuf::from("data/shares"),
            privileged_socket: None,
            docker_runtime: false,
            podman_runtime: false,
            zfs_runtime: false,
            lvm_runtime: false,
            smart_devices: Vec::new(),
            ups_target: None,
            nodes_enabled: false,
            nodes_transport_ca_certificate: None,
            wireguard_runtime: false,
            openvpn_management_socket: None,
            kvm_runtime: false,
            macos_virtualization_runtime: false,
            apple_container_runtime: false,
            host_files_runtime: false,
            power_runtime: false,
            storage_format_runtime: false,
            caddy_runtime: false,
            traefik_runtime: false,
            dnsmasq_runtime: false,
            unbound_runtime: false,
            openvscode_runtime: false,
            tailnet_policy: false,
            tailnet_status_command: None,
            oidc: None,
            oidc_provider: None,
            webauthn: None,
        };
        assert!(validate_security(&exposed).is_err());
        let loopback = Config {
            listen: "[::1]:9080".parse().unwrap(),
            ..exposed
        };
        assert!(validate_security(&loopback).is_ok());
    }

    #[test]
    fn exposed_listener_requires_explicit_tls_termination() {
        let mut config = Config {
            listen: "192.168.1.10:9080".parse().unwrap(),
            state_path: PathBuf::from("state.db"),
            dev_bootstrap_auth: false,
            external_tls: false,
            trusted_proxy_ips: Vec::new(),
            managed_share_root: PathBuf::from("data/shares"),
            privileged_socket: None,
            docker_runtime: false,
            podman_runtime: false,
            zfs_runtime: false,
            lvm_runtime: false,
            smart_devices: Vec::new(),
            ups_target: None,
            nodes_enabled: false,
            nodes_transport_ca_certificate: None,
            wireguard_runtime: false,
            openvpn_management_socket: None,
            kvm_runtime: false,
            macos_virtualization_runtime: false,
            apple_container_runtime: false,
            host_files_runtime: false,
            power_runtime: false,
            storage_format_runtime: false,
            caddy_runtime: false,
            traefik_runtime: false,
            dnsmasq_runtime: false,
            unbound_runtime: false,
            openvscode_runtime: false,
            tailnet_policy: false,
            tailnet_status_command: None,
            oidc: None,
            oidc_provider: None,
            webauthn: None,
        };
        assert!(validate_security(&config).is_err());
        config.external_tls = true;
        assert!(validate_security(&config).is_ok());
    }

    #[test]
    fn openvscode_requires_an_explicit_container_runtime_and_helper() {
        let mut config = Config {
            openvscode_runtime: true,
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());
        config.docker_runtime = true;
        config.privileged_socket = Some(PathBuf::from("/run/homekhelper/privileged.sock"));
        assert_eq!(
            validate_security(&config).is_ok(),
            cfg!(target_os = "linux")
        );
    }

    #[test]
    fn privileged_socket_must_be_an_absolute_path() {
        let mut config = Config {
            privileged_socket: Some(PathBuf::from("run/helper.sock")),
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());
        config.privileged_socket = Some(PathBuf::from("/run/homekhelper/helper.sock"));
        assert!(validate_security(&config).is_ok());
    }

    #[test]
    fn optional_tailnet_policy_defaults_to_off() {
        assert!(!Config::default().tailnet_policy);
        assert!(parse_bool("HOMEKHELPER_TAILNET_POLICY", "true").unwrap());
        let mut configured = Config {
            tailnet_policy: true,
            ..Config::default()
        };
        assert!(validate_security(&configured).is_err());
        configured.tailnet_status_command = Some(PathBuf::from("/usr/bin/tailscale"));
        assert!(validate_security(&configured).is_ok());
    }

    #[test]
    fn optional_runtimes_default_to_off_and_docker_requires_the_helper() {
        let mut config = Config {
            docker_runtime: true,
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());

        config.privileged_socket = Some(PathBuf::from("/run/homekhelper/privileged.sock"));
        assert_eq!(
            validate_security(&config).is_ok(),
            cfg!(target_os = "linux")
        );
        assert!(!config.apple_container_runtime);
        assert!(!config.zfs_runtime);
        assert!(config.ups_target.is_none());
        assert!(!config.nodes_enabled);
        assert!(!config.wireguard_runtime);
        assert!(config.openvpn_management_socket.is_none());
        assert!(!config.kvm_runtime);
        assert!(!config.macos_virtualization_runtime);
    }

    #[test]
    fn podman_is_user_scoped_on_macos_and_helper_scoped_elsewhere() {
        let config = Config {
            podman_runtime: true,
            ..Config::default()
        };
        assert_eq!(
            validate_security(&config).is_ok(),
            cfg!(target_os = "macos")
        );
    }

    #[test]
    fn host_files_runtime_requires_the_privileged_helper() {
        let mut config = Config {
            host_files_runtime: true,
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());
        config.privileged_socket = Some(PathBuf::from("/run/homekhelper/privileged.sock"));
        assert!(validate_security(&config).is_ok());
    }

    #[test]
    fn storage_format_runtime_requires_the_privileged_helper() {
        let mut config = Config {
            storage_format_runtime: true,
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());
        config.privileged_socket = Some(PathBuf::from("/run/homekhelper/privileged.sock"));
        assert_eq!(
            validate_security(&config).is_ok(),
            cfg!(target_os = "linux")
        );
    }

    #[test]
    fn caddy_runtime_requires_the_privileged_helper() {
        let mut config = Config {
            caddy_runtime: true,
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());
        config.privileged_socket = Some(PathBuf::from("/run/homekhelper/privileged.sock"));
        assert_eq!(
            validate_security(&config).is_ok(),
            cfg!(target_os = "linux")
        );
    }

    #[test]
    fn power_runtime_requires_the_privileged_helper() {
        let mut config = Config {
            power_runtime: true,
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());
        config.privileged_socket = Some(PathBuf::from("/run/homekhelper/privileged.sock"));
        assert_eq!(
            validate_security(&config).is_ok(),
            cfg!(target_os = "linux")
        );
    }

    #[test]
    fn traefik_runtime_requires_the_privileged_helper() {
        let mut config = Config {
            traefik_runtime: true,
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());
        config.privileged_socket = Some(PathBuf::from("/run/homekhelper/privileged.sock"));
        assert_eq!(
            validate_security(&config).is_ok(),
            cfg!(target_os = "linux")
        );
    }

    #[test]
    fn dnsmasq_runtime_requires_the_privileged_helper() {
        let mut config = Config {
            dnsmasq_runtime: true,
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());
        config.privileged_socket = Some(PathBuf::from("/run/homekhelper/privileged.sock"));
        assert_eq!(
            validate_security(&config).is_ok(),
            cfg!(target_os = "linux")
        );
    }

    #[test]
    fn unbound_runtime_requires_the_privileged_helper() {
        let mut config = Config {
            unbound_runtime: true,
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());
        config.privileged_socket = Some(PathBuf::from("/run/homekhelper/privileged.sock"));
        assert_eq!(
            validate_security(&config).is_ok(),
            cfg!(target_os = "linux")
        );
    }

    #[test]
    fn linux_only_runtime_detection_covers_every_linux_provider() {
        let mut config = Config::default();
        assert!(!linux_only_runtimes_requested(&config));
        config.lvm_runtime = true;
        assert!(linux_only_runtimes_requested(&config));
        config.lvm_runtime = false;
        config.caddy_runtime = true;
        assert!(linux_only_runtimes_requested(&config));
        config.caddy_runtime = false;
        config.dnsmasq_runtime = true;
        assert!(linux_only_runtimes_requested(&config));
        config.dnsmasq_runtime = false;
        config.unbound_runtime = true;
        assert!(linux_only_runtimes_requested(&config));
        config.unbound_runtime = false;
        config.smart_devices = vec![PathBuf::from("/dev/sda")];
        assert!(linux_only_runtimes_requested(&config));
        config.smart_devices.clear();
        config.kvm_runtime = true;
        assert!(linux_only_runtimes_requested(&config));
        config.kvm_runtime = false;
        config.power_runtime = true;
        assert!(linux_only_runtimes_requested(&config));
    }

    #[test]
    fn smart_devices_are_direct_dev_paths_only() {
        assert_eq!(
            parse_smart_devices("/dev/sda,/dev/nvme0n1").unwrap(),
            vec![PathBuf::from("/dev/sda"), PathBuf::from("/dev/nvme0n1")]
        );
        assert!(parse_smart_devices("/dev/../sda").is_err());
        assert!(parse_smart_devices("/dev/sda,/dev/sda").is_ok());
        assert!(parse_smart_devices("/dev/sda;rm").is_err());
    }

    #[test]
    fn ups_target_is_a_single_safe_nut_endpoint() {
        assert!(validate_ups_target("ups@127.0.0.1").is_ok());
        assert!(validate_ups_target("ups;reboot").is_err());
        assert!(validate_ups_target("ups name").is_err());
    }

    #[test]
    fn openvpn_management_socket_must_be_absolute() {
        assert!(parse_openvpn_management_socket("run/openvpn.sock").is_err());
        assert_eq!(
            parse_openvpn_management_socket("/run/openvpn.sock").unwrap(),
            PathBuf::from("/run/openvpn.sock")
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn apple_container_runtime_is_refused_off_macos() {
        let config = Config {
            apple_container_runtime: true,
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn macos_virtualization_runtime_is_refused_off_macos() {
        let config = Config {
            macos_virtualization_runtime: true,
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());
    }

    #[test]
    fn trusted_proxy_addresses_are_exact_and_deduplicated() {
        assert_eq!(
            parse_trusted_proxy_ips("127.0.0.1, ::1,127.0.0.1").unwrap(),
            vec![
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "::1".parse::<IpAddr>().unwrap()
            ]
        );
        assert!(parse_trusted_proxy_ips("127.0.0.1/8").is_err());
        assert!(parse_trusted_proxy_ips(" ").is_err());

        let mut config = Config {
            trusted_proxy_ips: vec!["127.0.0.1".parse().unwrap()],
            ..Config::default()
        };
        assert!(validate_security(&config).is_err());
        config.external_tls = true;
        assert!(validate_security(&config).is_ok());
    }

    #[test]
    fn oidc_private_ca_must_use_an_absolute_path() {
        let mut config = Config {
            oidc: Some(OidcSettings {
                provider_id: "keycloak".into(),
                issuer: "https://id.example".into(),
                client_id: "homekhelper".into(),
                redirect_uri: "https://home.example/callback".into(),
                client_secret_key: None,
                ca_certificate: Some(PathBuf::from("ca.pem")),
            }),
            ..Default::default()
        };
        assert!(validate_security(&config).is_err());
        config.oidc.as_mut().unwrap().ca_certificate =
            Some(PathBuf::from("/etc/homekhelper/oidc-ca.pem"));
        assert!(validate_security(&config).is_ok());
    }

    #[test]
    fn oidc_provider_requires_a_clean_https_issuer() {
        let mut config = Config {
            oidc_provider: Some(OidcProviderSettings {
                issuer: "http://home.example".into(),
            }),
            ..Default::default()
        };
        assert!(validate_security(&config).is_err());
        config.oidc_provider.as_mut().unwrap().issuer = "https://home.example/path".into();
        assert!(validate_security(&config).is_err());
        config.oidc_provider.as_mut().unwrap().issuer = "https://home.example".into();
        assert!(validate_security(&config).is_ok());
    }

    #[test]
    fn nodes_transport_private_ca_must_use_an_absolute_path() {
        let mut config = Config {
            nodes_transport_ca_certificate: Some(PathBuf::from("nodes-ca.pem")),
            ..Default::default()
        };
        assert!(validate_security(&config).is_err());
        config.nodes_transport_ca_certificate =
            Some(PathBuf::from("/etc/homekhelper/nodes-ca.pem"));
        assert!(validate_security(&config).is_ok());
    }

    #[test]
    fn passkey_origin_requires_a_clean_https_origin() {
        let mut config = Config {
            webauthn: Some(WebauthnSettings {
                rp_id: "home.example".into(),
                origin: "http://home.example".into(),
                rp_name: "HomeKhelper".into(),
            }),
            ..Default::default()
        };
        assert!(validate_security(&config).is_err());
        config.webauthn.as_mut().unwrap().origin = "https://home.example/app".into();
        assert!(validate_security(&config).is_err());
        config.webauthn.as_mut().unwrap().origin = "https://home.example".into();
        assert!(validate_security(&config).is_ok());
    }
}
