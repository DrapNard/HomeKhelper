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
        backup_app_volume_snapshots: false,
        docker_runtime: false,
        podman_runtime: false,
        zfs_runtime: false,
        lvm_runtime: false,
        smart_devices: Vec::new(),
        ups_target: None,
        nodes_enabled: false,
        nodes_transport_ca_certificate: None,
        nodes_consul_quorum: None,
        wireguard_runtime: false,
        openvpn_management_socket: None,
        kvm_runtime: false,
        macos_virtualization_runtime: false,
        apple_container_runtime: false,
        host_files_runtime: false,
        power_runtime: false,
        storage_format_runtime: false,
        storage_luks_runtime: false,
        caddy_runtime: false,
        traefik_runtime: false,
        dnsmasq_runtime: false,
        unbound_runtime: false,
        openvscode_runtime: false,
        openvscode: None,
        tailnet_policy: false,
        tailnet_status_command: None,
        oidc: None,
        oidc_provider: None,
        webauthn: None,
        plugin_builder_url: None,
        plugin_builder_catalog_url: None,
        plugin_builder_token_file: None,
        plugin_builder_ca_certificate: None,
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
        backup_app_volume_snapshots: false,
        docker_runtime: false,
        podman_runtime: false,
        zfs_runtime: false,
        lvm_runtime: false,
        smart_devices: Vec::new(),
        ups_target: None,
        nodes_enabled: false,
        nodes_transport_ca_certificate: None,
        nodes_consul_quorum: None,
        wireguard_runtime: false,
        openvpn_management_socket: None,
        kvm_runtime: false,
        macos_virtualization_runtime: false,
        apple_container_runtime: false,
        host_files_runtime: false,
        power_runtime: false,
        storage_format_runtime: false,
        storage_luks_runtime: false,
        caddy_runtime: false,
        traefik_runtime: false,
        dnsmasq_runtime: false,
        unbound_runtime: false,
        openvscode_runtime: false,
        openvscode: None,
        tailnet_policy: false,
        tailnet_status_command: None,
        oidc: None,
        oidc_provider: None,
        webauthn: None,
        plugin_builder_url: None,
        plugin_builder_catalog_url: None,
        plugin_builder_token_file: None,
        plugin_builder_ca_certificate: None,
    };
    assert!(validate_security(&config).is_err());
    config.external_tls = true;
    assert!(validate_security(&config).is_ok());
}

#[test]
fn openvscode_requires_a_fully_configured_separate_tls_origin() {
    let config = Config {
        openvscode_runtime: true,
        docker_runtime: true,
        privileged_socket: Some(PathBuf::from("/run/homekhelper/privileged.sock")),
        backup_app_volume_snapshots: false,
        ..Config::default()
    };
    let error = validate_security(&config).unwrap_err().to_string();
    assert!(error.contains("OpenVSCode runtime requires"));
    assert!(!Config::default().openvscode_runtime);
}

#[test]
fn privileged_socket_must_be_an_absolute_path() {
    let mut config = Config {
        privileged_socket: Some(PathBuf::from("run/helper.sock")),
        backup_app_volume_snapshots: false,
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
    let configured = Config {
        tailnet_policy: true,
        ..Config::default()
    };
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
fn storage_luks_runtime_requires_the_privileged_helper() {
    let mut config = Config {
        storage_luks_runtime: true,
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
fn app_volume_backup_snapshots_are_opt_in_and_require_the_linux_helper() {
    assert!(!Config::default().backup_app_volume_snapshots);
    let mut config = Config {
        backup_app_volume_snapshots: true,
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
    config.nodes_transport_ca_certificate = Some(PathBuf::from("/etc/homekhelper/nodes-ca.pem"));
    assert!(validate_security(&config).is_ok());
}

#[test]
fn consul_quorum_observer_requires_complete_explicit_trust_settings() {
    let settings = NodesConsulQuorumSettings {
        api_origin: "https://consul.home.example:8501".into(),
        key_prefix: "homekhelper/authority/v1".into(),
        bearer_secret_key: "consul-token".into(),
        cluster_id: "home-cluster".into(),
        local_node_id: "node-a".into(),
        authority_public_key: "a".repeat(64),
        trusted_membership_public_key: "b".repeat(64),
        membership_anchor_file: PathBuf::from("/etc/homekhelper/consul-membership.json"),
        initial_authority_epoch: 1,
    };
    assert!(validate_nodes_consul_quorum_settings(&settings).is_ok());

    let mut config = Config {
        nodes_consul_quorum: Some(settings.clone()),
        ..Default::default()
    };
    assert!(validate_security(&config).is_err());
    config.nodes_enabled = true;
    assert!(validate_security(&config).is_ok());

    let mut invalid = settings.clone();
    invalid.api_origin = "http://consul.home.example:8500".into();
    assert!(validate_nodes_consul_quorum_settings(&invalid).is_err());
    invalid = settings.clone();
    invalid.membership_anchor_file = PathBuf::from("relative-anchor.json");
    assert!(validate_nodes_consul_quorum_settings(&invalid).is_err());
    invalid = settings;
    invalid.authority_public_key = "not-a-key".into();
    assert!(validate_nodes_consul_quorum_settings(&invalid).is_err());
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

#[test]
fn plugin_builder_requires_local_pinning_and_https() {
    let mut config = Config {
        plugin_builder_url: Some("https://builder.example/api/v1/plugins/build".into()),
        plugin_builder_catalog_url: Some("https://raw.githubusercontent.com/owner/repo/0123456789abcdef0123456789abcdef01234567/catalog/index.json".into()),
        plugin_builder_token_file: Some(PathBuf::from("/etc/homekhelper/builder.token")),
        privileged_socket: Some(PathBuf::from("/run/homekhelper/privileged.sock")),
        backup_app_volume_snapshots: false,
        ..Config::default()
    };
    assert!(validate_security(&config).is_ok());

    config.plugin_builder_token_file = None;
    assert!(validate_security(&config).is_err());
    config.plugin_builder_token_file = Some(PathBuf::from("relative.token"));
    assert!(validate_security(&config).is_err());
    config.plugin_builder_token_file = Some(PathBuf::from("/etc/homekhelper/builder.token"));

    config.plugin_builder_url = Some("http://builder.example/api/v1/plugins/build".into());
    assert!(validate_security(&config).is_err());
    config.plugin_builder_url = Some("https://user:pass@builder.example/build".into());
    assert!(validate_security(&config).is_err());
    config.plugin_builder_url = Some("https://builder.example/build?token=secret".into());
    assert!(validate_security(&config).is_err());
    config.plugin_builder_url = None;
    assert!(validate_security(&config).is_err());

    config.plugin_builder_url = Some("https://builder.example/api/v1/plugins/build".into());
    config.plugin_builder_catalog_url =
        Some("https://raw.githubusercontent.com/owner/repo/main/catalog/index.json".into());
    assert!(validate_security(&config).is_err());
    config.plugin_builder_catalog_url =
        Some("https://github.com/owner/repo/releases/latest".into());
    assert!(validate_security(&config).is_err());
}
