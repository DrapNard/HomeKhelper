use super::*;
use std::net::SocketAddr;
use tokio::task::JoinHandle;

fn config() -> PcpConfig {
    // Loopback-only local test setup; production config rejects loopback.
    PcpConfig {
        gateway: Ipv4Addr::LOCALHOST,
        client: Ipv4Addr::LOCALHOST,
        owner_id: "test-owner".into(),
    }
}

fn forward(id: &str) -> PortForward {
    PortForward {
        exposure_id: id.into(),
        protocol: TransportProtocol::Tcp,
        public_address: "8.8.8.8".parse().unwrap(),
        external_port: 443,
        internal_address: Ipv4Addr::LOCALHOST.into(),
        internal_port: 443,
    }
}

fn response_for(
    request: &[u8; REQUEST_LEN],
    public_address: Ipv4Addr,
    lifetime_seconds: u32,
) -> [u8; RESPONSE_LEN] {
    let mut response = [0u8; RESPONSE_LEN];
    response[0] = PCP_VERSION;
    response[1] = 0x80 | PCP_MAP_OPCODE;
    response[4..8].copy_from_slice(&lifetime_seconds.to_be_bytes());
    response[24..36].copy_from_slice(&request[24..36]);
    response[36] = request[36];
    response[40..42].copy_from_slice(&request[40..42]);
    response[42..44].copy_from_slice(&request[42..44]);
    response[44..60].copy_from_slice(&ipv4_mapped(public_address));
    response
}

async fn fake_gateway(expected_packets: usize) -> (SocketAddr, JoinHandle<Vec<[u8; REQUEST_LEN]>>) {
    fake_gateway_with_response_address(expected_packets, None).await
}

async fn fake_gateway_with_response_address(
    expected_packets: usize,
    response_address: Option<Ipv4Addr>,
) -> (SocketAddr, JoinHandle<Vec<[u8; REQUEST_LEN]>>) {
    let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = gateway.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..expected_packets {
            let mut request = [0u8; REQUEST_LEN];
            let (length, peer) = gateway.recv_from(&mut request).await.unwrap();
            assert_eq!(length, REQUEST_LEN);
            requests.push(request);
            let mut response = [0u8; RESPONSE_LEN];
            response[0] = PCP_VERSION;
            response[1] = 0x80 | PCP_MAP_OPCODE;
            response[4..8].copy_from_slice(&request[4..8]);
            response[24..36].copy_from_slice(&request[24..36]);
            response[36] = request[36];
            response[40..42].copy_from_slice(&request[40..42]);
            response[42..44].copy_from_slice(&request[42..44]);
            response[44..60].copy_from_slice(&ipv4_mapped(response_address.unwrap_or_else(|| {
                Ipv4Addr::new(request[56], request[57], request[58], request[59])
            })));
            gateway.send_to(&response, peer).await.unwrap();
        }
        requests
    });
    (address, worker)
}

#[tokio::test]
async fn loopback_gateway_receives_prepare_apply_disable_and_compensate_requests() {
    let (address, gateway) = fake_gateway(5).await;
    let provider = PcpNatProvider::for_loopback_test(
        config(),
        StateStore::open(":memory:").unwrap(),
        address.port(),
    );
    provider.prepare(&[forward("media")]).unwrap();
    provider.apply(vec![forward("media")]).await.unwrap();
    provider.apply(vec![forward("media")]).await.unwrap();
    provider.disable(Vec::new()).await.unwrap();
    provider.compensate(vec![forward("media")]).await.unwrap();
    provider.apply(Vec::new()).await.unwrap();
    let packets = gateway.await.unwrap();
    assert_eq!(packets.len(), 5);
    assert!(packets.iter().all(|packet| {
        packet[0] == PCP_VERSION
            && packet[1] == PCP_MAP_OPCODE
            && packet[36] == 6
            && packet[40..44] == [1, 187, 1, 187]
    }));
    assert_eq!(&packets[0][4..8], &LEASE_SECONDS.to_be_bytes());
    assert_eq!(&packets[1][4..8], &LEASE_SECONDS.to_be_bytes());
    assert_eq!(&packets[2][4..8], &0u32.to_be_bytes());
    assert_eq!(&packets[3][4..8], &LEASE_SECONDS.to_be_bytes());
    assert_eq!(&packets[4][4..8], &0u32.to_be_bytes());
    assert_eq!(&packets[0][24..36], &packets[1][24..36]);
    assert_eq!(&packets[0][24..36], &packets[2][24..36]);
    assert_eq!(&packets[0][24..36], &packets[3][24..36]);
    assert_eq!(&packets[0][24..36], &packets[4][24..36]);
}

#[tokio::test]
async fn scoped_renewal_changes_only_the_selected_mapping() {
    let (address, gateway) = fake_gateway(1).await;
    let state = StateStore::open(":memory:").unwrap();
    let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());
    let expiry = unix_time_seconds().saturating_add(u64::from(LEASE_SECONDS));
    provider
        .store_active(&BTreeSet::from(["media".to_owned(), "photos".to_owned()]))
        .unwrap();
    provider
        .store_lease_records(&std::collections::BTreeMap::from([
            (
                "media".to_owned(),
                PcpLeaseRecord {
                    expires_at_unix: Some(expiry),
                    renewal_pending: false,
                },
            ),
            (
                "photos".to_owned(),
                PcpLeaseRecord {
                    expires_at_unix: Some(expiry),
                    renewal_pending: false,
                },
            ),
        ]))
        .unwrap();

    provider.renew_one(forward("media")).await.unwrap();

    let packets = gateway.await.unwrap();
    assert_eq!(
        packets.len(),
        1,
        "one mapping renewal sends one MAP request"
    );
    assert_eq!(packets[0][1], PCP_MAP_OPCODE);
    assert_eq!(&packets[0][4..8], &LEASE_SECONDS.to_be_bytes());
    assert_eq!(
        provider.active_exposures().unwrap(),
        BTreeSet::from(["media".to_owned(), "photos".to_owned()]),
        "scoped renewal must not reconcile away unrelated mappings"
    );
    assert_eq!(provider.lease_status().unwrap().len(), 2);
}

#[test]
fn orphan_lease_state_fails_closed_instead_of_disappearing_from_status() {
    let state = StateStore::open(":memory:").unwrap();
    let provider = PcpNatProvider::for_loopback_test(config(), state, 5351);
    provider
        .store_active(&BTreeSet::from(["media".to_owned()]))
        .unwrap();
    provider
        .store_lease_records(&std::collections::BTreeMap::from([(
            "stale-router-mapping".to_owned(),
            PcpLeaseRecord {
                expires_at_unix: Some(unix_time_seconds().saturating_add(600)),
                renewal_pending: false,
            },
        )]))
        .unwrap();

    let error = provider.lease_status().unwrap_err();
    assert!(
        error
            .to_string()
            .contains("outside the managed mapping inventory")
    );
}

#[tokio::test]
async fn manual_apply_reconciles_an_ambiguous_lease_back_to_active() {
    let (address, gateway) = fake_gateway(1).await;
    let state = StateStore::open(":memory:").unwrap();
    let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());
    provider
        .store_active(&BTreeSet::from(["media".to_owned()]))
        .unwrap();
    provider
        .store_lease_records(&std::collections::BTreeMap::from([(
            "media".to_owned(),
            PcpLeaseRecord {
                expires_at_unix: Some(unix_time_seconds().saturating_add(3_600)),
                renewal_pending: true,
            },
        )]))
        .unwrap();
    assert_eq!(
        provider.lease_status().unwrap()[0].state,
        NatLeaseState::ExpiryUnknown
    );

    provider.apply(vec![forward("media")]).await.unwrap();

    let packets = gateway.await.unwrap();
    assert_eq!(packets.len(), 1);
    assert_eq!(
        provider.lease_status().unwrap()[0].state,
        NatLeaseState::Active
    );
    assert!(provider.lease_status().unwrap()[0].expires_at_unix.unwrap() > unix_time_seconds());
}

#[tokio::test]
async fn invalid_mapping_is_rejected_before_any_gateway_request() {
    let (address, gateway) = fake_gateway(0).await;
    let provider = PcpNatProvider::for_loopback_test(
        config(),
        StateStore::open(":memory:").unwrap(),
        address.port(),
    );
    let mut invalid = forward("unsafe/id");
    assert!(provider.apply(vec![invalid.clone()]).await.is_err());
    invalid = forward("valid");
    invalid.external_port = 8443;
    assert!(provider.apply(vec![invalid]).await.is_err());
    invalid = forward("private-public-address");
    invalid.public_address = "192.168.1.10".parse().unwrap();
    assert!(provider.apply(vec![invalid]).await.is_err());
    invalid = forward("shared-address-space");
    invalid.public_address = "100.64.1.2".parse().unwrap();
    assert!(provider.apply(vec![invalid]).await.is_err());
    invalid = forward("documentation-address");
    invalid.public_address = "203.0.113.10".parse().unwrap();
    assert!(provider.apply(vec![invalid]).await.is_err());
    let excessive = (0..=MAX_MANAGED_MAPPINGS)
        .map(|index| forward(&format!("exposure-{index}")))
        .collect::<Vec<_>>();
    assert!(provider.prepare(&excessive).is_err());
    gateway.await.unwrap();
}

#[tokio::test]
async fn mismatched_gateway_address_is_rejected_and_mapping_is_deleted() {
    let (address, gateway) =
        fake_gateway_with_response_address(2, Some(Ipv4Addr::new(198, 51, 100, 23))).await;
    let state = StateStore::open(":memory:").unwrap();
    let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());

    let error = provider.apply(vec![forward("media")]).await.unwrap_err();

    assert!(error.to_string().contains("different public address"));
    let packets = gateway.await.unwrap();
    assert_eq!(&packets[0][4..8], &LEASE_SECONDS.to_be_bytes());
    assert_eq!(&packets[1][4..8], &0u32.to_be_bytes());
    assert_eq!(&packets[0][24..36], &packets[1][24..36]);
    assert_eq!(
        &packets[0][44..60],
        &ipv4_mapped("8.8.8.8".parse().unwrap())
    );
    assert_eq!(&packets[1][44..60], &[0; 16]);
    assert_eq!(
        provider.active_exposures().unwrap(),
        BTreeSet::from(["media".to_owned()]),
        "keep a reconciliation record so a later apply retries cleanup"
    );
}

#[tokio::test]
async fn lost_map_reply_retries_idempotently_without_deleting_the_mapping() {
    let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = gateway.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let mut requests = Vec::new();
        for index in 0..2 {
            let mut request = [0u8; REQUEST_LEN];
            let (length, peer) = gateway.recv_from(&mut request).await.unwrap();
            assert_eq!(length, REQUEST_LEN);
            requests.push(request);
            if index == 1 {
                let response = response_for(&request, "8.8.8.8".parse().unwrap(), LEASE_SECONDS);
                gateway.send_to(&response, peer).await.unwrap();
            }
        }
        requests
    });
    let state = StateStore::open(":memory:").unwrap();
    let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());

    provider.apply(vec![forward("media")]).await.unwrap();

    let requests = worker.await.unwrap();
    assert_eq!(requests[0], requests[1]);
    assert_eq!(&requests[0][4..8], &LEASE_SECONDS.to_be_bytes());
    assert_eq!(
        provider.active_exposures().unwrap(),
        BTreeSet::from(["media".into()])
    );
    assert_eq!(
        provider.lease_status().unwrap()[0].state,
        NatLeaseState::Active,
        "a successful idempotent retry records the acknowledged lease"
    );
}

#[tokio::test]
async fn ambiguous_map_timeout_keeps_reconciliation_state_without_sending_delete() {
    let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = gateway.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..MAX_REQUEST_ATTEMPTS {
            let mut request = [0u8; REQUEST_LEN];
            let (length, _) = gateway.recv_from(&mut request).await.unwrap();
            assert_eq!(length, REQUEST_LEN);
            requests.push(request);
        }
        requests
    });
    let state = StateStore::open(":memory:").unwrap();
    let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());
    let previously_confirmed_expiration = unix_time_seconds().saturating_add(3_600);
    provider
        .store_active(&BTreeSet::from(["media".to_owned()]))
        .unwrap();
    provider
        .store_lease_records(&std::collections::BTreeMap::from([(
            "media".to_owned(),
            PcpLeaseRecord {
                expires_at_unix: Some(previously_confirmed_expiration),
                renewal_pending: false,
            },
        )]))
        .unwrap();

    let error = provider.apply(vec![forward("media")]).await.unwrap_err();

    assert!(error.to_string().contains("timed out"));
    let requests = worker.await.unwrap();
    assert_eq!(requests.len(), MAX_REQUEST_ATTEMPTS);
    assert!(requests.iter().all(|request| request[1] == PCP_MAP_OPCODE));
    assert!(requests.iter().all(|request| {
        request[24..36] == requests[0][24..36] && request[4..8] == LEASE_SECONDS.to_be_bytes()
    }));
    assert_eq!(
        provider.active_exposures().unwrap(),
        BTreeSet::from(["media".into()])
    );
    assert_eq!(
        provider.lease_status().unwrap()[0].state,
        NatLeaseState::ExpiryUnknown,
        "a lost acknowledgement must never leave an apparently valid old expiry"
    );
    assert_eq!(
        provider.lease_status().unwrap()[0].expires_at_unix,
        Some(previously_confirmed_expiration),
        "retain the last confirmed expiry as history while marking it unknown"
    );
}

#[tokio::test]
async fn lost_delete_reply_retries_and_clears_only_after_confirmed_delete() {
    let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = gateway.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let mut requests = Vec::new();
        for index in 0..2 {
            let mut request = [0u8; REQUEST_LEN];
            let (length, peer) = gateway.recv_from(&mut request).await.unwrap();
            assert_eq!(length, REQUEST_LEN);
            requests.push(request);
            if index == 1 {
                let response = response_for(&request, Ipv4Addr::UNSPECIFIED, 0);
                gateway.send_to(&response, peer).await.unwrap();
            }
        }
        requests
    });
    let state = StateStore::open(":memory:").unwrap();
    let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());
    provider
        .store_active(&BTreeSet::from(["media".into()]))
        .unwrap();

    provider.apply(Vec::new()).await.unwrap();

    let requests = worker.await.unwrap();
    assert_eq!(requests[0], requests[1]);
    assert!(
        requests
            .iter()
            .all(|request| { request[1] == PCP_MAP_OPCODE && request[4..8] == 0u32.to_be_bytes() })
    );
    assert!(provider.active_exposures().unwrap().is_empty());
}

#[tokio::test]
async fn an_expired_gateway_lease_can_be_renewed_with_its_stable_nonce() {
    let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = gateway.local_addr().unwrap();
    let worker = tokio::spawn(async move {
        let mut requests = Vec::new();
        for index in 0..2 {
            let mut request = [0u8; REQUEST_LEN];
            let (length, peer) = gateway.recv_from(&mut request).await.unwrap();
            assert_eq!(length, REQUEST_LEN);
            requests.push(request);
            let lifetime = if index == 0 { 2 } else { LEASE_SECONDS };
            let response = response_for(&request, "8.8.8.8".parse().unwrap(), lifetime);
            gateway.send_to(&response, peer).await.unwrap();
        }
        requests
    });
    let state = StateStore::open(":memory:").unwrap();
    let provider = PcpNatProvider::for_loopback_test(config(), state, address.port());

    provider.apply(vec![forward("media")]).await.unwrap();
    let first_status = provider.lease_status().unwrap();
    assert_eq!(first_status.len(), 1);
    assert_eq!(first_status[0].exposure_id, "media");
    assert_eq!(first_status[0].state, NatLeaseState::Active);
    let first_expiration = first_status[0].expires_at_unix.unwrap();
    // Set a stale confirmed expiry directly so this exercises renewal after expiry without
    // a wall-clock sleep or timing-sensitive test behavior.
    provider
        .store_lease_records(&std::collections::BTreeMap::from([(
            "media".to_owned(),
            PcpLeaseRecord {
                expires_at_unix: Some(unix_time_seconds().saturating_sub(1)),
                renewal_pending: false,
            },
        )]))
        .unwrap();
    assert_eq!(
        provider.lease_status().unwrap()[0].state,
        NatLeaseState::RenewalRequired
    );
    provider.apply(vec![forward("media")]).await.unwrap();
    let renewed_status = provider.lease_status().unwrap();
    assert_eq!(renewed_status[0].state, NatLeaseState::Active);
    assert!(renewed_status[0].expires_at_unix.unwrap() > first_expiration);

    let requests = worker.await.unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0][24..36], requests[1][24..36]);
    assert!(
        requests
            .iter()
            .all(|request| request[4..8] == LEASE_SECONDS.to_be_bytes())
    );
    assert_eq!(
        provider.active_exposures().unwrap(),
        BTreeSet::from(["media".into()])
    );
}

#[test]
fn response_nonce_protocol_and_lifetime_are_checked() {
    let mut response = [0u8; RESPONSE_LEN];
    response[0] = PCP_VERSION;
    response[1] = 0x80 | PCP_MAP_OPCODE;
    response[4..8].copy_from_slice(&LEASE_SECONDS.to_be_bytes());
    response[24..36].copy_from_slice(&[7; 12]);
    response[36] = 6;
    response[40..42].copy_from_slice(&443u16.to_be_bytes());
    response[42..44].copy_from_slice(&443u16.to_be_bytes());
    response[44..60].copy_from_slice(&ipv4_mapped("8.8.8.8".parse().unwrap()));
    assert!(validate_response(&response, [7; 12], "8.8.8.8".parse().unwrap(), false).is_ok());
    assert!(validate_response(&response, [8; 12], "8.8.8.8".parse().unwrap(), false).is_err());
    assert!(validate_response(&response, [7; 12], "8.8.4.4".parse().unwrap(), false).is_err());
    response[4..8].copy_from_slice(&(LEASE_SECONDS + 1).to_be_bytes());
    assert!(validate_response(&response, [7; 12], "8.8.8.8".parse().unwrap(), false).is_err());
}

#[test]
fn config_rejects_non_private_and_ambiguous_addresses() {
    assert!(
        PcpConfig::new(
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(192, 168, 1, 2),
            "owner".into()
        )
        .is_err()
    );
    assert!(
        PcpConfig::new(
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            "owner".into()
        )
        .is_err()
    );
}
