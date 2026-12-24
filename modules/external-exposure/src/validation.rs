//! Validation.

use super::*;

pub(crate) fn portable_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(crate) fn valid_hostname(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value.parse::<IpAddr>().is_err()
        && value.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes[0].is_ascii_alphanumeric()
                && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
}

pub fn validate(exposure: &ExternalExposure) -> Result<()> {
    if !portable_id(&exposure.id) || !portable_id(&exposure.publication_id) {
        bail!("external exposure identifier is invalid")
    }
    if !valid_hostname(&exposure.hostname) {
        bail!("external exposure hostname is invalid")
    }
    if exposure.external_port != 443 || exposure.proxy_port != 443 {
        bail!("external HTTPS exposures must forward TCP 443 to the proxy's TCP 443 listener")
    }
    let valid_public = match exposure.public_address {
        IpAddr::V4(ip) => {
            is_public_unicast_ipv4(ip)
                && exposure.proxy_address.is_ipv4()
                && is_private_unicast(exposure.proxy_address)
        }
        IpAddr::V6(ip) => {
            is_global_unicast_ipv6(ip)
                && exposure.proxy_address == exposure.public_address
                && exposure.vpn_bind_address.is_some_and(is_vpn_bind_address)
        }
    };
    if !valid_public {
        bail!("public DNS address must be a usable unicast address")
    }
    if exposure.public_address.is_ipv4() && !is_private_unicast(exposure.proxy_address) {
        bail!("IPv4 proxy address must be a private LAN address")
    }
    Ok(())
}

pub(crate) fn is_global_unicast_ipv6(address: std::net::Ipv6Addr) -> bool {
    let segments = address.segments();
    let non_global_special_purpose = (segments[0] == 0x2001
        && (segments[1] <= 0x01ff || segments[1] == 0x0db8)) // IETF assignments and documentation.
            || segments[0] == 0x2002 // Deprecated 6to4.
            || (segments[0] == 0x3fff && segments[1] <= 0x0fff) // Documentation.
            || segments[0] == 0x5f00 // SRv6 SIDs are not globally reachable.
            || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001)
            || (segments[0] == 0x0100
                && segments[1] == 0
                && segments[2] == 0
                && (segments[3] == 0 || segments[3] == 1));
    (address.segments()[0] & 0xe000) == 0x2000
        && !non_global_special_purpose
        && !address.is_loopback()
        && !address.is_unspecified()
        && !address.is_multicast()
        && !address.is_unicast_link_local()
        && !address.is_unique_local()
}

/// IPv4 ranges that are syntactically unicast but cannot serve as a public Internet endpoint.
/// The standard library classifies RFC 1918/private, loopback, link-local, multicast and
/// unspecified addresses, but does not cover all IANA special-purpose blocks.
pub fn is_public_unicast_ipv4(address: std::net::Ipv4Addr) -> bool {
    let value = u32::from(address);
    let in_prefix = |network: u32, prefix: u32| value >> (32 - prefix) == network >> (32 - prefix);
    const SPECIAL_PURPOSE: [(std::net::Ipv4Addr, u32); 10] = [
        (std::net::Ipv4Addr::new(0, 0, 0, 0), 8),
        (std::net::Ipv4Addr::new(100, 64, 0, 0), 10),
        (std::net::Ipv4Addr::new(192, 0, 0, 0), 24),
        (std::net::Ipv4Addr::new(192, 0, 2, 0), 24),
        (std::net::Ipv4Addr::new(192, 88, 99, 0), 24),
        (std::net::Ipv4Addr::new(198, 18, 0, 0), 15),
        (std::net::Ipv4Addr::new(198, 51, 100, 0), 24),
        (std::net::Ipv4Addr::new(203, 0, 113, 0), 24),
        (std::net::Ipv4Addr::new(224, 0, 0, 0), 4),
        (std::net::Ipv4Addr::new(240, 0, 0, 0), 4),
    ];
    !address.is_private()
        && !address.is_loopback()
        && !address.is_link_local()
        && !address.is_unspecified()
        && !address.is_multicast()
        && address != std::net::Ipv4Addr::BROADCAST
        && !SPECIAL_PURPOSE
            .into_iter()
            .any(|(network, prefix)| in_prefix(u32::from(network), prefix))
}

pub(crate) fn is_vpn_bind_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            (ip.is_private() || (ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1])))
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
        }
        IpAddr::V6(ip) => ip.is_unique_local(),
    }
}

pub(crate) fn publication_binding_matches(
    exposure: &ExternalExposure,
    publication: &Publication,
) -> Result<bool> {
    let bind_address = publication.bind_address.parse::<IpAddr>()?;
    let exact_external_bind = bind_address == exposure.proxy_address
        && (publication.mode != ExposureMode::VpnOnly || !exposure.public_address.is_ipv6());
    Ok(exact_external_bind
        || (exposure.public_address.is_ipv6()
            && publication.mode == ExposureMode::VpnOnly
            && exposure.vpn_bind_address == Some(bind_address)))
}

pub(crate) fn external_publication(
    exposure: &ExternalExposure,
    publication: &Publication,
) -> Publication {
    Publication {
        mode: ExposureMode::ExternalTls,
        bind_address: exposure.proxy_address.to_string(),
        ..publication.clone()
    }
}

pub(crate) fn is_private_unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => ip.is_private() && !ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_unique_local(),
    }
}

pub(crate) fn validate_matches(
    exposure: &ExternalExposure,
    publication: &Publication,
) -> Result<()> {
    validate(exposure)?;
    if publication.mode != ExposureMode::ExternalTls || publication.hostname != exposure.hostname {
        bail!("external exposure must match an ExternalTls publication with the same hostname")
    }
    if publication.bind_address.parse::<IpAddr>()? != exposure.proxy_address {
        bail!("proxy publication must bind on the exact approved receiving address")
    }
    Ok(())
}
