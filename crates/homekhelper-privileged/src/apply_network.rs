//! Apply network.

use super::*;

/// Apply the generated Caddy include with the same atomic replacement and rollback discipline as
/// shares. It is deliberately separate from `ApplyShares`: enabling a reverse proxy must never
/// make Samba, NFS, or WebDAV configuration mutable as a side effect.
pub fn validate_external_firewall_bindings(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    if bindings.len() > 128 {
        bail!("external firewall binding limit exceeded")
    }
    let mut exposure_ids = BTreeSet::new();
    for binding in bindings {
        if !portable_identifier(&binding.exposure_id) || binding.port != 443 {
            bail!("external firewall binding identity or port is invalid")
        }
        let allowed_address = match binding.address {
            IpAddr::V4(address) => address.is_private(),
            IpAddr::V6(address) => address.is_unique_local() || is_global_unicast_ipv6(address),
        };
        if !allowed_address || binding.address.is_loopback() || binding.address.is_unspecified() {
            bail!(
                "external firewall binding address must be a private LAN address or exact global IPv6 unicast address"
            )
        }
        if !exposure_ids.insert(binding.exposure_id.as_str()) {
            bail!("external firewall exposure IDs must be unique")
        }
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

pub fn apply_external_firewall(
    bindings: &[ExternalFirewallBinding],
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_external_firewall_bindings(bindings)?;
    actions.apply_external_firewall(bindings)
}

pub fn check_external_firewall(
    bindings: &[ExternalFirewallBinding],
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_external_firewall_bindings(bindings)?;
    actions.check_external_firewall(bindings)
}

pub fn apply_external_nftables(
    bindings: &[ExternalFirewallBinding],
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_external_firewall_bindings(bindings)?;
    actions.apply_external_nftables(bindings)
}

pub fn check_external_nftables(
    bindings: &[ExternalFirewallBinding],
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_external_firewall_bindings(bindings)?;
    actions.check_external_nftables(bindings)
}

pub fn apply_caddy(
    publications: &[CaddyPublication],
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    for publication in publications {
        validate_caddy_publication(publication)?;
    }
    let mut ordered = publications.to_vec();
    ordered.sort_by(|left, right| left.id.cmp(&right.id));
    if ordered.windows(2).any(|pair| pair[0].id == pair[1].id) {
        bail!("Caddy publication identifiers must be unique")
    }
    verify_caddy_include(paths)?;
    let content = render_caddy(&ordered);
    if !file_needs_update(&RenderedFile {
        target: paths.caddy_include.clone(),
        content: content.clone(),
    })? {
        // The helper may previously have written this exact include under a restrictive
        // service umask. Keeping the content avoids an unnecessary reload, but Caddy still
        // needs to be able to read the generated file.
        return set_caddy_include_readable(&paths.caddy_include);
    }
    let temporary = temporary_path(&paths.caddy_include)?;
    write_file_atomic(&temporary, content.as_bytes())?;
    let validation = actions.validate_caddy(&temporary);
    let _ = fs::remove_file(&temporary);
    validation?;
    let backup = backup_file(&paths.caddy_include, &paths.backup_directory)?;
    if let Err(error) = write_caddy_include(&paths.caddy_include, content.as_bytes()) {
        let _ = restore_backups(&[(paths.caddy_include.clone(), backup)]);
        return Err(error);
    }
    if let Err(error) = actions.reload_caddy() {
        restore_backups(&[(paths.caddy_include.clone(), backup)])
            .context("restore Caddy include after failed reload")?;
        set_caddy_include_readable(&paths.caddy_include)?;
        actions
            .reload_caddy()
            .context("reload Caddy after restored configuration")?;
        return Err(error);
    }
    Ok(())
}

/// Apply a Traefik *dynamic* configuration.  Traefik's listeners are deliberately static
/// configuration: this provider cannot create a public listener.  Before writing, the helper
/// verifies that the administrator's static file references the exact dynamic file and contains
/// every requested bind address.  This prevents a dynamic route from silently widening a
/// VPN-only publication onto a catch-all entrypoint.
pub fn apply_traefik(
    publications: &[CaddyPublication],
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    for publication in publications {
        validate_caddy_publication(publication)?;
    }
    let mut ordered = publications.to_vec();
    ordered.sort_by(|left, right| left.id.cmp(&right.id));
    if ordered.windows(2).any(|pair| pair[0].id == pair[1].id) {
        bail!("Traefik publication identifiers must be unique")
    }
    verify_traefik_static(&ordered, paths)?;
    let content = render_traefik(&ordered);
    let file = RenderedFile {
        target: paths.traefik_dynamic.clone(),
        content: content.clone(),
    };
    if !file_needs_update(&file)? {
        return Ok(());
    }
    // Traefik's CLI check-config validates its static install configuration; it does not
    // validate a dynamic routers/services document passed as --configFile. Dynamic YAML here is
    // generated exclusively from the typed, validated publication fields above. Validate the
    // administrator-owned static config before publishing the new dynamic document. The real
    // file-provider load is exercised by the runtime acceptance gate.
    actions.validate_traefik(&paths.traefik_main)?;
    let backup = backup_file(&paths.traefik_dynamic, &paths.backup_directory)?;
    if let Err(error) = write_file_atomic(&paths.traefik_dynamic, content.as_bytes()) {
        let _ = restore_backups(&[(paths.traefik_dynamic.clone(), backup)]);
        return Err(error);
    }
    if let Err(error) = actions.reload_traefik() {
        restore_backups(&[(paths.traefik_dynamic.clone(), backup)])
            .context("restore Traefik configuration after failed reload")?;
        actions
            .reload_traefik()
            .context("reload Traefik after restored configuration")?;
        return Err(error);
    }
    Ok(())
}

/// Apply only the generated dnsmasq include. The base resolver configuration stays
/// administrator-owned, so enabling this provider cannot silently take over port 53 or alter
/// upstream DNS. A failed reload restores both the include and the previously live service.
pub fn apply_dnsmasq(
    records: &[DnsmasqRecord],
    filter_rules: &[DnsmasqFilterRule],
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_dnsmasq_state(records, filter_rules)?;
    verify_dnsmasq_include(paths)?;
    let content = render_dnsmasq(records, filter_rules)?;
    let file = RenderedFile {
        target: paths.dnsmasq_include.clone(),
        content: content.clone(),
    };
    if !file_needs_update(&file)? {
        return Ok(());
    }

    let temporary = temporary_path(&paths.dnsmasq_include)?;
    write_file_atomic(&temporary, content.as_bytes())?;
    let validation = actions.validate_dnsmasq(&temporary);
    let _ = fs::remove_file(&temporary);
    validation?;

    let backup = backup_file(&paths.dnsmasq_include, &paths.backup_directory)?;
    if let Err(error) = write_file_atomic(&paths.dnsmasq_include, content.as_bytes()) {
        let _ = restore_backups(&[(paths.dnsmasq_include.clone(), backup)]);
        return Err(error);
    }
    if let Err(error) = actions.reload_dnsmasq() {
        restore_backups(&[(paths.dnsmasq_include.clone(), backup)])
            .context("restore dnsmasq include after failed reload")?;
        actions
            .reload_dnsmasq()
            .context("reload dnsmasq after restored configuration")?;
        return Err(error);
    }
    Ok(())
}

/// Apply only the generated Unbound include. The base configuration, listener addresses, access
/// controls, root hints and DNSSEC policy remain administrator-owned. As with dnsmasq, an apply
/// is rejected until the administrator explicitly includes this file, and a failed reload puts
/// the prior include back before retrying the service.
pub fn apply_unbound(
    records: &[UnboundRecord],
    filter_rules: &[UnboundFilterRule],
    forward_zones: &[UnboundForwardZone],
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_unbound_state(records, filter_rules, forward_zones)?;
    verify_unbound_include(paths)?;
    let content = render_unbound(records, filter_rules, forward_zones)?;
    let file = RenderedFile {
        target: paths.unbound_include.clone(),
        content: content.clone(),
    };
    if !file_needs_update(&file)? {
        return Ok(());
    }
    let temporary = temporary_path(&paths.unbound_include)?;
    write_file_atomic(&temporary, content.as_bytes())?;
    let validation = actions.validate_unbound(&temporary);
    let _ = fs::remove_file(&temporary);
    validation?;

    let backup = backup_file(&paths.unbound_include, &paths.backup_directory)?;
    if let Err(error) = write_file_atomic(&paths.unbound_include, content.as_bytes()) {
        let _ = restore_backups(&[(paths.unbound_include.clone(), backup)]);
        return Err(error);
    }
    if let Err(error) = actions.reload_unbound() {
        restore_backups(&[(paths.unbound_include.clone(), backup)])
            .context("restore Unbound include after failed reload")?;
        actions
            .reload_unbound()
            .context("reload Unbound after restored configuration")?;
        return Err(error);
    }
    Ok(())
}

pub(crate) fn valid_unbound_domain(value: &str) -> bool {
    valid_dnsmasq_domain(value)
}

pub(crate) fn validate_unbound_state(
    records: &[UnboundRecord],
    rules: &[UnboundFilterRule],
    forward_zones: &[UnboundForwardZone],
) -> Result<()> {
    if records.len() > 4096 || rules.len() > 65_536 || forward_zones.len() > 256 {
        bail!("Unbound state exceeds provider limits")
    }
    let mut names = BTreeSet::new();
    for record in records {
        if !valid_unbound_domain(&record.name) || record.value.len() > 1024 {
            bail!("Unbound record is invalid")
        }
        match record.record_type {
            UnboundRecordType::A => {
                if !matches!(record.value.parse::<IpAddr>(), Ok(IpAddr::V4(_))) {
                    bail!("Unbound A record must contain an IPv4 address")
                }
            }
            UnboundRecordType::Aaaa => {
                if !matches!(record.value.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
                    bail!("Unbound AAAA record must contain an IPv6 address")
                }
            }
            UnboundRecordType::Cname => {
                if !valid_unbound_domain(&record.value) {
                    bail!("Unbound CNAME target is invalid")
                }
            }
            UnboundRecordType::Txt => {
                if record.value.is_empty()
                    || record.value.contains('\0')
                    || record.value.contains('\n')
                    || record.value.contains('\r')
                {
                    bail!("Unbound TXT record is invalid")
                }
            }
        }
        if !names.insert((record.name.as_str(), &record.record_type)) {
            bail!("Unbound record name and type must be unique")
        }
    }
    let mut domains = BTreeSet::new();
    for rule in rules {
        if !valid_unbound_domain(&rule.domain) || !domains.insert(rule.domain.as_str()) {
            bail!("Unbound filter rule is invalid or duplicated")
        }
    }
    for zone in forward_zones {
        if !valid_unbound_domain(&zone.domain)
            || zone.resolvers.is_empty()
            || zone.resolvers.len() > 8
            || zone.resolvers.iter().any(IpAddr::is_unspecified)
            || !domains.insert(zone.domain.as_str())
        {
            bail!("Unbound forward zone is invalid or conflicts with another zone")
        }
        let unique: BTreeSet<_> = zone.resolvers.iter().collect();
        if unique.len() != zone.resolvers.len() {
            bail!("Unbound forward zone resolvers must be unique")
        }
    }
    Ok(())
}

pub(crate) fn render_unbound(
    records: &[UnboundRecord],
    rules: &[UnboundFilterRule],
    forward_zones: &[UnboundForwardZone],
) -> Result<String> {
    validate_unbound_state(records, rules, forward_zones)?;
    let mut records = records.to_vec();
    records.sort_by(|left, right| {
        (&left.name, &left.record_type, &left.value).cmp(&(
            &right.name,
            &right.record_type,
            &right.value,
        ))
    });
    let mut rules = rules.to_vec();
    rules.sort_by(|left, right| left.domain.cmp(&right.domain));
    let mut zones = forward_zones.to_vec();
    zones.sort_by(|left, right| left.domain.cmp(&right.domain));

    let mut output = String::from("# Managed by HomeKhelper. Do not edit.\nserver:\n");
    for record in records {
        // The owner name is an FQDN, but record data is type-specific. Appending a dot to the
        // complete presentation would turn an IPv4 address into `192.0.2.56.`, which Unbound
        // correctly rejects. CNAME targets are DNS names and therefore need their own FQDN dot.
        let value = match record.record_type {
            UnboundRecordType::A => format!("{}. IN A {}", record.name, record.value),
            UnboundRecordType::Aaaa => format!("{}. IN AAAA {}", record.name, record.value),
            UnboundRecordType::Cname => {
                format!("{}. IN CNAME {}.", record.name, record.value)
            }
            UnboundRecordType::Txt => format!(
                "{}. IN TXT \"{}\"",
                record.name,
                record.value.replace('\\', "\\\\").replace('\"', "\\\"")
            ),
        };
        output.push_str(&format!("  local-data: \"{value}\"\n"));
    }
    for rule in rules.into_iter().filter(|rule| !rule.allow) {
        output.push_str(&format!(
            "  local-zone: \"{}.\" always_nxdomain\n",
            rule.domain
        ));
    }
    for zone in zones {
        output.push_str("forward-zone:\n");
        output.push_str(&format!(
            "  name: \"{}.\"\n  forward-first: no\n",
            zone.domain
        ));
        for resolver in zone.resolvers {
            output.push_str(&format!("  forward-addr: {}\n", resolver));
        }
    }
    Ok(output)
}

pub(crate) fn verify_unbound_include(paths: &HelperPaths) -> Result<()> {
    let main = fs::read_to_string(&paths.unbound_main).with_context(|| {
        format!(
            "read administrator-owned Unbound configuration {}",
            paths.unbound_main.display()
        )
    })?;
    let include = paths.unbound_include.to_string_lossy();
    let configured = main.lines().map(str::trim).any(|line| {
        if line.starts_with('#') {
            return false;
        }
        line.strip_prefix("include:")
            .is_some_and(|value| value.trim().trim_matches('\"').trim_matches('\'') == include)
    });
    if !configured {
        bail!(
            "administrator-owned Unbound configuration does not explicitly include the HomeKhelper file"
        )
    }
    Ok(())
}

pub(crate) fn valid_dnsmasq_domain(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

pub(crate) fn validate_dnsmasq_state(
    records: &[DnsmasqRecord],
    rules: &[DnsmasqFilterRule],
) -> Result<()> {
    if records.len() > 4096 || rules.len() > 65_536 {
        bail!("dnsmasq state exceeds provider limits")
    }
    let mut names = BTreeSet::new();
    for record in records {
        if !valid_dnsmasq_domain(&record.name) || record.value.len() > 1024 {
            bail!("dnsmasq record is invalid")
        }
        match record.record_type {
            DnsmasqRecordType::A => {
                if !matches!(record.value.parse::<IpAddr>(), Ok(IpAddr::V4(_))) {
                    bail!("dnsmasq A record must contain an IPv4 address")
                }
            }
            DnsmasqRecordType::Aaaa => {
                if !matches!(record.value.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
                    bail!("dnsmasq AAAA record must contain an IPv6 address")
                }
            }
            DnsmasqRecordType::Cname => {
                if !valid_dnsmasq_domain(&record.value) {
                    bail!("dnsmasq CNAME target is invalid")
                }
            }
            DnsmasqRecordType::Txt => {
                if record.value.is_empty()
                    || record.value.contains('\0')
                    || record.value.contains('\n')
                    || record.value.contains('\r')
                {
                    bail!("dnsmasq TXT record is invalid")
                }
            }
        }
        if !names.insert((record.name.as_str(), &record.record_type)) {
            bail!("dnsmasq record name and type must be unique")
        }
    }
    let mut domains = BTreeSet::new();
    for rule in rules {
        if !valid_dnsmasq_domain(&rule.domain) || !domains.insert(rule.domain.as_str()) {
            bail!("dnsmasq filter rule is invalid or duplicated")
        }
    }
    Ok(())
}

pub(crate) fn render_dnsmasq(
    records: &[DnsmasqRecord],
    rules: &[DnsmasqFilterRule],
) -> Result<String> {
    validate_dnsmasq_state(records, rules)?;
    let mut records = records.to_vec();
    records.sort_by(|left, right| {
        (&left.name, &left.record_type, &left.value).cmp(&(
            &right.name,
            &right.record_type,
            &right.value,
        ))
    });
    let mut rules = rules.to_vec();
    rules.sort_by(|left, right| left.domain.cmp(&right.domain));
    let mut output = String::from("# Managed by HomeKhelper. Do not edit.\n");
    for record in records {
        match record.record_type {
            DnsmasqRecordType::A | DnsmasqRecordType::Aaaa => {
                output.push_str(&format!("address=/{}/{}\n", record.name, record.value));
            }
            DnsmasqRecordType::Cname => {
                output.push_str(&format!("cname={},{}\n", record.name, record.value));
            }
            DnsmasqRecordType::Txt => {
                let value = record.value.replace('\\', "\\\\").replace('"', "\\\"");
                output.push_str(&format!("txt-record={},\"{}\"\n", record.name, value));
            }
        }
    }
    for rule in rules.into_iter().filter(|rule| !rule.allow) {
        // A bare address directive makes dnsmasq answer NXDOMAIN for this exact suffix.
        output.push_str(&format!("address=/{}/\n", rule.domain));
    }
    Ok(output)
}

pub(crate) fn verify_dnsmasq_include(paths: &HelperPaths) -> Result<()> {
    let main = fs::read_to_string(&paths.dnsmasq_main).with_context(|| {
        format!(
            "read administrator-owned dnsmasq configuration {}",
            paths.dnsmasq_main.display()
        )
    })?;
    let include = paths.dnsmasq_include.to_string_lossy();
    let include_parent = paths
        .dnsmasq_include
        .parent()
        .context("dnsmasq include has no parent")?
        .to_string_lossy();
    let configured = main.lines().map(str::trim).any(|line| {
        if line.starts_with('#') {
            return false;
        }
        line.strip_prefix("conf-file=")
            .is_some_and(|value| value.trim() == include)
            || line.strip_prefix("conf-dir=").is_some_and(|value| {
                value
                    .split(',')
                    .next()
                    .is_some_and(|directory| directory.trim() == include_parent)
            })
    });
    if !configured {
        bail!(
            "administrator-owned dnsmasq configuration does not include the HomeKhelper directory"
        )
    }
    Ok(())
}

/// Caddy runs as its own unprivileged service account, so its generated include is explicitly
/// world-readable. It contains only the already validated public hostname, bind address, and
/// loopback port — never credentials, private keys, upstream headers, or arbitrary snippets.
pub(crate) fn write_caddy_include(target: &Path, content: &[u8]) -> Result<()> {
    write_file_atomic(target, content)?;
    set_caddy_include_readable(target)
}

#[cfg(unix)]
pub(crate) fn set_caddy_include_readable(target: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    reject_symlink(target)?;
    fs::set_permissions(target, fs::Permissions::from_mode(0o644))?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn set_caddy_include_readable(_: &Path) -> Result<()> {
    bail!("Caddy include permissions are unsupported on this platform")
}

pub(crate) fn verify_caddy_include(paths: &HelperPaths) -> Result<()> {
    let main = fs::read_to_string(&paths.caddy_main).with_context(|| {
        format!(
            "read administrator-owned Caddy configuration {}",
            paths.caddy_main.display()
        )
    })?;
    let expected = paths.caddy_include.to_string_lossy();
    let included = main.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        fields.len() == 2 && fields[0] == "import" && fields[1] == expected
    });
    if !included {
        bail!(
            "Caddy configuration {} must explicitly import {} before HomeKhelper can apply publications",
            paths.caddy_main.display(),
            paths.caddy_include.display()
        )
    }
    Ok(())
}

pub(crate) fn valid_proxy_hostname(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && value.parse::<IpAddr>().is_err()
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

pub(crate) fn validate_caddy_publication(publication: &CaddyPublication) -> Result<()> {
    if !portable_identifier(&publication.id) || !valid_proxy_hostname(&publication.hostname) {
        bail!("Caddy publication identity or hostname is invalid")
    }
    if publication.upstream_port == 0 {
        bail!("Caddy upstream port is invalid")
    }
    if !publication.external_tls {
        let private_or_loopback = match publication.bind_address {
            IpAddr::V4(address) => {
                address.is_private()
                    || address.is_loopback()
                    || (address.octets()[0] == 100 && (64..=127).contains(&address.octets()[1]))
            }
            IpAddr::V6(address) => address.is_unique_local() || address.is_loopback(),
        };
        if !private_or_loopback {
            bail!("VPN-only Caddy publication bind address must be private")
        }
    } else if publication.bind_address.is_loopback() {
        bail!("external Caddy publication cannot bind loopback")
    }
    Ok(())
}

pub(crate) fn validate_wireguard_apply(interfaces: &[WireGuardInterfaceApply]) -> Result<()> {
    if interfaces.is_empty() || interfaces.len() > 32 {
        bail!("WireGuard interface count is invalid")
    }
    let mut names = std::collections::BTreeSet::new();
    for interface in interfaces {
        if !valid_wireguard_name(&interface.name)
            || interface.listen_port == 0
            || !valid_wireguard_key(&interface.private_key)
            || interface.addresses.is_empty()
            || interface.addresses.len() > 16
            || interface
                .addresses
                .iter()
                .any(|address| !ip_or_cidr(address))
            || interface.peers.len() > 512
            || !names.insert(&interface.name)
        {
            bail!("WireGuard interface configuration is invalid")
        }
        let unique_addresses: std::collections::BTreeSet<_> = interface.addresses.iter().collect();
        if unique_addresses.len() != interface.addresses.len() {
            bail!("WireGuard interface addresses must be unique")
        }
        if interface.dns_resolvers.len() > 8
            || interface.dns_domains.len() > 32
            || interface.dns_resolvers.is_empty() != interface.dns_domains.is_empty()
            || interface.dns_resolvers.iter().any(|resolver| {
                resolver.is_unspecified() || resolver.is_loopback() || resolver.is_multicast()
            })
            || interface
                .dns_domains
                .iter()
                .any(|domain| !valid_dnsmasq_domain(domain))
        {
            bail!("WireGuard per-link DNS configuration is invalid")
        }
        if interface
            .dns_resolvers
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != interface.dns_resolvers.len()
            || interface
                .dns_domains
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != interface.dns_domains.len()
        {
            bail!("WireGuard per-link DNS entries must be unique")
        }
        let mut peer_keys = std::collections::BTreeSet::new();
        for peer in &interface.peers {
            if !valid_wireguard_key(&peer.public_key)
                || peer.allowed_ips.is_empty()
                || peer.allowed_ips.len() > 64
                || peer.allowed_ips.iter().any(|cidr| !ip_or_cidr(cidr))
                || !peer_keys.insert(&peer.public_key)
                || peer
                    .endpoint
                    .as_deref()
                    .is_some_and(|endpoint| !valid_wireguard_endpoint(endpoint))
            {
                bail!("WireGuard peer configuration is invalid")
            }
            let unique_allowed_ips: std::collections::BTreeSet<_> =
                peer.allowed_ips.iter().collect();
            if unique_allowed_ips.len() != peer.allowed_ips.len() {
                bail!("WireGuard peer allowed IPs must be unique")
            }
            if peer
                .allowed_ips
                .iter()
                .any(|cidr| matches!(cidr.as_str(), "0.0.0.0/0" | "::/0"))
            {
                bail!("WireGuard default routes require a dedicated future gateway provider")
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_wireguard_remove(names: &[String]) -> Result<()> {
    if names.is_empty() || names.len() > 16 {
        bail!("WireGuard removal requires between one and sixteen interface names")
    }
    let mut unique = std::collections::BTreeSet::new();
    for name in names {
        if !valid_wireguard_name(name) || !unique.insert(name) {
            bail!("invalid or duplicate WireGuard interface name")
        }
    }
    Ok(())
}

pub(crate) fn validate_openvpn_apply(servers: &[OpenVpnServerApply]) -> Result<()> {
    if servers.is_empty() || servers.len() > 16 {
        bail!("OpenVPN apply requires between one and sixteen servers")
    }
    let mut ids = BTreeSet::new();
    let mut bindings = BTreeSet::new();
    for server in servers {
        if !portable_identifier(&server.id)
            || server.port == 0
            || server.network.parse::<ipnet::Ipv4Net>().is_err()
            || server.ca_certificate.is_empty()
            || server.certificate.is_empty()
            || server.private_key.is_empty()
            || server.ca_certificate.len() > 128 * 1024
            || server.certificate.len() > 128 * 1024
            || server.private_key.len() > 128 * 1024
        {
            bail!("OpenVPN server configuration is invalid")
        }
        let network = server.network.parse::<ipnet::Ipv4Net>()?;
        if network.prefix_len() > 30 {
            bail!("OpenVPN server network is too small")
        }
        if !ids.insert(&server.id) || !bindings.insert((server.bind_address, server.port)) {
            bail!("OpenVPN server identifiers and bind addresses must be unique")
        }
    }
    Ok(())
}

pub(crate) fn validate_openvpn_remove(ids: &[String]) -> Result<()> {
    if ids.is_empty() || ids.len() > 16 {
        bail!("OpenVPN removal requires between one and sixteen server identifiers")
    }
    let mut unique = BTreeSet::new();
    for id in ids {
        if !portable_identifier(id) || !unique.insert(id) {
            bail!("OpenVPN server identifier is invalid")
        }
    }
    Ok(())
}

pub(crate) fn validate_openvpn_clients(clients: &[OpenVpnClientApply]) -> Result<()> {
    if clients.is_empty() || clients.len() > 16 {
        bail!("OpenVPN apply requires between one and sixteen clients")
    }
    let mut ids = BTreeSet::new();
    for client in clients {
        let hostname = client.remote_host.as_bytes();
        if !portable_identifier(&client.id)
            || client.remote_port == 0
            || client.remote_host.is_empty()
            || client.remote_host.len() > 253
            || !hostname
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'))
            || client.ca_certificate.is_empty()
            || client.certificate.is_empty()
            || client.private_key.is_empty()
            || client.ca_certificate.len() > 128 * 1024
            || client.certificate.len() > 128 * 1024
            || client.private_key.len() > 128 * 1024
            || !ids.insert(&client.id)
        {
            bail!("OpenVPN client configuration is invalid")
        }
    }
    Ok(())
}

pub(crate) fn validate_openvpn_client_dns(request: &OpenVpnClientDnsApply) -> Result<()> {
    if !portable_identifier(&request.id)
        || request.resolvers.is_empty()
        || request.resolvers.len() > 32
        || request.domains.is_empty()
        || request.domains.len() > 128
    {
        bail!("OpenVPN split-DNS request is invalid")
    }
    let mut resolvers = BTreeSet::new();
    if request.resolvers.iter().any(|resolver| {
        resolver.is_unspecified() || resolver.is_multicast() || !resolvers.insert(*resolver)
    }) {
        bail!("OpenVPN split-DNS resolver list is invalid")
    }
    let mut domains = BTreeSet::new();
    for domain in &request.domains {
        let domain = domain.strip_prefix('~').unwrap_or(domain);
        if !valid_unbound_domain(domain) || !domains.insert(domain) {
            bail!("OpenVPN split-DNS domains are invalid")
        }
    }
    Ok(())
}

pub(crate) fn validate_tailnet_dns(request: &TailnetDnsApply) -> Result<()> {
    validate_dns_link_settings(&request.resolvers, &request.domains)
}

pub(crate) fn validate_dns_link_settings(resolvers: &[IpAddr], domains: &[String]) -> Result<()> {
    if resolvers.is_empty() || resolvers.len() > 32 || domains.is_empty() || domains.len() > 128 {
        bail!("split-DNS request is invalid")
    }
    let mut unique_resolvers = BTreeSet::new();
    if resolvers.iter().any(|resolver| {
        resolver.is_unspecified() || resolver.is_multicast() || !unique_resolvers.insert(*resolver)
    }) {
        bail!("split-DNS resolver list is invalid")
    }
    let mut unique_domains = BTreeSet::new();
    for domain in domains {
        let domain = domain.strip_prefix('~').unwrap_or(domain);
        if !valid_unbound_domain(domain) || !unique_domains.insert(domain) {
            bail!("split-DNS domains are invalid")
        }
    }
    Ok(())
}

pub(crate) fn valid_wireguard_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(crate) fn valid_wireguard_key(value: &str) -> bool {
    value.len() == 44
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

pub(crate) fn valid_wireguard_endpoint(value: &str) -> bool {
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
        })
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

pub(crate) fn render_caddy(publications: &[CaddyPublication]) -> String {
    let mut output = String::from("# Managed by HomeKhelper. Do not edit.\n");
    for publication in publications {
        output.push_str(&format!(
            "\n# publication: {}\nhttps://{} {{\n",
            publication.id, publication.hostname
        ));
        output.push_str(&format!("\tbind {}\n", publication.bind_address));
        if !publication.external_tls {
            // VPN routes use Caddy's local CA. They never request a public certificate merely
            // because a Tailnet hostname appears in the desired state.
            output.push_str("\ttls internal\n");
        }
        output.push_str(&format!(
            "\treverse_proxy 127.0.0.1:{}\n}}\n",
            publication.upstream_port
        ));
    }
    output
}

pub(crate) fn verify_traefik_static(
    publications: &[CaddyPublication],
    paths: &HelperPaths,
) -> Result<()> {
    let static_config = fs::read_to_string(&paths.traefik_main).with_context(|| {
        format!(
            "read administrator-owned Traefik configuration {}",
            paths.traefik_main.display()
        )
    })?;
    let dynamic = paths
        .traefik_dynamic
        .to_str()
        .context("Traefik dynamic configuration path")?;
    if !static_config.contains(dynamic) {
        bail!(
            "Traefik configuration {} must explicitly reference {} before HomeKhelper can apply routes",
            paths.traefik_main.display(),
            paths.traefik_dynamic.display()
        )
    }
    for publication in publications {
        let address = publication.bind_address.to_string();
        if !static_config.contains(&address) {
            bail!(
                "Traefik static configuration must explicitly bind {} before HomeKhelper can publish {}",
                address,
                publication.id
            )
        }
    }
    Ok(())
}

pub(crate) fn render_traefik(publications: &[CaddyPublication]) -> String {
    let mut output = String::from("# Managed by HomeKhelper. Do not edit.\nhttp:\n  routers:\n");
    for publication in publications {
        output.push_str(&format!(
            "    hkh-{}:\n      rule: \"Host(`{}`)\"\n      entryPoints: [\"websecure\"]\n      service: \"hkh-{}\"\n      tls: {{}}\n",
            publication.id, publication.hostname, publication.id
        ));
    }
    output.push_str("  services:\n");
    for publication in publications {
        output.push_str(&format!(
            "    hkh-{}:\n      loadBalancer:\n        servers:\n          - url: \"http://127.0.0.1:{}\"\n",
            publication.id, publication.upstream_port
        ));
    }
    output
}
