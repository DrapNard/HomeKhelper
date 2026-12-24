//! Firewall.

use super::*;

pub(crate) const EXTERNAL_FIREWALL_COMMENT_PREFIX: &str = "homekhelper-managed-exposure:";

pub(crate) fn external_firewall_rule_args(binding: &ExternalFirewallBinding) -> Vec<String> {
    vec![
        "-d".into(),
        binding.address.to_string(),
        "-p".into(),
        "tcp".into(),
        "-m".into(),
        "tcp".into(),
        "--dport".into(),
        binding.port.to_string(),
        "-m".into(),
        "comment".into(),
        "--comment".into(),
        format!("{EXTERNAL_FIREWALL_COMMENT_PREFIX}{}", binding.exposure_id),
        "-m".into(),
        "conntrack".into(),
        "--ctstate".into(),
        "NEW,ESTABLISHED".into(),
        "-j".into(),
        "ACCEPT".into(),
    ]
}

pub(crate) fn firewall_program(binding: &ExternalFirewallBinding) -> &'static str {
    if binding.address.is_ipv4() {
        "/usr/sbin/iptables"
    } else {
        "/usr/sbin/ip6tables"
    }
}

pub(crate) fn firewall_save_program(ipv4: bool) -> &'static str {
    if ipv4 {
        "/usr/sbin/iptables-save"
    } else {
        "/usr/sbin/ip6tables-save"
    }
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

pub(crate) fn parse_local_global_ipv6_addresses(
    value: &serde_json::Value,
) -> Result<BTreeSet<std::net::Ipv6Addr>> {
    let interfaces = value
        .as_array()
        .context("Linux IPv6 address inventory is not an array")?;
    let mut addresses = BTreeSet::new();
    for interface in interfaces {
        let Some(addresses_for_interface) = interface
            .get("addr_info")
            .and_then(|value| value.as_array())
        else {
            continue;
        };
        for entry in addresses_for_interface {
            if entry.get("family").and_then(|value| value.as_str()) != Some("inet6")
                || entry.get("scope").and_then(|value| value.as_str()) != Some("global")
            {
                continue;
            }
            let Some(local) = entry.get("local").and_then(|value| value.as_str()) else {
                continue;
            };
            let address = local.parse::<std::net::Ipv6Addr>()?;
            if !is_global_unicast_ipv6(address) {
                continue;
            }
            let flags = entry
                .get("flags")
                .and_then(|value| value.as_array())
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .collect::<BTreeSet<_>>();
            if flags.iter().any(|flag| {
                matches!(
                    *flag,
                    "temporary"
                        | "tentative"
                        | "deprecated"
                        | "dadfailed"
                        | "dynamic"
                        | "mngtmpaddr"
                )
            }) {
                continue;
            }
            addresses.insert(address);
        }
    }
    Ok(addresses)
}

pub(crate) fn validate_global_ipv6_bindings_are_local(
    bindings: &[ExternalFirewallBinding],
) -> Result<()> {
    let requested = bindings
        .iter()
        .filter_map(|binding| match binding.address {
            std::net::IpAddr::V6(address) if is_global_unicast_ipv6(address) => Some(address),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    if requested.is_empty() {
        return Ok(());
    }
    let output = system_command("/usr/sbin/ip")
        .args(["-j", "-6", "address", "show"])
        .output()
        .context("inspect host IPv6 addresses before firewall apply")?;
    if !output.status.success() {
        bail!("could not verify the host's IPv6 destination addresses")
    }
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("decode host IPv6 address inventory")?;
    let local = parse_local_global_ipv6_addresses(&value)?;
    validate_global_ipv6_destinations(&requested, &local)
}

pub(crate) fn validate_global_ipv6_destinations(
    requested: &BTreeSet<std::net::Ipv6Addr>,
    local: &BTreeSet<std::net::Ipv6Addr>,
) -> Result<()> {
    for address in requested {
        if !local.contains(address) {
            bail!("global IPv6 firewall destination is not a stable address assigned to this host")
        }
    }
    Ok(())
}

pub(crate) fn owned_firewall_rules(
    program: &str,
    ipv4: bool,
) -> Result<Vec<ExternalFirewallBinding>> {
    let output = system_command(firewall_save_program(ipv4))
        .args(["-t", "filter"])
        .output()
        .context("read current Linux firewall filter rules")?;
    if !output.status.success() {
        bail!("could not read current Linux firewall rules")
    }
    let listing = String::from_utf8(output.stdout).context("firewall rule listing is not UTF-8")?;
    parse_owned_firewall_rules(program, &listing)
}

pub(crate) fn check_external_firewall_live(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    homekhelper_privileged::validate_external_firewall_bindings(bindings)?;
    validate_global_ipv6_bindings_are_local(bindings)?;
    for program in [
        "/usr/sbin/iptables",
        "/usr/sbin/ip6tables",
        "/usr/sbin/iptables-save",
        "/usr/sbin/ip6tables-save",
    ] {
        if !Path::new(program).is_file() {
            bail!("configured Linux firewall frontend is unavailable: {program}")
        }
    }
    // Read both active address families and reject malformed or foreign-shaped marked rules
    // before the caller proceeds with DNS, proxy, NAT, or firewall mutations.
    owned_firewall_rules("/usr/sbin/iptables", true)?;
    owned_firewall_rules("/usr/sbin/ip6tables", false)?;
    Ok(())
}

pub(crate) fn nft_rule_prefix(binding: &ExternalFirewallBinding) -> String {
    let address = if binding.address.is_ipv4() {
        format!("ip daddr {}", binding.address)
    } else {
        format!("ip6 daddr {}", binding.address)
    };
    format!("{address} tcp dport 443")
}

pub(crate) fn nft_rule_command(binding: &ExternalFirewallBinding) -> String {
    format!(
        "{} ct state {{ established, new }} accept comment \"homekhelper-managed-exposure:{}\"",
        nft_rule_prefix(binding),
        binding.exposure_id
    )
}

#[cfg(test)]
pub(crate) fn nft_rule_listing(binding: &ExternalFirewallBinding) -> String {
    format!(
        "{} ct state established,new accept comment \"homekhelper-managed-exposure:{}\"",
        nft_rule_prefix(binding),
        binding.exposure_id
    )
}

pub(crate) fn parse_owned_nft_rules(listing: &str) -> Result<Vec<(ExternalFirewallBinding, u64)>> {
    let mut bindings = Vec::new();
    for line in listing
        .lines()
        .filter(|line| line.contains(EXTERNAL_FIREWALL_COMMENT_PREFIX))
    {
        let (rule, handle) = line
            .rsplit_once(" # handle ")
            .context("managed nftables rule has no handle")?;
        let handle = handle.parse::<u64>().context("managed nftables handle")?;
        let fields: Vec<_> = rule.split_whitespace().collect();
        if fields.len() != 12
            || !matches!(fields[0], "ip" | "ip6")
            || fields[1] != "daddr"
            || fields[3] != "tcp"
            || fields[4] != "dport"
            || fields[5] != "443"
            || fields[6] != "ct"
            || fields[7] != "state"
            || fields[8] != "established,new"
            || fields[9] != "accept"
            || fields[10] != "comment"
        {
            bail!("managed nftables rule has an unexpected shape; refusing to alter it")
        }
        let address: std::net::IpAddr = fields[2].parse().context("nftables destination")?;
        if (fields[0] == "ip") != address.is_ipv4() {
            bail!("managed nftables rule is in the wrong address family")
        }
        let marker = fields[11..].join(" ");
        let marker = marker
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .context("managed nftables marker has malformed quotes")?;
        let exposure_id = marker
            .strip_prefix(EXTERNAL_FIREWALL_COMMENT_PREFIX)
            .context("managed nftables marker is malformed")?;
        let binding = ExternalFirewallBinding {
            exposure_id: exposure_id.into(),
            address,
            port: 443,
        };
        homekhelper_privileged::validate_external_firewall_bindings(std::slice::from_ref(
            &binding,
        ))?;
        if bindings.iter().any(|(prior, _)| prior == &binding) {
            bail!("duplicate managed nftables rules require manual repair")
        }
        bindings.push((binding, handle));
    }
    if bindings.len() > 128 {
        bail!("managed nftables rule limit exceeded")
    }
    Ok(bindings)
}

pub(crate) fn render_nftables_reconcile_script(
    current: &[(ExternalFirewallBinding, u64)],
    desired: &[ExternalFirewallBinding],
) -> Result<String> {
    homekhelper_privileged::validate_external_firewall_bindings(desired)?;
    let mut script = String::new();
    for (_, handle) in current {
        script.push_str(&format!("delete rule inet filter input handle {handle}\n"));
    }
    for binding in desired {
        script.push_str(&format!(
            "insert rule inet filter input {}\n",
            nft_rule_command(binding)
        ));
    }
    Ok(script)
}

pub(crate) fn owned_nft_rules() -> Result<Vec<(ExternalFirewallBinding, u64)>> {
    let output = system_command("/usr/sbin/nft")
        .args(["-a", "list", "chain", "inet", "filter", "input"])
        .output()
        .context("read current nftables input chain")?;
    if !output.status.success() {
        bail!("could not read inet filter input chain from nftables")
    }
    let listing = String::from_utf8(output.stdout).context("nftables listing is not UTF-8")?;
    parse_owned_nft_rules(&listing)
}

pub(crate) fn check_external_nftables_live(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    homekhelper_privileged::validate_external_firewall_bindings(bindings)?;
    validate_global_ipv6_bindings_are_local(bindings)?;
    if !Path::new("/usr/sbin/nft").is_file() {
        bail!("configured Linux nftables frontend is unavailable")
    }
    owned_nft_rules()?;
    Ok(())
}

pub(crate) fn apply_nftables_batch(script: &str) -> Result<()> {
    if script.is_empty() {
        return Ok(());
    }
    let mut child = system_command("/usr/sbin/nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start fixed nftables batch")?;
    child
        .stdin
        .take()
        .context("open nftables batch input")?
        .write_all(script.as_bytes())
        .context("write nftables batch")?;
    let status = child.wait().context("wait for nftables batch")?;
    if !status.success() {
        bail!("nftables rejected the managed firewall transaction")
    }
    Ok(())
}

pub(crate) fn apply_external_nftables_live(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    homekhelper_privileged::validate_external_firewall_bindings(bindings)?;
    validate_global_ipv6_bindings_are_local(bindings)?;
    let current = owned_nft_rules()?;
    let script = render_nftables_reconcile_script(&current, bindings)?;
    apply_nftables_batch(&script)
}

pub(crate) fn apply_external_nftables_rules(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    reconcile_persisted_firewall_bindings(
        Path::new(EXTERNAL_NFTABLES_STATE_FILE),
        bindings,
        true,
        apply_external_nftables_live,
    )
}

/// Parse only rules carrying HomeKhelper's ownership marker. Kept pure so reconciliation shape
/// and fail-closed behavior can be tested without reading or changing the host firewall.
pub(crate) fn parse_owned_firewall_rules(
    program: &str,
    listing: &str,
) -> Result<Vec<ExternalFirewallBinding>> {
    let mut bindings = Vec::new();
    for line in listing
        .lines()
        .filter(|line| line.contains(EXTERNAL_FIREWALL_COMMENT_PREFIX))
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 20
            || fields[0] != "-A"
            || fields[1] != "INPUT"
            || fields[2] != "-d"
            || fields[4] != "-p"
            || fields[5] != "tcp"
            || fields[6] != "-m"
            || fields[7] != "tcp"
            || fields[8] != "--dport"
            || fields[10] != "-m"
            || fields[11] != "comment"
            || fields[12] != "--comment"
            || fields[14] != "-m"
            || fields[15] != "conntrack"
            || fields[16] != "--ctstate"
            || fields[17] != "NEW,ESTABLISHED"
            || fields[18] != "-j"
            || fields[19] != "ACCEPT"
        {
            bail!("managed firewall rule has an unexpected shape; refusing to alter it")
        }
        let address_text = fields[3];
        let address_text = if let Some((address, prefix)) = address_text.split_once('/') {
            let ip: std::net::IpAddr = address.parse().context("managed firewall address")?;
            let expected_prefix = if ip.is_ipv4() { "32" } else { "128" };
            if prefix != expected_prefix {
                bail!("managed firewall destination is broader than one host address")
            }
            address
        } else {
            address_text
        };
        let address: std::net::IpAddr = address_text.parse().context("managed firewall address")?;
        let marker = fields[13];
        let marker = match (marker.strip_prefix('"'), marker.strip_suffix('"')) {
            (Some(without_opening_quote), Some(_)) => without_opening_quote
                .strip_suffix('"')
                .context("managed firewall marker has mismatched quotes")?,
            (None, None) if !marker.contains('"') => marker,
            _ => bail!("managed firewall marker has malformed quotes"),
        };
        let exposure_id = marker
            .strip_prefix(EXTERNAL_FIREWALL_COMMENT_PREFIX)
            .ok_or_else(|| anyhow::anyhow!("managed firewall marker is malformed"))?;
        let port = fields[9].parse().context("managed firewall port")?;
        let binding = ExternalFirewallBinding {
            exposure_id: exposure_id.into(),
            address,
            port,
        };
        homekhelper_privileged::validate_external_firewall_bindings(std::slice::from_ref(
            &binding,
        ))?;
        if firewall_program(&binding) != program {
            bail!("managed firewall rule is in the wrong address-family table")
        }
        if bindings.contains(&binding) {
            bail!("duplicate managed firewall rules require manual repair")
        }
        bindings.push(binding);
    }
    if bindings.len() > 128 {
        bail!("managed firewall rule limit exceeded")
    }
    Ok(bindings)
}

pub(crate) fn read_persisted_firewall_bindings(
    path: &Path,
    require_root_owner: bool,
) -> Result<Vec<ExternalFirewallBinding>> {
    let Some(mut file) = open_checked_state_file(path, require_root_owner)? else {
        return Ok(Vec::new());
    };
    let metadata = file.metadata()?;
    if metadata.len() > homekhelper_privileged::MAX_REQUEST_BYTES {
        bail!("persisted external firewall state exceeds its size limit")
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)
        .context("read persisted external firewall state")?;
    let bindings: Vec<ExternalFirewallBinding> =
        serde_json::from_slice(&bytes).context("decode persisted external firewall state")?;
    homekhelper_privileged::validate_external_firewall_bindings(&bindings)?;
    Ok(bindings)
}

pub(crate) fn write_persisted_firewall_bindings(
    path: &Path,
    bindings: &[ExternalFirewallBinding],
    require_root_owner: bool,
) -> Result<()> {
    homekhelper_privileged::validate_external_firewall_bindings(bindings)?;
    publish_privileged_state(path, &serde_json::to_vec(bindings)?, require_root_owner)
}

/// Persist and apply a complete managed set as one lifecycle operation. The durable intent is
/// written first so a crash during activation is repaired at the next helper startup. Failed
/// activation restores both the old state file and the old live set.
pub(crate) fn reconcile_persisted_firewall_bindings(
    path: &Path,
    desired: &[ExternalFirewallBinding],
    require_root_owner: bool,
    mut apply_live: impl FnMut(&[ExternalFirewallBinding]) -> Result<()>,
) -> Result<()> {
    homekhelper_privileged::validate_external_firewall_bindings(desired)?;
    let previous = read_persisted_firewall_bindings(path, require_root_owner)?;
    write_persisted_firewall_bindings(path, desired, require_root_owner)?;
    if let Err(error) = apply_live(desired) {
        let mut rollback_failures = Vec::new();
        if let Err(rollback) =
            write_persisted_firewall_bindings(path, &previous, require_root_owner)
        {
            rollback_failures.push(format!("restore persistent firewall state: {rollback:#}"));
        }
        if let Err(rollback) = apply_live(&previous) {
            rollback_failures.push(format!("restore live firewall rules: {rollback:#}"));
        }
        return if rollback_failures.is_empty() {
            Err(error).context("restore previous firewall state after failed apply")
        } else {
            Err(error).context(format!(
                "firewall apply failed and rollback also failed: {}",
                rollback_failures.join("; ")
            ))
        };
    }
    Ok(())
}

pub(crate) fn run_firewall_rule(
    program: &str,
    action: &str,
    binding: &ExternalFirewallBinding,
) -> Result<()> {
    let mut command = system_command(program);
    command.args([action, "INPUT"]);
    if action == "-I" {
        command.arg("1");
    }
    command.args(external_firewall_rule_args(binding));
    let output = command
        .output()
        .context("run fixed Linux firewall rule operation")?;
    if !output.status.success() {
        bail!("Linux firewall rule operation failed")
    }
    Ok(())
}

pub(crate) fn reconcile_firewall_rules(
    current: &[ExternalFirewallBinding],
    desired: &[ExternalFirewallBinding],
    mut remove: impl FnMut(&ExternalFirewallBinding) -> Result<()>,
    mut insert: impl FnMut(&ExternalFirewallBinding) -> Result<()>,
) -> Result<()> {
    let mut apply = || -> Result<()> {
        for binding in current {
            remove(binding)?;
        }
        for binding in desired.iter().rev() {
            insert(binding)?;
        }
        Ok(())
    };
    if let Err(error) = apply() {
        for binding in current.iter().chain(desired) {
            let _ = remove(binding);
        }
        return match current.iter().rev().try_for_each(&mut insert) {
            Ok(()) => Err(error).context("restore prior managed firewall rules"),
            Err(rollback) => Err(error).context(format!(
                "firewall apply failed and rollback also failed: {rollback:#}"
            )),
        };
    }
    Ok(())
}

pub(crate) fn replace_firewall_family(
    program: &str,
    current: &[ExternalFirewallBinding],
    desired: &[ExternalFirewallBinding],
) -> Result<()> {
    reconcile_firewall_rules(
        current,
        desired,
        |binding| run_firewall_rule(program, "-D", binding),
        |binding| run_firewall_rule(program, "-I", binding),
    )
}

pub(crate) fn apply_external_firewall_live(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    homekhelper_privileged::validate_external_firewall_bindings(bindings)?;
    validate_global_ipv6_bindings_are_local(bindings)?;
    let ipv4: Vec<_> = bindings
        .iter()
        .filter(|binding| binding.address.is_ipv4())
        .cloned()
        .collect();
    let ipv6: Vec<_> = bindings
        .iter()
        .filter(|binding| binding.address.is_ipv6())
        .cloned()
        .collect();
    let old_ipv4 = owned_firewall_rules("/usr/sbin/iptables", true)?;
    let old_ipv6 = owned_firewall_rules("/usr/sbin/ip6tables", false)?;
    replace_firewall_family("/usr/sbin/iptables", &old_ipv4, &ipv4)?;
    if let Err(error) = replace_firewall_family("/usr/sbin/ip6tables", &old_ipv6, &ipv6) {
        return match replace_firewall_family("/usr/sbin/iptables", &ipv4, &old_ipv4) {
            Ok(()) => Err(error).context("restore prior IPv4 firewall rules after IPv6 failure"),
            Err(rollback) => Err(error).context(format!(
                "IPv6 firewall apply failed and IPv4 rollback also failed: {rollback:#}"
            )),
        };
    }
    Ok(())
}

pub(crate) fn apply_external_firewall_rules(bindings: &[ExternalFirewallBinding]) -> Result<()> {
    reconcile_persisted_firewall_bindings(
        Path::new(EXTERNAL_FIREWALL_STATE_FILE),
        bindings,
        true,
        apply_external_firewall_live,
    )
}
