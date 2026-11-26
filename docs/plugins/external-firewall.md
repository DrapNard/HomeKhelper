# Managed Linux external firewall rules

The Linux external firewall provider is disabled by default. An administrator can select
`iptables`, `nftables`, or `disabled` in **Server settings → Network**. This setting is persisted
in HomeKhelper state; saving it does not touch host firewall rules. The legacy
`HOMEKHELPER_EXTERNAL_FIREWALL=iptables` or `HOMEKHELPER_EXTERNAL_FIREWALL=nftables` setting takes
precedence and locks the UI selection until it is removed. The daemon also needs its configured
privileged-helper socket. The exposed operation accepts only the reviewed
HomeKhelper external HTTPS bindings: private LAN addresses or exact global IPv6 destinations
currently assigned to this host, TCP 443, and portable exposure identifiers. It does not accept
wildcards, arbitrary ports, chains, commands, or rule fragments. IPv6 addresses are checked through
the fixed local `ip -j -6 address show` inventory and temporary, tentative, deprecated, dynamic,
link-local, ULA, or unassigned addresses fail closed.

The root helper owns only INPUT rules carrying the fixed
`homekhelper-managed-exposure:` comment marker. It reads the active IPv4 and IPv6 filter tables,
rejects any marked rule with an unexpected shape, and reconciles the complete validated set.
Rules without that marker are left untouched. Apply failure restores the previous managed set;
rollback supplies an empty set and removes only those owned rules.

After a successful apply, the helper atomically stores the typed desired set at
`/var/lib/homekhelper-privileged/external-firewall.json` with root ownership and mode `0600`.
The containing `/var/lib/homekhelper-privileged` directory is root-owned mode `0700`, separate
from the daemon-writable `/var/lib/homekhelper` state directory. Startup checks both the parent
and the opened file (without following symlinks) before replay.
The privileged helper service replays the saved set at startup after the distro firewall restore
services and before the daemon starts. This makes the managed set survive reboot without writing
to administrator firewall configuration. To retire the saved set, use **Remove managed firewall
rules** while the provider is enabled; that persists an empty set as well as removing current
rules. Unsetting the environment option alone does not erase already applied rules or saved state.
HomeKhelper refuses to change the selected backend while its external HTTPS plan contains any
firewall bindings. It also requires a durable confirmation that the current backend successfully
reconciled its managed set to empty through **Remove managed firewall rules**. Exposure apply,
disable, Compose replacement, or recovery invalidates that confirmation before attempting provider
work; failed or interrupted reconciliation therefore cannot permit a backend switch. This check is
provider-specific and survives daemon restart.

Before publishing an exposure, the daemon asks the helper to run a read-only provider preflight.
It validates the requested bindings, confirms any global IPv6 destinations are stable local
addresses, confirms both address-family frontends are installed, and
parses the current IPv4/IPv6 filter tables to reject malformed HomeKhelper-owned rules. The check
does not change firewall state. Apply still repeats validation and live reconciliation under the
helper, because readiness can change between preflight and mutation.

The `iptables` provider uses iptables and ip6tables frontends. The optional `nftables` provider
uses the existing `inet filter input` chain and changes only rules carrying the fixed HomeKhelper
comment marker. It requires that table and chain to exist; it does not create or replace firewall
tables or chains. Each nftables change is submitted as one atomic `nft -f -` transaction, with
typed desired state stored separately from the iptables provider. Startup replay is enabled for
each provider that has saved state.

Neither provider persists arbitrary firewall policy, configures router NAT, or publishes DNS.
Those actions remain separate explicit providers. Rules are narrowly scoped to the listed proxy
address and TCP 443; they do not establish public router reachability by themselves.

During upgrade, the helper imports the former state path only when it is a single-link regular
root-owned mode-`0600` file and its complete typed contents pass the firewall policy checks. It
copies the bytes atomically to the protected directory, retains a root-only migration backup, and
leaves the original untouched. A durable root-only receipt prevents future re-import if the new
state is later removed. Invalid or conflicting legacy files fail closed with recovery guidance.

Unit tests exercise ownership parsing, failed reconciliation rollback, typed state persistence,
startup replay, strict path checks and one-time migration with temporary files and fake apply
closures. They never invoke iptables or nftables on the test host.
