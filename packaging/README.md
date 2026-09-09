# Service installation templates

These templates are deployment inputs, not an installer. A package or administrator must create
the dedicated `homekhelper` service account and private state directory before loading either
service definition. `homekhelperd` must never run as root.

## Linux / systemd

Install the daemon at `/usr/bin/homekhelperd`, install
`systemd/homekhelperd.service` as `/etc/systemd/system/homekhelperd.service`, and create the
`homekhelper` user/group. `StateDirectory=homekhelper` gives that account the private
`/var/lib/homekhelper` state directory. Enable only after checking the installed unit with
`systemd-analyze verify`.

The daemon remains loopback-only unless an administrator explicitly sets a listener and confirms
that TLS is terminated by a reverse proxy. The unit does not grant root access or access to
arbitrary host paths.

## macOS / launchd

Install the daemon at `/usr/local/libexec/homekhelperd`, create an unprivileged
`homekhelper` account, and create `/Library/Application Support/HomeKhelper` with mode `0700`
and ownership `homekhelper`. Install `launchd/org.homekhelper.daemon.plist` as a system daemon
only after validating it with `plutil -lint`.

The launchd template also preserves the default loopback listener. Do not add an exposed listener
without HTTPS termination and `HOMEKHELPER_EXTERNAL_TLS=true`.
