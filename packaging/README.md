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

To enable actual SMB/NFS/WebDAV share application on Linux, also install
`systemd/homekhelper-privileged.service`. It is a separate root helper with a single typed Unix
socket protocol; the socket is readable only by the `homekhelper` group. Before enabling either
unit, create `/srv/homekhelper/shares` as the managed share root and install the provider
software deliberately. The helper validates, renders, validates again, applies and rolls back
provider configuration, but it never accepts arbitrary shell commands. Do not enable this unit
on a machine whose Samba/NFS/WebDAV installation has not been reviewed.

For Samba, an administrator must add the following explicit include to the `[global]` section of
the reviewed `/etc/samba/smb.conf` before enabling HomeKhelper share application:

```text
include = /etc/samba/smb.conf.d/homekhelper.conf
```

The helper refuses to edit the administrator-owned main Samba configuration or apply SMB shares
until this include is present.

The optional Tailnet policy bridge is off by default and does not appear in the web UI. Enable
`HOMEKHELPER_TAILNET_POLICY=true` only alongside a reviewed Tailscale/Headscale identity source;
the bridge is policy context, never a replacement for HomeKhelper ACLs.

## macOS / launchd

Install the daemon at `/usr/local/libexec/homekhelperd`, create an unprivileged
`homekhelper` account, and create `/Library/Application Support/HomeKhelper` with mode `0700`
and ownership `homekhelper`. Install `launchd/org.homekhelper.daemon.plist` as a system daemon
only after validating it with `plutil -lint`.

The launchd template also preserves the default loopback listener. Do not add an exposed listener
without HTTPS termination and `HOMEKHELPER_EXTERNAL_TLS=true`.
