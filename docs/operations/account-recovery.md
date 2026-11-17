# Local administrator account recovery

Keep access to a root shell on the server for emergency recovery. A browser reset
is available only after a local administrator issues a one-time recovery code.

On Linux, issue a code from the server console:

```sh
sudo homectl recovery issue-browser-code <username> \
  --i-understand-this-issues-a-password-reset-code
```

The command prints a random code once. It expires after ten minutes, replaces any
older recovery code for that account, and is stored only as a SHA-256 digest. Do
not put the code in shell history, logs, tickets, or chat. Enter it on the HomeKhelper
sign-in page under **Recover account with a local code**. Browser recovery is refused
unless HTTPS is explicitly configured, and the browser request must match the page's exact
origin. Attempts are rate limited. It does not sign the user in; the user must sign in again
with the replacement password. Password reset revokes the account's active browser sessions,
API tokens, host-elevation tokens, and other outstanding recovery codes. Normal password changes
and account security changes also invalidate outstanding recovery codes. Recovery does not issue
a new code or bypass passkey requirements for administrator elevation.

If the web service is unavailable, reset the password directly from the server
console instead. The password is read from standard input and never appears in the
command arguments:

```sh
sudo homectl recovery reset-password <username> \
  --i-understand-this-resets-local-access
```

These commands access the local state database and are intended for root on the
HomeKhelper host. They do not recover third-party OIDC credentials or bypass a
configured passkey requirement for administrator elevation.

## Lost administrator passkeys

If an administrator loses every enrolled passkey, verify the account holder locally and clear
the account's enrolled passkeys from the host:

```sh
sudo homectl recovery reset-passkeys <username> \
  --i-understand-this-removes-all-passkeys
```

This removes that account's passkeys and any pending WebAuthn login, registration, or elevation
ceremonies. It does not turn off the configured second-factor requirement: protected host
operations remain unavailable until the administrator signs in again and enrolls a replacement
passkey. Resetting passkeys also revokes all of that account's browser sessions, API tokens, and
host-elevation tokens, so sign in again with the local password after the reset. If the
administrator also lost the account password, issue a browser recovery code
using the procedure above, reset the password over HTTPS, sign in again, then enroll a replacement
passkey. Keep an independent root shell available while re-enrolling. The command is root-only
and operates directly on the daemon state database.
