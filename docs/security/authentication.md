# Authentication and SSO

HomeKhelper includes a small identity layer but should not embed a large
identity platform as a mandatory daemon dependency.

## Built-in authentication

The built-in identity layer should support:

-   local accounts;
-   secure password authentication;
-   sessions;
-   API tokens;
-   role-based authorization;
-   WebAuthn/passkeys;
-   recovery mechanisms.

### Current API token behavior

Automation tokens are opaque 256-bit values, returned only once at creation. Their SHA-256 digests
are stored in a bounded token namespace separate from browser sessions; a browser cookie is never
accepted as a `Bearer` credential. Disabling an account, deleting it, or changing its password
revokes both its browser sessions and API tokens.

### Current passkey implementation

Passkeys are optional and require an exact HTTPS relying-party origin. Registration is bound to an
existing HomeKhelper browser session and CSRF token. Registration and authentication ceremony state
is persisted only on the server, expires after ten minutes, and is atomically consumed before
credential validation, preventing replay. Successful passkey authentication checks the credential's
stored local account and then issues the ordinary opaque browser session; disabled accounts are
rejected. Users can revoke only their own passkey records from Server settings.
Self-service removal cannot delete the last passkey: a stolen browser session must not be enough
to disable the account's second factor. To recover a lost authenticator, a local administrator
must verify the account holder out of band and run the separately confirmed
`homectl recovery reset-passkeys <username>` procedure; the user then signs in and enrolls a
replacement. This recovery path does not turn off passkey requirements for protected elevation.

### Host filesystem elevation policy

Protected host filesystem writes require a fresh password. If the WebAuthn backend is configured,
the server always requires a registered passkey and fails closed when it cannot inspect or verify
that credential. The typed server policy can further require a second factor even when no verifier
is currently configured; in that case elevation is refused until WebAuthn is available. The
elevation token lifetime defaults to 300 seconds and can be set from 30 to 900 seconds. The
administrator-only **Server settings → Security** page persists the duration and “require passkey”
setting in SQLite and records changes in the audit log. On startup, these saved values override the
daemon environment baseline (`HOMEKHELPER_HOST_ACCESS_TTL_SECONDS` and
`HOMEKHELPER_HOST_ACCESS_REQUIRE_2FA`). Invalid environment or stored values stop startup rather
than silently relaxing the policy. The browser only submits policy settings; elevation credentials
are issued by the existing server-side password and passkey ceremony.

## External SSO

HomeKhelper should support standards-based identity providers, with OIDC
as the primary integration target.

The architecture should permit support for:

-   OpenID Connect;
-   OAuth 2.0 where appropriate;
-   SAML through an optional integration if required;
-   external identity platforms such as Authentik, Keycloak, Kanidm,
    Zitadel, Authelia, or any compatible generic OIDC provider.

HomeKhelper must not require one specific SSO product.

### Current OIDC implementation

When configured, the daemon discovers exactly one generic OIDC provider at startup. Browser login
uses Authorization Code with PKCE S256. A short-lived, single-use transaction is bound to an
HttpOnly, SameSite=Lax cookie; the callback rejects a missing or mismatched cookie state. ID tokens
must have a permitted asymmetric signature algorithm, a matching JWKS key, issuer, audience,
authorized party where required, expiry, subject, and nonce. The provider client secret is resolved
only through SecretStore. A successful OIDC callback creates an HttpOnly, SameSite=Lax session
cookie so a browser can carry the session across the provider's top-level redirect; password and
passkey sessions remain SameSite=Strict. Every unsafe request still requires the session-bound
CSRF token.

Verified external identities are mapped persistently and receive deterministic non-administrator
local accounts. Provider groups are namespaced (for example `oidc:authentik:family`); they cannot
grant administrator status. Local accounts always remain available as recovery access.

## Authentik

Authentik is a recommended optional integration, not part of the
mandatory core.

A future HomeKhelper application/plugin may automate deployment and
configuration of Authentik for users who want a local full-featured identity provider.

## HomeKhelper as an OIDC provider

`identity.oidc-provider` is distinct from the optional external-provider login above. It is an
opt-in modular authorization server for services that should trust HomeKhelper local accounts and
the central policy engine. Enable its foundation with an HTTPS issuer:

```text
HOMEKHELPER_OIDC_PROVIDER_ISSUER=https://home.example
```

The provider exposes discovery at `/.well-known/openid-configuration`, a public Ed25519 JWKS,
and only Authorization Code with PKCE S256. The token endpoint accepts the standard
`application/x-www-form-urlencoded` OAuth request body. Its signing key is generated lazily into
`SecretStore`; it is never stored in SQLite or an environment variable. Clients are registered
through the administrator-only `/api/v1/oidc/provider/clients` API. Users grant or revoke a
client's scopes through CSRF-protected consent endpoints, and both consent and authorization are
checked against the central ACL resources `oidc:client:<id>` (`oidc.consent.grant`,
`oidc.consent.revoke`, and `oidc.authorize`). The signed-in account menu lists only that user's
granted clients and scopes and offers a revoke action. Listing is guarded by the central
`oidc:provider` / `oidc.consent.list` permission; revocation still requires the per-client ACL and
the browser's session-bound CSRF token.

V0 supports only `openid` and `profile`, public clients, ten-minute non-refreshable tokens, and
one-time two-minute authorization codes. Deleting a client atomically deletes pending codes and
consent. This is a deliberately narrow foundation: client credentials, dynamic registration,
refresh tokens, token introspection, federation, and a first-party interactive consent-approval
screen are not claimed yet.

## Bootstrap

Initial setup should remain simple:

``` text
Authentication

● HomeKhelper account
○ Connect existing SSO
```

SSO setup should be guided through the web interface and secrets must be
sent directly to the SecretStore.

## Authorization

Authentication answers **who the user is**.

HomeKhelper authorization answers **what the user may do**.

Plugins register permissions/resources with the HomeKhelper
authorization layer rather than implementing unrelated authorization
systems themselves.

## Multi-user authorization

HomeKhelper is multi-user by design.

Administrators can grant users and groups access to specific:

- applications;
- files and folders;
- shares;
- plugins;
- dashboard widgets;
- navigation tabs;
- system resources;
- actions.

Each user's dashboard and navigation may differ, but every permission is enforced by the backend rather than only hidden in the UI.

See [Multi-User Model](../architecture/multi-user.md).
