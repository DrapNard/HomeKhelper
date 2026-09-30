# Authentik OIDC fixture

HomeKhelper supports generic OIDC; Authentik is not a special protocol integration. This fixture
is an explicitly opt-in, disposable Docker topology for validating the standard authorization-code
with PKCE browser flow against Authentik. It is deliberately separate from `make test` and does
not start containers merely by checking out the repository.

The fixture is loopback-only: Caddy is the sole published service and binds
`127.0.0.1:9443`. PostgreSQL, Redis, Authentik server, and worker have no host ports. Run it only
inside an approved disposable VM. It does not touch a host disk, firewall, DNS, or a remote IdP.

## Prepare the fixture

Copy the checked-in example to an untracked file and lock its permissions:

```bash
cd tools/fixtures/authentik
cp .env.example .env
chmod 0600 .env
```

Set every `*_IMAGE` value to a reviewed immutable image reference containing `@sha256:`. Generate
fresh random values for `AUTHENTIK_SECRET_KEY`, `AUTHENTIK_BOOTSTRAP_PASSWORD`,
`AUTHENTIK_POSTGRES_PASSWORD`, and `AUTHENTIK_BOOTSTRAP_TOKEN`; copy the PostgreSQL password again
to `AUTHENTIK_POSTGRESQL__PASSWORD`. These are disposable fixture secrets, not HomeKhelper
secrets, and must not be checked in, printed, or passed in process arguments.

Create a locally trusted CA and a `localhost` leaf certificate at
`tools/fixtures/authentik/tls/issuer.crt` and `issuer.key`. The leaf must contain the `localhost`
DNS SAN. Import the CA—not the leaf—into the disposable browser profile and use that same CA path
for HomeKhelper's `HOMEKHELPER_OIDC_CA_CERTIFICATE`.

Validate the static fixture and local pins before starting Docker:

```bash
make authentik-oidc-fixture-check
python3 tools/authentik_oidc_fixture_validate.py \
  --env tools/fixtures/authentik/.env
```

Then start only this local fixture:

```bash
docker compose --env-file .env -f compose.yaml up -d
```

## Configure Authentik

Use Authentik's administrator UI at `https://localhost:9443`; do not expose it beyond loopback.
Create an OAuth2/OpenID Provider and an Application with these values:

| Setting | Value |
| --- | --- |
| Client type | Confidential |
| Client ID | `homekhelper` |
| Redirect URI | `http://127.0.0.1:9081/api/v1/auth/oidc/authentik/callback` |
| Scopes | `openid`, `profile`, `email`, plus a `groups` claim mapping |
| Signing | Authentik's normal OIDC signing key |

Create a non-administrator test account in a `family` group. Configure the selected Authentik
version's documented property mapping to emit a bounded string-array `groups` claim containing
`family`. Do not map any provider group to a HomeKhelper administrator role: HomeKhelper namespaces
external groups as `oidc:authentik:family` and never auto-promotes an OIDC user.

Store the provider client secret through the daemon account's SecretStore, never in `.env`:

```bash
sudo -u homekhelper homectl secret put oidc.client-secret authentik \
  --state-path /var/lib/homekhelper/homekhelper.db < /secure/authentik-client-secret
```

Start HomeKhelper with the normal OIDC settings from the
[bootstrap guide](bootstrap.md#optional-oidc-login), using provider id `authentik`, the local
issuer, client id `homekhelper`, SecretStore key `authentik`, and the CA certificate path.

Before attempting browser login, probe discovery explicitly:

```bash
python3 tools/authentik_oidc_fixture_validate.py \
  --env tools/fixtures/authentik/.env \
  --probe https://localhost:9443/application/o/homekhelper/ \
  --ca-certificate tools/fixtures/authentik/tls/ca.crt
```

The exact issuer URL comes from Authentik's provider configuration. The probe requires HTTPS,
exact issuer equality, authorization-code support, PKCE S256, and HTTPS authorization/token/JWKS/
UserInfo endpoints. It performs no write or configuration operation.

## Acceptance criteria and teardown

The browser test is accepted only when it proves all of the following:

1. HomeKhelper validates discovery, issuer, signature, audience, expiry, nonce, and PKCE.
2. The OIDC account receives a normal browser session, not an administrator session.
3. `family` appears only as `oidc:authentik:family` in HomeKhelper.
4. Deleting or corrupting state/nonce/PKCE data rejects the callback.

Stop and remove fixture state after the disposable test:

```bash
docker compose --env-file .env -f compose.yaml down --volumes
rm -rf tls .env
```

This repository currently validates the fixture topology and discovery requirements, but does not
claim a passing automated Authentik browser run until this fixture is executed against a pinned
Authentik release in the disposable VM.
