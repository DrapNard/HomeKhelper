#!/usr/bin/env python3
"""Configure the disposable Authentik OIDC test fixture through its HTTPS API.

This program deliberately has no defaults for credentials, issuer or redirect URI.  It is
called only by ``authentik_oidc_vm_e2e.sh`` after Authentik has bootstrapped in a disposable VM.
It does not write HomeKhelper configuration or secrets: it prints the generated client secret to
the supplied mode-0600 output file for the caller to put into HomeKhelper's SecretStore.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import ssl
import sys
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen


class Api:
    def __init__(self, base_url: str, token: str, ca_certificate: Path) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.context = ssl.create_default_context(cafile=str(ca_certificate))

    def request(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        data = json.dumps(body).encode() if body is not None else None
        request = Request(
            f"{self.base_url}{path}",
            data=data,
            method=method,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self.token}",
                **({"Content-Type": "application/json"} if data is not None else {}),
            },
        )
        try:
            with urlopen(request, context=self.context, timeout=15) as response:  # noqa: S310 -- HTTPS is checked by caller
                payload = response.read()
        except HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")[:1500]
            raise RuntimeError(f"Authentik API {method} {path} returned {error.code}: {detail}") from error
        if not payload:
            return {}
        decoded = json.loads(payload)
        if not isinstance(decoded, dict):
            raise RuntimeError(f"Authentik API {method} {path} returned an unexpected payload")
        return decoded

    def results(self, path: str) -> list[dict[str, Any]]:
        payload = self.request("GET", path)
        results = payload.get("results", [])
        if not isinstance(results, list):
            raise RuntimeError(f"Authentik API {path} did not return paginated results")
        return [result for result in results if isinstance(result, dict)]


def exactly_one(api: Api, path: str, description: str) -> dict[str, Any]:
    values = api.results(path)
    if len(values) != 1:
        raise RuntimeError(f"expected exactly one {description}, got {len(values)}")
    return values[0]


def primary_key(value: dict[str, Any], description: str) -> str | int:
    key = value.get("pk")
    if not isinstance(key, (str, int)):
        raise RuntimeError(f"{description} has no primary key")
    return key


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", required=True, help="loopback Authentik HTTPS origin")
    parser.add_argument("--ca-certificate", required=True, type=Path)
    parser.add_argument("--bootstrap-token-file", required=True, type=Path)
    parser.add_argument("--redirect-uri", required=True)
    parser.add_argument("--client-secret-file", required=True, type=Path)
    parser.add_argument("--user-password-file", required=True, type=Path)
    parser.add_argument("--client-secret-output", required=True, type=Path)
    args = parser.parse_args()

    if not args.base_url.startswith("https://localhost:"):
        raise ValueError("fixture Authentik origin must be loopback localhost HTTPS")
    if not args.redirect_uri.startswith("http://127.0.0.1:"):
        raise ValueError("fixture redirect URI must be loopback-only")
    if not args.ca_certificate.is_file():
        raise ValueError("the Authentik fixture CA certificate does not exist")
    for secret_file in (
        args.bootstrap_token_file,
        args.client_secret_file,
        args.user_password_file,
    ):
        if not secret_file.is_file():
            raise ValueError(f"fixture secret file does not exist: {secret_file}")
    if args.client_secret_output.exists():
        raise ValueError("client secret output already exists")

    bootstrap_token = args.bootstrap_token_file.read_text(encoding="utf-8").strip()
    client_secret = args.client_secret_file.read_text(encoding="utf-8").strip()
    user_password = args.user_password_file.read_text(encoding="utf-8").strip()
    if not all((bootstrap_token, client_secret, user_password)):
        raise ValueError("fixture secret files must not be empty")

    api = Api(args.base_url, bootstrap_token, args.ca_certificate)
    # These are Authentik's supplied authorization and invalidation flows. Looking them up by
    # immutable slugs avoids carrying undocumented primary keys between Authentik releases.
    authorization = exactly_one(
        api,
        "/api/v3/flows/instances/?slug=default-provider-authorization-implicit-consent",
        "provider authorization flow",
    )
    invalidation = exactly_one(
        api,
        "/api/v3/flows/instances/?slug=default-provider-invalidation-flow",
        "provider invalidation flow",
    )

    group = api.request(
        "POST",
        "/api/v3/core/groups/",
        {"name": "family", "is_superuser": False, "users": [], "attributes": {}, "roles": []},
    )
    user = api.request(
        "POST",
        "/api/v3/core/users/",
        {
            "username": "oidc-test-user",
            "name": "OIDC Test User",
            "is_active": True,
            "groups": [primary_key(group, "family group")],
            "email": "oidc-test-user@example.invalid",
            "attributes": {},
            "path": "users",
            "type": "internal",
        },
    )
    user_pk = primary_key(user, "OIDC user")
    api.request(
        "POST",
        f"/api/v3/core/users/{user_pk}/set_password/",
        {"password": user_password, "password_repeat": user_password},
    )

    # Authentik applies scope mappings only when the client requests their scope. HomeKhelper
    # requests profile, so the custom mapping intentionally uses that existing standard scope.
    groups_mapping = api.request(
        "POST",
        "/api/v3/propertymappings/provider/scope/",
        {
            "name": "HomeKhelper test profile and groups",
            "scope_name": "profile",
            "expression": (
                "return {\n"
                "    'name': request.user.name,\n"
                "    'preferred_username': request.user.username,\n"
                "    'groups': [group.name for group in request.user.ak_groups.all()],\n"
                "}"
            ),
            "description": "Disposable HomeKhelper OIDC integration test mapping",
        },
    )
    openid = exactly_one(
        api, "/api/v3/propertymappings/provider/scope/?scope_name=openid", "openid scope mapping"
    )
    email = exactly_one(
        api, "/api/v3/propertymappings/provider/scope/?scope_name=email", "email scope mapping"
    )

    provider = api.request(
        "POST",
        "/api/v3/providers/oauth2/",
        {
            "name": "HomeKhelper disposable OIDC provider",
            "authentication_flow": None,
            "authorization_flow": primary_key(authorization, "authorization flow"),
            "invalidation_flow": primary_key(invalidation, "invalidation flow"),
            "property_mappings": [
                primary_key(openid, "openid mapping"),
                primary_key(email, "email mapping"),
                primary_key(groups_mapping, "groups mapping"),
            ],
            "client_type": "confidential",
            "client_id": "homekhelper",
            "client_secret": client_secret,
            "access_code_validity": "minutes=1",
            "access_token_validity": "minutes=5",
            "refresh_token_validity": "minutes=5",
            "include_claims_in_id_token": True,
            "signing_key": None,
            "encryption_key": None,
            "redirect_uris": [{"matching_mode": "strict", "url": args.redirect_uri}],
            "sub_mode": "user_username",
            "issuer_mode": "per_provider",
            "jwt_federation_sources": [],
            "jwt_federation_providers": [],
        },
    )
    provider_pk = primary_key(provider, "OIDC provider")
    api.request(
        "POST",
        "/api/v3/core/applications/",
        {
            "name": "HomeKhelper disposable OIDC application",
            "slug": "homekhelper",
            "provider": provider_pk,
            "backchannel_providers": [],
            "open_in_new_tab": False,
            "meta_launch_url": "",
            "meta_description": "Disposable test only",
            "meta_publisher": "HomeKhelper",
            "policy_engine_mode": "all",
            "group": "",
        },
    )

    args.client_secret_output.write_text(client_secret, encoding="utf-8")
    args.client_secret_output.chmod(0o600)
    print("Authentik disposable OIDC provider, application, user and group were configured.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as error:
        print(f"Authentik OIDC fixture setup failed: {error}", file=sys.stderr)
        raise SystemExit(1)
