#!/usr/bin/env python3
"""Validate the checked-in Authentik OIDC fixture without starting services.

The Authentik browser flow is intentionally not part of the normal test suite: it needs Docker,
locally generated TLS material, and an explicit administrator action in the Authentik UI.  This
tool keeps that procedure reproducible by checking the checked-in topology and, when asked, the
live loopback discovery document.  It never creates containers, credentials, users, or network
listeners.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import ssl
import sys
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tools" / "fixtures" / "authentik"
REQUIRED_FILES = ("compose.yaml", "Caddyfile", ".env.example")
REQUIRED_COMPOSE_MARKERS = (
    "127.0.0.1:${AUTHENTIK_HTTPS_PORT:-9443}:443",
    "AUTHENTIK_SERVER_IMAGE",
    "AUTHENTIK_POSTGRES_IMAGE",
    "AUTHENTIK_REDIS_IMAGE",
    "AUTHENTIK_CADDY_IMAGE",
    "server:",
    "worker:",
    "postgresql:",
    "redis:",
    "caddy:",
)


def fail(message: str) -> None:
    raise ValueError(message)


def validate_static(fixture: Path) -> None:
    for name in REQUIRED_FILES:
        if not (fixture / name).is_file():
            fail(f"missing fixture file: {name}")

    compose = (fixture / "compose.yaml").read_text(encoding="utf-8")
    for marker in REQUIRED_COMPOSE_MARKERS:
        if marker not in compose:
            fail(f"compose.yaml is missing required marker: {marker}")
    if "0.0.0.0:" in compose or "[::]:" in compose:
        fail("fixture must not publish Authentik outside loopback")

    caddy = (fixture / "Caddyfile").read_text(encoding="utf-8")
    for marker in ("https://localhost", "reverse_proxy server:9000", "tls /certs/issuer.crt"):
        if marker not in caddy:
            fail(f"Caddyfile is missing required marker: {marker}")

    example = (fixture / ".env.example").read_text(encoding="utf-8")
    for name in (
        "AUTHENTIK_SERVER_IMAGE=",
        "AUTHENTIK_POSTGRES_IMAGE=",
        "AUTHENTIK_REDIS_IMAGE=",
        "AUTHENTIK_CADDY_IMAGE=",
        "AUTHENTIK_SECRET_KEY=",
        "AUTHENTIK_BOOTSTRAP_PASSWORD=",
    ):
        if name not in example:
            fail(f".env.example is missing {name}")


def validate_pinned_env(path: Path) -> None:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator:
            fail(f"invalid environment line in {path.name}: {raw_line}")
        values[key] = value

    for name in (
        "AUTHENTIK_SERVER_IMAGE",
        "AUTHENTIK_POSTGRES_IMAGE",
        "AUTHENTIK_REDIS_IMAGE",
        "AUTHENTIK_CADDY_IMAGE",
    ):
        value = values.get(name, "")
        if "@sha256:" not in value:
            fail(f"{name} must be pinned by digest in {path.name}")
    if not values.get("AUTHENTIK_SECRET_KEY") or not values.get("AUTHENTIK_BOOTSTRAP_PASSWORD"):
        fail(f"{path.name} must contain non-empty ephemeral Authentik bootstrap secrets")


def probe(issuer: str, ca_certificate: Path | None) -> None:
    if not issuer.startswith("https://"):
        fail("the Authentik issuer must use HTTPS")
    context = ssl.create_default_context(cafile=str(ca_certificate) if ca_certificate else None)
    url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"
    with urlopen(url, context=context, timeout=10) as response:  # noqa: S310 -- explicit HTTPS only
        document = json.load(response)
    if document.get("issuer") != issuer.rstrip("/"):
        fail("discovery issuer does not exactly match the configured issuer")
    for field in ("authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint"):
        value = document.get(field)
        if not isinstance(value, str) or not value.startswith("https://"):
            fail(f"discovery document has no HTTPS {field}")
    if "code" not in document.get("response_types_supported", []):
        fail("Authentik discovery does not advertise authorization-code flow")
    if "S256" not in document.get("code_challenge_methods_supported", []):
        fail("Authentik discovery does not advertise PKCE S256")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, default=FIXTURE)
    parser.add_argument("--env", type=Path, help="a local, untracked fixture .env to validate")
    parser.add_argument("--probe", metavar="ISSUER", help="explicitly probe a running local HTTPS issuer")
    parser.add_argument("--ca-certificate", type=Path, help="PEM CA used only with --probe")
    args = parser.parse_args()
    try:
        validate_static(args.fixture)
        if args.env:
            validate_pinned_env(args.env)
        if args.probe:
            probe(args.probe, args.ca_certificate)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Authentik OIDC fixture validation failed: {error}", file=sys.stderr)
        return 1
    print("Authentik OIDC fixture validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
