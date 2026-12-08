from __future__ import annotations

from neatsprint_lib.authz import assert_authorised_routes

from neatsprint_iam.main import app

PUBLIC_PATHS = {
    "/api/v1/iam/ping",
    "/api/v1/auth/login",
    "/api/v1/auth/login/mfa",
    "/api/v1/auth/refresh",
    "/api/v1/auth/forgot-password",
    "/api/v1/auth/reset-password",
    "/api/v1/auth/.well-known/jwks.json",
    "/api/v1/auth/api-key/exchange",
    "/api/v1/auth/social/google",
    "/api/v1/auth/device-link/start",
    "/api/v1/auth/device-link/poll",
    "/api/v1/iam/invitations/accept",
    "/api/v1/iam/invitations/preview",
}


def test_every_route_declares_authz() -> None:
    assert_authorised_routes(
        app, public_paths=PUBLIC_PATHS, public_prefixes=("/internal/",)
    )

