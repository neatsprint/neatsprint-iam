"""IAM service entry point."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from neatsprint_lib.api import create_health_router, install_platform_middleware
from neatsprint_lib.auth import TokenVerifier, install_auth
from neatsprint_lib.db import check_database, create_engine, create_session_factory
from neatsprint_lib.errors import ApiError, install_error_handlers
from neatsprint_lib.events import run_relay
from neatsprint_lib.logging import configure_logging
from redis.asyncio import Redis

from neatsprint_iam.api.api_keys import exchange_router, manage_router
from neatsprint_iam.api.audit import router as audit_router
from neatsprint_iam.api.auth import router as auth_router
from neatsprint_iam.api.device_link import router as device_link_router
from neatsprint_iam.api.internal import router as internal_router
from neatsprint_iam.api.invitations import router as invitations_router
from neatsprint_iam.api.mfa import router as mfa_router
from neatsprint_iam.api.notification_preferences import router as notification_preferences_router
from neatsprint_iam.api.notifications import router as notifications_router
from neatsprint_iam.api.privacy import router as privacy_router
from neatsprint_iam.api.push import router as push_router
from neatsprint_iam.api.roles import router as roles_router
from neatsprint_iam.api.social import router as social_router
from neatsprint_iam.api.tenancy_api import router as tenancy_router
from neatsprint_iam.api.users import router as users_router
from neatsprint_iam.api.webhooks import router as webhooks_router
from neatsprint_iam.security.keys import load_or_create_keys
from neatsprint_iam.security.tokens import jwks
from neatsprint_iam.services.accounts import (
    ensure_permission_catalogue,
    sync_system_roles,
)
from neatsprint_iam.services.event_consumer import run_consumer
from neatsprint_iam.services.webhooks import run_worker as run_webhook_worker
from neatsprint_iam.settings import settings

logger = logging.getLogger(__name__)
configure_logging(settings.service_name, settings.log_level, settings.version)


def _database_check() -> Any:
    engine = getattr(app.state, "engine", None)
    if engine is None:
        return True
    return check_database(engine)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    engine = None
    if settings.database_url:
        engine = create_engine(settings.database_url)
        app.state.engine = engine
        app.state.session_factory = create_session_factory(engine)
    app.state.redis = (
        Redis.from_url(settings.redis_url, decode_responses=True)
        if settings.redis_url
        else None
    )

    private_key, public_key, kid = load_or_create_keys(
        settings.jwt_private_key_path,
        settings.jwt_public_key_path,
        environment=settings.environment,
    )
    app.state.private_key = private_key
    app.state.public_key = public_key
    app.state.jwt_kid = kid
    app.state.jwks = jwks(public_key, kid)

    verifier = TokenVerifier(
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        public_key=public_key,
    )
    app.state.token_verifier = verifier
    install_auth(app, verifier)

    if engine is not None:
        try:
            async with app.state.session_factory() as session:
                await ensure_permission_catalogue(session)
                await sync_system_roles(session)
        except Exception:  # noqa: BLE001 - readiness reports an unusable database
            logger.exception("permission_catalogue_seed_failed")

    outbox_stop: asyncio.Event | None = None
    outbox_task: asyncio.Task[None] | None = None
    if engine is not None and settings.redis_url and settings.outbox_enabled:
        outbox_stop = asyncio.Event()
        outbox_task = asyncio.create_task(
            run_relay(
                app.state.session_factory,
                settings.redis_url,
                settings.outbox_stream,
                outbox_stop,
            )
        )

    consumer_stop: asyncio.Event | None = None
    consumer_task: asyncio.Task[None] | None = None
    if engine is not None and settings.redis_url and settings.events_consumer_enabled:
        consumer_stop = asyncio.Event()
        consumer_task = asyncio.create_task(
            run_consumer(
                app.state.session_factory,
                settings.redis_url,
                settings.outbox_stream,
                settings.events_consumer_group,
                consumer_stop,
                settings=settings,
            )
        )

    webhook_stop: asyncio.Event | None = None
    webhook_task: asyncio.Task[None] | None = None
    if engine is not None and settings.webhook_worker_enabled:
        webhook_stop = asyncio.Event()
        webhook_task = asyncio.create_task(
            run_webhook_worker(
                app.state.session_factory, webhook_stop, settings=settings
            )
        )

    try:
        yield
    finally:
        if outbox_stop is not None:
            outbox_stop.set()
        if outbox_task is not None:
            try:
                await asyncio.wait_for(outbox_task, timeout=5)
            except TimeoutError:
                outbox_task.cancel()
        if consumer_stop is not None:
            consumer_stop.set()
        if consumer_task is not None:
            try:
                await asyncio.wait_for(consumer_task, timeout=5)
            except TimeoutError:
                consumer_task.cancel()
        if webhook_stop is not None:
            webhook_stop.set()
        if webhook_task is not None:
            try:
                await asyncio.wait_for(webhook_task, timeout=5)
            except TimeoutError:
                webhook_task.cancel()
        redis = getattr(app.state, "redis", None)
        if redis is not None:
            await redis.aclose()
        if engine is not None:
            await engine.dispose()


app = FastAPI(
    title="NeatSprint IAM Service",
    version=settings.version,
    lifespan=lifespan,
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None,
    openapi_url=None if settings.is_production else "/openapi.json",
)
app.state.settings = settings

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
install_error_handlers(app)
install_platform_middleware(
    app, settings.service_name, metrics_enabled=settings.metrics_enabled
)
app.include_router(
    create_health_router(
        settings.service_name, {"database": _database_check}, version=settings.version
    )
)


@app.get("/api/v1/iam/ping", tags=["platform"], summary="Service liveness echo")
async def ping() -> dict[str, str]:
    return {"ping": "pong", "service": settings.service_name}


app.include_router(auth_router, prefix="/api/v1")
app.include_router(device_link_router, prefix="/api/v1")
app.include_router(audit_router, prefix="/api/v1")
app.include_router(social_router, prefix="/api/v1")
app.include_router(users_router, prefix="/api/v1")
app.include_router(mfa_router, prefix="/api/v1")
app.include_router(roles_router, prefix="/api/v1")
app.include_router(invitations_router, prefix="/api/v1")
app.include_router(notifications_router, prefix="/api/v1")
app.include_router(notification_preferences_router, prefix="/api/v1")
app.include_router(push_router, prefix="/api/v1")
app.include_router(manage_router, prefix="/api/v1")
app.include_router(exchange_router, prefix="/api/v1")
app.include_router(webhooks_router, prefix="/api/v1")
app.include_router(privacy_router, prefix="/api/v1")
app.include_router(internal_router)
app.include_router(tenancy_router)


@app.get("/", include_in_schema=False)
async def root() -> dict[str, str]:
    return {"service": settings.service_name, "version": settings.version, "docs": "/docs"}


__all__ = ["app", "ApiError"]

