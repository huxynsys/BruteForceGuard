import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.endpoints.blacklist import router as blacklist_router
from app.api.metrics import router as metrics_router
from app.crud import blacklist as crud_blacklist
from app.db.database import get_db
from ipaddress import ip_address, IPv4Address, IPv6Address
from typing import Union


from app.api.events import router as events_router
from app.api.alerts import router as alerts_router
from app.api.attack_sessions import router as attack_sessions_router
from app.api.auth import router as auth_router  # interactive login/logout/me
from app.api.users import router as users_router  # admin user management
from app.api.dashboard import router as dashboard_router  # Phase 6
from app.api.health import router as health_router  # Phase 9.6
from app.api.intelligence import router as intelligence_router  # Phase 7
from app.api.audit import router as audit_router  # Security audit log
from app.api.config import router as config_router  # Runtime configuration
from app.api.systems import router as systems_router  # Protected systems (admin)
from app.api.feed import router as feed_router  # Blocklist feed + check
from app.api.live import router as live_router  # Live change feed (delta polling)
from app.core.config import settings
from app.core.logging import configure_logging
from app.db.database import Base, engine
from app.models.auth_event import AuthEvent
from app.models.alert import Alert
from app.models.attack_session import AttackSession
from app.models.threat_indicator import ThreatIndicator
from app.models.audit_log import SecurityAuditLog  # noqa: F401 (register table)
from app.models.user import AuthSession, User  # noqa: F401 (register tables)
from app.models.system_config import SystemConfig  # noqa: F401 (register table)
from app.models.protected_system import ProtectedSystem  # noqa: F401 (register table)

configure_logging()

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Phase 9.2: Alembic is the authoritative schema mechanism, so startup no
    # longer creates tables.  CREATE_ALL_ON_STARTUP exists only for legacy
    # `create_all` workflows (development/tests) and is rejected in
    # production by the configuration validator.
    if settings.create_all_on_startup:
        logger.warning(
            "CREATE_ALL_ON_STARTUP is enabled: creating tables via "
            "metadata.create_all (Alembic remains authoritative)"
        )
        Base.metadata.create_all(bind=engine)

    # First-run administrator: created only when AUTH_BOOTSTRAP_ADMIN_PASSWORD
    # is set and the account does not exist yet.  Skipped silently when the
    # users table has not been migrated yet (Alembic remains authoritative).
    try:
        from sqlalchemy import inspect as sa_inspect
        from sqlalchemy.orm import Session as SASession

        from app.services.auth_service import bootstrap_admin

        if sa_inspect(engine).has_table("users"):
            # Bind dynamically so test setups that swap ``engine`` are honoured.
            with SASession(bind=engine) as session:
                created = bootstrap_admin(session)
            if created is not None:
                logger.info(
                    "bootstrap administrator created username=%s",
                    created.username,
                )

        # Ongoing-configuration is authoritative, so a worker that restarts
        # must re-apply the persisted profile to its process-local detection
        # tuning.  Skipped silently when the table has not been migrated yet
        # (Alembic remains authoritative) or when no profile exists yet.
        if sa_inspect(engine).has_table("system_config"):
            from app.services.config_service import load_config_into_tuning

            with SASession(bind=engine) as session:
                load_config_into_tuning(session)
    except Exception:  # pragma: no cover - never block startup on bootstrap
        logger.exception("bootstrap administrator setup failed")

    anomaly_task = None
    if settings.anomaly_enabled:
        import asyncio

        from app.intelligence.anomaly import retrain_loop

        anomaly_task = asyncio.create_task(retrain_loop())

    retention_task = None
    if settings.retention_days > 0:
        import asyncio

        from app.services.retention_service import retention_loop

        logger.info(
            "data retention on: archiving to %s after %d days",
            settings.retention_archive_dir,
            settings.retention_days,
        )
        retention_task = asyncio.create_task(retention_loop())
    try:
        yield
    finally:
        if retention_task is not None:
            retention_task.cancel()
        if anomaly_task is not None:
            anomaly_task.cancel()


app = FastAPI(
    title="BruteForceGuard API",
    description=(
        "Authentication threat detection and brute-force "
        "monitoring platform."
    ),
    version="0.5.0",  # Phase 6: dashboard & visualization
    lifespan=lifespan,
    # Interactive docs are development-only; production exposes no schema UI.
    docs_url="/docs" if settings.docs_enabled else None,
    redoc_url="/redoc" if settings.docs_enabled else None,
    openapi_url="/openapi.json" if settings.docs_enabled else None,
)

# CORS is configuration-driven (Phase 9.5):
#   * CORS_ALLOWED_ORIGINS unset        -> development origins (Vite dev server)
#   * CORS_ALLOWED_ORIGINS configured   -> exactly those origins
#   * APP_ENV=production                -> an explicit list is required and the
#                                          '*' wildcard is rejected at startup
@app.middleware("http")
async def blacklist_middleware(request: Request, call_next):
    client_host = request.client.host
    if client_host:
        db = None  # Initialize db outside try block
        try:
            ip_to_check: Union[IPv4Address, IPv6Address] = ip_address(client_host)
            blocked = crud_blacklist.cached_blacklist_verdict(str(ip_to_check))
            if blocked is None:  # unknown or expired: ask the database
                db = next(get_db())  # Get a DB session
                blocked = crud_blacklist.is_ip_blacklisted(db, ip_to_check)
                crud_blacklist.remember_blacklist_verdict(str(ip_to_check), blocked)
            if blocked:
                raise HTTPException(status_code=403, detail="Forbidden: Your IP address is blacklisted.")
        except ValueError:
            logger.warning(f"Invalid IP address format for client host: {client_host}")
        except HTTPException:
            raise # Re-raise FastAPI HTTPExceptions
        except Exception as e:
            logger.error(f"Error during IP blacklist check for {client_host}: {e}")
            # Optionally, re-raise as 500 to block on error during blacklist check
            raise HTTPException(status_code=500, detail="Internal server error during IP check.")
        finally:
            if db:
                db.close()
    response = await call_next(request)
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=settings.cors_allow_credentials,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """Return a generic 500 without exposing internals (Phase 9.5).

    SQL/connection errors, tracebacks and filesystem paths stay in the
    server log; the client only receives a fixed message.
    """
    logger.exception(
        "unhandled error handling %s %s",
        request.method,
        request.url.path,
    )
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"},
    )


# Register routers
app.include_router(health_router)  # /health, /health/ready
app.include_router(metrics_router)  # /metrics (internal, Prometheus)
app.include_router(auth_router)  # /api/v1/auth (login/logout/me)
app.include_router(users_router)  # /api/v1/users (admin only)
app.include_router(events_router)
app.include_router(alerts_router)
app.include_router(attack_sessions_router)
app.include_router(dashboard_router)  # Phase 6
app.include_router(intelligence_router)  # Phase 7
app.include_router(audit_router)  # Security audit log (read-only)
app.include_router(config_router)  # Runtime detection configuration
app.include_router(systems_router)  # Protected systems (admin only)
app.include_router(feed_router)  # Blocklist feed + check for firewalls/proxies
app.include_router(live_router)  # Live change feed (near-real-time deltas)
app.include_router(blacklist_router, prefix="/api/v1")