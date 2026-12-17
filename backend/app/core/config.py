"""Centralized application configuration (Phase 9.1).

Every application setting is declared here once and read from the
environment / ``.env`` file through ``pydantic-settings``.  Phase 7's
security-intelligence tunables (``PRIVILEGED_USERS``, ``SERVICE_SENSITIVITY``,
``RISK_WEIGHTS``, ``RISK_LEVEL_BOUNDARIES``, ``REPUTATION_LEVEL_BOUNDARIES``)
are declared centrally too and consumed by ``app.intelligence.config``, so a
deployment is tunable entirely through environment variables.

Development defaults are unchanged, so local development and the existing
test suite behave exactly as before.  Production deployments must be explicit
about the settings that matter for safety — allowed CORS origins and a
PostgreSQL database URL — and invalid configuration fails fast with a clear
message instead of silently degrading.
"""

from __future__ import annotations

import logging

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

VALID_ENVIRONMENTS = ("development", "test", "staging", "production")

#: Marker used by every sample secret in ``.env.example``.
PLACEHOLDER_MARKER = "change-this"

VALID_LOG_LEVELS = ("CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET")

#: Origins allowed when ``CORS_ALLOWED_ORIGINS`` is unset outside production.
#: These are the Vite development-server origins used by the Phase 6/7
#: dashboard, so the development workflow continues to work unchanged.
DEVELOPMENT_CORS_ORIGINS = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)

POSTGRESQL_DRIVERS = ("postgresql", "postgres")


class ConfigurationError(ValueError):
    """Raised when the environment configuration is invalid."""


class Settings(BaseSettings):
    """Application settings loaded from the environment / ``.env``."""

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Core ---------------------------------------------------------
    app_env: str = "development"
    database_url: str
    log_level: str = "INFO"
    health_metrics_interval_seconds: int = 60


    # --- HTTP / CORS --------------------------------------------------
    # Comma-separated list of allowed browser origins.  Empty means "use the
    # development defaults" (outside production only).
    cors_allowed_origins: str = ""

    # --- IP management / admin actions ----------------------------------
    # Comma-separated API tokens accepted for IP blocklist/whitelist writes.
    # Empty means the feature is intentionally disabled until configured.
    ip_management_api_tokens: str = ""

    # --- Alert triage lifecycle ------------------------------------------
    # Comma-separated API tokens accepted for alert status transitions
    # (PATCH /api/v1/alerts/{id}), each bound to a role: "token=role" where
    # role is "analyst" or "admin".  A token without "=role" grants the
    # least-privileged "analyst" role (unknown roles fall back to analyst).
    # Empty means alert triage writes are intentionally disabled (503) until
    # configured - the same fail-closed posture as IP management.
    alert_triage_api_tokens: str = ""

    # --- Interactive authentication (login sessions + RBAC) ----------------
    # Lifetime of a login session in minutes.  Sessions are stored server-side
    # as SHA-256 token hashes with an explicit expiry and revocation timestamp
    # (logout, password change, deactivation and role change all revoke them).
    auth_session_ttl_minutes: int = 480

    # PBKDF2-HMAC-SHA256 iterations for password hashing.  The iteration count
    # is stored inside each hash, so raising this never invalidates existing
    # passwords.  Lowered automatically by the test suite for speed.
    auth_password_iterations: int = 600_000

    # Alert notifications: POST a JSON message to this URL (Slack, Discord, Teams
    # or any HTTP endpoint) when a NEW alert at or above the minimum severity is
    # raised.  Empty = off.  Treat the URL as a secret: it is never logged.
    alert_webhook_url: str = ""
    alert_webhook_min_severity: str = "critical"
    alert_webhook_timeout_seconds: float = 3.0
    # Email (SMTP) notification for the same new alerts.  Off unless SMTP_HOST,
    # ALERT_EMAIL_FROM and ALERT_EMAIL_TO are all set.  The password is a secret
    # and is never logged.  STARTTLS is on by default.
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = True
    smtp_timeout_seconds: float = 5.0
    alert_email_from: str = ""
    alert_email_to: str = ""
    alert_email_min_severity: str = "critical"
    # PostgreSQL connection pool (ignored for SQLite).  Total connections =
    # DB_POOL_SIZE + DB_MAX_OVERFLOW and must stay below the server's
    # max_connections (100 by default).
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_pool_timeout_seconds: float = 10.0
    # Ask PostgreSQL to plan every statement from its real values (see
    # app/db/database.py). Turn off only behind a pooler that rejects startup options
    # (PgBouncer in transaction mode).
    db_force_custom_plans: bool = True
    # Seconds the per-request "is this IP blocked?" answer is remembered (0 = off).
    blocklist_cache_seconds: int = 5
    # Learned anomaly detection (app/intelligence/anomaly.py). Trains on this site's own
    # events; stays inert until it has ANOMALY_MIN_TRAINING_WINDOWS windows of history.
    # ANOMALY_SENSITIVITY is the share of normal training windows the model may flag
    # (0.01 = 1%); lower means fewer, surer alerts.
    anomaly_enabled: bool = True
    anomaly_sensitivity: float = 0.01
    anomaly_min_training_windows: int = 300
    anomaly_retrain_minutes: int = 360
    anomaly_training_days: int = 7
    anomaly_max_training_events: int = 200_000
    anomaly_max_training_windows: int = 50_000
    # Data retention.  RETENTION_DAYS=0 turns it off.  Otherwise, every
    # RETENTION_INTERVAL_MINUTES the backend writes events older than that many
    # days (and alerts closed for that long, with their history) to CSV files in
    # RETENTION_ARCHIVE_DIR, then deletes them from the database.  Open alerts and
    # the audit log are never removed.  In Docker the archive dir is /archive,
    # mounted from ARCHIVE_DIR on the host.
    retention_days: int = 0
    retention_archive_dir: str = "/archive"
    retention_interval_minutes: int = 60
    retention_batch_size: int = 5000
    # Prometheus endpoint (GET /metrics).  Empty = open to whoever can reach the
    # backend; the Nginx proxy never forwards it, so it is internal-only.  Set a
    # token to require "Authorization: Bearer <token>" from the scraper.
    metrics_token: str = ""
    # Tokens that may POST authentication events (collectors, the demo seeder).
    # Comma-separated.  Empty = ingest stays open (fine on localhost); set it
    # for any host reachable by others, or anyone can inject fake events.
    ingest_api_tokens: str = ""
    # Comma-separated parent domains an admin may register as a protected
    # system (``example.com`` also allows ``app.example.com``).  Empty = any
    # domain.  Set it so an admin can only onboard domains the organisation owns.
    protected_domain_allowlist: str = ""
    # First-run bootstrap administrator.  Created at startup when the password
    # is non-empty and the username does not exist yet; never overwritten
    # afterwards (rotate via PATCH /api/v1/users/{id}).  Empty = disabled.
    auth_bootstrap_admin_username: str = "admin"
    auth_bootstrap_admin_password: str = ""

    # Login brute-force guard: after this many failed attempts per
    # (client IP, username) inside the window, login answers 429.
    auth_login_max_failures: int = 5
    auth_login_window_seconds: int = 300

    # --- Legacy bootstrap (development / tests only) -------------------
    # Alembic is the authoritative schema mechanism (Phase 9.2).  This flag
    # exists so legacy `create_all` workflows can still be bootstrapped
    # explicitly; it is rejected in production.
    create_all_on_startup: bool = False

    # --- Phase 7 security-intelligence tunables -----------------------
    # Declared centrally; validated by `app.intelligence.config`.
    privileged_users: str = ""
    service_sensitivity: str = ""
    risk_weights: str = ""
    risk_level_boundaries: str = ""
    reputation_level_boundaries: str = ""

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------
    @field_validator("app_env")
    @classmethod
    def _validate_app_env(cls, value: str) -> str:
        normalized = (value or "").strip().lower()
        if normalized not in VALID_ENVIRONMENTS:
            raise ConfigurationError(
                "APP_ENV must be one of "
                f"{', '.join(VALID_ENVIRONMENTS)}; got {value!r}"
            )
        return normalized

    @field_validator("alert_webhook_url")
    @classmethod
    def _validate_webhook_url(cls, value: str) -> str:
        value = value.strip()
        if value and not value.lower().startswith(("http://", "https://")):
            raise ValueError("ALERT_WEBHOOK_URL must start with http:// or https://")
        return value

    @field_validator("anomaly_sensitivity")
    @classmethod
    def _validate_anomaly_sensitivity(cls, value: float) -> float:
        if not 0.001 <= value <= 0.2:
            raise ValueError("ANOMALY_SENSITIVITY must be between 0.001 and 0.2")
        return value

    @field_validator("anomaly_min_training_windows")
    @classmethod
    def _validate_anomaly_min_windows(cls, value: int) -> int:
        if value < 50:
            raise ValueError("ANOMALY_MIN_TRAINING_WINDOWS must be at least 50")
        return value

    @field_validator("anomaly_retrain_minutes", "anomaly_training_days")
    @classmethod
    def _validate_anomaly_positive(cls, value: int) -> int:
        if value < 1:
            raise ValueError("ANOMALY_RETRAIN_MINUTES and ANOMALY_TRAINING_DAYS must be at least 1")
        return value

    @field_validator("blocklist_cache_seconds")
    @classmethod
    def _validate_blocklist_cache(cls, value: int) -> int:
        if not 0 <= value <= 300:
            raise ValueError("BLOCKLIST_CACHE_SECONDS must be between 0 and 300")
        return value

    @field_validator("retention_days")
    @classmethod
    def _validate_retention_days(cls, value: int) -> int:
        if value < 0:
            raise ValueError("RETENTION_DAYS must be 0 (off) or a positive number of days")
        return value

    @field_validator("retention_interval_minutes")
    @classmethod
    def _validate_retention_interval(cls, value: int) -> int:
        if value < 1:
            raise ValueError("RETENTION_INTERVAL_MINUTES must be at least 1")
        return value

    @field_validator("retention_batch_size")
    @classmethod
    def _validate_retention_batch(cls, value: int) -> int:
        if not 100 <= value <= 50_000:
            raise ValueError("RETENTION_BATCH_SIZE must be between 100 and 50000")
        return value

    @field_validator("alert_email_min_severity")
    @classmethod
    def _validate_email_severity(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in ("low", "medium", "high", "critical"):
            raise ValueError("ALERT_EMAIL_MIN_SEVERITY must be low, medium, high or critical")
        return value

    @property
    def alert_email_recipients(self) -> list[str]:
        return [a.strip() for a in self.alert_email_to.split(",") if a.strip()]

    @field_validator("alert_webhook_min_severity")
    @classmethod
    def _validate_webhook_severity(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in ("low", "medium", "high", "critical"):
            raise ValueError("ALERT_WEBHOOK_MIN_SEVERITY must be low, medium, high or critical")
        return value

    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        normalized = (value or "").strip().upper()
        if normalized not in VALID_LOG_LEVELS:
            raise ConfigurationError(
                "LOG_LEVEL must be one of "
                f"{', '.join(VALID_LOG_LEVELS)}; got {value!r}"
            )
        return normalized

    @field_validator("database_url")
    @classmethod
    def _validate_database_url(cls, value: str) -> str:
        if not (value or "").strip():
            raise ConfigurationError("DATABASE_URL must not be empty")
        return value.strip()

    @model_validator(mode="after")
    def _validate_production(self) -> "Settings":
        """Reject configuration that would be unsafe in production."""
        if not self.is_production:
            return self

        if not self.cors_allowed_origins.strip():
            raise ConfigurationError(
                "CORS_ALLOWED_ORIGINS must be set explicitly when "
                "APP_ENV=production (development defaults are not allowed)"
            )
        if "*" in self.cors_origins:
            raise ConfigurationError(
                "CORS_ALLOWED_ORIGINS must not contain the '*' wildcard "
                "when APP_ENV=production"
            )
        if self.database_backend not in POSTGRESQL_DRIVERS:
            raise ConfigurationError(
                "DATABASE_URL must point at PostgreSQL when "
                f"APP_ENV=production; got {self.database_backend!r}"
            )
        if self.create_all_on_startup:
            raise ConfigurationError(
                "CREATE_ALL_ON_STARTUP must be disabled when "
                "APP_ENV=production; use Alembic migrations"
            )
        if not self.ingest_api_token_list:
            raise ConfigurationError(
                "INGEST_API_TOKENS must be set when APP_ENV=production; "
                "otherwise anyone who can reach the server can inject fake events"
            )
        for name, value in (
            ("DATABASE_URL", self.database_url),
            ("AUTH_BOOTSTRAP_ADMIN_PASSWORD", self.auth_bootstrap_admin_password),
        ):
            if PLACEHOLDER_MARKER in value.lower():
                raise ConfigurationError(
                    f"{name} still contains the '{PLACEHOLDER_MARKER}' placeholder "
                    "from .env.example; set a real secret when APP_ENV=production"
                )
        return self

    # ------------------------------------------------------------------
    # Derived values
    # ------------------------------------------------------------------
    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def cors_origins(self) -> list[str]:
        """Allowed browser origins for the current environment."""
        if self.cors_allowed_origins.strip():
            return [
                origin.strip()
                for origin in self.cors_allowed_origins.split(",")
                if origin.strip()
            ]
        if self.is_production:
            raise ConfigurationError(
                "CORS_ALLOWED_ORIGINS must be set explicitly when "
                "APP_ENV=production"
            )
        return list(DEVELOPMENT_CORS_ORIGINS)

    @property
    def cors_allow_credentials(self) -> bool:
        # A wildcard origin cannot be combined with credentials.
        return "*" not in self.cors_origins

    @property
    def ingest_api_token_list(self) -> list[str]:
        return [
            token.strip()
            for token in self.ingest_api_tokens.split(",")
            if token.strip()
        ]

    @property
    def protected_domain_allowlist_list(self) -> list[str]:
        return [
            item.strip().lower().strip(".")
            for item in self.protected_domain_allowlist.split(",")
            if item.strip().strip(".")
        ]

    @property
    def ip_management_api_token_list(self) -> list[str]:
        return [
            token.strip()
            for token in self.ip_management_api_tokens.split(",")
            if token.strip()
        ]

    @property
    def alert_triage_token_roles(self) -> dict[str, str]:
        """Map of API token -> triage role (``analyst`` or ``admin``).

        Entries are comma-separated ``token=role`` pairs.  A token without a
        role, or with an unrecognized role, is treated as the least-
        privileged ``analyst`` role so a misconfiguration can never silently
        grant admin rights.
        """

        roles: dict[str, str] = {}
        for entry in self.alert_triage_api_tokens.split(","):
            entry = entry.strip()
            if not entry:
                continue
            token, separator, role = entry.partition("=")
            token = token.strip()
            role = role.strip().lower() if separator else ""
            if not token:
                continue
            roles[token] = role if role in ("analyst", "admin") else "analyst"
        return roles

    @property
    def docs_enabled(self) -> bool:
        """Interactive API docs are development-only."""
        return not self.is_production

    @property
    def database_backend(self) -> str:
        """Driver family of ``DATABASE_URL`` (e.g. ``postgresql``)."""
        return (
            self.database_url.split(":", 1)[0].split("+", 1)[0].strip()
        )

    @property
    def log_level_value(self) -> int:
        """``LOG_LEVEL`` resolved to a :mod:`logging` level constant."""
        return getattr(logging, self.log_level, logging.INFO)


settings = Settings()