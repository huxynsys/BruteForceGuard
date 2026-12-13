from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.core.config import settings


def engine_options(url: str) -> dict:
    """Engine keyword arguments for a database URL.

    PostgreSQL gets a sized pool: every ingest request holds one connection while
    it runs detection, so the SQLAlchemy default (5 + 10) is exhausted by a modest
    burst. A short pool timeout turns exhaustion into a quick error instead of a
    30 s hang. SQLite (tests, development) uses its own pool and takes none of
    these arguments.

    ``plan_cache_mode=force_custom_plan``: psycopg prepares a statement on its
    sixth use, and PostgreSQL may then reuse one *generic* plan built for an
    average value. The detectors run the same few statements for every event on
    data that is very uneven (one attacking IP can own most rows). Measured on 1.5M
    rows, the generic plan made the single-account query 27x slower (299 ms vs
    11 ms) exactly while an attack was in progress. A custom plan is chosen from
    the real values every time, and parsing is still saved.
    """
    if url.startswith("sqlite"):
        return {}
    options: dict = {
        "pool_size": settings.db_pool_size,
        "max_overflow": settings.db_max_overflow,
        "pool_timeout": settings.db_pool_timeout_seconds,
    }
    if settings.db_force_custom_plans:
        options["connect_args"] = {"options": "-c plan_cache_mode=force_custom_plan"}
    return options


engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    **engine_options(settings.database_url),
)


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()