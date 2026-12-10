from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.core.config import settings


# PostgreSQL gets a sized pool: every ingest request holds one connection while it
# runs detection, so the SQLAlchemy default (5 + 10) is exhausted by a modest burst.
# A short pool timeout turns exhaustion into a quick error instead of a 30 s hang.
# SQLite (tests, development) uses its own pool and takes none of these arguments.
_pool_options: dict = {}
if not settings.database_url.startswith("sqlite"):
    _pool_options = {
        "pool_size": settings.db_pool_size,
        "max_overflow": settings.db_max_overflow,
        "pool_timeout": settings.db_pool_timeout_seconds,
    }

engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    **_pool_options,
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