"""Centralized SQLite database configuration and session management for TraceGuard."""

from collections.abc import Generator
import logging

from sqlalchemy import Engine, create_engine, event, inspect, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import DATABASE_URL, ensure_storage_dirs

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    """Declarative base class for all TraceGuard SQLAlchemy ORM models."""


def _configure_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
    """Enable SQLite foreign-key enforcement and WAL journal mode safely."""
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()


def build_engine(database_url: str = DATABASE_URL) -> Engine:
    """Create a configured SQLAlchemy engine for SQLite."""
    connect_args: dict[str, object] = {}
    if database_url.startswith("sqlite"):
        # Required when SQLite connections may be accessed across FastAPI worker threads.
        connect_args["check_same_thread"] = False

    created_engine = create_engine(
        database_url,
        connect_args=connect_args,
        future=True,
        pool_pre_ping=True,
    )

    if database_url.startswith("sqlite"):
        event.listen(created_engine, "connect", _configure_sqlite_pragmas)

    return created_engine


engine: Engine = build_engine(DATABASE_URL)

SessionLocal: sessionmaker[Session] = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
    class_=Session,
)


def _ensure_backward_compatible_columns(active_engine: Engine) -> None:
    """Safely add newly introduced optional columns on existing SQLite databases."""
    if active_engine.dialect.name != "sqlite":
        return

    inspector = inspect(active_engine)
    table_names = set(inspector.get_table_names())

    with active_engine.begin() as conn:
        if "normalized_events" in table_names:
            existing_event_cols = {
                col["name"] for col in inspector.get_columns("normalized_events")
            }
            for col_name, col_ddl in (
                ("parser_name", "VARCHAR(100)"),
                ("hostname", "VARCHAR(255)"),
                ("metadata_json", "TEXT"),
            ):
                if col_name not in existing_event_cols:
                    conn.execute(
                        text(f"ALTER TABLE normalized_events ADD COLUMN {col_name} {col_ddl}")
                    )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_normalized_events_parser_name "
                    "ON normalized_events (parser_name)"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_normalized_events_hostname "
                    "ON normalized_events (hostname)"
                )
            )

        if "source_configurations" in table_names:
            existing_cfg_cols = {
                col["name"] for col in inspector.get_columns("source_configurations")
            }
            for col_name, col_ddl in (
                ("evidence_id", "VARCHAR(64)"),
                ("reference_year", "INTEGER"),
                ("dst_fold", "INTEGER"),
            ):
                if col_name not in existing_cfg_cols:
                    conn.execute(
                        text(
                            f"ALTER TABLE source_configurations ADD COLUMN {col_name} {col_ddl}"
                        )
                    )
            conn.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS ix_source_configurations_evidence_id "
                    "ON source_configurations (evidence_id)"
                )
            )


def init_db(target_engine: Engine | None = None) -> None:
    """Initialize database tables if they do not exist.

    Existing databases and records are never dropped or recreated.
    """
    active_engine = target_engine or engine

    try:
        if active_engine.url.drivername.startswith("sqlite") and active_engine.url.database not in (
            None,
            "",
            ":memory:",
        ):
            ensure_storage_dirs()

        # Import models so all tables are registered on Base.metadata before create_all.
        import app.models  # noqa: F401

        Base.metadata.create_all(bind=active_engine)
        _ensure_backward_compatible_columns(active_engine)
    except SQLAlchemyError as exc:
        logger.exception("Failed to initialize database schema.")
        raise RuntimeError("Database initialization failed.") from exc


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    except SQLAlchemyError:
        db.rollback()
        logger.exception("Database session error; transaction rolled back.")
        raise
    finally:
        db.close()


def get_expected_table_names() -> list[str]:
    """Return sorted table names registered on TraceGuard's SQLAlchemy metadata."""
    import app.models  # noqa: F401

    return sorted(Base.metadata.tables.keys())


def get_database_status(target_engine: Engine | None = None) -> dict[str, object]:
    """Inspect database connectivity and schema initialization without exposing file paths."""
    active_engine = target_engine or engine
    expected_tables = get_expected_table_names()

    try:
        with active_engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        existing_tables = sorted(inspect(active_engine).get_table_names())
        initialized = all(table in existing_tables for table in expected_tables)
        return {
            "connection_status": "connected",
            "engine": active_engine.dialect.name,
            "tables": existing_tables,
            "expected_tables": expected_tables,
            "initialized": initialized,
        }
    except SQLAlchemyError:
        logger.exception("Database health inspection failed.")
        return {
            "connection_status": "error",
            "engine": active_engine.dialect.name,
            "tables": [],
            "expected_tables": expected_tables,
            "initialized": False,
            "detail": "Unable to establish a database connection.",
        }
