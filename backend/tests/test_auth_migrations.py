from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from sqlite3 import Connection as SQLiteConnection
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import db as database
from app.core.config import Settings
from app.models.auth import AuthSession, User

_PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _config(database_path: Path) -> Config:
    config = Config(str(_PROJECT_ROOT / "alembic.ini"))
    config.attributes["database_url"] = (
        f"sqlite:///{database_path.as_posix()}"
    )
    return config


def test_fresh_migration_repeat_upgrade_and_schema_rollback(tmp_path):
    database_path = tmp_path / "migration.sqlite3"
    config = _config(database_path)

    command.upgrade(config, "head")
    command.upgrade(config, "head")

    engine = create_engine(f"sqlite:///{database_path.as_posix()}")
    try:
        inspector = inspect(engine)
        assert {"users", "auth_sessions", "alembic_version"}.issubset(
            set(inspector.get_table_names())
        )
        assert {index["name"] for index in inspector.get_indexes("users")} == set()
        assert "username" in {
            column["name"] for column in inspector.get_columns("users")
        }
        assert "password_hash" in {
            column["name"] for column in inspector.get_columns("users")
        }
        assert inspector.get_foreign_keys("auth_sessions")[0]["referred_table"] == (
            "users"
        )
    finally:
        engine.dispose()

    command.downgrade(config, "base")
    command.upgrade(config, "head")

    engine = create_engine(f"sqlite:///{database_path.as_posix()}")
    try:
        assert {"users", "auth_sessions"}.issubset(
            set(inspect(engine).get_table_names())
        )
    finally:
        engine.dispose()


def test_database_constraints_and_foreign_keys_are_enforced(tmp_path):
    database_path = tmp_path / "constraints.sqlite3"
    config = _config(database_path)
    command.upgrade(config, "head")
    engine = create_engine(f"sqlite:///{database_path.as_posix()}")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(
        dbapi_connection: SQLiteConnection,
        _connection_record: object,
    ) -> None:
        dbapi_connection.execute("PRAGMA foreign_keys=ON")

    try:
        with engine.connect() as connection:
            assert connection.scalar(text("PRAGMA foreign_keys")) == 1

        with Session(engine) as db:
            db.add(
                AuthSession(
                    token_hash="a" * 64,
                    user_id=uuid4(),
                    expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
                )
            )
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()

            db.add(
                User(
                    username="Bad Username",
                    password_hash="$argon2id$test",
                )
            )
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()

            db.add(
                User(
                    username="badpassword",
                    password_hash="plaintext-is-not-allowed",
                )
            )
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()
    finally:
        engine.dispose()


def test_application_engine_enables_foreign_keys_without_creating_tables(
    monkeypatch,
    tmp_path,
):
    database_path = tmp_path / "engine.sqlite3"
    monkeypatch.setattr(
        database,
        "get_settings",
        lambda: Settings(database_url=f"sqlite:///{database_path.as_posix()}"),
    )
    database.get_session_factory.cache_clear()
    database.get_engine.cache_clear()
    engine = database.get_engine()

    try:
        with engine.connect() as connection:
            assert connection.scalar(text("PRAGMA foreign_keys")) == 1
            assert inspect(connection).get_table_names() == []
    finally:
        engine.dispose()
        database.get_session_factory.cache_clear()
        database.get_engine.cache_clear()
