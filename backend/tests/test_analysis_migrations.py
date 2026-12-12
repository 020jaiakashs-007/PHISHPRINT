from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlite3 import Connection as SQLiteConnection

from app.models.analysis import AnalysisRecord

_PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _config(database_path: Path) -> Config:
    config = Config(str(_PROJECT_ROOT / "alembic.ini"))
    config.attributes["database_url"] = (
        f"sqlite:///{database_path.as_posix()}"
    )
    return config


def test_analysis_migration_upgrade_repeat_downgrade_and_reupgrade(tmp_path):
    database_path = tmp_path / "analysis-migration.sqlite3"
    config = _config(database_path)

    command.upgrade(config, "head")
    command.upgrade(config, "head")

    engine = create_engine(f"sqlite:///{database_path.as_posix()}")
    try:
        inspector = inspect(engine)
        assert {
            "analysis_records",
            "analysis_engine_checks",
            "analysis_findings",
            "users",
            "auth_sessions",
        }.issubset(set(inspector.get_table_names()))
        assert {
            "ix_analysis_records_user_created_at",
            "ix_analysis_records_user_status_created_at",
        }.issubset(
            {index["name"] for index in inspector.get_indexes("analysis_records")}
        )
        record_fk = inspector.get_foreign_keys("analysis_records")[0]
        assert record_fk["referred_table"] == "users"
        assert record_fk["constrained_columns"] == ["user_id"]
        assert {
            foreign_key["referred_table"]
            for foreign_key in inspector.get_foreign_keys("analysis_findings")
        } == {"analysis_records"}
        with engine.connect() as connection:
            assert connection.scalar(text("PRAGMA foreign_keys")) == 0
    finally:
        engine.dispose()

    command.downgrade(config, "0001_auth")
    engine = create_engine(f"sqlite:///{database_path.as_posix()}")
    try:
        tables = set(inspect(engine).get_table_names())
        assert "analysis_records" not in tables
        assert "analysis_engine_checks" not in tables
        assert "analysis_findings" not in tables
        assert {"users", "auth_sessions"}.issubset(tables)
    finally:
        engine.dispose()

    command.upgrade(config, "head")
    engine = create_engine(f"sqlite:///{database_path.as_posix()}")
    try:
        assert "analysis_records" in inspect(engine).get_table_names()
    finally:
        engine.dispose()


def test_analysis_foreign_key_is_enforced_by_migration_schema(tmp_path):
    database_path = tmp_path / "analysis-fk.sqlite3"
    command.upgrade(_config(database_path), "head")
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
                AnalysisRecord(
                    analysis_id=uuid4(),
                    user_id=uuid4(),
                    submitted_url="https://example.com/",
                    normalized_url="https://example.com/",
                    risk_score=0,
                    risk_classification="LOW RISK",
                    verdict="LOW RISK",
                    confidence_score=80,
                    confidence_level="HIGH",
                    confidence_components={},
                    analysis_status="completed",
                    analyzed_at=datetime.now(timezone.utc),
                    reasons=["test"],
                    recommended_actions=["test"],
                    limitations=["test"],
                )
            )
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()
    finally:
        engine.dispose()
