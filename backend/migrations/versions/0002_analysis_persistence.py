"""Persist sanitized analysis results owned by authenticated users."""

from alembic import op
import sqlalchemy as sa

revision = "0002_analysis_persistence"
down_revision = "0001_auth"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "analysis_records",
        sa.Column("analysis_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("submitted_url", sa.String(length=8192), nullable=False),
        sa.Column("normalized_url", sa.String(length=8192), nullable=True),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("risk_classification", sa.String(length=32), nullable=False),
        sa.Column("verdict", sa.String(length=32), nullable=False),
        sa.Column("confidence_score", sa.Float(), nullable=False),
        sa.Column("confidence_level", sa.String(length=16), nullable=False),
        sa.Column("confidence_components", sa.JSON(), nullable=False),
        sa.Column("analysis_status", sa.String(length=16), nullable=False),
        sa.Column("analyzed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("recommended_actions", sa.JSON(), nullable=False),
        sa.Column("limitations", sa.JSON(), nullable=False),
        sa.CheckConstraint(
            "length(submitted_url) <= 8192",
            name="ck_analysis_records_submitted_url_length",
        ),
        sa.CheckConstraint(
            "normalized_url IS NULL OR length(normalized_url) <= 8192",
            name="ck_analysis_records_normalized_url_length",
        ),
        sa.CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100",
            name="ck_analysis_records_risk_score",
        ),
        sa.CheckConstraint(
            "risk_classification IN ('LOW RISK', 'MEDIUM RISK', 'HIGH RISK')",
            name="ck_analysis_records_risk_classification",
        ),
        sa.CheckConstraint(
            "verdict IN ('LOW RISK', 'MEDIUM RISK', 'HIGH RISK', 'INCONCLUSIVE')",
            name="ck_analysis_records_verdict",
        ),
        sa.CheckConstraint(
            "confidence_score >= 0 AND confidence_score <= 100",
            name="ck_analysis_records_confidence_score",
        ),
        sa.CheckConstraint(
            "confidence_level IN ('LOW', 'MEDIUM', 'HIGH')",
            name="ck_analysis_records_confidence_level",
        ),
        sa.CheckConstraint(
            "analysis_status IN ('completed', 'inconclusive')",
            name="ck_analysis_records_status",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("analysis_id"),
    )
    op.create_index(
        "ix_analysis_records_user_created_at",
        "analysis_records",
        ["user_id", "created_at"],
    )
    op.create_index(
        "ix_analysis_records_user_status_created_at",
        "analysis_records",
        ["user_id", "analysis_status", "created_at"],
    )
    op.create_table(
        "analysis_engine_checks",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("analysis_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("engine", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("finding_count", sa.Integer(), nullable=False),
        sa.Column("unavailable_reason", sa.String(length=64), nullable=True),
        sa.Column("error_type", sa.String(length=255), nullable=True),
        sa.CheckConstraint(
            "engine IN ('domain_intelligence', 'url_obfuscation')",
            name="ck_analysis_engine_checks_engine",
        ),
        sa.CheckConstraint(
            "status IN ('completed_with_findings', 'completed_no_findings', 'unavailable')",
            name="ck_analysis_engine_checks_status",
        ),
        sa.CheckConstraint(
            "unavailable_reason IS NULL OR unavailable_reason IN "
            "('invalid_input', 'input_too_long', 'engine_failure')",
            name="ck_analysis_engine_checks_unavailable_reason",
        ),
        sa.CheckConstraint(
            "finding_count >= 0",
            name="ck_analysis_engine_checks_finding_count",
        ),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["analysis_records.analysis_id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "analysis_id",
            "engine",
            name="uq_analysis_engine_checks_analysis_engine",
        ),
    )
    op.create_index(
        "ix_analysis_engine_checks_analysis_id",
        "analysis_engine_checks",
        ["analysis_id"],
    )
    op.create_table(
        "analysis_findings",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("analysis_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.String(length=255), nullable=False),
        sa.Column("category", sa.String(length=255), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("title", sa.String(length=1024), nullable=False),
        sa.Column("description", sa.String(length=8192), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("recommended_action", sa.String(length=4096), nullable=False),
        sa.Column("source_engines", sa.JSON(), nullable=False),
        sa.Column("severity_weight", sa.Float(), nullable=False),
        sa.Column("evidence_quality", sa.Float(), nullable=False),
        sa.Column("score_contribution", sa.Float(), nullable=False),
        sa.Column("duplicate_count", sa.Integer(), nullable=False),
        sa.Column("aggregation_notes", sa.JSON(), nullable=False),
        sa.CheckConstraint(
            "position >= 0",
            name="ck_analysis_findings_position",
        ),
        sa.CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high')",
            name="ck_analysis_findings_severity",
        ),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 1",
            name="ck_analysis_findings_confidence",
        ),
        sa.CheckConstraint(
            "severity_weight >= 0 AND severity_weight <= 100",
            name="ck_analysis_findings_severity_weight",
        ),
        sa.CheckConstraint(
            "evidence_quality >= 0 AND evidence_quality <= 1",
            name="ck_analysis_findings_evidence_quality",
        ),
        sa.CheckConstraint(
            "score_contribution >= 0 AND score_contribution <= 100",
            name="ck_analysis_findings_score_contribution",
        ),
        sa.CheckConstraint(
            "duplicate_count >= 0",
            name="ck_analysis_findings_duplicate_count",
        ),
        sa.CheckConstraint(
            "length(rule_id) BETWEEN 1 AND 255",
            name="ck_analysis_findings_rule_id_length",
        ),
        sa.CheckConstraint(
            "length(category) BETWEEN 1 AND 255",
            name="ck_analysis_findings_category_length",
        ),
        sa.CheckConstraint(
            "length(title) BETWEEN 1 AND 1024",
            name="ck_analysis_findings_title_length",
        ),
        sa.CheckConstraint(
            "length(description) BETWEEN 1 AND 8192",
            name="ck_analysis_findings_description_length",
        ),
        sa.CheckConstraint(
            "length(recommended_action) BETWEEN 1 AND 4096",
            name="ck_analysis_findings_action_length",
        ),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["analysis_records.analysis_id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "analysis_id",
            "position",
            name="uq_analysis_findings_analysis_position",
        ),
    )
    op.create_index(
        "ix_analysis_findings_analysis_id",
        "analysis_findings",
        ["analysis_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_analysis_findings_analysis_id", table_name="analysis_findings")
    op.drop_table("analysis_findings")
    op.drop_index(
        "ix_analysis_engine_checks_analysis_id",
        table_name="analysis_engine_checks",
    )
    op.drop_table("analysis_engine_checks")
    op.drop_index(
        "ix_analysis_records_user_status_created_at",
        table_name="analysis_records",
    )
    op.drop_index(
        "ix_analysis_records_user_created_at",
        table_name="analysis_records",
    )
    op.drop_table("analysis_records")
