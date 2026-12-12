"""Persist sanitized analysis results for authenticated owners only."""

from __future__ import annotations

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.v1.schemas.analysis import AnalysisResponse
from app.models.analysis import (
    AnalysisEngineCheck,
    AnalysisFinding,
    AnalysisRecord,
)
from app.models.auth import User
from app.security.sanitization import sanitize_payload


class AnalysisOwnershipConflict(Exception):
    """An analysis identifier is already owned by a different user."""


def persist_analysis(
    db: Session,
    owner: User,
    response: AnalysisResponse,
) -> bool:
    """Persist one sanitized analysis; return False for an idempotent retry."""
    if owner.disabled:
        raise AnalysisOwnershipConflict

    sanitized_data = sanitize_payload(response.model_dump(mode="python"))
    safe_response = AnalysisResponse.model_validate(sanitized_data)
    existing = db.get(AnalysisRecord, safe_response.analysis_id)
    if existing is not None:
        if existing.user_id != owner.id:
            raise AnalysisOwnershipConflict
        return False

    record = AnalysisRecord(
        analysis_id=safe_response.analysis_id,
        user_id=owner.id,
        submitted_url=safe_response.submitted_url,
        normalized_url=safe_response.normalized_url,
        risk_score=safe_response.risk_score,
        risk_classification=safe_response.risk_classification,
        verdict=safe_response.verdict,
        confidence_score=safe_response.confidence.score,
        confidence_level=safe_response.confidence.level,
        confidence_components=safe_response.confidence.components.model_dump(
            mode="json"
        ),
        analysis_status=safe_response.analysis_status,
        analyzed_at=safe_response.analyzed_at,
        reasons=safe_response.reasons,
        recommended_actions=safe_response.recommended_actions,
        limitations=safe_response.limitations,
        engine_checks=[
            AnalysisEngineCheck(
                engine=check.engine,
                status=check.status,
                finding_count=check.finding_count,
                unavailable_reason=check.unavailable_reason,
                error_type=check.error_type,
            )
            for check in safe_response.engine_results
        ],
        findings=[
            AnalysisFinding(
                position=position,
                rule_id=finding.rule_id,
                category=finding.category,
                severity=finding.severity,
                confidence=finding.confidence,
                title=finding.title,
                description=finding.description,
                evidence=finding.evidence,
                recommended_action=finding.recommended_action,
                source_engines=finding.source_engines,
                severity_weight=finding.severity_weight,
                evidence_quality=finding.evidence_quality,
                score_contribution=finding.score_contribution,
                duplicate_count=finding.duplicate_count,
                aggregation_notes=finding.aggregation_notes,
            )
            for position, finding in enumerate(safe_response.findings)
        ],
    )

    db.add(record)
    try:
        db.flush()
        db.commit()
        return True
    except IntegrityError:
        db.rollback()
        try:
            existing = db.get(AnalysisRecord, safe_response.analysis_id)
        except SQLAlchemyError:
            db.rollback()
            raise
        if existing is not None:
            if existing.user_id != owner.id:
                raise AnalysisOwnershipConflict from None
            return False
        raise
    except Exception:
        db.rollback()
        raise
