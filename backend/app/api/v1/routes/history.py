from __future__ import annotations

from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from app.api.v1.routes.auth import get_current_user
from app.api.v1.schemas.history import (
    AnalysisHistoryDetail,
    AnalysisHistoryListResponse,
    AnalysisHistorySummary,
    AnalysisStatus,
)
from app.db import get_db
from app.models.analysis import AnalysisRecord
from app.models.auth import User
from app.security.sanitization import sanitize_payload
from phishprint_engine.application.risk_scoring import RiskClassification

router = APIRouter(prefix="/analyses", tags=["analysis history"])

_MAX_LIMIT = 100
_MAX_OFFSET = 1_000_000
_NOT_FOUND = {
    "code": "analysis_not_found",
    "message": "Analysis not found.",
    "errors": [],
}


def _summary_payload(record: AnalysisRecord) -> dict[str, object]:
    return {
        "analysis_id": record.analysis_id,
        "submitted_url": record.submitted_url,
        "normalized_url": record.normalized_url,
        "risk_score": record.risk_score,
        "risk_classification": record.risk_classification,
        "verdict": record.verdict,
        "confidence_score": record.confidence_score,
        "confidence_level": record.confidence_level,
        "analysis_status": record.analysis_status,
        "analyzed_at": record.analyzed_at,
        "created_at": record.created_at,
    }


def _detail_payload(record: AnalysisRecord) -> dict[str, object]:
    payload = _summary_payload(record)
    payload.update(
        {
            "confidence_components": record.confidence_components,
            "reasons": record.reasons,
            "recommended_actions": record.recommended_actions,
            "limitations": record.limitations,
            "engine_checks": [
                {
                    "engine": check.engine,
                    "status": check.status,
                    "finding_count": check.finding_count,
                    "unavailable_reason": check.unavailable_reason,
                    "error_type": check.error_type,
                }
                for check in record.engine_checks
            ],
            "findings": [
                {
                    "position": finding.position,
                    "rule_id": finding.rule_id,
                    "category": finding.category,
                    "severity": finding.severity,
                    "confidence": finding.confidence,
                    "title": finding.title,
                    "description": finding.description,
                    "evidence": finding.evidence,
                    "recommended_action": finding.recommended_action,
                    "source_engines": finding.source_engines,
                    "severity_weight": finding.severity_weight,
                    "evidence_quality": finding.evidence_quality,
                    "score_contribution": finding.score_contribution,
                    "duplicate_count": finding.duplicate_count,
                    "aggregation_notes": finding.aggregation_notes,
                }
                for finding in record.findings
            ],
        }
    )
    return payload


def _not_found() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=_NOT_FOUND,
    )


@router.get("", response_model=AnalysisHistoryListResponse)
def list_analyses(
    response: Response,
    limit: int = Query(default=50, ge=1, le=_MAX_LIMIT),
    offset: int = Query(default=0, ge=0, le=_MAX_OFFSET),
    risk_classification: Optional[RiskClassification] = None,
    analysis_status: Optional[AnalysisStatus] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnalysisHistoryListResponse:
    """List only the authenticated user's analyses, newest first."""
    response.headers["Cache-Control"] = "no-store"
    filters = [AnalysisRecord.user_id == current_user.id]
    if risk_classification is not None:
        filters.append(
            AnalysisRecord.risk_classification == risk_classification
        )
    if analysis_status is not None:
        filters.append(AnalysisRecord.analysis_status == analysis_status)

    total = db.scalar(
        select(func.count())
        .select_from(AnalysisRecord)
        .where(*filters)
    )
    records = db.scalars(
        select(AnalysisRecord)
        .where(*filters)
        .order_by(
            AnalysisRecord.created_at.desc(),
            AnalysisRecord.analysis_id.desc(),
        )
        .limit(limit)
        .offset(offset)
    ).all()
    items = [
        AnalysisHistorySummary.model_validate(
            sanitize_payload(_summary_payload(record))
        )
        for record in records
    ]
    return AnalysisHistoryListResponse(
        items=items,
        total=total or 0,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{analysis_id}",
    response_model=AnalysisHistoryDetail,
)
def get_analysis(
    analysis_id: UUID,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnalysisHistoryDetail:
    """Retrieve one analysis only when it belongs to the authenticated user."""
    response.headers["Cache-Control"] = "no-store"
    record = db.scalar(
        select(AnalysisRecord)
        .options(
            selectinload(AnalysisRecord.engine_checks),
            selectinload(AnalysisRecord.findings),
        )
        .where(
            AnalysisRecord.analysis_id == analysis_id,
            AnalysisRecord.user_id == current_user.id,
        )
    )
    if record is None:
        raise _not_found()
    return AnalysisHistoryDetail.model_validate(
        sanitize_payload(_detail_payload(record))
    )


@router.delete(
    "/{analysis_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_analysis(
    analysis_id: UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Delete one owned analysis; child rows are removed by FK cascades."""
    try:
        record = db.scalar(
            select(AnalysisRecord).where(
                AnalysisRecord.analysis_id == analysis_id,
                AnalysisRecord.user_id == current_user.id,
            )
        )
        if record is None:
            raise _not_found()
        db.delete(record)
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        raise
    return Response(
        status_code=status.HTTP_204_NO_CONTENT,
        headers={"Cache-Control": "no-store"},
    )
