"""Versioned URL analysis endpoint."""

import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.v1.routes.auth import get_optional_current_user
from app.api.v1.schemas.analysis import (
    AnalysisResponse,
    ErrorResponse,
    URLAnalysisRequest,
)
from app.db import get_db
from app.models.auth import User
from app.services.analysis_persistence import (
    AnalysisOwnershipConflict,
    persist_analysis,
)
from app.security.sanitization import sanitize_payload
from phishprint_engine.application.orchestration import URLAnalysisOrchestrator
from phishprint_engine.application.risk_scoring import RiskScorer

router = APIRouter()
logger = logging.getLogger(__name__)

_LIMITATIONS = [
    "Analysis uses offline heuristic indicators and does not verify site ownership or legitimacy.",
    "No DNS, HTTP, browser, or external reputation checks are performed.",
    "Risk weights are heuristic and are not calibrated probabilities.",
]


def get_orchestrator() -> URLAnalysisOrchestrator:
    """Provide the offline analysis orchestration service."""
    return URLAnalysisOrchestrator()


def get_risk_scorer() -> RiskScorer:
    """Provide the configured deterministic risk scorer."""
    return RiskScorer()


@router.post(
    "/analyze",
    response_model=AnalysisResponse,
    responses={
        422: {"model": ErrorResponse, "description": "Invalid request or URL."},
        500: {"model": ErrorResponse, "description": "Analysis result unavailable."},
    },
    tags=["analysis"],
)
def analyze_url(
    request: URLAnalysisRequest,
    orchestrator: URLAnalysisOrchestrator = Depends(get_orchestrator),
    scorer: RiskScorer = Depends(get_risk_scorer),
    current_user: Optional[User] = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
) -> AnalysisResponse:
    """Analyze a URL locally and return findings with an explainable assessment."""
    try:
        analysis = orchestrator.analyze(request.url)
        if analysis.input_status != "valid":
            raise HTTPException(
                status_code=422,
                detail={
                    "code": "invalid_url",
                    "message": (
                        "The submitted value is not a valid supported HTTP(S) URL."
                    ),
                    "errors": analysis.input_errors,
                },
            )

        assessment = scorer.score(analysis)
        if (
            assessment.risk_score is None
            or assessment.risk_classification is None
        ):
            raise HTTPException(
                status_code=500,
                detail={
                    "code": "analysis_result_unavailable",
                    "message": "A risk assessment could not be produced.",
                    "errors": [],
                },
            )

        limitations = list(_LIMITATIONS)
        if assessment.verdict == "INCONCLUSIVE":
            limitations.append(
                "The available checks or evidence are insufficient for a conclusive verdict."
            )

        response = AnalysisResponse(
            analysis_id=analysis.analysis_id,
            submitted_url=analysis.submitted_url,
            normalized_url=analysis.normalized_url,
            input_status="valid",
            analysis_status=(
                "inconclusive"
                if assessment.verdict == "INCONCLUSIVE"
                else "completed"
            ),
            engine_results=analysis.checks,
            findings=assessment.scored_findings,
            risk_score=assessment.risk_score,
            risk_classification=assessment.risk_classification,
            verdict=assessment.verdict,
            confidence=assessment.confidence,
            analyzed_at=analysis.analyzed_at,
            reasons=assessment.reasons,
            recommended_actions=assessment.recommended_actions,
            limitations=limitations,
        )
        safe_response = sanitize_payload(response.model_dump(mode="python"))
        validated_response = AnalysisResponse.model_validate(safe_response)
        if current_user is not None:
            try:
                persist_analysis(db, current_user, validated_response)
            except AnalysisOwnershipConflict:
                raise HTTPException(
                    status_code=409,
                    detail={
                        "code": "analysis_conflict",
                        "message": "The analysis could not be saved.",
                        "errors": [],
                    },
                ) from None
        return validated_response
    except HTTPException:
        raise
    except SQLAlchemyError:
        raise
    except Exception as error:
        logger.error("URL analysis failed (%s)", type(error).__name__)
        raise HTTPException(
            status_code=500,
            detail={
                "code": "analysis_result_unavailable",
                "message": "The analysis result is temporarily unavailable.",
                "errors": [],
            },
        ) from None
