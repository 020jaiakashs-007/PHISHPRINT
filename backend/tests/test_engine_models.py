from datetime import datetime, timezone
from uuid import uuid4

from phishprint_engine.domain.models import AnalysisResult, Finding


def test_analysis_result_starts_with_no_findings() -> None:
    result = AnalysisResult(
        analysis_id=uuid4(),
        submitted_url="https://example.test",
        normalized_url="https://example.test/",
        analyzed_at=datetime.now(timezone.utc),
    )

    assert result.findings == []
    assert result.engine_version == "0.1.0"


def test_finding_preserves_explanatory_evidence() -> None:
    finding = Finding(
        rule_id="example-rule",
        category="example",
        severity="info",
        confidence=1.0,
        title="Example finding",
        description="A model-only fixture.",
        evidence=["example evidence"],
        recommended_action="Review the example.",
    )

    assert finding.evidence == ["example evidence"]
