"""Application-layer orchestration for offline URL analysis engines."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Sequence
from urllib.parse import urlunsplit
from uuid import UUID, uuid4

from phishprint_engine.domain.intelligence import analyze_domain, analyze_obfuscation
from phishprint_engine.domain.models import (
    AnalysisResult,
    EngineCheck,
    Finding,
    UnifiedFinding,
)
from phishprint_engine.domain.url import URLParseResult
from phishprint_engine.domain.url_parser import parse_url

logger = logging.getLogger(__name__)

FindingEngine = Callable[[URLParseResult], Sequence[Finding]]
Clock = Callable[[], datetime]
AnalysisIdFactory = Callable[[], UUID]

_DOMAIN_ENGINE = "domain_intelligence"
_OBFUSCATION_ENGINE = "url_obfuscation"
_ENGINE_ORDER = (_DOMAIN_ENGINE, _OBFUSCATION_ENGINE)
_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


class URLAnalysisOrchestrator:
    """Run independent analysis engines and aggregate their findings."""

    def __init__(
        self,
        domain_engine: FindingEngine | None = None,
        obfuscation_engine: FindingEngine | None = None,
        clock: Clock | None = None,
        analysis_id_factory: AnalysisIdFactory | None = None,
    ) -> None:
        self._engines: dict[str, FindingEngine] = {
            _DOMAIN_ENGINE: domain_engine or analyze_domain,
            _OBFUSCATION_ENGINE: obfuscation_engine or analyze_obfuscation,
        }
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._analysis_id_factory = analysis_id_factory or uuid4

    def analyze(self, submitted_url: str) -> AnalysisResult:
        """Parse, normalize, and analyze a submitted URL without network access."""
        if not isinstance(submitted_url, str):
            raise TypeError("submitted_url must be a string")

        parsed_url = parse_url(submitted_url)
        input_too_long = "url_too_long" in parsed_url.errors
        engine_findings: dict[str, list[Finding]] = {}
        checks: list[EngineCheck] = []

        if input_too_long:
            for engine_name in _ENGINE_ORDER:
                checks.append(
                    self._unavailable_check(engine_name, "input_too_long")
                )
        else:
            if parsed_url.validation_status == "valid":
                domain_findings, domain_check = self._run_engine(
                    _DOMAIN_ENGINE, parsed_url
                )
                engine_findings[_DOMAIN_ENGINE] = domain_findings
                checks.append(domain_check)
            else:
                checks.append(
                    self._unavailable_check(_DOMAIN_ENGINE, "invalid_input")
                )

            obfuscation_findings, obfuscation_check = self._run_engine(
                _OBFUSCATION_ENGINE, parsed_url
            )
            engine_findings[_OBFUSCATION_ENGINE] = obfuscation_findings
            checks.append(obfuscation_check)

        normalization_notes: list[str] = []
        if (
            parsed_url.components.username_present
            or parsed_url.components.password_present
        ):
            normalization_notes.append("userinfo_omitted_from_normalized_url")

        return AnalysisResult(
            analysis_id=self._analysis_id_factory(),
            submitted_url=submitted_url,
            normalized_url=_normalized_url(parsed_url),
            analyzed_at=self._clock(),
            input_status=parsed_url.validation_status,
            input_errors=list(parsed_url.errors),
            normalization_notes=normalization_notes,
            checks=checks,
            findings=_aggregate_findings(engine_findings),
        )

    def _run_engine(
        self, engine_name: str, parsed_url: URLParseResult
    ) -> tuple[list[Finding], EngineCheck]:
        try:
            result = self._engines[engine_name](parsed_url)
            if not isinstance(result, (list, tuple)):
                raise TypeError("Analysis engines must return a list or tuple")
            findings = [Finding.model_validate(item) for item in result]
        except Exception as error:
            error_type = type(error).__name__
            logger.error(
                "Analysis engine %s is unavailable (%s)",
                engine_name,
                error_type,
            )
            return [], self._unavailable_check(
                engine_name,
                "engine_failure",
                error_type=error_type,
            )

        status = (
            "completed_with_findings"
            if findings
            else "completed_no_findings"
        )
        return findings, EngineCheck(
            engine=engine_name,
            status=status,
            finding_count=len(findings),
        )

    @staticmethod
    def _unavailable_check(
        engine_name: str,
        reason: str,
        error_type: str | None = None,
    ) -> EngineCheck:
        return EngineCheck(
            engine=engine_name,
            status="unavailable",
            finding_count=0,
            unavailable_reason=reason,
            error_type=error_type,
        )


def _normalized_url(parsed_url: URLParseResult) -> str | None:
    """Build a credential-free URL using parser-normalized components."""
    components = parsed_url.components
    hostname = parsed_url.normalized_hostname
    if (
        parsed_url.validation_status != "valid"
        or not components.scheme
        or not hostname
    ):
        return None

    authority_host = f"[{hostname}]" if ":" in hostname else hostname
    if components.port is not None:
        authority_host = f"{authority_host}:{components.port}"
    return urlunsplit(
        (
            components.scheme,
            authority_host,
            components.path or "/",
            components.query,
            components.fragment,
        )
    )


def _aggregate_findings(
    engine_findings: dict[str, list[Finding]],
) -> list[UnifiedFinding]:
    """Merge semantically identical findings while retaining sources/evidence."""
    aggregated: list[UnifiedFinding] = []
    positions: dict[tuple[object, ...], int] = {}

    for engine_name in _ENGINE_ORDER:
        for finding in engine_findings.get(engine_name, []):
            identity = (
                finding.rule_id,
                finding.category,
                finding.severity,
                finding.confidence,
                finding.title,
                finding.description,
                finding.recommended_action,
            )
            existing_position = positions.get(identity)
            if existing_position is None:
                positions[identity] = len(aggregated)
                aggregated.append(
                    UnifiedFinding.model_validate(
                        {
                            **finding.model_dump(),
                            "source_engines": [engine_name],
                        }
                    )
                )
                continue

            existing = aggregated[existing_position]
            merged_evidence = list(
                dict.fromkeys([*existing.evidence, *finding.evidence])
            )
            merged_sources = list(
                dict.fromkeys([*existing.source_engines, engine_name])
            )
            aggregated[existing_position] = UnifiedFinding.model_validate(
                {
                    **existing.model_dump(),
                    "evidence": merged_evidence,
                    "source_engines": merged_sources,
                }
            )

    return sorted(
        aggregated,
        key=lambda finding: (
            -_SEVERITY_ORDER[finding.severity],
            finding.rule_id,
            finding.category,
            finding.title,
        ),
    )
