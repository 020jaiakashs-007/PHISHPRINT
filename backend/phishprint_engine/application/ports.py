from typing import Protocol

from phishprint_engine.domain.models import AnalysisResult


class URLAnalyzer(Protocol):
    def analyze(self, url: str) -> AnalysisResult:
        """Analyze a URL and return its structured result."""
