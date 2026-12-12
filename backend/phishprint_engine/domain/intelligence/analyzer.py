"""Orchestration for the independent offline domain rules."""

from typing import Sequence

from phishprint_engine.domain.brand_references import (
    DEFAULT_BRAND_REFERENCES,
    BrandReference,
)
from phishprint_engine.domain.intelligence.rules.brand_impersonation import (
    analyze_brand_impersonation,
)
from phishprint_engine.domain.intelligence.rules.domain_structure import (
    analyze_domain_structure,
)
from phishprint_engine.domain.intelligence.rules.ip_address import (
    analyze_ip_address,
)
from phishprint_engine.domain.intelligence.rules.subdomain import (
    analyze_subdomain,
)
from phishprint_engine.domain.intelligence.rules.unicode_hostname import (
    analyze_unicode_hostname,
)
from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import URLParseResult


def analyze_domain(
    parsed_url: URLParseResult,
    brand_references: Sequence[BrandReference] = DEFAULT_BRAND_REFERENCES,
) -> list[Finding]:
    """Run offline domain rules against an already parsed URL.

    URL parsing and Public Suffix List extraction remain the responsibility of
    the existing URL parser. This function only consumes its structured result.
    """
    if (
        parsed_url.validation_status != "valid"
        or not parsed_url.normalized_hostname
        or not parsed_url.components.hostname
    ):
        raise ValueError("Domain analysis requires a valid parsed URL hostname")

    findings: list[Finding] = []
    findings.extend(analyze_ip_address(parsed_url))
    findings.extend(analyze_subdomain(parsed_url))
    findings.extend(analyze_unicode_hostname(parsed_url))
    findings.extend(analyze_domain_structure(parsed_url))
    findings.extend(analyze_brand_impersonation(parsed_url, brand_references))
    return findings
