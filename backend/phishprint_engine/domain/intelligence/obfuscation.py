"""Offline analysis of URL encoding and structural obfuscation indicators."""

from phishprint_engine.domain.intelligence.rules.authority import (
    analyze_authority_userinfo,
)
from phishprint_engine.domain.intelligence.rules.double_encoding import (
    analyze_encoding_depth,
)
from phishprint_engine.domain.intelligence.rules.encoding import (
    DEFAULT_DECODING_DEPTH,
    MAX_DECODING_DEPTH,
)
from phishprint_engine.domain.intelligence.rules.numeric_hostname import (
    analyze_numeric_hostname,
)
from phishprint_engine.domain.intelligence.rules.percent_encoding import (
    analyze_percent_encoding,
)
from phishprint_engine.domain.intelligence.rules.url_structure import (
    analyze_url_structure,
)
from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import MAX_URL_LENGTH, URLParseResult


def analyze_obfuscation(
    parsed_url: URLParseResult,
    max_decoding_depth: int = DEFAULT_DECODING_DEPTH,
) -> list[Finding]:
    """Analyze a parser result for URL obfuscation without network access.

    Invalid parser results are accepted so malformed escapes and encoded
    hostnames remain investigable. This function never reparses, visits, or
    resolves the submitted URL.
    """
    if len(parsed_url.original_url) > MAX_URL_LENGTH:
        raise ValueError(f"URL exceeds the {MAX_URL_LENGTH}-character analysis limit")
    if (
        isinstance(max_decoding_depth, bool)
        or not isinstance(max_decoding_depth, int)
        or not 1 <= max_decoding_depth <= MAX_DECODING_DEPTH
    ):
        raise ValueError(
            f"max_decoding_depth must be between 1 and {MAX_DECODING_DEPTH}"
        )

    findings: list[Finding] = []
    findings.extend(analyze_percent_encoding(parsed_url))
    findings.extend(analyze_encoding_depth(parsed_url, max_decoding_depth))
    findings.extend(analyze_authority_userinfo(parsed_url))
    findings.extend(analyze_numeric_hostname(parsed_url, max_decoding_depth))
    findings.extend(analyze_url_structure(parsed_url, max_decoding_depth))
    return findings
