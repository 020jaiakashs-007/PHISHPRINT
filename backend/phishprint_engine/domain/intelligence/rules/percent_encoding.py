"""Percent-encoding and encoded-delimiter indicators."""

from phishprint_engine.domain.intelligence.rules.encoding import (
    summarize_encoded_delimiters,
    summarize_escapes,
    summarize_malformed_escapes,
)
from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import URLParseResult

_EXCESSIVE_ENCODING_THRESHOLD = 8


def analyze_percent_encoding(parsed_url: URLParseResult) -> list[Finding]:
    """Report percent-encoding patterns from the exact submitted URL."""
    original_url = parsed_url.original_url
    escapes = summarize_escapes(original_url)
    malformed = summarize_malformed_escapes(original_url)
    delimiters = summarize_encoded_delimiters(original_url)
    findings: list[Finding] = []

    if escapes.count:
        findings.append(
            Finding(
                rule_id="obfuscation.percent_encoding_present",
                category="url_encoding",
                severity="info",
                confidence=1.0,
                title="URL contains percent-encoded characters",
                description=(
                    "Percent encoding is a standard URL feature and is not "
                    "inherently suspicious. The original submitted text is "
                    "preserved for review."
                ),
                evidence=[
                    f"Percent-encoded token count: {escapes.count}",
                    f"Original token samples: {', '.join(escapes.samples)}",
                ],
                recommended_action=(
                    "Interpret encoded characters in their URL component "
                    "rather than assuming they change the destination."
                ),
            )
        )

    if malformed.count:
        findings.append(
            Finding(
                rule_id="obfuscation.malformed_percent_encoding",
                category="url_encoding",
                severity="medium",
                confidence=1.0,
                title="URL contains malformed percent encoding",
                description=(
                    "A percent marker is not followed by two hexadecimal "
                    "digits. Different URL consumers may handle malformed "
                    "sequences inconsistently."
                ),
                evidence=[
                    f"Malformed percent marker count: {malformed.count}",
                    "Original URL character offset(s): "
                    + ", ".join(str(offset) for offset in malformed.offsets),
                ],
                recommended_action=(
                    "Treat the URL as malformed and do not rely on a "
                    "partially decoded interpretation."
                ),
            )
        )

    if delimiters.count:
        findings.append(
            Finding(
                rule_id="obfuscation.encoded_delimiter",
                category="url_encoding",
                severity="low",
                confidence=0.82,
                title="URL contains percent-encoded delimiters",
                description=(
                    "A URL delimiter is percent-encoded. This is valid in "
                    "some components, but can make boundaries less obvious "
                    "when URLs are displayed or interpreted."
                ),
                evidence=[
                    f"Encoded delimiter count: {delimiters.count}",
                    f"Original token samples: {', '.join(delimiters.samples)}",
                ],
                recommended_action=(
                    "Review the encoded delimiters in the path or query "
                    "without treating them as literal authority separators."
                ),
            )
        )

    if escapes.count >= _EXCESSIVE_ENCODING_THRESHOLD:
        findings.append(
            Finding(
                rule_id="obfuscation.excessive_percent_encoding",
                category="url_encoding",
                severity="low",
                confidence=0.68,
                title="URL contains many percent-encoded characters",
                description=(
                    "The URL contains many percent escapes. Long encoded "
                    "values can be legitimate, so this is only a review "
                    "indicator."
                ),
                evidence=[f"Percent-encoded token count: {escapes.count}"],
                recommended_action=(
                    "Inspect the encoded URL components while preserving the "
                    "submitted form as evidence."
                ),
            )
        )

    return findings
