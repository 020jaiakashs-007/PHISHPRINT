"""Bounded detection of double and repeated percent encoding."""

from phishprint_engine.domain.intelligence.rules.encoding import (
    inspect_decoding_layers,
)
from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import URLParseResult


def analyze_encoding_depth(
    parsed_url: URLParseResult, max_decoding_depth: int
) -> list[Finding]:
    """Report encoding layers without decoding beyond the supplied limit."""
    inspection = inspect_decoding_layers(
        parsed_url.original_url,
        max_depth=max_decoding_depth,
    )
    findings: list[Finding] = []

    if inspection.double_encoded:
        findings.append(
            Finding(
                rule_id="obfuscation.double_encoded_content",
                category="url_encoding",
                severity="medium",
                confidence=0.84,
                title="URL contains double-encoded content",
                description=(
                    "At least one percent-encoded sequence remains after one "
                    "bounded decoding pass. Multiple encoding layers can hide "
                    "the apparent URL structure, but do not prove malicious "
                    "intent."
                ),
                evidence=[
                    "Encoded sequences remained after decoding layer 1.",
                    (
                        "Remaining token samples: "
                        + ", ".join(inspection.remaining_escapes.samples)
                    ),
                    f"Configured decoding depth: {max_decoding_depth}",
                ],
                recommended_action=(
                    "Review each representation separately; do not treat a "
                    "decoded value as a destination to visit."
                ),
            )
        )

    if inspection.repeatedly_encoded:
        findings.append(
            Finding(
                rule_id="obfuscation.repeated_encoding",
                category="url_encoding",
                severity="medium",
                confidence=0.88,
                title="URL contains repeated encoding layers",
                description=(
                    "Percent-encoded sequences remain after at least two "
                    "bounded decoding passes. Repeated encoding can obscure "
                    "component boundaries and is reported only as an "
                    "indicator."
                ),
                evidence=[
                    "Encoded sequences remained after decoding layer 2.",
                    (
                        "Remaining token samples: "
                        + ", ".join(inspection.remaining_escapes.samples)
                    ),
                    f"Configured decoding depth: {max_decoding_depth}",
                ],
                recommended_action=(
                    "Do not decode recursively without a fixed depth limit; "
                    "inspect the original URL alongside the bounded result."
                ),
            )
        )

    if inspection.depth_limited:
        findings.append(
            Finding(
                rule_id="obfuscation.decoding_depth_limit",
                category="url_encoding",
                severity="low",
                confidence=1.0,
                title="Encoded content remains at the decoding limit",
                description=(
                    "Percent-encoded sequences remain after the configured "
                    "maximum decoding passes. Analysis stopped at that limit "
                    "to prevent recursive decoding abuse."
                ),
                evidence=[
                    f"Decoding passes performed: {inspection.layers_decoded}",
                    f"Configured decoding depth: {max_decoding_depth}",
                    (
                        "Remaining token samples: "
                        + ", ".join(inspection.remaining_escapes.samples)
                    ),
                ],
                recommended_action=(
                    "Treat the remaining representation as unresolved; do "
                    "not increase the depth automatically."
                ),
            )
        )

    return findings
