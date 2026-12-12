"""Path, query, and delimiter structure indicators."""

from collections import Counter

from phishprint_engine.domain.intelligence.rules.encoding import (
    inspect_decoding_layers,
)
from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import URLParseResult

_EXCESSIVE_PATH_SEGMENT_THRESHOLD = 12
_EXCESSIVE_QUERY_PARAMETER_THRESHOLD = 20


def analyze_url_structure(
    parsed_url: URLParseResult, max_decoding_depth: int
) -> list[Finding]:
    """Report conservative path, query, and delimiter patterns."""
    components = parsed_url.components
    findings: list[Finding] = []
    path_segments = [
        segment for segment in components.path.split("/") if segment
    ]
    decoded_path = inspect_decoding_layers(
        components.path,
        max_depth=max_decoding_depth,
    ).decoded_value
    dot_segment_count = sum(
        segment in {".", ".."} for segment in decoded_path.split("/")
    )
    if dot_segment_count:
        findings.append(
            Finding(
                rule_id="obfuscation.path_dot_segments",
                category="url_structure",
                severity="low",
                confidence=0.76,
                title="Path contains dot-segment navigation",
                description=(
                    "The path contains literal or bounded-decoded '.' or "
                    "'..' segments that some consumers may normalize. Such "
                    "segments can also occur in legitimate URLs."
                ),
                evidence=[
                    f"Dot-segment count in bounded path: {dot_segment_count}",
                    "Path values were not followed or requested.",
                ],
                recommended_action=(
                    "Review the path in its original encoded form and account "
                    "for dot-segment normalization."
                ),
            )
        )

    if len(path_segments) >= _EXCESSIVE_PATH_SEGMENT_THRESHOLD:
        findings.append(
            Finding(
                rule_id="obfuscation.deep_path",
                category="url_structure",
                severity="low",
                confidence=0.66,
                title="URL path has many segments",
                description=(
                    "A deeply segmented path can make the final resource "
                    "less apparent, although long paths are also legitimate."
                ),
                evidence=[f"Non-empty path segment count: {len(path_segments)}"],
                recommended_action=(
                    "Inspect the path structure without assuming its final "
                    "segment identifies the destination."
                ),
            )
        )

    if "ambiguous_backslash" in parsed_url.errors:
        findings.append(
            Finding(
                rule_id="obfuscation.backslash_delimiter",
                category="url_structure",
                severity="medium",
                confidence=0.9,
                title="URL contains a backslash delimiter",
                description=(
                    "Backslashes can be interpreted differently by URL "
                    "consumers and browsers. The parser rejects ambiguous "
                    "backslash-containing URLs; this is not proof of intent."
                ),
                evidence=["A literal backslash is present in the submitted URL."],
                recommended_action=(
                    "Do not guess how a consumer will normalize the "
                    "backslash; treat the URL as ambiguous."
                ),
            )
        )

    parameters = components.query_parameters
    if parameters:
        name_counts = Counter(
            parameter.name
            for parameter in parameters
            if parameter.name
        )
        repeated_names = [
            name for name, count in name_counts.items() if count > 1
        ]
        if repeated_names:
            findings.append(
                Finding(
                    rule_id="obfuscation.repeated_query_parameter",
                    category="url_structure",
                    severity="info",
                    confidence=1.0,
                    title="Query contains repeated parameter names",
                    description=(
                        "Repeated query parameter names are valid and common, "
                        "but some systems choose the first value while others "
                        "choose the last."
                    ),
                    evidence=[
                        f"Repeated parameter-name count: {len(repeated_names)}"
                    ],
                    recommended_action=(
                        "Review repeated values in the original query when "
                        "the URL's behavior is unexpected."
                    ),
                )
            )

        empty_names = sum(not parameter.name for parameter in parameters)
        if empty_names:
            findings.append(
                Finding(
                    rule_id="obfuscation.empty_query_parameter_name",
                    category="url_structure",
                    severity="low",
                    confidence=1.0,
                    title="Query contains an empty parameter name",
                    description=(
                        "At least one query value has no parameter name. "
                        "This may be valid but can make the query harder to "
                        "interpret consistently."
                    ),
                    evidence=[f"Empty parameter-name count: {empty_names}"],
                    recommended_action=(
                        "Inspect the raw query string and do not infer a "
                        "meaning for unnamed values."
                    ),
                )
            )

        if len(parameters) >= _EXCESSIVE_QUERY_PARAMETER_THRESHOLD:
            findings.append(
                Finding(
                    rule_id="obfuscation.many_query_parameters",
                    category="url_structure",
                    severity="low",
                    confidence=0.68,
                    title="Query contains many parameters",
                    description=(
                        "A large number of query parameters can obscure "
                        "important values. This pattern is also used by "
                        "legitimate applications and tracking links."
                    ),
                    evidence=[f"Query parameter count: {len(parameters)}"],
                    recommended_action=(
                        "Review parameter names and the original query "
                        "without exposing or executing parameter values."
                    ),
                )
            )

    return findings
