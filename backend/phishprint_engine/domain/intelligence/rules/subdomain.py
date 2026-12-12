"""Rules for PSL-derived subdomain structure."""

from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import URLParseResult

_DEEP_SUBDOMAIN_LABEL_THRESHOLD = 4


def analyze_subdomain(parsed_url: URLParseResult) -> list[Finding]:
    """Report unusually deep subdomain nesting using the parser's PSL result."""
    subdomain = parsed_url.components.subdomain
    if not subdomain:
        return []

    label_count = len(subdomain.split("."))
    if label_count < _DEEP_SUBDOMAIN_LABEL_THRESHOLD:
        return []

    return [
        Finding(
            rule_id="subdomain.deep_nesting",
            category="subdomain_structure",
            severity="low",
            confidence=0.68,
            title="Hostname has deeply nested subdomains",
            description=(
                "The Public Suffix List-derived subdomain contains several "
                "labels. Deep nesting is also used by legitimate services, so "
                "review it together with the registrable domain."
            ),
            evidence=[
                f"Subdomain: {subdomain}",
                f"Subdomain label count: {label_count}",
                (
                    "Registrable domain: "
                    f"{parsed_url.components.registrable_domain or 'unknown'}"
                ),
            ],
            recommended_action=(
                "Read the hostname from right to left and confirm that the "
                "registrable domain is the organization you intended."
            ),
        )
    ]
