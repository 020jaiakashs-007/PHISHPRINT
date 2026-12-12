"""IP-address-host rules."""

from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import URLParseResult


def analyze_ip_address(parsed_url: URLParseResult) -> list[Finding]:
    """Report a valid IP literal as an investigation indicator, not a verdict."""
    components = parsed_url.components
    if not components.is_ip_address or not parsed_url.normalized_hostname:
        return []

    address_family = (
        "IPv6" if ":" in parsed_url.normalized_hostname else "IPv4"
    )
    return [
        Finding(
            rule_id="domain.ip_address_host",
            category="ip_address",
            severity="info",
            confidence=1.0,
            title="URL uses an IP address as its host",
            description=(
                "The URL host is a valid IP address rather than a hostname. "
                "This can be used legitimately and does not by itself indicate "
                "malicious activity."
            ),
            evidence=[
                f"Address: {parsed_url.normalized_hostname}",
                f"Address family: {address_family}",
            ],
            recommended_action=(
                "Assess the address in context and verify the destination "
                "through a trusted source; do not treat the IP alone as proof "
                "of phishing."
            ),
        )
    ]
