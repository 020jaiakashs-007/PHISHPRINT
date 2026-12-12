"""Authority userinfo indicators that avoid exposing credential values."""

from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import URLParseResult


def analyze_authority_userinfo(parsed_url: URLParseResult) -> list[Finding]:
    """Explain authority userinfo and distinguish it from the parsed hostname."""
    components = parsed_url.components
    if not components.username_present and not components.password_present:
        return []

    evidence = [
        "Userinfo is present before '@' in the URL authority.",
        "Username and password values were not copied into finding evidence.",
    ]
    if components.hostname:
        evidence.append(
            f"The parser identifies {components.hostname!r} as the hostname "
            "after '@'."
        )

    return [
        Finding(
            rule_id="obfuscation.authority_userinfo",
            category="url_authority",
            severity="low",
            confidence=1.0,
            title="URL authority contains userinfo before '@'",
            description=(
                "In a URL authority, text before '@' is userinfo and the "
                "hostname follows it. Userinfo is permitted by URL syntax, "
                "but can make a hostname-like string before '@' misleading; "
                "its presence alone is not proof of malicious activity."
            ),
            evidence=evidence,
            recommended_action=(
                "Verify the hostname after '@' rather than relying on text "
                "that appears before it. Avoid entering credentials into "
                "unexpected destinations."
            ),
        )
    ]
