"""IDN, mixed-script, and visual-confusability indicators."""

from phishprint_engine.domain.intelligence.rules.unicode_utils import (
    latin_greek_cyrillic_scripts,
    unicode_hostname_labels,
    visual_skeleton,
)
from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import URLParseResult


def analyze_unicode_hostname(parsed_url: URLParseResult) -> list[Finding]:
    """Report IDNs and risky Latin/Greek/Cyrillic mixtures without demonizing IDNs."""
    hostname = parsed_url.components.hostname
    normalized_hostname = parsed_url.normalized_hostname
    if not hostname or not normalized_hostname:
        return []

    labels = unicode_hostname_labels(hostname)
    normalized_labels = normalized_hostname.split(".")
    is_idn = any(
        any(ord(character) > 127 for character in label)
        for label in labels
    ) or any(label.startswith("xn--") for label in normalized_labels)
    if not is_idn:
        return []

    findings = [
        Finding(
            rule_id="unicode.idn_present",
            category="unicode_hostname",
            severity="info",
            confidence=1.0,
            title="Hostname contains an internationalized domain label",
            description=(
                "The hostname contains Unicode text or an IDNA A-label. "
                "Internationalized domains are common and are not inherently "
                "malicious."
            ),
            evidence=[
                f"Submitted hostname: {hostname}",
                f"Normalized IDNA hostname: {normalized_hostname}",
            ],
            recommended_action=(
                "Compare the displayed hostname with its normalized IDNA "
                "form when the domain's appearance is unexpected."
            ),
        )
    ]

    mixed_script_evidence: list[str] = []
    for label in labels:
        scripts = latin_greek_cyrillic_scripts(label)
        if "LATIN" not in scripts or not scripts.intersection(
            {"GREEK", "CYRILLIC"}
        ):
            continue

        skeleton = visual_skeleton(label)
        mixed_script_evidence.append(
            f"Label {label!r} mixes {', '.join(sorted(scripts))}; "
            f"limited visual skeleton: {skeleton!r}"
        )

    if mixed_script_evidence:
        findings.append(
            Finding(
                rule_id="unicode.mixed_script_lookalike",
                category="unicode_hostname",
                severity="medium",
                confidence=0.82,
                title="Hostname label mixes visually confusable scripts",
                description=(
                    "A label mixes Latin with Greek or Cyrillic characters. "
                    "Some characters can resemble one another, but mixed "
                    "scripts are not proof of impersonation."
                ),
                evidence=mixed_script_evidence,
                recommended_action=(
                    "Inspect the Unicode and IDNA forms character by "
                    "character and verify the intended domain independently."
                ),
            )
        )

    return findings
