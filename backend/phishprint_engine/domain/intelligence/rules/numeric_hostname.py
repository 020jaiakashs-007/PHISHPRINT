"""Indicators for non-standard numeric and percent-encoded hostnames."""

import re

from phishprint_engine.domain.intelligence.rules.encoding import (
    inspect_decoding_layers,
    summarize_escapes,
)
from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import URLParseResult

_DECIMAL_ATOM = re.compile(r"[0-9]+\Z")
_HEX_ATOM = re.compile(r"0x[0-9a-f]+\Z")
_OCTAL_ATOM = re.compile(r"0[0-7]+\Z")


def _is_numeric_atom(label: str) -> bool:
    return bool(
        _DECIMAL_ATOM.fullmatch(label)
        or _HEX_ATOM.fullmatch(label)
        or _OCTAL_ATOM.fullmatch(label)
    )


def _looks_like_nonstandard_numeric_hostname(hostname: str) -> bool:
    labels = hostname.rstrip(".").casefold().split(".")
    if not labels or len(labels) > 4 or not all(
        _is_numeric_atom(label) for label in labels
    ):
        return False

    # Four decimal labels are already covered by IP parsing or 02B's IPv4-like rule.
    if len(labels) == 4 and all(_DECIMAL_ATOM.fullmatch(label) for label in labels):
        return False
    return True


def analyze_numeric_hostname(
    parsed_url: URLParseResult, max_decoding_depth: int
) -> list[Finding]:
    """Report numeric host notation without repeating valid IP detection."""
    components = parsed_url.components
    hostname = components.hostname
    if not hostname or components.is_ip_address:
        return []

    escapes = summarize_escapes(hostname)
    findings: list[Finding] = []
    decoded_hostname = hostname
    if escapes.count:
        inspection = inspect_decoding_layers(hostname, max_decoding_depth)
        decoded_hostname = inspection.decoded_value
        evidence = [
            "The extracted hostname contains percent-encoded characters.",
            f"Original encoded hostname: {hostname[:160]!r}",
            (
                "Bounded decoded hostname preview: "
                f"{decoded_hostname[:160]!r}"
            ),
        ]
        findings.append(
            Finding(
                rule_id="obfuscation.encoded_hostname",
                category="hostname_obfuscation",
                severity="medium",
                confidence=0.9,
                title="Hostname contains percent-encoded characters",
                description=(
                    "Percent encoding in a hostname can make its textual "
                    "representation less clear. The decoded preview is "
                    "bounded and is not treated as a verified network "
                    "address."
                ),
                evidence=evidence,
                recommended_action=(
                    "Review the original hostname and bounded decoded form; "
                    "do not resolve or visit either representation."
                ),
            )
        )

    if _looks_like_nonstandard_numeric_hostname(decoded_hostname):
        findings.append(
            Finding(
                rule_id="obfuscation.numeric_hostname",
                category="hostname_obfuscation",
                severity="medium",
                confidence=0.78,
                title="Hostname uses non-standard numeric notation",
                description=(
                    "The hostname resembles a single-integer, hexadecimal, "
                    "octal, or abbreviated dotted numeric address form. "
                    "Different URL consumers may interpret such forms "
                    "differently; no address resolution was performed."
                ),
                evidence=[
                    f"Hostname representation: {hostname[:160]!r}",
                    (
                        f"Bounded decoded representation: "
                        f"{decoded_hostname[:160]!r}"
                    ),
                    (
                        "The existing URL parser did not classify this "
                        "hostname as a valid IP address."
                    ),
                ],
                recommended_action=(
                    "Treat the hostname as an unresolved obfuscation "
                    "indicator and verify its intended representation "
                    "without visiting it."
                ),
            )
        )

    return findings
