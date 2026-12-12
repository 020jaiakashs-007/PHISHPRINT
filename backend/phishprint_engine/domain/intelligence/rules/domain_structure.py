"""Hostname length, hyphen, numeric, and PSL-status indicators."""

import re

from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import URLParseResult

_LONG_HOSTNAME_THRESHOLD = 100
_INVALID_IPV4_PATTERN = re.compile(r"(?:[0-9]+\.){3}[0-9]+\Z")
_NUMERIC_LABEL_MIN_LENGTH = 8
_NUMERIC_LABEL_MIN_RATIO = 0.75
_HYPHEN_LABEL_MIN_LENGTH = 12
_HYPHEN_LABEL_MIN_COUNT = 3


def analyze_domain_structure(parsed_url: URLParseResult) -> list[Finding]:
    """Report conservative hostname-structure indicators."""
    hostname = parsed_url.normalized_hostname
    if not hostname:
        return []

    components = parsed_url.components
    findings: list[Finding] = []

    if len(hostname) >= _LONG_HOSTNAME_THRESHOLD:
        findings.append(
            Finding(
                rule_id="structure.long_hostname",
                category="domain_structure",
                severity="low",
                confidence=0.72,
                title="Hostname is unusually long",
                description=(
                    "The normalized hostname is long. Long hostnames can be "
                    "legitimate, but may make the registered domain harder "
                    "to recognize."
                ),
                evidence=[f"Normalized hostname length: {len(hostname)}"],
                recommended_action=(
                    "Identify the PSL-derived registrable domain before "
                    "deciding whether the hostname is expected."
                ),
            )
        )

    if not components.is_ip_address:
        labels = hostname.split(".")
        if _INVALID_IPV4_PATTERN.fullmatch(hostname):
            findings.append(
                Finding(
                    rule_id="structure.ipv4_like_hostname",
                    category="domain_structure",
                    severity="low",
                    confidence=0.9,
                    title="Numeric hostname resembles an invalid IPv4 literal",
                    description=(
                        "The hostname has four dotted numeric labels but was "
                        "not parsed as a valid IPv4 address. It may be a "
                        "non-IP hostname; this pattern alone is not proof of "
                        "malicious activity."
                    ),
                    evidence=[
                        f"Hostname: {hostname}",
                        "The parser did not classify this host as an IP address.",
                    ],
                    recommended_action=(
                        "Treat the value as a hostname, not as a verified IP "
                        "address, and inspect its context."
                    ),
                )
            )
        else:
            numeric_labels = [
                label
                for label in labels
                if not label.startswith("xn--")
                and len(label) >= _NUMERIC_LABEL_MIN_LENGTH
                and sum(character.isdigit() for character in label)
                / len(label)
                >= _NUMERIC_LABEL_MIN_RATIO
            ]
            if numeric_labels:
                findings.append(
                    Finding(
                        rule_id="structure.numeric_heavy_label",
                        category="domain_structure",
                        severity="low",
                        confidence=0.64,
                        title="Hostname contains a numeric-heavy label",
                        description=(
                            "A hostname label is unusually dominated by "
                            "digits. Numeric labels also occur in legitimate "
                            "infrastructure and are only a weak indicator."
                        ),
                        evidence=[
                            f"Numeric-heavy label(s): {', '.join(numeric_labels)}"
                        ],
                        recommended_action=(
                            "Check whether the numeric label is expected for "
                            "the service and review the registrable domain."
                        ),
                    )
                )

    registrable_domain = components.registrable_domain
    public_suffix = components.public_suffix
    if registrable_domain and public_suffix:
        suffix = f".{public_suffix}"
        if registrable_domain.endswith(suffix):
            registered_labels = registrable_domain[: -len(suffix)].split(".")
            unusual_hyphen_labels = [
                label
                for label in registered_labels
                if not label.startswith("xn--")
                and len(label) >= _HYPHEN_LABEL_MIN_LENGTH
                and label.count("-") >= _HYPHEN_LABEL_MIN_COUNT
            ]
            if unusual_hyphen_labels:
                findings.append(
                    Finding(
                        rule_id="structure.excessive_hyphens",
                        category="domain_structure",
                        severity="low",
                        confidence=0.68,
                        title="Registered-domain label has repeated hyphens",
                        description=(
                            "A label in the PSL-derived registrable domain "
                            "contains several hyphens. Hyphens are valid in "
                            "domains; this is only a structural indicator."
                        ),
                        evidence=[
                            f"Registrable domain: {registrable_domain}",
                            (
                                "Label(s) with repeated hyphens: "
                                f"{', '.join(unusual_hyphen_labels)}"
                            ),
                        ],
                        recommended_action=(
                            "Read the registered-domain label carefully and "
                            "compare it with the address you expected."
                        ),
                    )
                )

    if components.public_suffix_status == "unknown":
        findings.append(
            Finding(
                rule_id="domain.unknown_public_suffix",
                category="domain_structure",
                severity="info",
                confidence=1.0,
                title="Public suffix is not present in the bundled PSL",
                description=(
                    "The pinned Public Suffix List snapshot did not identify "
                    "a public suffix. The parser therefore did not infer a "
                    "subdomain or registrable domain."
                ),
                evidence=[f"Normalized hostname: {hostname}"],
                recommended_action=(
                    "Do not rely on a guessed registrable domain; verify the "
                    "suffix against a trusted, current source if needed."
                ),
            )
        )

    return findings
