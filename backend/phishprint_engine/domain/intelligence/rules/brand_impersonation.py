"""Heuristic brand-string and visual-substitution indicators."""

from __future__ import annotations

import re
from collections.abc import Sequence

from phishprint_engine.domain.brand_references import (
    DEFAULT_BRAND_REFERENCES,
    BrandReference,
)
from phishprint_engine.domain.intelligence.rules.unicode_utils import (
    unicode_hostname_labels,
    visual_skeleton,
)
from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import URLParseResult

_QUALIFIER_TERMS = frozenset(
    {
        "account",
        "auth",
        "billing",
        "login",
        "online",
        "secure",
        "service",
        "signin",
        "support",
        "update",
        "verify",
        "wallet",
        "web",
    }
)


def analyze_brand_impersonation(
    parsed_url: URLParseResult,
    brand_references: Sequence[BrandReference] = DEFAULT_BRAND_REFERENCES,
) -> list[Finding]:
    """Report brand-like labels on a different known registrable domain."""
    components = parsed_url.components
    registrable_domain = components.registrable_domain
    if (
        components.public_suffix_status != "known"
        or not registrable_domain
        or not parsed_url.normalized_hostname
    ):
        return []

    rule_slugs = [_rule_slug(reference.name) for reference in brand_references]
    if len(rule_slugs) != len(set(rule_slugs)):
        raise ValueError("Brand reference names must have unique rule ID slugs")

    labels = unicode_hostname_labels(parsed_url.normalized_hostname)
    findings: list[Finding] = []
    for reference in brand_references:
        reference_domains = {
            domain.casefold().rstrip(".")
            for domain in reference.reference_domains
        }
        if registrable_domain.casefold() in reference_domains:
            continue

        matches: list[tuple[str, str, str]] = []
        terms = tuple(
            _normalize_brand_term(term) for term in reference.match_terms
        )
        for label in labels:
            for term in terms:
                if not term:
                    continue
                match_type = _match_label(label, term)
                if match_type:
                    matches.append((label, term, match_type))
                    break

        if not matches:
            continue

        match_type = max(
            (match[2] for match in matches),
            key=lambda kind: {
                "character_substitution": 3,
                "hyphenated": 2,
                "embedded": 1,
                "direct": 0,
            }[kind],
        )
        evidence = [
            f"Brand reference: {reference.name}",
            f"PSL-derived registrable domain: {registrable_domain}",
            f"Match type: {match_type.replace('_', ' ')}",
        ]
        evidence.extend(
            f"Hostname label {label!r} resembles {term!r}"
            for label, term, _ in matches
        )
        findings.append(
            Finding(
                rule_id=f"brand.possible_impersonation.{_rule_slug(reference.name)}",
                category="brand_impersonation_indicator",
                severity="medium",
                confidence=(
                    0.86 if match_type == "character_substitution" else 0.74
                ),
                title=f"Hostname contains a {reference.name}-like label",
                description=(
                    f"A hostname label resembles the configured {reference.name} "
                    "reference while the PSL-derived registrable domain differs "
                    "from the configured reference domains. This is only an "
                    "indicator; it does not establish impersonation, ownership, "
                    "or legitimacy."
                ),
                evidence=evidence,
                recommended_action=(
                    "Verify the registrable domain through a trusted source "
                    "before entering credentials or following the link."
                ),
            )
        )

    return findings


def _normalize_brand_term(term: str) -> str:
    return re.sub(r"[^a-z0-9]", "", visual_skeleton(term))


def _match_label(label: str, term: str) -> str | None:
    folded = label.casefold()
    skeleton = visual_skeleton(label)
    used_substitution = skeleton != folded

    for candidate in (skeleton,):
        alphanumeric = re.sub(r"[^a-z0-9]", "", candidate)
        if term not in alphanumeric:
            continue

        tokens = re.findall(r"[a-z0-9]+", candidate)
        if term in tokens:
            return "character_substitution" if used_substitution else "direct"

        start = alphanumeric.find(term)
        end = start + len(term)
        prefix = alphanumeric[:start]
        suffix = alphanumeric[end:]
        if "-" in label and start >= 0:
            return "character_substitution" if used_substitution else "hyphenated"
        if prefix in _QUALIFIER_TERMS or suffix in _QUALIFIER_TERMS:
            return "character_substitution" if used_substitution else "embedded"

    return None


def _rule_slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.casefold()).strip("_")
    return slug or "configured_brand"
