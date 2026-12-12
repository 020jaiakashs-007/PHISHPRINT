from __future__ import annotations

import pytest

from phishprint_engine.domain.brand_references import BrandReference
from phishprint_engine.domain.intelligence import analyze_domain
from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url_parser import parse_url


def _analyze(url: str, references: tuple[BrandReference, ...] | None = None):
    parsed = parse_url(url)
    if references is None:
        return analyze_domain(parsed)
    return analyze_domain(parsed, brand_references=references)


def _rule_ids(findings) -> set[str]:
    return {finding.rule_id for finding in findings}


def _hostname_with_length(length: int) -> str:
    first_label_length = 63
    second_label_length = length - first_label_length - len(".com") - 1
    assert 1 <= second_label_length <= 63
    return f"{'a' * first_label_length}.{'b' * second_label_length}.com"


def test_domain_analysis_never_makes_network_requests(monkeypatch) -> None:
    def reject_request(*args, **kwargs):
        raise AssertionError("Domain analysis must not make network requests")

    monkeypatch.setattr("requests.sessions.Session.request", reject_request)

    findings = _analyze("https://pаyρal-login.a.b.c.d.example.com/")

    assert findings
    assert "brand.possible_impersonation.paypal" in _rule_ids(findings)


@pytest.mark.parametrize(
    ("url", "address", "family"),
    [
        ("http://192.0.2.10/login", "192.0.2.10", "IPv4"),
        ("https://[2001:db8::1]/login", "2001:db8::1", "IPv6"),
    ],
)
def test_ip_urls_get_contextual_non_malicious_findings(
    url: str, address: str, family: str
) -> None:
    findings = _analyze(url)

    assert _rule_ids(findings) == {"domain.ip_address_host"}
    finding = findings[0]
    assert finding.severity == "info"
    assert address in " ".join(finding.evidence)
    assert family in " ".join(finding.evidence)
    assert "not by itself" in finding.description


def test_deep_subdomain_finding_uses_psl_derived_parts() -> None:
    parsed = parse_url("https://a.b.c.d.example.co.uk/")
    findings = analyze_domain(parsed)

    assert parsed.components.subdomain == "a.b.c.d"
    assert parsed.components.registrable_domain == "example.co.uk"
    assert parsed.components.public_suffix == "co.uk"
    finding = next(item for item in findings if item.rule_id == "subdomain.deep_nesting")
    assert "example.co.uk" in " ".join(finding.evidence)
    assert finding.severity == "low"


def test_private_suffix_is_not_mistaken_for_registrable_domain() -> None:
    parsed = parse_url("https://login.example.github.io/")
    findings = analyze_domain(parsed)

    assert parsed.components.subdomain == "login"
    assert parsed.components.registrable_domain == "example.github.io"
    assert parsed.components.public_suffix == "github.io"
    assert parsed.components.public_suffix_is_private is True
    assert "brand.possible_impersonation.paypal" not in _rule_ids(findings)


def test_unknown_suffix_is_reported_without_inferred_domain_parts() -> None:
    parsed = parse_url("https://login.example.unknownsuffix-phishprint/")
    findings = analyze_domain(parsed)

    assert parsed.components.public_suffix_status == "unknown"
    assert parsed.components.subdomain is None
    assert parsed.components.registrable_domain is None
    assert _rule_ids(findings) == {"domain.unknown_public_suffix"}


@pytest.mark.parametrize("hostname", ["bücher.de", "παράδειγμα.gr"])
def test_legitimate_internationalized_domain_is_not_flagged_as_malicious(
    hostname: str,
) -> None:
    findings = _analyze(f"https://{hostname}/")

    assert _rule_ids(findings) == {"unicode.idn_present"}
    assert findings[0].severity == "info"
    assert "not inherently malicious" in findings[0].description
    assert f"Submitted hostname: {hostname}" in findings[0].evidence


def test_unicode_hostname_and_idna_alabel_have_equivalent_findings() -> None:
    unicode_hostname = "pаyρal.example.com"
    alabel_hostname = unicode_hostname.encode("idna").decode("ascii")
    unicode_findings = _analyze(f"https://{unicode_hostname}/")
    alabel_findings = _analyze(f"https://{alabel_hostname}/")

    unicode_parsed = parse_url(f"https://{unicode_hostname}/")
    alabel_parsed = parse_url(f"https://{alabel_hostname}/")
    assert unicode_parsed.normalized_hostname == alabel_parsed.normalized_hostname
    assert [
        (finding.rule_id, finding.category, finding.severity, finding.confidence)
        for finding in unicode_findings
    ] == [
        (finding.rule_id, finding.category, finding.severity, finding.confidence)
        for finding in alabel_findings
    ]
    assert _rule_ids(unicode_findings) == {
        "unicode.idn_present",
        "unicode.mixed_script_lookalike",
        "brand.possible_impersonation.paypal",
    }
    assert f"Submitted hostname: {unicode_hostname}" in unicode_findings[0].evidence
    assert f"Submitted hostname: {alabel_hostname}" in alabel_findings[0].evidence


@pytest.mark.parametrize(
    ("hostname", "scripts"),
    [
        ("aρple.example.net", {"LATIN", "GREEK"}),
        ("pаyρal.example.net", {"LATIN", "CYRILLIC", "GREEK"}),
    ],
)
def test_greek_and_multiple_mixed_scripts_preserve_original_hostname_evidence(
    hostname: str, scripts: set[str]
) -> None:
    findings = _analyze(f"https://{hostname}/")

    finding = next(
        item for item in findings if item.rule_id == "unicode.mixed_script_lookalike"
    )
    evidence = " ".join(finding.evidence)

    assert finding.severity == "medium"
    assert all(script in evidence for script in scripts)
    assert f"Submitted hostname: {hostname}" in findings[0].evidence


def test_mixed_script_brand_lookalike_gets_explainable_findings() -> None:
    findings = _analyze("https://раypal.example.com/")
    rules = _rule_ids(findings)

    assert "unicode.idn_present" in rules
    assert "unicode.mixed_script_lookalike" in rules
    assert "brand.possible_impersonation.paypal" in rules
    mixed_script = next(
        item for item in findings if item.rule_id == "unicode.mixed_script_lookalike"
    )
    assert "CYRILLIC" in " ".join(mixed_script.evidence)
    brand = next(
        item
        for item in findings
        if item.rule_id == "brand.possible_impersonation.paypal"
    )
    assert "character substitution" in " ".join(brand.evidence)
    assert "does not establish impersonation" in brand.description


def test_all_cyrillic_brand_homograph_is_detected_by_skeleton() -> None:
    findings = _analyze("https://раураӏ.example.com/")

    brand = next(
        item
        for item in findings
        if item.rule_id == "brand.possible_impersonation.paypal"
    )
    assert "character substitution" in " ".join(brand.evidence)
    assert "unicode.mixed_script_lookalike" not in _rule_ids(findings)


def test_hyphenated_brand_imitation_is_reported_as_an_indicator() -> None:
    findings = _analyze("https://pay-pal-secure.example.com/")

    brand = next(
        item
        for item in findings
        if item.rule_id == "brand.possible_impersonation.paypal"
    )
    assert "hyphenated" in " ".join(brand.evidence)
    assert brand.severity == "medium"


def test_brand_like_subdomain_on_unrelated_domain_is_reported() -> None:
    findings = _analyze("https://paypal.login.example.com/")

    assert "brand.possible_impersonation.paypal" in _rule_ids(findings)


def test_ordinary_word_containing_brand_name_is_not_a_brand_match() -> None:
    findings = _analyze("https://pineapple.example.net/")

    assert "brand.possible_impersonation.apple" not in _rule_ids(findings)
    assert findings == []


def test_brand_string_on_unrelated_domain_is_only_an_explainable_indicator() -> None:
    findings = _analyze("https://google.example.net/")

    finding = next(
        item for item in findings if item.rule_id == "brand.possible_impersonation.google"
    )
    assert finding.severity == "medium"
    assert "example.net" in " ".join(finding.evidence)
    assert "google" in " ".join(finding.evidence).casefold()
    assert "does not establish impersonation" in finding.description
    assert finding.evidence


@pytest.mark.parametrize(
    "url",
    [
        "https://login.paypal.com/",
        "https://accounts.google.com/",
        "https://shop.amazon.co.uk/",
    ],
)
def test_configured_brand_subdomains_are_not_flagged_as_impersonation(
    url: str,
) -> None:
    findings = _analyze(url)

    assert not any(
        rule_id.startswith("brand.possible_impersonation.")
        for rule_id in _rule_ids(findings)
    )
    assert findings == []


def test_custom_brand_reference_is_injectable() -> None:
    reference = BrandReference(
        name="Contoso",
        reference_domains=("contoso.example",),
        aliases=("contoso", "contoso-corp"),
    )
    findings = _analyze(
        "https://contoso-login.example.com/",
        references=(reference,),
    )

    assert _rule_ids(findings) == {"brand.possible_impersonation.contoso"}


def test_brand_references_must_produce_unique_rule_ids() -> None:
    references = (
        BrandReference("Example Brand", ("examplebrand.com",)),
        BrandReference("Example-Brand", ("example-brand.com",)),
    )
    parsed = parse_url("https://example-brand-login.other.com/")

    with pytest.raises(ValueError, match="unique rule ID slugs"):
        analyze_domain(parsed, brand_references=references)


def test_long_hostname_is_reported_without_claiming_maliciousness() -> None:
    hostname = f"{'a' * 55}.{'b' * 55}.example.com"
    findings = _analyze(f"https://{hostname}/")

    finding = next(item for item in findings if item.rule_id == "structure.long_hostname")
    assert finding.severity == "low"
    assert "can be legitimate" in finding.description


@pytest.mark.parametrize(
    ("length", "expected"),
    [(99, False), (100, True), (101, True)],
)
def test_long_hostname_threshold_boundaries_have_consistent_severity(
    length: int, expected: bool
) -> None:
    findings = _analyze(f"https://{_hostname_with_length(length)}/")
    matches = [
        item for item in findings if item.rule_id == "structure.long_hostname"
    ]

    assert bool(matches) is expected
    if matches:
        assert matches[0].severity == "low"
        assert f"length: {length}" in matches[0].evidence[0]


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("1234567", False),
        ("12345678", True),
        ("123456789", True),
    ],
)
def test_numeric_label_length_threshold_boundaries(
    label: str, expected: bool
) -> None:
    findings = _analyze(f"https://{label}.example.com/")
    matches = [
        item for item in findings if item.rule_id == "structure.numeric_heavy_label"
    ]

    assert bool(matches) is expected
    if matches:
        assert matches[0].severity == "low"
        assert label in " ".join(matches[0].evidence)


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("12345abc", False),
        ("123456ab", True),
        ("1234567a", True),
    ],
)
def test_numeric_ratio_threshold_boundaries(
    label: str, expected: bool
) -> None:
    findings = _analyze(f"https://{label}.example.com/")
    matches = [
        item for item in findings if item.rule_id == "structure.numeric_heavy_label"
    ]

    assert bool(matches) is expected
    if matches:
        assert matches[0].severity == "low"
        assert label in " ".join(matches[0].evidence)


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("ab-cd-ef-gh", False),
        ("abc-de-fg-hi", True),
        ("abcd-ef-gh-ij", True),
    ],
)
def test_hyphenated_label_length_threshold_boundaries(
    label: str, expected: bool
) -> None:
    findings = _analyze(f"https://{label}.com/")
    matches = [
        item for item in findings if item.rule_id == "structure.excessive_hyphens"
    ]

    assert bool(matches) is expected
    if matches:
        assert matches[0].severity == "low"
        assert "valid in domains" in matches[0].description


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("abcd-efgh-ijkl", False),
        ("abcd-ef-gh-ijkl", True),
        ("abcd-ef-gh-ij-kl", True),
    ],
)
def test_hyphen_count_threshold_boundaries(label: str, expected: bool) -> None:
    findings = _analyze(f"https://{label}.com/")
    matches = [
        item for item in findings if item.rule_id == "structure.excessive_hyphens"
    ]

    assert bool(matches) is expected
    if matches:
        assert matches[0].severity == "low"


@pytest.mark.parametrize(
    ("label_count", "expected"),
    [(3, False), (4, True), (5, True)],
)
def test_deep_subdomain_threshold_boundaries_have_consistent_severity(
    label_count: int, expected: bool
) -> None:
    subdomain = ".".join(f"s{index}" for index in range(label_count))
    findings = _analyze(f"https://{subdomain}.example.com/")
    matches = [item for item in findings if item.rule_id == "subdomain.deep_nesting"]

    assert bool(matches) is expected
    if matches:
        assert matches[0].severity == "low"
        assert f"Subdomain label count: {label_count}" in matches[0].evidence


def test_numeric_hostname_patterns_are_not_mistaken_for_valid_ip_addresses() -> None:
    invalid_ipv4_like = _analyze("https://999.999.999.999/")
    numeric_label = _analyze("https://1234567890.example.com/")

    assert "domain.ip_address_host" not in _rule_ids(invalid_ipv4_like)
    assert "structure.ipv4_like_hostname" in _rule_ids(invalid_ipv4_like)
    assert "structure.numeric_heavy_label" in _rule_ids(numeric_label)


@pytest.mark.parametrize(
    "url",
    [
        "https://bad_name.example.com/",
        "https://[2001:db8::1/",
        "not a url",
    ],
)
def test_malformed_parse_results_are_rejected(url: str) -> None:
    parsed = parse_url(url)

    assert parsed.validation_status == "invalid"
    with pytest.raises(ValueError, match="valid parsed URL hostname"):
        analyze_domain(parsed)


def test_every_finding_has_required_explanation_fields_and_unique_rule_ids() -> None:
    findings = _analyze(
        "https://раypal-login.a.b.c.d.example.com/"
    )

    assert findings
    assert len(_rule_ids(findings)) == len(findings)
    for finding in findings:
        assert finding.rule_id
        assert finding.category
        assert finding.severity in {"info", "low", "medium", "high"}
        assert 0.0 <= finding.confidence <= 1.0
        assert finding.title
        assert finding.description
        assert finding.evidence
        assert finding.recommended_action


def test_analysis_is_deterministic_schema_valid_and_has_no_duplicate_findings(
    monkeypatch,
) -> None:
    def reject_request(*args, **kwargs):
        raise AssertionError("Domain analysis must not make network requests")

    monkeypatch.setattr("requests.sessions.Session.request", reject_request)
    parsed = parse_url("https://pаyρal-login.a.b.c.d.example.com/")

    first_run = analyze_domain(parsed)
    second_run = analyze_domain(parsed)

    assert first_run == second_run
    assert len({finding.rule_id for finding in first_run}) == len(first_run)
    assert len({finding.model_dump_json() for finding in first_run}) == len(first_run)
    for finding in first_run:
        validated = Finding.model_validate(finding.model_dump())
        assert validated.evidence
