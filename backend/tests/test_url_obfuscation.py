from __future__ import annotations

import pytest

from phishprint_engine.domain.intelligence import analyze_domain, analyze_obfuscation
from phishprint_engine.domain.models import Finding
from phishprint_engine.domain.url import MAX_URL_LENGTH
from phishprint_engine.domain.url_parser import parse_url


def _analyze(url: str, max_decoding_depth: int = 3):
    return analyze_obfuscation(
        parse_url(url),
        max_decoding_depth=max_decoding_depth,
    )


def _rule_ids(findings) -> set[str]:
    return {finding.rule_id for finding in findings}


def test_legitimate_percent_encoded_url_is_reported_as_normal_encoding() -> None:
    submitted = "https://example.com/search?q=hello%20world&next=%2Fwelcome"
    parsed = parse_url(submitted)
    findings = analyze_obfuscation(parsed)

    assert parsed.original_url == submitted
    assert "obfuscation.percent_encoding_present" in _rule_ids(findings)
    assert "obfuscation.malformed_percent_encoding" not in _rule_ids(findings)
    assert "obfuscation.double_encoded_content" not in _rule_ids(findings)
    assert "obfuscation.repeated_encoding" not in _rule_ids(findings)
    encoded = next(
        finding
        for finding in findings
        if finding.rule_id == "obfuscation.percent_encoding_present"
    )
    assert "%20" in " ".join(encoded.evidence)
    assert encoded.severity == "info"


def test_encoded_delimiters_are_reported_without_reparsing_them() -> None:
    findings = _analyze("https://example.com/path?value=%2F%3F%23%40%5B%5D")

    delimiter = next(
        finding
        for finding in findings
        if finding.rule_id == "obfuscation.encoded_delimiter"
    )
    assert delimiter.severity == "low"
    assert all(
        token in " ".join(delimiter.evidence)
        for token in ("%2F", "%3F", "%23", "%40", "%5B", "%5D")
    )


@pytest.mark.parametrize("escape", ["%", "%2", "%GG"])
def test_malformed_percent_escapes_are_reported(escape: str) -> None:
    submitted = f"https://example.com/path?value={escape}"
    findings = _analyze(submitted)

    malformed = next(
        finding
        for finding in findings
        if finding.rule_id == "obfuscation.malformed_percent_encoding"
    )
    assert malformed.severity == "medium"
    assert malformed.evidence
    assert parse_url(submitted).original_url == submitted


def test_double_encoding_is_detected_after_one_bounded_decode() -> None:
    findings = _analyze("https://example.com/redirect?next=%252Fadmin")

    assert "obfuscation.double_encoded_content" in _rule_ids(findings)
    assert "obfuscation.repeated_encoding" not in _rule_ids(findings)
    assert "obfuscation.decoding_depth_limit" not in _rule_ids(findings)


def test_repeated_encoding_and_depth_limit_are_bounded_and_configurable() -> None:
    submitted = "https://example.com/path/%2525252Fadmin"
    default_findings = _analyze(submitted)
    limited_findings = _analyze(submitted, max_decoding_depth=1)

    assert "obfuscation.double_encoded_content" in _rule_ids(default_findings)
    assert "obfuscation.repeated_encoding" in _rule_ids(default_findings)
    assert "obfuscation.decoding_depth_limit" in _rule_ids(default_findings)
    assert "obfuscation.double_encoded_content" in _rule_ids(limited_findings)
    assert "obfuscation.decoding_depth_limit" in _rule_ids(limited_findings)
    limit_finding = next(
        finding
        for finding in limited_findings
        if finding.rule_id == "obfuscation.decoding_depth_limit"
    )
    assert "Decoding passes performed: 1" in limit_finding.evidence


@pytest.mark.parametrize("depth", [0, -1, 9, True, 1.5])
def test_invalid_decoding_depth_is_rejected(depth: int) -> None:
    parsed = parse_url("https://example.com/%252F")

    with pytest.raises(ValueError, match="max_decoding_depth"):
        analyze_obfuscation(parsed, max_decoding_depth=depth)


def test_authority_userinfo_explains_actual_hostname_without_exposing_credentials() -> None:
    parsed = parse_url("https://trusted.example:secret@evil.test/login")
    findings = analyze_obfuscation(parsed)

    finding = next(
        item for item in findings if item.rule_id == "obfuscation.authority_userinfo"
    )
    evidence = " ".join(finding.evidence)
    assert "evil.test" in evidence
    assert "trusted.example" not in evidence
    assert "secret" not in evidence
    assert "hostname follows it" in finding.description
    assert "not proof" in finding.description


def test_at_sign_in_path_or_query_is_not_mistaken_for_authority_userinfo() -> None:
    findings = _analyze("https://example.com/path@name?return=user@example.net")

    assert "obfuscation.authority_userinfo" not in _rule_ids(findings)


@pytest.mark.parametrize(
    "hostname",
    ["127.1", "0x7f000001", "0x7f.1"],
)
def test_nonstandard_numeric_hostname_forms_are_reported(hostname: str) -> None:
    findings = _analyze(f"https://{hostname}/")

    assert "obfuscation.numeric_hostname" in _rule_ids(findings)
    finding = next(
        item for item in findings if item.rule_id == "obfuscation.numeric_hostname"
    )
    assert hostname in " ".join(finding.evidence)
    assert "no address resolution was performed" in finding.description


def test_valid_ip_detection_is_reused_instead_of_duplicated() -> None:
    parsed = parse_url("https://192.0.2.10/")

    assert "domain.ip_address_host" in _rule_ids(analyze_domain(parsed))
    assert "obfuscation.numeric_hostname" not in _rule_ids(
        analyze_obfuscation(parsed)
    )


def test_percent_encoded_numeric_hostname_is_detected_without_resolution() -> None:
    parsed = parse_url("https://%31%32%37.1/")
    findings = analyze_obfuscation(parsed)

    assert parsed.validation_status == "invalid"
    assert "obfuscation.encoded_hostname" in _rule_ids(findings)
    assert "obfuscation.numeric_hostname" in _rule_ids(findings)
    assert "%31%32%37.1" in " ".join(
        next(
            finding.evidence
            for finding in findings
            if finding.rule_id == "obfuscation.encoded_hostname"
        )
    )


def test_encoded_hostname_that_is_not_numeric_is_still_identified() -> None:
    findings = _analyze("https://ex%61mple.com/")

    assert "obfuscation.encoded_hostname" in _rule_ids(findings)
    assert "obfuscation.numeric_hostname" not in _rule_ids(findings)


def test_path_dot_segments_are_found_after_bounded_decoding() -> None:
    findings = _analyze("https://example.com/a/%2e%2e/login")

    assert "obfuscation.path_dot_segments" in _rule_ids(findings)


def test_deep_paths_repeated_parameters_and_empty_names_are_reported() -> None:
    path = "/".join(f"segment{index}" for index in range(12))
    findings = _analyze(
        f"https://example.com/{path}?tag=one&tag=two&=unnamed"
    )

    assert "obfuscation.deep_path" in _rule_ids(findings)
    assert "obfuscation.repeated_query_parameter" in _rule_ids(findings)
    assert "obfuscation.empty_query_parameter_name" in _rule_ids(findings)
    evidence = " ".join(
        " ".join(item.evidence) for item in findings
    )
    assert "one" not in evidence
    assert "two" not in evidence
    assert "unnamed" not in evidence


def test_many_query_parameters_are_indicated_without_copying_values() -> None:
    query = "&".join(f"p{index}=sensitive{index}" for index in range(20))
    findings = _analyze(f"https://example.com/?{query}")

    finding = next(
        item
        for item in findings
        if item.rule_id == "obfuscation.many_query_parameters"
    )
    assert "Query parameter count: 20" in finding.evidence
    assert "sensitive" not in " ".join(finding.evidence)


def test_backslash_delimiter_is_reported_on_invalid_parse_result() -> None:
    findings = _analyze(r"https://example.com\@evil.test/path")

    assert "obfuscation.backslash_delimiter" in _rule_ids(findings)


def test_excessive_encoding_and_limits_are_reported() -> None:
    submitted = "https://example.com/" + "%41" * 8
    findings = _analyze(submitted)

    assert "obfuscation.excessive_percent_encoding" in _rule_ids(findings)
    assert parse_url("https://example.com/" + "a" * MAX_URL_LENGTH).errors == [
        "url_too_long"
    ]

    with pytest.raises(ValueError, match="analysis limit"):
        analyze_obfuscation(parse_url(submitted + "a" * MAX_URL_LENGTH))


def test_findings_are_deterministic_schema_valid_unique_and_offline(monkeypatch) -> None:
    def reject_request(*args, **kwargs):
        raise AssertionError("URL obfuscation analysis must not make network requests")

    monkeypatch.setattr("requests.sessions.Session.request", reject_request)
    parsed = parse_url(
        "https://trusted.example@evil.test/a/%252e%252e/login?tag=one&tag=two"
    )

    first_run = analyze_obfuscation(parsed)
    second_run = analyze_obfuscation(parsed)

    assert first_run == second_run
    assert first_run
    assert len({finding.rule_id for finding in first_run}) == len(first_run)
    assert len({finding.model_dump_json() for finding in first_run}) == len(first_run)
    for finding in first_run:
        validated = Finding.model_validate(finding.model_dump())
        assert validated.evidence
