from __future__ import annotations

import pytest

from phishprint_engine.domain.url_parser import parse_url


def test_parser_never_fetches_the_public_suffix_list(monkeypatch) -> None:
    def reject_request(*args, **kwargs):
        raise AssertionError("URL parsing must not make network requests")

    monkeypatch.setattr("requests.sessions.Session.request", reject_request)

    result = parse_url("https://network-check.example.com/")

    assert result.validation_status == "valid"
    assert result.components.public_suffix == "com"


def test_parses_http_url_and_preserves_original_input() -> None:
    result = parse_url("  http://Example.com/path  ")

    assert result.validation_status == "valid"
    assert result.original_url == "  http://Example.com/path  "
    assert result.normalized_hostname == "example.com"
    assert result.components.scheme == "http"
    assert result.components.hostname == "example.com"
    assert result.components.subdomain is None
    assert result.components.registrable_domain == "example.com"
    assert result.components.public_suffix == "com"
    assert result.components.public_suffix_status == "known"
    assert result.components.path == "/path"


def test_parses_https_url_with_port_and_trailing_dot() -> None:
    result = parse_url("https://Example.COM.:8443/login")

    assert result.validation_status == "valid"
    assert result.normalized_hostname == "example.com"
    assert result.components.scheme == "https"
    assert result.components.port == 8443
    assert result.components.has_trailing_dot is True


@pytest.mark.parametrize(
    ("hostname", "expected_subdomain", "expected_registrable", "expected_suffix"),
    [
        ("example.com", None, "example.com", "com"),
        ("login.example.com", "login", "example.com", "com"),
        ("example.co.uk", None, "example.co.uk", "co.uk"),
        ("login.example.co.uk", "login", "example.co.uk", "co.uk"),
        ("a.b.example.com", "a.b", "example.com", "com"),
    ],
)
def test_extracts_hostname_parts_using_the_public_suffix_list(
    hostname: str,
    expected_subdomain: str | None,
    expected_registrable: str,
    expected_suffix: str,
) -> None:
    result = parse_url(f"https://{hostname}/")

    assert result.validation_status == "valid"
    assert result.components.hostname == hostname
    assert result.components.subdomain == expected_subdomain
    assert result.components.registrable_domain == expected_registrable
    assert result.components.public_suffix == expected_suffix
    assert result.components.public_suffix_status == "known"
    assert result.components.public_suffix_is_private is False


def test_unknown_suffix_is_not_guessed_as_a_registrable_domain() -> None:
    result = parse_url("https://login.example.unknownsuffix-phishprint/")

    assert result.validation_status == "valid"
    assert result.components.public_suffix is None
    assert result.components.public_suffix_status == "unknown"
    assert result.components.registrable_domain is None
    assert result.components.subdomain is None


def test_uses_private_psl_suffixes_for_tenant_boundaries() -> None:
    result = parse_url("https://login.example.github.io/")

    assert result.validation_status == "valid"
    assert result.components.subdomain == "login"
    assert result.components.registrable_domain == "example.github.io"
    assert result.components.public_suffix == "github.io"
    assert result.components.public_suffix_is_private is True


def test_preserves_raw_query_and_extracts_repeated_decoded_parameters() -> None:
    result = parse_url("https://example.com/?tag=one&tag=two&next=%2Fhome&empty=")

    assert result.validation_status == "valid"
    assert result.components.query == "tag=one&tag=two&next=%2Fhome&empty="
    assert [(item.name, item.value) for item in result.components.query_parameters] == [
        ("tag", "one"),
        ("tag", "two"),
        ("next", "/home"),
        ("empty", ""),
    ]


@pytest.mark.parametrize(
    ("url", "expected_hostname"),
    [
        ("http://192.0.2.10:8080/a", "192.0.2.10"),
        ("https://[2001:db8::1]/a", "2001:db8::1"),
    ],
)
def test_parses_ip_address_hosts(url: str, expected_hostname: str) -> None:
    result = parse_url(url)

    assert result.validation_status == "valid"
    assert result.normalized_hostname == expected_hostname
    assert result.components.is_ip_address is True
    assert result.components.registrable_domain is None
    assert result.components.public_suffix is None
    assert result.components.public_suffix_status == "not_applicable"
    assert result.components.subdomain is None


def test_normalizes_unicode_hostname_to_idna_ascii() -> None:
    result = parse_url("https://bücher.example/")

    assert result.validation_status == "valid"
    assert result.components.hostname == "bücher.example"
    assert result.normalized_hostname == "xn--bcher-kva.example"


def test_preserves_encoded_path_and_query_evidence() -> None:
    result = parse_url("https://example.com/a%2Fb%20c?next=%2Fadmin#part%20one")

    assert result.validation_status == "valid"
    assert result.components.path == "/a%2Fb%20c"
    assert result.components.query == "next=%2Fadmin"
    assert result.components.query_parameters[0].value == "/admin"
    assert result.components.fragment == "part%20one"


def test_reports_credential_presence_without_separate_credential_values() -> None:
    result = parse_url("https://alice:s3cret@example.com/path")
    components = result.components.model_dump()

    assert result.validation_status == "valid"
    assert result.components.username_present is True
    assert result.components.password_present is True
    assert "username" not in components
    assert "password" not in components
    assert "alice" not in str(components)
    assert "s3cret" not in str(components)


@pytest.mark.parametrize(
    ("url", "expected_error"),
    [
        ("", "empty_url"),
        (" \t ", "empty_url"),
        ("example.com/path", "missing_scheme"),
        ("ftp://example.com/", "unsupported_scheme"),
        ("https:///path", "missing_hostname"),
        ("https://exa_mple.com/", "invalid_hostname"),
        ("https://example.com:abc/", "invalid_port"),
        ("https://example.com:65536/", "invalid_port"),
        ("https://example.com:/", "invalid_port"),
        ("https://[2001:db8::1/", "malformed_url"),
        ("https://example.com/a b", "whitespace_or_control_character"),
        ("https://example.com\\@attacker.test/", "ambiguous_backslash"),
    ],
)
def test_invalid_urls_return_structured_errors(url: str, expected_error: str) -> None:
    result = parse_url(url)

    assert result.validation_status == "invalid"
    assert expected_error in result.errors
    assert result.original_url == url
