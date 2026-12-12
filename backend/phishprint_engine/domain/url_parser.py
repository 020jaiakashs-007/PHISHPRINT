"""Pure URL parsing and hostname normalization for the analysis engine."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qsl, urlsplit

import tldextract

from phishprint_engine.domain.url import (
    MAX_URL_LENGTH,
    QueryParameter,
    URLComponents,
    URLParseResult,
)

_SUPPORTED_SCHEMES = frozenset({"http", "https"})
_ASCII_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_MAX_HOSTNAME_LENGTH = 253
_MAX_LABEL_LENGTH = 63
_MAX_PORT = 65535
_PSL_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None,
    fallback_to_snapshot=True,
    include_psl_private_domains=True,
)


def parse_url(original_url: str) -> URLParseResult:
    """Parse an HTTP(S) URL without visiting it or performing DNS lookups.

    The exact submitted string is retained in ``original_url``. Only its
    trimmed copy is parsed. Userinfo values are not exposed as components;
    callers should still avoid logging the result because the original URL
    itself may contain sensitive values.
    """
    if not isinstance(original_url, str):
        raise TypeError("original_url must be a string")

    if len(original_url) > MAX_URL_LENGTH:
        return _invalid_result(original_url, "url_too_long")

    candidate = original_url.strip()
    if not candidate:
        return _invalid_result(original_url, "empty_url")

    if any(character.isspace() for character in candidate) or any(
        ord(character) < 0x20 or ord(character) == 0x7F
        for character in candidate
    ):
        return _invalid_result(original_url, "whitespace_or_control_character")

    # Backslashes have different meanings in URL parsers and browsers.
    if "\\" in candidate:
        return _invalid_result(original_url, "ambiguous_backslash")

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        username_present = parsed.username is not None
        password_present = parsed.password is not None
    except ValueError:
        return _invalid_result(original_url, "malformed_url")

    errors: list[str] = []
    scheme = parsed.scheme.lower()
    if not scheme:
        errors.append("missing_scheme")
    elif scheme not in _SUPPORTED_SCHEMES:
        errors.append("unsupported_scheme")

    try:
        port = _parse_port(parsed.netloc)
    except ValueError:
        port = None
        errors.append("invalid_port")

    normalized_hostname: str | None = None
    subdomain: str | None = None
    registrable_domain: str | None = None
    public_suffix: str | None = None
    public_suffix_status = "unknown"
    public_suffix_is_private = False
    is_ip_address = False
    has_trailing_dot = False

    if not parsed.netloc or not hostname:
        errors.append("missing_hostname")
    else:
        try:
            (
                normalized_hostname,
                is_ip_address,
                has_trailing_dot,
            ) = _normalize_hostname(hostname)
            if is_ip_address:
                public_suffix_status = "not_applicable"
            else:
                suffix_result = _PSL_EXTRACTOR.extract_str(normalized_hostname)
                if suffix_result.suffix:
                    subdomain = suffix_result.subdomain or None
                    registrable_domain = (
                        suffix_result.top_domain_under_public_suffix or None
                    )
                    public_suffix = suffix_result.suffix
                    public_suffix_status = "known"
                    public_suffix_is_private = suffix_result.is_private
        except ValueError:
            errors.append("invalid_hostname")

    query_parameters = [
        QueryParameter(name=name, value=value)
        for name, value in parse_qsl(
            parsed.query,
            keep_blank_values=True,
            strict_parsing=False,
        )
    ]
    components = URLComponents(
        scheme=scheme or None,
        hostname=hostname,
        subdomain=subdomain,
        registrable_domain=registrable_domain,
        public_suffix=public_suffix,
        public_suffix_status=public_suffix_status,
        public_suffix_is_private=public_suffix_is_private,
        port=port,
        path=parsed.path,
        query=parsed.query,
        query_parameters=query_parameters,
        fragment=parsed.fragment,
        username_present=username_present,
        password_present=password_present,
        is_ip_address=is_ip_address,
        has_trailing_dot=has_trailing_dot,
    )

    return URLParseResult(
        original_url=original_url,
        normalized_hostname=normalized_hostname,
        components=components,
        validation_status="valid" if not errors else "invalid",
        errors=errors,
    )


def _invalid_result(original_url: str, error: str) -> URLParseResult:
    return URLParseResult(
        original_url=original_url,
        validation_status="invalid",
        errors=[error],
    )


def _parse_port(netloc: str) -> int | None:
    """Read an explicit port and reject ambiguous or out-of-range values."""
    host_and_port = netloc.rsplit("@", 1)[-1]

    if host_and_port.startswith("["):
        closing_bracket = host_and_port.find("]")
        if closing_bracket == -1:
            raise ValueError("unclosed IPv6 bracket")
        suffix = host_and_port[closing_bracket + 1 :]
        if not suffix:
            return None
        if not suffix.startswith(":"):
            raise ValueError("unexpected data after bracketed hostname")
        port_text = suffix[1:]
    else:
        colon_count = host_and_port.count(":")
        if colon_count == 0:
            return None
        if colon_count > 1:
            raise ValueError("IPv6 hostnames must be bracketed")
        port_text = host_and_port.rsplit(":", 1)[1]

    if not port_text or not port_text.isascii() or not port_text.isdecimal():
        raise ValueError("port must contain ASCII digits")

    port = int(port_text)
    if port > _MAX_PORT:
        raise ValueError("port is out of range")
    return port


def _normalize_hostname(
    hostname: str,
) -> tuple[str, bool, bool]:
    """Return normalized host, IP status, and trailing-dot flag."""
    if ":" in hostname:
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError as error:
            raise ValueError("invalid or unbracketed IP hostname") from error
        if not isinstance(address, ipaddress.IPv6Address):
            raise ValueError("unexpected colon in hostname")
        return address.compressed.lower(), True, False

    try:
        ascii_hostname = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise ValueError("hostname cannot be converted to IDNA") from error

    has_trailing_dot = ascii_hostname.endswith(".")
    if has_trailing_dot:
        ascii_hostname = ascii_hostname[:-1]

    if not ascii_hostname or len(ascii_hostname) > _MAX_HOSTNAME_LENGTH:
        raise ValueError("hostname length is invalid")

    labels = ascii_hostname.split(".")
    if any(
        not label
        or len(label) > _MAX_LABEL_LENGTH
        or _ASCII_HOST_LABEL.fullmatch(label) is None
        for label in labels
    ):
        raise ValueError("hostname contains an invalid label")

    try:
        address = ipaddress.ip_address(ascii_hostname)
    except ValueError:
        address = None

    if address is not None:
        return address.compressed.lower(), True, has_trailing_dot

    return ascii_hostname, False, has_trailing_dot
