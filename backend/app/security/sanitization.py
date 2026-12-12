"""Centralized redaction for URL and untrusted analysis evidence output.

The rules are conservative heuristics, not a guarantee that every secret can
be identified. Query values and fragments are always redacted in URLs.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from phishprint_engine.domain.url_parser import parse_url

REDACTION_MARKER = "[REDACTED]"
_MAX_DECODE_PASSES = 8
_URL_FIELDS = frozenset({"url", "submitted_url", "normalized_url", "original_url"})

_PERCENT_ESCAPE = re.compile(r"%[0-9a-fA-F]{2}")
_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_HOST_IN_TEXT = re.compile(
    r"(?<![A-Za-z0-9.-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?![A-Za-z0-9.-])"
)
_EMAIL = re.compile(
    r"(?<![\w.+-])[\w.!#$%&'*+/^`{|}~-]+@[\w.-]+\.[\w-]{2,}(?![\w.-])",
    re.UNICODE,
)
_SECRET_LABEL = (
    r"(?:access[\s_-]*token|refresh[\s_-]*token|api[\s_-]*key|"
    r"client[\s_-]*secret|authorization|authentication|auth|credential|"
    r"password|passwd|passcode|secret|session[\s_-]*id|csrf[\s_-]*token|"
    r"jwt|token)"
)
_NOT_REDACTED = r"(?!%5BREDACTED%5D|\[REDACTED\])"
_SECRET_VALUE = (
    r"(?:Bearer\s+[^\s&;,#<>\"']+|\"[^\"]*\"|'[^']*'|"
    r"[^\s&;,#<>\"']+)"
)
_SECRET_ASSIGNMENT = re.compile(
    rf"(?i)(\b{_SECRET_LABEL}\b\s*(?:=|:)\s*)"
    rf"{_NOT_REDACTED}({_SECRET_VALUE})"
)
_SECRET_PHRASE = re.compile(
    rf"(?i)(\b{_SECRET_LABEL}\b\s+(?:is|was|equals|set\s+to)\s+)"
    rf"{_NOT_REDACTED}(\"[^\"]*\"|'[^']*'|[^.!?;,\n\r<>]+)"
)
_BARE_SECRET_LABEL = re.compile(
    rf"(?i)(\b{_SECRET_LABEL}\b\s+){_NOT_REDACTED}"
    r"([A-Za-z0-9][A-Za-z0-9._~+/@=-]*)"
)
_BEARER = re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/-]+=*")
_JWT = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\."
    r"[A-Za-z0-9_-]{8,}\b"
)
_OPAQUE_TOKEN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9_-]{24,}(?![A-Za-z0-9])")
_HOST_SECRET_LABEL = re.compile(
    r"(?i)(?:^|-)(?:access[-_]?token|refresh[-_]?token|api[-_]?key|"
    r"client[-_]?secret|authorization|authentication|auth|credential|"
    r"password|passwd|passcode|secret|session[-_]?id|csrf[-_]?token|"
    r"jwt|token)(?:-|$)"
)
_HOST_API_KEY = re.compile(
    r"(?i)^(?:sk|pk|rk|gh[pousr]|xox[baprs])-(?:live-|test-)?[a-z0-9-]{8,}$"
)
_SENSITIVE_PATH_LABEL = re.compile(
    r"(?i)^(?:access[_-]?token|refresh[_-]?token|token|api[_-]?key|"
    r"client[_-]?secret|secret|password|passwd|session(?:[_-]?id)?|"
    r"auth(?:entication|orization)?|credential|reset(?:[_-]?password)?|"
    r"verify|verification|invite|invitation|code)$"
)
_SENSITIVE_PATH_WORD = re.compile(
    r"(?i)(?:password|passwd|secret|token|api[_-]?key|session(?:[_-]?id)?|"
    r"credential|authorization|client[_-]?secret)"
)
_URL_REDACTION = quote(REDACTION_MARKER, safe="")
_SAFE_SECRET_LABEL_FOLLOWERS = frozenset(
    {
        "absent",
        "available",
        "can",
        "configured",
        "count",
        "detected",
        "disabled",
        "field",
        "for",
        "form",
        "found",
        "header",
        "in",
        "indicator",
        "indicators",
        "invalid",
        "is",
        "label",
        "labels",
        "manager",
        "marker",
        "markers",
        "may",
        "missing",
        "must",
        "no",
        "none",
        "not",
        "of",
        "page",
        "parameter",
        "parameters",
        "pattern",
        "patterns",
        "present",
        "provided",
        "required",
        "reset",
        "sample",
        "samples",
        "set",
        "should",
        "strength",
        "unsupported",
        "usage",
        "used",
        "valid",
        "value",
        "values",
        "was",
        "were",
    }
)


def sanitize_url(value: str) -> str:
    """Return a display-safe HTTP(S) URL or a redaction marker on ambiguity."""
    if not isinstance(value, str) or not value or len(value) > 8192:
        return REDACTION_MARKER

    try:
        parsed_result = parse_url(value)
        components = parsed_result.components
        if (
            parsed_result.validation_status != "valid"
            or not parsed_result.normalized_hostname
            or not components.scheme
        ):
            return REDACTION_MARKER

        parsed = urlsplit(value.strip())
        if re.search(r"%(?![0-9a-fA-F]{2})", parsed.path):
            return REDACTION_MARKER
        host = _sanitize_hostname(parsed_result.normalized_hostname)
        authority = f"[{host}]" if ":" in host else host
        if components.port is not None:
            authority = f"{authority}:{components.port}"

        path = _sanitize_path(parsed.path)
        query_pairs = parse_qsl(
            parsed.query,
            keep_blank_values=True,
            strict_parsing=False,
            max_num_fields=2048,
        )
        query = urlencode(
            [
                (_sanitize_plain_text(name), REDACTION_MARKER if val else "")
                for name, val in query_pairs
            ],
            doseq=True,
        )
        fragment = _URL_REDACTION if parsed.fragment else ""
        return urlunsplit(
            (components.scheme, authority, path, query, fragment)
        )
    except Exception:
        # Sanitization uncertainty must not fall back to the original input.
        return REDACTION_MARKER


def sanitize_text(value: str) -> str:
    """Redact likely secrets and embedded URLs from an arbitrary text value."""
    if not isinstance(value, str):
        return REDACTION_MARKER

    inspected, incomplete = _decode_for_inspection(value)
    if incomplete:
        return REDACTION_MARKER

    urls_sanitized, changed_url = _sanitize_embedded_urls(inspected)
    hosts_sanitized, changed_host = _sanitize_embedded_hostnames(urls_sanitized)
    redacted, changed_text = _redact_sensitive_text(hosts_sanitized)
    if changed_url or changed_host or changed_text:
        return redacted
    return value


def sanitize_payload(value: Any, field_name: str | None = None) -> Any:
    """Recursively sanitize string values in nested response-shaped data."""
    if isinstance(value, str):
        if field_name and field_name.casefold() in _URL_FIELDS:
            return sanitize_url(value)
        return sanitize_text(value)
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            safe_key = sanitize_text(str(key))
            sanitized[safe_key] = sanitize_payload(item, safe_key)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [sanitize_payload(item, field_name) for item in value]
    if hasattr(value, "model_dump"):
        return sanitize_payload(value.model_dump(mode="python"), field_name)
    return value


def _sanitize_path(path: str) -> str:
    segments = path.split("/")
    sanitized: list[str] = []
    redact_next = False

    for segment in segments:
        decoded, incomplete = _decode_for_inspection(segment)
        if incomplete:
            sanitized.append(_URL_REDACTION)
            redact_next = False
            continue

        normalized = decoded.strip()
        if redact_next:
            if normalized.casefold() in {"is", "was", "equals", "set", "to"}:
                sanitized.append(segment)
                continue
            if normalized:
                sanitized.append(_URL_REDACTION)
                redact_next = False
            else:
                sanitized.append(segment)
            continue

        if _SENSITIVE_PATH_LABEL.fullmatch(normalized):
            sanitized.append(segment)
            redact_next = True
            continue

        redacted, changed = _redact_sensitive_text(normalized)
        if changed or _SENSITIVE_PATH_WORD.search(normalized):
            sanitized.append(_URL_REDACTION)
            redact_next = False
            continue

        sanitized.append(segment)
        redact_next = False

    return "/".join(sanitized)


def _sanitize_hostname(hostname: str) -> str:
    if ":" in hostname:
        return hostname

    sanitized_labels: list[str] = []
    for label in hostname.split("."):
        label_for_check = label
        try:
            label_for_check = label.encode("ascii").decode("idna")
        except UnicodeError:
            pass
        label_for_check = _normalize_for_inspection(label_for_check).casefold()
        if _is_sensitive_hostname_label(label_for_check):
            sanitized_labels.append(REDACTION_MARKER)
        else:
            sanitized_labels.append(label)
    return ".".join(sanitized_labels)


def _is_sensitive_hostname_label(label: str) -> bool:
    compact = label.replace("-", "")
    has_mixed_alphanumeric = (
        len(compact) >= 16
        and any(character.isalpha() for character in compact)
        and any(character.isdigit() for character in compact)
        and len(set(compact)) >= 10
    )
    return bool(
        _HOST_SECRET_LABEL.search(label)
        or _HOST_API_KEY.fullmatch(label)
        or _OPAQUE_TOKEN.fullmatch(label)
        or has_mixed_alphanumeric
    )


def _decode_for_inspection(value: str) -> tuple[str, bool]:
    current = _normalize_for_inspection(value)
    for _ in range(_MAX_DECODE_PASSES):
        decoded = _normalize_for_inspection(unquote(current))
        if decoded == current:
            return current, False
        current = decoded
    return current, bool(_PERCENT_ESCAPE.search(current))


def _normalize_for_inspection(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", value)
    return "".join(
        character
        for character in normalized
        if unicodedata.category(character) != "Cf"
    )


def _sanitize_plain_text(value: str) -> str:
    inspected, incomplete = _decode_for_inspection(value)
    if incomplete:
        return REDACTION_MARKER
    redacted, changed = _redact_sensitive_text(inspected)
    return redacted if changed else value


def _sanitize_embedded_urls(value: str) -> tuple[str, bool]:
    changed = False

    def replace(match: re.Match[str]) -> str:
        nonlocal changed
        candidate = match.group(0)
        trailing = ""
        while candidate and candidate[-1] in ".,;:!?)]}":
            trailing = candidate[-1] + trailing
            candidate = candidate[:-1]
        sanitized = sanitize_url(candidate)
        changed = changed or sanitized != candidate
        return sanitized + trailing

    result = _URL_IN_TEXT.sub(replace, value)
    return result, changed


def _sanitize_embedded_hostnames(value: str) -> tuple[str, bool]:
    changed = False

    def replace(match: re.Match[str]) -> str:
        nonlocal changed
        hostname = match.group(0)
        sanitized = _sanitize_hostname(hostname)
        changed = changed or sanitized != hostname
        return sanitized

    return _HOST_IN_TEXT.sub(replace, value), changed


def _redact_sensitive_text(value: str) -> tuple[str, bool]:
    original = value
    value = _SECRET_ASSIGNMENT.sub(
        lambda match: match.group(1) + REDACTION_MARKER,
        value,
    )
    value = _SECRET_PHRASE.sub(_redact_labeled_phrase, value)
    value = _BEARER.sub(lambda match: match.group(1) + REDACTION_MARKER, value)
    value = _JWT.sub(REDACTION_MARKER, value)
    value = _EMAIL.sub(REDACTION_MARKER, value)
    value = _BARE_SECRET_LABEL.sub(_redact_bare_labeled_secret, value)
    value = _OPAQUE_TOKEN.sub(REDACTION_MARKER, value)
    return value, value != original


def _redact_labeled_phrase(match: re.Match[str]) -> str:
    value = match.group(2).strip("\"'")
    first_word = value.split(maxsplit=1)[0].casefold() if value else ""
    if first_word in _SAFE_SECRET_LABEL_FOLLOWERS:
        return match.group(0)
    return match.group(1) + REDACTION_MARKER


def _redact_bare_labeled_secret(match: re.Match[str]) -> str:
    value = match.group(2).casefold().strip("._~+/@=-")
    if value in _SAFE_SECRET_LABEL_FOLLOWERS:
        return match.group(0)
    return match.group(1) + REDACTION_MARKER
