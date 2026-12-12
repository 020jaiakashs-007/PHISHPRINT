"""Bounded helpers for inspecting percent-encoded text without interpreting it."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

MAX_DECODING_DEPTH = 8
DEFAULT_DECODING_DEPTH = 3
MAX_EVIDENCE_SAMPLES = 6

_VALID_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
_MALFORMED_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")


@dataclass(frozen=True)
class EscapeSummary:
    """A bounded summary of valid percent escapes in a string."""

    count: int
    samples: tuple[str, ...]


@dataclass(frozen=True)
class MalformedEscapeSummary:
    """A bounded summary of malformed percent markers."""

    count: int
    offsets: tuple[int, ...]


@dataclass(frozen=True)
class DecodingInspection:
    """Result of applying a fixed number of percent-decoding passes."""

    layers_decoded: int
    double_encoded: bool
    repeatedly_encoded: bool
    depth_limited: bool
    remaining_escapes: EscapeSummary
    decoded_value: str


def summarize_escapes(value: str) -> EscapeSummary:
    """Count percent escapes while retaining only a small sample."""
    matches = list(_VALID_ESCAPE.finditer(value))
    return EscapeSummary(
        count=len(matches),
        samples=tuple(
            match.group(0) for match in matches[:MAX_EVIDENCE_SAMPLES]
        ),
    )


def summarize_malformed_escapes(value: str) -> MalformedEscapeSummary:
    """Count malformed percent markers and retain only a small offset sample."""
    matches = list(_MALFORMED_ESCAPE.finditer(value))
    return MalformedEscapeSummary(
        count=len(matches),
        offsets=tuple(
            match.start() for match in matches[:MAX_EVIDENCE_SAMPLES]
        ),
    )


def summarize_encoded_delimiters(value: str) -> EscapeSummary:
    """Summarize percent-encoded URL delimiters without decoding the URL."""
    delimiters = frozenset(":/?#[]@!$&'()*+,;=\\.")
    matches = [
        match
        for match in _VALID_ESCAPE.finditer(value)
        if chr(int(match.group(0)[1:], 16)) in delimiters
    ]
    return EscapeSummary(
        count=len(matches),
        samples=tuple(
            match.group(0) for match in matches[:MAX_EVIDENCE_SAMPLES]
        ),
    )


def inspect_decoding_layers(value: str, max_depth: int) -> DecodingInspection:
    """Decode percent escapes no more than ``max_depth`` times."""
    current = value
    layers_decoded = 0
    double_encoded = False
    repeatedly_encoded = False
    remaining = summarize_escapes(current)

    while remaining.count and layers_decoded < max_depth:
        decoded = unquote(current, encoding="utf-8", errors="replace")
        if decoded == current:
            break
        current = decoded
        layers_decoded += 1
        remaining = summarize_escapes(current)
        if layers_decoded == 1 and remaining.count:
            double_encoded = True
        elif layers_decoded == 2 and remaining.count:
            repeatedly_encoded = True

    return DecodingInspection(
        layers_decoded=layers_decoded,
        double_encoded=double_encoded,
        repeatedly_encoded=repeatedly_encoded,
        depth_limited=bool(remaining.count and layers_decoded == max_depth),
        remaining_escapes=remaining,
        decoded_value=current,
    )
