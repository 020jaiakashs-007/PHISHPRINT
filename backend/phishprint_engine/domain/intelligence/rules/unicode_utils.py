"""Small, explicit Unicode helpers shared by hostname rules."""

import unicodedata

_CONFUSABLES = str.maketrans(
    {
        "а": "a",  # Cyrillic
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ӏ": "l",
        "α": "a",  # Greek
        "β": "b",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "y",
        "χ": "x",
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
    }
)


def unicode_hostname_labels(hostname: str) -> list[str]:
    """Return labels decoded to Unicode where the input uses IDNA A-labels."""
    labels: list[str] = []
    for label in hostname.rstrip(".").split("."):
        if label.lower().startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except UnicodeError:
                pass
        labels.append(label)
    return labels


def visual_skeleton(label: str) -> str:
    """Map a limited set of common lookalikes to Latin comparison characters."""
    return label.casefold().translate(_CONFUSABLES)


def latin_greek_cyrillic_scripts(label: str) -> frozenset[str]:
    """Return the Latin, Greek, and Cyrillic scripts present in a label."""
    scripts: set[str] = set()
    for character in label:
        name = unicodedata.name(character, "")
        for script in ("LATIN", "GREEK", "CYRILLIC"):
            if script in name:
                scripts.add(script)
                break
    return frozenset(scripts)
