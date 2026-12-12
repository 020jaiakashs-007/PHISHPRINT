"""Configurable brand comparison references for heuristic analysis."""

from dataclasses import dataclass


@dataclass(frozen=True)
class BrandReference:
    """A brand label and domains used only as comparison references.

    A reference match is not proof of brand ownership or URL legitimacy.
    """

    name: str
    reference_domains: tuple[str, ...]
    aliases: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("Brand reference name must not be empty")
        if not self.reference_domains or any(
            not domain or domain != domain.strip()
            for domain in self.reference_domains
        ):
            raise ValueError("Brand references require non-empty domain values")

    @property
    def match_terms(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((self.name, *self.aliases)))


# These are comparison seeds, not a verified ownership or safety allowlist.
DEFAULT_BRAND_REFERENCES = (
    BrandReference("Amazon", ("amazon.com", "amazon.co.uk")),
    BrandReference("Apple", ("apple.com",)),
    BrandReference("Google", ("google.com", "google.co.uk")),
    BrandReference("Microsoft", ("microsoft.com",)),
    BrandReference("Netflix", ("netflix.com",)),
    BrandReference("PayPal", ("paypal.com",)),
)
