from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

MAX_URL_LENGTH = 8192


class QueryParameter(BaseModel):
    """A decoded query parameter; repeated keys remain separate entries."""

    name: str
    value: str


class URLComponents(BaseModel):
    """Components extracted from a submitted URL without network access."""

    scheme: Optional[str] = None
    hostname: Optional[str] = None
    subdomain: Optional[str] = None
    registrable_domain: Optional[str] = None
    public_suffix: Optional[str] = None
    public_suffix_status: Literal["known", "unknown", "not_applicable"] = "unknown"
    public_suffix_is_private: bool = False
    port: Optional[int] = None
    path: str = ""
    query: str = ""
    query_parameters: list[QueryParameter] = Field(default_factory=list)
    fragment: str = ""
    username_present: bool = False
    password_present: bool = False
    is_ip_address: bool = False
    has_trailing_dot: bool = False


class URLParseResult(BaseModel):
    """Structured URL parsing result, including errors and original evidence."""

    original_url: str
    normalized_hostname: Optional[str] = None
    components: URLComponents = Field(default_factory=URLComponents)
    validation_status: Literal["valid", "invalid"]
    errors: list[str] = Field(default_factory=list)
