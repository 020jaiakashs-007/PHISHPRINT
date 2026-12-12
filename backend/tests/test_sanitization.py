from app.security.sanitization import (
    REDACTION_MARKER,
    sanitize_payload,
    sanitize_text,
    sanitize_url,
)


def test_url_redacts_userinfo_query_values_and_fragment():
    result = sanitize_url(
        "https://alice:s3cret@Example.com/login"
        "?access_token=token-value&next=%2Fhome#private-fragment"
    )

    assert result == (
        "https://example.com/login?access_token=%5BREDACTED%5D"
        "&next=%5BREDACTED%5D#%5BREDACTED%5D"
    )
    for secret in ("alice", "s3cret", "token-value", "/home", "private-fragment"):
        assert secret not in result


def test_sensitive_path_segments_are_redacted_but_safe_path_is_preserved():
    result = sanitize_url(
        "https://example.com/reset-password/secret-value/dashboard"
    )

    assert result == (
        "https://example.com/reset-password/%5BREDACTED%5D/dashboard"
    )
    assert sanitize_url("https://example.com/token//actual-secret") == (
        "https://example.com/token//%5BREDACTED%5D"
    )


def test_percent_encoded_and_unicode_secrets_are_redacted():
    assert sanitize_url(
        "https://example.com/token%2Fmy-secret-value/home"
    ) == "https://example.com/%5BREDACTED%5D/home"
    assert sanitize_text(
        "ＡＰＩ＿ＫＥＹ＝ｕｎｉｃｏｄｅＳｅｃｒｅｔ"
    ) == "API_KEY=[REDACTED]"
    assert sanitize_text("access%255Ftoken%253Dencoded-secret") == (
        "access_token=[REDACTED]"
    )
    assert sanitize_text("password%20is%20hunter2") == (
        "password is [REDACTED]"
    )
    assert sanitize_text("ＰＡＳＳＷＯＲＤ　ｉｓ　ｈｕｎｔｅｒ２") == (
        "PASSWORD is [REDACTED]"
    )
    assert sanitize_text("password%E2%80%8B%3Dhunter2") == (
        "password=[REDACTED]"
    )
    assert sanitize_text("password\u200b=hunter2") == (
        "password=[REDACTED]"
    )
    assert sanitize_text("pass\u200bword = hunter2") == (
        "password = [REDACTED]"
    )


def test_secret_like_hostname_labels_are_redacted_without_hiding_safe_hosts():
    opaque_label = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    assert sanitize_url(
        f"https://{opaque_label}.example.com/login"
    ) == "https://[REDACTED].example.com/login"
    assert sanitize_url("https://api-key-k4k2.example.com/login") == (
        "https://[REDACTED].example.com/login"
    )
    assert sanitize_url("https://login.example.com/login") == (
        "https://login.example.com/login"
    )


def test_short_labeled_secrets_are_redacted_and_benign_phrases_are_preserved():
    cases = {
        "password is hunter2": "password is [REDACTED]",
        "password hunter2": "password [REDACTED]",
        "token abc123": "token [REDACTED]",
        "secret: x": "secret: [REDACTED]",
        "API key is k": "API key is [REDACTED]",
        "authorization: Bearer abc123": (
            "authorization: [REDACTED]"
        ),
        "credential is pw": "credential is [REDACTED]",
        "password x": "password [REDACTED]",
        "token a": "token [REDACTED]",
    }
    for submitted, expected in cases.items():
        assert sanitize_text(submitted) == expected

    assert sanitize_text("Password reset flow remains visible.") == (
        "Password reset flow remains visible."
    )
    assert sanitize_text("API key patterns remain visible.") == (
        "API key patterns remain visible."
    )


def test_nested_evidence_is_recursively_sanitized():
    payload = {
        "api_key=hidden-secret": "key stored in untrusted field metadata",
        "findings": [
            {
                "evidence": [
                    "Contact user@example.test",
                    "Bearer abc.def.ghi",
                    {
                        "nested": (
                            "https://name:pw@example.test/"
                            "?api_key=key-value#session-fragment"
                        )
                    },
                ]
            }
        ]
    }

    result = sanitize_payload(payload)
    rendered = str(result)

    for secret in (
        "user@example.test",
        "abc.def.ghi",
        "name",
        ":pw@",
        "key-value",
        "session-fragment",
    ):
        assert secret not in rendered
    assert result["findings"][0]["evidence"][0] == "Contact [REDACTED]"
    assert result["findings"][0]["evidence"][2]["nested"] == (
        "https://example.test/?api_key=%5BREDACTED%5D#%5BREDACTED%5D"
    )
    assert "hidden-secret" not in str(result)
    assert "api_key=[REDACTED]" in result


def test_secret_like_hostnames_in_evidence_are_redacted():
    evidence = (
        "The parser identifies 'api-key-hunter2.example.com' as the hostname."
    )

    sanitized = sanitize_text(evidence)
    assert "api-key-hunter2.example.com" not in sanitized
    assert "[REDACTED].example.com" in sanitized
    assert sanitize_text("The hostname is login.example.com.") == (
        "The hostname is login.example.com."
    )


def test_all_nested_text_locations_are_sanitized():
    payload = {
        "findings": [
            {
                "evidence": ["password is hunter2"],
                "recommendation": "token abc123",
                "reason": "secret is one",
            }
        ],
        "engine_results": [{"error": "API key is key7"}],
        "metadata": {"arbitrary_text": "credential hunter2"},
    }

    result = sanitize_payload(payload)
    rendered = str(result)

    for secret in ("hunter2", "abc123", "one", "key7"):
        assert secret not in rendered
    assert result["findings"][0]["evidence"] == [
        "password is [REDACTED]"
    ]
    assert result["findings"][0]["recommendation"] == (
        "token [REDACTED]"
    )
    assert result["findings"][0]["reason"] == "secret is [REDACTED]"
    assert result["engine_results"][0]["error"] == (
        "API key is [REDACTED]"
    )
    assert result["metadata"]["arbitrary_text"] == (
        "credential [REDACTED]"
    )


def test_malformed_or_ambiguous_urls_fail_closed():
    assert sanitize_url("https://example.com:invalid/token") == REDACTION_MARKER
    assert sanitize_url("https://example.com/path%ZZ") == REDACTION_MARKER
    assert sanitize_url("not a URL with secret=value") == REDACTION_MARKER


def test_ordinary_url_and_evidence_remain_readable():
    assert sanitize_url("https://example.com/login") == (
        "https://example.com/login"
    )
    assert sanitize_text("Normalized hostname: example.com") == (
        "Normalized hostname: example.com"
    )


def test_long_opaque_tokens_and_email_addresses_are_redacted():
    token = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    result = sanitize_text(f"token sample {token}; owner=user@example.test")
    assert token not in result
    assert "user@example.test" not in result
    assert result == "token sample [REDACTED]; owner=[REDACTED]"
