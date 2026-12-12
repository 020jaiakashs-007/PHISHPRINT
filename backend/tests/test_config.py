import json

from fastapi.testclient import TestClient

from app import main
from app.core.config import Settings

_DEVELOPMENT_ORIGINS = [
    "http://127.0.0.1:5173",
    "http://127.0.0.1:5174",
]


def _post_registration_with_origin(origin: str):
    with TestClient(main.app, base_url="https://testserver") as client:
        csrf_response = client.get("/api/v1/auth/csrf")
        assert csrf_response.status_code == 204
        token = client.cookies.get("__Host-phishprint_csrf")
        assert token
        return client.post(
            "/api/v1/auth/register",
            headers={"Origin": origin, "X-CSRFToken": token},
            json={},
        )


def test_default_origins_are_exact_vite_loopback_ports(monkeypatch):
    monkeypatch.delenv("PHISHPRINT_CORS_ORIGINS", raising=False)

    settings = Settings(_env_file=None)

    assert settings.cors_origins == _DEVELOPMENT_ORIGINS
    assert "http://localhost:5173" not in settings.cors_origins
    assert "*" not in settings.cors_origins


def test_origin_guard_accepts_only_the_configured_development_origins(
    monkeypatch,
):
    monkeypatch.setattr(
        main.settings,
        "cors_origins",
        list(_DEVELOPMENT_ORIGINS),
    )

    for origin in _DEVELOPMENT_ORIGINS:
        response = _post_registration_with_origin(origin)
        assert response.status_code == 422
        assert response.json()["detail"]["code"] == "invalid_request"

    for origin in ("https://attacker.example", "http://localhost:5173"):
        response = _post_registration_with_origin(origin)
        assert response.status_code == 403
        assert response.json()["detail"]["code"] == "origin_not_allowed"


def test_environment_override_supports_configured_origins(monkeypatch):
    production_origins = [
        "https://console.example.com",
        "http://localhost:5173",
    ]
    monkeypatch.setenv(
        "PHISHPRINT_CORS_ORIGINS",
        json.dumps(production_origins),
    )
    settings = Settings(_env_file=None)
    monkeypatch.setattr(main.settings, "cors_origins", production_origins)

    assert settings.cors_origins == production_origins
    for origin in production_origins:
        response = _post_registration_with_origin(origin)
        assert response.status_code == 422
        assert response.json()["detail"]["code"] == "invalid_request"
