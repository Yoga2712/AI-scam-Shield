"""Unit and API integration tests for AI Scam Shield backend."""

from __future__ import annotations

import io
import socket
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image, PngImagePlugin

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import app, rate_limiter  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_rate_limiter() -> None:
    rate_limiter.reset()


client = TestClient(app)


def _make_png_bytes(text_meta: str | None = None, color: tuple[int, int, int] = (240, 240, 240)) -> bytes:
    img = Image.new("RGB", (320, 180), color=color)
    buf = io.BytesIO()
    if text_meta:
        meta = PngImagePlugin.PngInfo()
        meta.add_text("Description", text_meta)
        img.save(buf, format="PNG", pnginfo=meta)
    else:
        img.save(buf, format="PNG")
    return buf.getvalue()


def test_healthcheck() -> None:
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["remote_url_fetching"] is False


def test_validation_rejects_empty_and_dangerous_inputs() -> None:
    # Empty JSON body
    r_empty = client.post("/api/v1/analyze", json={})
    assert r_empty.status_code == 422

    # Dangerous scheme rejected
    r_js = client.post("/api/v1/analyze", json={"url": "javascript:alert(1)"})
    assert r_js.status_code == 422
    assert "Dangerous URL scheme" in r_js.json()["detail"]

    # Non-URL string rejected
    r_bad_url = client.post("/api/v1/analyze", json={"url": "not a valid url"})
    assert r_bad_url.status_code == 422

    # Oversized message rejected
    r_long = client.post("/api/v1/analyze", json={"message": "A" * 10001})
    assert r_long.status_code == 422


def test_no_blind_server_side_url_fetching(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail_connect(*args, **kwargs):
        raise AssertionError("Network connection attempted during static URL analysis!")

    monkeypatch.setattr(socket, "create_connection", _fail_connect)

    resp = client.post(
        "/api/v1/analyze",
        json={"url": "hxxps://login.paypa1-security[.]xyz/verify?redirect=http://127.0.0.1:8080/steal"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["url_inspection"]["fetched_remotely"] is False
    assert data["url_inspection"]["registrable_domain"] == "paypa1-security.xyz"
    assert data["risk_level"] in {"high", "critical"}
    assert data["scam_category"] in {"fraudulent_website", "phishing"}


def test_phishing_message_classification() -> None:
    resp = client.post(
        "/api/v1/analyze",
        json={
            "message": (
                "URGENT: Your bank account has been suspended due to unauthorized login detected. "
                "Verify your password and OTP within 24 hours at https://chase-verify-login.xyz/account"
            )
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_level"] in {"high", "critical"}
    assert data["scam_category"] == "phishing"
    assert len(data["risk_reasons"]) >= 3
    assert len(data["actionable_steps"]) >= 3
    assert len(data["extracted_urls"]) == 1
    assert data["extracted_urls"][0]["fetched_remotely"] is False


def test_fake_offer_classification() -> None:
    resp = client.post(
        "/api/v1/analyze",
        json={
            "message": (
                "Congratulations! You have won a $2,500 crypto giveaway. "
                "Connect your wallet now to claim your airdrop and double your Bitcoin with guaranteed profit!"
            )
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["scam_category"] == "fake_offer"
    assert data["risk_level"] in {"high", "critical"}


def test_social_engineering_classification() -> None:
    resp = client.post(
        "/api/v1/analyze",
        json={
            "message": (
                "Hi, this is the CEO. I am in a meeting and can't talk. Keep this confidential and "
                "buy 5 Apple gift cards urgently, then send the redeem code pins right away."
            )
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["scam_category"] == "social_engineering"
    assert data["risk_level"] == "critical"


def test_legitimate_message_and_official_url() -> None:
    resp = client.post(
        "/api/v1/analyze",
        json={
            "message": "Your monthly statement is ready. Open the official app to review it.",
            "url": "https://www.paypal.com/us/home",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_level"] == "low"
    assert data["scam_category"] == "legitimate"


def test_multipart_screenshot_upload_and_magic_byte_validation() -> None:
    # Reject fake PNG bytes
    bad_resp = client.post(
        "/api/v1/analyze",
        files={"screenshot": ("fake.png", b"not-a-real-image", "image/png")},
    )
    assert bad_resp.status_code == 422
    assert "Invalid screenshot" in bad_resp.json()["detail"]

    # Accept valid PNG with embedded text metadata and verify analysis
    png_bytes = _make_png_bytes(
        text_meta="URGENT: Your Microsoft account is suspended. Verify your password immediately."
    )
    good_resp = client.post(
        "/api/v1/analyze",
        data={"url": "https://micros0ft-login.top/signin"},
        files={"screenshot": ("phish_alert.png", png_bytes, "image/png")},
    )
    assert good_resp.status_code == 200
    data = good_resp.json()
    assert data["screenshot_inspection"]["format"] == "PNG"
    assert data["screenshot_inspection"]["width"] == 320
    assert data["risk_level"] in {"high", "critical"}
    assert len(data["risk_reasons"]) >= 2


def test_rate_limiting_returns_429_and_ignores_spoofed_xff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rate_limiter, "max_requests", 3)
    for idx in range(3):
        ok = client.post(
            "/api/v1/analyze",
            json={"message": "Hello world"},
            headers={"X-Forwarded-For": f"203.0.113.{idx + 1}"},
        )
        assert ok.status_code == 200
        assert "X-RateLimit-Remaining" in ok.headers

    blocked = client.post(
        "/api/v1/analyze",
        json={"message": "Hello world"},
        headers={"X-Forwarded-For": "203.0.113.99"},
    )
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers
