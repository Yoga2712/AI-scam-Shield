"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _parse_origins(raw: str | None) -> list[str]:
    if not raw:
        return ["http://localhost:3000", "http://127.0.0.1:3000"]
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


@dataclass(frozen=True)
class Settings:
    """Runtime limits and configuration for AI Scam Shield."""

    app_name: str = "AI Scam Shield API"
    version: str = "1.0.0"
    allowed_origins: list[str] = field(
        default_factory=lambda: _parse_origins(os.getenv("ALLOWED_ORIGINS"))
    )
    rate_limit_requests: int = int(os.getenv("RATE_LIMIT_REQUESTS", "30"))
    rate_limit_window_seconds: int = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
    max_message_length: int = int(os.getenv("MAX_MESSAGE_LENGTH", "10000"))
    max_url_length: int = int(os.getenv("MAX_URL_LENGTH", "2048"))
    max_image_bytes: int = int(os.getenv("MAX_IMAGE_BYTES", str(4 * 1024 * 1024)))
    max_image_pixels: int = int(os.getenv("MAX_IMAGE_PIXELS", "25000000"))
    trust_proxy_headers: bool = (
        os.getenv("TRUST_PROXY_HEADERS", "true" if os.getenv("VERCEL") == "1" else "false").lower()
        == "true"
    )
    gemini_api_key: str | None = os.getenv("GEMINI_API_KEY") or None


settings = Settings()
