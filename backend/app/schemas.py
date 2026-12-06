"""Pydantic schemas for request validation and structured JSON verdicts."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

RiskLevel = Literal["low", "medium", "high", "critical"]
ScamCategory = Literal[
    "phishing",
    "fake_offer",
    "fraudulent_website",
    "social_engineering",
    "legitimate",
    "unknown",
]


class AnalyzeJsonRequest(BaseModel):
    """JSON payload accepted by POST /api/v1/analyze."""

    message: str | None = Field(default=None, max_length=10000)
    url: str | None = Field(default=None, max_length=2048)


class RiskReason(BaseModel):
    """A single explainable risk signal detected during analysis."""

    signal: str
    severity: RiskLevel
    category: str
    evidence: str


class UrlInspection(BaseModel):
    """Result of safe static URL parsing without any outbound network requests."""

    raw_input: str
    normalized_url: str
    scheme: str
    hostname: str
    registrable_domain: str
    subdomains: list[str]
    port: int | None = None
    path: str
    query_keys: list[str]
    is_ip_literal: bool
    is_private_or_local: bool
    is_punycode: bool
    decoded_hostname: str
    is_shortener: bool
    has_credentials_in_url: bool
    flags: list[str]
    fetched_remotely: Literal[False] = False


class ScreenshotInspection(BaseModel):
    """Validated metadata and visual/text signals from an uploaded screenshot."""

    filename: str
    content_type: str
    format: str
    width: int
    height: int
    size_bytes: int
    sha256_prefix: str
    extracted_text: str | None = None
    metadata_notes: list[str] = Field(default_factory=list)
    visual_signals: list[str] = Field(default_factory=list)


class AnalyzeResponse(BaseModel):
    """Structured JSON verdict returned by POST /api/v1/analyze."""

    risk_level: RiskLevel
    risk_score: int = Field(ge=0, le=100)
    scam_category: ScamCategory
    summary: str
    risk_reasons: list[RiskReason]
    actionable_steps: list[str]
    url_inspection: UrlInspection | None = None
    extracted_urls: list[UrlInspection] = Field(default_factory=list)
    screenshot_inspection: ScreenshotInspection | None = None
    analysis_mode: str
    analyzed_at: str


class HealthResponse(BaseModel):
    """Healthcheck response payload."""

    status: Literal["ok"]
    service: str
    version: str
    analysis_mode: str
    remote_url_fetching: Literal[False] = False
