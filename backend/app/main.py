"""FastAPI application entrypoint for AI Scam Shield."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import ValidationError

from .analyzer import analyze_submission
from .config import settings
from .image_analyzer import ImageValidationError, inspect_screenshot
from .rate_limit import SlidingWindowRateLimiter
from .schemas import AnalyzeJsonRequest, AnalyzeResponse, HealthResponse
from .url_parser import UrlValidationError, parse_url_safely

app = FastAPI(
    title=settings.app_name,
    version=settings.version,
    description=(
        "Evaluates suspicious messages, URLs (parsed statically without remote fetching), "
        "and uploaded screenshots for digital scams."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
    expose_headers=["X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset", "Retry-After"],
)

rate_limiter = SlidingWindowRateLimiter(
    max_requests=settings.rate_limit_requests,
    window_seconds=settings.rate_limit_window_seconds,
)


def _client_identifier(request: Request) -> str:
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _clean_text(value: str | None, max_len: int, field_name: str) -> str | None:
    if value is None:
        return None
    cleaned = value.replace("\x00", "").strip()
    if not cleaned:
        return None
    if len(cleaned) > max_len:
        raise HTTPException(
            status_code=422,
            detail=f"'{field_name}' exceeds maximum length of {max_len} characters.",
        )
    return cleaned


@app.get("/api/v1/health", response_model=HealthResponse)
async def healthcheck() -> HealthResponse:
    """Return API health and analysis engine mode."""
    mode = "hybrid_ai_heuristic" if settings.gemini_api_key else "heuristic_engine"
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.version,
        analysis_mode=mode,
        remote_url_fetching=False,
    )


@app.post("/api/v1/analyze", response_model=AnalyzeResponse)
async def analyze_endpoint(request: Request, response: Response) -> AnalyzeResponse:
    """Analyze suspicious message text, URL, and/or uploaded screenshot."""
    client_ip = _client_identifier(request)
    rl = rate_limiter.check(client_ip)
    rate_headers = {
        "X-RateLimit-Limit": str(rl.limit),
        "X-RateLimit-Remaining": str(rl.remaining),
        "X-RateLimit-Reset": str(rl.reset_seconds),
    }
    if not rl.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"Rate limit exceeded ({rl.limit} requests per {settings.rate_limit_window_seconds}s). "
                f"Retry after {rl.reset_seconds}s."
            ),
            headers={**rate_headers, "Retry-After": str(rl.reset_seconds)},
        )

    for header_name, header_val in rate_headers.items():
        response.headers[header_name] = header_val

    content_type = (request.headers.get("content-type") or "").lower()
    raw_message: str | None = None
    raw_url: str | None = None
    screenshot_bytes: bytes | None = None
    screenshot_filename: str | None = None
    screenshot_ct: str | None = None

    if "application/json" in content_type:
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise HTTPException(
                    status_code=422,
                    detail="JSON request body must be an object.",
                )
            parsed_json = AnalyzeJsonRequest.model_validate(body)
            raw_message = parsed_json.message
            raw_url = parsed_json.url
        except HTTPException:
            raise
        except ValidationError as exc:
            raise HTTPException(
                status_code=422,
                detail=exc.errors(),
            ) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid JSON payload.",
            ) from exc
    elif "multipart/form-data" in content_type or "application/x-www-form-urlencoded" in content_type:
        form = await request.form()
        msg_field = form.get("message")
        url_field = form.get("url")
        raw_message = msg_field if isinstance(msg_field, str) else None
        raw_url = url_field if isinstance(url_field, str) else None

        upload = form.get("screenshot")
        if upload is not None and hasattr(upload, "read"):
            screenshot_filename = getattr(upload, "filename", None) or "screenshot"
            screenshot_ct = getattr(upload, "content_type", None)
            # Read at most max_image_bytes + 1 to enforce size limit cleanly in memory
            screenshot_bytes = await upload.read(settings.max_image_bytes + 1)
            if len(screenshot_bytes) == 0:
                screenshot_bytes = None
    else:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Use application/json or multipart/form-data when calling /api/v1/analyze.",
        )

    message = _clean_text(raw_message, settings.max_message_length, "message")
    url_str = _clean_text(raw_url, settings.max_url_length, "url")

    if message is None and url_str is None and screenshot_bytes is None:
        raise HTTPException(
            status_code=422,
            detail="Provide at least one input: 'message', 'url', or 'screenshot'.",
        )

    url_inspection = None
    if url_str is not None:
        try:
            url_inspection = parse_url_safely(url_str, allow_missing_scheme=True)
        except UrlValidationError as exc:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid URL: {exc}",
            ) from exc

    screenshot_inspection = None
    if screenshot_bytes is not None:
        try:
            screenshot_inspection = inspect_screenshot(
                screenshot_bytes,
                filename=screenshot_filename or "screenshot",
                content_type=screenshot_ct,
            )
        except ImageValidationError as exc:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid screenshot: {exc}",
            ) from exc

    return await analyze_submission(
        message=message,
        url_inspection=url_inspection,
        screenshot_inspection=screenshot_inspection,
        screenshot_bytes=screenshot_bytes,
    )
