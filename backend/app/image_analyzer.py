"""Safe screenshot upload validation and metadata/visual inspection."""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
from typing import Iterable

from PIL import ExifTags, Image, ImageStat, UnidentifiedImageError

from .config import settings
from .schemas import ScreenshotInspection

ALLOWED_MIME_TYPES = {"image/png", "image/jpeg", "image/jpg", "image/webp"}
ALLOWED_PIL_FORMATS = {"PNG", "JPEG", "WEBP"}


class ImageValidationError(ValueError):
    """Raised when an uploaded screenshot violates size, signature, or format rules."""


def _detect_magic_format(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    return None


def _extract_metadata_strings(img: Image.Image) -> tuple[str | None, list[str]]:
    """Read safe PNG text chunks and EXIF text tags without executing external parsers."""
    notes: list[str] = []
    text_fragments: list[str] = []

    for key, val in (img.info or {}).items():
        if isinstance(val, str) and val.strip():
            lowered_key = str(key).lower()
            if lowered_key in {"description", "comment", "ocr_text", "title", "subject", "software"}:
                snippet = val.strip()[:400]
                notes.append(f"Image metadata ({key}): {snippet}")
                if lowered_key in {"description", "comment", "ocr_text", "title", "subject"}:
                    text_fragments.append(snippet)

    try:
        exif = img.getexif()
        if exif:
            for tag_id, value in exif.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                if tag_name in {"ImageDescription", "UserComment", "Software", "XPComment"} and value:
                    val_str = value.decode("utf-8", errors="ignore") if isinstance(value, bytes) else str(value)
                    val_str = val_str.strip()[:400]
                    if val_str:
                        notes.append(f"EXIF {tag_name}: {val_str}")
                        if tag_name in {"ImageDescription", "UserComment", "XPComment"}:
                            text_fragments.append(val_str)
    except Exception:
        pass

    combined_text = "\n".join(text_fragments).strip() or None
    return combined_text, notes


def _optional_tesseract_ocr(data: bytes) -> str | None:
    """Run local tesseract CLI if installed on PATH; return None otherwise."""
    tesseract_bin = shutil.which("tesseract")
    if not tesseract_bin:
        return None
    try:
        proc = subprocess.run(
            [tesseract_bin, "stdin", "stdout", "--psm", "6"],
            input=data,
            capture_output=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            text = proc.stdout.decode("utf-8", errors="ignore").strip()
            return text[:4000] if text else None
    except Exception:
        return None
    return None


def _compute_visual_signals(img: Image.Image, filename: str) -> list[str]:
    """Compute lightweight non-destructive visual/layout cues from the image."""
    signals: list[str] = []
    width, height = img.size
    aspect = width / max(height, 1)

    if aspect <= 0.65 and height >= 600:
        signals.append("mobile_chat_or_sms_aspect_ratio")
    elif aspect >= 1.4 and width >= 800:
        signals.append("desktop_browser_or_dialog_aspect_ratio")

    rgb = img.convert("RGB")
    rgb.thumbnail((256, 256))
    stat = ImageStat.Stat(rgb)
    mean_r, mean_g, mean_b = stat.mean
    if mean_r > 180 and mean_r > (mean_g + 45) and mean_r > (mean_b + 45):
        signals.append("high_red_alert_color_dominance")

    lower_name = os.path.basename(filename).lower()
    suspicious_name_tokens: Iterable[str] = (
        "phish",
        "scam",
        "alert",
        "suspend",
        "invoice",
        "urgent",
        "winner",
        "prize",
        "crypto",
        "otp",
        "verify",
    )
    matched = [tok for tok in suspicious_name_tokens if tok in lower_name]
    if matched:
        signals.append(f"suspicious_filename_keywords:{','.join(matched)}")

    return signals


def inspect_screenshot(
    data: bytes, filename: str, content_type: str | None
) -> ScreenshotInspection:
    """Validate and inspect an uploaded screenshot safely."""
    if not data:
        raise ImageValidationError("Uploaded screenshot file is empty.")
    if len(data) > settings.max_image_bytes:
        limit_mb = settings.max_image_bytes // (1024 * 1024)
        raise ImageValidationError(f"Screenshot exceeds maximum allowed size of {limit_mb} MB.")

    normalized_ct = (content_type or "").lower().split(";")[0].strip()
    if normalized_ct and normalized_ct not in ALLOWED_MIME_TYPES:
        raise ImageValidationError(
            f"Unsupported image content type '{normalized_ct}'. Allowed: PNG, JPEG, WEBP."
        )

    magic_fmt = _detect_magic_format(data)
    if magic_fmt not in ALLOWED_PIL_FORMATS:
        raise ImageValidationError(
            "Invalid or unsupported image file signature. Only PNG, JPEG, and WEBP images are allowed."
        )

    Image.MAX_IMAGE_PIXELS = settings.max_image_pixels
    try:
        with Image.open(io.BytesIO(data)) as verify_img:
            verify_img.verify()
        with Image.open(io.BytesIO(data)) as img:
            if img.format not in ALLOWED_PIL_FORMATS:
                raise ImageValidationError(f"Disallowed decoded image format '{img.format}'.")
            width, height = img.size
            if width < 16 or height < 16:
                raise ImageValidationError("Image dimensions are too small to be a valid screenshot.")
            if width * height > settings.max_image_pixels:
                raise ImageValidationError("Image pixel dimensions exceed safety limit.")

            meta_text, meta_notes = _extract_metadata_strings(img)
            visual_signals = _compute_visual_signals(img, filename or "screenshot")
            ocr_text = _optional_tesseract_ocr(data)
            extracted_text = ocr_text or meta_text
            if not extracted_text:
                meta_notes.append(
                    "Screenshot integrity verified; no embedded OCR text or text metadata found without external Vision API."
                )

            sha_prefix = hashlib.sha256(data).hexdigest()[:12]
            return ScreenshotInspection(
                filename=os.path.basename(filename or "screenshot"),
                content_type=normalized_ct or f"image/{magic_fmt.lower()}",
                format=img.format,
                width=width,
                height=height,
                size_bytes=len(data),
                sha256_prefix=sha_prefix,
                extracted_text=extracted_text,
                metadata_notes=meta_notes,
                visual_signals=visual_signals,
            )
    except ImageValidationError:
        raise
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError) as exc:
        raise ImageValidationError("Corrupted or unsafe image file could not be decoded.") from exc
