"""Multi-signal scam detection and explainability engine."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx

from .config import settings
from .schemas import (
    AnalyzeResponse,
    RiskLevel,
    RiskReason,
    ScamCategory,
    ScreenshotInspection,
    UrlInspection,
)
from .url_parser import extract_urls_from_text


@dataclass(frozen=True)
class SignalRule:
    """Declarative pattern rule for detecting scam indicators in text."""

    signal: str
    category: ScamCategory
    severity: RiskLevel
    weight: int
    patterns: tuple[str, ...]


TEXT_RULES: tuple[SignalRule, ...] = (
    # Phishing indicators
    SignalRule(
        signal="Urgent account suspension or lock threat",
        category="phishing",
        severity="high",
        weight=26,
        patterns=(
            r"\b(?:account|profile|card|access)\s+(?:has been\s+)?(?:suspended|locked|restricted|frozen|disabled|compromised)\b",
            r"\b(?:within|in)\s+(?:\d+\s*(?:hours?|hrs?|minutes?|mins?)|24\s*h)\s+(?:or|to\s+avoid)\b",
            r"\bimmediate\s+(?:action|verification|attention)\s+required\b",
            r"\bunauthorized\s+(?:login|sign-?in|activity|transaction)\s+detected\b",
        ),
    ),
    SignalRule(
        signal="Credential, OTP, or financial secret harvesting request",
        category="phishing",
        severity="critical",
        weight=35,
        patterns=(
            r"\b(?:verify|confirm|update|re-?enter|provide)\s+(?:your\s+)?(?:password|passcode|pin|otp|one-time\s+code|ssn|social\s+security|cvv|card\s+details|seed\s+phrase|recovery\s+phrase|private\s+key)\b",
            r"\b(?:share|send|reply\s+with)\s+(?:the\s+)?(?:verification\s+code|otp|6-digit\s+code)\b",
            r"\bsign\s+in\s+(?:below|here|now)\s+to\s+(?:restore|unlock|verify)\b",
        ),
    ),
    SignalRule(
        signal="Fake delivery or customs fee phishing lure",
        category="phishing",
        severity="high",
        weight=25,
        patterns=(
            r"\b(?:package|parcel|shipment|delivery)\s+(?:could\s+not\s+be\s+delivered|is\s+on\s+hold|pending\s+customs|awaiting\s+fee)\b",
            r"\b(?:pay|settle)\s+(?:a\s+small\s+)?(?:redelivery|customs|clearance)\s+fee\b",
        ),
    ),
    SignalRule(
        signal="Dangerous active script or data URI embedded in message",
        category="phishing",
        severity="critical",
        weight=35,
        patterns=(
            r"(?:javascript|vbscript|data):[^\s]+",
        ),
    ),
    # Fake offers / giveaways / crypto scams
    SignalRule(
        signal="Unsolicited prize, lottery, or giveaway winner claim",
        category="fake_offer",
        severity="high",
        weight=28,
        patterns=(
            r"\b(?:congratulations|congrats)[!,\s]+(?:you(?:'ve|\s+have)?\s+(?:won|been\s+selected)|winner)\b",
            r"\b(?:claim|collect)\s+your\s+(?:free\s+)?(?:prize|reward|winnings|grant|iphone|gift\s*card)\b",
            r"\bselected\s+for\s+(?:a\s+)?(?:cash\s+prize|exclusive\s+reward|lottery)\b",
        ),
    ),
    SignalRule(
        signal="Unrealistic crypto, airdrop, or guaranteed investment return lure",
        category="fake_offer",
        severity="critical",
        weight=32,
        patterns=(
            r"\b(?:guaranteed\s+(?:profit|returns?|roi)|double\s+your\s+(?:bitcoin|btc|eth|crypto|money|investment))\b",
            r"\b(?:connect\s+(?:your\s+)?wallet|claim\s+(?:your\s+)?(?:airdrop|tokens?|usdt|eth))\b",
            r"\b(?:risk-?free\s+(?:trading|profit)|100%\s+guaranteed\s+returns?)\b",
        ),
    ),
    SignalRule(
        signal="Advance-fee or upfront payment required to unlock offer",
        category="fake_offer",
        severity="high",
        weight=26,
        patterns=(
            r"\b(?:pay|send)\s+(?:a\s+)?(?:processing|activation|shipping|tax|registration)\s+fee\s+(?:first|to\s+receive|to\s+unlock)\b",
            r"\b(?:limited\s+time\s+offer|act\s+now\s+before\s+it\s+expires|only\s+\d+\s+spots?\s+left)\b",
        ),
    ),
    # Social engineering
    SignalRule(
        signal="Authority or executive impersonation pretext",
        category="social_engineering",
        severity="high",
        weight=26,
        patterns=(
            r"\b(?:this\s+is\s+(?:the\s+)?(?:ceo|cfo|president|director|hr|it\s+support|tech\s+support)|i(?:'m|\s+am)\s+in\s+a\s+meeting\s+and\s+can(?:'t|not)\s+talk)\b",
            r"\b(?:irs|tax\s+department|law\s+enforcement|federal\s+agent|warrant\s+(?:issued|for\s+your\s+arrest))\b",
        ),
    ),
    SignalRule(
        signal="Irreversible payment demand (gift cards, crypto, or wire transfer)",
        category="social_engineering",
        severity="critical",
        weight=36,
        patterns=(
            r"\b(?:buy|purchase|send)\s+(?:\d+\s+)?(?:apple|itunes|google\s+play|steam|amazon|target|vanilla)\s+gift\s*cards?\b",
            r"\b(?:scratch\s+off|send\s+(?:the\s+)?(?:pin|card\s+numbers?|redeem\s+code))\b",
            r"\b(?:send|transfer)\s+(?:via\s+)?(?:bitcoin|btc|usdt|crypto|western\s+union|moneygram|wire\s+transfer)\s+(?:urgently|immediately|today)\b",
        ),
    ),
    SignalRule(
        signal="Secrecy pressure or remote-access software coercion",
        category="social_engineering",
        severity="critical",
        weight=32,
        patterns=(
            r"\b(?:keep\s+this\s+(?:strictly\s+)?(?:confidential|secret|between\s+us)|do\s+not\s+(?:tell|inform|call)\s+anyone)\b",
            r"\b(?:install|download|open)\s+(?:anydesk|teamviewer|ultraviewer|quick\s*support)\b",
            r"\b(?:your\s+computer\s+is\s+infected|call\s+microsoft\s+support\s+immediately)\b",
        ),
    ),
)


URL_FLAG_METADATA: dict[str, tuple[str, RiskLevel, int]] = {
    "brand_impersonation": (
        "Domain impersonates a well-known brand outside its official domain",
        "critical",
        38,
    ),
    "typosquatted_domain": (
        "Domain closely resembles a protected brand via typosquatting or character substitution",
        "critical",
        36,
    ),
    "unicode_homoglyph_script": (
        "Hostname mixes Unicode scripts (potential IDN homograph attack)",
        "critical",
        36,
    ),
    "punycode_idn_domain": (
        "Hostname uses Punycode (xn--) internationalized domain encoding",
        "high",
        22,
    ),
    "embedded_credentials_in_url": (
        "URL contains '@' userinfo syntax often used to mask the real destination host",
        "critical",
        34,
    ),
    "private_or_local_ip_ssrf_target": (
        "URL targets a private, loopback, or link-local IP address",
        "high",
        25,
    ),
    "localhost_or_internal_target": (
        "URL points to a local or internal hostname",
        "medium",
        16,
    ),
    "ip_literal_host": (
        "URL uses a raw or obfuscated IP address instead of a domain name",
        "high",
        26,
    ),
    "high_risk_tld": (
        "Domain uses a top-level domain frequently abused in phishing/scam campaigns",
        "medium",
        16,
    ),
    "url_shortener_obfuscation": (
        "URL relies on a link shortener that hides the final destination",
        "medium",
        18,
    ),
    "excessive_subdomains": (
        "URL uses deep subdomain nesting commonly used to mimic legitimate sites",
        "medium",
        15,
    ),
    "sensitive_path_keywords": (
        "URL path contains sensitive account, payment, or credential keywords",
        "medium",
        14,
    ),
    "unencrypted_http_sensitive_path": (
        "Sensitive login/billing keywords served over unencrypted HTTP",
        "high",
        22,
    ),
    "redirect_or_token_query_param": (
        "URL carries open-redirect or session-token query parameters",
        "medium",
        12,
    ),
    "non_standard_port": (
        "URL connects on an unusual non-standard TCP port",
        "medium",
        14,
    ),
    "excessively_long_url": (
        "Unusually long URL often used to obscure malicious parameters",
        "low",
        8,
    ),
    "defanged_notation": (
        "URL was supplied in defanged security notation (hxxp / [.])",
        "low",
        5,
    ),
    "missing_explicit_scheme": (
        "URL omitted explicit http/https scheme",
        "low",
        4,
    ),
}

ACTIONABLE_STEPS_BY_CATEGORY: dict[ScamCategory, list[str]] = {
    "phishing": [
        "Do not click any links, download attachments, or enter credentials, OTPs, or payment details.",
        "Open a new browser tab and navigate directly to the organization's official website or app by typing the address yourself.",
        "If you already entered credentials, immediately change your password from a trusted device, revoke active sessions, and enable hardware/app-based MFA.",
        "If financial or card details were shared, contact your bank or card issuer right away to freeze the card and monitor transactions.",
        "Report and delete the message (e.g., forward phishing emails to your provider's abuse team or report SMS to 7726 / local cybercrime portal).",
    ],
    "fake_offer": [
        "Do not pay any upfront 'processing', 'shipping', or 'verification' fee, and never connect a crypto wallet to claim a surprise reward.",
        "Verify promotions solely through the official brand's verified website or social media handle.",
        "If you already connected a Web3 wallet, immediately revoke token approvals from a trusted wallet security dashboard and move remaining assets to a new wallet.",
        "Block the sender and mark the message as spam/scam to protect others.",
    ],
    "fraudulent_website": [
        "Close the page without submitting personal information, passwords, or payment details.",
        "Inspect the exact registrable domain (the part immediately before '.com'/'.org'/etc.)—scammers often hide behind lookalike subdomains or misspelled brands.",
        "Always check for legitimate HTTPS certificates on official domains and avoid purchasing from unverified sites demanding crypto, wire transfers, or gift cards.",
        "If you submitted payment details on the site, contact your bank/card provider immediately to dispute charges and replace the card.",
    ],
    "social_engineering": [
        "Pause and verify the request independently using a known, trusted phone number or official internal directory—never reply using contact info inside the suspicious message.",
        "Legitimate executives, banks, and government agencies will never demand secrecy or ask for payment via gift cards, cryptocurrency, or wire transfers.",
        "Do not install remote-desktop tools (e.g., AnyDesk, TeamViewer) for unsolicited 'support' callers.",
        "If this occurred at work, alert your IT/security team immediately so they can block the sender and warn colleagues.",
    ],
    "legitimate": [
        "No strong scam indicators were detected in the provided input, though you should still exercise standard caution.",
        "Before taking sensitive actions (signing in, approving payments), confirm the sender address and navigate via official bookmarks rather than links.",
        "Keep multi-factor authentication enabled on important accounts.",
    ],
    "unknown": [
        "Insufficient threat or legitimacy signals were available (for example, a screenshot without readable text or context).",
        "Paste the accompanying message text or full URL if available so AI Scam Shield can evaluate domain and linguistic signals together.",
        "Verify the sender independently through official channels before clicking links or sharing sensitive data.",
    ],
}


def _score_to_risk_level(score: int) -> RiskLevel:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def _evaluate_text(text: str) -> tuple[list[RiskReason], dict[ScamCategory, int], int]:
    reasons: list[RiskReason] = []
    category_scores: dict[ScamCategory, int] = {
        "phishing": 0,
        "fake_offer": 0,
        "fraudulent_website": 0,
        "social_engineering": 0,
    }
    total = 0

    for rule in TEXT_RULES:
        for pattern in rule.patterns:
            match = re.search(pattern, text, re.IGNORECASE)
            if match:
                excerpt = match.group(0).strip()
                reasons.append(
                    RiskReason(
                        signal=rule.signal,
                        severity=rule.severity,
                        category=rule.category,
                        evidence=f"Matched phrase: \"{excerpt[:120]}\"",
                    )
                )
                category_scores[rule.category] += rule.weight
                total += rule.weight
                break

    return reasons, category_scores, total


def _evaluate_urls(
    urls: list[UrlInspection],
) -> tuple[list[RiskReason], dict[ScamCategory, int], int]:
    reasons: list[RiskReason] = []
    category_scores: dict[ScamCategory, int] = {
        "phishing": 0,
        "fraudulent_website": 0,
    }
    total = 0
    seen_signals: set[tuple[str, str]] = set()

    for url_info in urls:
        for raw_flag in url_info.flags:
            flag_key, _, flag_detail = raw_flag.partition(":")
            meta = URL_FLAG_METADATA.get(flag_key)
            if not meta:
                continue
            description, severity, weight = meta
            evidence_target = (
                f"{url_info.hostname} ({flag_detail})" if flag_detail else url_info.normalized_url
            )
            dedup_key = (flag_key, evidence_target)
            if dedup_key in seen_signals:
                continue
            seen_signals.add(dedup_key)

            reasons.append(
                RiskReason(
                    signal=description,
                    severity=severity,
                    category="fraudulent_website",
                    evidence=f"URL signal [{raw_flag}] on {evidence_target}",
                )
            )
            total += weight
            if flag_key in {"brand_impersonation", "typosquatted_domain", "sensitive_path_keywords"}:
                category_scores["phishing"] += weight // 2
            category_scores["fraudulent_website"] += weight

    return reasons, category_scores, total


def _evaluate_screenshot_signals(
    screenshot: ScreenshotInspection,
) -> tuple[list[RiskReason], int]:
    reasons: list[RiskReason] = []
    score = 0
    for sig in screenshot.visual_signals:
        if sig.startswith("suspicious_filename_keywords:"):
            kw = sig.split(":", 1)[1]
            reasons.append(
                RiskReason(
                    signal="Screenshot filename contains scam/urgency keywords",
                    severity="low",
                    category="screenshot",
                    evidence=f"Filename '{screenshot.filename}' includes: {kw}",
                )
            )
            score += 8
        elif sig == "high_red_alert_color_dominance":
            reasons.append(
                RiskReason(
                    signal="Screenshot exhibits high red alert/warning color dominance",
                    severity="low",
                    category="screenshot",
                    evidence="Visual color analysis detected dominant high-saturation red tones typical of scareware/alert banners.",
                )
            )
            score += 8
    return reasons, score


async def _optional_gemini_enrichment(
    message: str | None,
    url_info: UrlInspection | None,
    screenshot_bytes: bytes | None,
    screenshot_mime: str | None,
) -> tuple[list[RiskReason], ScamCategory | None, int] | None:
    """Optionally enrich analysis with Gemini multimodal API if GEMINI_API_KEY is configured."""
    if not settings.gemini_api_key:
        return None

    parts: list[dict[str, object]] = [
        {
            "text": (
                "You are a digital scam detection classifier. Analyze the provided message, parsed URL metadata "
                "(do not fetch any URL), and/or screenshot. Respond ONLY with strict JSON matching: "
                '{"scam_category": "phishing|fake_offer|fraudulent_website|social_engineering|legitimate", '
                '"score_delta": 0-40, '
                '"reasons": [{"signal": "...", "severity": "low|medium|high|critical", "category": "...", "evidence": "..."}]}'
                f"\nMessage: {message or 'None'}"
                f"\nParsed URL: {url_info.model_dump_json() if url_info else 'None'}"
            )
        }
    ]
    if screenshot_bytes and screenshot_mime:
        parts.append(
            {
                "inline_data": {
                    "mime_type": screenshot_mime,
                    "data": base64.b64encode(screenshot_bytes).decode("ascii"),
                }
            }
        )

    endpoint = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-2.0-flash:generateContent?key={settings.gemini_api_key}"
    )
    payload = {
        "contents": [{"parts": parts}],
        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
    }

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code != 200:
                return None
            body = resp.json()
            raw_text = body["candidates"][0]["content"]["parts"][0]["text"]
            parsed = json.loads(raw_text)
            ai_reasons = [
                RiskReason(
                    signal=str(r["signal"])[:160],
                    severity=r["severity"] if r["severity"] in {"low", "medium", "high", "critical"} else "medium",
                    category=str(r.get("category", "ai_vision")),
                    evidence=str(r["evidence"])[:240],
                )
                for r in parsed.get("reasons", [])[:4]
                if isinstance(r, dict) and "signal" in r and "evidence" in r
            ]
            ai_cat = parsed.get("scam_category")
            if ai_cat not in {
                "phishing",
                "fake_offer",
                "fraudulent_website",
                "social_engineering",
                "legitimate",
            }:
                ai_cat = None
            delta = max(0, min(40, int(parsed.get("score_delta", 0))))
            return ai_reasons, ai_cat, delta
    except Exception:
        return None


def _build_summary(
    risk_level: RiskLevel,
    scam_category: ScamCategory,
    reasons: list[RiskReason],
) -> str:
    if scam_category == "unknown":
        return (
            "Screenshot validated safely, but no readable text or URL signals were available to classify "
            "it definitively. Provide accompanying message text or a URL for deeper analysis."
        )
    if scam_category == "legitimate":
        return (
            "No significant phishing, fake-offer, fraudulent-website, or social-engineering signals were detected. "
            "Standard verification hygiene is still recommended."
        )
    category_label = scam_category.replace("_", " ")
    top_signal = reasons[0].signal if reasons else "multiple suspicious indicators"
    return (
        f"Assessed as {risk_level.upper()} risk ({category_label}). "
        f"Detected {len(reasons)} risk signal(s), led by: {top_signal}."
    )


async def analyze_submission(
    *,
    message: str | None = None,
    url_inspection: UrlInspection | None = None,
    screenshot_inspection: ScreenshotInspection | None = None,
    screenshot_bytes: bytes | None = None,
) -> AnalyzeResponse:
    """Evaluate message, statically parsed URL, and/or screenshot into a structured JSON verdict."""
    extracted_urls = extract_urls_from_text(message or "")
    all_urls: list[UrlInspection] = []
    if url_inspection is not None:
        all_urls.append(url_inspection)
    for item in extracted_urls:
        if not any(u.normalized_url == item.normalized_url for u in all_urls):
            all_urls.append(item)

    combined_text_parts = [p for p in [message, screenshot_inspection.extracted_text if screenshot_inspection else None] if p]
    combined_text = "\n".join(combined_text_parts)

    text_reasons, text_cat_scores, text_score = _evaluate_text(combined_text)
    url_reasons, url_cat_scores, url_score = _evaluate_urls(all_urls)
    ss_reasons, ss_score = (
        _evaluate_screenshot_signals(screenshot_inspection) if screenshot_inspection else ([], 0)
    )

    all_reasons = text_reasons + url_reasons + ss_reasons
    total_score = text_score + url_score + ss_score

    merged_cat_scores: dict[ScamCategory, int] = {
        "phishing": text_cat_scores["phishing"] + url_cat_scores["phishing"],
        "fake_offer": text_cat_scores["fake_offer"],
        "fraudulent_website": text_cat_scores["fraudulent_website"] + url_cat_scores["fraudulent_website"],
        "social_engineering": text_cat_scores["social_engineering"],
    }

    analysis_mode = "heuristic_engine"
    ai_result = await _optional_gemini_enrichment(
        message,
        url_inspection,
        screenshot_bytes,
        screenshot_inspection.content_type if screenshot_inspection else None,
    )
    ai_cat_hint: ScamCategory | None = None
    if ai_result is not None:
        ai_reasons, ai_cat_hint, ai_delta = ai_result
        all_reasons.extend(ai_reasons)
        total_score += ai_delta
        analysis_mode = "hybrid_ai_heuristic"

    # Cap total risk score cleanly at 100
    risk_score = min(100, total_score)
    risk_level = _score_to_risk_level(risk_score)

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    all_reasons.sort(key=lambda r: severity_rank.get(r.severity, 4))

    # Determine primary scam_category
    best_cat, best_cat_score = max(merged_cat_scores.items(), key=lambda kv: kv[1])
    if risk_score < 20 and best_cat_score == 0:
        if (
            screenshot_inspection is not None
            and not message
            and url_inspection is None
            and not screenshot_inspection.extracted_text
            and ai_cat_hint is None
        ):
            scam_category: ScamCategory = "unknown"
        elif ai_cat_hint and ai_cat_hint != "legitimate" and risk_score >= 25:
            scam_category = ai_cat_hint
        else:
            scam_category = "legitimate"
    elif best_cat_score > 0:
        scam_category = best_cat
    elif ai_cat_hint is not None:
        scam_category = ai_cat_hint
    else:
        scam_category = "legitimate"

    if not all_reasons:
        if scam_category == "unknown":
            all_reasons.append(
                RiskReason(
                    signal="Screenshot verified with no extractable text context",
                    severity="low",
                    category="screenshot",
                    evidence=f"Image {screenshot_inspection.format} ({screenshot_inspection.width}x{screenshot_inspection.height}) inspected safely; add message text or URL if available.",
                )
            )
        else:
            all_reasons.append(
                RiskReason(
                    signal="No suspicious linguistic or structural URL indicators found",
                    severity="low",
                    category="legitimate",
                    evidence="Evaluated text and/or static URL structure without matching scam signatures.",
                )
            )

    summary = _build_summary(risk_level, scam_category, all_reasons)
    actionable_steps = ACTIONABLE_STEPS_BY_CATEGORY[scam_category]

    return AnalyzeResponse(
        risk_level=risk_level,
        risk_score=risk_score,
        scam_category=scam_category,
        summary=summary,
        risk_reasons=all_reasons,
        actionable_steps=actionable_steps,
        url_inspection=url_inspection,
        extracted_urls=extracted_urls,
        screenshot_inspection=screenshot_inspection,
        analysis_mode=analysis_mode,
        analyzed_at=datetime.now(timezone.utc).isoformat(),
    )
