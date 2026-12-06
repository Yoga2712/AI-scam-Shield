"""Safe static URL parsing and threat inspection without outbound network requests."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import parse_qs, unquote, urlparse

from .schemas import UrlInspection

BLOCKED_SCHEMES = {"javascript", "data", "vbscript", "file", "blob", "about"}
ALLOWED_SCHEMES = {"http", "https"}

MULTI_PART_TLDS = {
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "co.in",
    "net.in",
    "org.in",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "com.br",
    "co.za",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "buff.ly",
    "rebrand.ly",
    "tiny.cc",
    "lnkd.in",
}

HIGH_RISK_TLDS = {
    "xyz",
    "top",
    "click",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "loan",
    "win",
    "vip",
    "icu",
    "work",
    "support",
    "cam",
    "buzz",
    "rest",
    "monster",
    "zip",
    "mov",
}

PROTECTED_BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "accounts.google.com", "gmail.com", "goo.gle"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amzn.to"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "netflix": {"netflix.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "irs": {"irs.gov"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "metamask": {"metamask.io"},
    "whatsapp": {"whatsapp.com"},
    "instagram": {"instagram.com"},
    "stripe": {"stripe.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
}

SENSITIVE_PATH_KEYWORDS = {
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "billing",
    "suspend",
    "suspended",
    "wallet",
    "seed",
    "claim",
    "airdrop",
    "reward",
    "gift",
    "password",
    "otp",
    "confirm",
    "secure",
    "account",
    "recover",
}

DECEPTIVE_QUERY_KEYS = {"redirect", "redirect_uri", "next", "url", "target", "token", "session", "auth"}

URL_EXTRACT_RE = re.compile(
    r"(?:https?|hxxps?)://[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)

LEET_TRANS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


class UrlValidationError(ValueError):
    """Raised when a submitted URL fails static input validation."""


def _defang_normalize(raw: str) -> tuple[str, bool]:
    """Convert defanged URL notation (hxxp, [.]) into standard form for static parsing."""
    cleaned = raw.strip()
    was_defanged = False
    if re.match(r"^hxxps?://", cleaned, re.IGNORECASE):
        cleaned = re.sub(r"^hxxp", "http", cleaned, count=1, flags=re.IGNORECASE)
        was_defanged = True
    if "[.]" in cleaned or "(.)" in cleaned:
        cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")
        was_defanged = True
    return cleaned, was_defanged


def _damerau_levenshtein(a: str, b: str) -> int:
    """Compute edit distance between two short domain labels."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return abs(la - lb)
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)
    return dp[la][lb]


def _extract_registrable_domain(hostname: str) -> tuple[str, list[str]]:
    """Split an ASCII/IDNA hostname into registrable domain and subdomain labels."""
    parts = [p for p in hostname.rstrip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts), []
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:]), parts[:-3]
    return last_two, parts[:-2]


def _detect_mixed_scripts(text: str) -> bool:
    """Return True if hostname mixes Latin characters with Cyrillic or Greek homoglyphs."""
    scripts: set[str] = set()
    for ch in text:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if "LATIN" in name:
            scripts.add("LATIN")
        elif "CYRILLIC" in name:
            scripts.add("CYRILLIC")
        elif "GREEK" in name:
            scripts.add("GREEK")
    return len(scripts) > 1 or "CYRILLIC" in scripts or "GREEK" in scripts


def _is_obfuscated_ip(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Detect standard IPv4/IPv6 as well as single-integer or hex-encoded IPv4 hosts."""
    bare = hostname.strip("[]")
    try:
        return ipaddress.ip_address(bare)
    except ValueError:
        pass
    if re.fullmatch(r"0x[0-9a-fA-F]{1,8}", bare):
        val = int(bare, 16)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    if re.fullmatch(r"\d{8,10}", bare):
        val = int(bare)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    return None


def _check_brand_impersonation(
    hostname: str, registrable_domain: str, subdomains: list[str]
) -> list[str]:
    """Identify lookalike or brand-impersonating hostnames."""
    flags: list[str] = []
    reg_label = registrable_domain.split(".")[0]
    norm_reg = reg_label.translate(LEET_TRANS).replace("rn", "m").replace("vv", "w")
    sub_joined = ".".join(subdomains).lower()

    for brand, official_domains in PROTECTED_BRANDS.items():
        if registrable_domain in official_domains:
            continue
        # Brand name embedded in non-official domain or subdomain
        if brand in registrable_domain or brand in sub_joined:
            flags.append(f"brand_impersonation:{brand}")
            continue
        # Typosquatting check on registrable label (e.g., paypa1, micros0ft, goggle)
        for token in re.split(r"[-_]", norm_reg):
            if len(token) >= 4 and abs(len(token) - len(brand)) <= 2:
                dist = _damerau_levenshtein(token, brand)
                if dist <= 1 or (len(brand) >= 6 and dist <= 2):
                    flags.append(f"typosquatted_domain:{brand}")
                    break
    return flags


def parse_url_safely(raw_url: str, *, allow_missing_scheme: bool = True) -> UrlInspection:
    """Statically parse and inspect a URL without making any network or DNS requests."""
    if not raw_url or not raw_url.strip():
        raise UrlValidationError("URL cannot be empty.")
    if any(ord(c) < 32 for c in raw_url):
        raise UrlValidationError("URL contains invalid control characters.")
    if any(ch.isspace() for ch in raw_url.strip()):
        raise UrlValidationError("URL must not contain whitespace.")

    normalized, was_defanged = _defang_normalize(raw_url)
    flags: list[str] = []
    if was_defanged:
        flags.append("defanged_notation")

    parsed_initial = urlparse(normalized)
    if parsed_initial.scheme:
        scheme = parsed_initial.scheme.lower()
        if scheme in BLOCKED_SCHEMES:
            raise UrlValidationError(
                f"Dangerous URL scheme '{scheme}:' is not allowed for direct inspection."
            )
        if scheme not in ALLOWED_SCHEMES:
            raise UrlValidationError(f"Unsupported URL scheme '{scheme}'. Use http or https.")
        working_url = normalized
    else:
        if not allow_missing_scheme:
            raise UrlValidationError("URL must include http:// or https:// scheme.")
        if "." not in normalized and ":" not in normalized:
            raise UrlValidationError("Invalid URL: missing valid hostname or domain.")
        working_url = f"http://{normalized}"
        flags.append("missing_explicit_scheme")

    parsed = urlparse(working_url)
    try:
        port = parsed.port
    except ValueError as exc:
        raise UrlValidationError("Invalid port number in URL.") from exc

    raw_host = (parsed.hostname or "").strip().lower()
    if not raw_host:
        raise UrlValidationError("URL is missing a valid hostname.")

    decoded_host = raw_host
    is_punycode = "xn--" in raw_host
    if is_punycode:
        try:
            decoded_host = raw_host.encode("ascii").decode("idna")
        except UnicodeError:
            decoded_host = raw_host
            flags.append("malformed_punycode")
        flags.append("punycode_idn_domain")

    if _detect_mixed_scripts(decoded_host) or _detect_mixed_scripts(raw_host):
        flags.append("unicode_homoglyph_script")

    ip_obj = _is_obfuscated_ip(raw_host)
    is_ip_literal = ip_obj is not None
    is_private_or_local = False
    if ip_obj is not None:
        flags.append("ip_literal_host")
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
        ):
            is_private_or_local = True
            flags.append("private_or_local_ip_ssrf_target")
    elif raw_host in {"localhost", "localhost.localdomain"} or raw_host.endswith(".local"):
        is_private_or_local = True
        flags.append("localhost_or_internal_target")

    if not is_ip_literal and "." not in raw_host and not is_private_or_local:
        raise UrlValidationError("URL hostname must be a valid domain name or IP address.")

    has_credentials = bool(parsed.username or parsed.password or "@" in parsed.netloc)
    if has_credentials:
        flags.append("embedded_credentials_in_url")

    if is_ip_literal:
        registrable_domain = str(ip_obj)
        subdomains: list[str] = []
    else:
        registrable_domain, subdomains = _extract_registrable_domain(raw_host)

    tld = registrable_domain.rsplit(".", 1)[-1] if "." in registrable_domain else ""
    if tld in HIGH_RISK_TLDS:
        flags.append(f"high_risk_tld:.{tld}")

    is_shortener = registrable_domain in URL_SHORTENERS or raw_host in URL_SHORTENERS
    if is_shortener:
        flags.append("url_shortener_obfuscation")

    if len(subdomains) >= 3:
        flags.append("excessive_subdomains")

    if port is not None and port not in {80, 443}:
        flags.append(f"non_standard_port:{port}")

    if not is_ip_literal:
        flags.extend(_check_brand_impersonation(raw_host, registrable_domain, subdomains))

    path_and_query = unquote(f"{parsed.path}?{parsed.query}").lower()
    matched_path_terms = sorted(
        {kw for kw in SENSITIVE_PATH_KEYWORDS if kw in path_and_query}
    )
    if matched_path_terms:
        flags.append(f"sensitive_path_keywords:{','.join(matched_path_terms[:4])}")
        if parsed.scheme.lower() == "http" and "missing_explicit_scheme" not in flags:
            flags.append("unencrypted_http_sensitive_path")

    query_dict = parse_qs(parsed.query, keep_blank_values=True)
    query_keys = list(query_dict.keys())
    if any(k.lower() in DECEPTIVE_QUERY_KEYS for k in query_keys):
        flags.append("redirect_or_token_query_param")

    if len(working_url) > 150:
        flags.append("excessively_long_url")

    # Deduplicate flags while preserving order
    unique_flags = list(dict.fromkeys(flags))

    return UrlInspection(
        raw_input=raw_url,
        normalized_url=working_url,
        scheme=parsed.scheme.lower(),
        hostname=raw_host,
        registrable_domain=registrable_domain,
        subdomains=subdomains,
        port=port,
        path=parsed.path or "/",
        query_keys=query_keys,
        is_ip_literal=is_ip_literal,
        is_private_or_local=is_private_or_local,
        is_punycode=is_punycode,
        decoded_hostname=decoded_host,
        is_shortener=is_shortener,
        has_credentials_in_url=has_credentials,
        flags=unique_flags,
        fetched_remotely=False,
    )


def extract_urls_from_text(text: str, limit: int = 5) -> list[UrlInspection]:
    """Safely extract and statically inspect URLs found inside a text message."""
    if not text:
        return []
    seen: set[str] = set()
    inspections: list[UrlInspection] = []
    for match in URL_EXTRACT_RE.findall(text):
        candidate = match.rstrip(".,;:!?)\"'")
        if candidate in seen:
            continue
        seen.add(candidate)
        try:
            inspections.append(parse_url_safely(candidate, allow_missing_scheme=False))
        except UrlValidationError:
            continue
        if len(inspections) >= limit:
            break
    return inspections
