"""
features.py
------------
Pure lexical/structural feature extraction from a URL string.
No network requests are made — every signal is derived from the URL text
itself, so it is safe to run against untrusted / unvisited links.
"""

import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account", "signin",
    "bank", "confirm", "password", "ebayisapi", "webscr", "suspend",
    "urgent", "click", "wallet", "invoice", "unlock",
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "is.gd",
    "buff.ly", "adf.ly", "shorte.st", "cutt.ly",
]

UNCOMMON_TLDS = [
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club", ".work",
]

IP_PATTERN = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d?\d)$"
)


def _get_host(url: str) -> str:
    parsed = urlparse(url if "://" in url else "http://" + url)
    return parsed.netloc.split("@")[-1].split(":")[0]


def extract_features(url: str) -> dict:
    """Extract a dict of numeric/boolean features from a raw URL string."""
    url = url.strip()
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = _get_host(url)
    path = parsed.path or ""

    features = {}

    # --- Basic structural signals ---
    features["url_length"] = len(url)
    features["host_length"] = len(host)
    features["has_ip"] = int(bool(IP_PATTERN.match(host)))
    features["has_at_symbol"] = int("@" in url)
    features["has_https"] = int(parsed.scheme == "https")
    features["num_dots"] = url.count(".")
    features["num_hyphens"] = host.count("-")
    features["num_subdomains"] = max(host.count(".") - 1, 0)
    features["num_digits"] = sum(c.isdigit() for c in url)
    features["digit_ratio"] = (
        features["num_digits"] / len(url) if len(url) > 0 else 0
    )
    features["has_double_slash_redirect"] = int(
        url.rfind("//") > 7
    )
    features["path_length"] = len(path)
    features["num_query_params"] = url.count("=")

    # --- Keyword / vocabulary signals ---
    lower_url = url.lower()
    matched_keywords = [k for k in SUSPICIOUS_KEYWORDS if k in lower_url]
    features["num_suspicious_keywords"] = len(matched_keywords)

    # --- Shortener / TLD signals ---
    features["is_shortener"] = int(
        any(short in host for short in URL_SHORTENERS)
    )
    features["has_uncommon_tld"] = int(
        any(host.endswith(tld) for tld in UNCOMMON_TLDS)
    )

    return features


def explain(url: str) -> list:
    """Return a list of human-readable risk factors detected in the URL."""
    url = url.strip()
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = _get_host(url)
    lower_url = url.lower()

    reasons = []

    if IP_PATTERN.match(host):
        reasons.append("Uses raw IP address instead of a domain name")
    if "@" in url:
        reasons.append("Contains '@' symbol (can hide real destination)")
    if parsed.scheme != "https":
        reasons.append("No HTTPS")
    if len(url) > 75:
        reasons.append("Unusually long URL")
    if host.count(".") - 1 > 3:
        reasons.append("Excessive number of subdomains")
    if host.count("-") >= 2:
        reasons.append("Multiple hyphens in domain name")
    if url.rfind("//") > 7:
        reasons.append("Suspicious '//' redirect pattern in path")
    if any(short in host for short in URL_SHORTENERS):
        reasons.append("Uses a known URL shortener")
    if any(host.endswith(tld) for tld in UNCOMMON_TLDS):
        reasons.append("Uncommon top-level domain")

    for k in SUSPICIOUS_KEYWORDS:
        if k in lower_url:
            reasons.append(f"Suspicious keyword: '{k}'")

    return reasons


FEATURE_NAMES = [
    "url_length", "host_length", "has_ip", "has_at_symbol", "has_https",
    "num_dots", "num_hyphens", "num_subdomains", "num_digits",
    "digit_ratio", "has_double_slash_redirect", "path_length",
    "num_query_params", "num_suspicious_keywords", "is_shortener",
    "has_uncommon_tld",
]
