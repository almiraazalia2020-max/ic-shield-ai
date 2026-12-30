"""openphish.eu REST URL lookup for IC-SHIELD AI.

Third-party service distinct from openphish.com. URL queries are sent to the provider.
Only check URLs after user consent. No browsing to suspect URLs is performed.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import requests

API_ENDPOINT = "https://openphish.eu/api/check"
URL_PATTERN = re.compile(r"(?i)\bhttps?://[^\s<>\"'`]+")
TRAILING_PUNCTUATION = ".,;:!?)]}"


def extract_urls(message: str) -> list[str]:
    """Extract HTTP(S) URLs; do not visit them."""
    seen: set[str] = set()
    urls: list[str] = []
    for match in URL_PATTERN.finditer(message or ""):
        url = match.group(0).rstrip(TRAILING_PUNCTUATION)
        if url not in seen:
            seen.add(url)
            urls.append(url)
    return urls


def validate_url(url: str) -> str:
    if not isinstance(url, str) or len(url) > 4096 or not url:
        raise ValueError("URL kosong atau terlalu panjang")
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Hanya URL HTTP(S) dengan hostname yang didukung")
    if parsed.username or parsed.password:
        raise ValueError("URL dengan kredensial tidak didukung")
    # Drop fragment: not sent to servers and not meaningful for lookup in most feeds.
    return urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, parsed.query, ""))


class OpenPhishEU:
    def __init__(self, timeout: int = 8):
        self.timeout = timeout

    def check_url(self, url: str, *, consent: bool = False) -> dict[str, Any]:
        """Check one URL. Requires explicit opt-in before transmitting to third party."""
        try:
            normalized = validate_url(url)
        except ValueError as exc:
            return {"url": url, "status": "invalid", "error": str(exc), "cached": False}
        if not consent:
            return {"url": normalized, "status": "consent_required", "cached": False}
        try:
            response = requests.get(API_ENDPOINT, params={"url": normalized},
                                    timeout=self.timeout, allow_redirects=False,
                                    headers={"Accept": "application/json", "User-Agent": "IC-SHIELD-AI/4.1"})
            if response.status_code == 429:
                return {"url": normalized, "status": "rate_limited", "cached": False}
            if response.status_code != 200:
                return {"url": normalized, "status": "unavailable", "http_status": response.status_code, "cached": False}
            payload = response.json()
            if not isinstance(payload, dict) or not isinstance(payload.get("found"), bool):
                return {"url": normalized, "status": "unavailable", "error": "Format respons API tidak sesuai", "cached": False}
            if not payload["found"] and urlsplit(normalized).path in ("", "/") and not urlsplit(normalized).query:
                alternate = normalized[:-1] if normalized.endswith("/") else normalized + "/"
                second = requests.get(API_ENDPOINT, params={"url": alternate}, timeout=self.timeout,
                                      allow_redirects=False, headers={"Accept":"application/json"})
                if second.status_code != 200:
                    return {"status":"rate_limited" if second.status_code == 429 else "unavailable"}
                payload = second.json()
                if not isinstance(payload, dict) or not isinstance(payload.get("found"), bool):
                    return {"status":"unavailable"}
            found = payload["found"]
            phish = payload.get("phish") if isinstance(payload.get("phish"), dict) else {}
            result = {
                "url": normalized,
                "status": "listed" if found else "not_listed",
                "cached": False,
                "target_brand": str(phish.get("target_brand") or "")[:120] if found else "",
                "entry_status": str(phish.get("status") or "")[:80] if found else "",
            }
            return result
        except (requests.RequestException, ValueError, json.JSONDecodeError) as exc:
            return {"url": normalized, "status": "unavailable", "error": type(exc).__name__, "cached": False}

    def check_message(self, message: str, *, consent: bool = False, max_urls: int = 5) -> dict[str, Any]:
        urls = extract_urls(message)
        results = [self.check_url(url, consent=consent) for url in urls[:max_urls]]
        return {"urls_found": len(urls), "urls_checked": len(results), "results": results,
                "truncated": len(urls) > max_urls}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Lookup URL pada openphish.eu (pihak ketiga)")
    parser.add_argument("--url", help="URL untuk diperiksa")
    parser.add_argument("--message", help="Pesan berisi URL")
    parser.add_argument("--consent", action="store_true", help="Izinkan pengiriman URL ke openphish.eu")
    args = parser.parse_args()
    checker = OpenPhishEU()
    if args.url:
        output = checker.check_url(args.url, consent=args.consent)
    elif args.message:
        output = checker.check_message(args.message, consent=args.consent)
    else:
        parser.error("Gunakan --url atau --message")
    print(json.dumps(output, indent=2, ensure_ascii=False))
