import asyncio
import hashlib
import ssl
from typing import Callable, Optional
from urllib.parse import urlparse

import httpx

from .wordlists import get_all_entries

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}

# Extensions that should never return text/html if they exist legitimately
BINARY_EXTENSIONS = {".zip", ".tar", ".gz", ".rar", ".sql", ".bak", ".key", ".pem", ".db", ".sqlite", ".sqlite3"}


def normalize_url(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url.rstrip("/")


async def _fetch(client: httpx.AsyncClient, url: str) -> dict:
    try:
        r = await client.get(url, follow_redirects=False, timeout=10.0)
        body = r.content
        return {
            "status": r.status_code,
            "content_type": r.headers.get("content-type", ""),
            "content_length": len(body),
            "body_hash": hashlib.md5(body[:2048]).hexdigest(),
            "body_preview": body[:300].decode("utf-8", errors="replace"),
            "headers": dict(r.headers),
        }
    except httpx.TimeoutException:
        return {"status": None, "error": "timeout", "content_length": 0, "body_hash": None, "content_type": ""}
    except Exception as e:
        return {"status": None, "error": str(e), "content_length": 0, "body_hash": None, "content_type": ""}


async def _get_baseline(client: httpx.AsyncClient, base_url: str) -> Optional[str]:
    """Fingerprint the server's soft-404 page to avoid false positives."""
    probe = f"{base_url}/zzz_leakradar_probe_doesnotexist_xyz123.txt"
    result = await _fetch(client, probe)
    if result.get("status") == 200:
        return result.get("body_hash")
    return None


def _is_false_positive(result: dict, baseline_hash: Optional[str], path: str) -> bool:
    status = result.get("status")
    if status not in (200, 403):
        return False

    if status == 200:
        # Matches soft-404 fingerprint
        if baseline_hash and result.get("body_hash") == baseline_hash:
            return True

        # Empty response
        if result.get("content_length", 0) < 20:
            return True

        # Binary file type returning HTML (almost certainly a 404 page)
        ct = result.get("content_type", "").lower()
        ext = "." + path.split(".")[-1] if "." in path else ""
        if ext in BINARY_EXTENSIONS and "text/html" in ct:
            return True

    return False


def _maybe_downgrade_severity(finding: dict) -> dict:
    """Files that exist but are forbidden (403) get severity downgraded one level."""
    if finding["status"] != 403:
        return finding
    order = ["low", "medium", "high", "critical"]
    idx = order.index(finding["severity"])
    finding = {**finding, "severity": order[max(0, idx - 1)]}
    return finding


async def run_scan(
    base_url: str,
    categories: Optional[list[str]] = None,
    concurrency: int = 15,
    on_progress: Optional[Callable] = None,
    on_finding: Optional[Callable] = None,
) -> list[dict]:
    base_url = normalize_url(base_url)

    entries = get_all_entries()
    if categories:
        entries = [e for e in entries if e["category_id"] in categories]

    total = len(entries)
    findings: list[dict] = []
    scanned = 0

    headers = {"User-Agent": "Mozilla/5.0 (compatible; LeakRadar/1.0; +https://github.com/leakradar)"}

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    async with httpx.AsyncClient(headers=headers, verify=False) as client:
        baseline_hash = await _get_baseline(client, base_url)
        semaphore = asyncio.Semaphore(concurrency)

        async def check_one(entry: dict):
            nonlocal scanned
            async with semaphore:
                url = f"{base_url}/{entry['path']}"
                result = await _fetch(client, url)
                scanned += 1

                if on_progress:
                    await on_progress(scanned, total, entry["path"])

                status = result.get("status")
                if status in (200, 403) and not _is_false_positive(result, baseline_hash, entry["path"]):
                    finding = {
                        **entry,
                        "url": url,
                        "status": status,
                        "content_type": result.get("content_type", ""),
                        "content_length": result.get("content_length", 0),
                        "accessible": status == 200,
                        "body_preview": result.get("body_preview", "")[:200] if status == 200 else "",
                    }
                    finding = _maybe_downgrade_severity(finding)
                    findings.append(finding)
                    if on_finding:
                        await on_finding(finding)

        await asyncio.gather(*[check_one(e) for e in entries])

    findings.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 0), reverse=True)
    return findings
