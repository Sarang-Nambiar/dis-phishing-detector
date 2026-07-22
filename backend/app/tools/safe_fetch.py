"""All network access performed during an analysis goes through this module.

The fetcher is deliberately conservative because we are pulling content from
sites suspected of being malicious:
  - only http/https, and hostnames that resolve to public IPs (no SSRF into
    the local network the backend runs on)
  - hard cap on downloaded bytes, HTML/text content types only
  - content is treated as inert text: nothing is executed, rendered or saved
    to disk, and no cookies are stored or sent
"""

import ipaddress
import socket
from functools import lru_cache
from urllib.parse import urlparse

import httpx

USER_AGENT = "Mozilla/5.0 (compatible; PhishingDetector/0.1; security-analysis)"
MAX_BYTES = 1_500_000
MAX_REDIRECTS = 5
TIMEOUT = httpx.Timeout(10.0, connect=5.0)
ALLOWED_SCHEMES = {"http", "https"}
TEXTUAL_CONTENT_TYPES = ("text/html", "application/xhtml+xml", "text/plain")


def validate_url(url: str) -> str | None:
    """Return an error message if the URL must not be fetched, else None."""
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        return f"scheme '{parsed.scheme}' is not allowed (only http/https)"
    if not parsed.hostname:
        return "URL has no hostname"
    return _check_host_is_public(parsed.hostname)


def _check_host_is_public(hostname: str) -> str | None:
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return f"hostname '{hostname}' does not resolve"
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            return f"host resolves to non-public address {ip}, refusing to fetch"
    return None


@lru_cache(maxsize=64)
def fetch_url(url: str) -> dict:
    """Fetch a URL under the safety constraints above.

    Returns a dict with keys: ok, url, final_url, status, content_type,
    body (possibly truncated text), truncated, error. Results are cached
    per-process so repeated tool calls on the same page hit the network once.
    """
    result = {
        "ok": False, "url": url, "final_url": url, "status": None,
        "content_type": None, "body": "", "truncated": False, "error": None,
    }
    error = validate_url(url)
    if error:
        result["error"] = error
        return result

    try:
        with httpx.Client(
            timeout=TIMEOUT,
            follow_redirects=True,
            max_redirects=MAX_REDIRECTS,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            with client.stream("GET", url) as response:
                result["status"] = response.status_code
                result["final_url"] = str(response.url)

                # redirects may land somewhere unsafe; re-validate the destination
                final_error = validate_url(str(response.url))
                if final_error:
                    result["error"] = f"redirect target rejected: {final_error}"
                    return result

                content_type = response.headers.get("content-type", "")
                result["content_type"] = content_type
                if content_type and not content_type.lower().startswith(TEXTUAL_CONTENT_TYPES):
                    result["error"] = f"non-textual content type '{content_type}', body not downloaded"
                    return result

                chunks, total = [], 0
                for chunk in response.iter_bytes(chunk_size=65536):
                    chunks.append(chunk)
                    total += len(chunk)
                    if total >= MAX_BYTES:
                        result["truncated"] = True
                        break

                result["body"] = b"".join(chunks)[:MAX_BYTES].decode("utf-8", errors="replace")
                result["ok"] = True
    except httpx.HTTPError as exc:
        result["error"] = f"request failed: {exc}"
    return result
