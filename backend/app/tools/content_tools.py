"""Tools for the page content analysis agent.

Every tool that touches the network goes through safe_fetch, which blocks
private addresses, caps download size, only accepts textual content and never
executes or renders anything it retrieves. Pages are parsed statically with
BeautifulSoup, so scripts on analysed pages never run.
"""

from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from langchain_core.tools import tool

from app.tools.safe_fetch import fetch_url
from app.tools.url_tools import registrable_domain

ANCHOR_SUSPICION_THRESHOLD = 0.67


def _get_soup(url: str) -> tuple[BeautifulSoup | None, dict]:
    fetched = fetch_url(url)
    if not fetched["ok"]:
        return None, fetched
    return BeautifulSoup(fetched["body"], "html.parser"), fetched


def _link_kind(href: str | None, page_domain: str, base_url: str) -> str:
    """Classify an href as empty, javascript, mailto, internal or external."""
    if href is None or href.strip() in ("", "#") or href.strip().startswith("#"):
        return "empty"
    href = href.strip()
    lowered = href.lower()
    if lowered.startswith("javascript:"):
        return "javascript"
    if lowered.startswith("mailto:"):
        return "mailto"
    target_host = urlparse(urljoin(base_url, href)).hostname or ""
    if registrable_domain(target_host) == page_domain:
        return "internal"
    return "external"


@tool
def fetch_page_html(url: str) -> str:
    """Safely fetch a page and return its raw HTML (truncated to 15000 chars).

    Use this to inspect the page source directly, e.g. to look for obfuscated
    scripts or brand names in text. The fetch never executes the page's code.
    """
    fetched = fetch_url(url)
    if not fetched["ok"]:
        return f"FETCH FAILED: {fetched['error']}"
    note = " [truncated]" if fetched["truncated"] or len(fetched["body"]) > 15000 else ""
    return f"final_url={fetched['final_url']} status={fetched['status']}{note}\n\n" + fetched["body"][:15000]


@tool
def analyze_anchors(url: str) -> dict:
    """Analyse all <a> tags on the page for URL-of-anchor discrepancy.

    Counts anchors that are empty ('#'), execute JavaScript, or point to
    external domains. A combined ratio above 0.67 is the classic threshold
    for flagging a page as highly suspicious. Also returns the external
    domains being linked to so they can be compared against the page's brand.
    """
    soup, fetched = _get_soup(url)
    if soup is None:
        return {"error": fetched["error"]}

    page_domain = registrable_domain(urlparse(fetched["final_url"]).hostname or "")
    counts = {"empty": 0, "javascript": 0, "mailto": 0, "internal": 0, "external": 0}
    external_domains: dict[str, int] = {}

    anchors = soup.find_all("a")
    for anchor in anchors:
        kind = _link_kind(anchor.get("href"), page_domain, fetched["final_url"])
        counts[kind] += 1
        if kind == "external":
            domain = registrable_domain(urlparse(urljoin(fetched["final_url"], anchor.get("href").strip())).hostname or "")
            external_domains[domain] = external_domains.get(domain, 0) + 1

    total = len(anchors)
    suspicious = counts["empty"] + counts["javascript"] + counts["external"]
    ratio = round(suspicious / total, 3) if total else 0.0
    return {
        "page_domain": page_domain,
        "total_anchors": total,
        "counts": counts,
        "suspicious_anchor_ratio": ratio,
        "exceeds_67_percent_threshold": ratio > ANCHOR_SUSPICION_THRESHOLD,
        "external_domains_linked": dict(sorted(external_domains.items(), key=lambda kv: -kv[1])[:15]),
    }


@tool
def analyze_resource_tags(url: str) -> dict:
    """Check <meta>, <script> and <link> tags for template replication.

    Legitimate sites load most of their resources from their own domain (or
    known CDNs). If these tags overwhelmingly reference a different domain
    than the address bar host, the page is likely a cloned template.
    """
    soup, fetched = _get_soup(url)
    if soup is None:
        return {"error": fetched["error"]}

    page_domain = registrable_domain(urlparse(fetched["final_url"]).hostname or "")
    internal, external = 0, 0
    external_domains: dict[str, int] = {}

    for tag, attr in (("script", "src"), ("link", "href"), ("meta", "content")):
        for element in soup.find_all(tag):
            value = element.get(attr)
            if not value or "://" not in str(value):
                continue
            host = urlparse(urljoin(fetched["final_url"], str(value).strip())).hostname or ""
            domain = registrable_domain(host)
            if domain == page_domain:
                internal += 1
            else:
                external += 1
                external_domains[domain] = external_domains.get(domain, 0) + 1

    total = internal + external
    return {
        "page_domain": page_domain,
        "tags_with_absolute_urls": total,
        "internal": internal,
        "external": external,
        "external_ratio": round(external / total, 3) if total else 0.0,
        "external_domains": dict(sorted(external_domains.items(), key=lambda kv: -kv[1])[:15]),
    }


@tool
def analyze_forms(url: str) -> dict:
    """Inspect every <form> for Server Form Handler (SFH) exploitation.

    Flags forms whose action is blank/'#', points to an external domain, or
    uses a mailto: scheme, and notes whether the form collects credentials
    (password/email inputs) — the combination is a strong phishing signal.
    """
    soup, fetched = _get_soup(url)
    if soup is None:
        return {"error": fetched["error"]}

    page_domain = registrable_domain(urlparse(fetched["final_url"]).hostname or "")
    forms = []
    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        kind = _link_kind(action or None, page_domain, fetched["final_url"])
        input_types = [inp.get("type", "text") for inp in form.find_all("input")]
        forms.append({
            "action": action or "(blank)",
            "action_kind": kind,
            "suspicious_handler": kind in ("empty", "mailto", "external", "javascript"),
            "collects_password": "password" in input_types,
            "input_types": input_types,
        })
    return {
        "page_domain": page_domain,
        "form_count": len(forms),
        "suspicious_form_count": sum(f["suspicious_handler"] for f in forms),
        "forms": forms,
    }


@tool
def analyze_iframes(url: str) -> dict:
    """Detect abnormal iframe embedding on the page.

    Reports every iframe's source domain and whether it is styled to be
    invisible (zero size, hidden, no border) — the pattern used to overlay a
    real login portal on an attacker-controlled page.
    """
    soup, fetched = _get_soup(url)
    if soup is None:
        return {"error": fetched["error"]}

    page_domain = registrable_domain(urlparse(fetched["final_url"]).hostname or "")
    iframes = []
    for iframe in soup.find_all(("iframe", "frame")):
        src = (iframe.get("src") or "").strip()
        style = (iframe.get("style") or "").replace(" ", "").lower()
        hidden = (
            iframe.get("width") in ("0", "1") or iframe.get("height") in ("0", "1")
            or "display:none" in style or "visibility:hidden" in style
            or "width:0" in style or "height:0" in style
        )
        src_domain = registrable_domain(urlparse(urljoin(fetched["final_url"], src)).hostname or "") if src else ""
        iframes.append({
            "src": src or "(none)",
            "src_domain": src_domain,
            "external": bool(src_domain) and src_domain != page_domain,
            "hidden_or_invisible": hidden,
        })
    return {"page_domain": page_domain, "iframe_count": len(iframes), "iframes": iframes}


@tool
def probe_linked_url(url: str) -> dict:
    """Safely probe a URL found on the analysed page (e.g. an anchor or form
    action) to see where it really leads.

    Follows redirects and returns the final domain, HTTP status, content type
    and page <title> only — the content is never executed or stored. Use
    sparingly, on at most 3-4 of the most suspicious links.
    """
    fetched = fetch_url(url)
    if not fetched["ok"]:
        return {"url": url, "error": fetched["error"]}

    title = ""
    if fetched["body"]:
        soup = BeautifulSoup(fetched["body"][:20000], "html.parser")
        if soup.title and soup.title.string:
            title = soup.title.string.strip()[:200]
    return {
        "url": url,
        "final_url": fetched["final_url"],
        "final_domain": registrable_domain(urlparse(fetched["final_url"]).hostname or ""),
        "redirected": fetched["final_url"].rstrip("/") != url.rstrip("/"),
        "status": fetched["status"],
        "content_type": fetched["content_type"],
        "page_title": title,
    }
