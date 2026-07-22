"""Tools for the URL analysis agent. These work on the URL string alone and
never touch the network."""

import ipaddress
import math
from collections import Counter
from urllib.parse import urlparse

from langchain_core.tools import tool

# Common multi-part public suffixes so registrable-domain comparison doesn't
# treat e.g. login.paypal.co.uk and evil.co.uk as the same site.
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.in", "co.nz", "com.br", "com.mx", "com.sg", "com.cn",
}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def registrable_domain(hostname: str) -> str:
    """Approximate eTLD+1 of a hostname (paypal.com for login.paypal.com)."""
    hostname = (hostname or "").lower().strip(".")
    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        pass
    labels = hostname.split(".")
    if len(labels) <= 2:
        return hostname
    if ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _host_is_ip(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


@tool
def calculate_shannon_entropy(text: str) -> float:
    """Calculate the Shannon entropy H(X) = -sum(P(x)*log2(P(x))) of a string.

    High entropy (roughly > 3.5-4.0 for a hostname) indicates character
    randomness typical of Domain Generation Algorithms; normal brand domains
    score lower. Pass the hostname or any URL segment you want to measure.
    """
    return round(shannon_entropy(text), 4)


@tool
def extract_url_features(url: str) -> dict:
    """Extract structural phishing indicators from a URL string.

    Returns the URL length with its heuristic band (<54 benign, 54-75
    borderline, >75 suspicious), whether the host is a raw IP address,
    hyphen usage in the hostname, subdomain depth, entropy of the hostname,
    and other red flags like '@' tricks or punycode. No network access.
    """
    if "://" not in url:
        url = "http://" + url
    parsed = urlparse(url)
    host = parsed.hostname or ""

    length = len(url)
    if length < 54:
        length_band = "benign (< 54 chars)"
    elif length <= 75:
        length_band = "borderline (54-75 chars)"
    else:
        length_band = "suspicious (> 75 chars)"

    reg_domain = registrable_domain(host)
    subdomain_part = host[: -len(reg_domain)].strip(".") if host.endswith(reg_domain) and host != reg_domain else ""

    return {
        "url_length": length,
        "length_band": length_band,
        "hostname": host,
        "host_is_ip_address": _host_is_ip(host),
        "registrable_domain": reg_domain,
        "subdomains": subdomain_part,
        "subdomain_depth": len(subdomain_part.split(".")) if subdomain_part else 0,
        "hyphens_in_hostname": host.count("-"),
        "digits_in_hostname": sum(ch.isdigit() for ch in host),
        "hostname_entropy": round(shannon_entropy(host), 4),
        "full_url_entropy": round(shannon_entropy(url), 4),
        "has_at_symbol": "@" in url,
        "uses_punycode": "xn--" in host,
        "uses_https": parsed.scheme == "https",
        "port": parsed.port,
        "query_length": len(parsed.query),
    }
