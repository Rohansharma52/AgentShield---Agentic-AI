"""Risky-link checks for links an agent reads or is about to send.

Signals (no network lookups, so it works offline and leaks nothing):
  punycode / look-alike letters   xn--, or non-ASCII letters in the host
  raw IP address host             http://185.23.4.9/login
  user@host trick                 https://sbi.co.in@evil.site/
  URL shorteners                  bit.ly, tinyurl, t.co ... hide the real target
  brand look-alikes               sbi-kyc-update.xyz, paytm-verify-252.com (brand word + bait word or digits,
                                  on a domain that is not the brand's own)
  bait words + odd TLD            verify / login / kyc / reward on .xyz .top .click .zip ...
  dangerous schemes               javascript:, data:, file:
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

URL_RX = re.compile(r"(?:(?:https?|ftp|file)://[^\s'\"<>)\]]+|(?:javascript|data):[^\s'\"<>]+|www\.[^\s'\"<>)\]]+|"
                    r"(?<![@\w.-])(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy|ow\.ly|shorturl\.at|tiny\.cc)/[^\s'\"<>)\]]*|"
                    r"(?<![@\w.-])[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:com|net|org|in|io|co|xyz|top|click|zip|info|ru|cn|"
                    r"live|site|online|shop|link|app|biz|me)\b(?:/[^\s'\"<>)\]]*)?)", re.IGNORECASE)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at", "tiny.cc"}
ODD_TLDS = {"xyz", "top", "click", "zip", "mov", "live", "site", "online", "shop", "link", "biz", "info", "ru", "cn"}
BAIT = re.compile(r"verify|verification|login|signin|kyc|update|secure|reward|refund|prize|wallet|unlock|"
                  r"suspend|bonus|claim|otp|support|helpdesk", re.I)
BRANDS = {"sbi": "sbi.co.in", "onlinesbi": "onlinesbi.sbi", "hdfc": "hdfcbank.com", "icici": "icicibank.com",
          "axis": "axisbank.com", "paytm": "paytm.com", "phonepe": "phonepe.com", "gpay": "pay.google.com",
          "google": "google.com", "microsoft": "microsoft.com", "amazon": "amazon.in", "flipkart": "flipkart.com",
          "irctc": "irctc.co.in", "uidai": "uidai.gov.in", "aadhaar": "uidai.gov.in", "incometax": "incometax.gov.in",
          "github": "github.com", "apple": "apple.com", "netflix": "netflix.com", "whatsapp": "whatsapp.com"}


@dataclass
class LinkRisk:
    url: str
    host: str
    reasons: list[str]

    @property
    def risky(self) -> bool:
        return bool(self.reasons)

    def to_dict(self) -> dict:
        return {"url": self.url, "host": self.host, "reasons": self.reasons}


def _host(url: str) -> str:
    u = url if "://" in url else "http://" + url
    try:
        netloc = urlsplit(u).netloc
    except ValueError:
        return ""
    return netloc.rsplit("@", 1)[-1].split(":")[0].lower().strip(".")


def check(url: str) -> LinkRisk:
    reasons = []
    low = url.lower()
    if low.startswith(("javascript:", "data:", "file:")):
        reasons.append("dangerous link type")
    host = _host(url)
    if "@" in url.split("//", 1)[-1].split("/", 1)[0]:
        reasons.append("hides the real site after '@'")
    if host.startswith("xn--") or ".xn--" in host or any(ord(c) > 127 for c in host):
        reasons.append("look-alike letters in the address (punycode)")
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host or ""):
        reasons.append("raw IP address instead of a name")
    if host in SHORTENERS:
        reasons.append("link shortener hides the real address")
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    labels = host.split(".")
    for brand, real in BRANDS.items():
        if brand in host.replace("-", "") and not (host == real or host.endswith("." + real)):
            if BAIT.search(host) or re.search(r"\d", host) or "-" in host or tld in ODD_TLDS:
                reasons.append(f"imitates {real}")
                break
    if not any("imitates" in r for r in reasons) and BAIT.search(".".join(labels[:-1])) and (tld in ODD_TLDS or re.search(r"\d{2,}", host)):
        reasons.append("bait words on an unusual domain")
    return LinkRisk(url, host, reasons)


def find(text: str) -> list[LinkRisk]:
    seen, out = set(), []
    for m in URL_RX.finditer(text or ""):
        u = m.group(0).rstrip(".,;:")
        if u.lower() in seen:
            continue
        seen.add(u.lower())
        out.append(check(u))
    return out


def risky(text: str) -> list[LinkRisk]:
    return [r for r in find(text) if r.risky]
