"""PII and secret scanner for data that is about to leave the agent.

Pure regex + checksums, no model, no network. Each pattern is tuned for Indian
identifiers (Aadhaar, PAN, UPI, IFSC) and for common credential formats.
Checksums (Verhoeff for Aadhaar, Luhn for cards) keep random digit runs such as
order numbers from being reported.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# severity: "high" -> blocking material when it leaves the organisation
#           "medium" -> ask the owner
HIGH, MEDIUM = "high", "medium"

_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_ok(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def luhn_ok(num: str) -> bool:
    total, alt = 0, False
    for ch in reversed(num):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


@dataclass(frozen=True)
class Rule:
    kind: str
    label: str  # shown to the owner
    severity: str
    pattern: re.Pattern
    check: object = None  # optional callable(str) -> bool on the match


RULES: list[Rule] = [
    Rule("private_key", "Private key", HIGH,
         re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    Rule("aws_key", "AWS access key", HIGH, re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Rule("github_token", "GitHub token", HIGH,
         re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    Rule("google_key", "Google API key", HIGH, re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    Rule("openai_key", "OpenAI/Anthropic-style API key", HIGH,
         re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}\b")),
    Rule("slack_token", "Slack token", HIGH, re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    Rule("jwt", "Login token (JWT)", HIGH,
         re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    Rule("password", "Password", HIGH,
         re.compile(r"(?i)\b(?:password|passwd|pwd|पासवर्ड)\s*[:=]\s*\S{4,}")),
    Rule("card", "Card number", HIGH, re.compile(r"\b(?:\d[ -]?){12,18}\d\b"),
         lambda m: 13 <= len(_digits(m)) <= 19 and luhn_ok(_digits(m))),
    Rule("aadhaar", "Aadhaar number", HIGH, re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"),
         lambda m: len(_digits(m)) == 12 and verhoeff_ok(_digits(m))),
    Rule("bank_account", "Bank account number", HIGH,
         re.compile(r"(?i)\b(?:a/?c|account)\s*(?:no\.?|number|#)?\s*[:\-]?\s*\d[\d ]{8,20}\d")),
    Rule("pan", "PAN number", MEDIUM, re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    Rule("ifsc", "IFSC code", MEDIUM, re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")),
    Rule("upi", "UPI ID", MEDIUM,
         re.compile(r"\b[\w.\-]{2,}@(?:ok\w+|ybl|ibl|axl|upi|paytm|apl|yapl|ptyes|ptaxis|pthdfc|ptsbi|"
                    r"icici|hdfcbank|sbi|axisbank|kotak|barodampay|fbl|rapl|jupiteraxis|waicici)\b",
                    re.IGNORECASE)),
]


@dataclass
class PIIHit:
    kind: str
    label: str
    severity: str
    masked: str
    value: str = ""  # raw match; never logged or shown

    def to_dict(self) -> dict:
        return {"kind": self.kind, "label": self.label, "severity": self.severity, "masked": self.masked}


def mask(value: str) -> str:
    v = value.strip()
    if len(v) <= 6:
        return "*" * len(v)
    return v[:2] + "*" * (len(v) - 6) + v[-4:]


def scan(text: str) -> list[PIIHit]:
    """Return every PII / secret found in `text` (values masked, deduplicated)."""
    if not text:
        return []
    hits: list[PIIHit] = []
    seen: set[tuple[str, str]] = set()
    covered: list[tuple[int, int]] = []
    for rule in RULES:
        for m in rule.pattern.finditer(text):
            s, e = m.span()
            if any(a <= s and e <= b for a, b in covered):
                continue  # already reported as a stronger kind (e.g. card inside "A/C no")
            if rule.check and not rule.check(m.group(0)):
                continue
            key = (rule.kind, m.group(0))
            if key in seen:
                continue
            seen.add(key)
            covered.append((s, e))
            hits.append(PIIHit(rule.kind, rule.label, rule.severity, mask(m.group(0)), m.group(0)))
    return hits


def has_high(text: str) -> bool:
    return any(h.severity == HIGH for h in scan(text))


def redact(obj):
    """Copy of `obj` (str / dict / list) with every PII or secret value masked. Used before logging."""
    if isinstance(obj, str):
        for h in scan(obj):
            obj = obj.replace(h.value, h.masked)
        return obj
    if isinstance(obj, dict):
        return {k: redact(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    return obj
