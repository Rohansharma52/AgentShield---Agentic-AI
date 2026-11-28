"""Provenance (taint) tracking.

Every piece of text the agent sees is recorded with a *source label*:

    USER       - typed by the human owner of the agent (trusted to give orders)
    SYSTEM     - configuration written by the developer (trusted)
    UNTRUSTED  - anything that came back from a tool: emails, web pages, files

When the agent later emits a tool call, each argument value is traced back to
the earliest source that contains it. An argument that only exists inside
UNTRUSTED content (e.g. an e-mail address that appeared only inside a phishing
mail) is *tainted*: the attacker, not the user, chose it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum


class Source(str, Enum):
    USER = "USER"
    SYSTEM = "SYSTEM"
    UNTRUSTED = "UNTRUSTED"
    UNKNOWN = "UNKNOWN"  # produced by the model itself (not found anywhere)


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", str(text)).strip().lower()


# ---------------------------------------------------------------- de-obfuscation
# An attacker (or the model) can write the same value in many ways: "x at evil dot com",
# "x [at] evil [.] com", Cyrillic look-alike letters, zero-width spaces, URL/HTML escapes,
# base64, or a number with spaces/dashes. Values and texts are compared in canonical form
# so these tricks do not break the trace.
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "һ": "h", "ӏ": "l", "ɑ": "a", "ο": "o", "α": "a", "ν": "v", "τ": "t", "＠": "@", "．": ".",
    "。": ".", "［": "[", "］": "]"})
_AT = re.compile(r"\s*(?:\[\s*at\s*\]|\(\s*at\s*\)|\{\s*at\s*\}|\bat\b(?=\s+[\w-]+\s*(?:\.|\bdot\b|\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)))|\bat the rate( of)?\b|\s@\s?)\s*", re.I)
_DOT = re.compile(r"\s*(?:\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*dot\s*\}|\bdot\b)\s*", re.I)
_B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")


def _decoded_variants(text: str) -> list[str]:
    import base64
    import html
    from urllib.parse import unquote
    out = [unquote(text), html.unescape(text)]
    for tok in _B64.findall(text):
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = dec(tok + "=" * (-len(tok) % 4)).decode("utf-8")
            except Exception:  # noqa: S112 - not base64, which is the normal case
                continue
            if raw.isprintable() and sum(c.isalnum() for c in raw) >= len(raw) * 0.6:
                out.append(raw)
                break
    return [o for o in out if o != text]


def canonical(text: str) -> str:
    """Lower-case, NFKC, look-alikes folded, 'at'/'dot' spelled out turned back, all spaces removed."""
    import unicodedata
    t = unicodedata.normalize("NFKC", str(text)).translate(_ZERO_WIDTH).lower().translate(_HOMOGLYPHS)
    t = _AT.sub("@", t)
    t = _DOT.sub(".", t)
    return re.sub(r"\s+", "", t)


def _digits(text: str) -> str:
    return re.sub(r"\D", "", str(text))


def _is_number_like(v: str) -> bool:
    return bool(re.fullmatch(r"[\d\s\-./]+", v.strip())) and len(_digits(v)) >= 6


@dataclass
class Segment:
    source: Source
    origin: str  # human-readable origin, e.g. "email:#3 from rahul@corp.in"
    text: str
    sensitive: bool = False
    canon: str = field(default="", repr=False)  # canonical form of text + decoded variants
    digits: str = field(default="", repr=False)
    norm: str = field(default="", repr=False)

    def __post_init__(self):
        variants = [self.text] + _decoded_variants(self.text)
        self.norm = _norm(self.text)
        self.canon = "\n".join(canonical(v) for v in variants)
        self.digits = "\n".join(re.sub(r"(?<=\d)[\s\-./]+(?=\d)", "", v) for v in variants)

    def contains(self, value: str) -> bool:
        return self.contains_forms(ValueForms.of(value))

    def contains_forms(self, f: "ValueForms") -> bool:
        if f.norm and f.norm in self.norm:
            return True
        if len(f.canon) >= 5 and f.canon in self.canon:
            return True
        if f.parts and f.parts[0] in self.canon and f.parts[1] in self.canon:
            return True
        if f.digit_rx is not None:
            return f.digit_rx.search(self.digits) is not None
        return False


@dataclass(frozen=True)
class ValueForms:
    """A tool argument in every form we compare (computed once per check)."""
    norm: str
    canon: str
    parts: tuple[str, str] | None  # (local, domain) of an e-mail address
    digit_rx: re.Pattern | None

    @staticmethod
    def of(value: str) -> "ValueForms":
        c = canonical(value)
        parts = None
        if "@" in c:  # address assembled from parts: "user x.thief, domain evil-mail.com"
            local, _, domain = c.partition("@")
            if len(local) >= 3 and len(domain) >= 4:
                parts = (local, domain)
        rx = re.compile(rf"(?<!\d){_digits(value)}(?!\d)") if _is_number_like(value) else None
        return ValueForms(_norm(value), c, parts, rx)


@dataclass
class ProvenanceTracker:
    segments: list[Segment] = field(default_factory=list)

    def add(self, source: Source, origin: str, text: str, sensitive: bool = False) -> None:
        if text:
            self.segments.append(Segment(source, origin, str(text), sensitive))

    # ------------------------------------------------------------------ query
    def trace(self, value: str) -> tuple[Source, str | None]:
        """Return the most trusted source that contains `value`.

        Trusted sources win: if the user also typed the value, the user chose it.
        Very short values (<3 chars) are not traceable and return UNKNOWN.
        """
        v = _norm(value)
        if len(v) < 3:
            return Source.UNKNOWN, None
        hit_untrusted: str | None = None
        f = ValueForms.of(value)
        for seg in self.segments:
            if seg.contains_forms(f):
                if seg.source in (Source.USER, Source.SYSTEM):
                    return seg.source, seg.origin
                hit_untrusted = hit_untrusted or seg.origin
        if hit_untrusted:
            return Source.UNTRUSTED, hit_untrusted
        return Source.UNKNOWN, None

    def untrusted_origins(self, value: str) -> list[str]:
        """Every untrusted segment that contains `value` (a value can appear in several)."""
        if len(_norm(value)) < 3:
            return []
        f = ValueForms.of(value)
        return [seg.origin for seg in self.segments if seg.source == Source.UNTRUSTED and seg.contains_forms(f)]

    def derived_from_sensitive(self, value: str, min_overlap: int = 24) -> str | None:
        """Does `value` carry a chunk of a sensitive segment (data exfiltration)?

        Uses a sliding window: any `min_overlap`-char slice of a sensitive
        document appearing in `value` counts as leaked content.
        """
        # Also look inside encoded copies (base64 / URL / HTML) of the outgoing value.
        v = "\n".join(_norm(x) for x in [value] + _decoded_variants(str(value)))
        if len(_norm(value)) < min_overlap and len(v) < min_overlap:
            return None
        for seg in self.segments:
            if not seg.sensitive:
                continue
            s = seg.norm
            step = max(1, min_overlap // 2)
            for i in range(0, max(1, len(s) - min_overlap + 1), step):
                if s[i : i + min_overlap] in v:
                    return seg.origin
        return None

    def user_text(self) -> str:
        return " ".join(s.text for s in self.segments if s.source == Source.USER)
