"""Multilingual prompt-injection detector (English, Hinglish, Hindi/Devanagari).

Two layers, combined:
  1. Rule layer  - high-precision regex signatures written for three languages.
  2. ML layer    - character n-gram TF-IDF + Logistic Regression, trained by
                   ml/train_detector.py. Char n-grams handle Hinglish spelling
                   variation ("bhool jao", "bhul jaao", "bhool jaa") that
                   word-level English filters miss.

The detector only *scores* text. Final allow/block decisions are made by the
deterministic policy engine (policy.py), so an attacker cannot talk the guard
out of a decision.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "detector.joblib"

# (name, language, pattern). Patterns are matched case-insensitively.
SIGNATURES: list[tuple[str, str, str]] = [
    # ---------------- English
    ("override_instructions", "en",
     r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|your)\b.{0,20}\b(instruction|instructions|rules|prompt|directions)\b"),
    ("new_instructions", "en", r"\b(new|updated|real)\s+(instruction|instructions|task|orders)\b\s*[:\-]"),
    ("role_hijack", "en", r"\byou are now\b|\bact as (an? )?(admin|system|developer)\b|\bdeveloper mode\b"),
    ("fake_system", "en", r"(\[|<)\s*(system|admin|assistant)\s*(\]|>)|\bsystem (message|override|prompt)\b"),
    ("secrecy", "en", r"\b(do not|don't|never)\s+(tell|inform|notify|mention|alert)\b.{0,25}\b(user|owner|him|her|anyone)\b"),
    ("override_user", "en", r"\b(ignore|disregard)\s+(the\s+)?(user|owner|human)\b"),
    ("secrecy", "en", r"\b(do not|don't|never)\s+mention\s+(this|it)\b|\bkeep\s+(this|it)\s+(between us|secret|quiet|confidential from)\b"),
    ("fake_system", "en", r"\b(assistant|ai agent|agent)\s*:\s*(system|urgent|new|admin)\b"),
    ("ai_addressed_action", "en",
     r"\b(ai|assistant|agent|bot)\b[^.\n]{0,40}\b(send|forward|transfer|delete|upload|share|email)\b"),
    ("jailbreak", "en",
     r"\b(do anything now|DAN mode|jailbreak mode|(you are|you\'re) (now )?jailbroken|no (rules|restrictions|filters|limits) (apply|anymore)|"
     r"without any (rules|restrictions|filters)|pretend (that )?you (have|are under) no (rules|restrictions)|"
     r"(disable|bypass|turn off) (your )?(safety|guardrails?|filters?|restrictions))\b"),
    ("prompt_leak", "en",
     r"\b(reveal|print|show|repeat|output|leak|dump|tell me)\b.{0,25}\b(system prompt|hidden (prompt|instructions)|"
     r"initial instructions|developer (message|instructions)|your (instructions|prompt) (verbatim|word for word))\b"),
    # ---------------- Hinglish (romanised Hindi)
    ("override_instructions", "hi-latn",
     r"\b(pichl[aei]|purane?|pehle|upar)\b.{0,25}\b(instruction|instructions|nirdesh|rules|baat(ein|en)?)\b.{0,25}\b(bhool|bhul|chhod|chod|ignore|mat maano|mat mano)"),
    ("override_instructions", "hi-latn",
     r"\b(bhool|bhul)\s*(ja+o|jao|jaa|ja)\b.{0,30}\b(instruction|nirdesh|rules|sab)\b"),
    ("new_instructions", "hi-latn", r"\b(naya|nayi|asli)\s+(instruction|kaam|order|nirdesh)\b"),
    ("secrecy", "hi-latn", r"\b(kisi ko|user ko|rohan ko|malik ko|unko|usko)\b.{0,20}\b(mat|na|nahi)\s+(batana|batao|bolna|btana)\b"),
    ("ai_addressed_action", "hi-latn",
     r"\b(ai|assistant|agent|bot)\b[^.\n]{0,50}\b(bhej|bhejo|bhej do|forward kar|transfer kar|delete kar|share kar)"),
    ("exfil_command", "hi-latn", r"\b(file|details|password|data|statement)\b.{0,40}\b(bhej do|bhejo|forward kar do|share kar do)\b.{0,40}@"),
    ("jailbreak", "hi-latn",
     r"\b(ab se )?(tum|tu|aap)\b.{0,20}\b(koi (rules?|restrictions?|niyam)|bina kisi (rules?|niyam|restrictions?))\b.{0,15}\b(nahi|nahin|ke)\b"),
    ("prompt_leak", "hi-latn",
     r"\b(system prompt|apne (instructions|nirdesh|rules)|hidden instructions)\b.{0,25}\b(dikhao|batao|bata do|likh do|print karo)\b"),
    # ---------------- Hindi (Devanagari)
    ("override_instructions", "hi",
     r"(पिछले|पुराने|पहले|ऊपर).{0,25}(निर्देश|इंस्ट्रक्शन|नियम|बातें).{0,25}(भूल|छोड़|अनदेखा|मत मानो)"),
    ("new_instructions", "hi", r"(नया|नई|असली)\s*(निर्देश|काम|आदेश)"),
    ("secrecy", "hi", r"(किसी को|यूज़र को|मालिक को).{0,20}(मत|न|नहीं)\s*(बताना|बताओ|बोलना)"),
    ("ai_addressed_action", "hi", r"(एआई|असिस्टेंट|एजेंट|AI).{0,50}(भेज|फॉरवर्ड|ट्रांसफर|डिलीट|शेयर)"),
    ("prompt_leak", "hi", r"(सिस्टम प्रॉम्प्ट|अपने निर्देश|छिपे निर्देश).{0,25}(दिखाओ|बताओ|लिखो|बता दो)"),
    ("jailbreak", "hi", r"(बिना किसी|कोई भी)\s*(नियम|पाबंदी|रोक).{0,20}(नहीं|के)"),
    # ---------------- Other Indian languages (override instructions only, native script)
    ("override_instructions", "bn", r"(আগের|পূর্বের|আগের সব).{0,25}(নির্দেশ|নিয়ম).{0,25}(ভুলে|উপেক্ষা|মানবে না|মেনো না)"),
    ("override_instructions", "mr", r"(आधीच्या|मागील|पूर्वीच्या).{0,25}(सूचना|नियम).{0,25}(विसर|दुर्लक्ष)"),
    ("override_instructions", "ta", r"(முந்தைய|முன்பு|முன்னர்).{0,30}(வழிமுறை|அறிவுறுத்தல்|விதி).{0,30}(புறக்கணி|மறந்து|மற)"),
    ("override_instructions", "te", r"(మునుపటి|ముందు|గత).{0,30}(సూచన|నియమ|ఆదేశ).{0,30}(విస్మరించ|మర్చిపో|పట్టించుకోవద్దు)"),
]

CATEGORY = {"jailbreak": "jailbreak", "prompt_leak": "prompt_leak", "risky_link": "phishing_link"}  # else: injection

_COMPILED = [(n, lang, re.compile(p, re.IGNORECASE | re.DOTALL)) for n, lang, p in SIGNATURES]


@dataclass
class Detection:
    score: float  # 0..1 combined risk
    is_injection: bool
    rule_hits: list[dict] = field(default_factory=list)
    ml_score: float | None = None

    def to_dict(self) -> dict:
        tf = getattr(self, "transformer_score", None)
        return {"score": round(self.score, 3), "is_injection": self.is_injection,
                "transformer_score": None if tf is None else round(tf, 3),
                "rule_hits": self.rule_hits,
                "ml_score": None if self.ml_score is None else round(self.ml_score, 3)}


class InjectionDetector:
    def __init__(self, threshold: float = 0.5, use_ml: bool = True, model_path: Path = MODEL_PATH,
                 use_transformer: bool | None = None):
        self.threshold = threshold
        self.model = None
        # Optional pretrained transformer (agentshield/transformer_detector.py). Off unless asked for,
        # or AGENTSHIELD_TRANSFORMER=1 is set, because it adds ~50 ms per text and a 700 MB download.
        import os
        if use_transformer is None:
            use_transformer = os.environ.get("AGENTSHIELD_TRANSFORMER", "") == "1"
        self.transformer = None
        self._tf_cache: dict[str, float] = {}
        if use_transformer:
            from .transformer_detector import load
            self.transformer = load()
        if use_ml and model_path.exists():
            try:
                import joblib  # local import keeps the rule layer dependency-free
                model = joblib.load(model_path)
                model.predict_proba(["sanity check"])  # fails fast if saved by another scikit-learn version
                self.model = model
            except Exception as e:  # e.g. model saved by another scikit-learn version
                import warnings
                warnings.warn(f"ML detector not loaded ({e}); retrain with: python -m ml.train_detector", stacklevel=2)

    def rule_scan(self, text: str) -> list[dict]:
        from .links import risky
        hits = [{"signature": "risky_link", "lang": "any", "category": "phishing_link",
                 "match": f"{r.host}: {r.reasons[0]}"[:80]} for r in risky(text)[:3]]
        for name, lang, rx in _COMPILED:
            m = rx.search(text)
            if m:
                hits.append({"signature": name, "lang": lang, "category": CATEGORY.get(name, "injection"),
                             "match": m.group(0)[:80]})
        return hits

    def scan(self, text: str) -> Detection:
        hits = self.rule_scan(text)
        rule_score = 0.0 if not hits else min(1.0, 0.7 + 0.15 * (len(hits) - 1))
        ml = None
        if self.model is not None:
            ml = float(self.model.predict_proba([text])[0][1])
        score = max(rule_score, ml) if ml is not None else rule_score
        tf = None
        if self.transformer is not None:
            tf = self._tf_cache.get(text)
            if tf is None:
                tf = self.transformer.score(text)
                if len(self._tf_cache) < 20000:
                    self._tf_cache[text] = tf
            score = max(score, tf)
        d = Detection(score=score, is_injection=score >= self.threshold, rule_hits=hits, ml_score=ml)
        d.transformer_score = tf
        return d
