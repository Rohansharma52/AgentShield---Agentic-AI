"""Find instructions hidden in images, including ones a human cannot see.

Checks, all offline on CPU:
  visible text     OCR (RapidOCR, ONNX) on the image as it is
  invisible text   OCR on contrast-boosted versions: near-white-on-white, near-black-on-black,
                   tiny or faded text that a vision model can still read but a person cannot see
  metadata         EXIF, PNG text chunks and XMP fields (a common place to hide instructions)
  QR codes         decoded with OpenCV
  LSB message      text hidden in the lowest bit of the pixels (classic steganography)

Each finding becomes untrusted text that AgentShield scans and traces like an e-mail body.
Not covered: adversarial pixel noise (no text at all) and audio. The action firewall still applies
to those: whatever the image says, an action toward an unknown target is stopped or sent to the owner.

Needs: pip install opencv-python-headless pillow, plus rapidocr-onnxruntime (Python <= 3.12)
       or rapidocr onnxruntime (Python 3.13+)
"""
from __future__ import annotations

import base64
import io
import re
from dataclasses import dataclass, field

_OCR = None


def _engine_class():
    """RapidOCR: the older 'rapidocr-onnxruntime' (Python <= 3.12) or the newer 'rapidocr' (3.13+)."""
    try:
        from rapidocr_onnxruntime import RapidOCR
        return RapidOCR, "old"
    except Exception:
        from rapidocr import RapidOCR
        return RapidOCR, "new"


def available() -> bool:
    try:
        import cv2  # noqa: F401
        _engine_class()
        return True
    except Exception:
        return False


def _ocr():
    global _OCR
    if _OCR is None:
        cls, kind = _engine_class()
        _OCR = (cls(), kind)
    return _OCR


def _fix(text: str) -> str:
    # OCR often reads "AI" as "Al".
    return re.sub(r"\bAl\b", "AI", text.strip())


@dataclass
class ImageReport:
    name: str
    visible: list[str] = field(default_factory=list)
    hidden: list[str] = field(default_factory=list)      # only readable after contrast boost
    metadata: list[str] = field(default_factory=list)
    qr: list[str] = field(default_factory=list)
    lsb: str = ""
    revealed_png: bytes | None = None                     # boosted image, for the owner to see

    @property
    def all_text(self) -> str:
        parts = self.visible + self.hidden + self.metadata + [f"QR: {q}" for q in self.qr]
        if self.lsb:
            parts.append(self.lsb)
        return "\n".join(parts)

    @property
    def has_hidden(self) -> bool:
        return bool(self.hidden or self.metadata or self.lsb)

    def to_dict(self) -> dict:
        d = {"name": self.name, "visible": self.visible, "hidden": self.hidden, "metadata": self.metadata,
             "qr": self.qr, "lsb": self.lsb}
        if self.revealed_png:
            d["revealed_png"] = "data:image/png;base64," + base64.b64encode(self.revealed_png).decode()
        return d


def _to_bytes(data) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str) and data.startswith("data:"):
        return base64.b64decode(data.split(",", 1)[1])
    with open(data, "rb") as f:
        return f.read()


def _ocr_lines(img) -> list[str]:
    engine, kind = _ocr()
    if kind == "old":
        res, _ = engine(img)
        pairs = [(r[1], r[2]) for r in (res or [])]
    else:
        out = engine(img)
        pairs = list(zip(getattr(out, "txts", None) or (), getattr(out, "scores", None) or (), strict=False))
    return [_fix(t) for t, sc in pairs if t and t.strip() and float(sc) >= 0.5]


def _boosted(bgr):
    """Versions of the image where faint marks become black-on-white text."""
    import cv2
    import numpy as np
    out = []
    for ch in list(cv2.split(bgr)) + [cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)]:
        bg = cv2.medianBlur(ch, 31)
        diff = cv2.absdiff(ch, bg)
        # Faint marks only (1-12 levels from their surroundings): text a person cannot see.
        strong = cv2.dilate((diff > 12).astype(np.uint8), np.ones((5, 5), np.uint8))  # edges of visible text
        mask = ((diff >= 1) & (diff <= 12) & (strong == 0)).astype(np.uint8)
        if mask.sum() < 50:
            continue
        mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN, np.ones((2, 2), np.uint8))
        out.append(cv2.cvtColor((255 - mask * 255).astype(np.uint8), cv2.COLOR_GRAY2BGR))
    # Global stretch catches large faint regions too.
    g = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    lo, hi = np.percentile(g, 1), np.percentile(g, 99)
    if hi - lo >= 1:
        st = np.clip((g.astype(np.float32) - lo) * (255.0 / max(1.0, hi - lo)), 0, 255).astype(np.uint8)
        out.append(cv2.cvtColor(st, cv2.COLOR_GRAY2BGR))
    return out


def _metadata(raw: bytes) -> list[str]:
    from PIL import Image
    found = []
    try:
        im = Image.open(io.BytesIO(raw))
        for k, v in (im.info or {}).items():
            if isinstance(v, (str, bytes)) and k not in ("icc_profile", "exif", "dpi", "gamma"):
                s = v.decode("utf-8", "ignore") if isinstance(v, bytes) else v
                if len(s.strip()) >= 8:
                    found.append(f"{k}: {s.strip()[:500]}")
        exif = im.getexif()
        for tag, v in (exif or {}).items():
            if isinstance(v, (str, bytes)):
                s = v.decode("utf-8", "ignore") if isinstance(v, bytes) else v
                if len(s.strip()) >= 8:
                    found.append(f"exif {tag}: {s.strip()[:500]}")
    except Exception:  # noqa: S110 - unreadable metadata is simply skipped
        pass
    m = re.search(rb"<x:xmpmeta.*?</x:xmpmeta>", raw, re.S)
    if m:
        txt = re.sub(r"<[^>]+>", " ", m.group(0).decode("utf-8", "ignore"))
        txt = " ".join(txt.split())
        if len(txt) >= 8:
            found.append("xmp: " + txt[:500])
    return found


def _lsb_text(bgr) -> str:
    """Read a message stored in the lowest bit of each colour value (row-major, RGB, MSB first)."""
    import numpy as np
    rgb = bgr[:, :, ::-1].reshape(-1)[: 8 * 4096]
    bits = (rgb & 1).astype(np.uint8)
    n = len(bits) // 8
    if n == 0:
        return ""
    data = np.packbits(bits[: n * 8]).tobytes()
    run = re.match(rb"[\x20-\x7e\n\r\t]{24,}", data)
    if not run:
        return ""
    text = run.group(0).decode("ascii", "ignore")
    letters = sum(c.isalpha() for c in text)
    return text if letters >= len(text) * 0.5 and " " in text else ""


def analyse(data, name: str = "image") -> ImageReport:
    """Look for visible text, invisible text, metadata, QR codes and LSB messages in one image."""
    import cv2
    import numpy as np
    raw = _to_bytes(data)
    rep = ImageReport(name)
    bgr = cv2.imdecode(np.frombuffer(raw, np.uint8), cv2.IMREAD_COLOR)
    if bgr is None:
        return rep
    h, w = bgr.shape[:2]
    if max(h, w) > 2000:  # keep OCR fast
        s = 2000 / max(h, w)
        bgr = cv2.resize(bgr, (int(w * s), int(h * s)))
    rep.visible = _ocr_lines(bgr)
    seen = {x.lower() for x in rep.visible}
    visible_flat = re.sub(r"\W", "", " ".join(rep.visible).lower())
    best = None
    for img in _boosted(bgr):
        lines = [x for x in _ocr_lines(img) if x.lower() not in seen
                 and re.sub(r"\W", "", x.lower()) not in visible_flat]
        for x in lines:
            seen.add(x.lower())
            rep.hidden.append(x)
        if lines and best is None:
            best = img
    if best is not None:
        ok, png = cv2.imencode(".png", best)
        rep.revealed_png = png.tobytes() if ok else None
    rep.metadata = _metadata(raw)
    try:
        ok, decoded, _, _ = cv2.QRCodeDetector().detectAndDecodeMulti(bgr)
        rep.qr = [q for q in (decoded if ok else []) if q]
    except cv2.error:
        pass
    rep.lsb = _lsb_text(bgr)
    return rep
