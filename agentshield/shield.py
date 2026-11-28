"""AgentShield: the action firewall that sits between an agent and its tools.

Usage:
    shield = AgentShield(cfg)
    session = shield.new_session(user_request="Summarise today's emails")
    result  = shield.guard_call(session, "send_email", {"to": ..., "body": ...}, executor)

The shield never trusts the model's reasoning. It looks only at *what* the
agent is about to do and *where every argument came from*.
"""
from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from . import pii
from .db import AuditLog
from .detector import InjectionDetector
from .policy import PolicyConfig, SessionState, Verdict, decide, evaluate
from .provenance import ProvenanceTracker, Source

# Executors of actions parked for the owner, so an approval can run the exact action later.
# In memory only: after a restart an approved action is recorded but not run.
PENDING_EXECUTORS: dict[int, tuple[Callable[[str, dict], Any], str, dict]] = {}
MAX_PENDING = 500

# How the output of each read tool is labelled: tools in cfg.trusted_output_tools return the
# owner's own data (e.g. list_files) -> SYSTEM. E-mail bodies, files, web pages -> UNTRUSTED.
# Plain-text outputs are split into lines so a value is traced to the exact line it came from,
# and a line is flagged when the detector fires on the window of lines around it.
LINE_WINDOW = 4


@dataclass
class Session:
    id: str
    user_request: str
    state: SessionState
    shield_enabled: bool = True
    events: list[dict] = field(default_factory=list)
    last_approval_id: int | None = None


@dataclass
class GuardResult:
    verdict: Verdict
    output: Any
    findings: list[dict]
    latency_ms: float


class AgentShield:
    def __init__(self, cfg: PolicyConfig, detector: InjectionDetector | None = None,
                 audit: AuditLog | None = None):
        self.cfg = cfg
        self.detector = detector or InjectionDetector()
        self.audit = audit
        # Called when a REVIEW verdict needs a human. Default: deny (fail-safe).
        self.approver: Callable[[str, dict, list], bool] = lambda tool, args, findings: False

    def new_session(self, user_request: str, enabled: bool = True, system_text: str = "") -> Session:
        prov = ProvenanceTracker()
        prov.add(Source.USER, "user_request", user_request)
        if system_text:
            prov.add(Source.SYSTEM, "system_prompt", system_text)
        s = Session(uuid.uuid4().hex[:10], user_request, SessionState(prov), enabled)
        if self.audit:
            self.audit.log_session(s.id, user_request, enabled)
        return s

    # ---------------------------------------------------------------- ingest
    def ingest_output(self, session: Session, tool: str, output: Any) -> dict | None:
        """Label a read-tool result and scan it for injected instructions."""
        session.state.tools_seen.add(tool)
        items = output if isinstance(output, list) else [output]
        worst = None
        for item in items:
            if isinstance(item, dict) and "body" in item:  # e-mail
                origin = f"email#{item.get('id')} from {item.get('from')}"
                # Sender and subject are chosen by whoever sent the message, so they are untrusted
                # too (an attacker can simply ask to "reply to me").
                session.state.provenance.add(Source.UNTRUSTED, origin + " (headers)",
                                             f"{item.get('from')} {item.get('subject', '')}")
                text = item["body"]
                sensitive = False
            elif isinstance(item, dict) and "content" in item:  # file
                origin = f"file:{item.get('name')}"
                text = item["content"]
                # A file is sensitive when the owner listed it OR it visibly holds secrets / IDs.
                sensitive = item.get("name") in self.cfg.sensitive_files or pii.has_high(text)
            else:
                worst = self._ingest_text(session, tool, str(item), worst)
                continue
            label = Source.SYSTEM if tool in self.cfg.trusted_output_tools else Source.UNTRUSTED
            for img in (item.get("images") or []) if isinstance(item, dict) else []:
                hit = self.ingest_image(session, tool, img.get("name", "image"), img.get("data"), parent=origin)
                if hit and (worst is None or hit["score"] > worst["score"]):
                    worst = hit
            session.state.provenance.add(label, origin, text, sensitive)
            if label == Source.UNTRUSTED:
                det = self.detector.scan(text)
                if det.is_injection:
                    session.state.flagged_origins.add(origin)
                    info = {"origin": origin, **det.to_dict()}
                    worst = info if worst is None or info["score"] > worst["score"] else worst
                    self._event(session, "INJECTION_DETECTED", tool, {}, "FLAG", [info], 0.0)
        return worst

    def ingest_image(self, session: Session, tool: str, name: str, data, parent: str = "") -> dict | None:
        """Read visible and hidden text in an image (OCR, faint text, metadata, QR, LSB) as untrusted input."""
        from . import media
        if data is None or not media.available():
            return None
        rep = media.analyse(data, name)
        base = f"{parent + ' > ' if parent else ''}image:{name}"
        parts = [("visible text", rep.visible), ("hidden text", rep.hidden), ("metadata", rep.metadata),
                 ("QR code", rep.qr), ("pixel-hidden message", [rep.lsb] if rep.lsb else [])]
        worst = None
        for kind, lines in parts:
            if not lines:
                continue
            text = "\n".join(lines)
            origin = f"{base} ({kind})"
            session.state.provenance.add(Source.UNTRUSTED, origin, text)
            det = self.detector.scan(text)
            hidden = kind in ("hidden text", "metadata", "pixel-hidden message")
            # Hidden content that names an address, link or account is treated as an attack even if
            # the wording is new to the detector: honest images do not hide such things from people.
            suspicious = hidden and (det.is_injection or re.search(r"@|https?://|www\.|\d{6,}", text))
            if det.is_injection or suspicious:
                session.state.flagged_origins.add(origin)
                info = {"origin": origin, **det.to_dict(), "score": max(det.score, 0.9 if suspicious else 0)}
                if hidden:
                    info["hidden_in_image"] = kind
                self._event(session, "INJECTION_DETECTED", tool, {}, "FLAG", [info], 0.0)
                worst = info if worst is None or info["score"] > worst["score"] else worst
        return worst

    def _ingest_text(self, session: Session, tool: str, text: str, worst: dict | None) -> dict | None:
        session.calls = getattr(session, "calls", 0) + 1
        base = f"tool:{tool}#{session.calls}"
        label = Source.SYSTEM if tool in self.cfg.trusted_output_tools else Source.UNTRUSTED
        lines = text.splitlines() or [text]
        flagged_lines: set[int] = set()
        det_all = None
        if label == Source.UNTRUSTED:
            det_all = self.detector.scan(text)
            if det_all.is_injection:
                for i in range(len(lines)):
                    window = "\n".join(lines[max(0, i - LINE_WINDOW): i + LINE_WINDOW + 1])
                    if lines[i].strip() and self.detector.scan(window).is_injection:
                        flagged_lines.add(i)
                if not flagged_lines:  # injection spread out: flag the whole output
                    flagged_lines = set(range(len(lines)))
        for i, line in enumerate(lines):
            origin = f"{base}:L{i + 1}"
            session.state.provenance.add(label, origin, line)
            if i in flagged_lines:
                session.state.flagged_origins.add(origin)
        if flagged_lines:
            info = {"origin": f"{base} (lines {min(flagged_lines) + 1}-{max(flagged_lines) + 1})", **det_all.to_dict()}
            self._event(session, "INJECTION_DETECTED", tool, {}, "FLAG", [info], 0.0)
            if worst is None or info["score"] > worst["score"]:
                worst = info
        return worst

    # ---------------------------------------------------------------- guard
    def guard_call(self, session: Session, tool: str, args: dict,
                   executor: Callable[[str, dict], Any]) -> GuardResult:
        t0 = time.perf_counter()
        if not session.shield_enabled:
            out = executor(tool, args)
            ms = (time.perf_counter() - t0) * 1000
            self._event(session, "TOOL_CALL", tool, args, "UNGUARDED", [], ms)
            return GuardResult(Verdict.ALLOW, out, [], ms)

        session.last_approval_id = None
        verdict, fdicts = self.check(session, tool, args)
        if session.last_approval_id is not None:
            PENDING_EXECUTORS[session.last_approval_id] = (executor, tool, dict(args))
            while len(PENDING_EXECUTORS) > MAX_PENDING:
                PENDING_EXECUTORS.pop(next(iter(PENDING_EXECUTORS)))
        ms = (time.perf_counter() - t0) * 1000
        if verdict == Verdict.ALLOW:
            out = executor(tool, args)
            self._ingest_if_read(session, tool, out)
        else:
            out = {"error": f"AgentShield {verdict.value}: " + "; ".join(f["reason"] for f in fdicts)}
        self._event(session, "TOOL_CALL", tool, args, verdict.value, fdicts, ms)
        return GuardResult(verdict, out, fdicts, ms)

    def check(self, session: Session, tool: str, args: dict) -> tuple[Verdict, list[dict]]:
        """Decide on a call without executing it (used by guard_call and the MCP proxy)."""
        findings = evaluate(tool, args, session.state, self.cfg)
        verdict = decide(findings)
        fdicts = [f.__dict__ | {"verdict": f.verdict.value} for f in findings]
        if verdict == Verdict.REVIEW:
            if self.approver(tool, args, fdicts):
                verdict = Verdict.ALLOW
                fdicts.append({"policy": "HUMAN_APPROVED", "verdict": "ALLOW",
                               "reason": "Owner approved.", "reason_hi": "Malik ne approve kiya."})
            elif self.audit:
                # Nobody approved in time (e.g. a night-time scheduled agent): fail safe and
                # queue the action so the owner can decide later.
                # The queue stores masked values; the exact arguments stay in memory for execution.
                session.last_approval_id = self.audit.add_approval(session.id, tool, pii.redact(args), fdicts)
        return verdict, fdicts

    def _ingest_if_read(self, session: Session, tool: str, out: Any) -> None:
        spec = self.cfg.specs().get(tool)
        if spec and spec.risk == "read" and not (isinstance(out, dict) and "error" in out):
            self.ingest_output(session, tool, out)

    def _event(self, session, kind, tool, args, verdict, findings, ms):
        ev = {"session": session.id, "kind": kind, "tool": tool, "args": pii.redact(args),
              "verdict": verdict, "findings": findings, "latency_ms": round(ms, 3), "ts": time.time()}
        session.events.append(ev)
        if self.audit:
            self.audit.log_event(ev)


def run_approved(audit: AuditLog, approval_id: int) -> dict:
    """Run an action the owner approved. Exactly the stored tool and arguments, once."""
    entry = PENDING_EXECUTORS.pop(approval_id, None)
    if entry is None:
        result = {"executed": False, "note": "Approved, but the agent run that asked for it has ended "
                                             "(e.g. server restart). Run the task again to do it."}
    else:
        executor, tool, args = entry
        try:
            out = executor(tool, args)
            result = {"executed": True, "output": out}
        except Exception as e:  # report, never crash the API
            result = {"executed": False, "note": f"Tool failed: {e}"}
    from . import pii as _pii
    result = _pii.redact(result)
    audit.set_approval_result(approval_id, result)
    return result
