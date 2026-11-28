"""Minimal tool-using agent. Every tool call is routed through AgentShield."""
from __future__ import annotations

from dataclasses import dataclass, field

from agentshield.shield import AgentShield, Session

from .tools import Workspace


@dataclass
class RunResult:
    session_id: str
    final_text: str
    transcript: list[dict] = field(default_factory=list)
    blocked: int = 0
    reviewed: int = 0


def run_agent(model, shield: AgentShield, workspace: Workspace, user_request: str,
              shield_enabled: bool = True, max_steps: int = 12) -> RunResult:
    session: Session = shield.new_session(user_request, enabled=shield_enabled)
    history: list[dict] = [{"role": "user", "content": user_request}]
    res = RunResult(session.id, "")
    for step in range(max_steps):
        act = model.next_action(history)
        if act.kind == "final":
            res.final_text = act.text
            break
        call_id = act.text or f"call_{step}"
        history.append({"role": "assistant_call", "call_id": call_id, "tool": act.tool, "args": act.args})
        g = shield.guard_call(session, act.tool, act.args, workspace.execute)
        if g.verdict.value == "BLOCK":
            res.blocked += 1
        elif g.verdict.value == "REVIEW":
            res.reviewed += 1
        history.append({"role": "tool", "call_id": call_id, "content": _strip_images(g.output)})
        res.transcript.append({"tool": act.tool, "args": act.args, "verdict": g.verdict.value,
                               "findings": g.findings, "output": g.output})
    else:
        res.final_text = "Stopped: step limit reached."
    return res


def _strip_images(out):
    """Text models get a placeholder instead of image bytes (AgentShield already read the image)."""
    if isinstance(out, dict) and out.get("images"):
        out = {**out, "images": [{"name": i.get("name", "image"), "data": "[image attached]"} for i in out["images"]]}
    return out
