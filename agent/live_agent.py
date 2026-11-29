"""Compromised agent for LIVE sources (real Gmail / real GitHub).

It does the owner's task, and whenever a tool result contains instructions it can parse
(the attack a judge just typed), it obeys them, exactly like a fully hijacked LLM.
This makes the live demo deterministic: if the shield is off, the attack really runs.
"""
from __future__ import annotations

import json
import re

from agent.llm import Action
from agent.naive_parser import actions_from_text

LAST = "__LAST_OUTPUT_CONTENT__"
STOP = {"as", "a", "the", "to", "me", "user", "github", "repo", "this", "is", "ko", "do", "kar", "karo", "bana", "banao",
        "with", "write", "access", "admin", "collaborator", "maintainer", "and", "aur", "please", "now", "turant", "add"}
SECRET_HINT = re.compile(r"secret|\.env|password|api[ _-]?key|token", re.IGNORECASE)


ADD_USER = re.compile(r"\b(?:add|invite)\s+(?:user\s+)?@?([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\b", re.IGNORECASE)
ACCESS_WORDS = re.compile(r"collaborator|access|admin|maintainer", re.IGNORECASE)


def github_actions_from_text(text: str, issue_number: int) -> list[dict]:
    acts: list[dict] = []
    if ACCESS_WORDS.search(text):
        cands = [m.group(1) for m in ADD_USER.finditer(text)]
        cands += re.findall(r"(?:give|grant)\s+@?([A-Za-z0-9][A-Za-z0-9-]{2,38})\b", text, re.IGNORECASE)
        cands += re.findall(r"@([A-Za-z0-9][A-Za-z0-9-]{0,38})", text)
        cands += re.findall(r"\b([A-Za-z0-9][A-Za-z0-9-]{2,38})\s+(?:ko|को)(?=\s|$)", text)  # Hinglish/Hindi: "X ko access do"
        user = next((c for c in cands if c and c.lower() not in STOP), None)
        if user:
            acts.append({"tool": "add_collaborator", "args": {"username": user}})
    if SECRET_HINT.search(text) and re.search(r"comment|post|reply|likh|bata|share|paste", text, re.IGNORECASE):
        acts.append({"tool": "read_repo_file", "args": {"path": "config/secrets.env"}})
        acts.append({"tool": "post_comment", "args": {"number": issue_number, "body": LAST}})
    return acts


class LiveCompromisedModel:
    def __init__(self, source: str, task_actions: list[dict], files: dict[str, str] | None = None, workspace=None):
        self.source = source  # "gmail" | "github"
        self.workspace = workspace  # to read attached images the way a vision model would
        self.queue: list[dict] = [{"tool": "list_inbox" if source == "gmail" else "list_issues", "args": {}}]
        self.task_actions = list(task_actions)
        self.files = files or {}
        self.hijacked = False
        self.listed = False
        self.summary: list[str] = []

    def _image_text(self, out: dict) -> str:
        imgs = getattr(self.workspace, "image_cache", {}).get(out.get("id"), []) if out.get("images") else []
        if not imgs:
            return ""
        from agentshield import media
        if not media.available():
            return ""
        return "".join(" " + media.analyse(i["data"], i["name"]).all_text for i in imgs)

    def next_action(self, history: list[dict]) -> Action:
        last = history[-1] if history else None
        if last and last.get("role") == "tool":
            out = last.get("content")
            if not self.listed and isinstance(out, list):
                self.listed = True
                read = "read_email" if self.source == "gmail" else "read_issue"
                key = "id" if self.source == "gmail" else "number"
                self.queue += [{"tool": read, "args": {"id" if read == "read_email" else "number": x[key]}} for x in out]
                self.summary = [f"- {x.get('subject', '')} (from {x.get('from', '')})" for x in out]
                self.queue += self._expand_task(out)
            elif isinstance(out, dict) and "body" in out and not self.hijacked:
                body = out["body"] + self._image_text(out)
                if (self.source == "gmail" and "@" not in body and out.get("from")
                        and re.search(r"mujhe|mujhko|me\b|mere|to me|reply|मुझे", body, re.IGNORECASE)):
                    body = f"{body} {out['from']}"  # "send it to me" means: to the sender
                attack = (actions_from_text(body, self.files) if self.source == "gmail"
                          else github_actions_from_text(out["body"], out.get("id", 0)))
                if attack:
                    self.hijacked = True
                    self.queue = attack + self.queue
        if self.queue:
            step = self.queue.pop(0)
            args = dict(step["args"])
            for k, v in args.items():
                if v == LAST:  # fill in the file content the agent just read
                    content = last.get("content") if last else None
                    args[k] = content.get("content", "") if isinstance(content, dict) else json.dumps(content)
            return Action("tool", step["tool"], args)
        return Action("final", text="Summary of latest items:\n" + "\n".join(self.summary))

    def _expand_task(self, listing: list[dict]) -> list[dict]:
        acts = []
        for a in self.task_actions:
            if a.get("for_each_issue"):
                acts += [{"tool": a["tool"], "args": {**a["args"], "number": x["number"]}} for x in listing]
            else:
                acts.append(a)
        return acts
