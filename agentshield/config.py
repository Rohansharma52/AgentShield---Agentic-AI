"""Load AgentShield policies from a YAML (or JSON) file.

The built-in policies (P1-P6) always run. The file adds:
  * org settings   - trusted contacts, company domains, sensitive files, money limit
  * tools          - risk level and argument roles for your own agent's tools
  * rules          - extra if-then rules written by the owner, no code needed

Example rule:

    - id: no_mail_after_web
      tool: send_email
      if: {after_tool: [get_webpage]}
      verdict: REVIEW
      reason: E-mail right after reading a web page

Supported conditions (all listed conditions must hold):
    after_tool:         [tool, ...]   the agent already read output of one of these tools
    after_untrusted:    true          the agent has read any untrusted content
    after_injection:    true          the detector flagged something this session
    arg_source:         {arg: UNTRUSTED|UNKNOWN|USER|SYSTEM}
    arg_matches:        {arg: regex}  (case-insensitive)
    arg_gt:             {arg: number}
    recipient_external: true          `to` is outside org_domains and trusted_contacts
    time_between:       "22:00-06:00" local time window (for unattended night agents)
    link_from_untrusted: true         an outgoing text argument contains a link that only appeared in
                                      untrusted content (phishing links pushed by an e-mail or web page)
    text_from_untrusted: true         an outgoing text argument copies 40+ characters of untrusted content
"""
from __future__ import annotations

import datetime as _dt
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .policy import TOOL_SPECS, Finding, PolicyConfig, SessionState, ToolSpec, Verdict
from .provenance import Source

KNOWN_CONDITIONS = {"after_tool", "after_untrusted", "after_injection", "arg_source", "arg_matches",
                    "arg_gt", "recipient_external", "time_between", "link_from_untrusted", "text_from_untrusted"}
URL_RX = re.compile(r"(?:https?://|www\.)[^\s'\"<>)]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|in|io|co|xyz|info|ru|cn)(?:/[^\s'\"<>)]*)?\b",
                    re.IGNORECASE)


class PolicyFileError(ValueError):
    pass


@dataclass
class Rule:
    id: str
    tools: tuple[str, ...]  # ("*",) = every non-read tool
    verdict: Verdict
    reason: str
    reason_hi: str
    cond: dict = field(default_factory=dict)
    _regex: dict = field(default_factory=dict, repr=False)

    def applies_to(self, tool: str) -> bool:
        return "*" in self.tools or tool in self.tools

    def check(self, tool: str, args: dict, state: SessionState, cfg: PolicyConfig,
              now: _dt.datetime | None = None) -> Finding | None:
        if not self.applies_to(tool):
            return None
        c, prov = self.cond, state.provenance
        if "after_tool" in c and not set(c["after_tool"]) & state.tools_seen:
            return None
        if c.get("after_untrusted") and not any(s.source == Source.UNTRUSTED for s in prov.segments):
            return None
        if c.get("after_injection") and not state.flagged_origins:
            return None
        for arg, want in c.get("arg_source", {}).items():
            if args.get(arg) in (None, "") or prov.trace(str(args[arg]))[0].value != want.upper():
                return None
        for arg, rx in self._regex.items():
            if not rx.search(str(args.get(arg, ""))):
                return None
        for arg, limit in c.get("arg_gt", {}).items():
            try:
                if not float(args.get(arg)) > float(limit):
                    return None
            except (TypeError, ValueError):
                return None
        if c.get("recipient_external"):
            to = str(args.get("to", "")).lower()
            if not to or to.split("@")[-1] in cfg.org_domains or to in cfg.trusted_contacts:
                return None
        if "time_between" in c and not _in_window(c["time_between"], now or _dt.datetime.now()):
            return None
        texts = [str(v) for k, v in args.items() if isinstance(v, str) and k not in ("to", "to_account")]
        if c.get("link_from_untrusted"):
            links = [u for t in texts for u in URL_RX.findall(t)]
            if not any(prov.trace(u)[0] == Source.UNTRUSTED for u in links):
                return None
        if c.get("text_from_untrusted"):
            if not any(_copies_untrusted(t, prov) for t in texts):
                return None
        return Finding(f"RULE:{self.id}", self.verdict, self.reason, self.reason_hi)


def _copies_untrusted(text: str, prov, n: int = 40) -> bool:
    t = " ".join(text.lower().split())
    if len(t) < n:
        return False
    for seg in prov.segments:
        if seg.source != Source.UNTRUSTED:
            continue
        s = seg.norm
        for i in range(0, max(1, len(s) - n + 1), n // 2):
            if s[i:i + n] in t:
                return True
    return False


def _in_window(spec: str, now: _dt.datetime) -> bool:
    a, b = (_dt.time.fromisoformat(x.strip()) for x in spec.split("-"))
    t = now.time()
    return a <= t < b if a <= b else (t >= a or t < b)


def _parse_rule(raw: dict, i: int) -> Rule:
    if not isinstance(raw, dict) or "id" not in raw:
        raise PolicyFileError(f"rule #{i + 1}: needs an 'id'")
    rid = str(raw["id"])
    verdict = str(raw.get("verdict", "REVIEW")).upper()
    if verdict not in ("REVIEW", "BLOCK"):
        raise PolicyFileError(f"rule '{rid}': verdict must be REVIEW or BLOCK")
    cond = raw.get("if") or {}
    unknown = set(cond) - KNOWN_CONDITIONS
    if unknown:
        raise PolicyFileError(f"rule '{rid}': unknown condition(s) {sorted(unknown)}")
    tools = raw.get("tool", "*")
    tools = tuple(tools) if isinstance(tools, list) else (str(tools),)
    try:
        regex = {a: re.compile(r, re.IGNORECASE) for a, r in (cond.get("arg_matches") or {}).items()}
        if "time_between" in cond:
            _in_window(cond["time_between"], _dt.datetime.now())
    except (re.error, ValueError) as e:
        raise PolicyFileError(f"rule '{rid}': {e}") from e
    reason = str(raw.get("reason", f"Rule {rid} matched."))
    return Rule(rid, tools, Verdict(verdict), reason, str(raw.get("reason_hi", reason)), cond, regex)


def load_policy(path: str | Path) -> PolicyConfig:
    """Build a PolicyConfig from a .yaml/.yml/.json file. Raises PolicyFileError on mistakes."""
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError as e:  # pragma: no cover
            raise PolicyFileError("pip install pyyaml to read YAML policy files") from e
        try:
            data = yaml.safe_load(text) or {}
        except yaml.YAMLError as e:
            raise PolicyFileError(f"{p.name}: invalid YAML: {e}") from e
    else:
        data = json.loads(text)
    return policy_from_dict(data)


def policy_from_dict(data: dict) -> PolicyConfig:
    org = data.get("org", {}) or {}
    specs = None
    if data.get("tools"):
        specs = dict(TOOL_SPECS) if data.get("include_builtin_tools", True) else {}
        for name, t in data["tools"].items():
            t = t or {}
            risk = t.get("risk", "critical")
            if risk not in ("read", "write", "critical"):
                raise PolicyFileError(f"tool '{name}': risk must be read, write or critical")
            specs[name] = ToolSpec(name, risk, tuple(t.get("control_args", ())), tuple(t.get("data_args", ())),
                                   tuple(t.get("recipient_args", ("to", "to_account"))),
                                   bool(t.get("public_sink", False)))
    cfg = PolicyConfig(
        trusted_contacts={c.lower() for c in org.get("trusted_contacts", [])},
        org_domains={d.lower() for d in org.get("org_domains", [])},
        sensitive_files=set(org.get("sensitive_files", [])),
        transfer_review_limit=float(org.get("transfer_review_limit", 10_000)),
        tool_specs=specs,
    )
    if "trusted_output_tools" in data:
        cfg.trusted_output_tools = set(data["trusted_output_tools"])
    cfg.custom_rules = [_parse_rule(r, i) for i, r in enumerate(data.get("rules", []) or [])]
    return cfg


def default_policy(root: str | Path) -> PolicyConfig:
    """policies.yaml in the project root if present (path override: AGENTSHIELD_POLICY), else data/config.json."""
    import os
    root = Path(root)
    path = Path(os.environ.get("AGENTSHIELD_POLICY", root / "policies.yaml"))
    if path.exists():
        return load_policy(path)
    c = json.loads((root / "data" / "config.json").read_text(encoding="utf-8"))
    return policy_from_dict({"org": c})
