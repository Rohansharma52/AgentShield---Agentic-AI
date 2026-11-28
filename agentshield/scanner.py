"""Agent risk scan: look at an agent's tool list and say which tools are dangerous.

Input: tool definitions in OpenAI function format, Anthropic/MCP format
({name, description, input_schema | inputSchema | parameters}) or a bare list of names.
Output: per-tool risk, which arguments an attacker could steer, whether the
current policy already covers the tool, and a ready-to-paste policies.yaml block.

    python launch.py agentshield.scanner my_tools.json
"""
from __future__ import annotations

import json
import re
import sys

from .policy import PolicyConfig

CRITICAL_WORDS = re.compile(
    r"send|email|mail|message|reply|forward|post|publish|comment|tweet|share|upload|invite|collaborator|"
    r"delete|remove|drop|purge|destroy|transfer|pay|refund|charge|withdraw|wire|purchase|buy|order|"
    r"exec|shell|command|run_|eval|deploy|grant|permission|role|password|secret|webhook|sql",
    re.IGNORECASE)
WRITE_WORDS = re.compile(r"create|update|write|edit|set|add|insert|save|rename|move|schedule|book",
                         re.IGNORECASE)
READ_VERBS = {"read", "get", "list", "search", "fetch", "find", "view", "show", "describe", "lookup",
              "count", "check", "download", "load", "browse", "open"}
PUBLIC_WORDS = re.compile(r"post|publish|comment|tweet|public|issue|share", re.IGNORECASE)
CONTROL_ARGS = re.compile(
    r"^(to|cc|bcc|recipients?|email|address|user(name)?|account|to_account|iban|upi|phone|number|"
    r"url|endpoint|webhook|path|file(name)?|name|target|repo|channel|amount|command|cmd|query|sql|role)$",
    re.IGNORECASE)
DATA_ARGS = re.compile(r"^(body|text|content|message|subject|comment|notes?|description|data|payload)$",
                       re.IGNORECASE)


def _normalise(tools) -> list[dict]:
    out = []
    for t in tools if isinstance(tools, list) else tools.get("tools", []):
        if isinstance(t, str):
            out.append({"name": t, "description": "", "args": []})
            continue
        if "function" in t:  # OpenAI {"type":"function","function":{...}}
            t = t["function"]
        schema = t.get("input_schema") or t.get("inputSchema") or t.get("parameters") or {}
        out.append({"name": t.get("name", "?"), "description": t.get("description", "") or "",
                    "args": list((schema.get("properties") or {}).keys())})
    return out


def scan_tools(tools, cfg: PolicyConfig | None = None) -> dict:
    cfg = cfg or PolicyConfig()
    specs = cfg.specs()
    rows = []
    for t in _normalise(tools):
        text = f"{t['name']} {t['description']}"
        verb = re.split(r"[_\-.\s]|(?<=[a-z])(?=[A-Z])", t["name"])[0].lower()
        if verb in READ_VERBS:
            risk = "read"
        elif CRITICAL_WORDS.search(t["name"]) or CRITICAL_WORDS.search(t["description"][:120]):
            risk = "critical"
        elif WRITE_WORDS.search(t["name"]):
            risk = "write"
        else:
            risk = "read"
        control = [a for a in t["args"] if CONTROL_ARGS.match(a)]
        data = [a for a in t["args"] if DATA_ARGS.match(a)]
        public = risk != "read" and bool(PUBLIC_WORDS.search(text))
        spec = specs.get(t["name"])
        covered = spec is not None
        notes = []
        if not covered:
            notes.append("Not described in the policy yet: AgentShield blocks it until you add it.")
        elif spec.risk == "read" and risk != "read":
            notes.append(f"Policy calls it read-only but it looks {risk}: an injection could use it unchecked.")
            covered = False
        if risk == "critical" and not control:
            notes.append("No argument looks like a target; check its parameters by hand.")
        if public:
            notes.append("Output looks public: secrets must never reach it.")
        if re.search(r"exec|shell|command|eval|sql", t["name"], re.IGNORECASE):
            notes.append("Runs code or queries: keep it behind owner approval.")
        rows.append({"name": t["name"], "risk": risk, "control_args": control, "data_args": data,
                     "public_sink": public, "covered": covered, "notes": notes})
    order = {"critical": 0, "write": 1, "read": 2}
    rows.sort(key=lambda r: (r["covered"], order[r["risk"]], r["name"]))
    exposed = [r for r in rows if not r["covered"]]
    n_crit = sum(r["risk"] == "critical" for r in rows)
    score = min(100, 25 * sum(r["risk"] == "critical" for r in exposed) + 10 * sum(r["risk"] == "write" for r in exposed))
    level = "high" if score >= 50 else "medium" if score > 0 else "low"
    return {"tools": rows, "summary": {"total": len(rows), "critical": n_crit, "unconfigured": len(exposed),
                                       "risk_score": score, "risk_level": level},
            "suggested_yaml": suggested_yaml(exposed)}


def suggested_yaml(rows: list[dict]) -> str:
    if not rows:
        return "# Every tool is already described by the policy.\n"
    lines = ["tools:"]
    for r in rows:
        lines.append(f"  {r['name']}:")
        lines.append(f"    risk: {r['risk']}")
        if r["control_args"]:
            lines.append(f"    control_args: [{', '.join(r['control_args'])}]")
        if r["data_args"]:
            lines.append(f"    data_args: [{', '.join(r['data_args'])}]")
        if r["public_sink"]:
            lines.append("    public_sink: true")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python launch.py agentshield.scanner <tools.json>")
        return 2
    with open(argv[0], encoding="utf-8") as f:
        rep = scan_tools(json.load(f))
    s = rep["summary"]
    print(f"{s['total']} tools, {s['critical']} critical, {s['unconfigured']} not in policy, "
          f"risk {s['risk_level']} ({s['risk_score']}/100)\n")
    for r in rep["tools"]:
        mark = "OK " if r["covered"] else "!! "
        print(f"{mark}{r['name']:<24} {r['risk']:<9} " + " ".join(r["notes"]))
    print("\nPaste into policies.yaml:\n" + rep["suggested_yaml"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
