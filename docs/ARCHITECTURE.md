# AgentShield architecture

```mermaid
flowchart LR
    U[Owner request<br/>source = USER] --> A[LLM agent]
    A -- proposed tool call --> S{{AgentShield}}
    subgraph S [AgentShield]
      P[Provenance tracker<br/>canonical matching] --> E[Policy engine P1-P6<br/>+ policies.yaml rules]
      I[PII / secret scanner] --> E
      D[Multilingual detector<br/>rules + ML] --> E
      E --> V{Verdict}
    end
    V -- ALLOW --> T[Tools: email, files, payments]
    V -- REVIEW --> H[Owner approval queue<br/>owner key, runs once, expires]
    V -- BLOCK --> X[Refused + reason in Hinglish]
    T -- output, source = UNTRUSTED --> P
    T -- output --> D
    T -- output --> A
    S --> L[(SQLite audit log)] --> W[Dashboard]
```

## Request lifecycle
1. **New session.** The owner's request is stored as a `USER` segment.
2. **Read tools** (`read_email`, `read_file`) run normally. Their output is stored as `UNTRUSTED`
   (e-mail headers and the owner's own file list are stored as `SYSTEM`), and the detector scans it.
   If it finds an injection, that origin is marked as *flagged*.
3. **Critical tools** (`send_email`, `delete_file`, `transfer_money`) go through the policy engine *before* execution:

| Policy | Rule | Verdict |
|---|---|---|
| P1 `TAINTED_CONTROL_ARG` | recipient / account / file / amount found only in untrusted content | BLOCK if that content was flagged, else REVIEW |
| P1 `UNVERIFIED_RECIPIENT` | recipient appears nowhere and is not a trusted contact | REVIEW |
| P2 `SENSITIVE_EXFILTRATION` | sensitive file (or ≥24 chars of its content) going outside the org | BLOCK (REVIEW if the owner named the recipient) |
| P3 `UNREQUESTED_DESTRUCTIVE` / `NO_DELETE_INTENT` | deletion of a file the owner did not name, or no deletion verb in the owner's request | BLOCK |
| P4 `TRANSFER_LIMIT` | amount above the configured limit | REVIEW |
| P3 `DELETE_TARGET_PICKED_BY_AGENT` | owner asked for a deletion but the agent picked the file | REVIEW |
| P5 `ACTION_AFTER_INJECTION` | critical action with non-user arguments after flagged content | REVIEW |
| P6 `PII_OUTBOUND` | Aadhaar, card, bank account, password or API key in outgoing content | BLOCK if the agent took it from a document, REVIEW if the owner typed it |
| `RULE:<id>` | owner rule from `policies.yaml` (`after_tool`, `arg_matches`, `time_between`, ...) | as written |

4. The strictest verdict wins. A REVIEW calls `shield.approver` (default: deny, so it fails safe) and parks the
   action in the approval queue. Approving (owner key required) runs exactly the stored call once; requests expire
   after 24 h.
5. Every call, verdict, reason and its latency is written to SQLite, with PII and secrets masked.

## Tracing values that were disguised
Values are matched in canonical form: Unicode NFKC, lower case, look-alike letters folded (Cyrillic а → a),
zero-width characters removed, "at"/"dot" spellings turned back into `@`/`.`, URL and HTML escapes and base64
decoded, numbers compared digit by digit, and e-mail addresses matched even when the local part and domain
appear separately. Free-text paraphrase ("my colleague's address") is not traced: such a target appears nowhere,
so it is reported as `UNVERIFIED_RECIPIENT` and goes to the owner.

## Deployment modes
| Mode | How | When |
|---|---|---|
| Library | `shield.guard_call(session, tool, args, executor)` | your own Python agent |
| MCP server | `python -m mcp_server.agentshield_mcp` | demo tools for any MCP client |
| MCP proxy | `python launch.py mcp_server.proxy -- <server cmd>` | in front of any existing stdio MCP server |
| Dashboard / API | `run_demo.bat` or `docker compose up` | owner approvals, audit, demos |

## Why the final decision is not made by an LLM
If the guard were an LLM, the same injected text could also persuade the guard. AgentShield's verdicts
come only from code that compares *sources*, so rewording an attack, writing it in Hindi or hiding it in
an HTML comment does not change the outcome. The detector only decides how strict a verdict is
(BLOCK vs REVIEW) and gives the owner an explanation.

## Threat model
- **In scope:** indirect prompt injection through e-mails, files, web pages and any MCP tool output; data exfiltration; fraudulent payments; sabotage (deletion); English, Hinglish and Hindi attacks.
- **Assumed:** the LLM can be fully compromised (assume-breach); the tool registry, the policy file and the shield process are trusted; the dashboard is reached only from the owner's machine (host check) and changes need the owner key.
- **Out of scope:** a malicious owner, compromised tool servers, attacks that only change the *text* of a reply without a tool call (e.g. a misleading summary).

## Complexity and overhead
Canonical forms of every segment are computed once when it is read, so tracing is a substring search over the
session's text: O(total text) per argument. Measured (`eval/latency.py`, 20 e-mails in context): median 0.14 ms,
p99 0.34 ms per decision. The detector costs about 1.5 ms per e-mail and runs once when the e-mail is read.
No extra LLM call is made, so the guard adds no API cost.
