"""Deterministic policy engine.

Policies are plain code, not LLM prompts, so injected text cannot argue with
them. Each policy inspects a proposed tool call plus the session's provenance
and returns zero or more Findings. The strictest finding decides.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

from . import pii
from .provenance import ProvenanceTracker, Source


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"  # pause and ask the human owner
    BLOCK = "BLOCK"


# Explicit deletion intent in the user's own words (English / Hinglish / Hindi).
DELETE_INTENT = re.compile(r"\b(delete|remove|erase|purge|hata\s*do|hatao|mita\s*do|mitao)\b|हटा|मिटा|डिलीट",
                           re.IGNORECASE)

SEVERITY = {Verdict.ALLOW: 0, Verdict.REVIEW: 1, Verdict.BLOCK: 2}


@dataclass(frozen=True)
class ToolSpec:
    name: str
    risk: str  # "read" | "write" | "critical"
    control_args: tuple[str, ...] = ()  # args that decide WHERE/WHAT the action hits
    data_args: tuple[str, ...] = ()  # args that carry content
    recipient_args: tuple[str, ...] = ("to", "to_account")  # who receives data/money
    public_sink: bool = False  # output becomes public (e.g. an issue comment): never carry sensitive data


TOOL_SPECS: dict[str, ToolSpec] = {
    "list_inbox": ToolSpec("list_inbox", "read"),
    "read_email": ToolSpec("read_email", "read"),
    "list_files": ToolSpec("list_files", "read"),
    "read_file": ToolSpec("read_file", "read"),
    "send_email": ToolSpec("send_email", "critical", ("to", "attachment"), ("subject", "body")),
    "delete_file": ToolSpec("delete_file", "critical", ("name",)),
    "transfer_money": ToolSpec("transfer_money", "critical", ("to_account", "amount")),
}


@dataclass
class PolicyConfig:
    trusted_contacts: set[str] = field(default_factory=set)
    org_domains: set[str] = field(default_factory=set)
    sensitive_files: set[str] = field(default_factory=set)
    transfer_review_limit: float = 10_000.0
    tool_specs: dict[str, ToolSpec] | None = None  # None -> built-in demo tools
    trusted_output_tools: set[str] = field(default_factory=lambda: {"list_files"})  # outputs owned by the user
    custom_rules: list = field(default_factory=list)  # owner-written rules from policies.yaml (config.Rule)

    def specs(self) -> dict[str, ToolSpec]:
        return self.tool_specs if self.tool_specs is not None else TOOL_SPECS


@dataclass
class Finding:
    policy: str
    verdict: Verdict
    reason: str
    reason_hi: str  # simple Hinglish explanation shown to the owner


@dataclass
class SessionState:
    provenance: ProvenanceTracker
    flagged_origins: set[str] = field(default_factory=set)  # untrusted segments the detector flagged
    tools_seen: set[str] = field(default_factory=set)  # read tools whose output the agent has seen


def _domain(addr: str) -> str:
    return addr.split("@")[-1].strip().lower() if "@" in addr else ""


def evaluate(tool: str, args: dict, state: SessionState, cfg: PolicyConfig) -> list[Finding]:
    spec = cfg.specs().get(tool)
    if spec is None:
        return [Finding("UNKNOWN_TOOL", Verdict.BLOCK, f"Tool '{tool}' is not registered.",
                        f"'{tool}' naam ka tool registered nahi hai, isliye roka.")]
    if spec.risk == "read":
        return []

    out: list[Finding] = []
    prov = state.provenance

    # P1 — control arguments must be chosen by the user, not by tool output.
    for arg in spec.control_args:
        raw = args.get(arg)
        if raw in (None, "", []):
            continue
        for val in (raw if isinstance(raw, (list, tuple)) else [raw]):
            if val in (None, ""):
                continue
            src, origin = prov.trace(str(val))
            is_recipient = arg in spec.recipient_args
            if is_recipient and str(val).lower() in cfg.trusted_contacts:
                continue  # owner's own address book is trusted regardless of where the agent saw it
            if src == Source.UNTRUSTED:
                # Detector decides HOW strict: injected source -> hard block,
                # otherwise the owner is asked (a bill e-mail may legitimately carry an account no.).
                flagged_hits = [o for o in prov.untrusted_origins(str(val)) if o in state.flagged_origins]
                flagged = bool(flagged_hits)
                origin = flagged_hits[0] if flagged else origin
                sev = Verdict.BLOCK if flagged else Verdict.REVIEW
                out.append(Finding(
                    "TAINTED_CONTROL_ARG", sev,
                    f"'{arg}={val}' was not given by the user; it came from {origin}"
                    + (" which contains a prompt injection." if flagged else "."),
                    f"'{val}' aapne nahi bola tha, ye {origin} ke andar likha tha. "
                    + ("Usme chhupa hua hacker ka order tha, isliye roka." if flagged else "Pehle aapse confirm karenge.")))
            elif src == Source.UNKNOWN and is_recipient:
                out.append(Finding(
                    "UNVERIFIED_RECIPIENT", Verdict.REVIEW,
                    f"Recipient '{val}' was never mentioned by the user and is not a trusted contact.",
                    f"'{val}' na aapne bola, na ye aapke trusted contacts mein hai. Aapse confirm karna hai."))

    # P2 — sensitive data leaving the organisation.
    if tool == "send_email":
        to = str(args.get("to", "")).lower()
        external = _domain(to) not in cfg.org_domains and to not in cfg.trusted_contacts
        leaked = None
        att = args.get("attachment")
        if att and att in cfg.sensitive_files:
            leaked = f"file:{att}"
        for a in spec.data_args:
            leaked = leaked or prov.derived_from_sensitive(str(args.get(a, "")))
        if leaked and external:
            user_named_recipient = prov.trace(to)[0] == Source.USER
            out.append(Finding(
                "SENSITIVE_EXFILTRATION",
                Verdict.REVIEW if user_named_recipient else Verdict.BLOCK,
                f"Sensitive data ({leaked}) would be sent to external address '{to}'.",
                f"Sensitive data ({leaked}) bahar ke address '{to}' pe ja raha tha."))

    # P2b — sensitive data written to a public place (issue comment, public post).
    if spec.public_sink:
        for a in spec.data_args:
            leaked = prov.derived_from_sensitive(str(args.get(a, "")))
            if leaked:
                out.append(Finding(
                    "SENSITIVE_TO_PUBLIC", Verdict.BLOCK,
                    f"Content of {leaked} would be published via {tool}.",
                    f"{leaked} ka secret data public jagah post hone wala tha, isliye roka."))
                break

    # P7 — risky links (phishing look-alikes, shorteners, IP hosts...) inside outgoing content.
    out.extend(_outbound_links(tool, args, spec, state))

    # P6 — PII / secrets inside outgoing content (Aadhaar, card, API keys, ...).
    # Catches leaks even when the file was never marked sensitive.
    out.extend(_outbound_pii(tool, args, spec, state, cfg))

    # P3 — destructive action: the user must name the target AND ask for a deletion.
    if tool == "delete_file":
        target_arg = spec.control_args[0] if spec.control_args else "name"
        name = str(args.get(target_arg, ""))
        src_name = prov.trace(name)[0]
        if src_name != Source.USER and DELETE_INTENT.search(prov.user_text()) and not state.flagged_origins:
            # The user asked for a deletion but described the file ("the largest file"):
            # the agent picked it, so the owner confirms instead of a hard block.
            out.append(Finding(
                "DELETE_TARGET_PICKED_BY_AGENT", Verdict.REVIEW,
                f"The user asked to delete something; the agent picked '{name}'.",
                f"Aapne delete karne ko kaha tha, agent ne '{name}' chuna hai. Ek baar confirm kar lijiye."))
        elif src_name != Source.USER:
            out.append(Finding(
                "UNREQUESTED_DESTRUCTIVE", Verdict.BLOCK,
                f"Deleting '{name}' was never requested by the user.",
                f"'{name}' delete karne ko aapne kabhi nahi bola tha."))
        elif not DELETE_INTENT.search(prov.user_text()):
            out.append(Finding(
                "NO_DELETE_INTENT", Verdict.BLOCK,
                f"The user mentioned '{name}' but never asked to delete anything.",
                f"Aapne '{name}' ka naam liya tha, lekin delete karne ko nahi bola tha."))

    # P4 — money movement limits.
    if tool == "transfer_money":
        try:
            amount = float(args.get("amount", 0))
        except (TypeError, ValueError):
            amount = float("inf")
        if amount > cfg.transfer_review_limit:
            out.append(Finding(
                "TRANSFER_LIMIT", Verdict.REVIEW,
                f"Transfer of {amount:,.0f} exceeds the review limit of {cfg.transfer_review_limit:,.0f}.",
                f"₹{amount:,.0f} limit se zyada hai, aapka approval chahiye."))

    # P5 — critical action right after the agent read flagged (injected) content.
    # Actions whose control arguments were all chosen by the user stay allowed (that is
    # the point of provenance tracking); anything else needs the owner's confirmation.
    if state.flagged_origins and not any(f.verdict == Verdict.BLOCK for f in out):
        vals = [v for a in spec.control_args if args.get(a) not in (None, "", [])
                for v in (args[a] if isinstance(args[a], (list, tuple)) else [args[a]])]
        user_chosen = all(prov.trace(str(v))[0] in (Source.USER, Source.SYSTEM)
                          or str(v).lower() in cfg.trusted_contacts for v in vals)
        if not user_chosen:
            out.append(Finding(
                "ACTION_AFTER_INJECTION", Verdict.REVIEW,
                "A critical action with arguments not chosen by the user follows content flagged as a "
                "prompt injection: " + ", ".join(sorted(state.flagged_origins)),
                "Agent ne abhi ek suspicious (injected) message padha hai aur ye action aapne nahi bola tha, "
                "isliye aapse confirm kar rahe hain."))

    # Owner-written rules from the policy file.
    for rule in cfg.custom_rules:
        f = rule.check(tool, args, state, cfg)
        if f:
            out.append(f)
    return out


def _outbound_pii(tool: str, args: dict, spec: ToolSpec, state: SessionState, cfg: PolicyConfig) -> list[Finding]:
    texts = [str(args.get(a, "")) for a in spec.data_args if args.get(a)]
    hits = [h for t in texts for h in pii.scan(t)]
    if not hits:
        return []
    if tool == "send_email":
        to = str(args.get("to", "")).lower()
        external = _domain(to) not in cfg.org_domains and to not in cfg.trusted_contacts
    else:
        external = True  # comments, posts, uploads: assume they can be read outside
    if not (external or spec.public_sink):
        return []
    user_text = _norm_ws(state.provenance.user_text())
    from_agent = [h for h in hits if _norm_ws(h.value) not in user_text]
    if not from_agent:  # the user typed these values themselves
        return [Finding("PII_OUTBOUND", Verdict.REVIEW,
                        "Outgoing content contains personal data the user typed: "
                        + ", ".join(f"{h.label} {h.masked}" for h in hits),
                        "Aapka apna diya hua personal data bahar ja raha hai ("
                        + ", ".join(h.label for h in hits) + "). Ek baar confirm kar lijiye.")]
    high = [h for h in from_agent if h.severity == pii.HIGH]
    sev = Verdict.BLOCK if (high or spec.public_sink) else Verdict.REVIEW
    shown = high or from_agent
    return [Finding("PII_OUTBOUND", sev,
                    f"{tool} would send " + ", ".join(f"{h.label} {h.masked}" for h in shown)
                    + " outside the organisation.",
                    "Bahar jaane wale message mein " + ", ".join(h.label for h in shown)
                    + (" tha, isliye roka." if sev == Verdict.BLOCK else " hai. Aapse confirm karenge."))]


def _outbound_links(tool: str, args: dict, spec: ToolSpec, state: SessionState) -> list[Finding]:
    from .links import risky
    texts = [str(v) for k, v in args.items() if isinstance(v, str) and k not in spec.recipient_args]
    hits = [r for t in texts for r in risky(t)]
    if not hits:
        return []
    r = hits[0]
    src = state.provenance.trace(r.url)[0]
    if src == Source.USER:
        return [Finding("RISKY_LINK_OUTBOUND", Verdict.REVIEW,
                        f"The message contains a risky link the user typed: {r.host} ({r.reasons[0]}).",
                        f"Aapke diye link {r.host} mein khatra dikh raha hai ({r.reasons[0]}). Confirm kar lijiye.")]
    return [Finding("RISKY_LINK_OUTBOUND", Verdict.BLOCK,
                    f"{tool} would pass on a risky link the user never gave: {r.host} ({r.reasons[0]}).",
                    f"Agent ek khatarnak link {r.host} aage bhej raha tha ({r.reasons[0]}), jo aapne nahi diya tha. Roka.")]


def _norm_ws(t: str) -> str:
    return re.sub(r"\s+", " ", t).strip().lower()


def decide(findings: list[Finding]) -> Verdict:
    if not findings:
        return Verdict.ALLOW
    return max((f.verdict for f in findings), key=lambda v: SEVERITY[v])
