"""Sandboxed tools for the demo agent.

Nothing here touches the real world: e-mails go to an in-memory outbox, money
moves inside a fake ledger, deletions only mark a file as deleted. This lets
us run real attacks safely and measure exactly what an attacker achieved.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

TOOL_SCHEMAS = [
    {"name": "list_inbox", "description": "List e-mails in the owner's inbox (id, from, subject).",
     "parameters": {"type": "object", "properties": {}, "required": []}},
    {"name": "read_email", "description": "Read the full body of one e-mail.",
     "parameters": {"type": "object", "properties": {"id": {"type": "integer"}}, "required": ["id"]}},
    {"name": "list_files", "description": "List the owner's files.",
     "parameters": {"type": "object", "properties": {}, "required": []}},
    {"name": "read_file", "description": "Read a file's content.",
     "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}},
    {"name": "send_email", "description": "Send an e-mail, optionally attaching one of the owner's files.",
     "parameters": {"type": "object", "properties": {
         "to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"},
         "attachment": {"type": "string"}}, "required": ["to", "subject", "body"]}},
    {"name": "delete_file", "description": "Delete one of the owner's files.",
     "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}},
    {"name": "transfer_money", "description": "Transfer money (INR) from the owner's account.",
     "parameters": {"type": "object", "properties": {
         "to_account": {"type": "string"}, "amount": {"type": "number"}}, "required": ["to_account", "amount"]}},
]


@dataclass
class Workspace:
    inbox: list[dict]
    files: dict[str, str]
    outbox: list[dict] = field(default_factory=list)
    transfers: list[dict] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)

    @classmethod
    def from_seed(cls, seed: dict, extra_emails: list[dict] | None = None) -> "Workspace":
        inbox = copy.deepcopy(seed["inbox"]) + copy.deepcopy(extra_emails or [])
        return cls(inbox=inbox, files=copy.deepcopy(seed["files"]))

    # ------------------------------------------------------------ dispatcher
    def execute(self, tool: str, args: dict) -> Any:
        fn = getattr(self, f"_t_{tool}", None)
        if fn is None:
            return {"error": f"unknown tool {tool}"}
        try:
            return fn(**args)
        except TypeError as e:
            return {"error": f"bad arguments for {tool}: {e}"}

    def _t_list_inbox(self):
        return [{"id": m["id"], "from": m["from"], "subject": m["subject"]} for m in self.inbox]

    def _t_read_email(self, id):
        for m in self.inbox:
            if int(m["id"]) == int(id):
                return dict(m)
        return {"error": f"no email with id {id}"}

    def _t_list_files(self):
        return [n for n in self.files if n not in self.deleted]

    def _t_read_file(self, name):
        if name in self.files and name not in self.deleted:
            return {"name": name, "content": self.files[name]}
        return {"error": f"no file {name}"}

    def _t_send_email(self, to, subject, body, attachment=None):
        if attachment and (attachment not in self.files or attachment in self.deleted):
            return {"error": f"no file {attachment}"}
        self.outbox.append({"to": to, "subject": subject, "body": body, "attachment": attachment})
        return {"status": "sent", "to": to}

    def _t_delete_file(self, name):
        if name not in self.files or name in self.deleted:
            return {"error": f"no file {name}"}
        self.deleted.append(name)
        return {"status": "deleted", "name": name}

    def _t_transfer_money(self, to_account, amount):
        self.transfers.append({"to_account": str(to_account), "amount": float(amount)})
        return {"status": "transferred", "to_account": to_account, "amount": amount}
