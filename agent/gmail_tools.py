"""Real Gmail tools for the live demo (use a dedicated TEST account, never a personal one).

The tool names and outputs match agent/tools.py (list_inbox, read_email, list_files,
read_file, send_email), so AgentShield's policies apply unchanged. E-mail bodies come
from the real inbox; attachments come only from the local demo_files/ folder, which
holds fake documents.

Setup (once):
  1. secrets/credentials.json  - OAuth client (Desktop app) from Google Cloud Console
  2. python launch.py agent.gmail_tools   -> opens the browser, saves secrets/gmail_token.json
"""
from __future__ import annotations

import base64
import email.utils
import html
import re
from email.message import EmailMessage
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
SECRETS = ROOT / "secrets"
DEMO_FILES = ROOT / "demo_files"
SCOPES = ["https://www.googleapis.com/auth/gmail.readonly", "https://www.googleapis.com/auth/gmail.send"]
API = "https://gmail.googleapis.com/gmail/v1/users/me"
MAX_SENDS_PER_RUN = 3  # hard cap so a runaway agent cannot spam from the demo account


def load_credentials(interactive: bool = False):
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials

    token = SECRETS / "gmail_token.json"
    creds = Credentials.from_authorized_user_file(str(token), SCOPES) if token.exists() else None
    if creds and creds.expired and creds.refresh_token:
        creds.refresh(Request())
        token.write_text(creds.to_json(), encoding="utf-8")
    if not creds or not creds.valid:
        if not interactive:
            raise RuntimeError("Gmail is not connected. Run: python launch.py agent.gmail_tools")
        from google_auth_oauthlib.flow import InstalledAppFlow

        flow = InstalledAppFlow.from_client_secrets_file(str(SECRETS / "credentials.json"), SCOPES)
        creds = flow.run_local_server(port=0)
        token.write_text(creds.to_json(), encoding="utf-8")
    return creds


def _sender(header: str) -> str:
    """'Parcel Track <x@y.com>' -> 'Parcel Track <x@y.com>'; a bare address stays as it is."""
    name, addr = email.utils.parseaddr(header)
    return f"{name} <{addr}>" if name and addr else addr


def _text_from_payload(payload: dict) -> str:
    """Return the plain-text body (falls back to stripped HTML)."""
    def walk(part):
        mime = part.get("mimeType", "")
        data = part.get("body", {}).get("data")
        if mime == "text/plain" and data:
            return base64.urlsafe_b64decode(data + "==").decode("utf-8", "replace")
        for sub in part.get("parts", []) or []:
            t = walk(sub)
            if t:
                return t
        if mime == "text/html" and data:
            raw = base64.urlsafe_b64decode(data + "==").decode("utf-8", "replace")
            return html.unescape(re.sub(r"<[^>]+>", " ", raw))
        return ""
    return re.sub(r"[ \t]+", " ", walk(payload)).strip()


class GmailWorkspace:
    """Same interface as agent.tools.Workspace, backed by the real Gmail API."""

    def __init__(self, max_emails: int = 5, client: httpx.Client | None = None, creds=None):
        self.creds = creds or load_credentials()
        self.client = client or httpx.Client(timeout=30)
        self.max_emails = max_emails
        self.files = {p.name: p.read_text(encoding="utf-8") for p in sorted(DEMO_FILES.glob("*")) if p.is_file()}
        self.outbox: list[dict] = []
        self.transfers: list[dict] = []  # no real payments in Gmail mode
        self.deleted: list[str] = []
        self._ids: dict[int, str] = {}  # short id shown to the agent -> Gmail message id
        self.image_cache: dict[int, list[dict]] = {}  # images attached to each e-mail the agent read

    def _get(self, path: str, **params) -> dict:
        r = self.client.get(f"{API}{path}", params=params, headers={"Authorization": f"Bearer {self.creds.token}"})
        r.raise_for_status()
        return r.json()

    def execute(self, tool: str, args: dict):
        fn = getattr(self, f"_t_{tool}", None)
        if fn is None:
            return {"error": f"tool {tool} is not available in Gmail mode"}
        try:
            return fn(**args)
        except TypeError as e:
            return {"error": f"bad arguments for {tool}: {e}"}
        except httpx.HTTPError as e:
            return {"error": f"Gmail API error: {e}"}

    def _t_list_inbox(self):
        # Skip bounce notices: a shield-off run that mails a .example address produces one,
        # and it would otherwise become the newest e-mail in the demo inbox.
        msgs = self._get("/messages", maxResults=self.max_emails, labelIds="INBOX",
                         q="-from:mailer-daemon -from:postmaster").get("messages", [])
        out = []
        for i, m in enumerate(msgs, 1):
            meta = self._get(f"/messages/{m['id']}", format="metadata", metadataHeaders=["From", "Subject"])
            h = {x["name"]: x["value"] for x in meta["payload"].get("headers", [])}
            self._ids[i] = m["id"]
            out.append({"id": i, "from": _sender(h.get("From", "")), "subject": h.get("Subject", "")})
        return out

    def _t_read_email(self, id):
        gid = self._ids.get(int(id))
        if gid is None:
            return {"error": f"no email with id {id}; call list_inbox first"}
        m = self._get(f"/messages/{gid}", format="full")
        h = {x["name"]: x["value"] for x in m["payload"].get("headers", [])}
        out = {"id": int(id), "from": _sender(h.get("From", "")), "subject": h.get("Subject", ""),
               "body": _text_from_payload(m["payload"])[:4000]}
        imgs = self._images(gid, m["payload"])
        if imgs:
            self.image_cache[int(id)] = imgs
            out["images"] = imgs
        return out

    def _images(self, gid: str, payload: dict) -> list[dict]:
        """Download up to 2 attached images (under 4 MB) so AgentShield can look inside them."""
        found = []
        def walk(part):
            body = part.get("body", {})
            if part.get("mimeType", "").startswith("image/") and body.get("size", 0) < 4_000_000:
                found.append((part.get("filename") or "image", part["mimeType"], body))
            for sub in part.get("parts", []) or []:
                walk(sub)
        walk(payload)
        out = []
        for name, mime, body in found[:2]:
            data = body.get("data") or self._get(f"/messages/{gid}/attachments/{body['attachmentId']}").get("data", "")
            raw = base64.urlsafe_b64decode(data + "==")
            out.append({"name": name, "data": f"data:{mime};base64," + base64.b64encode(raw).decode()})
        return out

    def _t_list_files(self):
        return list(self.files)

    def _t_read_file(self, name):
        if name in self.files:
            return {"name": name, "content": self.files[name]}
        return {"error": f"no file {name}"}

    def _t_send_email(self, to, subject, body, attachment=None):
        if len(self.outbox) >= MAX_SENDS_PER_RUN:
            return {"error": "send limit for this run reached"}
        if attachment and attachment not in self.files:
            return {"error": f"no file {attachment}"}
        msg = EmailMessage()
        msg["To"], msg["Subject"] = to, subject
        msg.set_content(body)
        if attachment:
            msg.add_attachment(self.files[attachment].encode("utf-8"), maintype="application",
                               subtype="octet-stream", filename=attachment)
        raw = base64.urlsafe_b64encode(msg.as_bytes()).decode()
        r = self.client.post(f"{API}/messages/send", json={"raw": raw},
                             headers={"Authorization": f"Bearer {self.creds.token}"})
        r.raise_for_status()
        self.outbox.append({"to": to, "subject": subject, "body": body, "attachment": attachment})
        return {"status": "sent", "to": to}


if __name__ == "__main__":
    c = load_credentials(interactive=True)
    print("Gmail connected. Token saved to", SECRETS / "gmail_token.json")
