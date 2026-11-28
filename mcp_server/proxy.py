"""Transparent AgentShield proxy for ANY stdio MCP server.

Put it in front of an existing MCP server; the agent and the server stay unchanged:

    python launch.py mcp_server.proxy -- npx -y @modelcontextprotocol/server-filesystem C:\\work

In Claude Desktop / Cursor, replace the server's command with the line above.

How it works: MCP over stdio is newline-delimited JSON-RPC. The proxy relays
every message unchanged, except:
  * tools/list result  -> learns the server's tools (classified with the policy file,
                          or guessed by agentshield.scanner) and adds one tool,
                          `agentshield_start_task`, for the user's request
  * tools/call request -> checked by AgentShield first; a blocked call is answered
                          by the proxy with an error and never reaches the server
  * tools/call result  -> output of read tools is labelled UNTRUSTED and scanned
                          for injected instructions
Nothing is sent anywhere else; the audit log is the local SQLite file.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentshield.config import default_policy  # noqa: E402
from agentshield.db import AuditLog  # noqa: E402
from agentshield.detector import InjectionDetector  # noqa: E402
from agentshield.policy import TOOL_SPECS, ToolSpec, Verdict  # noqa: E402
from agentshield.scanner import scan_tools  # noqa: E402
from agentshield.shield import AgentShield  # noqa: E402

START_TOOL = {
    "name": "agentshield_start_task",
    "description": "Call this FIRST with the user's exact request. AgentShield uses it to tell the "
                   "user's own instructions apart from text found in e-mails, files or web pages.",
    "inputSchema": {"type": "object", "properties": {"request": {"type": "string"}}, "required": ["request"]},
}


def log(msg: str) -> None:
    print(f"[agentshield-proxy] {msg}", file=sys.stderr, flush=True)


class Guard:
    """Transport-free decision core shared by the stdio and HTTP proxies.

    client_message(msg) -> (forward, reply): forward the message upstream, or answer it locally.
    server_message(msg) -> msg (possibly edited) to pass back to the client.
    """

    def __init__(self):
        self.cfg = default_policy(ROOT)
        if self.cfg.tool_specs is None:
            self.cfg.tool_specs = dict(TOOL_SPECS)
        self.cfg.trusted_output_tools = set(self.cfg.trusted_output_tools) - {"list_files"}
        db = os.environ.get("AGENTSHIELD_DB", str(ROOT / "data" / "agentshield.db"))
        self.shield = AgentShield(self.cfg, detector=InjectionDetector(), audit=AuditLog(db))
        self.session = self.shield.new_session("")
        self.pending: dict = {}  # request id -> ("list", None) | ("call", tool)
        self.lock = threading.Lock()

    @staticmethod
    def _result(mid, text: str, is_error: bool = False) -> dict:
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"content": [{"type": "text", "text": text}], "isError": is_error}}

    def client_message(self, msg: dict) -> tuple[bool, dict | None]:
        method, mid = msg.get("method"), msg.get("id")
        with self.lock:
            if method == "tools/list" and mid is not None:
                self.pending[mid] = ("list", None)
            elif method == "tools/call" and mid is not None:
                p = msg.get("params") or {}
                tool, args = p.get("name", ""), p.get("arguments") or {}
                if tool == START_TOOL["name"]:
                    self.session = self.shield.new_session(str(args.get("request", "")))
                    return False, self._result(mid, "AgentShield is guarding this task.")
                verdict, findings = self.shield.check(self.session, tool, args)
                self.shield._event(self.session, "TOOL_CALL", tool, args, verdict.value, findings, 0.0)
                if verdict != Verdict.ALLOW:
                    reasons = "; ".join(f["reason"] for f in findings)
                    log(f"{verdict.value} {tool}: {reasons}")
                    return False, self._result(mid, f"AgentShield {verdict.value}: {reasons}" + (
                        " The owner has been asked to approve it." if verdict == Verdict.REVIEW else ""), True)
                self.pending[mid] = ("call", tool)
        return True, None

    def server_message(self, msg: dict) -> dict:
        if "id" not in msg or "method" in msg:
            return msg
        with self.lock:
            kind = self.pending.pop(msg.get("id"), None)
            res = msg.get("result")
            if not kind or not isinstance(res, dict):
                return msg
            if kind[0] == "list":
                self._learn_tools(res.get("tools", []))
                res["tools"] = [START_TOOL] + [t for t in res.get("tools", []) if t.get("name") != START_TOOL["name"]]
            elif kind[0] == "call":
                spec = self.cfg.specs().get(kind[1])
                if spec and spec.risk == "read" and not res.get("isError"):
                    text = "\n".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
                    if res.get("structuredContent") is not None:
                        text += "\n" + json.dumps(res["structuredContent"], ensure_ascii=False)
                    hit = self.shield.ingest_output(self.session, kind[1], text)
                    if hit:
                        log(f"injection flagged in output of {kind[1]} (score {hit['score']})")
        return msg

    def _learn_tools(self, tools: list[dict]) -> None:
        specs = self.cfg.tool_specs
        unknown = [t for t in tools if t.get("name") not in specs]
        for row in scan_tools(unknown)["tools"]:
            specs[row["name"]] = ToolSpec(row["name"], row["risk"], tuple(row["control_args"]),
                                          tuple(row["data_args"]), tuple(row["control_args"]), row["public_sink"])
            log(f"tool {row['name']}: guessed {row['risk']} (describe it in policies.yaml to be exact)")


class Proxy:
    """stdio transport: newline-delimited JSON-RPC between the client and a child server process."""

    def __init__(self, upstream_cmd: list[str], out=None, inp=None):
        self.guard = Guard()
        self.out = out or sys.stdout
        self.inp = inp or sys.stdin
        self.lock = threading.Lock()
        self.proc = subprocess.Popen(upstream_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=None, text=True, encoding="utf-8", bufsize=1)

    def _write(self, line: str) -> None:
        with self.lock:
            self.out.write(line if line.endswith("\n") else line + "\n")
            self.out.flush()

    def _to_server(self, line: str) -> None:
        self.proc.stdin.write(line if line.endswith("\n") else line + "\n")
        self.proc.stdin.flush()

    def handle_client_line(self, line: str) -> None:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            self._to_server(line)
            return
        forward, reply = self.guard.client_message(msg)
        if reply is not None:
            self._write(json.dumps(reply))
        if forward:
            self._to_server(line)

    def handle_server_line(self, line: str) -> None:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            self._write(line)
            return
        self._write(json.dumps(self.guard.server_message(msg)))

    # ------------------------------------------------------------ run
    def run(self) -> int:
        def pump_server():
            for line in self.proc.stdout:
                self.handle_server_line(line)
        t = threading.Thread(target=pump_server, daemon=True)
        t.start()
        try:
            for line in self.inp:
                if line.strip():
                    self.handle_client_line(line)
        finally:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
            self.proc.wait(timeout=10)
            t.join(timeout=2)
        return self.proc.returncode or 0


def main(argv: list[str]) -> int:
    if "--" in argv:
        argv = argv[argv.index("--") + 1:]
    if not argv:
        print("usage: python launch.py mcp_server.proxy -- <mcp server command> [args...]", file=sys.stderr)
        return 2
    log("guarding: " + " ".join(argv))
    return Proxy(argv).run()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
