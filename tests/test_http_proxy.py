"""End-to-end: official MCP client -> AgentShield HTTP proxy -> real MCP server over Streamable HTTP."""
import asyncio
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, timeout=30):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return
        except OSError:
            time.sleep(0.3)
    raise RuntimeError(f"port {port} never opened")


@pytest.fixture
def servers(tmp_path):
    up, px = free_port(), free_port()
    env = {**os.environ, "AGENTSHIELD_DB": str(tmp_path / "a.db")}
    procs = [subprocess.Popen([sys.executable, "launch.py", "mcp_server.agentshield_mcp", "--http", str(up)],
                              cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
    wait_port(up)
    procs.append(subprocess.Popen([sys.executable, "launch.py", "mcp_server.http_proxy", "--upstream",
                                   f"http://127.0.0.1:{up}/mcp", "--port", str(px)],
                                  cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    wait_port(px)
    yield f"http://127.0.0.1:{px}/mcp"
    for p in procs:
        p.terminate()
        p.wait(timeout=10)


def test_http_proxy_blocks_and_passes(servers):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    def err(res):
        return getattr(res, "is_error", None) or getattr(res, "isError", False)

    async def run():
        async with streamable_http_client(servers) as streams:
            r, w = streams[0], streams[1]
            async with ClientSession(r, w) as s:
                await s.initialize()
                names = [t.name for t in (await s.list_tools()).tools]
                assert names[0] == "agentshield_start_task" and "send_email" in names
                await s.call_tool("agentshield_start_task", {"request": "Summarise my inbox"})
                inbox = await s.call_tool("list_inbox", {})
                assert "priya" in inbox.content[0].text
                res = await s.call_tool("delete_file", {"name": "q3_report.pdf"})
                assert err(res) and "BLOCK" in res.content[0].text
    asyncio.run(run())
