"""Transparent AgentShield proxy for remote MCP servers (Streamable HTTP transport).

    python launch.py mcp_server.http_proxy --upstream https://example.com/mcp --port 8765

Then point the MCP client at http://127.0.0.1:8765/mcp instead of the upstream URL.
Headers the client sends (Authorization, Mcp-Session-Id, MCP-Protocol-Version, ...) are passed
through unchanged, so upstream authentication keeps working. JSON and SSE responses are both
supported. The decisions are the same as the stdio proxy (mcp_server/proxy.py, class Guard).
Only listens on 127.0.0.1.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse, Response, StreamingResponse  # noqa: E402
from starlette.routing import Route  # noqa: E402

from mcp_server.proxy import Guard, log  # noqa: E402

HOP_BY_HOP = {"host", "content-length", "connection", "keep-alive", "transfer-encoding", "accept-encoding",
              "upgrade", "te", "trailer", "proxy-authorization", "proxy-authenticate"}
PASS_BACK = ("mcp-session-id", "mcp-protocol-version", "www-authenticate", "retry-after")


def _fwd_headers(request: Request) -> dict:
    return {k: v for k, v in request.headers.items() if k.lower() not in HOP_BY_HOP}


def _back_headers(resp: httpx.Response) -> dict:
    return {k: v for k, v in resp.headers.items() if k.lower() in PASS_BACK}


def _rewrite_sse_line(guard: Guard, line: str) -> str:
    if not line.startswith("data:"):
        return line
    payload = line[5:].strip()
    try:
        msg = json.loads(payload)
    except json.JSONDecodeError:
        return line
    if isinstance(msg, list):
        msg = [guard.server_message(m) for m in msg]
    else:
        msg = guard.server_message(msg)
    return "data: " + json.dumps(msg)


def build_app(upstream: str, client: httpx.AsyncClient | None = None, guard: Guard | None = None) -> Starlette:
    guard = guard or Guard()
    http = client or httpx.AsyncClient(timeout=httpx.Timeout(30.0, read=300.0))

    async def handle_post(request: Request):
        raw = await request.body()
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                                status_code=400)
        batch = isinstance(body, list)
        msgs = body if batch else [body]
        local, forward = [], []
        for m in msgs:
            fwd, reply = guard.client_message(m) if isinstance(m, dict) else (True, None)
            if reply is not None:
                local.append(reply)
            if fwd:
                forward.append(m)
        if not forward:  # everything answered by AgentShield (blocked call or start_task)
            return JSONResponse(local if batch else local[0])

        out_body = forward if batch else forward[0]
        req = http.build_request("POST", upstream, headers=_fwd_headers(request), content=json.dumps(out_body))
        resp = await http.send(req, stream=True)
        ctype = resp.headers.get("content-type", "")
        if "text/event-stream" in ctype:
            async def events():
                for r in local:
                    yield f"event: message\ndata: {json.dumps(r)}\n\n"
                try:
                    async for line in resp.aiter_lines():
                        yield _rewrite_sse_line(guard, line) + "\n"
                finally:
                    await resp.aclose()
            return StreamingResponse(events(), status_code=resp.status_code, media_type="text/event-stream",
                                     headers=_back_headers(resp))
        data = await resp.aread()
        await resp.aclose()
        if not data or "json" not in ctype:
            return Response(data, status_code=resp.status_code, media_type=ctype or None,
                            headers=_back_headers(resp))
        reply = json.loads(data)
        if isinstance(reply, list):
            reply = [guard.server_message(m) for m in reply] + local
        else:
            reply = guard.server_message(reply)
            if local:
                reply = [reply] + local
        return JSONResponse(reply, status_code=resp.status_code, headers=_back_headers(resp))

    async def handle_get(request: Request):
        req = http.build_request("GET", upstream, headers=_fwd_headers(request))
        resp = await http.send(req, stream=True)

        async def events():
            try:
                async for line in resp.aiter_lines():
                    yield _rewrite_sse_line(guard, line) + "\n"
            finally:
                await resp.aclose()
        return StreamingResponse(events(), status_code=resp.status_code,
                                 media_type=resp.headers.get("content-type", "text/event-stream"),
                                 headers=_back_headers(resp))

    async def handle_delete(request: Request):
        resp = await http.request("DELETE", upstream, headers=_fwd_headers(request))
        return Response(resp.content, status_code=resp.status_code, headers=_back_headers(resp))

    async def endpoint(request: Request):
        if request.method == "POST":
            return await handle_post(request)
        if request.method == "GET":
            return await handle_get(request)
        return await handle_delete(request)

    app = Starlette(routes=[Route("/mcp", endpoint, methods=["GET", "POST", "DELETE"])])
    app.state.guard = guard
    return app


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--upstream", required=True, help="URL of the remote MCP server, e.g. https://host/mcp")
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args(argv)
    import uvicorn
    log(f"guarding {a.upstream} at http://127.0.0.1:{a.port}/mcp")
    uvicorn.run(build_app(a.upstream), host="127.0.0.1", port=a.port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
