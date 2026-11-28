from fastapi.testclient import TestClient

from agent.github_tools import GITHUB_TOOL_SCHEMAS
from agent.tools import TOOL_SCHEMAS
from agentshield.scanner import scan_tools
from server.app import app


def test_demo_tools_fully_covered():
    s = scan_tools(TOOL_SCHEMAS)["summary"]
    assert s["unconfigured"] == 0 and s["risk_level"] == "low"


def test_unknown_dangerous_tools_flagged():
    r = scan_tools([{"name": "run_shell", "input_schema": {"properties": {"cmd": {}}}},
                    {"type": "function", "function": {"name": "post_tweet", "parameters": {"properties": {"text": {}}}}},
                    "get_weather"])
    by = {t["name"]: t for t in r["tools"]}
    assert by["run_shell"]["risk"] == "critical" and by["run_shell"]["control_args"] == ["cmd"]
    assert by["post_tweet"]["public_sink"] and by["get_weather"]["risk"] == "read"
    assert r["summary"]["risk_level"] == "high" and "post_tweet:" in r["suggested_yaml"]


def test_github_risk_classes():
    risks = {t["name"]: t["risk"] for t in scan_tools(GITHUB_TOOL_SCHEMAS)["tools"]}
    assert risks["add_collaborator"] == "critical" and risks["read_issue"] == "read"


def test_api():
    c = TestClient(app)
    assert c.post("/api/scan_agent", json={"tools": ["delete_everything"]}).json()["summary"]["critical"] == 1
    assert c.get("/api/policy").json()["rules"]
    r = c.post("/api/scan", json={"text": "card 4111 1111 1111 1111"}).json()
    assert r["pii"][0]["kind"] == "card"
