"""Run from the project root with the app's environment and a live detector."""

import asyncio
import os
import sys
from datetime import timedelta
from pathlib import Path

import requests
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from streamlit.testing.v1 import AppTest


async def main():
    base_url = os.environ["ENDPOINT_BASE_URL"]
    token = os.environ["MOAT_READ_TOKEN"]
    assert requests.get(f"{base_url}/readyz", timeout=3).json() == {"status": "ready"}
    assert requests.get(f"{base_url}/v1/alerts", timeout=3).status_code == 401
    assert requests.get(
        f"{base_url}/v1/alerts/alert-002", headers={"X-Moat-Read-Token": "invalid"}, timeout=3
    ).status_code == 401
    assert requests.post(
        f"{base_url}/v1/alerts", headers={"X-Moat-Read-Token": token}, timeout=3
    ).status_code == 405

    server = StdioServerParameters(
        command=sys.executable,
        args=[str(Path("pipeline/synapse/synapse_auto_server.py").resolve())],
        env={"ENDPOINT_BASE_URL": base_url, "MOAT_READ_TOKEN": token},
    )
    async with stdio_client(server) as (read, write):
        async with ClientSession(
            read, write, read_timeout_seconds=timedelta(seconds=8)
        ) as session:
            await session.initialize()
            tools = (await session.list_tools()).tools
            assert {tool.name for tool in tools} == {
                "list_alerts", "get_alert", "host_history", "get_flow", "model_status",
            }
            default_queue = await session.call_tool("list_alerts", {})
            assert not default_queue.isError
            assert [item["alert_id"] for item in default_queue.structuredContent["items"]] == [
                "alert-001", "alert-002", "alert-003"
            ]
            result = await session.call_tool("list_alerts", {"limit": 1, "severity": "low"})
            assert not result.isError
            items = result.structuredContent["items"]
            assert len(items) == 1 and items[0]["alert_id"] == "alert-002"
            detail = await session.call_tool("get_alert", {"alert_id": "alert-002"})
            assert not detail.isError and detail.structuredContent == items[0]
            invalid = await session.call_tool("list_alerts", {"limit": 0})
            assert invalid.isError
            missing = await session.call_tool("get_alert", {"alert_id": "alert-999"})
            assert missing.isError and "HTTP 404" in missing.content[0].text

    print("PASS: API readiness and read scope, MCP allowlist, filtering, detail, and validation")


if __name__ == "__main__":
    asyncio.run(main())
    app = AppTest.from_file(Path("ui/app.py").resolve(), default_timeout=30).run()
    assert not app.exception
    assert any(button.label == "Start replay" for button in app.button)
    assert any("Start a replay to populate the alert queue" in notice.value for notice in app.info)
    print("PASS: Streamlit rendered the pre-replay dashboard")
