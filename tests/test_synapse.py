import asyncio
import json
import os
import subprocess
import sys
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER = Path(__file__).resolve().parents[1] / "pipeline/synapse/synapse_auto_server.py"


def test_stalled_detector_reports_timeout():
    release = threading.Event()

    class StalledDetector(BaseHTTPRequestHandler):
        def do_GET(self):
            release.wait(timeout=8)

    with ThreadingHTTPServer(("127.0.0.1", 0), StalledDetector) as detector:
        thread = threading.Thread(target=detector.serve_forever, daemon=True)
        thread.start()

        async def call_tool():
            server = StdioServerParameters(
                command=sys.executable,
                args=[str(SERVER)],
                env={
                    "ENDPOINT_BASE_URL": f"http://127.0.0.1:{detector.server_port}",
                    "MOAT_READ_TOKEN": "test-read-only",
                },
            )
            async with stdio_client(server) as (read, write):
                async with ClientSession(
                    read, write, read_timeout_seconds=timedelta(seconds=7)
                ) as session:
                    await session.initialize()
                    result = await session.call_tool("list_alerts", {})
                    assert result.isError
                    assert "Detector read timed out" in result.content[0].text

        try:
            asyncio.run(asyncio.wait_for(call_tool(), timeout=12))
        finally:
            release.set()
            detector.shutdown()
            thread.join()


def test_stdio_process_exits_cleanly_after_eof():
    request = (
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":'
        '{"protocolVersion":"2025-03-26","capabilities":{},'
        '"clientInfo":{"name":"moat-test","version":"1"}}}\n'
    )
    with subprocess.Popen(
        [sys.executable, str(SERVER)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={"PATH": os.defpath},
    ) as process:
        try:
            stdout, stderr = process.communicate(request, timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            pytest.fail("MCP process did not exit after stdin closed")

    assert process.returncode == 0, stderr
    assert json.loads(stdout)["result"]["serverInfo"]["name"] == "moat-detector"
