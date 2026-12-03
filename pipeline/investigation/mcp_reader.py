import os
import sys
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

from langchain_core.messages import ToolMessage
from langchain_core.tools import ToolException
from langchain_mcp_adapters.tools import load_mcp_tools
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER = Path(__file__).resolve().parents[1] / "synapse/synapse_auto_server.py"
READ_TOOLS = frozenset({"list_alerts", "get_alert", "host_history", "get_flow", "model_status"})


@asynccontextmanager
async def open_reader(base_url: str, token: str):
    params = StdioServerParameters(
        command=sys.executable, args=[str(SERVER)],
        env={"ENDPOINT_BASE_URL": base_url, "MOAT_INVESTIGATION_SCOPE": token},
    )
    with open(os.devnull, "w") as stderr:
        async with stdio_client(params, errlog=stderr) as (reader, writer):
            async with ClientSession(reader, writer, read_timeout_seconds=timedelta(seconds=7)) as session:
                await session.initialize()
                tools = await load_mcp_tools(session, handle_tool_errors=False)
                available = {tool.name: tool for tool in tools}
                if available.keys() != READ_TOOLS or len(tools) != len(READ_TOOLS):
                    raise ToolException("Unexpected Moat tool catalogue")

                async def invoke(name, args):
                    if name not in READ_TOOLS:
                        raise ToolException("Read tool is outside the Moat allowlist")
                    response = await available[name].ainvoke({
                        "type": "tool_call", "name": name, "id": uuid4().hex, "args": args,
                    })
                    if not isinstance(response, ToolMessage) or not response.artifact:
                        raise ToolException("Read tool returned no structured evidence")
                    result = response.artifact.get("structured_content")
                    if not isinstance(result, dict):
                        raise ToolException("Invalid evidence payload")
                    return result

                yield invoke
