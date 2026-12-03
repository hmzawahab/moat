"""Run pause and resume checks on either side of an API service restart."""

import asyncio
import json
import os
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from uuid import uuid4

import requests
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

BASE = os.environ["ENDPOINT_BASE_URL"]
READ = {"X-Moat-Read-Token": os.environ["MOAT_READ_TOKEN"]}
CONTROL = {"X-Moat-Replay-Token": os.environ["MOAT_REPLAY_TOKEN"]}
CHECKPOINT = Path("/tmp/moat-module2-checkpoint.json")


def fetch(path, **params):
    response = requests.get(BASE + path, headers=READ, params=params, timeout=5)
    response.raise_for_status()
    return response.json()


def send(path, request_id=None, **body):
    return requests.post(
        BASE + path, headers=CONTROL, json={"request_id": request_id or str(uuid4()), **body}, timeout=5,
    )


def wait_for(run_id, predicate):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        state = fetch(f"/v1/replays/{run_id}")
        if predicate(state):
            return state
        time.sleep(0.2)
    raise AssertionError(f"Replay did not reach the expected state: {state}")


def pause_replay():
    assert fetch("/v1/replays/current") is None
    assert requests.post(
        BASE + "/v1/replays", headers=READ, json={"request_id": str(uuid4())}, timeout=5,
    ).status_code == 401
    request_id = str(uuid4())
    response = send("/v1/replays", request_id)
    response.raise_for_status()
    started = response.json()
    assert send("/v1/replays", request_id).json() == started
    run = started["run_id"]
    commands = f"/v1/replays/{run}/commands"
    assert send(commands, request_id, action="reset").status_code == 409
    assert send("/v1/replays").status_code == 409
    wait_for(run, lambda state: state["processed"] > 0)
    pause_id = str(uuid4())
    response = send(commands, pause_id, action="pause")
    response.raise_for_status()
    paused = response.json()
    assert paused["status"] == "paused" and paused["processed"] < paused["total_flows"]
    assert send(commands, pause_id, action="pause").json() == paused
    time.sleep(1.3)
    assert fetch(f"/v1/replays/{run}") == paused
    CHECKPOINT.write_text(json.dumps(paused))
    print(f"PASS: read authorization, idempotency, pause, and frozen cursor at flow {paused['processed']}")


def all_alerts(run):
    offset = 0
    ledger = []
    while True:
        page = fetch("/v1/alerts", run_id=run, limit=17, offset=offset)
        ledger.extend(page["items"])
        if "next_offset" not in page:
            break
        assert page["next_offset"] == offset + 17
        offset = page["next_offset"]
    assert ledger and len({item["flow_id"] for item in ledger}) == len(ledger)
    return ledger


async def inspect_mcp(alert, through):
    server = StdioServerParameters(
        command=sys.executable,
        args=[str(Path("pipeline/synapse/synapse_auto_server.py").resolve())],
        env={"ENDPOINT_BASE_URL": BASE, "MOAT_READ_TOKEN": READ["X-Moat-Read-Token"]},
    )
    async with stdio_client(server) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=10)) as session:
            await session.initialize()
            filtered = await session.call_tool("list_alerts", {"run_id": alert["run_id"], "through": through})
            assert not filtered.isError and filtered.structuredContent["items"] == []
            detail = await session.call_tool("get_alert", {
                "alert_id": alert["alert_id"], "run_id": alert["run_id"],
            })
            assert not detail.isError and detail.structuredContent == alert


def resume_and_compare():
    checkpoint = json.loads(CHECKPOINT.read_text())
    run = checkpoint["run_id"]
    assert fetch("/v1/replays/current") == checkpoint
    restored = send(f"/v1/replays/{run}/commands", action="resume")
    restored.raise_for_status()
    assert restored.json()["processed"] == checkpoint["processed"]
    first = wait_for(run, lambda state: state["status"] == "completed")
    alerts = all_alerts(run)

    response = send(f"/v1/replays/{run}/commands", action="reset")
    response.raise_for_status()
    second_id = response.json()["run_id"]
    assert second_id != run and response.json()["processed"] == 0
    assert send(f"/v1/replays/{run}/commands", action="reset").status_code == 409
    second = wait_for(second_id, lambda state: state["status"] == "completed")
    repeated = all_alerts(second_id)
    signature = ("flow_id", "event_time", "severity", "score", "model_version")
    assert [tuple(row[key] for key in signature) for row in alerts] == [
        tuple(row[key] for key in signature) for row in repeated
    ]
    assert {row["alert_id"] for row in alerts}.isdisjoint(row["alert_id"] for row in repeated)
    assert fetch(f"/v1/replays/{run}") == first
    assert first["processed"] == second["processed"] == second["total_flows"]

    alert = alerts[0]
    event_time = alert["event_time"]
    before = "1970-01-01T00:00:00Z"
    assert fetch(f"/v1/alerts/{alert['alert_id']}", run_id=run) == alert
    params = {"run_id": run, "since": event_time, "through": event_time}
    history = fetch(f"/v1/hosts/{alert['host_id']}/history", **params)
    assert alert["flow_id"] in {row["flow_id"] for row in history["items"]}
    evidence = fetch(f"/v1/flows/{alert['flow_id']}", run_id=run, through=event_time)
    assert evidence["run_id"] == run and evidence["event_time"] == event_time
    assert requests.get(BASE + f"/v1/flows/{alert['flow_id']}", headers=READ,
                        params={"run_id": run, "through": before}, timeout=5).status_code == 404
    assert requests.get(BASE + f"/v1/alerts/{alert['alert_id']}", headers=READ,
                        params={"run_id": second_id}, timeout=5).status_code == 404
    assert fetch("/v1/model/status")["model_version"] == alert["model_version"]
    asyncio.run(inspect_mcp(alert, before))
    print(f"PASS: restart recovery, two deterministic runs of {first['processed']} flows and {len(alerts)} alerts, scoped evidence and MCP")


if __name__ == "__main__":
    {"pause": pause_replay, "resume": resume_and_compare}[sys.argv[1]]()
