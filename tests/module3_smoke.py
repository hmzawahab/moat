"""Exercise the running fixture API, real MCP subprocess, and local Chroma index."""

import asyncio
import os
import sys
import time
from uuid import uuid4

import requests

from pipeline.investigation.contracts import Assessment, ScopeGrant
from pipeline.investigation.provider import configured_provider
from pipeline.investigation.references import ReferenceIndex
from pipeline.investigation.workflow import investigate

BASE = os.environ["ENDPOINT_BASE_URL"]
READ = {"X-Moat-Read-Token": os.environ["MOAT_READ_TOKEN"]}
CONTROL = {"X-Moat-Replay-Token": os.environ["MOAT_REPLAY_TOKEN"]}
DASHBOARD = {"X-Moat-Investigation-Token": os.environ["MOAT_INVESTIGATION_TOKEN"]}


def get(path, headers=READ, **params):
    return requests.get(BASE + path, headers=headers, params=params, timeout=5)


def post(path, payload, headers=DASHBOARD):
    return requests.post(BASE + path, json=payload, headers=headers, timeout=5)


def fixture_alert():
    model = get("/v1/model/status")
    model.raise_for_status()
    assert model.json()["dataset"] == "Synthetic flow fixture", "Use a synthetic fixture for the provider smoke"
    run = get("/v1/replays/current").json()
    if run is None:
        response = post("/v1/replays", {"request_id": str(uuid4())}, CONTROL)
        response.raise_for_status()
        run = response.json()
    else:
        response = post(f"/v1/replays/{run['run_id']}/commands", {"request_id": str(uuid4()), "action": "reset"}, CONTROL)
        response.raise_for_status()
        run = response.json()
    for _ in range(120):
        snapshot = get(f"/v1/replays/{run['run_id']}").json()
        if snapshot["observed_at"]:
            alerts = get("/v1/alerts", run_id=run["run_id"], through=snapshot["observed_at"]).json()["items"]
            if len(alerts) >= 2:
                return {"run_id": run["run_id"], "through": snapshot["observed_at"], "alert_id": alerts[0]["alert_id"]}
        time.sleep(0.25)
    raise AssertionError("A synthetic alert was unavailable")


def grant_for(selection):
    response = post("/v1/investigations/scope", selection)
    response.raise_for_status()
    return ScopeGrant.model_validate(response.json())


def check_authorization(grant, selection):
    scoped = {"X-Moat-Investigation-Scope": grant.token}
    scope = grant.scope
    args = {"run_id": scope.run_id, "through": scope.through.isoformat()}
    assert post("/v1/investigations/scope", selection, READ).status_code == 401
    assert post("/v1/replays", {"request_id": str(uuid4())}, scoped).status_code == 401
    assert get("/v1/replays/current", scoped, **args).status_code == 403
    scoped_queue = get("/v1/alerts", scoped, **args)
    assert scoped_queue.status_code == 200
    assert [row["alert_id"] for row in scoped_queue.json()["items"]] == [scope.alert_id]
    assert get("/v1/alerts", scoped, **{**args, "run_id": "0" * 32}).status_code == 403
    assert get("/v1/alerts", scoped, **{**args, "through": "2028-01-01T00:00:00Z"}).status_code == 403
    assert get("/v1/alerts/alert-001", scoped, **args).status_code == 403
    assert get("/v1/flows/flow-" + "0" * 32, scoped, **args).status_code == 403
    assert get("/v1/hosts/host-9999/history", scoped, since=scope.since.isoformat(), **args).status_code == 403
    assert get(f"/v1/hosts/{scope.host_id}/history", scoped, since="1970-01-01T00:00:00Z", **args).status_code == 403
    print("PASS: scoped credential is restricted to the selected replay, IDs, time window, and read routes", flush=True)


def persist(grant, result, session_id):
    url = f"{BASE}/v1/investigations/{result.scope.case_id}"
    payload = {"scope_token": grant.token, "session_id": session_id, "result": result.model_dump(mode="json")}
    response = requests.put(url, json=payload, headers=DASHBOARD, timeout=5)
    response.raise_for_status()
    stored = response.json()
    response = requests.put(url, json=payload, headers=DASHBOARD, timeout=5)
    assert response.status_code == 200 and response.json() == stored


class FixtureProvider:
    name = "synthetic-fixture-provider"

    async def assess(self, payload):
        evidence = payload["flows"][0]["flow_id"]
        source = payload["references"][0]["source_id"]
        return Assessment(
            verdict="inconclusive", severity=payload["alert"]["severity"],
            summary="The archived flow has unusual packet and byte counts. Review corroborating logs.",
            disposition="review_manually", flow_ids=[evidence], source_ids=[source], hypotheses=[],
        )


async def main(live):
    provider = configured_provider() if live else FixtureProvider()
    if provider is None:
        raise SystemExit("Live assessment smoke requires NVIDIA_API_KEY or ANTHROPIC_API_KEY")
    selection = fixture_alert()
    grant = grant_for(selection)
    check_authorization(grant, selection)
    index = ReferenceIndex()
    result = await investigate(grant, BASE, index, provider)
    assert result.status == "complete", result.reason
    assert result.assessment.flow_ids and result.assessment.source_ids
    assert [event.tool for event in result.trace] == [
        "get_alert", "get_flow", "host_history", "model_status", "reference_search",
    ]
    session_id = str(uuid4())
    persist(grant, result, session_id)
    if not live:
        followup = grant_for(selection)
        question = "Has this host shown anything similar this week?"
        answer = await investigate(followup, BASE, index, None, question=question)
        assert answer.status == "partial" and answer.question == question
        assert answer.evidence_ids and "gaps in coverage" in answer.coverage
        assert answer.scope.since == result.scope.since
        persist(followup, answer, session_id)
    params = {"run_id": selection["run_id"], "alert_id": selection["alert_id"]}
    history = get("/v1/investigations", DASHBOARD, session_id=session_id, **params)
    history.raise_for_status()
    assert len(history.json()) == (1 if live else 2)
    other = get("/v1/investigations", DASHBOARD, session_id=str(uuid4()), **params)
    assert other.status_code == 200 and other.json() == []
    label = f"Live assessment with {provider.name}" if live else "Fixture provider"
    print(f"PASS: {label}, five scoped tools, Chroma, citations, and case storage", flush=True)


if __name__ == "__main__":
    asyncio.run(main(live="--live" in sys.argv))
