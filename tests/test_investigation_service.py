from uuid import uuid4

import httpx
from fastapi.testclient import TestClient

from api import investigation_service
from pipeline.investigation.contracts import Investigation


def test_follow_up_reuses_saved_cutoff_and_stores_result_in_same_session(monkeypatch):
    token = "test-investigation-service-credential"
    monkeypatch.setenv("MOAT_INVESTIGATION_TOKEN", token)
    monkeypatch.setenv("MOAT_INTERNAL_API", "http://detector")
    session_id = str(uuid4())
    older = {
        "run_id": "1" * 32, "alert_id": "alert-" + "2" * 32, "through": "2026-12-03T08:00:00+00:00",
        "host_id": "host-0001", "flow_id": "flow-" + "3" * 32, "model_version": "rf-test",
        "case_id": str(uuid4()),
    }
    report = {
        "scope": older, "question": None, "status": "partial", "reason": "Provider unavailable",
        "assessment": {"verdict": "inconclusive", "severity": "low", "summary": "One archived flow.",
                       "disposition": "review_manually", "flow_ids": [older["flow_id"]], "source_ids": [], "hypotheses": []},
        "coverage": "Sampled host activity.", "evidence_ids": [older["flow_id"]], "sources": [],
        "reference_version": "fixture", "provider_model": None, "trace": [],
    }
    new_case = str(uuid4())
    requests = []

    def detector(request):
        import json

        requests.append(request.url.path)
        assert request.headers["X-Moat-Investigation-Token"] == token
        if request.method == "GET":
            assert dict(request.url.params) == {
                "session_id": session_id, "run_id": older["run_id"], "alert_id": older["alert_id"],
            }
            return httpx.Response(200, json=[report])
        if request.method == "POST":
            assert json.loads(request.content)["through"] == older["through"]
            return httpx.Response(200, json={"scope": {**older, "case_id": new_case}, "token": "fixture"})
        saved = json.loads(request.content)
        assert request.url.path == f"/v1/investigations/{new_case}"
        assert saved["session_id"] == session_id and saved["scope_token"] == "fixture"
        assert saved["result"]["scope"]["case_id"] == new_case
        return httpx.Response(200, json=saved["result"])

    original_client = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: original_client(transport=httpx.MockTransport(detector), **kwargs))
    monkeypatch.setattr(investigation_service, "configured_provider", lambda: None)
    monkeypatch.setattr(investigation_service, "reference_index", lambda: None)

    async def investigate(grant, *_args, question):
        assert grant.scope.through.isoformat() == older["through"]
        return Investigation.model_validate({**report, "scope": grant.scope, "question": question})

    monkeypatch.setattr(investigation_service, "investigate", investigate)
    request = {"session_id": session_id, "run_id": older["run_id"], "alert_id": older["alert_id"],
               "through": "2026-12-03T09:00:00Z", "question": "What happened earlier this week?"}
    client = TestClient(investigation_service.app)
    assert client.post("/v1/investigate", json=request).status_code == 401
    assert requests == []
    result = client.post("/v1/investigate", json=request, headers={"X-Moat-Investigation-Token": token})
    assert result.status_code == 200, result.text
    assert result.json()["question"] == request["question"]
    assert requests == ["/v1/investigations", "/v1/investigations/scope", f"/v1/investigations/{new_case}"]
