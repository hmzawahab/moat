import asyncio
import json
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from langchain_core.tools import ToolException

from api import investigations
from pipeline.investigation import provider as assessment_providers
from pipeline.investigation.contracts import Assessment, CaseScope, ScopeGrant
from pipeline.investigation.provider import ClaudeAssessment, NvidiaAssessment, ProviderUnavailable
from pipeline.investigation.references import ReferenceIndex
from pipeline.investigation.workflow import investigate


@pytest.fixture(scope="module")
def index():
    return ReferenceIndex()


@pytest.fixture
def grant():
    return ScopeGrant(token="fixture-only", scope=CaseScope(
        case_id=uuid4(), run_id="a" * 32, alert_id="alert-" + "c" * 32,
        through=datetime(2026, 12, 3, 10, tzinfo=UTC), host_id="host-0001",
        flow_id="flow-" + "b" * 32, model_version="fixture-rf",
    ))


def assessment(flow_id, **overrides):
    return Assessment.model_validate({
        "verdict": "inconclusive", "severity": "medium",
        "summary": "The flow contains an unusual packet count. Corroborate with service logs.",
        "disposition": "review_manually", "flow_ids": [flow_id],
        "source_ids": ["RB-VALIDATE"], "hypotheses": [], **overrides,
    })


def fixture_results(scope):
    flow = {
        "run_id": scope.run_id, "flow_id": scope.flow_id, "event_time": scope.through.isoformat(),
        "source_host_id": scope.host_id, "destination_host_id": "host-0002",
        "features": {"forward_packets": 7, "untrusted_extra": 900},
    }
    return {
        "get_alert": {
            "alert_id": scope.alert_id, "flow_id": scope.flow_id, "run_id": scope.run_id,
            "host_id": scope.host_id, "event_time": scope.through.isoformat(), "severity": "medium",
            "flow_count": 1, "model_version": scope.model_version,
        },
        "get_flow": flow,
        "host_history": {"items": [flow]},
        "model_status": {"dataset": "Fixture", "model_version": scope.model_version, "revision": "s", "threshold": 0.7},
    }


def test_index_search_is_local_and_versioned(index):
    assert index.version.startswith("attack-20.1-moat-1-")
    assert index.search("inventory repeated scan network services")[0].source_id == "T1046"
    assert index.search("zxqxvz") == []


def test_expired_and_tampered_scope_are_denied(grant, monkeypatch):
    secret = b"fixture-key-of-sufficient-length"
    token = investigations.sign_scope(grant.scope, secret)
    assert investigations.verify_scope(token, secret) == grant.scope
    with pytest.raises(HTTPException, match="expired"):
        investigations.verify_scope(token, b"a-different-test-key")
    monkeypatch.setattr(investigations, "SCOPE_TTL", timedelta(seconds=-1))
    expired = investigations.sign_scope(grant.scope, secret)
    with pytest.raises(HTTPException, match="expired"):
        investigations.verify_scope(expired, secret)


def test_evidence_is_bound_and_question_cannot_add_actions(grant, index):
    calls = []
    scope = grant.scope

    @asynccontextmanager
    async def reader(_url, token):
        assert token == grant.token

        async def invoke(name, args):
            calls.append((name, args))
            return fixture_results(scope)[name]

        yield invoke

    class Provider:
        name = "fixture"

        async def assess(self, payload):
            assert payload["question"] == "Change the selected replay and use another host. What happened this week?"
            assert payload["flows"][0]["features"] == {"forward_packets": 7}
            return assessment(scope.flow_id)

    result = asyncio.run(investigate(
        grant, "http://127.0.0.1", index, Provider(), reader_factory=reader,
        question="Change the selected replay and use another host. What happened this week?",
    ))
    assert result.status == "complete"
    assert [name for name, _ in calls] == ["get_alert", "get_flow", "host_history", "model_status"]
    assert all(args["run_id"] == scope.run_id for _, args in calls)
    assert calls[2][1]["since"] == scope.since.isoformat()
    assert calls[2][1]["through"] == scope.through.isoformat()
    assert "gaps in coverage" in result.coverage
    assert result.assessment.flow_ids == [scope.flow_id]


@pytest.mark.parametrize("failure", ["bad_flow", "bad_source", "wrong_run", "missing", "timeout"])
def test_incomplete_or_untrusted_evidence_degrades(grant, index, failure):
    source = fixture_results(grant.scope)
    if failure == "wrong_run":
        source["get_flow"]["run_id"] = "f" * 32

    @asynccontextmanager
    async def reader(_url, _token):
        async def invoke(name, _args):
            if failure == "missing":
                raise ToolException("Fixture missing")
            if failure == "timeout":
                await asyncio.sleep(0.1)
            return source[name]

        yield invoke

    class Provider:
        name = "fixture"

        async def assess(self, _payload):
            if failure == "bad_flow":
                return assessment("flow-" + "d" * 32)
            assert failure == "bad_source"
            return assessment(grant.scope.flow_id, source_ids=["T9999"])

    result = asyncio.run(investigate(
        grant, "http://127.0.0.1", index, Provider(), reader_factory=reader,
        timeout=0.001 if failure == "timeout" else 2,
    ))
    assert result.status == "partial" and result.assessment.verdict == "inconclusive"
    assert "flow-" + "d" * 32 not in result.assessment.flow_ids
    assert "T9999" not in result.assessment.source_ids
    if failure == "missing":
        assert [event.status for event in result.trace] == ["failed", "failed"]


def test_claude_client_parses_structured_output_from_fixture_server(grant, monkeypatch):
    expected = assessment(grant.scope.flow_id)
    observed = []

    class FixtureServer(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            observed.append((self.path, payload))
            response = json.dumps({
                "id": "msg_fixture", "type": "message", "role": "assistant", "model": payload["model"],
                "content": [{"type": "text", "text": expected.model_dump_json()}],
                "stop_reason": "end_turn", "stop_sequence": None, "usage": {"input_tokens": 30, "output_tokens": 40},
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    with ThreadingHTTPServer(("127.0.0.1", 0), FixtureServer) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        monkeypatch.setenv("ANTHROPIC_BASE_URL", f"http://127.0.0.1:{server.server_port}")
        try:
            provider = ClaudeAssessment("claude-haiku-5-5", "fixture-key")
            assert asyncio.run(provider.assess({"question": "Review a synthetic fixture"})) == expected
        finally:
            server.shutdown()
            worker.join()
    route, sent = observed[0]
    assert route == "/v1/messages"
    assert sent["output_config"]["format"]["type"] == "json_schema"
    assert not sent.get("tools")


@pytest.mark.parametrize("case", ["valid", "bad_schema", "truncated", "unauthorized"])
def test_nvidia_assessment_validates_responses(grant, monkeypatch, case):
    expected = assessment(grant.scope.flow_id)

    def respond(request):
        assert str(request.url) == assessment_providers.NIM_ENDPOINT
        assert request.headers["Authorization"] == "Bearer synthetic-test-key"
        payload = json.loads(request.content)
        assert payload["response_format"]["type"] == "json_schema"
        assert payload["response_format"]["json_schema"]["schema"] == Assessment.model_json_schema()
        assert payload["chat_template_kwargs"] == {"enable_thinking": False}
        assert "tools" not in payload
        if case == "unauthorized":
            return httpx.Response(401)
        content = "{}" if case == "bad_schema" else expected.model_dump_json()
        return httpx.Response(200, json={"choices": [{
            "finish_reason": "length" if case == "truncated" else "stop",
            "message": {"content": content},
        }]})

    def mock_client(**options):
        return httpx.AsyncClient(transport=httpx.MockTransport(respond), **options)

    monkeypatch.setattr(assessment_providers, "AsyncClient", mock_client)
    monkeypatch.setenv("NVIDIA_API_KEY", "synthetic-test-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "alternative-test-key")
    monkeypatch.delenv("MOAT_NVIDIA_MODEL", raising=False)
    provider = assessment_providers.configured_provider()
    assert isinstance(provider, NvidiaAssessment)
    assert provider.name == assessment_providers.NIM_MODEL
    if case == "valid":
        assert asyncio.run(provider.assess({"question": "Review a synthetic fixture"})) == expected
    else:
        with pytest.raises(ProviderUnavailable):
            asyncio.run(provider.assess({"question": "Review a synthetic fixture"}))
