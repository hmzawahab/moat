from types import SimpleNamespace
from uuid import uuid4

import pytest
import requests
from streamlit.testing.v1 import AppTest

from pipeline.investigation.contracts import Investigation
from ui import investigation

RUN = "a" * 32
AT = "2026-12-03T08:03:00Z"
MODEL = {"dataset": "Synthetic fixture", "model_version": "rf-fixture", "threshold": 0.5}
ALERTS = [{
    "alert_id": "alert-" + digit * 32, "host_id": host, "severity": severity, "score": score, "event_time": AT,
    "run_id": RUN, "flow_id": "flow-" + digit * 32, "model_version": MODEL["model_version"],
} for digit, host, severity, score in (("b", "host-0001", "high", 0.97), ("c", "host-0002", "medium", 0.81))]


class DashboardFixture:
    def __init__(self):
        self.offline = False
        self.current = {"run_id": RUN, "status": "completed", "observed_at": AT, "processed": 12, "total_flows": 12}
        self.alerts = list(ALERTS)
        self.timeline_reads = []
        self.history_reads = []
        self.history = {}
        self.writes = []
        self.proposal = None

    def response(self, value):
        return SimpleNamespace(json=lambda: value, raise_for_status=lambda: None, ok=True)

    def get(self, url, *, params=None, **_):
        path = url.removeprefix("http://dashboard-fixture")
        params = params or {}
        if self.offline:
            raise requests.ConnectionError()
        if path == "/v1/replays/current":
            return self.response(self.current)
        if path == "/v1/model/status":
            return self.response(MODEL)
        if path == "/v1/alerts":
            rows = [row for row in self.alerts if not params.get("severity") or params["severity"] == row["severity"]]
            return self.response({"items": rows})
        if path.startswith("/v1/alerts/"):
            return self.response(next(row for row in ALERTS if row["alert_id"] == path.rsplit("/", 1)[-1]))
        if path.endswith("/timeline"):
            self.timeline_reads.append(params)
            return self.response([{"start_at": "2026-12-03T08:00:00Z", "end_at": AT, "flows": 12, "alerts": 2}])
        if path == "/v1/investigations":
            self.history_reads.append(params)
            return self.response(self.history.get((params["session_id"], params["alert_id"]), []))
        raise AssertionError(path)

    def post(self, url, *, json, **_):
        assert url.endswith("/v1/investigations/scope")
        alert = next(row for row in ALERTS if row["alert_id"] == json["alert_id"])
        return self.response({
            "scope": {**json, "host_id": alert["host_id"], "flow_id": alert["flow_id"],
                      "model_version": MODEL["model_version"], "case_id": str(uuid4())},
            "token": "fixture-scope",
        })

    def put(self, url, *, json, **_):
        assert "/v1/investigations/" in url
        result = json["result"]
        key = (json["session_id"], result["scope"]["alert_id"])
        self.history.setdefault(key, []).insert(0, result)
        return self.response(result)

    def analyst(self, method, url, **kwargs):
        path = url.removeprefix("http://dashboard-fixture")
        if method == "POST" and path == "/v1/proposals":
            args = kwargs["json"]
            assert args == {"kind": "block_host", "run_id": RUN, "alert_id": ALERTS[0]["alert_id"]}
            self.proposal = {
                "proposal_id": str(uuid4()), "kind": "block_host", "model_version": MODEL["model_version"],
                "run_id": RUN, "expires_at": "2099-01-01T00:00:00Z", "decision": None, "preview": "fixed-receipt",
                "args": {"host_id": ALERTS[0]["host_id"], "alert_id": ALERTS[0]["alert_id"],
                         "flow_id": ALERTS[0]["flow_id"], "effect": "Mark the host in this replay."},
            }
            return self.response(self.proposal)
        if method == "GET" and path == f"/v1/proposals/{self.proposal['proposal_id']}":
            return self.response(self.proposal)
        if method == "PUT" and path.endswith("/decision"):
            self.writes.append(kwargs["json"])
            self.proposal.update(decision="approve", decided_by="local-analyst", decided_at=AT)
            return self.response(self.proposal)
        raise AssertionError(path)


@pytest.fixture
def dashboard(monkeypatch):
    for key, value in {
        "ENDPOINT_BASE_URL": "http://dashboard-fixture", "MOAT_READ_TOKEN": "fixture-read",
        "MOAT_REPLAY_TOKEN": "fixture-replay", "MOAT_ANALYST_TOKEN": "fixture-analyst",
        "MOAT_INVESTIGATION_TOKEN": "fixture-investigation", "MOAT_AUTH_MODE": "local",
    }.items():
        monkeypatch.setenv(key, value)
    fixture = DashboardFixture()
    monkeypatch.setattr(requests, "get", fixture.get)
    monkeypatch.setattr(requests, "post", fixture.post)
    monkeypatch.setattr(requests, "put", fixture.put)
    monkeypatch.setattr(requests, "request", fixture.analyst)
    monkeypatch.setattr(investigation, "reference_index", lambda: None)
    monkeypatch.setattr(investigation, "configured_provider", lambda: None)

    async def investigate(grant, *_, question, **_unused):
        return Investigation.model_validate({
            "scope": grant.scope, "question": question, "status": "partial", "reason": "Provider unavailable",
            "assessment": {"verdict": "inconclusive", "severity": "high", "disposition": "review_manually",
                           "summary": f"Evidence for {grant.scope.host_id}", "flow_ids": [grant.scope.flow_id],
                           "source_ids": [], "hypotheses": []}, "evidence_ids": [grant.scope.flow_id],
            "sources": [], "coverage": "Archived records for this host.", "reference_version": "fixture",
            "provider_model": None, "trace": [],
        })

    monkeypatch.setattr(investigation, "investigate", investigate)
    return fixture


def widget(tree, kind, label):
    return next(item for item in getattr(tree, kind) if item.label == label)


def launch():
    tree = AppTest.from_file("../ui/app.py", default_timeout=10).run()
    assert not tree.exception
    return tree


def choose(tree, index):
    widget(tree, "selectbox", "Select alert").select(ALERTS[index]["alert_id"]).run()
    assert not tree.exception


def test_dashboard_empty_and_recovers_from_replay_outage(dashboard):
    dashboard.current = None
    tree = launch()
    assert widget(tree, "button", "Start replay")
    assert "Start a replay" in tree.info[0].value
    dashboard.offline = True
    tree.run()
    assert any("Reconnecting" in item.value for item in tree.warning)
    dashboard.offline = False
    tree.run()
    assert widget(tree, "button", "Start replay")


def test_dashboard_preserves_alert_scope_and_isolates_chat_sessions(dashboard):
    tree = launch()
    choose(tree, 0)
    assert dashboard.timeline_reads[-1] == {"through": AT, "host_id": "host-0001"}
    widget(tree, "button", "Investigate alert").click().run()
    assert any("Provider unavailable" in item.value for item in tree.warning)
    tree.chat_input[0].set_value("Any similar flows this week?").run()
    assert any(item.value == "Any similar flows this week?" for item in tree.text)
    first_session = dashboard.history_reads[-1]["session_id"]
    dashboard.alerts.reverse()
    tree.run()
    assert dashboard.timeline_reads[-1]["host_id"] == "host-0001"
    assert any(item.value == "Any similar flows this week?" for item in tree.text)
    choose(tree, 1)
    assert not tree.chat_input
    assert dashboard.timeline_reads[-1]["host_id"] == "host-0002"
    visitor = launch()
    choose(visitor, 0)
    assert not visitor.chat_input
    assert dashboard.history_reads[-1]["session_id"] != first_session


def test_dashboard_approval_is_explicit_and_reruns_do_not_replay_it(dashboard):
    tree = launch()
    choose(tree, 0)
    tree.session_state[f"case-view:local-analyst:{RUN}"] = "Decisions"
    tree.run()
    widget(tree, "button", "Preview simulated block").click().run()
    assert dashboard.writes == []
    widget(tree, "button", "Approve").click().run()
    assert dashboard.writes == [{"choice": "approve", "preview": "fixed-receipt"}]
    assert any("Approved by local-analyst" in item.value for item in tree.success)
    tree.run()
    assert len(dashboard.writes) == 1
    choose(tree, 1)
    assert all(item.label != "Approve" for item in tree.button)
    assert len(dashboard.writes) == 1
