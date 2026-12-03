"""Run against a fresh disposable Postgres database using DATABASE_URL."""

import concurrent.futures
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from secrets import token_hex
from uuid import uuid4

import requests

from api.investigations import SCOPE_HEADER
from api.store import connect
from data_prep.prepare import prepare_synthetic
from pipeline.analyst_auth import mint_analyst
from pipeline.detector import Detector
from pipeline.train import train_and_export


def wait_for(fetch, condition):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            item = fetch()
            if condition(item):
                return item
        except requests.ConnectionError:
            pass
        time.sleep(0.10)
    raise AssertionError("Expected state was never reached")


def exercise(base, env, selected_flow):
    read = {"X-Moat-Read-Token": env["MOAT_READ_TOKEN"]}
    controller = {"X-Moat-Replay-Token": env["MOAT_REPLAY_TOKEN"]}
    investigation = {"X-Moat-Investigation-Token": env["MOAT_INVESTIGATION_TOKEN"]}

    def request(method, path, headers=None, expected=200, **kwargs):
        response = requests.request(method, base + path, headers=headers, timeout=5, **kwargs)
        assert response.status_code == expected, (method, path, response.status_code, response.text)
        return response.json()

    def analyst(method, path, *, actor="local-analyst", **kwargs):
        assertion = mint_analyst(env["MOAT_ANALYST_TOKEN"].encode(), actor)
        return request(method, path, {"X-Moat-Analyst-Assertion": assertion}, **kwargs)

    def decision(plan, choice="approve", **kwargs):
        return analyst("PUT", f"/v1/proposals/{plan['proposal_id']}/decision",
                       json={"choice": choice, "preview": plan["preview"]}, **kwargs)

    def replay(run=None, action=None):
        return request("POST", f"/v1/replays/{run}/commands" if run else "/v1/replays", controller,
                       json={"request_id": str(uuid4()), **({"action": action} if action else {})})

    def state(run):
        return request("GET", f"/v1/replays/{run}", read)

    def ledger(run):
        data = []
        for offset in range(0, 200, 50):
            page = request("GET", "/v1/alerts", read, params={"run_id": run, "limit": 50, "offset": offset})
            data.extend(page["items"])
            if "next_offset" not in page:
                break
        return data

    wait_for(lambda: request("GET", "/readyz"), lambda item: item["status"] == "ready")
    assert request("GET", "/v1/replays/current", read) is None
    for credentials in (None, read, controller, investigation):
        request("POST", "/v1/proposals", credentials, expected=401, json={"kind": "train"})
    analyst("GET", "/v1/proposals", actor="reader", expected=401)
    original = request("GET", "/v1/model/status", read)

    run = replay()["run_id"]
    first_state = wait_for(lambda: state(run), lambda row: row["status"] == "completed")
    before = ledger(run)
    feedback = next(alert for alert in before if alert["flow_id"] == selected_flow)
    other = next(alert for alert in before if alert["host_id"] != feedback["host_id"])
    block = {"kind": "block_host", "run_id": run, "alert_id": feedback["alert_id"]}
    plan = analyst("POST", "/v1/proposals", json=block)
    assert analyst("POST", "/v1/proposals", json=block) == plan
    assert plan["args"]["host_id"] == feedback["host_id"]
    second = analyst("POST", "/v1/proposals", json={**block, "alert_id": other["alert_id"]})
    scope = request("POST", "/v1/investigations/scope", investigation, json={
        "run_id": run, "alert_id": feedback["alert_id"], "through": first_state["observed_at"],
    })
    timeline = f"/v1/replays/{run}/timeline"
    cutoff = feedback["event_time"]
    totals = request("GET", timeline, read, params={"through": first_state["observed_at"]})
    assert 0 < len(totals) <= 32
    assert sum(bucket["flows"] for bucket in totals) == first_state["total_flows"]
    host_params = {"through": cutoff, "host_id": feedback["host_id"]}
    by_host = request("GET", timeline, read, params=host_params)
    request("GET", timeline, {SCOPE_HEADER: scope["token"]}, params=host_params, expected=403)
    with connect() as db:
        expected = db.execute(
            "SELECT count(*) AS n FROM replay_flows WHERE run_id = %s AND event_time <= %s "
            "AND %s IN (source_host_id, destination_host_id)", (run, cutoff, feedback["host_id"]),
        ).fetchone()["n"]
    assert sum(bucket["flows"] for bucket in by_host) == expected > 0
    print("PASS bounded replay-time timeline counts and host scope")
    request("PUT", f"/v1/proposals/{plan['proposal_id']}/decision", {SCOPE_HEADER: scope["token"]},
            expected=401, json={"choice": "approve", "preview": plan["preview"]})
    request("PUT", f"/v1/proposals/{plan['proposal_id']}/decision", expected=401,
            json={"choice": "approve", "preview": plan["preview"]})
    decision({**plan, "preview": second["preview"]}, expected=409)
    assert decision(plan, "reject")["decision"] == "reject"
    decision(plan, expected=409)
    assert analyst("GET", "/v1/simulated-blocks", params={"run_id": run}) == []

    with connect() as db:
        db.execute("UPDATE analyst_proposals SET expires_at = now() - interval '1 second' WHERE proposal_id = %s",
                   (second["proposal_id"],))
    expired = analyst("GET", f"/v1/proposals/{second['proposal_id']}")
    assert "expired" in decision(expired, expected=409)["detail"]
    fresh = analyst("POST", "/v1/proposals", json={**block, "alert_id": other["alert_id"]})
    assert fresh["proposal_id"] != second["proposal_id"]
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda _: decision(fresh), range(6)))
    assert all(item == results[0] for item in results)
    assert len(analyst("GET", "/v1/simulated-blocks", params={"run_id": run})) == 1
    decision(fresh, "reject", expected=409)
    analyst("POST", "/v1/proposals", json={"kind": "train"}, expected=409)
    assert analyst("GET", "/v1/adaptation/jobs") == []
    print("PASS simulated block rejection, bound receipts, authorization, expiry, concurrent idempotency")

    verdict_path = f"/v1/alerts/{feedback['alert_id']}/verdict"
    verdict = {"verdict_id": str(uuid4()), "model_version": feedback["model_version"], "verdict": "confirmed"}
    assert analyst("PUT", verdict_path, json={**verdict, "verdict": "uncertain"})["eligible"] is False
    analyst("POST", "/v1/proposals", json={"kind": "train"}, expected=409)
    verdict["verdict_id"] = str(uuid4())
    response = analyst("PUT", verdict_path, json=verdict)
    assert response["eligible"]
    assert analyst("PUT", verdict_path, json=verdict) == response
    analyst("PUT", verdict_path, json={**verdict, "verdict": "false_alarm"}, expected=409)

    def scheduled(label_id):
        return wait_for(lambda: analyst("GET", "/v1/proposals"), lambda rows: any(
            row["kind"] == "train" and row["decision"] is None and row["args"]["feedback"][0]["verdict_id"] == label_id
            for row in rows
        ))

    def train_preview(label_id):
        return next(row for row in scheduled(label_id) if row["kind"] == "train"
                    and row["args"]["feedback"][0]["verdict_id"] == label_id)

    def job(job_id, status):
        return next(row for row in wait_for(lambda: analyst("GET", "/v1/adaptation/jobs"), lambda rows: any(
            item["job_id"] == job_id and item["status"] == status for item in rows
        )) if row["job_id"] == job_id)

    fail_plan = train_preview(verdict["verdict_id"])
    assert analyst("GET", "/v1/adaptation/jobs") == []
    assert decision(fail_plan)["outcome"]["candidate_queued"]
    assert job(fail_plan["proposal_id"], "failed")["result"]["promotable"] is False
    assert request("GET", "/v1/model/status", read) == original

    verdict.update(verdict_id=str(uuid4()), verdict="false_alarm")
    analyst("PUT", verdict_path, json=verdict)
    stale = train_preview(verdict["verdict_id"])
    verdict["verdict_id"] = str(uuid4())
    analyst("PUT", verdict_path, json=verdict)
    decision(stale, expected=409)
    pass_plan = train_preview(verdict["verdict_id"])
    decision(pass_plan)
    ready = job(pass_plan["proposal_id"], "ready")
    assert ready["result"]["method"] == "threshold"
    assert request("GET", "/v1/model/status", read) == original
    promote = analyst("POST", "/v1/proposals", json={"kind": "promote", "job_id": ready["job_id"]})
    assert promote["args"]["candidate_version"] == ready["version"]
    assert decision(promote, "reject")["outcome"]["promoted"] is False
    job(pass_plan["proposal_id"], "rejected")
    assert request("GET", "/v1/model/status", read) == original

    verdict["verdict_id"] = str(uuid4())
    analyst("PUT", verdict_path, json=verdict)
    pass_plan = train_preview(verdict["verdict_id"])
    decision(pass_plan)
    ready = job(pass_plan["proposal_id"], "ready")
    promote = analyst("POST", "/v1/proposals", json={"kind": "promote", "job_id": ready["job_id"]})
    with connect() as db:
        db.execute("UPDATE analyst_proposals SET expires_at = now() - interval '1 second' WHERE proposal_id = %s",
                   (promote["proposal_id"],))
    expired = analyst("GET", f"/v1/proposals/{promote['proposal_id']}")
    assert "expired" in decision(expired, expected=409)["detail"]
    promote = analyst("POST", "/v1/proposals", json={"kind": "promote", "job_id": ready["job_id"]})
    assert promote["proposal_id"] != expired["proposal_id"]

    pending_block = analyst("POST", "/v1/proposals", json=block)
    new_run = replay(run, "reset")["run_id"]
    wait_for(lambda: state(new_run), lambda row: 0 < row["processed"] < row["total_flows"])
    paused = replay(new_run, "pause")
    assert 0 < paused["processed"] < paused["total_flows"]
    decision(pending_block, expected=409)
    prior_rows = ledger(new_run)
    assert decision(promote)["outcome"]["promoted"]
    assert decision(promote)["outcome"]["promoted"]
    promoted = request("GET", "/v1/model/status", read)
    assert promoted["model_version"] == ready["version"]
    replay(new_run, "resume")
    wait_for(lambda: state(new_run), lambda row: row["status"] == "completed")
    rows = ledger(new_run)
    assert all(item in rows for item in prior_rows)
    assert ledger(run) == before
    assert request("GET", "/v1/model/status", {SCOPE_HEADER: scope["token"]}, params={"run_id": run}) == original

    with connect() as db:
        versions = db.execute("SELECT model_version FROM replay_flows WHERE run_id = %s ORDER BY sequence", (new_run,)).fetchall()
        cut = paused["processed"]
        assert len(versions) == paused["total_flows"]
        assert all(row["model_version"] == original["model_version"] for row in versions[:cut])
        assert all(row["model_version"] == ready["version"] for row in versions[cut:])
        counts = db.execute("SELECT event, count(*) AS n FROM analyst_audit GROUP BY event").fetchall()
        events = {row["event"]: row["n"] for row in counts}
        assert events["block_host_approved"] == events["block_host_rejected"] == events["promote_approved"] == 1
        assert events["promote_rejected"] == 1
        assert events["verdict_recorded"] == 5
    print("PASS separately saved verdicts, scheduled previews, stale and failed candidates, independently approved promotion")
    print(f"PASS detector version boundary at flow {paused['processed']} with prior evidence preserved")
    return promoted


def main():
    with connect() as db:
        assert db.execute("SELECT to_regclass('replay_runs') AS table_name").fetchone()["table_name"] is None, (
            "Use an empty disposable database for this smoke"
        )
    with tempfile.TemporaryDirectory() as tmp:
        bundle = Path(tmp) / "bundle"
        splits, provenance = prepare_synthetic()
        manifest = train_and_export(splits, provenance, "Module 4 synthetic acceptance fixture", bundle)
        detector = Detector.load(bundle)
        scores = detector.score(detector.flows)
        # Lower the starting threshold for this fixture to produce a known reviewable false positive.
        index = max((index for index, score in enumerate(scores) if score < detector.threshold), key=scores.__getitem__)
        manifest["threshold"] = float(scores[index])
        manifest["model_version"] = f"{detector.version}-acceptance"
        (bundle / "manifest.json").write_text(json.dumps(manifest))
        env = {**os.environ, "MOAT_BUNDLE_DIR": str(bundle), "MOAT_REPLAY_INTERVAL": ".25",
               "MOAT_ADAPT_INTERVAL": ".15", "MOAT_REPLAY_BATCH_SIZE": "8", "MOAT_AUTH_MODE": "local",
               **{f"MOAT_{name}_TOKEN": token_hex(32) for name in ("READ", "REPLAY", "INVESTIGATION", "ANALYST")}}
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        command = [
            sys.executable, "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", str(port),
            "--no-access-log",
        ]
        base = f"http://127.0.0.1:{port}"
        with subprocess.Popen(command, env=env) as server:
            try:
                promoted = exercise(base, env, detector.flows[index].flow_id)
            finally:
                server.terminate()
                server.wait(timeout=15)
        with subprocess.Popen(command, env=env) as server:
            try:
                headers = {"X-Moat-Read-Token": env["MOAT_READ_TOKEN"]}
                response = wait_for(lambda: requests.get(base + "/v1/model/status", headers=headers, timeout=5),
                                    lambda item: item.ok)
                assert response.json() == promoted
                print("PASS the promoted detector is active after API restart")
            finally:
                server.terminate()
                server.wait(timeout=15)


if __name__ == "__main__":
    main()
