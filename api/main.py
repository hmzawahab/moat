import os
from contextlib import asynccontextmanager
from hmac import compare_digest
from pathlib import Path
from threading import Event, Thread
from typing import Annotated

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.security import APIKeyHeader
from pydantic import AwareDatetime

from api.contracts import (
    Alert, AlertID, AlertPage, FlowEvidence, FlowID, FlowPage, HostID,
    ModelStatus, ReplayCommand, ReplayRequest, ReplayRun, RunID, Severity,
)
from api.investigations import SCOPE_HEADER, authorize_scoped_read, router as investigation_routes
from api.replay import ReplayError, apply_command, read_run, run_worker
from api.store import connect
from pipeline.detector import Detector

Limit = Annotated[int, Query(ge=1, le=50)]
Offset = Annotated[int, Query(ge=0, le=5000)]
read_header = APIKeyHeader(name="X-Moat-Read-Token", auto_error=False)
replay_header = APIKeyHeader(name="X-Moat-Replay-Token", auto_error=False)


@asynccontextmanager
async def lifespan(app: FastAPI):
    read_token = os.environ["MOAT_READ_TOKEN"]
    if len(read_token) < 32:
        raise RuntimeError("MOAT_READ_TOKEN must be at least 32 characters")
    replay_token = os.environ.get("MOAT_REPLAY_TOKEN", "")
    if replay_token and (len(replay_token) < 32 or replay_token == read_token):
        raise RuntimeError("MOAT_REPLAY_TOKEN must be a separate credential of at least 32 characters")
    investigation_token = os.environ.get("MOAT_INVESTIGATION_TOKEN", "")
    if investigation_token and (len(investigation_token) < 32 or investigation_token in (replay_token, read_token)):
        raise RuntimeError("MOAT_INVESTIGATION_TOKEN must be a separate credential of at least 32 characters")

    app.state.read_token = read_token.encode()
    app.state.replay_token = replay_token.encode()
    app.state.investigation_token = investigation_token.encode()
    app.state.detector = Detector.load(Path(os.environ.get("MOAT_BUNDLE_DIR", "/app/demo-bundle")))
    interval = float(os.environ.get("MOAT_REPLAY_INTERVAL", "1"))
    batch_size = int(os.environ.get("MOAT_REPLAY_BATCH_SIZE", "8"))
    if not 0.05 <= interval <= 10 or not 1 <= batch_size <= 50:
        raise RuntimeError("Invalid replay interval or batch size")

    with connect() as db:
        db.execute(Path(__file__).with_name("fixture.sql").read_text())
        db.execute(Path(__file__).with_name("replay.sql").read_text())
        db.execute(Path(__file__).with_name("investigations.sql").read_text())
    stop = Event()
    worker = Thread(target=run_worker, args=(connect, app.state.detector, stop, interval, batch_size), daemon=True)
    app.state.worker = worker
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join(timeout=8)


app = FastAPI(title="Moat Detector API", version="0.3.0", lifespan=lifespan)
app.include_router(investigation_routes)


def require_read(request: Request, token: Annotated[str | None, Depends(read_header)]) -> None:
    scopes = request.headers.getlist(SCOPE_HEADER)
    if scopes:
        if len(scopes) != 1 or token is not None:
            raise HTTPException(status_code=401, detail="Use a single read credential")
        request.state.investigation_scope = authorize_scoped_read(request, scopes[0])
        return
    if token is None or not compare_digest(token.encode(), request.app.state.read_token):
        raise HTTPException(status_code=401, detail="A Moat read credential is required")


def require_controller(request: Request, token: Annotated[str | None, Depends(replay_header)]) -> None:
    expected = request.app.state.replay_token
    if not expected or token is None or not compare_digest(token.encode(), expected):
        raise HTTPException(status_code=401, detail="A replay controller credential is required")


READ = [Depends(require_read)]
CONTROL = [Depends(require_controller)]


def selected_run(db, run_id):
    run = read_run(db, run_id)
    if run_id is not None and run is None:
        raise HTTPException(status_code=404, detail="Replay run not found")
    return run


@app.get("/healthz")
def health():
    return {"status": "ok"}


@app.get("/readyz")
def ready(request: Request):
    if not request.app.state.worker.is_alive():
        raise HTTPException(status_code=503, detail="Replay worker unavailable")
    try:
        with connect() as db:
            db.execute("SELECT run_id FROM replay_runs LIMIT 1")
    except psycopg.Error:
        raise HTTPException(status_code=503, detail="Replay store unavailable") from None
    return {"status": "ready"}


@app.get("/v1/alerts", dependencies=READ, response_model_exclude_none=True)
def list_alerts(
    request: Request, limit: Limit = 20, severity: Severity | None = None, run_id: RunID | None = None,
    through: AwareDatetime | None = None, offset: Offset = 0,
) -> AlertPage:
    filters = {"limit": limit + 1, "offset": offset, "severity": severity, "through": through}
    scope = getattr(request.state, "investigation_scope", None)
    with connect() as db:
        run = selected_run(db, run_id)
        if run is None:
            rows = db.execute(
                """
                SELECT alert_id, host_id, severity, event_time, flow_count FROM fixture_alerts
                WHERE (%(severity)s::text IS NULL OR severity = %(severity)s)
                  AND (%(through)s::timestamptz IS NULL OR event_time <= %(through)s)
                ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,
                         event_time DESC, alert_id
                LIMIT %(limit)s OFFSET %(offset)s
                """, filters,
            ).fetchall()
        else:
            rows = db.execute(
                """
                SELECT a.alert_id, f.source_host_id AS host_id, a.severity, f.event_time,
                       1 AS flow_count, a.run_id, a.flow_id, a.score, a.model_version
                FROM replay_alerts a JOIN replay_flows f USING (run_id, flow_id)
                WHERE a.run_id = %(run)s
                  AND (%(scope_alert)s::text IS NULL OR a.alert_id = %(scope_alert)s)
                  AND (%(severity)s::text IS NULL OR a.severity = %(severity)s)
                  AND (%(through)s::timestamptz IS NULL OR f.event_time <= %(through)s)
                ORDER BY CASE a.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,
                         f.event_time DESC, a.flow_id
                LIMIT %(limit)s OFFSET %(offset)s
                """, {**filters, "run": run["run_id"], "scope_alert": scope.alert_id if scope else None},
            ).fetchall()
    return AlertPage(items=rows[:limit], next_offset=offset + limit if len(rows) > limit else None)


@app.get("/v1/alerts/{alert_id}", dependencies=READ, response_model_exclude_none=True)
def get_alert(alert_id: AlertID, run_id: RunID | None = None, through: AwareDatetime | None = None) -> Alert:
    filters = {"id": alert_id, "through": through}
    with connect() as db:
        if run_id is None and len(alert_id) == 9:
            row = db.execute(
                """
                SELECT alert_id, host_id, severity, event_time, flow_count FROM fixture_alerts
                WHERE alert_id = %(id)s AND (%(through)s::timestamptz IS NULL OR event_time <= %(through)s)
                """, filters,
            ).fetchone()
        else:
            row = db.execute(
                """
                SELECT a.alert_id, f.source_host_id AS host_id, a.severity, f.event_time,
                       1 AS flow_count, a.run_id, a.flow_id, a.score, a.model_version
                FROM replay_alerts a JOIN replay_flows f USING (run_id, flow_id)
                WHERE a.alert_id = %(id)s AND (%(run)s::text IS NULL OR a.run_id = %(run)s)
                  AND (%(through)s::timestamptz IS NULL OR f.event_time <= %(through)s)
                """, {**filters, "run": run_id},
            ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return Alert.model_validate(row)


@app.get("/v1/hosts/{host_id}/history", dependencies=READ, response_model_exclude_none=True)
def host_history(
    host_id: HostID, run_id: RunID | None = None, since: AwareDatetime | None = None,
    through: AwareDatetime | None = None, limit: Limit = 20, offset: Offset = 0,
) -> FlowPage:
    if since is not None and through is not None and since > through:
        raise HTTPException(status_code=422, detail="History start must be at or before the cutoff")
    with connect() as db:
        run = selected_run(db, run_id)
        if run is None:
            return FlowPage(items=[])
        rows = db.execute(
            """
            SELECT run_id, flow_id, event_time, source_host_id, destination_host_id, features
            FROM replay_flows WHERE run_id = %(run)s
              AND (source_host_id = %(host)s OR destination_host_id = %(host)s)
              AND (%(since)s::timestamptz IS NULL OR event_time >= %(since)s)
              AND (%(through)s::timestamptz IS NULL OR event_time <= %(through)s)
            ORDER BY event_time DESC, flow_id LIMIT %(limit)s OFFSET %(offset)s
            """, {"run": run["run_id"], "host": host_id, "since": since,
                  "through": through, "limit": limit + 1, "offset": offset},
        ).fetchall()
    return FlowPage(items=rows[:limit], next_offset=offset + limit if len(rows) > limit else None)


@app.get("/v1/flows/{flow_id}", dependencies=READ)
def get_flow(flow_id: FlowID, run_id: RunID | None = None, through: AwareDatetime | None = None) -> FlowEvidence:
    with connect() as db:
        run = selected_run(db, run_id)
        row = None if run is None else db.execute(
            """
            SELECT run_id, flow_id, event_time, source_host_id, destination_host_id, features
            FROM replay_flows WHERE run_id = %(run)s AND flow_id = %(flow)s
              AND (%(through)s::timestamptz IS NULL OR event_time <= %(through)s)
            """, {"run": run["run_id"], "flow": flow_id, "through": through},
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Flow not found")
    return FlowEvidence.model_validate(row)


@app.get("/v1/model/status", dependencies=READ)
def model_status(request: Request, run_id: RunID | None = None) -> ModelStatus:
    detector = request.app.state.detector
    if run_id is not None:
        with connect() as db:
            run = selected_run(db, run_id)
        return ModelStatus(dataset=run["dataset"], model_version=run["model_version"], revision=run["revision"],
                           threshold=detector.threshold if run["model_version"] == detector.version else None)
    return ModelStatus(dataset=detector.dataset, model_version=detector.version,
                       revision=detector.revision, threshold=detector.threshold)


@app.get("/v1/replays/current", dependencies=READ)
def current_replay() -> ReplayRun | None:
    with connect() as db:
        row = read_run(db)
    return ReplayRun.model_validate(row) if row else None


@app.get("/v1/replays/{run_id}", dependencies=READ)
def get_replay(run_id: RunID) -> ReplayRun:
    with connect() as db:
        return ReplayRun.model_validate(selected_run(db, run_id))


@app.post("/v1/replays", dependencies=CONTROL)
def start_replay(body: ReplayRequest, request: Request) -> ReplayRun:
    return control_replay(body, request, "start", None)


@app.post("/v1/replays/{run_id}/commands", dependencies=CONTROL)
def command_replay(run_id: RunID, body: ReplayCommand, request: Request) -> ReplayRun:
    return control_replay(body, request, body.action, run_id)


def control_replay(body: ReplayRequest, request: Request, action: str, run_id: str | None) -> ReplayRun:
    try:
        with connect() as db:
            row = apply_command(db, request.app.state.detector, body.request_id, action, run_id)
    except ReplayError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return ReplayRun.model_validate(row)
