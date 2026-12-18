import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from hmac import compare_digest
from pathlib import Path
from threading import Event, Thread
from typing import Annotated

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.security import APIKeyHeader
from pydantic import AwareDatetime

from api.adaptation_worker import run_adaptation
from api.analyst import router as analyst_routes
from api.contracts import (
    Alert, AlertID, AlertPage, FlowEvidence, FlowID, FlowPage, HostID,
    ModelStatus, ReplayCommand, ReplayRequest, ReplayRun, RunID, Severity, TrafficBucket,
)
from api.detectors import DetectorRegistry
from api.investigations import SCOPE_HEADER, authorize_scoped_read, router as investigation_routes
from api import live
from api.replay import ReplayError, apply_command, read_run, run_worker
from api.store import connect
from pipeline.adaptation import AdaptationCorpus
from pipeline.analyst_auth import subjects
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
    analyst_secret = os.environ.get("MOAT_ANALYST_TOKEN", "")
    if analyst_secret and (len(analyst_secret) < 32 or analyst_secret in (read_token, replay_token, investigation_token)):
        raise RuntimeError("MOAT_ANALYST_TOKEN must be a separate credential of at least 32 characters")
    mode = os.environ.get("MOAT_AUTH_MODE", "local")
    app.state.analyst_subjects = subjects(mode)
    if analyst_secret and not app.state.analyst_subjects:
        raise RuntimeError("Configure the authorized OIDC analyst subjects")

    app.state.read_token = read_token.encode()
    app.state.replay_token = replay_token.encode()
    app.state.investigation_token = investigation_token.encode()
    app.state.analyst_secret = analyst_secret.encode()
    bundle = Path(os.environ.get("MOAT_BUNDLE_DIR", "/app/demo-bundle"))
    detector = Detector.load(bundle)
    registry = app.state.registry = DetectorRegistry(detector)
    corpus = app.state.corpus = AdaptationCorpus.load(bundle)
    if corpus and not corpus.feedback_ids.issubset(flow.flow_id for flow in detector.flows):
        raise RuntimeError("Adaptation feedback does not match the replay bundle")
    interval = float(os.environ.get("MOAT_REPLAY_INTERVAL", "1"))
    batch_size = int(os.environ.get("MOAT_REPLAY_BATCH_SIZE", "8"))
    if not 0.05 <= interval <= 10 or not 1 <= batch_size <= 50:
        raise RuntimeError("Invalid replay interval or batch size")
    adapt_interval = float(os.environ.get("MOAT_ADAPT_INTERVAL", "10"))
    min_per_class = app.state.min_per_class = int(os.environ.get("MOAT_ADAPT_MIN_PER_CLASS", "2"))
    if not 0.1 <= adapt_interval <= 300 or not 1 <= min_per_class <= 32:
        raise RuntimeError("Invalid adaptation interval or class minimum")

    app.state.live_config = live.configuration()
    with connect() as db:
        db.execute(Path(__file__).with_name("fixture.sql").read_text())
        db.execute(Path(__file__).with_name("replay.sql").read_text())
        db.execute(Path(__file__).with_name("investigations.sql").read_text())
        db.execute(Path(__file__).with_name("decisions.sql").read_text())
        registry.initialize(db)
        if app.state.live_config:
            live.initialize(db)
    stop = Event()
    app.state.workers = [Thread(target=run_worker, args=(connect, registry, stop, interval, batch_size), daemon=True)]
    if analyst_secret:
        app.state.workers.append(Thread(target=run_adaptation,
                                       args=(connect, registry, corpus, stop, adapt_interval, min_per_class), daemon=True))
    if app.state.live_config:
        app.state.workers.append(Thread(target=live.expire, args=(stop,), daemon=True))
    for worker in app.state.workers:
        worker.start()
    try:
        yield
    finally:
        stop.set()
        for worker in app.state.workers:
            worker.join(timeout=8)


app = FastAPI(title="Moat Detector API", version="0.4.0", lifespan=lifespan)
app.include_router(investigation_routes)
app.include_router(analyst_routes)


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


@app.get("/v1/live/status", dependencies=READ)
def live_status(request: Request):
    config = request.app.state.live_config
    if config is None or getattr(request.state, "investigation_scope", None) is not None:
        raise HTTPException(status_code=404, detail="Live monitoring is unavailable")
    with connect() as db:
        return live.snapshot(db, *config, datetime.now(UTC))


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
    if not all(worker.is_alive() for worker in request.app.state.workers):
        raise HTTPException(status_code=503, detail="A background worker is unavailable")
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
    registry = request.app.state.registry
    scope = getattr(request.state, "investigation_scope", None)
    with connect() as db:
        if run_id is not None:
            run = selected_run(db, run_id)
            dataset, revision = run["dataset"], run["revision"]
            version = scope.model_version if scope else run["model_version"]
        else:
            dataset, revision, version = registry.baseline.dataset, registry.revision, registry.head(db)
        record = registry.version_record(db, version, revision)
        return ModelStatus(dataset=dataset, model_version=version, revision=revision,
                           threshold=record["threshold"] if record else None)


@app.get("/v1/replays/current", dependencies=READ)
def current_replay() -> ReplayRun | None:
    with connect() as db:
        row = read_run(db)
    return ReplayRun.model_validate(row) if row else None


@app.get("/v1/replays/{run_id}", dependencies=READ)
def get_replay(run_id: RunID) -> ReplayRun:
    with connect() as db:
        return ReplayRun.model_validate(selected_run(db, run_id))


@app.get("/v1/replays/{run_id}/timeline", dependencies=READ)
def traffic_timeline(run_id: RunID, through: AwareDatetime, host_id: HostID | None = None) -> list[TrafficBucket]:
    with connect() as db:
        selected_run(db, run_id)
        return db.execute(
            """
            WITH visible AS (
                SELECT f.event_time, a.alert_id
                FROM replay_flows f LEFT JOIN replay_alerts a USING (run_id, flow_id)
                WHERE f.run_id = %(run)s AND f.event_time <= %(through)s
                  AND (%(host)s::text IS NULL OR %(host)s IN (f.source_host_id, f.destination_host_id))
            ), extent AS (
                SELECT min(event_time) AS origin,
                       make_interval(mins => greatest(1, ceil(
                           extract(epoch FROM max(event_time) - min(event_time)) / (31 * 60)
                       )::integer)) AS stride
                FROM visible
            )
            SELECT date_bin(stride, event_time, origin) AS start_at,
                   date_bin(stride, event_time, origin) + stride AS end_at,
                   count(*) AS flows, count(alert_id) AS alerts
            FROM visible CROSS JOIN extent
            GROUP BY 1, 2 ORDER BY 1
            """, {"run": run_id, "through": through, "host": host_id},
        ).fetchall()


@app.post("/v1/replays", dependencies=CONTROL)
def start_replay(body: ReplayRequest, request: Request) -> ReplayRun:
    return control_replay(body, request, "start", None)


@app.post("/v1/replays/{run_id}/commands", dependencies=CONTROL)
def command_replay(run_id: RunID, body: ReplayCommand, request: Request) -> ReplayRun:
    return control_replay(body, request, body.action, run_id)


def control_replay(body: ReplayRequest, request: Request, action: str, run_id: str | None) -> ReplayRun:
    try:
        with connect() as db:
            registry = request.app.state.registry
            detector = registry.load(db, registry.head(db, lock=" FOR SHARE"))
            row = apply_command(db, detector, body.request_id, action, run_id)
    except ReplayError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    return ReplayRun.model_validate(row)
