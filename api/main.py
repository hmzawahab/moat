import os
from contextlib import asynccontextmanager
from datetime import datetime
from hmac import compare_digest
from pathlib import Path
from typing import Annotated, Literal

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Path as ApiPath, Query
from fastapi.security import APIKeyHeader
from psycopg.rows import dict_row
from pydantic import BaseModel

Severity = Literal["high", "medium", "low"]
read_header = APIKeyHeader(name="X-Moat-Read-Token", auto_error=False)


class Alert(BaseModel):
    alert_id: str
    host_id: str
    severity: Severity
    event_time: datetime
    flow_count: int


class AlertPage(BaseModel):
    items: list[Alert]


@asynccontextmanager
async def lifespan(app: FastAPI):
    read_token = os.environ["MOAT_READ_TOKEN"]
    if len(read_token) < 32:
        raise RuntimeError("MOAT_READ_TOKEN must be at least 32 characters")
    app.state.read_token = read_token.encode()
    sql = Path(__file__).with_name("fixture.sql").read_text()
    with connect() as db:
        db.execute(sql)
    yield


def connect():
    return psycopg.connect(
        os.environ["DATABASE_URL"],
        client_encoding="UTF8",
        connect_timeout=3,
        row_factory=dict_row,
    )


app = FastAPI(title="Moat Detector API", version="0.1.0", lifespan=lifespan)


def require_read(token: Annotated[str | None, Depends(read_header)]) -> None:
    if token is None or not compare_digest(token.encode(), app.state.read_token):
        raise HTTPException(status_code=401, detail="A Moat read credential is required")


@app.get("/healthz")
def health():
    return {"status": "ok"}


@app.get("/readyz")
def ready():
    try:
        with connect() as db:
            db.execute("SELECT alert_id FROM fixture_alerts LIMIT 1")
    except psycopg.Error:
        raise HTTPException(status_code=503, detail="Fixture store unavailable") from None
    return {"status": "ready"}


@app.get("/v1/alerts", dependencies=[Depends(require_read)])
def list_alerts(
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    severity: Severity | None = None,
) -> AlertPage:
    with connect() as db:
        rows = db.execute(
            """
            SELECT alert_id, host_id, severity, event_time, flow_count
            FROM fixture_alerts
            WHERE (%(severity)s::text IS NULL OR severity = %(severity)s)
            ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,
                     event_time DESC, alert_id
            LIMIT %(limit)s
            """,
            {"severity": severity, "limit": limit},
        ).fetchall()
    return AlertPage(items=[Alert.model_validate(row) for row in rows])


@app.get("/v1/alerts/{alert_id}", dependencies=[Depends(require_read)])
def get_alert(alert_id: Annotated[str, ApiPath(pattern=r"^alert-[0-9]{3}$")]) -> Alert:
    with connect() as db:
        row = db.execute(
            "SELECT alert_id, host_id, severity, event_time, flow_count "
            "FROM fixture_alerts WHERE alert_id = %s",
            (alert_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return Alert.model_validate(row)
