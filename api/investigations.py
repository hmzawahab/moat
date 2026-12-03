import hmac
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID, uuid4

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import APIKeyHeader
from psycopg.types.json import Jsonb
from pydantic import AwareDatetime, TypeAdapter, ValidationError

from api.contracts import AlertID, RunID
from api.store import connect
from pipeline.investigation.contracts import (
    CaseRequest, CaseScope, Investigation, SaveInvestigation, ScopeGrant,
)

router = APIRouter()
dashboard_header = APIKeyHeader(name="X-Moat-Investigation-Token", auto_error=False)
AUDIENCE = "moat-detector-read"
SCOPE_HEADER = "X-Moat-Investigation-Scope"
SCOPE_TTL = timedelta(seconds=120)
parse_time = TypeAdapter(AwareDatetime)


def require_investigator(request: Request, token: Annotated[str | None, Depends(dashboard_header)]):
    secret = request.app.state.investigation_token
    if not secret or token is None or not hmac.compare_digest(token.encode(), secret):
        raise HTTPException(status_code=401, detail="An investigation credential is required")


def signing_key(secret: bytes) -> bytes:
    return hmac.digest(secret, b"moat:investigation-scope:v1", "sha256")


def sign_scope(scope: CaseScope, secret: bytes) -> str:
    now = datetime.now(UTC)
    return jwt.encode(
        {"scope": scope.model_dump(mode="json"), "iat": now, "exp": now + SCOPE_TTL, "aud": AUDIENCE},
        signing_key(secret), algorithm="HS256",
    )


def verify_scope(token: str, secret: bytes) -> CaseScope:
    if not secret or len(token) > 2400:
        raise HTTPException(status_code=401, detail="Invalid investigation scope")
    try:
        payload = jwt.decode(token, signing_key(secret), algorithms=["HS256"], audience=AUDIENCE,
                             options={"require": ["iat", "exp", "aud"]})
        return CaseScope.model_validate(payload["scope"])
    except (jwt.InvalidTokenError, ValidationError, KeyError):
        raise HTTPException(status_code=401, detail="Invalid or expired investigation scope") from None


def authorize_scoped_read(request: Request, token: str) -> CaseScope:
    scope = verify_scope(token, request.app.state.investigation_token)
    route = request.scope["route"].path
    query = request.query_params
    params = request.path_params
    allowed = {
        "/v1/alerts": True,
        "/v1/alerts/{alert_id}": params.get("alert_id") == scope.alert_id,
        "/v1/flows/{flow_id}": params.get("flow_id") == scope.flow_id,
        "/v1/hosts/{host_id}/history": params.get("host_id") == scope.host_id,
        "/v1/model/status": True,
    }
    if request.method != "GET" or not allowed.get(route) or query.getlist("run_id") != [scope.run_id]:
        raise HTTPException(status_code=403, detail="Read exceeds the investigation scope")
    if route == "/v1/model/status":
        return scope
    try:
        cutoffs = query.getlist("through")
        valid = len(cutoffs) == 1 and parse_time.validate_python(cutoffs[0]) == scope.through
        if route == "/v1/hosts/{host_id}/history":
            starts = query.getlist("since")
            valid = valid and len(starts) == 1 and scope.since <= parse_time.validate_python(starts[0]) <= scope.through
    except ValidationError:
        valid = False
    if not valid:
        raise HTTPException(status_code=403, detail="Read exceeds the investigation cutoff")
    return scope


@router.post("/v1/investigations/scope", dependencies=[Depends(require_investigator)])
def create_scope(body: CaseRequest, request: Request) -> ScopeGrant:
    with connect() as db:
        record = db.execute(
            """
            SELECT f.source_host_id AS host_id, a.flow_id, a.model_version
            FROM replay_alerts a JOIN replay_flows f USING (run_id, flow_id)
            JOIN replay_runs r USING (run_id)
            WHERE a.alert_id = %(alert)s AND a.run_id = %(run)s
              AND f.event_time <= %(through)s AND r.observed_at >= %(through)s
            """, {"alert": body.alert_id, "run": body.run_id, "through": body.through},
        ).fetchone()
    if record is None:
        raise HTTPException(status_code=404, detail="Alert is outside this replay snapshot")
    scope = CaseScope(**body.model_dump(), **record, case_id=uuid4())
    return ScopeGrant(scope=scope, token=sign_scope(scope, request.app.state.investigation_token))


@router.put("/v1/investigations/{case_id}", dependencies=[Depends(require_investigator)])
def save_investigation(case_id: UUID, body: SaveInvestigation, request: Request) -> Investigation:
    scope = verify_scope(body.scope_token, request.app.state.investigation_token)
    if case_id != scope.case_id or body.result.scope != scope:
        raise HTTPException(status_code=403, detail="Result does not match the investigation scope")
    result = body.result.model_dump(mode="json")
    values = (case_id, body.session_id, scope.run_id, scope.alert_id, Jsonb(result))
    with connect() as db:
        row = db.execute(
            """
            INSERT INTO investigations (case_id, session_id, run_id, alert_id, result)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (case_id) DO NOTHING RETURNING case_id
            """, values,
        ).fetchone()
        if row is None:
            stored = db.execute("SELECT session_id, result FROM investigations WHERE case_id = %s", (case_id,)).fetchone()
            if stored["session_id"] != body.session_id or result != stored["result"]:
                raise HTTPException(status_code=409, detail="This investigation already has a result")
    return body.result


@router.get("/v1/investigations", dependencies=[Depends(require_investigator)])
def list_investigations(session_id: UUID, run_id: RunID, alert_id: AlertID) -> list[Investigation]:
    with connect() as db:
        rows = db.execute(
            """
            SELECT result FROM investigations WHERE session_id = %s AND run_id = %s AND alert_id = %s
            ORDER BY created_at DESC, case_id LIMIT 12
            """, (session_id, run_id, alert_id),
        ).fetchall()
    return [Investigation.model_validate(row["result"]) for row in rows]
