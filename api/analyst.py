import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID, uuid4

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import APIKeyHeader
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, StringConstraints

from api.contracts import AlertID, RunID
from api.replay import REPLAY_LOCK, read_run
from api.store import connect
from pipeline.adaptation import MAX_BATCH
from pipeline.analyst_auth import verify_analyst

router = APIRouter()
policy_header = APIKeyHeader(name="X-Moat-Analyst-Assertion", auto_error=False)
PLAN_LOCK = 4613
PROPOSAL_TTL = timedelta(minutes=15)
SYSTEM_ACTOR = "adaptation-worker"


class BlockPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["block_host"]
    run_id: RunID
    alert_id: AlertID


class TrainingPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["train"]


class PromotionPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["promote"]
    job_id: UUID


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    choice: Literal["approve", "reject"]
    preview: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict_id: UUID
    verdict: Literal["confirmed", "false_alarm", "uncertain"]
    model_version: Annotated[str, StringConstraints(min_length=1, max_length=100)]
    reason: Annotated[str, StringConstraints(strip_whitespace=True, max_length=320)] | None = None


def require_analyst(request: Request, assertion: Annotated[str | None, Depends(policy_header)]) -> str:
    try:
        return verify_analyst(request.app.state.analyst_secret, assertion or "", request.app.state.analyst_subjects)
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="An authenticated analyst is required") from None


Actor = Annotated[str, Depends(require_analyst)]


def lock_planning(db):
    db.execute("SELECT pg_advisory_xact_lock(%s)", (PLAN_LOCK,))


def audit(db, run_id, actor, event, details):
    db.execute(
        "INSERT INTO analyst_audit (run_id, actor, event, details) VALUES (%s, %s, %s, %s)",
        (run_id, actor, event, Jsonb(details)),
    )


def proposal_receipt(row, actor, secret):
    preview = {key: row[key] for key in ("proposal_id", "kind", "run_id", "revision", "model_version", "args", "expires_at")}
    return hmac.new(secret, json.dumps({**preview, "actor": actor}, sort_keys=True, default=str).encode(), hashlib.sha256).hexdigest()


def proposal_view(row, actor, secret):
    return {**row, "preview": proposal_receipt(row, actor, secret)}


def insert_proposal(db, kind, run_id, revision, model_version, args, owner=None):
    return db.execute(
        """
        INSERT INTO analyst_proposals (proposal_id, kind, run_id, revision, model_version, owner, args, expires_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, now() + %s) RETURNING *
        """, (uuid4(), kind, run_id, revision, model_version, owner, Jsonb(args), PROPOSAL_TTL),
    ).fetchone()


def lookup_proposal(db, proposal_id, actor, *, lock=False):
    row = db.execute(
        "SELECT * FROM analyst_proposals WHERE proposal_id = %s AND (owner IS NULL OR owner = %s)"
        + (" FOR UPDATE" if lock else ""), (proposal_id, actor),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Proposal not found")
    return row


def alert_for_review(db, alert_id):
    row = db.execute(
        """
        SELECT a.alert_id, a.run_id, a.flow_id, a.model_version, f.source_host_id, r.revision
        FROM replay_alerts a JOIN replay_flows f USING (run_id, flow_id) JOIN replay_runs r USING (run_id)
        WHERE a.alert_id = %s
        """, (alert_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Replay alert not found")
    return row


def latest_verdicts(db, revision, flow_ids, *, new=False):
    return db.execute(
        """
        SELECT latest.*, f.features FROM (
            SELECT DISTINCT ON (flow_id) * FROM analyst_verdicts
            WHERE revision = %(revision)s AND flow_id = ANY(%(ids)s)
            ORDER BY flow_id, sequence DESC
        ) latest JOIN replay_flows f USING (run_id, flow_id)
        WHERE latest.verdict <> 'uncertain'
          AND (NOT %(new)s OR NOT EXISTS (
              SELECT 1 FROM consumed_verdicts c WHERE c.verdict_id = latest.verdict_id))
        ORDER BY latest.sequence DESC LIMIT %(limit)s
        """, {"revision": revision, "ids": list(flow_ids), "new": new, "limit": MAX_BATCH},
    ).fetchall()


def feedback_snapshot(rows):
    return [{
        "verdict_id": str(row["verdict_id"]), "flow_id": row["flow_id"], "alert_id": row["alert_id"],
        "run_id": row["run_id"], "reviewed_version": row["reviewed_version"],
        "verdict": row["verdict"], "actor": row["actor"],
    } for row in rows]


def plan_training(db, registry, corpus, min_per_class):
    if corpus is None:
        return None
    lock_planning(db)
    run = read_run(db)
    if run is None or run["revision"] != registry.revision:
        return None
    current = registry.head(db)
    rows = latest_verdicts(db, registry.revision, sorted(corpus.feedback_ids), new=True)
    if not rows:
        return None
    args = {"feedback": feedback_snapshot(rows), "min_per_class": min_per_class, "baseline": registry.baseline.version}
    existing = db.execute(
        """
        SELECT * FROM analyst_proposals WHERE revision = %s AND kind = 'train' AND model_version = %s
          AND args = %s AND decision IS NULL AND expires_at > now()
        ORDER BY created_at DESC LIMIT 1
        """, (registry.revision, current, Jsonb(args)),
    ).fetchone()
    if existing:
        return existing
    row = insert_proposal(db, "train", run["run_id"], registry.revision, current, args)
    audit(db, run["run_id"], SYSTEM_ACTOR, "training_previewed", {"proposal_id": str(row["proposal_id"])})
    return row


def ensure_batch(db, row, batch, *, new=False):
    current = latest_verdicts(db, row["revision"], [item["flow_id"] for item in batch], new=new)
    if feedback_snapshot(current) != batch:
        raise HTTPException(status_code=409, detail="Reviewed labels changed. A new proposal is required")
    return current


@router.put("/v1/alerts/{alert_id}/verdict")
def set_verdict(alert_id: AlertID, body: Verdict, actor: Actor, request: Request):
    with connect() as db:
        lock_planning(db)
        alert = alert_for_review(db, alert_id)
        if alert["model_version"] != body.model_version:
            raise HTTPException(status_code=409, detail="The verdict must reference the reviewed detector version")
        result = db.execute(
            """
            INSERT INTO analyst_verdicts (verdict_id, alert_id, run_id, flow_id, revision, reviewed_version, actor, verdict, reason)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (verdict_id) DO NOTHING RETURNING *
            """, (body.verdict_id, alert_id, alert["run_id"], alert["flow_id"], alert["revision"],
                  body.model_version, actor, body.verdict, body.reason),
        ).fetchone()
        if result is None:
            result = db.execute("SELECT * FROM analyst_verdicts WHERE verdict_id = %s", (body.verdict_id,)).fetchone()
            if tuple(result[key] for key in ("alert_id", "reviewed_version", "actor", "verdict", "reason")) != (
                alert_id, body.model_version, actor, body.verdict, body.reason,
            ):
                raise HTTPException(status_code=409, detail="Verdict identifier already belongs to a different submission")
        else:
            audit(db, alert["run_id"], actor, "verdict_recorded", {"alert_id": alert_id, "verdict_id": str(body.verdict_id), "verdict": body.verdict})
    corpus = request.app.state.corpus
    return {**result, "eligible": bool(corpus and alert["revision"] == request.app.state.registry.revision
                                      and alert["flow_id"] in corpus.feedback_ids and body.verdict != "uncertain")}


@router.post("/v1/proposals")
def create_proposal(body: BlockPlan | TrainingPlan | PromotionPlan, actor: Actor, request: Request):
    state = request.app.state
    with connect() as db:
        if isinstance(body, TrainingPlan):
            row = plan_training(db, state.registry, state.corpus, state.min_per_class)
            if row is None:
                raise HTTPException(status_code=409, detail="No new eligible reviewed feedback is available")
        elif isinstance(body, PromotionPlan):
            lock_planning(db)
            original = db.execute(
                """
                SELECT p.* FROM analyst_proposals p JOIN candidate_jobs j ON j.job_id::text = p.args->>'job_id'
                WHERE p.kind = 'promote' AND j.job_id = %s AND j.revision = %s AND j.baseline = %s AND j.status = 'ready'
                ORDER BY p.created_at DESC LIMIT 1
                """, (body.job_id, state.registry.revision, state.registry.baseline.version),
            ).fetchone()
            if original is None or state.registry.head(db) != original["model_version"]:
                raise HTTPException(status_code=409, detail="The candidate is no longer available for promotion")
            ensure_batch(db, original, original["args"]["feedback"])
            row = original
            if original["expires_at"] <= datetime.now(UTC):
                row = insert_proposal(db, "promote", original["run_id"], original["revision"],
                                      original["model_version"], original["args"])
                audit(db, row["run_id"], actor, "promotion_previewed", {"proposal_id": str(row["proposal_id"])})
        else:
            lock_planning(db)
            db.execute("SELECT pg_advisory_xact_lock(%s)", (REPLAY_LOCK,))
            alert = alert_for_review(db, body.alert_id)
            current = read_run(db, lock=True)
            if current is None or current["run_id"] != body.run_id or alert["run_id"] != body.run_id:
                raise HTTPException(status_code=409, detail="Select an alert in the current replay")
            blocked = db.execute("SELECT 1 FROM simulated_blocks WHERE run_id = %s AND host_id = %s",
                                 (body.run_id, alert["source_host_id"])).fetchone()
            if blocked:
                raise HTTPException(status_code=409, detail="This host is already marked in this simulation")
            args = {"alert_id": body.alert_id, "flow_id": alert["flow_id"], "host_id": alert["source_host_id"],
                    "effect": "Mark this host in the current replay's simulated blocklist. Archived flows remain visible."}
            row = db.execute(
                """
                SELECT * FROM analyst_proposals WHERE run_id = %s AND owner = %s AND kind = 'block_host'
                  AND args = %s AND decision IS NULL AND expires_at > now() ORDER BY created_at DESC LIMIT 1
                """, (body.run_id, actor, Jsonb(args)),
            ).fetchone()
            if row is None:
                row = insert_proposal(db, "block_host", body.run_id, alert["revision"], alert["model_version"], args, actor)
                audit(db, body.run_id, actor, "block_previewed", {"proposal_id": str(row["proposal_id"]), "alert_id": body.alert_id})
    return proposal_view(row, actor, state.analyst_secret)


@router.get("/v1/proposals")
def proposals(actor: Actor, request: Request, run_id: RunID | None = None):
    with connect() as db:
        rows = db.execute(
            """
            SELECT * FROM analyst_proposals WHERE (owner IS NULL OR owner = %(actor)s)
              AND (%(run)s::text IS NULL OR run_id = %(run)s)
            ORDER BY created_at DESC, proposal_id LIMIT 40
            """, {"actor": actor, "run": run_id},
        ).fetchall()
    return [proposal_view(row, actor, request.app.state.analyst_secret) for row in rows]


@router.get("/v1/proposals/{proposal_id}")
def proposal_detail(proposal_id: UUID, actor: Actor, request: Request):
    with connect() as db:
        row = lookup_proposal(db, proposal_id, actor)
    return proposal_view(row, actor, request.app.state.analyst_secret)


@router.put("/v1/proposals/{proposal_id}/decision")
def decide_proposal(proposal_id: UUID, body: Decision, actor: Actor, request: Request):
    state = request.app.state
    with connect() as db:
        row = lookup_proposal(db, proposal_id, actor, lock=True)
        if not hmac.compare_digest(body.preview, proposal_receipt(row, actor, state.analyst_secret)):
            raise HTTPException(status_code=409, detail="Decision does not match this analyst's preview")
        if row["decision"] is not None:
            if row["decision"] == body.choice and row["decided_by"] == actor:
                return proposal_view(row, actor, state.analyst_secret)
            raise HTTPException(status_code=409, detail="A decision is already recorded")
        if row["expires_at"] <= datetime.now(UTC):
            raise HTTPException(status_code=409, detail="This proposal expired. Open a fresh preview")
        outcome = apply_decision(db, row, body.choice, actor, state.registry)
        if row["expires_at"] <= datetime.now(UTC):
            raise HTTPException(status_code=409, detail="This proposal expired. Open a fresh preview")
        row = db.execute(
            """
            UPDATE analyst_proposals SET decision = %s, decided_by = %s, decided_at = now(), outcome = %s
            WHERE proposal_id = %s RETURNING *
            """, (body.choice, actor, Jsonb(outcome), proposal_id),
        ).fetchone()
        result = "approved" if body.choice == "approve" else "rejected"
        audit(db, row["run_id"], actor, f"{row['kind']}_{result}", {"proposal_id": str(proposal_id), **outcome})
    return proposal_view(row, actor, state.analyst_secret)


def apply_decision(db, row, choice, actor, registry):
    approve = choice == "approve"
    args = row["args"]
    if row["kind"] == "block_host":
        db.execute("SELECT pg_advisory_xact_lock(%s)", (REPLAY_LOCK,))
        current = read_run(db, lock=True)
        if current is None or current["run_id"] != row["run_id"]:
            raise HTTPException(status_code=409, detail="The selected replay was superseded")
        if approve:
            blocked = db.execute(
                """
                INSERT INTO simulated_blocks (run_id, host_id, proposal_id, actor) VALUES (%s, %s, %s, %s)
                ON CONFLICT (run_id, host_id) DO NOTHING RETURNING host_id
                """, (row["run_id"], args["host_id"], row["proposal_id"], actor),
            ).fetchone()
            if blocked is None:
                raise HTTPException(status_code=409, detail="This host is already marked in this simulation")
        return {"simulated_block_applied": approve, "host_id": args["host_id"]}

    lock_planning(db)
    if (row["revision"], args["baseline"]) != (registry.revision, registry.baseline.version):
        raise HTTPException(status_code=409, detail="The detector bundle changed. A new proposal is required")
    if registry.head(db, lock=" FOR UPDATE") != row["model_version"]:
        raise HTTPException(status_code=409, detail="The detector version changed. A new proposal is required")

    if row["kind"] == "train":
        ensure_batch(db, row, args["feedback"], new=True)
        with db.cursor() as cursor:
            cursor.executemany("INSERT INTO consumed_verdicts (verdict_id, proposal_id) VALUES (%s, %s)",
                               [(UUID(item["verdict_id"]), row["proposal_id"]) for item in args["feedback"]])
        if approve:
            db.execute("INSERT INTO candidate_jobs (job_id, revision, baseline, status) VALUES (%s, %s, %s, 'queued')",
                       (row["proposal_id"], registry.revision, registry.baseline.version))
        return {"candidate_queued": approve}

    job = db.execute("SELECT * FROM candidate_jobs WHERE job_id = %s", (UUID(args["job_id"]),)).fetchone()
    if job is None or job["status"] != "ready" or job["version"] != args["candidate_version"]:
        raise HTTPException(status_code=409, detail="The candidate is no longer available")
    ensure_batch(db, row, args["feedback"])
    if approve:
        registry.load(db, job["version"])
        db.execute("UPDATE detector_heads SET active = %s WHERE revision = %s AND baseline = %s",
                   (job["version"], registry.revision, registry.baseline.version))
    db.execute("UPDATE candidate_jobs SET status = %s WHERE job_id = %s",
               ("promoted" if approve else "rejected", job["job_id"]))
    return {"promoted": approve, "candidate_version": job["version"]}


@router.get("/v1/adaptation/jobs")
def adaptation_jobs(actor: Actor, request: Request):
    registry = request.app.state.registry
    with connect() as db:
        return db.execute(
            "SELECT * FROM candidate_jobs WHERE revision = %s AND baseline = %s ORDER BY created_at DESC, job_id LIMIT 20",
            (registry.revision, registry.baseline.version),
        ).fetchall()


@router.get("/v1/simulated-blocks")
def simulated_blocks(run_id: RunID, actor: Actor):
    with connect() as db:
        return db.execute("SELECT * FROM simulated_blocks WHERE run_id = %s ORDER BY host_id LIMIT 100", (run_id,)).fetchall()


@router.get("/v1/audit")
def audit_log(actor: Actor, run_id: RunID | None = None):
    with connect() as db:
        return db.execute(
            "SELECT * FROM analyst_audit WHERE (%(run)s::text IS NULL OR run_id = %(run)s) ORDER BY audit_id DESC LIMIT 100",
            {"run": run_id},
        ).fetchall()
