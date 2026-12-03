import logging

import psycopg
from fastapi import HTTPException
from psycopg.types.json import Jsonb

from api.analyst import SYSTEM_ACTOR, audit, ensure_batch, insert_proposal, lock_planning, plan_training
from pipeline.adaptation import evaluate_candidate

logger = logging.getLogger(__name__)


def process_candidate(db, registry, corpus):
    job = db.execute(
        """
        SELECT j.*, p.run_id, p.model_version, p.args FROM candidate_jobs j JOIN analyst_proposals p
        ON p.proposal_id = j.job_id WHERE j.revision = %s AND j.baseline = %s AND j.status = 'queued'
        ORDER BY j.created_at, j.job_id LIMIT 1 FOR UPDATE OF j SKIP LOCKED
        """, (registry.revision, registry.baseline.version),
    ).fetchone()
    if job is None:
        return

    batch = job["args"]["feedback"]
    result, model = {"reason": "The detector or reviewed feedback changed."}, None
    status = "stale"
    if registry.head(db) == job["model_version"]:
        try:
            reviews = ensure_batch(db, job, batch)
        except HTTPException:
            reviews = []
        if reviews:
            try:
                if corpus is None or any(review["flow_id"] not in corpus.feedback_ids for review in reviews):
                    raise ValueError("Approved feedback does not belong to this corpus")
                active = registry.load(db, job["model_version"])
                result, model = evaluate_candidate(corpus, active.model, active.threshold, reviews, job["args"]["min_per_class"])
                status = "ready" if result["promotable"] else "failed"
            except Exception as exc:
                if isinstance(exc, psycopg.Error):
                    raise
                logger.warning("Candidate evaluation failed (%s)", type(exc).__name__)
                status, result = "failed", {"reason": "Candidate evaluation could not complete."}

    lock_planning(db)
    if status == "ready":
        try:
            if registry.head(db, lock=" FOR SHARE") != job["model_version"]:
                raise HTTPException(status_code=409)
            ensure_batch(db, job, batch)
        except HTTPException:
            status, result = "stale", {"reason": "The detector or reviewed feedback changed."}
    version = None
    if status == "ready":
        version = f"candidate-{job['job_id'].hex}"
        registry.stage(db, version, job["model_version"], result, model)
        preview = insert_proposal(db, "promote", job["run_id"], registry.revision, job["model_version"], {
            "baseline": registry.baseline.version, "job_id": str(job["job_id"]),
            "candidate_version": version, "feedback": batch, "evaluation": result,
        })
        audit(db, job["run_id"], SYSTEM_ACTOR, "promotion_previewed", {"proposal_id": str(preview["proposal_id"])})
    db.execute(
        "UPDATE candidate_jobs SET status = %s, result = %s, version = %s, finished_at = now() WHERE job_id = %s",
        (status, Jsonb(result), version, job["job_id"]),
    )
    audit(db, job["run_id"], SYSTEM_ACTOR, f"candidate_{status}", {"job_id": str(job["job_id"]), "version": version})


def run_adaptation(connect, registry, corpus, stop, interval, min_per_class):
    while not stop.wait(interval):
        try:
            with connect() as db:
                plan_training(db, registry, corpus, min_per_class)
            with connect() as db:
                process_candidate(db, registry, corpus)
        except psycopg.Error:
            logger.warning("Adaptation tick failed. The next tick will retry its transaction.")
