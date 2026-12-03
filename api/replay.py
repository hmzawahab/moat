import logging
from datetime import datetime
from threading import Event
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

import psycopg
from psycopg.types.json import Jsonb

from pipeline.detector import FEATURE_NAMES, Detector

logger = logging.getLogger(__name__)
ACTIVE = ("running", "paused")
REPLAY_LOCK = 4612


class ReplayError(Exception):
    pass


def read_run(db, run_id=None, *, lock=False):
    sql = """
        SELECT run_id, status, dataset, revision, model_version, total_flows, processed, observed_at
        FROM replay_runs
    """
    if run_id is None:
        return db.execute(sql + " ORDER BY sequence DESC LIMIT 1" + (" FOR UPDATE" if lock else "")).fetchone()
    return db.execute(sql + " WHERE run_id = %s", (run_id,)).fetchone()


def apply_command(db, detector: Detector, request_id: UUID, action: str, run_id: str | None) -> dict:
    db.execute("SELECT pg_advisory_xact_lock(%s)", (REPLAY_LOCK,))
    previous = db.execute(
        "SELECT action, target_run_id, result FROM replay_commands WHERE request_id = %s", (request_id,)
    ).fetchone()
    if previous is not None:
        if (previous["action"], previous["target_run_id"]) != (action, run_id):
            raise ReplayError("This request ID already belongs to another command")
        return previous["result"]

    current = read_run(db, lock=True)
    if action == "start":
        if current and current["status"] in ACTIVE:
            raise ReplayError("A replay is already active")
        result = create_run(db, detector)
    else:
        if current is None or current["run_id"] != run_id:
            raise ReplayError("Refresh the current replay before sending a command")
        if action == "reset":
            if current["status"] in ACTIVE:
                db.execute("UPDATE replay_runs SET status = 'superseded' WHERE run_id = %s", (run_id,))
            result = create_run(db, detector)
        else:
            expected, updated = {"pause": ("running", "paused"), "resume": ("paused", "running")}[action]
            if current["status"] != expected:
                raise ReplayError(f"Only a {expected} replay can accept this command")
            db.execute("UPDATE replay_runs SET status = %s WHERE run_id = %s", (updated, run_id))
            result = read_run(db, run_id)

    if isinstance(result["observed_at"], datetime):
        result["observed_at"] = result["observed_at"].isoformat()
    db.execute(
        "INSERT INTO replay_commands (request_id, action, target_run_id, result) VALUES (%s, %s, %s, %s)",
        (request_id, action, run_id, Jsonb(result)),
    )
    return result


def create_run(db, detector: Detector) -> dict:
    run_id = uuid4().hex
    db.execute(
        """
        INSERT INTO replay_runs (run_id, status, dataset, revision, model_version, total_flows)
        VALUES (%s, 'running', %s, %s, %s, %s)
        """, (run_id, detector.dataset, detector.revision, detector.version, len(detector.flows)),
    )
    return read_run(db, run_id)


def step(db, detector: Detector, batch_size: int) -> None:
    current = read_run(db, lock=True)
    if current is None or current["status"] not in ACTIVE:
        return
    run_id = current["run_id"]
    if current["revision"] != detector.revision:
        db.execute("UPDATE replay_runs SET status = 'interrupted' WHERE run_id = %s", (run_id,))
        return
    if current["status"] == "paused":
        return
    start = current["processed"]
    flows = detector.flows[start:start + batch_size]
    scores = detector.score(flows)
    with db.cursor() as cursor:
        cursor.executemany(
            """
            INSERT INTO replay_flows
                (run_id, flow_id, sequence, event_time, source_host_id, destination_host_id, features, model_version)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            [(
                run_id, flow.flow_id, sequence, flow.event_time, flow.source_host_id,
                flow.destination_host_id, Jsonb(dict(zip(FEATURE_NAMES, flow.features, strict=True))), detector.version,
            ) for sequence, flow in enumerate(flows, start=start)],
        )
        alerts = [(
            f"alert-{uuid5(NAMESPACE_URL, f'{run_id}:{flow.flow_id}').hex}",
            run_id, flow.flow_id, detector.severity(float(score)), float(score), detector.version,
        ) for flow, score in zip(flows, scores, strict=True) if score >= detector.threshold]
        if alerts:
            cursor.executemany(
                """
                INSERT INTO replay_alerts (alert_id, run_id, flow_id, severity, score, model_version)
                VALUES (%s, %s, %s, %s, %s, %s)
                """, alerts,
            )
    position = start + len(flows)
    db.execute(
        "UPDATE replay_runs SET processed = %s, observed_at = %s, status = %s, model_version = %s WHERE run_id = %s",
        (position, flows[-1].event_time, "completed" if position == current["total_flows"] else "running",
         detector.version, run_id),
    )


def run_worker(connect, registry, stop: Event, interval: float, batch_size: int) -> None:
    while not stop.wait(interval):
        try:
            with connect() as db:
                detector = registry.load(db, registry.head(db, lock=" FOR SHARE"))
                step(db, detector, batch_size)
        except psycopg.Error:
            logger.warning("Replay tick failed. The next tick will retry its transaction.")
