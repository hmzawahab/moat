"""Local NetFlow monitoring, isolated from replay and model inference."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address, ip_network
import logging
import os
from pathlib import Path

import psycopg
from pydantic import BaseModel, Field, ValidationError, model_validator

from api.store import connect

WINDOW_SECONDS = 60
STALE_SECONDS = 180
RETENTION = timedelta(hours=24)


class Export(BaseModel):
    type: str
    time_flow_start_ns: int = Field(strict=True, ge=0, le=2**63 - 1)
    time_flow_end_ns: int = Field(strict=True, gt=0, le=2**63 - 1)
    src_addr: str = Field(max_length=45)
    dst_addr: str = Field(max_length=45)
    src_port: int = Field(default=0, strict=True, ge=0, le=65535)
    dst_port: int = Field(default=0, strict=True, ge=0, le=65535)
    proto: str | int
    bytes: int = Field(strict=True, ge=0, le=2**63 - 1)
    packets: int = Field(strict=True, gt=0, le=2**63 - 1)
    sampling_rate: int = Field(default=0, strict=True, ge=0, le=1)

    @model_validator(mode="after")
    def check_flow(self):
        if self.type != "NETFLOW_V9" or self.time_flow_start_ns > self.time_flow_end_ns:
            raise ValueError("Expected a NetFlow v9 record with ordered timestamps")
        self.src_addr = str(ip_address(self.src_addr))
        self.dst_addr = str(ip_address(self.dst_addr))
        return self


def configuration():
    subnet = os.environ.get("MOAT_LIVE_CIDR", "")
    if not subnet or os.environ.get("MOAT_AUTH_MODE", "local") != "local":
        return None
    threshold = int(os.environ.get("MOAT_LIVE_BYTES_PER_MINUTE", "100000000"))
    network = ip_network(subnet)
    if network.version != 4 or not 1 <= threshold <= 2**53 - 1:
        raise ValueError("Set an IPv4 pilot subnet and a positive live alert threshold")
    return network, threshold


def initialize(db):
    db.execute(Path(__file__).with_name("live.sql").read_text())
    db.execute("DELETE FROM live_flows WHERE received_at < now() - interval '24 hours'")


def ingest(db, raw, network, now, *, trust_unsampled_exporter=False):
    try:
        record = Export.model_validate_json(raw)
    except ValidationError:
        return "invalid"
    if record.sampling_rate == 0 and not trust_unsampled_exporter:
        return "unknown_sampling"
    destination = ip_address(record.dst_addr)
    if ip_address(record.src_addr) not in network or destination.version != 4 or destination in network:
        return "outside_scope"
    ended_at = datetime.fromtimestamp(record.time_flow_end_ns // 1_000_000_000, UTC)
    if ended_at < now - RETENTION or ended_at > now + timedelta(seconds=30):
        return "invalid"
    flow_id = sha256(f"{network}\n{record.model_dump_json()}".encode()).hexdigest()
    inserted = db.execute("""
        INSERT INTO live_flows (flow_id, subnet, device, ended_at, received_at, bytes, packets)
        VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING
        """, (flow_id, network, record.src_addr, ended_at, now, record.bytes, record.packets))
    return "accepted" if inserted.rowcount else "duplicate"


def expire(stop):
    while not stop.wait(60):
        try:
            with connect() as db:
                db.execute("DELETE FROM live_flows WHERE received_at < now() - interval '24 hours'")
        except (psycopg.Error, OSError):
            # Retry on the next tick if the database is temporarily unavailable.
            logging.getLogger(__name__).exception("Could not expire old live records")


def snapshot(db, network, threshold, now):
    last = db.execute(
        "SELECT max(received_at) AS last FROM live_flows WHERE subnet = %s", (network,),
    ).fetchone()["last"]
    rows = db.execute("""
        WITH alerts AS (
            SELECT device, date_trunc('minute', ended_at) AS window_start,
                   sum(bytes)::text AS total_bytes, count(*) AS flow_count
            FROM live_flows
            WHERE subnet = %(network)s
              AND ended_at >= date_trunc('minute', %(now)s::timestamptz) - interval '1 hour'
              AND ended_at < date_trunc('minute', %(now)s::timestamptz)
            GROUP BY device, window_start
            HAVING sum(bytes) > %(threshold)s
            ORDER BY window_start DESC, device
            LIMIT 20
        )
        SELECT a.*, (
            SELECT jsonb_agg(to_jsonb(e) ORDER BY e.ended_at DESC, e.flow_id)
            FROM (
                SELECT flow_id, ended_at, bytes::text, packets::text
                FROM live_flows
                WHERE subnet = %(network)s AND device = a.device AND ended_at >= a.window_start
                  AND ended_at < a.window_start + interval '1 minute'
                ORDER BY ended_at DESC, flow_id
                LIMIT 10
            ) e
        ) AS evidence
        FROM alerts a
        ORDER BY window_start DESC, device
        """, {"network": network, "now": now, "threshold": threshold}).fetchall()
    status = "waiting" if last is None else (
        "stale" if now - last >= timedelta(seconds=STALE_SECONDS) else "receiving"
    )
    return {"status": status, "last_received_at": last, "threshold": threshold,
            "window_seconds": WINDOW_SECONDS, "alerts": rows}
