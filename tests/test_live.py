from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from io import BytesIO
import json
import os
from unittest.mock import MagicMock, Mock
from uuid import uuid4

import psycopg
import pytest
from psycopg import OperationalError, sql
from psycopg.rows import dict_row

from api.live import configuration, ingest, initialize, snapshot
from api import live_ingest


NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
END = int(NOW.timestamp()) * 1_000_000_000
NETWORK = ip_network("192.0.2.0/24")
EXPORT = {
    "type": "NETFLOW_V9", "time_flow_start_ns": END - 1_000_000_000,
    "time_flow_end_ns": END, "src_addr": "192.0.2.25", "dst_addr": "198.51.100.19",
    "src_port": 12345, "dst_port": 443, "proto": "TCP", "bytes": 600, "packets": 3, "sampling_rate": 1,
}


def test_pilot_requires_local_mode(monkeypatch):
    monkeypatch.setenv("MOAT_LIVE_CIDR", str(NETWORK))
    monkeypatch.setenv("MOAT_LIVE_BYTES_PER_MINUTE", "1000")
    monkeypatch.setenv("MOAT_AUTH_MODE", "oidc")
    assert configuration() is None
    monkeypatch.setenv("MOAT_AUTH_MODE", "local")
    assert configuration() == (NETWORK, 1000)


@pytest.mark.parametrize(("change", "expected"), [
    ({"bytes": True}, "invalid"),
    ({"sampling_rate": 10}, "invalid"),
    ({"time_flow_start_ns": END + 1}, "invalid"),
    ({"time_flow_end_ns": END + 31_000_000_000}, "invalid"),
    ({"dst_addr": "192.0.2.55"}, "outside_scope"),
    ({"dst_addr": "2001:db8::1"}, "outside_scope"),
    ({"src_addr": "198.51.100.28"}, "outside_scope"),
])
def test_ineligible_record_is_not_stored(change, expected):
    db = Mock()
    assert ingest(db, json.dumps({**EXPORT, **change}), NETWORK, NOW) == expected
    db.execute.assert_not_called()


def test_record_id_is_stable_and_only_stores_local_address():
    db = Mock()
    db.execute.return_value.rowcount = 1
    assert ingest(db, json.dumps(EXPORT), NETWORK, NOW) == "accepted"
    _, values = db.execute.call_args.args
    assert values[1:] == (NETWORK, "192.0.2.25", NOW, NOW, 600, 3)
    db.execute.return_value.rowcount = 0
    assert ingest(db, json.dumps(EXPORT, sort_keys=True), NETWORK, NOW) == "duplicate"
    assert db.execute.call_args.args[1][0] == values[0]


def test_ingest_reconnects_and_retries_the_same_record(monkeypatch):
    disconnected, recovered = MagicMock(), MagicMock()
    disconnected.transaction.return_value.__exit__.side_effect = OperationalError("lost during commit")
    connector = Mock(side_effect=[disconnected, OperationalError("temporarily down"), recovered])
    store = Mock(return_value="accepted")
    monkeypatch.setattr(live_ingest, "connect", connector)
    monkeypatch.setattr(live_ingest, "ingest", store)
    wait = Mock()
    monkeypatch.setattr(live_ingest, "sleep", wait)
    live_ingest.consume(BytesIO(b"first\nsecond\n"), NETWORK)

    assert [call.args[1] for call in store.call_args_list] == [b"first\n", b"first\n", b"second\n"]
    assert [call.args[0] for call in wait.call_args_list] == [1, 2]
    disconnected.close.assert_called_once()
    recovered.close.assert_called_once()


def test_unknown_sampling_requires_explicit_unsampled_exporter():
    raw = json.dumps({**EXPORT, "sampling_rate": 0})
    db = Mock()
    assert ingest(db, raw, NETWORK, NOW) == "unknown_sampling"
    db.execute.assert_not_called()
    db.execute.return_value.rowcount = 1
    assert ingest(db, raw, NETWORK, NOW, trust_unsampled_exporter=True) == "accepted"


def test_snapshot_limits_evidence_to_the_configured_subnet():
    dsn = os.environ.get("MOAT_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("MOAT_TEST_DATABASE_URL is not set")
    with psycopg.connect(dsn, row_factory=dict_row) as db:
        with db.transaction(force_rollback=True):
            schema = sql.Identifier(f"live_test_{uuid4().hex}")
            db.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
            db.execute(sql.SQL("SET LOCAL search_path TO {}").format(schema))
            initialize(db)
            raw = json.dumps(EXPORT)
            narrower = ip_network("192.0.2.0/25")
            now = NOW + timedelta(minutes=1)
            assert ingest(db, raw, NETWORK, NOW) == "accepted"
            assert ingest(db, raw, NETWORK, NOW) == "duplicate"
            assert snapshot(db, narrower, 500, now)["status"] == "waiting"
            assert ingest(db, raw, narrower, NOW) == "accepted"
            for network in (NETWORK, narrower):
                result = snapshot(db, network, 500, now)
                row, = result["alerts"]
                assert row["total_bytes"] == "600"
                assert row["evidence"][0]["bytes"] == "600"
                assert row["flow_count"] == 1
                assert snapshot(db, network, 600, now)["alerts"] == []
