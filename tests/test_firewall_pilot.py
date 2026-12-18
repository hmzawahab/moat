from contextlib import closing
import json
from pathlib import Path
from xml.etree import ElementTree

import httpx
import pytest

from deployment.firewall_pilot import (
    ALIAS, Firewall, PilotError, audit_db, execute, firewall_origin, operator_audit, reconcile,
)


TARGET = "192.168.80.40"
ORIGIN = "https://192.168.80.1"
OPERATOR_ACL = Path(__file__).resolve().parents[1] / "deployment" / "opnsense" / "ACL.xml"


class FirewallFixture:
    def __init__(self):
        self.entries = set()
        self.mutations = []
        self.paths = set()
        self.apply = True
        self.disconnect = False

    def respond(self, request):
        self.paths.add(request.url.path.removeprefix("/"))
        if request.method == "GET" and request.url.path.endswith("/aliases"):
            return httpx.Response(200, json=[ALIAS])
        if request.method == "GET" and request.url.path.endswith(f"/list/{ALIAS}"):
            rows = [{"ip": f"{ip}/32"} for ip in sorted(self.entries)]
            return httpx.Response(200, json={"rows": rows, "total": len(rows)})
        assert request.method == "POST"
        address = json.loads(request.content)["address"]
        if request.url.path.endswith(f"/add/{ALIAS}"):
            self.mutations.append("add")
            if self.apply:
                self.entries.add(address)
        else:
            assert request.url.path.endswith(f"/delete/{ALIAS}")
            self.mutations.append("delete")
            if self.apply:
                self.entries.remove(address)
        if self.disconnect:
            raise httpx.ReadTimeout("acknowledgement lost", request=request)
        return httpx.Response(200, json={"status": "done"})


@pytest.fixture
def pilot(tmp_path):
    target = FirewallFixture()
    with httpx.Client(base_url=ORIGIN, transport=httpx.MockTransport(target.respond)) as client:
        with closing(audit_db(tmp_path / "operator" / "audit.sqlite3")) as db:
            yield target, Firewall(client), db


def test_block_and_undo_create_verified_receipts(pilot):
    target, firewall, db = pilot
    assert execute(firewall, db, ORIGIN, TARGET, "block") == 1
    assert target.entries == {TARGET}
    assert execute(firewall, db, ORIGIN, TARGET, "undo") == 2
    assert target.entries == set()
    assert db.execute("SELECT operation, status FROM actions ORDER BY id").fetchall() == [
        ("block", "verified"), ("undo", "verified"),
    ]
    acl = ElementTree.parse(OPERATOR_ACL)
    assert target.paths == {
        pattern.text for pattern in acl.findall("page-moat-firewall-pilot/patterns/pattern")
    }


def test_entries_added_outside_moat_cannot_be_removed(pilot):
    target, firewall, db = pilot
    target.entries.add(TARGET)
    with pytest.raises(PilotError, match="last verified block"):
        execute(firewall, db, ORIGIN, TARGET, "undo")
    assert not target.mutations


@pytest.mark.parametrize("disconnect", [False, True])
def test_failed_verification_preserves_pending_receipt(pilot, disconnect):
    target, firewall, db = pilot
    target.apply = disconnect
    target.disconnect = disconnect
    with pytest.raises(PilotError):
        execute(firewall, db, ORIGIN, TARGET, "block")
    assert db.execute("SELECT status FROM actions").fetchone() == ("pending",)
    with pytest.raises(PilotError):
        execute(firewall, db, ORIGIN, TARGET, "undo" if disconnect else "block")
    assert target.mutations == ["add"]


def test_reconcile_lost_block_response_after_manual_removal(pilot):
    target, firewall, db = pilot
    target.disconnect = True
    with pytest.raises(PilotError):
        execute(firewall, db, ORIGIN, TARGET, "block")
    with pytest.raises(PilotError, match="still present"):
        reconcile(firewall, db, ORIGIN, TARGET, 1)
    target.entries.remove(TARGET)
    assert reconcile(firewall, db, ORIGIN, TARGET, 1) == 2
    assert db.execute("SELECT prior_id FROM actions WHERE id = 2").fetchone() == (1,)
    assert target.mutations == ["add"]
    target.disconnect = False
    assert execute(firewall, db, ORIGIN, TARGET, "block") == 3


def test_reconcile_verified_block_removed_outside_moat(pilot):
    target, firewall, db = pilot
    receipt = execute(firewall, db, ORIGIN, TARGET, "block")
    target.entries.remove(TARGET)
    assert reconcile(firewall, db, ORIGIN, TARGET, receipt) == 2
    assert target.mutations == ["add"]


def test_reconcile_lost_undo_response_without_repeating_delete(pilot):
    target, firewall, db = pilot
    execute(firewall, db, ORIGIN, TARGET, "block")
    target.disconnect = True
    with pytest.raises(PilotError, match="Receipt 2 is pending"):
        execute(firewall, db, ORIGIN, TARGET, "undo")
    assert reconcile(firewall, db, ORIGIN, TARGET, 2) == 3
    assert target.mutations == ["add", "delete"]


def test_operator_audit_serializes_commands(tmp_path):
    path = tmp_path / "operator" / "audit.sqlite3"
    with operator_audit(path):
        with pytest.raises(PilotError, match="still running"):
            with operator_audit(path):
                pytest.fail("Both commands obtained the operator lock")


@pytest.mark.parametrize("value", ["http://192.168.80.1", "https://127.0.0.1",
                                 "https://example.org", "https://192.168.80.1/custom",
                                 "https://192.168.80.1:0"])
def test_firewall_requires_private_https_origin(value):
    with pytest.raises(ValueError):
        firewall_origin(value)


def test_firewall_origin_uses_one_audit_identity_for_default_port():
    assert firewall_origin("https://192.168.80.1:443/") == ORIGIN
