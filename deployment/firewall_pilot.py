"""Operator-only OPNsense alias pilot for authorized test devices."""

import argparse
from contextlib import closing, contextmanager
from fcntl import LOCK_EX, LOCK_NB, flock
from getpass import getpass
from ipaddress import IPv4Address, ip_address, ip_interface, ip_network
import os
from pathlib import Path
import sqlite3
import ssl
from urllib.parse import urlsplit

import httpx


PRIVATE_NETWORKS = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
ALIAS = "MoatPilotBlock"


class PilotError(Exception):
    pass


def private_ipv4(value):
    address = ip_address(value)
    if not isinstance(address, IPv4Address) or not any(address in net for net in PRIVATE_NETWORKS):
        raise ValueError("Use a private IPv4 address")
    return address


def firewall_origin(value):
    url = urlsplit(value)
    if (url.scheme != "https" or not url.hostname or url.username or url.password
            or url.path not in ("", "/") or url.query or url.fragment):
        raise ValueError("Use an HTTPS origin with the firewall's private IPv4 address")
    address = private_ipv4(url.hostname)
    port = url.port
    if port == 0:
        raise ValueError("Use a valid HTTPS port")
    return f"https://{address}" + (f":{port}" if port not in (None, 443) else "")


class Firewall:
    def __init__(self, client):
        self.client = client

    def call(self, method, operation, **kwargs):
        try:
            response = self.client.request(method, f"/api/firewall/alias_util/{operation}", **kwargs)
            response.raise_for_status()
            return response.json()
        except (httpx.HTTPError, ValueError):
            raise PilotError("Could not verify the OPNsense API response.") from None

    def entries(self):
        aliases = self.call("GET", "aliases")
        if not isinstance(aliases, list) or ALIAS not in aliases:
            raise PilotError("The firewall has no active MoatPilotBlock table.")
        result = self.call("GET", f"list/{ALIAS}")
        try:
            rows = result["rows"]
            if not isinstance(rows, list) or result["total"] != len(rows):
                raise ValueError
            entries = [ip_interface(row["ip"]) for row in rows]
            if any(entry.version != 4 or entry.network.prefixlen != 32 for entry in entries):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise PilotError("The pilot table must contain only individual IPv4 addresses.") from None
        return {str(entry.ip) for entry in entries}

    def change(self, operation, target):
        command = {"block": "add", "undo": "delete"}[operation]
        result = self.call("POST", f"{command}/{ALIAS}", json={"address": target})
        if not isinstance(result, dict) or result.get("status") != "done":
            raise PilotError("OPNsense did not acknowledge the requested change.")
        if (target in self.entries()) != (operation == "block"):
            raise PilotError("The firewall table did not confirm the requested change.")


def audit_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    owner = path.stat()
    if owner.st_uid != os.getuid() or owner.st_mode & 0o077:
        raise PilotError("Use an audit directory readable and writable only by your account.")


def audit_db(path):
    audit_directory(path.parent)
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    db = sqlite3.connect(path)
    db.execute("""
        CREATE TABLE IF NOT EXISTS actions (
          id INTEGER PRIMARY KEY, firewall TEXT NOT NULL, target TEXT NOT NULL,
          operation TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          completed_at TEXT, prior_id INTEGER REFERENCES actions(id)
        )
        """)
    return db


def reserve(db, origin, target, operation):
    with db:
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("""
            SELECT operation, status FROM actions WHERE firewall = ? AND target = ?
            ORDER BY id DESC LIMIT 1
            """, (origin, target)).fetchone()
        if prior and prior[1] == "pending":
            raise PilotError("An earlier action has an unverified outcome. Check the firewall and audit log.")
        if operation == "undo" and prior != ("block", "verified"):
            raise PilotError("Moat can undo only its last verified block for this address.")
        if operation == "block" and prior == ("block", "verified"):
            raise PilotError("A verified block already exists. Undo that block first.")
        return db.execute("""
            INSERT INTO actions (firewall, target, operation, status) VALUES (?, ?, ?, 'pending')
            """, (origin, target, operation)).lastrowid


def execute(firewall, db, origin, target, operation):
    if (target in firewall.entries()) == (operation == "block"):
        raise PilotError("The firewall table is already in the requested state. No change recorded.")
    receipt = reserve(db, origin, target, operation)
    # Keep the pending receipt if the API call or read-back is inconclusive.
    try:
        firewall.change(operation, target)
    except PilotError as error:
        raise PilotError(f"{error} Receipt {receipt} is pending. Check the firewall console.") from None
    with db:
        db.execute("UPDATE actions SET status = 'verified', completed_at = CURRENT_TIMESTAMP WHERE id = ?",
                   (receipt,))
    return receipt


@contextmanager
def operator_audit(path):
    audit_directory(path.parent)
    fd = os.open(path.with_suffix(".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            flock(fd, LOCK_EX | LOCK_NB)
        except BlockingIOError:
            raise PilotError("Another firewall pilot command is still running.") from None
        with closing(audit_db(path)) as db:
            yield db
    finally:
        os.close(fd)


def reconcile(firewall, db, origin, target, receipt):
    with db:
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("""
            SELECT id, operation, status FROM actions WHERE firewall = ? AND target = ?
            ORDER BY id DESC LIMIT 1
            """, (origin, target)).fetchone()
        if not prior or prior[0] != receipt or (
                prior[2] != "pending" and prior[1:] != ("block", "verified")):
            raise PilotError("Select the latest pending receipt or outstanding verified block for this address.")
        if target in firewall.entries():
            raise PilotError("The address is still present. Resolve it in the firewall console before reconciling.")
        return db.execute("""
            INSERT INTO actions (firewall, target, operation, status, completed_at, prior_id)
            VALUES (?, ?, 'reconcile', 'cleared', CURRENT_TIMESTAMP, ?)
            """, (origin, target, receipt)).lastrowid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("inspect", "block", "undo", "reconcile"))
    parser.add_argument("--origin", required=True, type=firewall_origin)
    parser.add_argument("--ca", required=True, type=Path, help="trusted firewall CA or certificate")
    parser.add_argument("--timeout", type=int, default=5, help="HTTPS timeout in seconds (5–120)")
    parser.add_argument("--target", type=private_ipv4)
    parser.add_argument("--receipt", type=int, help="latest audit receipt to reconcile")
    parser.add_argument("--test-target", type=private_ipv4, action="append", default=[],
                        help="explicitly allowed disposable device address")
    args = parser.parse_args()
    if not 5 <= args.timeout <= 120:
        parser.error("--timeout must be between 5 and 120 seconds.")
    if not os.isatty(0):
        parser.error("Use an interactive operator terminal.")
    if (args.operation == "reconcile") != (args.receipt is not None):
        parser.error("--receipt is required only for reconciliation.")
    if args.operation != "inspect":
        if not args.target or args.target not in args.test_target:
            parser.error("Select one explicitly allowed disposable device using --test-target.")
        if str(args.target) == urlsplit(args.origin).hostname:
            parser.error("The firewall management address cannot be a pilot target.")
    try:
        tls = ssl.create_default_context(cafile=str(args.ca))
        key = getpass("OPNsense API key: ")
        secret = getpass("OPNsense API secret: ")
        if not key or not secret:
            raise PilotError("Supply both OPNsense credentials.")
        with httpx.Client(base_url=args.origin, auth=(key, secret), verify=tls,
                          timeout=args.timeout, trust_env=False) as client:
            firewall = Firewall(client)
            if args.operation == "inspect":
                entries = firewall.entries()
                print(f"{ALIAS} has {len(entries)} entries.")
                if args.target:
                    print(f"{args.target} is {'present' if str(args.target) in entries else 'absent'}.")
                return
            target = str(args.target)
            confirmation = f"{args.operation} {target}"
            if args.receipt:
                confirmation += f" receipt {args.receipt}"
                print("Confirm in OPNsense that the previous request has finished and the address is absent.")
            print(f"Preview: {confirmation} in {ALIAS} on {args.origin}.")
            if input(f"Type '{confirmation}' to approve: ") != confirmation:
                raise PilotError("Approval was cancelled.")
            with operator_audit(Path.home() / ".moat-firewall-pilot" / "audit.sqlite3") as db:
                if args.operation == "reconcile":
                    receipt = reconcile(firewall, db, args.origin, target, args.receipt)
                else:
                    receipt = execute(firewall, db, args.origin, target, args.operation)
            if args.operation == "reconcile":
                print(f"Verified the address is absent and reconciled the audit. Receipt {receipt}.")
            else:
                print(f"Verified firewall table membership. Audit receipt {receipt}.")
    except PilotError as error:
        parser.exit(1, f"{error}\n")
    except (OSError, sqlite3.Error, EOFError):
        parser.exit(1, "Firewall pilot could not complete. Check the local setup and audit log.\n")


if __name__ == "__main__":
    main()
