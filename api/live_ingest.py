"""Read normalized GoFlow2 NDJSON over stdin inside the detector container."""

import argparse
from datetime import UTC, datetime
import os
import sys
from time import sleep

from psycopg import InterfaceError, OperationalError

from api.live import configuration, ingest
from api.store import connect

MAX_RECORD_BYTES = 8192


def consume(source, network, *, trust_unsampled_exporter=False):
    db = None
    try:
        while line := source.readline(MAX_RECORD_BYTES + 1):
            if len(line) > MAX_RECORD_BYTES:
                while line and not line.endswith(b"\n"):
                    line = source.readline(MAX_RECORD_BYTES + 1)
                print("Skipped an oversized live record.", file=sys.stderr)
                continue
            delay = 1
            while True:
                try:
                    if db is None:
                        db = connect()
                    with db.transaction():
                        outcome = ingest(db, line, network, datetime.now(UTC),
                                         trust_unsampled_exporter=trust_unsampled_exporter)
                    break
                except (InterfaceError, OperationalError):
                    if db is not None:
                        db.close()
                        db = None
                    if delay == 1:
                        print("Live database unavailable. Retrying the current record.", file=sys.stderr)
                    sleep(delay)
                    delay = min(delay * 2, 10)
            if outcome == "invalid":
                print("Skipped an invalid live record.", file=sys.stderr)
            if outcome == "unknown_sampling":
                print("Skipped a live record without a reported sampling rate.", file=sys.stderr)
    finally:
        if db is not None:
            db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clear", action="store_true", help="delete all stored live traffic")
    args = parser.parse_args()
    if args.clear:
        with connect() as db:
            db.execute("DELETE FROM live_flows")
        return
    config = configuration()
    if config is None:
        parser.exit(1, "Set MOAT_LIVE_CIDR in the local preview first.\n")
    network, _ = config
    consume(sys.stdin.buffer, network,
            trust_unsampled_exporter=os.environ.get("MOAT_LIVE_TRUST_UNSAMPLED_EXPORTER") == "1")


if __name__ == "__main__":
    main()
