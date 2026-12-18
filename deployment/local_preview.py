"""Start or stop the local Next.js workspace with Docker Compose."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / ".env.local-preview"
PROJECT = "moat-local-" + hashlib.sha256(os.fsencode(ROOT)).hexdigest()[:10]
CREDENTIALS = (
    "MOAT_DB_PASSWORD", "MOAT_READ_TOKEN", "MOAT_REPLAY_TOKEN",
    "MOAT_INVESTIGATION_TOKEN", "MOAT_ANALYST_TOKEN",
)


def ensure_credentials():
    if CONFIG.exists():
        return
    # Publish a complete, owner-readable file even if two launches overlap.
    with tempfile.NamedTemporaryFile(mode="w", dir=ROOT, prefix=".env.local-preview.") as temp:
        for name in CREDENTIALS:
            temp.write(f"{name}={secrets.token_hex(32)}\n")
        temp.flush()
        try:
            os.link(temp.name, CONFIG)
        except FileExistsError:
            pass


def wait_for_dashboard(origin):
    deadline = time.monotonic() + 45
    while True:
        try:
            with urlopen(f"{origin}/api/moat/model/status", timeout=3) as response:
                model = json.load(response)
                if isinstance(model, dict) and model.get("model_version"):
                    return
        except (URLError, TimeoutError, ValueError):
            pass
        if time.monotonic() >= deadline:
            raise SystemExit(f"Dashboard could not read detector status at {origin}.")
        time.sleep(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "stop", "ingest", "clear-live"), default="start", nargs="?")
    parser.add_argument("--port", type=int, default=3000, help="loopback dashboard port")
    parser.add_argument("--build", action="store_true", help="rebuild images after changing the application")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.action != "start" and not CONFIG.exists():
        parser.exit(message="This checkout has no local preview configuration.\n")
    ensure_credentials()
    origin = f"http://localhost:{args.port}"
    env = os.environ.copy()
    for key in CREDENTIALS:
        env.pop(key, None)  # This database and its clients share the saved credentials.
    env["MOAT_NEXT_PORT"] = str(args.port)
    command = ["docker", "compose", "--project-name", PROJECT, "--env-file", str(CONFIG),
               "-f", "compose.yaml", "-f", "compose.hosted.yaml", "-f", "compose.local.yaml"]
    if args.action == "start":
        command.append("up")
        if args.build:
            command.append("--build")
        command.extend(["--wait", "dashboard"])
    elif args.action == "stop":
        command.extend(["stop", "dashboard", "detector-api", "db"])
    elif args.action == "ingest":
        command.extend(["run", "--rm", "--no-deps", "-T", "detector-api", "python", "-m", "api.live_ingest"])
    else:
        command.extend(["exec", "-T", "detector-api", "python", "-m", "api.live_ingest", "--clear"])
    try:
        result = subprocess.run(command, cwd=ROOT, env=env)
    except FileNotFoundError:
        parser.exit(1, "Install Docker with the Compose plugin to start the workspace.\n")
    if result.returncode:
        sys.exit(result.returncode)
    if args.action == "start":
        wait_for_dashboard(origin)
        print(f"Moat is ready at {origin}/")


if __name__ == "__main__":
    main()
