# Moat

Moat is the FYP-45 network intrusion detection and triage demo. See the [architecture, requirements, and module checkpoints](docs/superpowers/specs/2026-12-03-moat-design.md).

Module 1 connects a synthetic alert queue in PostgreSQL to FastAPI, a Synapse-generated MCP server, and a minimal Streamlit screen.

## Run the foundation locally

Use Python 3.12 and Docker with the Compose plugin. Generate the local credentials once from the repo root. Keep the existing `.env` when reusing the project database.

```sh
umask 077
python3 - <<'PY'
from pathlib import Path
from secrets import token_hex

with Path('.env').open('x') as config:
    config.write(f'MOAT_DB_PASSWORD={token_hex(24)}\nMOAT_READ_TOKEN={token_hex(32)}\n')
PY
docker compose up --build --wait
```

Open `http://127.0.0.1:8501` for the fixture queue. The API and database are reachable within the Compose network. Set `MOAT_UI_PORT` in `.env` if port 8501 is in use.

```sh
docker compose exec -T moat-app python - < tests/module1_smoke.py
docker compose down
```

`docker compose down` retains the database volume and fixture records.

## Verify the integration

Run the stdio timeout and shutdown tests with uv. Use Node.js 20 or later and `patch` to check that the pinned Synapse CLI reproduces the tool server.

```sh
uv sync --all-groups --locked
uv run --all-groups --locked pytest -q
sh pipeline/synapse/generate.sh --check
```

The generator exposes `GET /v1/alerts` and `GET /v1/alerts/{alert_id}`. The reviewed [transport patch](pipeline/synapse/transport.patch) adds typed query parameters, alert ID validation, the read credential, and HTTP timeouts. Generation uses Synapse CLI `0.1.9` with deterministic tool names and its keyless local mode. The app image runs the reviewed Python artifact with the MCP SDK. [Synapse CLI](https://2ndbrainlabs.ai/synapse/docs)

The [dataset provenance notes](data_prep/README.md) describe the corrected CIC-IDS2017 release selected for Module 2. Module 1 runs entirely on project-authored fixtures.
