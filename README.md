# Moat

Moat is the FYP-45 network intrusion detection and triage demo. See the [architecture, requirements, and module checkpoints](docs/superpowers/specs/2026-12-03-moat-design.md).

Module 2 runs a deterministic replay through a Random Forest detector. FastAPI stores replay progress and alerts in PostgreSQL. The Streamlit screen shows the queue and gives you start, pause, resume, and reset controls.

## Run locally

Use Python 3.12 and Docker with the Compose plugin. Generate the local credentials once from the repo root. Keep the existing `.env` when reusing the project database.

```sh
umask 077
python3 - <<'PY'
from pathlib import Path
from secrets import token_hex

with Path('.env').open('x') as config:
    config.write(f'MOAT_DB_PASSWORD={token_hex(24)}\nMOAT_READ_TOKEN={token_hex(32)}\n'
                 f'MOAT_REPLAY_TOKEN={token_hex(32)}\n')
PY
docker compose up --build --wait
```

Open `http://127.0.0.1:8501` and choose **Start replay**. The default image includes a synthetic flow fixture. The API and database are reachable within the Compose network. Set `MOAT_UI_PORT` in `.env` if port 8501 is in use.

For an existing Module 1 `.env`, add a distinct `MOAT_REPLAY_TOKEN` once to enable the controls. The page and MCP reads use the existing read credential.

```sh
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

On a fresh local test project, run the Compose integration checks in this order. They exercise the fixture queue, pause a replay, restart FastAPI, and compare two completed replays.

```sh
docker compose exec -T moat-app python - < tests/module1_smoke.py
docker compose exec -T moat-app python - pause < tests/module2_smoke.py
docker compose restart detector-api
docker compose up -d --wait
docker compose exec -T moat-app python - resume < tests/module2_smoke.py
docker compose exec -T db psql -U moat -d moat -v ON_ERROR_STOP=1 < tests/replay_integrity.sql
```

## Run the corrected dataset replay

Save the pinned archive according to the [dataset provenance notes](data_prep/README.md). Train the detector and load its replay bundle in the local Compose stack.

```sh
uv run --group detector --locked python -m pipeline.train \
  --archive data_prep/downloads/CICIDS2017_improved.zip \
  --output data_prep/artifacts/cic-ids2017-v1
docker compose -f compose.yaml -f compose.benchmark.yaml up --build --wait
```

The build includes the synthetic fixture. The benchmark override mounts the local bundle read-only. [Baseline results and evaluation protocol](docs/moat-detector-baseline.md)
