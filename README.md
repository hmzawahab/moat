# Moat

Moat is the network intrusion detection and triage demo. See the [architecture, requirements, and module checkpoints](docs/superpowers/specs/2026-12-03-moat-design.md).

The [Next.js dashboard](web/README.md) uses shadcn/ui for the analyst workspace and supports light, dark, and system themes.

Moat replays archived flows through a Random Forest detector. FastAPI stores replay progress, alerts, and analyst decisions in PostgreSQL. The dashboard provides replay controls, scoped investigation with evidence citations, simulated block approvals, and detector adaptation.

## Run locally

For the opt-in live traffic workflow, see the [NetFlow monitoring pilot](docs/moat-live-beta.md#run-the-monitoring-pilot).

Start Docker and run this from the repository root with Python 3:

```sh
python3 deployment/local_preview.py
```

Open [localhost:3000](http://localhost:3000/) and choose **Start replay**. The first launch builds the dashboard and detector, generates private service credentials in `.env.local-preview`, and prepares a synthetic replay. Keep this file with the checkout. PostgreSQL retains your alerts and decisions in a Docker volume. For live assessments, set `NVIDIA_API_KEY` in your shell or in `.env.local-preview` and run the same command again.

The services restart with Docker unless you explicitly stop them. Use `python3 deployment/local_preview.py stop` to stop this checkout’s workspace. Start it again with the original command. Pass `--build` after editing the application, or `--port 3001` to start on a different local port.

### Streamlit dashboard

Use Python 3.12 and Docker with the Compose plugin. Generate the local credentials once from the repo root. Keep the existing `.env` when reusing the project database.

```sh
python3 - <<'PY'
import os
from secrets import token_hex

with os.fdopen(os.open('.env', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as config:
    config.write(f'MOAT_DB_PASSWORD={token_hex(24)}\nMOAT_READ_TOKEN={token_hex(32)}\n'
                 f'MOAT_REPLAY_TOKEN={token_hex(32)}\nMOAT_INVESTIGATION_TOKEN={token_hex(32)}\n'
                 f'MOAT_ANALYST_TOKEN={token_hex(32)}\n')
PY
docker compose up --build --wait
```

Open `http://127.0.0.1:8501` and choose **Start replay**. The default image includes a synthetic flow fixture. The API and database are reachable within the Compose network. Set `MOAT_UI_PORT` in `.env` if port 8501 is in use.

For an existing `.env`, add distinct `MOAT_REPLAY_TOKEN`, `MOAT_INVESTIGATION_TOKEN`, and `MOAT_ANALYST_TOKEN` values if missing. Each capability uses its own credential.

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

The generator exposes five reads for alerts, flows, host history, and model status. The reviewed [transport patch](pipeline/synapse/transport.patch) adds typed parameters, scoped credentials, and HTTP timeouts. Generation uses Synapse CLI `0.1.9` with deterministic tool names and its keyless local mode. The app image runs the reviewed Python artifact with the MCP SDK. [Synapse CLI](https://2ndbrainlabs.ai/synapse/docs)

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

The release evaluation reproduced the detector result on 40,000 held-out flows and checked investigation behavior on 50 selected alerts. [Results, reproduction steps, and limitations](docs/moat-release-evaluation.md)

## Operate the analyst dashboard

Start a replay and select a row in **Triage**, or use **Select alert**. The traffic timeline switches to that host and uses the visible replay cutoff. Choose **Timeline data** to view the flow counts in a table. **Refresh queue** advances the cutoff while keeping your selected alert.

In the selected case, choose **Investigate alert** to see the archived evidence, references, and tool activity. Open a cited flow from the evidence picker. A chat question about this week uses the seven days ending at the investigation’s replay timestamp. [Investigation behavior and runbooks](docs/moat-investigation.md)

Set `NVIDIA_API_KEY` in the ignored `.env` to enable NVIDIA NIM assessments. Moat defaults to `nvidia/nemotron-3.5-lightning-30b-a3b`. With a Claude-only configuration, set `ANTHROPIC_API_KEY` to use `claude-haiku-5-5`. Use `docker compose up -d moat-app` to recreate the app with the updated environment. If the provider is unavailable, the investigation reports an inconclusive result with the evidence it collected. [NVIDIA NIM endpoint](https://build.nvidia.com/nvidia/nemotron-3.5-lightning-30b-a3b/apireference)

Run the default smoke against the synthetic replay. Use `--live` for one request to the configured model provider on the same synthetic fixture.

```sh
docker compose exec -T moat-app python - < tests/module3_smoke.py
docker compose exec -T moat-app python - --live < tests/module3_smoke.py
```

## Review alerts and candidates

Choose **Decisions** on the selected alert to preview a simulated block or record a verdict. **Detector** shows the active threshold, proposed evaluations, and candidate promotion approvals. **Audit** shows the current replay’s simulated blocklist and decision history. [Decision workflow, authentication, and verification](docs/moat-decisions.md)

The dashboard AppTest suite covers empty and degraded states, stable alert selection, chat isolation, and approval reruns.

```sh
uv run --all-groups --locked pytest -q tests/test_dashboard.py
```

The history is a single squashed commit authored through one development machine, so `git log` does not attribute modules. Update the table above. Anyone reviewing this repository should use the table rather than commit counts.
