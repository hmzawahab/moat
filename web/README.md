# Moat Next.js dashboard

The analyst workspace uses Next.js App Router, shadcn/ui, and Recharts. Choose light, dark, or system appearance in the header. Use the queue to select an alert, open its evidence, ask a follow-up, and preview a simulated decision. The Detector and Audit sections show adaptations and recorded decisions.

## Architecture

```mermaid
flowchart LR
    Browser --> Next["Next.js dashboard"]
    Next --> API["Private FastAPI replay and decision API"]
    Next --> Worker["Private Python investigation service"]
    Worker --> API
    Worker --> NIM["NVIDIA NIM"]
    API --> DB["PostgreSQL"]
```

The Next.js server forwards allowed requests to the private services. Its session cookie isolates investigation history per browser session. FastAPI owns proposal validation, approval receipts, replay state, and detector promotion. The Python investigation service reuses the scoped Synapse reads and reference lookup used by Streamlit.

## Local preview

Use Python 3.12, Node.js 24, pnpm, and a local PostgreSQL instance. Follow the root README for the four service tokens and the detector bundle. Export the same `MOAT_READ_TOKEN`, `MOAT_REPLAY_TOKEN`, `MOAT_INVESTIGATION_TOKEN`, and `MOAT_ANALYST_TOKEN` for the processes that use them. The detector also requires `DATABASE_URL` and `MOAT_BUNDLE_DIR`. Set `NVIDIA_API_KEY` on the investigation service to enable live assessments.

```sh
# Create a local synthetic replay bundle from the repository root.
uv run --group detector --locked python -m pipeline.train --synthetic \
  --output data_prep/artifacts/next-preview
export MOAT_BUNDLE_DIR="$PWD/data_prep/artifacts/next-preview"
```

```sh
# Run these in separate terminals from the repository root.
uv run --all-groups --locked uvicorn api.main:app --host 127.0.0.1 --port 18757
MOAT_INTERNAL_API=http://127.0.0.1:18757 uv run --all-groups --locked uvicorn api.investigation_service:app --host 127.0.0.1 --port 18758
```

```sh
cd web
pnpm install --frozen-lockfile
MOAT_LOCAL_PREVIEW=1 \
MOAT_PUBLIC_ORIGIN=http://localhost:3000 \
MOAT_INTERNAL_API=http://127.0.0.1:18757 \
MOAT_INTERNAL_INVESTIGATION=http://127.0.0.1:18758 \
pnpm dev --hostname 127.0.0.1
```

Open [localhost:3000](http://localhost:3000/) and start the replay. This preview uses the local analyst identity and expects loopback binding. The hosted dashboard supports OpenID Connect with separate viewer and analyst access. [Hosted deployment](../docs/moat-hosting.md)

## Checks

```sh
pnpm exec tsc --noEmit
pnpm lint
pnpm build
```

The hosted smoke test runs the production dashboard and private API against an empty PostgreSQL database, using a loopback TLS identity provider. Set `DATABASE_URL` to the disposable database and run `uv run --all-groups --locked python -m tests.hosted_smoke` from the repository root after the frontend build.
