# Host the Moat demonstration

Use the Northflank Free Sandbox with one public dashboard service, one private Python service, and one private PostgreSQL database. The private Python service runs replay, decisions, and investigations in one process. Northflank lists up to $20 per month of included resources and requires payment-method verification. Confirm that the account is on Sandbox and that the selected resources fit its allowance before deploying. Use Moat’s synthetic replay bundle for the public demo. [Northflank Sandbox pricing](https://northflank.com/pricing)

The hosted image starts the synthetic detector at a lowered demo threshold so the queue includes an alert for a scripted analyst review. Choose the low-severity alert for `host-0004` and record the scripted false-alarm verdict to exercise evaluation and promotion. The verdict demonstrates the feedback workflow. Its outcome does not contribute to the measured CIC-IDS2017 baseline.

## Services

| Service | Build and start | Network |
| --- | --- | --- |
| Dashboard | Build `web/Dockerfile` with context `web`. Its image starts the standalone Next.js server. | Publish HTTP port 3000 with the generated HTTPS hostname. |
| Backend | Build `deployment/Dockerfile` with context `.` and build argument `DEPENDENCY_GROUP=hosted`. Start `uvicorn api.hosted:app --host 0.0.0.0 --port 8000 --no-access-log`. | Use a project-internal HTTP port on 8000. |
| Database | Create the included PostgreSQL add-on and link its internal connection URI as `DATABASE_URL` on the backend. | Keep the database private. |

Use one instance per service and the smallest eligible resource plans that pass the demo checks. Set `OPENBLAS_NUM_THREADS=1` and `OMP_NUM_THREADS=1` on the backend. The backend readiness path is `/readyz`. The dashboard reaches both Python entry points at the same private hostname. [Dockerfile configuration](https://northflank.com/docs/v1/application/build/build-with-a-dockerfile) · [Internal networking](https://northflank.com/docs/v1/application/network/configure-ports)

## Runtime settings

Generate separate random values for `MOAT_READ_TOKEN`, `MOAT_REPLAY_TOKEN`, `MOAT_INVESTIGATION_TOKEN`, and `MOAT_ANALYST_TOKEN`. Share them between the two services through runtime secrets. Set `MOAT_AUTH_MODE=oidc` and the same comma-separated `MOAT_ANALYST_SUBJECTS` on both services. Leave local preview mode disabled. Set `NVIDIA_API_KEY` only on the backend if live investigations are enabled.

| Service | Additional settings |
| --- | --- |
| Dashboard | `MOAT_PUBLIC_ORIGIN` is the generated HTTPS origin. `MOAT_INTERNAL_API` and `MOAT_INTERNAL_INVESTIGATION` both point to the private API port. Set `MOAT_OIDC_ISSUER`, `MOAT_OIDC_CLIENT_ID`, and the provider’s `MOAT_OIDC_CLIENT_SECRET` for a confidential client. `MOAT_SESSION_SECRET` is a random 32-byte key encoded as unpadded base64url. `MOAT_VIEWER_SUBJECTS` lists any read-only demo accounts. |
| Backend | Set `DATABASE_URL` from the private database link and `MOAT_INTERNAL_API=http://127.0.0.1:8000` for the local investigation-to-replay calls. |

Register the exact redirect URI `https://<dashboard-host>/api/auth/callback` with the OpenID provider. The role lists contain the provider’s stable subject IDs. An allowed viewer can inspect the replay and evidence. An analyst can also run investigations, control the replay, and record decisions. Next.js issues short-lived assertions for analyst actions, and FastAPI verifies the signed actor before applying a decision. [Google’s OpenID Connect setup](https://developers.google.com/identity/openid-connect/openid-connect)

## Release checks

Run the GitHub verification workflow before exposing the hosted service. Sign in as a viewer and analyst on the deployed revision, confirm that an unsigned browser cannot access replay data, and exercise replay, investigation, simulated response, and promotion. Recreate the backend and verify that PostgreSQL retains the replay, active detector, and audit history. Keep the private API and database ports off public ingress.
