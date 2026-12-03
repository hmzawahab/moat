# Analyst decisions and detector adaptation

## Review an alert

Select an alert in **Triage** and choose **Decisions**, then **Preview simulated block**. Review the target, alert, flow, replay, detector version, and expiry. Approve to mark the host in that replay’s simulated blocklist. Reject to record the decision with the blocklist intact. **Audit** shows the replay’s blocklist and recorded decision. Archived flow records stay visible.

Use **Save verdict** to record `confirmed`, `false_alarm`, or `uncertain` for the reviewed detector version. The action decision and the verdict are independent. An analyst may confirm an alert and reject the simulated block. Repeat submissions use the original request identity. Expired previews require a new approval.

## Evaluate and promote a candidate

Open **Detector** to review the active model, candidate jobs, and approval requests. The worker checks for new feedback every 10 seconds by default. Change the interval with `MOAT_ADAPT_INTERVAL`. It groups up to 64 latest resolved reviews of individual flows from the reserved feedback partition and shows the reviewed evidence before training approval. A newer verdict on a selected flow invalidates the previous batch.

Evaluation first tries a threshold change. If that fails the gate, the worker may fit a fresh Random Forest with the frozen training partition and the approved feedback. The default is two approved reviews in each class for a refit. Set `MOAT_ADAPT_MIN_PER_CLASS` to change the requirement. The bundle’s checksum-verified `adaptation.npz` contains the training and validation matrices and eligible replay IDs. Re-export older bundles to a new directory to enable candidate evaluation. [scikit-learn classification thresholds](https://scikit-learn.org/stable/modules/classification_threshold.html)

A candidate must reduce errors on approved feedback, stay within the frozen validation limits, and limit any loss in recall to 2 percentage points and increase in false positives to 0.5 percentage points compared with the active detector. Final holdout rows are outside the worker bundle. Review the active and candidate metrics before approving the promotion. A failed or rejected candidate leaves the active detector serving. Promotion changes the version used on the next replay batch. [scikit-learn leakage guidance](https://scikit-learn.org/stable/common_pitfalls.html#data-leakage)

## Analyst access

Local Compose uses the `local-analyst` identity through the dashboard on loopback. Keep that configuration on a trusted development machine. The dashboard signs short-lived analyst assertions with `MOAT_ANALYST_TOKEN`, a server-side secret distinct from the replay, investigation, and read credentials. The API validates each assertion and binds the decision to the preview, analyst, and exact proposal scope.

For a hosted dashboard, set `MOAT_AUTH_MODE=oidc` on both services and set `MOAT_ANALYST_SUBJECTS` to the approved comma-separated OIDC subject IDs. Set `MOAT_ANALYST_OIDC_ISSUER` on the dashboard to the issuer from the configured provider. Mount the provider configuration and cookie secret as the dashboard’s private `.streamlit/secrets.toml`. Keep the API on a private network. [Streamlit OIDC configuration](https://docs.streamlit.io/develop/concepts/connections/authentication)

## Verify

Run the suite and exercise the decision workflow with an empty disposable PostgreSQL database. Pass its connection URI in `DATABASE_URL`. The smoke starts a loopback-only API and refuses to use a database that already has replay tables.

```sh
uv run --all-groups --locked pytest -q
uv run --all-groups --locked python -m tests.module4_smoke
```

The smoke covers authorization, rejection, bound and expired previews, concurrent approval, feedback retries, stale feedback, failed and rejected candidates, and a successful promotion during a paused replay. It checks that the replay keeps each previously recorded detector version and that later batches use the promoted version.
