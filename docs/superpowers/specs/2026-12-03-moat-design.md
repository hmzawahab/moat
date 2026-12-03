# Moat architecture and requirements

FYP-45 · 3 December 2026 · Proposed for review

The first public demo will use Next.js with shadcn/ui, following the local Streamlit prototype. The migration keeps FastAPI and PostgreSQL for replay and decisions and adds a private Python HTTP entry point for the investigation workflow. [Next.js dashboard](../../../web/README.md)

## 1. Scope and success criteria

Moat helps a small security team or student investigate suspicious network flows. The demo replays prerecorded, labelled flow records in timestamp order. An analyst opens an alert, reviews the agent’s evidence and recommendation, decides whether to apply a simulated response, and records a verdict. The detector uses reviewed verdicts to prepare candidate improvements for analyst approval.

The demo must show four tasks end to end:

1. Investigate a ranked alert with links to its flows and relevant defensive references.
2. Preview and approve a simulated host block, then see the decision in the audit history.
3. Reject a proposed action and mark a false alarm. Show how a batch of reviewed verdicts affects a candidate detector and how the analyst can accept or reject its promotion.
4. Ask about prior activity for the selected host and get an answer with evidence from the replay timeline.

The project scope is flow-level analysis over curated datasets, a single demo workspace, and an application-owned blocklist. The block action marks a host in the simulation and leaves archived flows visible for investigation. Live capture, active network testing, network-control integrations, automatic mitigation, and production deployment are out of scope.

## 2. Architecture decisions

| Option | Fit and trade-off |
| --- | --- |
| **Recommended. Two Python services with Streamlit and generated Synapse MCP** | Preserves the proposal’s API boundary and lets the team reuse dashboard widgets. Requires a private API, a durable database, and a tested bridge from FastAPI to the generated tools. |
| One Python service with a detector inside the dashboard process | Reduces deployment setup. Couples detector jobs to dashboard execution and weakens the independent API and MCP demonstration. |
| Two services with Dash and AG Grid as the dashboard | Supports richer grid customization. Requires more callback and chat UI work for the four demo tasks. Revisit if Streamlit fails the browser acceptance tests. [Dash AG Grid](https://dash.plotly.com/dash-ag-grid) |

```mermaid
flowchart LR
    Analyst[Analyst] --> UI
    subgraph App[moat-app container]
        UI[Streamlit dashboard] -->|Start or follow up| Agent[LangChain triage]
        Agent --> KB[Chroma defensive references]
        Agent -->|Read tools via stdio| MCP[Synapse generated MCP]
    end
    subgraph Detector[detector-api container]
        API[FastAPI] --> Replay[Replay and scoring]
        API --> Worker[Candidate training and evaluation]
    end
    Agent --> Provider[NVIDIA NIM or Claude]
    MCP -->|Scoped reads| API
    UI -->|Dashboard reads and analyst decisions| API
    Dataset[Prerecorded flow fixtures] --> Replay[Replay and scoring]
    API --> DB[(Postgres)]
    Replay --> DB
    Worker --> DB
```

### Service boundaries

- **`detector-api`** owns the replay clock, flow and alert records, the active detector, approved changes, and audit history. Its replay and adaptation workers coordinate through durable database state so the replay can continue during candidate evaluation. The FastAPI OpenAPI contract works independently of Synapse. [FastAPI testing](https://fastapi.tiangolo.com/tutorial/testing/)
- **`moat-app`** runs Streamlit, the LangChain investigation workflow, the Chroma lookup, and the generated Python MCP subprocess. The agent reads detector data through MCP. Dashboard reads and explicit analyst actions use a server-side API client. Chroma holds a versioned reference index and can rebuild from the pinned source snapshot. [LangChain MCP adapters](https://github.com/langchain-ai/langchain-mcp-adapters) · [Chroma embeddings](https://docs.trychroma.com/docs/embeddings/embedding-functions)
- **Postgres** stores replay cursors, flow and alert metadata, completed investigation summaries and evidence references, decisions and verdicts, training jobs, audit events, and versioned model artifacts for the bounded demo. The API owns DB access and migrations. Store artifact checksums and pipeline metadata, and load only artifacts created by the trusted training worker or shipped with a verified build.
- **Synapse** generates a local Python server from an explicit read-endpoint allowlist. Start with deterministic names. Pin the CLI and the generated contract, and run the reviewed artifact in the app image with Python. The upstream template reviewed for this plan forwards path parameters and configured headers, with no query forwarding or request timeout in its generated call. Module 1 must prove typed, bounded parameters, scoped authentication, and timeout behavior. Apply any required changes to the generated artifact through a small reproducible patch. If the integration fails, report the blocker before changing the architecture. [Synapse CLI docs](https://2ndbrainlabs.ai/synapse/docs) · [Upstream renderer at reviewed commit](https://github.com/2ndbrainlabs-ai/synapse-cli-ts/blob/26a4b1a99d3e6dd76dfbc72e17eabb9f0aaf002a/src/backend/server-renderer.ts#L124-L166)

### Repository layout

| Path | Responsibility |
| --- | --- |
| `data_prep/` | Dataset manifests, flow normalization and split rules, ATT&CK and runbook indexing |
| `pipeline/` | Feature pipeline, training and evaluation, agent, Synapse generation configuration and reviewed output |
| `api/` | FastAPI schemas and routes, database migrations, authorization, replay and training job coordination |
| `ui/` | Streamlit screens and server-side API client |
| `deployment/`, `.github/workflows/` | Container builds, Compose, Render Blueprint and GitHub Actions |
| `tests/` | Fixture-based unit and API tests, MCP contract checks, evaluation cases and UI smoke tests |

## 3. Functional requirements

| ID | Requirement and acceptance condition |
| --- | --- |
| R1 | **Replay.** Import a versioned flow fixture, assign stable flow and demo host IDs, and start, pause or reset a replay. A reset creates a new run and preserves the previous run’s audit history. Replaying the same fixture and model version yields the same ordered alerts. Retries create one flow record and at most one alert per flow per run. |
| R2 | **Detect.** Score each flow with a versioned feature pipeline and threshold. Persist the score, severity, detector version, event time and flow ID on each alert. Rank the queue by severity, newest event time, and a stable ID. Scoring uses only the feature allowlist at both train and serve time. |
| R3 | **Investigate.** On analyst request, fetch an alert, related flow details and bounded host history through the generated MCP tools. Query the reference index for relevant ATT&CK technique descriptions and curated defensive runbooks. Return a structured assessment with a verdict, severity, concise rationale, evidence IDs, source links and a recommended disposition. Show tool names, timestamps and results in the dashboard. Within an investigation, scope all reads to the selected replay run and its visible replay-time cutoff. |
| R4 | **Follow up.** Accept text questions scoped to the selected run and alert. Answer host-history questions with flow references and a replay-time window. A follow-up about “this week” uses the seven days ending at the visible replay timestamp and indicates gaps in dataset coverage. A timeout or insufficient context produces a partial or inconclusive result with the reason. |
| R5 | **Decide.** Show a preview with the exact proposed action, target, evidence and effect. Require an authenticated analyst to explicitly approve or reject it. A successful approval writes the simulated blocklist entry and audit event in one transaction. A rejection writes the decision and leaves the simulated blocklist as it was. Duplicate submissions return the recorded outcome. |
| R6 | **Record feedback.** Save a separate analyst verdict of `confirmed`, `false_alarm` or `uncertain`, with an optional reason and the reviewed detector version. An action rejection can coexist with a confirmed alert. The training dataset accepts only resolved verdicts from the designated feedback partition and keeps label provenance. |
| R7 | **Adapt.** On a configurable schedule, group new resolved verdicts and create a proposal with the batch, base model version and training scope. After analyst approval, evaluate a threshold change first and train a new classifier only if the approved batch meets the configured size and class coverage. Show candidate and active results side by side. An analyst approves candidate promotion in a separate, version-bound decision. A failed, rejected or stale candidate leaves the active version serving. |
| R8 | **Operate the demo.** Provide the ranked queue, flow timeline, selected alert, investigation, approval form, chat, model status and audit history. The app shows loading, empty, degraded and retryable states. Replay, manual review and previously saved results remain available during a model provider outage. |

### API and data contracts

| Capability | Proposed API and access |
| --- | --- |
| List and inspect alerts | `GET /v1/alerts`, `GET /v1/alerts/{alert_id}`. Dashboard reads and Synapse tools. |
| Host and flow context | `GET /v1/hosts/{host_id}/history`, `GET /v1/flows/{flow_id}`. Dashboard reads and Synapse tools. Host history uses bounded pages and replay-time windows. |
| Traffic timeline | `GET /v1/replays/{run_id}/timeline`. Dashboard read for bucketed flow and alert counts through the replay cutoff, with an optional host filter. |
| Model status | `GET /v1/model/status`. Dashboard reads and Synapse tool. |
| Replay and audit | `POST /v1/replays`, `POST /v1/replays/{id}/commands`, `GET /v1/audit`. Dashboard only. |
| Response and adaptation | `POST /v1/proposals`, `GET /v1/proposals/{id}`, `PUT /v1/proposals/{id}/decision`, `PUT /v1/alerts/{id}/verdict`. Dashboard only. Approved, typed proposals drive simulated blocking, training, or model promotion. |
| Health | `GET /healthz` for process health and `GET /readyz` for migration, database and active model readiness. Operational access. |

Use Pydantic schemas at external boundaries. Replay records carry `replay_run_id`, UTC event time and source fixture revision. Model and reference versions travel with each investigation. List endpoints return bounded pages in stable order. Read scopes, cursor and model version are set or checked server-side. API errors distinguish invalid input, inaccessible resources, authorization failure, decision conflicts and temporary unavailability.

### Analyst authority and failure behavior

- Treat agent output as untrusted. Allow only known tool names, validated IDs and bounded intake. Limit each investigation to 8 read calls and 45 seconds by default. For each run, pin the app’s generated MCP entrypoint and give its subprocess only the configuration and short-lived read scope it needs. Keep model provider and analyst write credentials server-side. Persist validated summaries and sanitized result references for the UI. [NVIDIA NIM](https://build.nvidia.com/nvidia/nemotron-3.5-lightning-30b-a3b/apireference) · [ChatAnthropic](https://docs.langchain.com/oss/python/integrations/chat/anthropic)
- The app renders a server-created proposal for an authorized analyst. The API binds each decision to the proposal ID, analyst identity, replay run, canonical action and arguments, expiry, and applicable model version. The API rechecks access and consumes the decision once in a transaction. Expired, superseded or edited proposals require a new preview.
- Enforce separate analyst and MCP read scopes at FastAPI. In hosted mode, use Streamlit’s OIDC login with an approved analyst allowlist. The dashboard server proves the authenticated subject to the API through a short-lived, signed internal assertion. The API validates the issuer, audience, subject, scope and expiry and enforces resource scope. Local Compose uses seeded demo identities and generated local credentials. [Streamlit authentication](https://docs.streamlit.io/develop/concepts/connections/authentication)
- Redact dataset host identifiers to stable demo aliases before sending evidence to the configured model provider. Send flow summaries and reference excerpts. Keep secrets, raw rows, and provider prompts out of default application and CI logs. Show an auditable evidence summary and tool activity in the UI.
- Persist replay progress and job state before showing a successful update. Use database uniqueness and job claims to handle repeats and service restarts. A failed MCP call or invalid model response yields a visible degraded state. Retry a read within the investigation budget. Retry an approved action only through the same decision identity.

## 4. Data, detector and evaluation

- Start with the corrected CIC-IDS2017 flow CSVs from Liu et al. Verify download access, timestamp and endpoint columns, redistribution terms and checksums in Module 1. Keep restricted or bulky inputs outside Git and provide download instructions. Use a small synthetic flow-table fixture for deterministic CI. [UNB dataset](https://www.unb.ca/cic/datasets/ids-2017.html) · [Corrected release and paper](https://intrusion-detection.distrinet-research.be/CNS2022/index.html)
- Document the label policy before training. Use benign and confirmed labelled classes for the initial binary baseline. Track attempted or ambiguous classes separately and disclose exclusions and class counts. Keep target labels, raw IDs, addresses and absolute timestamps outside the features. Use grouped or chronological splits to prevent duplicates and closely related sessions from crossing partitions. Freeze the manifest for training, validation, feedback and final holdout with group IDs and hashes. Fit preprocessing on training only. [scikit-learn leakage guidance](https://scikit-learn.org/stable/common_pitfalls.html)
- Train a reproducible scikit-learn Random Forest baseline and fix its alert threshold on the validation partition. Benchmark Isolation Forest in the same protocol before deciding whether it adds value. Track precision, recall, F1, false-positive rate and per-class support. Set candidate promotion tolerances after measuring the baseline on validation, then freeze them before the final holdout. Report the active and candidate scores on the same validation protocol. Report final holdout results once the selected design is frozen.
- Build a versioned Chroma index from MITRE Enterprise ATT&CK descriptions and project-authored defensive runbooks. Record the technique ID, title, source URL and version on each citation. Cite observable flow evidence for technique hypotheses. Accept `inconclusive` when aggregate flows cannot establish a technique. [MITRE ATT&CK data](https://attack.mitre.org/resources/attack-data-and-tools/)
- Freeze roughly 50 alert cases before prompt tuning, with a separate development set. Include confirmed alerts, false alarms and missing-context cases. Record agent verdict agreement against reliable reference labels, abstentions, required tool usage, citation validity and elapsed time. Verify that irrelevant instructions in retrieved text cannot change tool permissions. Report technique agreement only for cases with an independently assigned technique reference. Present sample counts and confusion matrices. To test the time-to-decision goal, compare median manual and assisted triage time on matched cases using the same evidence and report the sample size.

## 5. Dashboard components

| Dashboard area | Reuse |
| --- | --- |
| Replay controls and alert queue | Streamlit `st.selectbox`, `st.button`, and `st.dataframe` with single-row selection and column configuration. Store the selected alert by stable ID when the queue updates. [Streamlit dataframe](https://docs.streamlit.io/develop/api-reference/data/st.dataframe) |
| Traffic timeline | `st.altair_chart` for flow counts or bytes per replay-time bin with hover labels and a tabular view. [Streamlit charts](https://docs.streamlit.io/develop/concepts/design/charts) |
| Investigation | `st.status`, `st.expander`, and `st.dataframe` for progress and evidence. Show the validated summary using `st.chat_message`. [Streamlit status](https://docs.streamlit.io/develop/api-reference/status/st.status) |
| Approval and verdict | `st.container` and `st.form` with action details, reason input and explicit submit choices. Render the recorded API decision after every rerun. [Streamlit forms](https://docs.streamlit.io/develop/api-reference/execution-flow/st.form) |
| Follow-up chat | `st.chat_input` and `st.chat_message`, keyed to the authenticated session, replay run and selected alert. [Streamlit chat](https://docs.streamlit.io/develop/api-reference/chat) |

Use standard theme settings, visible labels, keyboard operability and text equivalents for severity colors. Use Streamlit AppTest for widget state and forms, and a browser smoke for row selection, chart rendering, chat updates and keyboard flow. [Streamlit AppTest](https://docs.streamlit.io/develop/api-reference/app-testing/st.testing.v1.apptest)

## 6. Module delivery plan

| Module | Build | Pass before handoff |
| --- | --- | --- |
| **1. Foundation and integration** | Pin compatible dependencies. Set up Python packaging and Compose. Prototype FastAPI, Postgres and the generated read-only Synapse tool with a tiny flow fixture. Validate the corrected dataset source and schema. | A generated MCP tool lists and returns a fixture alert through stdio. Prove parameter forwarding, required read scope, bounded timeout, clean subprocess exit, and reproducible generation. Start both containers and verify their readiness. Record dataset and artifact provenance. |
| **2. Data, replay and detector** | Normalize flow CSVs, freeze splits, train the baseline, implement replay and scoring, and expose investigation reads. | Repeat a replay and match event order and alerts. Test pause, reset and restart with no duplicates. Pass feature/label leakage checks and API contract tests. Record baseline validation metrics and promotion tolerances. |
| **3. Investigation and retrieval** | Connect the five detector read tools, add the Chroma index and the bounded assessment workflow. Use NVIDIA NIM for the demo and keep Claude as an optional provider. Return structured assessments and follow-ups. | Fixture tests cover evidence IDs, tool allowlist, run/time scope, missing context, timeouts and citation checks. Run a live smoke with the configured provider on a sanitized fixture before calling the module complete. |
| **4. Decisions and adaptation** | Implement analyst authorization, simulated blocking, feedback, approved candidate jobs and promotion. | Verify rejection, duplicate submission, expiry, concurrent approval and unauthorized writes. Exercise the feedback-to-candidate path. Prove candidate failure leaves the active model intact, and promotion affects subsequent replay rows only. |
| **5. Analyst dashboard** | Assemble the queue, timeline, investigation, decisions, model status and chat with the library components above. | Run AppTest and a browser smoke for the four demo tasks. Verify empty and degraded states and ensure selecting a different alert or rerunning the page cannot replay a decision or show a prior session’s chat. |
| **6. Evaluation and release** | Run the frozen evaluation, publish results, prepare the public repo and deliver the README diagram, live demo URL and two-minute walkthrough. | Pass GitHub Actions tests and container builds. Exercise the four demo tasks on the deployed revision, verify role checks and state after restart, and record detector and triage metrics. Verify the README, live URL and video. |

After each module, send the user the deliverables, test commands and actual outcomes, any remaining limitations, and the next module’s scope. Wait for the user to move on before starting it. Record a blocked or skipped check as such and keep the module open if it is required for acceptance.

### Deployment and release

Use Docker Compose for the Streamlit prototype and the documented loopback setup for Next.js development. The public demo needs an authenticated Next.js service, private replay and investigation services, and durable PostgreSQL. Keep API docs on the private services. Use GitHub Actions for tests and image builds. Verify the hosting plan, cost, and access before provisioning. [Next.js self-hosting](https://nextjs.org/docs/app/guides/self-hosting) · [Render service types](https://render.com/docs/service-types)

CI uses a small local fixture and a fake model provider by default. Run the live provider smoke and the held-out evaluation explicitly with the configured account and budget. Treat LangSmith tracing as a stretch goal with sanitized payloads. The release checklist includes dataset and reference attribution, a reproducible seed, startup and reset commands, deployed revision, and a recorded fallback demo for provider outages.
