ALTER TABLE replay_flows ADD COLUMN IF NOT EXISTS model_version text;
UPDATE replay_flows f SET model_version = r.model_version
FROM replay_runs r WHERE f.run_id = r.run_id AND f.model_version IS NULL;

CREATE TABLE IF NOT EXISTS detector_versions (
    revision text NOT NULL,
    version text NOT NULL,
    threshold double precision NOT NULL CHECK (threshold BETWEEN 0 AND 1),
    artifact bytea,
    artifact_sha256 text,
    PRIMARY KEY (revision, version),
    CHECK ((artifact IS NULL) = (artifact_sha256 IS NULL))
);

CREATE TABLE IF NOT EXISTS detector_heads (
    revision text NOT NULL,
    baseline text NOT NULL,
    active text NOT NULL,
    PRIMARY KEY (revision, baseline),
    FOREIGN KEY (revision, active) REFERENCES detector_versions (revision, version)
);

CREATE TABLE IF NOT EXISTS analyst_proposals (
    proposal_id uuid PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('block_host', 'train', 'promote')),
    run_id text NOT NULL REFERENCES replay_runs (run_id),
    revision text NOT NULL,
    model_version text NOT NULL,
    owner text,
    args jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    decision text CHECK (decision IN ('approve', 'reject')),
    decided_by text,
    decided_at timestamptz,
    outcome jsonb
);

CREATE INDEX IF NOT EXISTS analyst_proposals_lookup
    ON analyst_proposals (revision, kind, run_id, created_at DESC);

CREATE TABLE IF NOT EXISTS simulated_blocks (
    run_id text NOT NULL REFERENCES replay_runs (run_id),
    host_id text NOT NULL,
    proposal_id uuid NOT NULL UNIQUE REFERENCES analyst_proposals (proposal_id),
    actor text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, host_id)
);

CREATE TABLE IF NOT EXISTS analyst_verdicts (
    sequence bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    verdict_id uuid PRIMARY KEY,
    alert_id text NOT NULL REFERENCES replay_alerts (alert_id),
    run_id text NOT NULL,
    flow_id text NOT NULL,
    revision text NOT NULL,
    reviewed_version text NOT NULL,
    actor text NOT NULL,
    verdict text NOT NULL CHECK (verdict IN ('confirmed', 'false_alarm', 'uncertain')),
    reason text,
    created_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (run_id, flow_id) REFERENCES replay_flows (run_id, flow_id)
);

CREATE INDEX IF NOT EXISTS analyst_verdicts_latest
    ON analyst_verdicts (revision, flow_id, sequence DESC);

CREATE TABLE IF NOT EXISTS consumed_verdicts (
    verdict_id uuid PRIMARY KEY REFERENCES analyst_verdicts (verdict_id),
    proposal_id uuid NOT NULL REFERENCES analyst_proposals (proposal_id)
);

CREATE TABLE IF NOT EXISTS candidate_jobs (
    job_id uuid PRIMARY KEY REFERENCES analyst_proposals (proposal_id),
    revision text NOT NULL,
    baseline text NOT NULL,
    status text NOT NULL CHECK (status IN ('queued', 'ready', 'failed', 'stale', 'promoted', 'rejected')),
    result jsonb,
    version text,
    created_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    FOREIGN KEY (revision, version) REFERENCES detector_versions (revision, version)
);

CREATE TABLE IF NOT EXISTS analyst_audit (
    audit_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_id text REFERENCES replay_runs (run_id),
    actor text NOT NULL,
    event text NOT NULL,
    details jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
