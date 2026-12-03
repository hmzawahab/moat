CREATE TABLE IF NOT EXISTS replay_runs (
    run_id text PRIMARY KEY,
    sequence bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    status text NOT NULL CHECK (status IN ('running', 'paused', 'completed', 'superseded', 'interrupted')),
    dataset text NOT NULL,
    revision text NOT NULL,
    model_version text NOT NULL,
    total_flows integer NOT NULL CHECK (total_flows > 0),
    processed integer NOT NULL DEFAULT 0 CHECK (processed >= 0 AND processed <= total_flows),
    observed_at timestamptz
);

CREATE UNIQUE INDEX IF NOT EXISTS replay_one_active
    ON replay_runs ((true)) WHERE status IN ('running', 'paused');

CREATE TABLE IF NOT EXISTS replay_flows (
    run_id text NOT NULL REFERENCES replay_runs (run_id),
    flow_id text NOT NULL,
    sequence integer NOT NULL CHECK (sequence >= 0),
    event_time timestamptz NOT NULL,
    source_host_id text NOT NULL,
    destination_host_id text NOT NULL,
    features jsonb NOT NULL,
    PRIMARY KEY (run_id, flow_id),
    UNIQUE (run_id, sequence)
);

CREATE TABLE IF NOT EXISTS replay_alerts (
    alert_id text PRIMARY KEY,
    run_id text NOT NULL,
    flow_id text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
    score double precision NOT NULL CHECK (score >= 0 AND score <= 1),
    model_version text NOT NULL,
    UNIQUE (run_id, flow_id),
    FOREIGN KEY (run_id, flow_id) REFERENCES replay_flows (run_id, flow_id)
);

CREATE TABLE IF NOT EXISTS replay_commands (
    request_id uuid PRIMARY KEY,
    action text NOT NULL,
    target_run_id text,
    result jsonb NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now()
);
