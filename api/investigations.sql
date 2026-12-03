CREATE TABLE IF NOT EXISTS investigations (
    case_id uuid PRIMARY KEY,
    session_id uuid NOT NULL,
    run_id text NOT NULL REFERENCES replay_runs (run_id),
    alert_id text NOT NULL REFERENCES replay_alerts (alert_id),
    result jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS investigations_session_history
    ON investigations (session_id, run_id, alert_id, created_at DESC, case_id);
