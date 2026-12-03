CREATE TABLE IF NOT EXISTS fixture_alerts (
    alert_id text PRIMARY KEY,
    host_id text NOT NULL,
    severity text NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
    event_time timestamptz NOT NULL,
    flow_count integer NOT NULL CHECK (flow_count > 0)
);

INSERT INTO fixture_alerts (alert_id, host_id, severity, event_time, flow_count)
VALUES
    ('alert-001', 'demo-host-01', 'high', '2026-12-01T09:15:00Z', 8),
    ('alert-002', 'demo-host-02', 'low', '2026-12-01T09:20:00Z', 2),
    ('alert-003', 'demo-host-01', 'low', '2026-12-01T09:17:00Z', 1)
ON CONFLICT (alert_id) DO NOTHING;
