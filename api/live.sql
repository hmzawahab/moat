CREATE TABLE IF NOT EXISTS live_flows (
    flow_id text PRIMARY KEY,
    subnet cidr,
    device text NOT NULL,
    ended_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    bytes bigint NOT NULL CHECK (bytes >= 0),
    packets bigint NOT NULL CHECK (packets > 0)
);

-- Older preview records lack subnet provenance. Keep them until normal expiry.
ALTER TABLE live_flows ADD COLUMN IF NOT EXISTS subnet cidr;

CREATE INDEX IF NOT EXISTS live_flows_subnet_time ON live_flows (subnet, ended_at);
CREATE INDEX IF NOT EXISTS live_flows_received ON live_flows (received_at);
CREATE INDEX IF NOT EXISTS live_flows_subnet_device_time
    ON live_flows (subnet, device, ended_at DESC, flow_id);
