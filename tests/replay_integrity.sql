DO $$
DECLARE
    first_run text;
    second_run text;
BEGIN
    SELECT run_id INTO first_run FROM replay_runs WHERE status = 'completed' ORDER BY sequence DESC OFFSET 1 LIMIT 1;
    SELECT run_id INTO second_run FROM replay_runs WHERE status = 'completed' ORDER BY sequence DESC LIMIT 1;
    IF first_run IS NULL OR second_run IS NULL THEN
        RAISE EXCEPTION 'Two completed replay runs are required';
    END IF;
    IF EXISTS (
        SELECT 1 FROM replay_runs r
        WHERE r.run_id IN (first_run, second_run)
          AND r.total_flows <> (SELECT count(*) FROM replay_flows f WHERE f.run_id = r.run_id)
    ) THEN
        RAISE EXCEPTION 'A replay is missing flows';
    END IF;
    IF EXISTS (
        SELECT sequence, flow_id, event_time FROM replay_flows WHERE run_id = first_run
        EXCEPT
        SELECT sequence, flow_id, event_time FROM replay_flows WHERE run_id = second_run
    ) THEN
        RAISE EXCEPTION 'Replay flow order differs';
    END IF;
    RAISE NOTICE 'PASS: complete replay flow counts and identical event order';
END $$;
