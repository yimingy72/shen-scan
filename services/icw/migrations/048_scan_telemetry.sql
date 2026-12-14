-- Persist observed logical work; retries update the same item, never inflate
-- completion counts. This table contains identifiers and counters, no secrets.
ALTER TABLE manual_proxy_nodes ADD COLUMN IF NOT EXISTS last_ok_at timestamptz;
UPDATE manual_proxy_nodes SET last_ok_at=last_tested_at WHERE status='ok' AND last_ok_at IS NULL;

CREATE TABLE scan_stage_items (
    run_id uuid NOT NULL,
    run_kind text NOT NULL CHECK (run_kind IN ('collection', 'subdomain')),
    stage text NOT NULL,
    item_key text NOT NULL,
    state text NOT NULL CHECK (state IN ('queued', 'running', 'succeeded', 'zero', 'failed')),
    attempts integer NOT NULL DEFAULT 0,
    started_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (run_id, run_kind, stage, item_key)
);
CREATE INDEX scan_stage_items_recent ON scan_stage_items (run_id, run_kind, updated_at);

CREATE FUNCTION delete_scan_telemetry() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM scan_stage_items WHERE run_id=OLD.id
      AND run_kind=CASE WHEN TG_TABLE_NAME='collection_runs' THEN 'collection' ELSE 'subdomain' END;
    RETURN OLD;
END;
$$;
CREATE TRIGGER collection_telemetry_cleanup AFTER DELETE ON collection_runs
    FOR EACH ROW EXECUTE FUNCTION delete_scan_telemetry();
CREATE TRIGGER subdomain_telemetry_cleanup AFTER DELETE ON subdomain_runs
    FOR EACH ROW EXECUTE FUNCTION delete_scan_telemetry();
