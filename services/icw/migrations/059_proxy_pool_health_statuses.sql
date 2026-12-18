-- Expand proxy_pool_nodes.status to model degraded and error states cleanly,
-- and repair historical zombie rows that failed all capabilities while active.
DO $$
DECLARE
  constraint_name TEXT;
BEGIN
  FOR constraint_name IN
    SELECT c.conname
      FROM pg_constraint c
     WHERE c.conrelid = 'proxy_pool_nodes'::regclass
       AND c.contype = 'c'
       AND pg_get_constraintdef(c.oid) ILIKE '%status%'
  LOOP
    EXECUTE format('ALTER TABLE proxy_pool_nodes DROP CONSTRAINT IF EXISTS %I', constraint_name);
  END LOOP;
END $$;

ALTER TABLE proxy_pool_nodes
  ADD CONSTRAINT proxy_pool_nodes_status_check
  CHECK (status IN ('active', 'degraded', 'error', 'probing', 'dead'));

INSERT INTO proxy_dead_tombstones (endpoint_key, cooldown_until)
SELECT DISTINCT endpoint_key, now() + interval '15 minutes'
  FROM proxy_pool_nodes
 WHERE last_probe_at IS NOT NULL
   AND status = 'active'
   AND NOT COALESCE((capabilities->>'global_ok')::boolean, false)
   AND NOT COALESCE((capabilities->>'icp_ok')::boolean, false)
   AND NOT COALESCE((capabilities->>'tyc_ok')::boolean, false)
   AND (
     hard_fail_count >= 2
     OR fail_count >= COALESCE((SELECT failure_threshold FROM proxy_pool_settings WHERE id = 1), 3)
   )
ON CONFLICT (endpoint_key) DO NOTHING;

UPDATE proxy_pool_nodes
   SET status = CASE
         WHEN hard_fail_count >= 2
           OR fail_count >= COALESCE((SELECT failure_threshold FROM proxy_pool_settings WHERE id = 1), 3)
         THEN 'dead'
         ELSE 'error'
       END,
       disabled_at = CASE
         WHEN hard_fail_count >= 2
           OR fail_count >= COALESCE((SELECT failure_threshold FROM proxy_pool_settings WHERE id = 1), 3)
         THEN COALESCE(disabled_at, now())
         ELSE disabled_at
       END,
       latency_ms = NULL
 WHERE last_probe_at IS NOT NULL
   AND status = 'active'
   AND NOT COALESCE((capabilities->>'global_ok')::boolean, false)
   AND NOT COALESCE((capabilities->>'icp_ok')::boolean, false)
   AND NOT COALESCE((capabilities->>'tyc_ok')::boolean, false);
