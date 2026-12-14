-- Separate the user's intent (enabled) from proxy health (status).
--
-- enabled is now only changed by explicit user actions (enable/disable/
-- delete). Probes only move status:
--   configured -> untested / credentials changed
--   testing    -> a probe is in flight
--   ok         -> last probe succeeded
--   error      -> transient failures, still routable (at the tail)
--   dead       -> consecutive failures reached the configured threshold,
--                 excluded from routing until a probe succeeds
--
-- The former ``ready`` value conflated "user enabled" and "healthy"; the
-- former ``disabled`` value duplicated the enabled flag inside health.
ALTER TABLE manual_proxy_nodes DROP CONSTRAINT IF EXISTS manual_proxy_nodes_status_check;

UPDATE manual_proxy_nodes
   SET status = CASE WHEN status = 'ready' THEN 'ok'
                     WHEN status = 'disabled' THEN 'configured'
                     ELSE status END;

ALTER TABLE manual_proxy_nodes ALTER COLUMN status SET DEFAULT 'configured';

ALTER TABLE manual_proxy_nodes
  ADD CONSTRAINT manual_proxy_nodes_status_check
  CHECK (status IN ('configured', 'testing', 'ok', 'error', 'dead'));

-- One-time repair for rows the old YMICP 429 handler disabled. That handler
-- was the only writer of this exact error text, it always disabled on the
-- first shared/throttled response, and it incremented failure_count from 0.
-- This is a repair of automatic writes, not a new automatic change: from here
-- on only user actions change enabled. The entry keeps status='error', which
-- is routable again, and is re-tested on the next probe.
UPDATE manual_proxy_nodes
   SET enabled = TRUE,
       status = 'error',
       updated_at = clock_timestamp()
 WHERE NOT enabled
   AND status IN ('error', 'dead')
   AND failure_count <= 1
   AND last_error = '备案查询受限，入口已隔离；按 8 秒递增冷却后可验证';
