-- Proxy pool yield/stability follow-up.
--
-- approval separates operator intent from probe health: probes may grant an
-- automatic approval, but never override an explicit deny.
ALTER TABLE proxy_pool_nodes
  ADD COLUMN approval TEXT NOT NULL DEFAULT 'auto';
ALTER TABLE proxy_pool_nodes
  DROP CONSTRAINT IF EXISTS proxy_pool_nodes_approval_check;
ALTER TABLE proxy_pool_nodes
  ADD CONSTRAINT proxy_pool_nodes_approval_check
  CHECK (approval IN ('auto', 'allow', 'deny'));

-- Existing approved rows were explicitly routable; preserve that state as an
-- allow. Active rows that had a successful probe but are currently unapproved
-- were manually denied by an operator (the old probe code re-approved only
-- after a successful global probe, so this shape is the durable deny).
UPDATE proxy_pool_nodes SET approval = 'allow' WHERE approved;
UPDATE proxy_pool_nodes SET approval = 'deny'
 WHERE NOT approved AND status = 'active' AND last_ok_at IS NOT NULL;

-- hard_fail_count counts only connect-level failures. Timeouts still raise
-- fail_count/next_probe_at, but only three consecutive hard failures make a
-- node dead, preventing a single slow handshake from tombstoning the pool.
ALTER TABLE proxy_pool_nodes
  ADD COLUMN hard_fail_count INTEGER NOT NULL DEFAULT 0;

-- TYC checks get their own timestamp and diagnostic so a 429 on a persistent
-- pool node can honor Retry-After across API and worker processes even after a
-- later connectivity probe overwrites the generic last_error.
ALTER TABLE proxy_pool_nodes
  ADD COLUMN tyc_checked_at TIMESTAMPTZ;
ALTER TABLE proxy_pool_nodes
  ADD COLUMN tyc_error TEXT NOT NULL DEFAULT '';

-- The 24-hour tombstone step was far longer than needed for public proxies and
-- kept otherwise reachable endpoints out of the pool. Cap every existing
-- cooldown at the new six-hour maximum; new tombstones use the same sequence.
UPDATE proxy_dead_tombstones
   SET cooldown_until = LEAST(cooldown_until, now() + interval '6 hours')
 WHERE cooldown_until > now() + interval '6 hours';
