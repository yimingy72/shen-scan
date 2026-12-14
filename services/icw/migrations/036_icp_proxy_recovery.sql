ALTER TABLE icp_egress_budgets
  ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN pace_seconds DOUBLE PRECISION NOT NULL DEFAULT 0,
  ADD COLUMN last_started_at TIMESTAMPTZ NOT NULL DEFAULT '-infinity';

CREATE OR REPLACE FUNCTION claim_icp_budget(
  p_key TEXT, p_lease UUID, p_lease_seconds DOUBLE PRECISION DEFAULT 120,
  p_gap DOUBLE PRECISION DEFAULT 0.4, p_window DOUBLE PRECISION DEFAULT 8,
  p_limit INTEGER DEFAULT 5
) RETURNS TABLE (granted BOOLEAN, wait_seconds DOUBLE PRECISION, globally_limited BOOLEAN)
LANGUAGE plpgsql AS $$
DECLARE
  b icp_egress_budgets%ROWTYPE;
  global_until TIMESTAMPTZ;
  budget_now TIMESTAMPTZ;
  ready_at TIMESTAMPTZ;
  recent TIMESTAMPTZ[];
  scope_key TEXT := p_key;
BEGIN
  IF p_key IS NULL OR p_key !~ '^(proxy:|ip:).+' OR p_lease IS NULL OR p_lease_seconds <= 0
     OR p_gap < 0 OR p_window <= 0 OR p_limit < 1 THEN
    RAISE EXCEPTION 'invalid ICP budget parameters';
  END IF;
  SELECT cooldown_until INTO global_until FROM icp_egress_budgets
   WHERE budget_key='global' FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'global ICP budget is missing'; END IF;
  budget_now := clock_timestamp();
  IF global_until > budget_now THEN
    RETURN QUERY SELECT FALSE, EXTRACT(EPOCH FROM global_until-budget_now)::DOUBLE PRECISION, TRUE;
    RETURN;
  END IF;
  INSERT INTO icp_egress_budgets (budget_key) VALUES (scope_key) ON CONFLICT DO NOTHING;
  SELECT * INTO b FROM icp_egress_budgets WHERE budget_key=scope_key FOR UPDATE;
  budget_now := clock_timestamp();
  SELECT COALESCE(array_agg(t ORDER BY t), '{}') INTO recent
    FROM unnest(b.request_times) AS t
   WHERE t > budget_now - make_interval(secs => p_window);
  ready_at := GREATEST(global_until, b.cooldown_until, b.last_started_at + make_interval(secs => b.pace_seconds));
  IF b.lease_id IS NOT NULL THEN ready_at := GREATEST(ready_at, b.lease_until); END IF;
  IF cardinality(recent) > 0 THEN
    ready_at := GREATEST(ready_at, recent[cardinality(recent)] + make_interval(secs => p_gap));
  END IF;
  IF cardinality(recent) >= p_limit THEN
    ready_at := GREATEST(ready_at, recent[1] + make_interval(secs => p_window));
  END IF;
  IF (SELECT count(*) FROM icp_egress_budgets
       WHERE lease_id IS NOT NULL AND lease_until>budget_now) >= 40 THEN
    ready_at := GREATEST(ready_at, budget_now + interval '0.25 second');
  END IF;
  IF ready_at > budget_now THEN
    RETURN QUERY SELECT FALSE, EXTRACT(EPOCH FROM ready_at-budget_now)::DOUBLE PRECISION,
                        global_until > budget_now;
    RETURN;
  END IF;
  UPDATE icp_egress_budgets SET request_times=array_append(recent, budget_now), last_started_at=budget_now,
         lease_id=p_lease, lease_until=budget_now + make_interval(secs => p_lease_seconds)
   WHERE budget_key=scope_key;
  RETURN QUERY SELECT TRUE, 0::DOUBLE PRECISION, FALSE;
END;
$$;
