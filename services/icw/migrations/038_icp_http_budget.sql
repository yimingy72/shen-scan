-- Count authentication and clearance traffic as well as business queries.
ALTER TABLE icp_egress_budgets
  ADD COLUMN http_request_times TIMESTAMPTZ[] NOT NULL DEFAULT '{}',
  ADD COLUMN http_last_finished_at TIMESTAMPTZ NOT NULL DEFAULT '-infinity';
UPDATE icp_egress_budgets SET http_request_times=request_times;

CREATE FUNCTION claim_icp_http_budget(p_key TEXT, p_lease UUID)
RETURNS TABLE (granted BOOLEAN, wait_seconds DOUBLE PRECISION, globally_limited BOOLEAN)
LANGUAGE plpgsql AS $$
DECLARE
  b icp_egress_budgets%ROWTYPE;
  global_until TIMESTAMPTZ;
  budget_now TIMESTAMPTZ;
  ready_at TIMESTAMPTZ;
  recent TIMESTAMPTZ[];
BEGIN
  IF p_lease IS NULL THEN RAISE EXCEPTION 'missing ICP page lease'; END IF;
  SELECT cooldown_until INTO global_until FROM icp_egress_budgets
   WHERE budget_key='global' FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'global ICP budget is missing'; END IF;
  budget_now := clock_timestamp();
  IF global_until > budget_now THEN
    RETURN QUERY SELECT FALSE, EXTRACT(EPOCH FROM global_until-budget_now)::DOUBLE PRECISION, TRUE;
    RETURN;
  END IF;
  SELECT * INTO b FROM icp_egress_budgets WHERE budget_key=p_key FOR UPDATE;
  IF NOT FOUND OR b.lease_id IS DISTINCT FROM p_lease OR b.lease_until<=budget_now THEN
    RAISE EXCEPTION 'ICP HTTP request requires a live page lease';
  END IF;
  SELECT COALESCE(array_agg(t ORDER BY t), '{}') INTO recent
    FROM unnest(b.http_request_times) AS t
   WHERE t > budget_now - interval '8 seconds';
  ready_at := GREATEST(b.cooldown_until, b.http_last_finished_at + interval '0.4 second');
  IF cardinality(recent)>0 THEN
    ready_at := GREATEST(ready_at, recent[cardinality(recent)]+interval '1.6 seconds');
  END IF;
  IF cardinality(recent)>=5 THEN
    ready_at := GREATEST(ready_at, recent[1]+interval '8 seconds');
  END IF;
  IF ready_at>budget_now THEN
    RETURN QUERY SELECT FALSE, EXTRACT(EPOCH FROM ready_at-budget_now)::DOUBLE PRECISION, FALSE;
    RETURN;
  END IF;
  UPDATE icp_egress_budgets SET http_request_times=array_append(recent,budget_now)
   WHERE budget_key=p_key AND lease_id=p_lease;
  RETURN QUERY SELECT TRUE, 0::DOUBLE PRECISION, FALSE;
END;
$$;
