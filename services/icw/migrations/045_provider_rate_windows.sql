-- Cross-process rate windows for paid provider quotas. The first user is the
-- Tianyancha investment interface, whose 60 responses/minute limit is per exit
-- IP and therefore shared by the API and every worker process.
--
-- scope is an opaque key (for example 'tianyancha:invest:<sha256(route)[:16]>');
-- never store a proxy URL here because it may carry credentials.
CREATE TABLE provider_rate_windows (
  scope        TEXT PRIMARY KEY,
  window_start TIMESTAMPTZ NOT NULL,
  used         INTEGER NOT NULL DEFAULT 0 CHECK (used >= 0),
  prev_used    INTEGER NOT NULL DEFAULT 0 CHECK (prev_used >= 0),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX provider_rate_windows_updated_at_idx ON provider_rate_windows (updated_at);

-- Check-and-spend with a two-bucket sliding-window approximation. The row is
-- locked FOR UPDATE for the few microseconds it takes to roll the bucket and
-- decide; the caller never sleeps while this lock is held. All decisions for
-- a scope therefore serialise on one row, so API and worker cannot overspend.
--
-- On rollover the old count becomes prev_used and used starts at zero. The
-- estimate is used + CEIL(prev_used * remaining_weight), where a previous
-- bucket request at the start of that bucket has weight 1 and one at its end
-- has weight 0. This keeps a 50-request boundary burst from becoming 100 in
-- 0.2 s: just after rollover prev_used=50 still contributes 50.
CREATE FUNCTION claim_provider_rate_slot(
  p_scope TEXT,
  p_limit INTEGER,
  p_window_seconds DOUBLE PRECISION
) RETURNS TABLE (granted BOOLEAN, wait_seconds DOUBLE PRECISION)
LANGUAGE plpgsql AS $$
DECLARE
  current_row provider_rate_windows%ROWTYPE;
  now_ts TIMESTAMPTZ := clock_timestamp();
  rolled BOOLEAN;
  base_start TIMESTAMPTZ;
  base_used INTEGER;
  previous_used INTEGER;
  elapsed DOUBLE PRECISION;
  weight DOUBLE PRECISION;
  estimate INTEGER;
  granted_now BOOLEAN;
  retry_after DOUBLE PRECISION := 0.05;
  threshold DOUBLE PRECISION;
BEGIN
  IF p_scope IS NULL OR p_scope = '' OR p_limit < 1 OR p_window_seconds <= 0 THEN
    RAISE EXCEPTION 'invalid provider rate window parameters';
  END IF;

  INSERT INTO provider_rate_windows (scope, window_start, used, prev_used, updated_at)
  VALUES (p_scope, now_ts, 0, 0, now_ts)
  ON CONFLICT (scope) DO NOTHING;

  SELECT * INTO current_row
    FROM provider_rate_windows
   WHERE scope = p_scope
   FOR UPDATE;

  rolled := current_row.window_start <= now_ts - make_interval(secs => p_window_seconds);
  IF rolled THEN
    IF current_row.window_start <= now_ts - make_interval(secs => 2 * p_window_seconds) THEN
      -- Two full windows have passed: the old bucket cannot overlap a
      -- provider-side sliding minute any more.
      previous_used := 0;
    ELSE
      previous_used := current_row.used;
    END IF;
    base_start := now_ts;
    base_used := 0;
  ELSE
    previous_used := current_row.prev_used;
    base_start := current_row.window_start;
    base_used := current_row.used;
  END IF;

  elapsed := GREATEST(0, EXTRACT(EPOCH FROM now_ts - base_start))::DOUBLE PRECISION;
  weight := GREATEST(0, 1 - elapsed / p_window_seconds);
  estimate := base_used + CEIL(previous_used * weight)::INTEGER;
  granted_now := estimate < p_limit;

  -- Persist the rollover even when the current request is denied, otherwise
  -- the next claim would repeatedly re-decide against the old bucket.
  UPDATE provider_rate_windows
     SET window_start = base_start,
         used = CASE WHEN granted_now THEN base_used + 1 ELSE base_used END,
         prev_used = previous_used,
         updated_at = now_ts
   WHERE scope = p_scope;

  IF granted_now THEN
    RETURN QUERY SELECT TRUE, 0::DOUBLE PRECISION;
    RETURN;
  END IF;

  -- Return the earliest interesting retry time; the caller releases this
  -- connection and sleeps in asyncio, never holding the row lock.
  IF base_used < p_limit AND previous_used > 0 THEN
    -- used + CEIL(prev_used * weight) < p_limit, with weight decaying.
    threshold := (p_limit - base_used - 1)::DOUBLE PRECISION / previous_used;
    retry_after := p_window_seconds * (1 - threshold) - elapsed;
  ELSIF base_used >= p_limit THEN
    -- This bucket is full. At the next bucket the old count becomes
    -- prev_used, so wait for that bucket to roll and then for its weight to
    -- decay below the limit.
    retry_after := (p_window_seconds - elapsed) + p_window_seconds / p_limit;
  END IF;
  retry_after := GREATEST(0.05, retry_after);
  RETURN QUERY SELECT FALSE, retry_after;
END;
$$;

-- Opportunistic cleanup called by the application at most once per hour.
CREATE FUNCTION cleanup_provider_rate_windows(
  p_older_than_seconds DOUBLE PRECISION DEFAULT 600
) RETURNS INTEGER
LANGUAGE plpgsql AS $$
DECLARE
  removed INTEGER;
BEGIN
  IF p_older_than_seconds <= 0 THEN
    RAISE EXCEPTION 'invalid provider rate cleanup window';
  END IF;
  DELETE FROM provider_rate_windows
   WHERE updated_at < clock_timestamp() - make_interval(secs => p_older_than_seconds);
  GET DIAGNOSTICS removed = ROW_COUNT;
  RETURN removed;
END;
$$;
