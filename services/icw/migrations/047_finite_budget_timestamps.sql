-- Never store infinite timestamps as sentinels.
--
-- PostgreSQL refuses to subtract an infinite timestamp
-- (``DatetimeFieldOverflowError: cannot subtract infinite timestamps``), so a
-- single row with cooldown_until='-infinity' -- the old column default, written
-- by every released ICP page lease -- made GET /api/v1/settings fail with 500
-- for the whole application.
--
-- "Never" is now a finite past timestamp (the Unix epoch), which every
-- comparison and subtraction in the budget functions already handles.
ALTER TABLE icp_egress_budgets
  ALTER COLUMN cooldown_until SET DEFAULT 'epoch',
  ALTER COLUMN lease_until SET DEFAULT 'epoch',
  ALTER COLUMN last_started_at SET DEFAULT 'epoch',
  ALTER COLUMN http_last_finished_at SET DEFAULT 'epoch';

-- Repair existing rows. A positive infinity cooldown was never written by the
-- application (it always computes a finite deadline); keep it as a bounded
-- one-hour block instead of silently unblocking the entry or crashing readers.
UPDATE icp_egress_budgets SET cooldown_until='epoch'
 WHERE cooldown_until='-infinity'::timestamptz;
UPDATE icp_egress_budgets SET cooldown_until=clock_timestamp()+interval '1 hour'
 WHERE cooldown_until='infinity'::timestamptz;

-- A lease timestamp is only meaningful while lease_id is set. The release
-- statement always cleared both together, so an infinite lease_until is a
-- leftover: clear the token and expire the lease.
UPDATE icp_egress_budgets SET lease_until='epoch', lease_id=NULL
 WHERE lease_until='-infinity'::timestamptz;
UPDATE icp_egress_budgets SET lease_until='epoch', lease_id=NULL
 WHERE lease_until='infinity'::timestamptz;

-- Scheduling inputs are compared and added to intervals; both stay safe only
-- with finite values.
UPDATE icp_egress_budgets SET last_started_at='epoch'
 WHERE last_started_at IN ('-infinity'::timestamptz, 'infinity'::timestamptz);
UPDATE icp_egress_budgets SET http_last_finished_at='epoch'
 WHERE http_last_finished_at IN ('-infinity'::timestamptz, 'infinity'::timestamptz);

-- A positive infinity is not a sentinel this application supports: it means
-- "blocked forever" and every claim_icp_budget / claim_icp_http_budget call
-- would subtract it and raise the same DatetimeFieldOverflowError. Reject it at
-- the storage layer now that the existing rows are repaired.
--
-- '-infinity' is deliberately still accepted: it only ever appears in
-- comparisons, and rejecting it would break a not-yet-rebuilt YMICP container
-- whose lease release still writes it during a rolling deploy.
ALTER TABLE icp_egress_budgets
  ADD CONSTRAINT icp_egress_budgets_no_positive_infinity CHECK (
    cooldown_until < 'infinity'::timestamptz AND
    lease_until < 'infinity'::timestamptz AND
    last_started_at < 'infinity'::timestamptz AND
    http_last_finished_at < 'infinity'::timestamptz
  );
