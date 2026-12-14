-- Start at a steady cadence rather than waiting for the first WAF rejection.
ALTER TABLE icp_egress_budgets ALTER COLUMN pace_seconds SET DEFAULT 1.6;
UPDATE icp_egress_budgets SET pace_seconds=GREATEST(pace_seconds,1.6)
 WHERE budget_key LIKE 'proxy:%';
