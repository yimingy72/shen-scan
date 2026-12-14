ALTER TABLE icp_egress_budgets
    ADD COLUMN IF NOT EXISTS rate_limit_strikes integer NOT NULL DEFAULT 0;

-- Remove the former synthetic 30-minute floor. The global cooldown, which
-- preserves upstream Retry-After, request history and active leases stay intact.
UPDATE icp_egress_budgets b
   SET cooldown_until=LEAST(b.cooldown_until,clock_timestamp()+interval '8 seconds')
  FROM manual_proxy_nodes n
 WHERE b.budget_key='proxy:'||n.id::text
   AND n.last_error='备案查询返回 429，入口已隔离；冷却后可重新检测'
   AND b.cooldown_until BETWEEN n.updated_at+interval '1799 seconds'
                            AND n.updated_at+interval '1801 seconds';
