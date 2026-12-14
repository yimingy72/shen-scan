-- Persist optional runtime overrides for proxy-source bootstrap and Hunter
-- egress/budget on proxy_pool_settings (NULL falls back to process env defaults).
ALTER TABLE proxy_pool_settings
  ADD COLUMN IF NOT EXISTS hunter_source_daily_max_points INTEGER;
ALTER TABLE proxy_pool_settings
  DROP CONSTRAINT IF EXISTS proxy_pool_settings_hunter_source_daily_max_points_check;
ALTER TABLE proxy_pool_settings
  ADD CONSTRAINT proxy_pool_settings_hunter_source_daily_max_points_check
  CHECK (hunter_source_daily_max_points IS NULL OR hunter_source_daily_max_points BETWEEN 0 AND 500);

ALTER TABLE proxy_pool_settings
  ADD COLUMN IF NOT EXISTS hunter_egress_mode TEXT;
ALTER TABLE proxy_pool_settings
  DROP CONSTRAINT IF EXISTS proxy_pool_settings_hunter_egress_mode_check;
ALTER TABLE proxy_pool_settings
  ADD CONSTRAINT proxy_pool_settings_hunter_egress_mode_check
  CHECK (hunter_egress_mode IS NULL OR hunter_egress_mode IN ('proxy', 'direct'));

ALTER TABLE proxy_pool_settings
  ADD COLUMN IF NOT EXISTS allow_direct_bootstrap BOOLEAN NOT NULL DEFAULT TRUE;
