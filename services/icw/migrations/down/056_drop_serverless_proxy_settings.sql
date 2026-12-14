-- Manual rollback for 056_drop_serverless_proxy_settings.sql.
-- The application migration runner only reads *.sql directly under
-- backend/migrations, so this file is never applied automatically.
-- Recreate the table with the schema it had immediately before the drop:
-- 020 base columns, 021 nodes, and the proxy_pool column/constraint from
-- 029/030/033. The table is rebuilt empty; no credentials are restored.
CREATE TABLE IF NOT EXISTS serverless_proxy_settings (
  id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  enabled BOOLEAN NOT NULL DEFAULT FALSE,
  provider TEXT NOT NULL DEFAULT 'aliyun' CHECK (provider IN ('aliyun', 'tencent', 'custom')),
  endpoint TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL DEFAULT 'cn-hangzhou',
  function_name TEXT NOT NULL DEFAULT 'asset-workbench-seamoon',
  image_uri TEXT NOT NULL DEFAULT '',
  access_key_id TEXT NOT NULL DEFAULT '',
  access_key_secret TEXT NOT NULL DEFAULT '',
  insecure_skip_verify BOOLEAN NOT NULL DEFAULT FALSE,
  deployment_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'not_configured'
    CHECK (status IN ('not_configured', 'configured', 'deploying', 'deployed', 'testing', 'ready', 'error')),
  last_error TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  nodes JSONB NOT NULL DEFAULT '[]'::jsonb,
  proxy_pool TEXT NOT NULL DEFAULT 'manual'
    CHECK (proxy_pool IN ('cloud', 'manual', 'direct'))
);
