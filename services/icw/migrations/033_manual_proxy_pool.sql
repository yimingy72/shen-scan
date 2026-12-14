ALTER TABLE manual_proxy_nodes DROP CONSTRAINT IF EXISTS manual_proxy_nodes_scheme_check;
ALTER TABLE manual_proxy_nodes ADD CONSTRAINT manual_proxy_nodes_scheme_check
  CHECK (scheme IN ('http', 'https', 'socks5', 'socks5h'));

-- Retain legacy cloud credentials for recovery, but never select or deploy them.
ALTER TABLE serverless_proxy_settings ALTER COLUMN proxy_pool SET DEFAULT 'manual';
UPDATE serverless_proxy_settings SET proxy_pool = 'manual', enabled = FALSE;
