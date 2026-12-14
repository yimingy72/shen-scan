-- Hunter-driven, persistent proxy pool. Nodes discovered from Hunter or added
-- manually are probed against the MIIT homepage before they can be used.
CREATE TABLE proxy_pool_nodes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  url TEXT NOT NULL UNIQUE,
  scheme TEXT NOT NULL CHECK (scheme IN ('http', 'https', 'socks5', 'socks5h')),
  source TEXT NOT NULL CHECK (source IN ('hunter', 'manual')),
  hunter_query TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'probing' CHECK (status IN ('active', 'probing', 'dead')),
  latency_ms INTEGER,
  success_count INTEGER NOT NULL DEFAULT 0,
  fail_count INTEGER NOT NULL DEFAULT 0,
  last_probe_at TIMESTAMPTZ,
  last_ok_at TIMESTAMPTZ,
  last_error TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  disabled_at TIMESTAMPTZ
);
CREATE INDEX proxy_pool_nodes_status_idx ON proxy_pool_nodes(status, last_probe_at);
CREATE INDEX proxy_pool_nodes_source_idx ON proxy_pool_nodes(source);

CREATE TABLE hunter_proxy_queries (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  syntax TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL DEFAULT '',
  page_size INTEGER NOT NULL DEFAULT 10 CHECK (page_size BETWEEN 1 AND 50),
  pages INTEGER NOT NULL DEFAULT 1 CHECK (pages BETWEEN 1 AND 5),
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  running_at TIMESTAMPTZ,
  last_run_at TIMESTAMPTZ,
  last_hit_count INTEGER NOT NULL DEFAULT 0,
  last_total INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX hunter_proxy_queries_enabled_idx ON hunter_proxy_queries(enabled);

CREATE TABLE proxy_pool_settings (
  id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  fetch_interval_seconds INTEGER NOT NULL DEFAULT 86400 CHECK (fetch_interval_seconds >= 3600),
  probe_interval_seconds INTEGER NOT NULL DEFAULT 21600 CHECK (probe_interval_seconds >= 300),
  probe_concurrency INTEGER NOT NULL DEFAULT 20 CHECK (probe_concurrency BETWEEN 1 AND 20),
  failure_threshold INTEGER NOT NULL DEFAULT 3 CHECK (failure_threshold BETWEEN 1 AND 20),
  cleanup_days INTEGER NOT NULL DEFAULT 7 CHECK (cleanup_days BETWEEN 1 AND 365),
  last_fetch_at TIMESTAMPTZ,
  last_probe_at TIMESTAMPTZ,
  last_error TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO proxy_pool_settings (id) VALUES (1) ON CONFLICT DO NOTHING;

-- Built-in syntaxes. They deliberately omit start_time/end_time so Hunter
-- spends the free daily points instead of the paid equity points.
-- Verified on 2026-12-02 with is_web=3, page=1, page_size=10 and a
-- domestic egress proxy. Totals at verification time:
--   SOCKS5 中国电信 509; SOCKS5 中国联通 172; SOCKS5 中国移动 122;
--   SOCKS5 中国高频端口 226; HTTP 开放代理 中国 96;
--   HTTP 开放代理 中国电信 81; HTTP 开放代理 中国联通 3.
-- HTTP must be filtered by the CONNECT tunnel response banner, not just
-- protocol=="http": the latter matches ordinary web servers (millions).
INSERT INTO hunter_proxy_queries (syntax, label, page_size, pages, enabled) VALUES
  ('protocol=="socks5"&&protocol.banner="Method: 0x00 (No authentication)"&&ip.country="CN"&&ip.isp="中国电信"',
   'SOCKS5 中国电信', 10, 1, TRUE),
  ('protocol=="socks5"&&protocol.banner="Method: 0x00 (No authentication)"&&ip.country="CN"&&ip.isp="中国联通"',
   'SOCKS5 中国联通', 10, 1, TRUE),
  ('protocol=="socks5"&&protocol.banner="Method: 0x00 (No authentication)"&&ip.country="CN"&&ip.isp="中国移动"',
   'SOCKS5 中国移动', 10, 1, TRUE),
  ('protocol=="socks5"&&protocol.banner="Method: 0x00 (No authentication)"&&ip.country="CN"&&ip.port_count<"2"&&ip.port>="5000"',
   'SOCKS5 中国高频端口', 10, 1, TRUE),
  ('protocol=="http"&&protocol.banner="HTTP/1.1 200 Connection established"&&ip.country="CN"',
   'HTTP 开放代理 中国', 10, 1, TRUE),
  ('protocol=="http"&&protocol.banner="HTTP/1.1 200 Connection established"&&ip.country="CN"&&ip.isp="中国电信"',
   'HTTP 开放代理 中国电信', 10, 1, TRUE),
  ('protocol=="http"&&protocol.banner="HTTP/1.1 200 Connection established"&&ip.country="CN"&&ip.isp="中国联通"',
   'HTTP 开放代理 中国联通', 10, 1, TRUE)
ON CONFLICT (syntax) DO NOTHING;
