-- Discovery metadata is separate from user approval and business budgets.
ALTER TABLE proxy_pool_nodes DROP CONSTRAINT proxy_pool_nodes_scheme_check;
ALTER TABLE proxy_pool_nodes ADD CONSTRAINT proxy_pool_nodes_scheme_check
  CHECK (scheme IN ('http','https','socks4','socks5','socks5h'));
ALTER TABLE proxy_pool_nodes DROP CONSTRAINT proxy_pool_nodes_source_check;
ALTER TABLE proxy_pool_nodes ADD COLUMN endpoint_key TEXT NOT NULL DEFAULT '';
UPDATE proxy_pool_nodes SET endpoint_key=regexp_replace(url, '^socks5h:', 'socks5:');
ALTER TABLE proxy_pool_nodes ADD COLUMN last_seen TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE proxy_pool_nodes ADD COLUMN region TEXT NOT NULL DEFAULT 'unknown'
  CHECK (region IN ('cn','overseas','unknown'));
ALTER TABLE proxy_pool_nodes ADD COLUMN capabilities JSONB NOT NULL
  DEFAULT '{"global_ok":false,"icp_ok":false,"tyc_ok":false}';
-- Existing nodes retain their old ICP routing; newly discovered nodes do not.
UPDATE proxy_pool_nodes SET capabilities='{"global_ok":false,"icp_ok":true,"tyc_ok":false}';
ALTER TABLE proxy_pool_nodes ADD COLUMN approved BOOLEAN NOT NULL DEFAULT FALSE;
UPDATE proxy_pool_nodes SET approved=TRUE;
ALTER TABLE proxy_pool_nodes ADD COLUMN stage1_ok BOOLEAN;
ALTER TABLE proxy_pool_nodes ADD COLUMN tls_ok BOOLEAN;
ALTER TABLE proxy_pool_nodes ADD COLUMN next_probe_at TIMESTAMPTZ;
ALTER TABLE proxy_pool_nodes ADD COLUMN probe_token UUID;
ALTER TABLE proxy_pool_nodes ADD COLUMN probe_lease_until TIMESTAMPTZ;
CREATE INDEX proxy_pool_endpoint_idx ON proxy_pool_nodes(endpoint_key);
CREATE INDEX proxy_pool_probe_due_idx ON proxy_pool_nodes(next_probe_at, probe_lease_until);

CREATE TABLE proxy_sources (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  protocols JSONB NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  tier TEXT NOT NULL,
  refresh_seconds INTEGER NOT NULL CHECK (refresh_seconds BETWEEN 300 AND 604800),
  next_due_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_run_at TIMESTAMPTZ,
  last_run_id UUID,
  last_error TEXT NOT NULL DEFAULT '',
  stats JSONB NOT NULL DEFAULT '{}',
  http_cache JSONB NOT NULL DEFAULT '{}',
  running_run_id UUID,
  lease_until TIMESTAMPTZ
);
CREATE TABLE proxy_node_sources (
  node_id UUID NOT NULL REFERENCES proxy_pool_nodes(id) ON DELETE CASCADE,
  source_id TEXT NOT NULL,
  query_id TEXT NOT NULL DEFAULT '',
  first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (node_id, source_id, query_id)
);
INSERT INTO proxy_node_sources (node_id, source_id, query_id)
  SELECT id, source, hunter_query FROM proxy_pool_nodes;
CREATE INDEX proxy_node_source_idx ON proxy_node_sources(source_id, node_id);

CREATE TABLE proxy_dead_tombstones (
  endpoint_key TEXT PRIMARY KEY,
  failures INTEGER NOT NULL DEFAULT 1,
  cooldown_until TIMESTAMPTZ NOT NULL,
  last_failed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Keep failure history when a legacy dead row is rediscovered or cleaned up.
INSERT INTO proxy_dead_tombstones (endpoint_key, cooldown_until)
  SELECT DISTINCT endpoint_key, now()+interval '15 minutes' FROM proxy_pool_nodes WHERE status='dead';

CREATE TABLE proxy_source_runs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  source_ids TEXT[] NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  phase TEXT NOT NULL DEFAULT 'queued',
  stats JSONB NOT NULL DEFAULT '{}',
  per_source JSONB NOT NULL DEFAULT '{}',
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at TIMESTAMPTZ,
  worker_token UUID,
  lease_until TIMESTAMPTZ
);
CREATE INDEX proxy_source_runs_recent_idx ON proxy_source_runs(started_at DESC);
-- Durable per-run union for exact cross-source counters, including endpoints
-- skipped by tombstones even after their node rows have been cleaned up.
CREATE TABLE proxy_source_run_endpoints (
  run_id UUID NOT NULL REFERENCES proxy_source_runs(id) ON DELETE CASCADE,
  endpoint_key TEXT NOT NULL,
  added BOOLEAN NOT NULL DEFAULT FALSE,
  cooldown_skipped BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY(run_id,endpoint_key)
);

-- Shared across API, workers and subdomain collectors. Key scope is SHA256,
-- never the key itself. A crash leaves reservations spent conservatively.
CREATE TABLE hunter_request_slots (
  scope TEXT PRIMARY KEY,
  next_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  cooldown_until TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE hunter_daily_budgets (
  scope TEXT NOT NULL,
  budget_day DATE NOT NULL DEFAULT (now() AT TIME ZONE 'UTC')::date,
  remaining INTEGER NOT NULL CHECK (remaining>=0),
  reserved INTEGER NOT NULL DEFAULT 0,
  spent INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (scope,budget_day)
);

-- Retire only the exact shipped overlapping syntaxes; preserve custom queries.
UPDATE hunter_proxy_queries SET enabled=FALSE WHERE syntax IN (
  'protocol=="socks5"&&protocol.banner="Method: 0x00 (No authentication)"&&ip.country="CN"&&ip.isp="中国电信"',
  'protocol=="socks5"&&protocol.banner="Method: 0x00 (No authentication)"&&ip.country="CN"&&ip.isp="中国联通"',
  'protocol=="socks5"&&protocol.banner="Method: 0x00 (No authentication)"&&ip.country="CN"&&ip.isp="中国移动"',
  'protocol=="socks5"&&protocol.banner="Method: 0x00 (No authentication)"&&ip.country="CN"&&ip.port_count<"2"&&ip.port>="5000"',
  'protocol=="http"&&protocol.banner="HTTP/1.1 200 Connection established"&&ip.country="CN"',
  'protocol=="http"&&protocol.banner="HTTP/1.1 200 Connection established"&&ip.country="CN"&&ip.isp="中国电信"',
  'protocol=="http"&&protocol.banner="HTTP/1.1 200 Connection established"&&ip.country="CN"&&ip.isp="中国联通"'
);
-- Common-port fast lane plus disjoint ISP long-tail lanes, separately for each
-- protocol. The CN common-port query and each ISP lane cannot overlap.
INSERT INTO hunter_proxy_queries (syntax,label,page_size,pages,enabled)
SELECT base || '&&' || ports, label || ' 常用口',10,1,TRUE FROM (VALUES
  ('protocol=="socks5"&&protocol.banner="Method: 0x00 (No authentication)"&&ip.country="CN"',
   '(ip.port=="1080"||ip.port=="10808"||ip.port=="10809"||ip.port=="7890"||ip.port=="7891"||ip.port=="4145")','SOCKS5 精准'),
  ('protocol=="http"&&(protocol.banner="HTTP/1.1 200 Connection established"||protocol.banner="HTTP/1.0 200 Connection established"||protocol.banner="HTTP/1.1 200 Connection Established"||protocol.banner="HTTP/1.0 200 Connection Established")&&ip.country="CN"',
   '(ip.port=="3128"||ip.port=="8080"||ip.port=="8081"||ip.port=="8000"||ip.port=="8888"||ip.port=="80"||ip.port=="443")','HTTP CONNECT 精准')
) AS q(base,ports,label)
ON CONFLICT (syntax) DO NOTHING;
INSERT INTO hunter_proxy_queries (syntax,label,page_size,pages,enabled)
SELECT base || '&&' || exclusion || '&&ip.isp="' || isp || '"',
       label || ' 长尾 ' || isp,10,1,TRUE FROM (VALUES
  ('protocol=="socks5"&&protocol.banner="Method: 0x00 (No authentication)"&&ip.country="CN"',
   '(ip.port!="1080"&&ip.port!="10808"&&ip.port!="10809"&&ip.port!="7890"&&ip.port!="7891"&&ip.port!="4145")','SOCKS5 精准'),
  ('protocol=="http"&&(protocol.banner="HTTP/1.1 200 Connection established"||protocol.banner="HTTP/1.0 200 Connection established"||protocol.banner="HTTP/1.1 200 Connection Established"||protocol.banner="HTTP/1.0 200 Connection Established")&&ip.country="CN"',
   '(ip.port!="3128"&&ip.port!="8080"&&ip.port!="8081"&&ip.port!="8000"&&ip.port!="8888"&&ip.port!="80"&&ip.port!="443")','HTTP CONNECT 精准')
) AS q(base,exclusion,label) CROSS JOIN (VALUES ('中国电信'),('中国联通'),('中国移动')) AS i(isp)
ON CONFLICT (syntax) DO NOTHING;

INSERT INTO proxy_sources(id,kind,label,protocols,enabled,tier,refresh_seconds) VALUES
('maximilianfeix','public_list','MaximilianFeix 精选列表','["http", "https", "socks4", "socks5"]',TRUE,'A',1800),
('proxyscrape_v4_socks5','public_list','ProxyScrape v4 socks5','["socks5"]',TRUE,'A',1800),
('monosans_socks5','public_list','monosans_socks5','["socks5"]',TRUE,'B',1800),
('zloi_socks5','public_list','zloi_socks5','["socks5"]',TRUE,'A',1800),
('proxyscrape_v4_socks4','public_list','ProxyScrape v4 socks4','["socks4"]',TRUE,'A',1800),
('monosans_socks4','public_list','monosans_socks4','["socks4"]',TRUE,'A',1800),
('zloi_socks4','public_list','zloi_socks4','["socks4"]',TRUE,'B',1800),
('proxyscrape_v4_http','public_list','ProxyScrape v4 http','["http"]',TRUE,'B',1800),
('monosans_http','public_list','monosans_http','["http"]',TRUE,'B',1800),
('zloi_http','public_list','zloi_http','["http"]',TRUE,'B',1800),
('vakhov_socks5','public_list','vakhov_socks5','["socks5"]',TRUE,'A',1800),
('iplocate_mixed','public_list','iplocate_mixed','["http", "https", "socks4", "socks5"]',TRUE,'B',1800),
('roosterkid_socks4','public_list','roosterkid_socks4','["socks4"]',TRUE,'B',1800),
('thespeedx','public_list','TheSpeedX 备用','["http", "socks4", "socks5"]',FALSE,'C',21600),
('proxifly','public_list','proxifly','["http", "https", "socks4", "socks5"]',FALSE,'C',21600),
('geonode','public_list','GeoNode 最新 500 条（备用）','["http", "https", "socks4", "socks5"]',FALSE,'C',21600),
('hunter','hunter','Hunter 精准代理','["http", "socks5"]',TRUE,'A',86400)
ON CONFLICT(id) DO NOTHING;
