-- 043 originally shipped HTTP syntaxes that only matched `protocol=="http"`.
-- That condition matches ordinary web servers, not open proxies (millions of
-- rows). Remove them for databases that already applied the earlier 043 draft
-- and seed the narrow CONNECT-tunnel syntaxes for fresh and upgraded installs.
DELETE FROM hunter_proxy_queries
 WHERE syntax IN (
   'protocol=="http"&&ip.country="CN"&&ip.isp="中国电信"',
   'protocol=="http"&&ip.country="CN"&&ip.isp="中国联通"',
   'protocol=="http"&&protocol.banner="HTTP/1.1 200 OK"&&ip.country="CN"'
 );

INSERT INTO hunter_proxy_queries (syntax, label, page_size, pages, enabled) VALUES
  ('protocol=="http"&&protocol.banner="HTTP/1.1 200 Connection established"&&ip.country="CN"',
   'HTTP 开放代理 中国', 10, 1, TRUE),
  ('protocol=="http"&&protocol.banner="HTTP/1.1 200 Connection established"&&ip.country="CN"&&ip.isp="中国电信"',
   'HTTP 开放代理 中国电信', 10, 1, TRUE),
  ('protocol=="http"&&protocol.banner="HTTP/1.1 200 Connection established"&&ip.country="CN"&&ip.isp="中国联通"',
   'HTTP 开放代理 中国联通', 10, 1, TRUE)
ON CONFLICT (syntax) DO NOTHING;
