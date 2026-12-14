-- Repair only the exact shipped default (including its label). Preserve custom
-- queries, page settings and opt-out; disjoint port shards stay <= five ORs.
-- Existing shards are never overwritten or re-enabled. Historical run stats
-- remain intact. No source switch or paid budget is enabled here.
WITH old AS (
  SELECT * FROM hunter_proxy_queries
  WHERE syntax='protocol=="http"&&(protocol.banner="HTTP/1.1 200 Connection established"||protocol.banner="HTTP/1.0 200 Connection established"||protocol.banner="HTTP/1.1 200 Connection Established"||protocol.banner="HTTP/1.0 200 Connection Established")&&ip.country="CN"&&(ip.port=="3128"||ip.port=="8080"||ip.port=="8081"||ip.port=="8000"||ip.port=="8888"||ip.port=="80"||ip.port=="443")' AND label='HTTP CONNECT 精准 常用口'
), shards AS (
  SELECT old.page_size,old.pages,old.enabled,s.syntax,s.label FROM old CROSS JOIN (VALUES
    ('protocol=="http"&&(protocol.banner="HTTP/1.1 200 Connection established"||protocol.banner="HTTP/1.0 200 Connection established"||protocol.banner="HTTP/1.1 200 Connection Established"||protocol.banner="HTTP/1.0 200 Connection Established")&&ip.country="CN"&&(ip.port=="3128"||ip.port=="8080"||ip.port=="8081")','HTTP CONNECT 精准 常用口 1/3'),
    ('protocol=="http"&&(protocol.banner="HTTP/1.1 200 Connection established"||protocol.banner="HTTP/1.0 200 Connection established"||protocol.banner="HTTP/1.1 200 Connection Established"||protocol.banner="HTTP/1.0 200 Connection Established")&&ip.country="CN"&&(ip.port=="8000"||ip.port=="8888"||ip.port=="80")','HTTP CONNECT 精准 常用口 2/3'),
    ('protocol=="http"&&(protocol.banner="HTTP/1.1 200 Connection established"||protocol.banner="HTTP/1.0 200 Connection established"||protocol.banner="HTTP/1.1 200 Connection Established"||protocol.banner="HTTP/1.0 200 Connection Established")&&ip.country="CN"&&(ip.port=="443")','HTTP CONNECT 精准 常用口 3/3')
  ) s(syntax,label)
)
INSERT INTO hunter_proxy_queries(syntax,label,page_size,pages,enabled)
SELECT syntax,label,page_size,pages,enabled FROM shards ON CONFLICT(syntax) DO NOTHING;
DELETE FROM hunter_proxy_queries
WHERE syntax='protocol=="http"&&(protocol.banner="HTTP/1.1 200 Connection established"||protocol.banner="HTTP/1.0 200 Connection established"||protocol.banner="HTTP/1.1 200 Connection Established"||protocol.banner="HTTP/1.0 200 Connection Established")&&ip.country="CN"&&(ip.port=="3128"||ip.port=="8080"||ip.port=="8081"||ip.port=="8000"||ip.port=="8888"||ip.port=="80"||ip.port=="443")' AND label='HTTP CONNECT 精准 常用口';

