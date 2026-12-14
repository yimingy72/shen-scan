-- Preserve all budget/cooldown history while removing failed display rows.
ALTER TABLE hunter_daily_budgets ADD COLUMN in_flight INTEGER NOT NULL DEFAULT 0 CHECK(in_flight>=0);
ALTER TABLE proxy_source_run_endpoints ADD COLUMN rejected BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE manual_proxy_nodes ADD COLUMN tyc_ok BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE manual_proxy_nodes ADD COLUMN tyc_checked_at TIMESTAMPTZ;
UPDATE proxy_pool_nodes SET approved=true WHERE status='active' AND capabilities->>'global_ok'='true';
INSERT INTO proxy_dead_tombstones(endpoint_key,cooldown_until)
  SELECT DISTINCT endpoint_key,now()+interval '15 minutes' FROM proxy_pool_nodes WHERE status='dead'
ON CONFLICT(endpoint_key) DO NOTHING;
DELETE FROM proxy_pool_nodes WHERE status='dead';
-- Only the high-yield aggregator verified on 182 and budgeted Hunter remain.
DELETE FROM proxy_sources WHERE id NOT IN ('maximilianfeix','hunter');
UPDATE proxy_sources SET label='全网高产免费代理聚合',last_error='' WHERE id='maximilianfeix';
-- Do not revive old schedules for removed channels after a worker restart.
UPDATE proxy_source_runs SET source_ids=ARRAY(SELECT id FROM unnest(source_ids) id
  WHERE id IN ('maximilianfeix','hunter')) WHERE status IN ('queued','running');
-- Remove obsolete configuration, retaining historical per-run source evidence.
DELETE FROM subdomain_source_settings WHERE source_id IN ('bufferover_dns', 'threatcrowd', 'riddler', 'spyse', 'entrust', 'sonar_omnisint', 'ipv4info', 'riskiq_legacy', 'sitedossier', 'ptrarchive', 'cebaidu', 'wzpc', 'ximcx', 'wuzhui', 'exalead', 'anubis', 'dnsgrep', 'netcraft', 'windvane', 'subdomain_center', 'threatminer', 'commoncrawl', 'sublist3r');
DELETE FROM subdomain_source_state WHERE source_id IN ('bufferover_dns', 'threatcrowd', 'riddler', 'spyse', 'entrust', 'sonar_omnisint', 'ipv4info', 'riskiq_legacy', 'sitedossier', 'ptrarchive', 'cebaidu', 'wzpc', 'ximcx', 'wuzhui', 'exalead', 'anubis', 'dnsgrep', 'netcraft', 'windvane', 'subdomain_center', 'threatminer', 'commoncrawl', 'sublist3r');
