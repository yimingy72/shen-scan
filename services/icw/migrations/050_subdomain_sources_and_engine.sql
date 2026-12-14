-- Credentials are migrated/encrypted by the application in one transaction;
-- SQL must never copy legacy plaintext into the new settings table.
CREATE TABLE IF NOT EXISTS subdomain_source_settings (
    source_id text PRIMARY KEY,
    enabled boolean NOT NULL,
    proxy_mode text NOT NULL DEFAULT 'pool' CHECK (proxy_mode IN ('pool','cn_pool','overseas_pool')),
    public_values jsonb NOT NULL DEFAULT '{}',
    credentials_ciphertext bytea,
    revision bigint NOT NULL DEFAULT 1,
    credential_revision bigint NOT NULL DEFAULT 0,
    last_test jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS subdomain_source_state (
    source_id text PRIMARY KEY,
    next_allowed_at timestamptz NOT NULL DEFAULT now(),
    cooldown_until timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (isfinite(next_allowed_at) AND isfinite(cooldown_until))
);

CREATE TABLE IF NOT EXISTS subdomain_run_sources (
    run_id uuid NOT NULL REFERENCES subdomain_runs(id) ON DELETE CASCADE,
    root_domain text NOT NULL,
    source_id text NOT NULL,
    status text NOT NULL CHECK (status IN ('pending','running','complete','partial','failed','skipped','cancelled')),
    candidate_count bigint NOT NULL DEFAULT 0,
    pages integer NOT NULL DEFAULT 0,
    requests integer NOT NULL DEFAULT 0,
    cache_hit boolean NOT NULL DEFAULT false,
    elapsed_ms bigint NOT NULL DEFAULT 0,
    coverage_note text,
    error jsonb,
    reported_total bigint,
    cursor_remaining boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL DEFAULT 0,
    credential_revision bigint NOT NULL DEFAULT 0,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, root_domain, source_id)
);

ALTER TABLE subdomain_runs ADD COLUMN IF NOT EXISTS selected_sources jsonb NOT NULL DEFAULT '[]';
ALTER TABLE subdomain_runs ADD COLUMN IF NOT EXISTS skipped_sources jsonb NOT NULL DEFAULT '[]';
ALTER TABLE subdomain_results ADD COLUMN IF NOT EXISTS cdn jsonb;
ALTER TABLE subdomain_results ADD COLUMN IF NOT EXISTS wildcard_reason text;
CREATE INDEX IF NOT EXISTS subdomain_results_sources_gin ON subdomain_results USING gin(sources);

-- User-confirmed routing hint only; never infer geography with an IP probe.
-- 049 already owns proxy_pool_nodes.region; do not add a conflicting pool
-- geography column. Readers prefer known region then legacy region_hint,
-- treating an absent/unknown value as unknown (never implicitly domestic).
ALTER TABLE manual_proxy_nodes ADD COLUMN IF NOT EXISTS region_hint text NOT NULL DEFAULT 'unknown';
