ALTER TABLE collection_runs ADD COLUMN icp_retry_of uuid REFERENCES collection_runs(id) ON DELETE SET NULL;
ALTER TABLE collection_runs ADD COLUMN icp_retry_names text[];
CREATE INDEX collection_runs_icp_retry_idx ON collection_runs(icp_retry_of,created_at);

CREATE TABLE icp_company_queries (
  run_id uuid NOT NULL REFERENCES collection_runs(id) ON DELETE CASCADE,
  company_name text NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('unknown','pending','running','complete','incomplete')),
  record_count integer NOT NULL DEFAULT 0,
  reported_total integer,
  attempts integer NOT NULL DEFAULT 0,
  page_requests integer NOT NULL DEFAULT 0,
  from_cache boolean NOT NULL DEFAULT false,
  reason text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(run_id,company_name)
);

-- Old runs did not retain successful zero-result or completeness evidence.
-- List every original subject without claiming that it completed.
INSERT INTO icp_company_queries(run_id,company_name,status,record_count)
SELECT subjects.run_id,subjects.name,'unknown',
       (SELECT count(*) FROM results r JOIN entities e ON e.id=r.entity_id
         WHERE r.run_id=subjects.run_id AND r.category='icp'
           AND COALESCE(r.payload->>'requested_company_name',r.payload->>'unit_name',e.name)=subjects.name)
  FROM (
    SELECT rel.run_id,e.name FROM relationships rel JOIN entities e ON e.id=rel.parent_entity_id
    UNION
    SELECT rel.run_id,e.name FROM relationships rel JOIN entities e ON e.id=rel.child_entity_id
    UNION
    SELECT r.run_id,e.name FROM results r JOIN entities e ON e.id=r.entity_id
     WHERE r.category IN ('company_selection','invest','partner')
  ) subjects
ON CONFLICT DO NOTHING;
