package control

import (
	"context"
	"encoding/json"
	"testing"

	"scanplatform/internal/webevidence"
)

func TestPostgresRenderReuseSourceFences(t *testing.T) {
	s, _ := newPolicyTestServer(t, "render_reuse")
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status,rules_snapshot) VALUES('render-run','render','[]','{http}','running','{}'),('other-run','other','[]','{http}','running','{}');
INSERT INTO tasks(id,run_id,type,payload,state,derived_key,attempt_no,accepted_attempt_no,completion_id,session_id) VALUES('source-parent','render-run','http','{}','completed','source',1,1,'source-completion',NULL),('current-child','render-run','http','{}','queued','current',1,0,NULL,'session'),('other-child','other-run','http','{}','queued','other',1,0,NULL,'session');`); err != nil {
		t.Fatal(err)
	}
	parentIdentity := webevidence.ExecutionIdentity{TaskID: "source-parent", AttemptNo: 1, RulesRef: "render-run:http"}
	bodySHA := webevidence.SHA256([]byte("static default page"))
	evidence, _ := json.Marshal(map[string]any{"probe": webevidence.ProbeResult{Identity: parentIdentity, CFFSHA256: "frozen-cff", Response: webevidence.Response{BodySHA256: bodySHA}}})
	raw, _ := json.Marshal(Observation{Evidence: string(evidence)})
	if _, err := s.db.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation) VALUES('source-observation','render-run','source-parent',1,0,0,$1)`, raw); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(ctx, `SELECT observation FROM assets WHERE id='source-observation'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	source := webevidence.RenderSource{Scope: "render-run", ID: "source-result", Identity: webevidence.ExecutionIdentity{TaskID: "source-child", AttemptNo: 1, RulesRef: "render-run:http"}, Parent: webevidence.BrowserParentIdentity{TaskID: "source-parent", AttemptNo: 1, CompletionID: "source-completion", ObservationID: "source-observation", ObservationSHA256: webevidence.SHA256(raw), Identity: parentIdentity}, BodySHA256: bodySHA, StructureSimHash: "0123456789abcdef"}
	sourcePayload, _ := json.Marshal(webevidence.BrowserAssignment{Phase: "browser", BrowserParent: source.Parent})
	if _, err := s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,state,derived_key,attempt_no,accepted_attempt_no,completion_id,session_id) VALUES('source-child','render-run','http',$1,'completed','renderer-source',1,1,'renderer-completion','session')`, sourcePayload); err != nil {
		t.Fatal(err)
	}
	assignment := webevidence.BrowserAssignment{BrowserParent: webevidence.BrowserParentIdentity{TaskID: "different-parent", AttemptNo: 1, CompletionID: "different-completion"}, BrowserSeed: &webevidence.Response{BodySHA256: bodySHA}, BrowserCFFSHA256: "frozen-cff"}
	result := webevidence.BrowserResult{ID: "current-result", Identity: webevidence.ExecutionIdentity{TaskID: "current-child", AttemptNo: 1, RulesRef: "render-run:http"}, RenderSource: &source}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := validateRenderSource(ctx, tx, assignment, result); err != nil {
		t.Fatal("valid sibling reuse rejected", err)
	}
	for _, kind := range []string{"other-run", "scope-spoof", "old-child-attempt", "changed-source", "old-parent-attempt", "legacy-cross-parent", "unknown-source-child"} {
		t.Run(kind, func(t *testing.T) {
			copyResult := result
			copySource := source
			copyResult.RenderSource = &copySource
			switch kind {
			case "other-run":
				copyResult.Identity.TaskID = "other-child"
			case "scope-spoof":
				copySource.Scope = "other-run"
			case "old-child-attempt":
				copySource.Identity.AttemptNo = 2
			case "changed-source":
				copySource.Parent.ObservationSHA256 = "changed"
			case "old-parent-attempt":
				copySource.Parent.AttemptNo = 2
			case "legacy-cross-parent":
				copySource.Scope = ""
			case "unknown-source-child":
				copySource.Identity.TaskID = "missing-child"
			}
			if err := validateRenderSource(ctx, tx, assignment, copyResult); err == nil {
				t.Fatal("invalid reuse source accepted")
			}
		})
	}
	if _, err := tx.Exec(ctx, `UPDATE tasks SET session_id='other-session' WHERE id='source-child'`); err != nil {
		t.Fatal(err)
	}
	if err := validateRenderSource(ctx, tx, assignment, result); err == nil {
		t.Fatal("reused across worker sessions")
	}
	if _, err := tx.Exec(ctx, `UPDATE tasks SET session_id='session',state='leased',lease_until=now()-interval '1 second' WHERE id='source-child'`); err != nil {
		t.Fatal(err)
	}
	if err := validateRenderSource(ctx, tx, assignment, result); err == nil {
		t.Fatal("reused expired source lease")
	}
}
