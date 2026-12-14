package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
)

func newPolicyTestServer(t *testing.T, prefix string) (*Server, http.Handler) {
	t.Helper()
	databaseURL := os.Getenv("CONTROL_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CONTROL_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	adminDB, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	schemaName := prefix + "_" + strings.ReplaceAll(newID(), "-", "")
	if _, err = adminDB.Exec(ctx, `CREATE SCHEMA `+schemaName); err != nil {
		adminDB.Close()
		t.Fatal(err)
	}
	u, _ := url.Parse(databaseURL)
	query := u.Query()
	query.Set("search_path", schemaName)
	u.RawQuery = query.Encode()
	t.Setenv("SCAN_ADMIN_USERNAME", testAdminUsername)
	t.Setenv("SCAN_ADMIN_PASSWORD", testAdminPassword)
	server, err := New(ctx, u.String(), "join-policy")
	if err != nil {
		adminDB.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		server.Close()
		_, _ = adminDB.Exec(context.Background(), `DROP SCHEMA `+schemaName+` CASCADE`)
		adminDB.Close()
	})
	return server, server.Handler()
}

func testPOCRule(id string, appliesTo []string) rulelib.Rule {
	return rulelib.Rule{ID: id, Kind: "poc", Name: id, Engine: "native", Severity: "info", Enabled: true,
		AppliesTo: appliesTo, Definition: rulelib.Definition{Condition: "and", Requests: []rulelib.Request{{
			Method: "GET", Path: "/health", Condition: "and", Matchers: []rulelib.Matcher{{Part: "status", Type: "status", Status: []int{200}}},
		}}}}
}

func TestPOCFingerprintPolicyAndLateServiceReconciliation(t *testing.T) {
	server, handler := newPolicyTestServer(t, "poc_policy_test")
	adminCookie := issueTestSessionCookie(t, server, testAdminUsername)
	ctx := context.Background()
	bound, manual := testPOCRule("poc-test-grafana", []string{"Grafana"}), testPOCRule("poc-test-manual", nil)
	callAdminAPI(t, handler, http.MethodPost, "/api/library", adminCookie, bound, http.StatusCreated, &bound)
	callAdminAPI(t, handler, http.MethodPost, "/api/library", adminCookie, manual, http.StatusCreated, &manual)

	var defaultRun Run
	callAdminAPI(t, handler, http.MethodPost, "/api/runs", adminCookie, map[string]any{
		"name": "default fingerprint policy", "targets": []string{"policy.example.com"}, "modes": []string{"http"}, "poc_enabled": true,
	}, http.StatusCreated, &defaultRun)
	var snapshotRaw []byte
	if err := server.db.QueryRow(ctx, `SELECT rules_snapshot FROM runs WHERE id=$1`, defaultRun.ID).Scan(&snapshotRaw); err != nil {
		t.Fatal(err)
	}
	var snapshot ruleSnapshot
	if json.Unmarshal(snapshotRaw, &snapshot) != nil || snapshot.POCPolicy != "fingerprint" || len(snapshot.ExplicitPOCRuleIDs) != 0 {
		t.Fatalf("default snapshot policy=%+v", snapshot)
	}
	boundFound, manualFound := false, false
	for _, rule := range snapshot.POC {
		if len(rule.AppliesTo) == 0 {
			t.Fatalf("default snapshot included unbound rule %s", rule.ID)
		}
		boundFound = boundFound || rule.ID == bound.ID
		manualFound = manualFound || rule.ID == manual.ID
	}
	if !boundFound || manualFound {
		t.Fatalf("default snapshot bound/manual=%t/%t", boundFound, manualFound)
	}
	var explicitRun Run
	callAdminAPI(t, handler, http.MethodPost, "/api/runs", adminCookie, map[string]any{
		"name": "explicit rules", "targets": []string{"explicit.example.com"}, "modes": []string{"http"}, "poc_enabled": true,
		"poc_rule_ids": []string{bound.ID, manual.ID},
	}, http.StatusCreated, &explicitRun)
	if err := server.db.QueryRow(ctx, `SELECT rules_snapshot FROM runs WHERE id=$1`, explicitRun.ID).Scan(&snapshotRaw); err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(snapshotRaw, &snapshot) != nil || len(snapshot.POC) != 2 || len(snapshot.ExplicitPOCRuleIDs) != 2 {
		t.Fatalf("explicit snapshot=%+v", snapshot)
	}

	policySnapshot := ruleSnapshot{POC: []rulelib.Rule{bound}, POCPolicy: "fingerprint", ExplicitPOCRuleIDs: []string{bound.ID}}
	insertRun := func(name string, endpoints []taskEndpoint, observations []Observation, completed bool) (string, string, []byte) {
		t.Helper()
		runID, taskID := newID(), newID()
		rulesJSON, _ := json.Marshal(policySnapshot)
		payload, _ := json.Marshal(map[string]any{"endpoints": endpoints, "timeout_seconds": 12, "execution_timeout_seconds": 180})
		state := "leased"
		if completed {
			state = "completed"
		}
		if _, err := server.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status,poc_enabled,rules_snapshot)
			VALUES($1,$2,'["198.51.100.40"]','{http}','running',true,$3)`, runID, name, rulesJSON); err != nil {
			t.Fatal(err)
		}
		if _, err := server.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,derived_key,target_key)
			VALUES($1,$2,'http',$3,$4,1,'http-parent','198.51.100.40')`, taskID, runID, payload, state); err != nil {
			t.Fatal(err)
		}
		if _, err := server.db.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) VALUES($1,'198.51.100.40')`, taskID); err != nil {
			t.Fatal(err)
		}
		for index, observation := range observations {
			raw, _ := json.Marshal(observation)
			if _, err := server.db.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,target_key,observation)
				VALUES($1,$2,$3,1,0,$4,'198.51.100.40',$5)`, newID(), runID, taskID, index, raw); err != nil {
				t.Fatal(err)
			}
		}
		return runID, taskID, payload
	}
	derive := func(runID, taskID, taskType string, attempt int, payload []byte) {
		t.Helper()
		tx, err := server.db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err = derivePOCTasks(ctx, tx, taskID, runID, attempt, taskType, "198.51.100.40", payload); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}

	endpoints := []taskEndpoint{{IP: "198.51.100.40", Port: 8080}, {IP: "198.51.100.40", Port: 8081}}
	runID, httpTaskID, httpPayload := insertRun("HTTP product routing", endpoints, []Observation{
		{Kind: "http", Target: "198.51.100.40", IP: "198.51.100.40", Port: 8080, URL: "http://198.51.100.40:8080/", StatusCode: 200,
			Technologies: []Technology{{Name: "Grafana"}}},
		{Kind: "http", Target: "198.51.100.40", IP: "198.51.100.40", Port: 8081, URL: "http://198.51.100.40:8081/", StatusCode: 200,
			Technologies: []Technology{{Name: "Unrecognized Product"}}},
	}, false)
	derive(runID, httpTaskID, "http", 1, httpPayload)
	var count int
	var derivedPayload []byte
	if err := server.db.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE run_id=$1 AND type='poc'`, runID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("HTTP fingerprint derived=%d err=%v", count, err)
	}
	if err := server.db.QueryRow(ctx, `SELECT payload FROM tasks WHERE run_id=$1 AND type='poc' LIMIT 1`, runID).Scan(&derivedPayload); err != nil {
		t.Fatal(err)
	}
	secondHTTPTask := newID()
	secondHTTPPayload, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{{IP: "198.51.100.40", Port: 8080, URL: "http://198.51.100.40:8080/admin"}}})
	if _, err := server.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,derived_key,target_key)
		VALUES($1,$2,'http',$3,'leased',1,'http-parent-second','198.51.100.40')`, secondHTTPTask, runID, secondHTTPPayload); err != nil {
		t.Fatal(err)
	}
	if _, err := server.db.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) VALUES($1,'198.51.100.40')`, secondHTTPTask); err != nil {
		t.Fatal(err)
	}
	secondObservation, _ := json.Marshal(Observation{Kind: "http", Target: "http://198.51.100.40:8080/admin", IP: "198.51.100.40", Port: 8080,
		URL: "http://198.51.100.40:8080/admin", StatusCode: 200, Technologies: []Technology{{Name: "Grafana"}}})
	if _, err := server.db.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,target_key,observation)
		VALUES($1,$2,$3,1,0,0,'198.51.100.40',$4)`, newID(), runID, secondHTTPTask, secondObservation); err != nil {
		t.Fatal(err)
	}
	derive(runID, secondHTTPTask, "http", 1, secondHTTPPayload)
	if err := server.db.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE run_id=$1 AND type='poc'`, runID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("same-origin second HTTP parent derived=%d err=%v", count, err)
	}
	var trace struct {
		Endpoint        taskEndpoint `json:"endpoint"`
		MatchedProducts []string     `json:"matched_products"`
		TriggerReason   string       `json:"trigger_reason"`
	}
	if json.Unmarshal(derivedPayload, &trace) != nil || trace.Endpoint.Port != 8080 || len(trace.MatchedProducts) != 1 || trace.MatchedProducts[0] != "Grafana" || trace.TriggerReason != "http_technology" {
		t.Fatalf("HTTP trigger trace=%+v", trace)
	}

	lateRunID, lateHTTPTaskID, lateHTTPPayload := insertRun("late service routing", []taskEndpoint{{IP: "198.51.100.40", Port: 8080}}, []Observation{{
		Kind: "http", Target: "198.51.100.40", IP: "198.51.100.40", Port: 8080, URL: "http://198.51.100.40:8080/", StatusCode: 200,
	}}, true)
	derive(lateRunID, lateHTTPTaskID, "http", 1, lateHTTPPayload)
	insertService := func(port int, state string) (string, []byte) {
		t.Helper()
		taskID := newID()
		payload, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{{IP: "198.51.100.40", Port: port}}, "timeout_seconds": 5})
		if _, err := server.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,derived_key,target_key)
			VALUES($1,$2,'service',$3,$4,1,$5,'198.51.100.40')`, taskID, lateRunID, payload, state, "service-"+strconv.Itoa(port)); err != nil {
			t.Fatal(err)
		}
		if _, err := server.db.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) VALUES($1,'198.51.100.40')`, taskID); err != nil {
			t.Fatal(err)
		}
		observation, _ := json.Marshal(Observation{Kind: "service", Target: "198.51.100.40", IP: "198.51.100.40", Port: port, Product: "Grafana"})
		if _, err := server.db.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,target_key,observation)
			VALUES($1,$2,$3,1,0,0,'198.51.100.40',$4)`, newID(), lateRunID, taskID, observation); err != nil {
			t.Fatal(err)
		}
		return taskID, payload
	}
	wrongTask, wrongPayload := insertService(9090, "leased")
	derive(lateRunID, wrongTask, "service", 1, wrongPayload)
	if err := server.db.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE run_id=$1 AND type='poc'`, lateRunID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("cross-port service derived=%d err=%v", count, err)
	}
	if _, err := server.db.Exec(ctx, `UPDATE tasks SET state='completed' WHERE id=$1`, wrongTask); err != nil {
		t.Fatal(err)
	}
	rightTask, rightPayload := insertService(8080, "leased")
	derive(lateRunID, rightTask, "service", 1, rightPayload)
	if err := server.db.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE run_id=$1 AND type='poc'`, lateRunID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("same-port late service derived=%d err=%v", count, err)
	}
	if err := server.db.QueryRow(ctx, `SELECT payload FROM tasks WHERE run_id=$1 AND type='poc' LIMIT 1`, lateRunID).Scan(&derivedPayload); err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(derivedPayload, &trace) != nil || trace.TriggerReason != "service_product" || len(trace.MatchedProducts) != 1 || trace.MatchedProducts[0] != "Grafana" {
		t.Fatalf("service trigger trace=%+v", trace)
	}
}

func TestLibrarySoftDeleteRestoreAndBatchAtomicity(t *testing.T) {
	server, handler := newPolicyTestServer(t, "library_delete_test")
	adminCookie := issueTestSessionCookie(t, server, testAdminUsername)
	ctx := context.Background()
	ruleA, ruleB := testPOCRule("poc-delete-a", []string{"Grafana"}), testPOCRule("poc-delete-b", nil)
	callAdminAPI(t, handler, http.MethodPost, "/api/library", adminCookie, ruleA, http.StatusCreated, &ruleA)
	callAdminAPI(t, handler, http.MethodPost, "/api/library", adminCookie, ruleB, http.StatusCreated, &ruleB)
	callAdminAPI(t, handler, http.MethodPost, "/api/library/delete", adminCookie, map[string]any{"items": []map[string]any{
		{"id": ruleA.ID, "expected_revision": ruleA.Revision}, {"id": ruleB.ID, "expected_revision": ruleB.Revision + 1},
	}}, http.StatusConflict, nil)
	callAdminAPI(t, handler, http.MethodGet, "/api/library/"+ruleA.ID, adminCookie, nil, http.StatusOK, nil)
	callAdminAPI(t, handler, http.MethodGet, "/api/library/"+ruleB.ID, adminCookie, nil, http.StatusOK, nil)
	var deleted struct {
		DeletedCount int `json:"deleted_count"`
	}
	callAdminAPI(t, handler, http.MethodPost, "/api/library/delete", adminCookie, map[string]any{"items": []map[string]any{
		{"id": ruleA.ID, "expected_revision": ruleA.Revision}, {"id": ruleB.ID, "expected_revision": ruleB.Revision},
	}}, http.StatusOK, &deleted)
	if deleted.DeletedCount != 2 {
		t.Fatalf("deleted_count=%d", deleted.DeletedCount)
	}
	callAdminAPI(t, handler, http.MethodGet, "/api/library/"+ruleA.ID, adminCookie, nil, http.StatusNotFound, nil)
	content, _ := json.Marshal(ruleA)
	var restored struct {
		Items []rulelib.Rule `json:"items"`
	}
	callAdminAPI(t, handler, http.MethodPost, "/api/library/import", adminCookie, map[string]any{"format": "json", "content": string(content)}, http.StatusCreated, &restored)
	if len(restored.Items) != 1 || restored.Items[0].Revision != ruleA.Revision+1 || restored.Items[0].Enabled {
		t.Fatalf("restored rule=%+v", restored.Items)
	}

	var builtin rulelib.Rule
	callAdminAPI(t, handler, http.MethodGet, "/api/library/poc-wordpress-readme", adminCookie, nil, http.StatusOK, &builtin)
	callAdminAPI(t, handler, http.MethodDelete, "/api/library/"+builtin.ID+"?expected_revision="+strconv.Itoa(builtin.Revision), adminCookie, nil, http.StatusOK, nil)
	if _, err := server.db.Exec(ctx, `UPDATE rule_library SET seed_version=0 WHERE id=$1`, builtin.ID); err != nil {
		t.Fatal(err)
	}
	if err := seedRuleLibrary(ctx, server.db); err != nil {
		t.Fatal(err)
	}
	callAdminAPI(t, handler, http.MethodGet, "/api/library/"+builtin.ID, adminCookie, nil, http.StatusNotFound, nil)

	var legacy rulelib.Rule
	callAdminAPI(t, handler, http.MethodGet, "/api/library/poc-grafana-login", adminCookie, nil, http.StatusOK, &legacy)
	legacy.AppliesTo, legacy.Enabled, legacy.Revision, legacy.Definition.Product = nil, false, 4, "user-edited-grafana"
	legacyRaw, _ := json.Marshal(legacy)
	if _, err := server.db.Exec(ctx, `UPDATE rule_library SET rule=$2,seed_version=0 WHERE id=$1`, legacy.ID, legacyRaw); err != nil {
		t.Fatal(err)
	}
	if err := seedRuleLibrary(ctx, server.db); err != nil {
		t.Fatal(err)
	}
	var upgraded rulelib.Rule
	callAdminAPI(t, handler, http.MethodGet, "/api/library/"+legacy.ID, adminCookie, nil, http.StatusOK, &upgraded)
	if upgraded.Revision != 5 || upgraded.Enabled || upgraded.Definition.Product != "user-edited-grafana" || len(upgraded.AppliesTo) == 0 {
		t.Fatalf("seed upgrade overwrote user fields or missed binding: %+v", upgraded)
	}

	var products struct {
		Items []string `json:"items"`
	}
	callAdminAPI(t, handler, http.MethodGet, "/api/library/products", adminCookie, nil, http.StatusOK, &products)
	if len(products.Items) == 0 {
		t.Fatal("library products is empty")
	}
	var selected struct {
		Items []rulelib.Rule `json:"items"`
	}
	callAdminAPI(t, handler, http.MethodGet, "/api/library/export?ids="+ruleA.ID+"&kind=poc&enabled=false", adminCookie, nil, http.StatusOK, &selected)
	if len(selected.Items) != 1 || selected.Items[0].ID != ruleA.ID {
		t.Fatalf("selected export=%+v", selected.Items)
	}
}

func TestPOCSnapshotPurposeDecisionsAndExplicitCapabilityGate(t *testing.T) {
	server, handler := newPolicyTestServer(t, "poc_snapshot_policy")
	adminCookie := issueTestSessionCookie(t, server, testAdminUsername)
	ctx := context.Background()
	template := func(id, name, tags, word string) string {
		return "id: " + id + "\ninfo:\n  name: " + name + "\n  author: shen\n  severity: info\n  tags: " + tags + "\n  metadata:\n    product: PolicyFixture\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/health\"]\n    matchers-condition: and\n    matchers:\n      - type: word\n        part: body\n        words: [\"" + word + "\"]\n      - type: status\n        status: [200]\n"
	}
	insert := func(id, upstreamPath, content string) rulelib.Rule {
		t.Helper()
		rule, err := rulelib.ParseNucleiOriginal(content)
		if err != nil {
			t.Fatal(err)
		}
		rule.ID = id
		rule.Enabled = true
		rule.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Revision: strings.Repeat("c", 40), Path: upstreamPath, SHA256: strings.Repeat("d", 64)}
		raw, _ := json.Marshal(rule)
		if _, err = server.db.Exec(ctx, `INSERT INTO rule_library(id,rule,seed_version) VALUES($1,$2,1)`, id, raw); err != nil {
			t.Fatal(err)
		}
		return rule
	}
	vulnerability := insert("poc-snapshot-vulnerability", "http/cves/2026/fixture.yaml", template("fixture-vulnerability", "Fixture issue", "cve-2026-12345", "root:x:0:0"))
	duplicate := insert("poc-snapshot-zzz-duplicate", "http/cves/2026/duplicate.yaml", template("fixture-vulnerability", "Fixture issue", "cve-2026-12345", "root:x:0:0"))
	unknown := insert("poc-snapshot-unknown", "http/misconfiguration/fixture.yaml", template("fixture-unknown", "Fixture panel", "misconfig", "PolicyFixture"))
	intrusive := insert("poc-snapshot-intrusive", "http/intrusive/fixture.yaml", template("fixture-intrusive", "Fixture issue", "cve-2026-12345,intrusive", "root:x:0:0"))
	fingerprint := insert("poc-snapshot-fingerprint", "http/technologies/fixture.yaml", template("fixture-fingerprint", "Fixture detector", "tech", "PolicyFixture"))

	var autoRun Run
	callAdminAPI(t, handler, http.MethodPost, "/api/runs", adminCookie, map[string]any{
		"name": "auto purpose policy", "targets": []string{"policy.example.com"}, "modes": []string{"http"}, "poc_enabled": true,
	}, http.StatusCreated, &autoRun)
	var raw []byte
	if err := server.db.QueryRow(ctx, `SELECT rules_snapshot FROM runs WHERE id=$1`, autoRun.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var snapshot ruleSnapshot
	if json.Unmarshal(raw, &snapshot) != nil {
		t.Fatal("decode snapshot")
	}
	selected := map[string]bool{}
	for _, rule := range snapshot.POC {
		selected[rule.ID] = true
	}
	if !selected[vulnerability.ID] || selected[duplicate.ID] || selected[unknown.ID] || selected[intrusive.ID] || selected[fingerprint.ID] {
		t.Fatalf("auto selected=%v decisions=%+v", selected, snapshot.POCDecisions)
	}
	decisions := map[string]string{}
	executionRisks := map[string][]string{}
	for _, decision := range snapshot.POCDecisions {
		decisions[decision.RuleID] = decision.Selection
		executionRisks[decision.RuleID] = decision.ExecutionRiskFlags
	}
	if decisions[fingerprint.ID] != "blocked" || decisions[unknown.ID] != "skipped" || decisions[intrusive.ID] != "skipped" {
		t.Fatalf("auto decisions=%+v", snapshot.POCDecisions)
	}
	if decisions[duplicate.ID] != "deduplicated" {
		t.Fatalf("duplicate decision=%+v", snapshot.POCDecisions)
	}
	foundRisk := false
	for _, risk := range executionRisks[intrusive.ID] {
		foundRisk = foundRisk || risk == "intrusive"
	}
	if !foundRisk {
		t.Fatalf("intrusive decision lost risk: %+v", executionRisks[intrusive.ID])
	}
	var policy struct {
		Policy    string           `json:"policy"`
		Selected  []map[string]any `json:"selected_rules"`
		Decisions []map[string]any `json:"decisions"`
	}
	callAdminAPI(t, handler, http.MethodGet, "/api/runs/"+autoRun.ID+"/poc-policy", adminCookie, nil, http.StatusOK, &policy)
	if policy.Policy != "fingerprint" || len(policy.Selected) == 0 || len(policy.Decisions) == 0 {
		t.Fatalf("policy API=%+v", policy)
	}
	foundPolicyRule := false
	for _, item := range policy.Selected {
		if item["id"] == vulnerability.ID {
			foundPolicyRule = true
		}
		if item["id"] == fingerprint.ID || item["id"] == unknown.ID || item["id"] == intrusive.ID {
			t.Fatalf("policy API selected a non-auto rule: %+v", item)
		}
	}
	if !foundPolicyRule {
		t.Fatalf("policy API lost the vulnerability rule: %+v", policy.Selected)
	}

	// Explicit selection can use a supported unknown template but cannot bypass
	// the fingerprint purpose or capability checks.
	var explicitRun Run
	callAdminAPI(t, handler, http.MethodPost, "/api/runs", adminCookie, map[string]any{
		"name": "explicit unknown", "targets": []string{"policy.example.com"}, "modes": []string{"http"}, "poc_enabled": true,
		"poc_rule_ids": []string{unknown.ID},
	}, http.StatusCreated, &explicitRun)
	if err := server.db.QueryRow(ctx, `SELECT rules_snapshot FROM runs WHERE id=$1`, explicitRun.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &snapshot) != nil || len(snapshot.POC) != 1 || snapshot.POC[0].ID != unknown.ID {
		t.Fatalf("explicit unknown snapshot=%+v", snapshot.POC)
	}
	callAdminAPI(t, handler, http.MethodPost, "/api/runs", adminCookie, map[string]any{
		"name": "explicit fingerprint", "targets": []string{"policy.example.com"}, "modes": []string{"http"}, "poc_enabled": true,
		"poc_rule_ids": []string{fingerprint.ID},
	}, http.StatusBadRequest, nil)
}

func TestLibraryPurposeBackfillFilterAndEnableRefresh(t *testing.T) {
	server, handler := newPolicyTestServer(t, "purpose_backfill")
	adminCookie := issueTestSessionCookie(t, server, testAdminUsername)
	ctx := context.Background()
	insert := func(rule rulelib.Rule) {
		t.Helper()
		raw, err := json.Marshal(rule)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = server.db.Exec(ctx, `INSERT INTO rule_library(id,rule,seed_version) VALUES($1,$2,1)`, rule.ID, raw); err != nil {
			t.Fatal(err)
		}
	}
	originalTemplate := "id: review-old-original\ninfo:\n  name: Review old original\n  author: reviewer\n  severity: info\n  tags: cve-2026-12345\n  metadata:\n    product: acme\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/health\"]\n    matchers-condition: and\n    matchers:\n      - type: word\n        part: body\n        words: [\"root:x:0:0\"]\n      - type: status\n        status: [200]\n"
	original, err := rulelib.ParseNucleiOriginal(originalTemplate)
	if err != nil {
		t.Fatal(err)
	}
	original.Enabled = false
	original.Nuclei.PurposeClass = ""
	original.Nuclei.PurposeReasons = nil
	original.Nuclei.RiskFlags = nil
	original.PolicyClass = ""
	insert(original)

	legacyTemplate := "id: review-old-legacy\ninfo:\n  name: Review old legacy\n  author: reviewer\n  severity: info\n  tags: cve-2026-12346\n  metadata:\n    product: acme\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/legacy\"]\n    matchers:\n      - type: word\n        part: body\n        words: [\"root:x:0:0\"]\n"
	legacy, err := rulelib.ParseNuclei(legacyTemplate)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Enabled = false
	legacy.PolicyClass = ""
	insert(legacy)

	var shown struct {
		Items []ruleSummary `json:"items"`
		Total int           `json:"total"`
	}
	callAdminAPI(t, handler, http.MethodGet, "/api/library?q=review-old", adminCookie, nil, http.StatusOK, &shown)
	classes := map[string]string{}
	for _, item := range shown.Items {
		classes[item.ID] = item.PurposeClass
	}
	if classes[original.ID] != "vulnerability" || classes[legacy.ID] != "vulnerability" {
		t.Fatalf("unfiltered purpose display=%v", classes)
	}
	var filtered struct {
		Items []ruleSummary `json:"items"`
		Total int           `json:"total"`
	}
	callAdminAPI(t, handler, http.MethodGet, "/api/library?q=review-old&purpose_class=vulnerability", adminCookie, nil, http.StatusOK, &filtered)
	if filtered.Total != 2 || len(filtered.Items) != 2 {
		t.Fatalf("purpose filter total=%d items=%d", filtered.Total, len(filtered.Items))
	}
	before, err := server.loadLibraryRule(ctx, original.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = backfillNucleiPurpose(ctx, server.db); err != nil {
		t.Fatal(err)
	}
	after, err := server.loadLibraryRule(ctx, original.ID)
	if err != nil {
		t.Fatal(err)
	}
	if before.Revision != after.Revision || before.PolicyContentSHA256 != after.PolicyContentSHA256 ||
		before.PolicyClass != after.PolicyClass || before.Enabled != after.Enabled {
		t.Fatalf("current purpose metadata was rewritten: before=%+v after=%+v", before, after)
	}
	// Enabling a still-old row must refresh the derived evidence immediately
	// without waiting for a later filter request.
	extraTemplate := strings.Replace(originalTemplate, "review-old-original", "review-old-extra", 1)
	extra, err := rulelib.ParseNucleiOriginal(extraTemplate)
	if err != nil {
		t.Fatal(err)
	}
	extra.Enabled = false
	extra.Nuclei.PurposeClass = ""
	extra.Nuclei.PurposeReasons = nil
	extra.Nuclei.RiskFlags = nil
	extra.PolicyClass = ""
	insert(extra)
	var enabled rulelib.Rule
	callAdminAPI(t, handler, http.MethodPatch, "/api/library/"+extra.ID, adminCookie, map[string]any{
		"enabled": true, "expected_revision": 1,
	}, http.StatusOK, &enabled)
	if enabled.Nuclei == nil || enabled.Nuclei.PurposeClass != "vulnerability" || enabled.PolicyClass != "vulnerability" {
		t.Fatalf("enable did not refresh purpose metadata: %+v", enabled)
	}
	// A new old-metadata row inserted after the first backfill is handled by a
	// later filter without post-pagination filtering.
	callAdminAPI(t, handler, http.MethodGet, "/api/library?q=review-old-extra&purpose_class=vulnerability", adminCookie, nil, http.StatusOK, &filtered)
	if filtered.Total != 1 || len(filtered.Items) != 1 || filtered.Items[0].ID != extra.ID {
		t.Fatalf("filter after refresh total=%d items=%+v", filtered.Total, filtered.Items)
	}
}

func purposeRaceTemplate(id string, exposure bool) string {
	word := "Acme Portal"
	if exposure {
		word = "root:x:0:0"
	}
	return "id: " + id + "\ninfo:\n  name: Review old issue\n  author: reviewer\n  severity: info\n  tags: cve-2026-12345\n  metadata:\n    product: acme\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/health\"]\n    matchers-condition: and\n    matchers:\n      - type: word\n        part: body\n        words: [\"" + word + "\"]\n      - type: status\n        status: [200]\n"
}

func TestPurposeBackfillConcurrentContentEdit(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%v", legacy), func(t *testing.T) {
			server, _ := newPolicyTestServer(t, "purpose_race_content")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			id := "review-race-content-" + strconv.FormatBool(legacy)
			oldSource := purposeRaceTemplate(id, false)
			var old rulelib.Rule
			var err error
			if legacy {
				old, err = rulelib.ParseNuclei(oldSource)
			} else {
				old, err = rulelib.ParseNucleiOriginal(oldSource)
			}
			if err != nil {
				t.Fatal(err)
			}
			old.Enabled = true
			oldRaw, _ := json.Marshal(old)
			if _, err = server.db.Exec(ctx, `INSERT INTO rule_library(id,rule,seed_version) VALUES($1,$2,1)`, old.ID, oldRaw); err != nil {
				t.Fatal(err)
			}
			tx, err := server.db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			var pid int
			if err = tx.QueryRow(ctx, `SELECT pg_backend_pid() FROM rule_library WHERE id=$1 FOR UPDATE`, old.ID).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- backfillNucleiPurpose(ctx, server.db) }()
			blocked := false
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if err = server.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE 'UPDATE rule_library SET rule=$2%')`, pid).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
				if blocked {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !blocked {
				t.Fatal("could not establish deterministic stale-content/backfill-update barrier")
			}
			newSource := purposeRaceTemplate(id, true)
			var updated rulelib.Rule
			if legacy {
				updated, err = rulelib.ParseNuclei(newSource)
			} else {
				updated, err = rulelib.ParseNucleiOriginal(newSource)
			}
			if err != nil {
				t.Fatal(err)
			}
			updated.ID = old.ID
			updated.Enabled = true
			updated.Revision = 2
			if err = normalizeNucleiDefinition(&updated); err != nil {
				t.Fatal(err)
			}
			updatedRaw, _ := json.Marshal(updated)
			if _, err = tx.Exec(ctx, `UPDATE rule_library SET rule=$1 WHERE id=$2`, updatedRaw, old.ID); err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err = <-done; err != nil {
				t.Fatal(err)
			}
			current, err := server.loadLibraryRule(ctx, old.ID)
			if err != nil {
				t.Fatal(err)
			}
			if current.Revision != 2 || !current.Enabled || current.Template != updated.Template ||
				purposeContentSHA(current) != purposeContentSHA(updated) || !purposeMetadataCurrent(current) {
				t.Fatalf("concurrent content edit was overwritten: current=%+v updated=%+v", current, updated)
			}
			assessment := pocpolicy.Assess(current)
			if assessment.Class != "vulnerability" || current.PolicyClass != "vulnerability" {
				t.Fatalf("current purpose not refreshed after content change: current=%+v assessment=%+v", current, assessment)
			}
		})
	}
}

func waitPurposeCASBlocked(t *testing.T, s *Server, ctx context.Context, blocker int) {
	t.Helper()
	for {
		var blocked bool
		if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE 'UPDATE rule_library SET rule=$2%')`, blocker).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("no observed CAS row-lock barrier", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestPurposeFilterRetryExhaustionReturnsRetryable(t *testing.T) {
	server, handler := newPolicyTestServer(t, "purpose_retry_exhaust")
	adminCookie := issueTestSessionCookie(t, server, testAdminUsername)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rule, err := rulelib.ParseNucleiOriginal(purposeRaceTemplate("review3-retry", false))
	if err != nil {
		t.Fatal(err)
	}
	rule.Enabled = true
	rule.Nuclei.PurposeClass = "vulnerability"
	raw, _ := json.Marshal(rule)
	if _, err = server.db.Exec(ctx, `INSERT INTO rule_library(id,rule,seed_version) VALUES($1,$2,1)`, rule.ID, raw); err != nil {
		t.Fatal(err)
	}
	tx1, err := server.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx1.Rollback(context.Background())
	var pid1 int
	if err = tx1.QueryRow(ctx, `SELECT pg_backend_pid() FROM rule_library WHERE id=$1 FOR UPDATE`, rule.ID).Scan(&pid1); err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/library?q="+rule.ID+"&purpose_class=unknown", nil).WithContext(ctx)
	request.AddCookie(adminCookie)
	done := make(chan struct{})
	go func() { handler.ServeHTTP(recorder, request); close(done) }()
	waitPurposeCASBlocked(t, server, ctx, pid1)
	tx2, err := server.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx2.Rollback(context.Background())
	pid2 := int(tx2.Conn().PgConn().PID())
	locked := make(chan error, 1)
	go func() {
		var id string
		locked <- tx2.QueryRow(ctx, `SELECT id FROM rule_library WHERE id=$1 FOR UPDATE`, rule.ID).Scan(&id)
	}()
	for {
		var blocked bool
		if err = server.db.QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1))>0`, pid2).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("second row lock did not queue")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err = tx1.Exec(ctx, `UPDATE rule_library SET rule=jsonb_set(jsonb_set(rule,'{enabled}','false'),'{revision}','2') WHERE id=$1`, rule.ID); err != nil {
		t.Fatal(err)
	}
	if err = tx1.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-locked; err != nil {
		t.Fatal(err)
	}
	waitPurposeCASBlocked(t, server, ctx, pid2)
	if _, err = tx2.Exec(ctx, `UPDATE rule_library SET rule=jsonb_set(jsonb_set(rule,'{enabled}','false'),'{revision}','3') WHERE id=$1`, rule.ID); err != nil {
		t.Fatal(err)
	}
	if err = tx2.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("backfill did not terminate after bounded misses")
	}
	current, err := server.loadLibraryRule(ctx, rule.ID)
	if err != nil {
		t.Fatal(err)
	}
	if current.Enabled || current.Revision != 3 {
		t.Fatalf("retry overwrote concurrent disable: enabled=%v revision=%d", current.Enabled, current.Revision)
	}
	if recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get("Retry-After") != "1" ||
		!strings.Contains(recorder.Body.String(), "retry the request") {
		t.Fatalf("exhausted filter must be retryable, got %d headers=%v body=%s", recorder.Code, recorder.Header(), recorder.Body.String())
	}
	var page struct {
		Items []ruleSummary `json:"items"`
		Total int           `json:"total"`
	}
	callAdminAPI(t, handler, http.MethodGet, "/api/library?q="+rule.ID+"&purpose_class=unknown", adminCookie, nil, http.StatusOK, &page)
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].PurposeClass != "unknown" {
		t.Fatalf("quiet read did not recover: %+v", page)
	}
}

func TestPurposeCacheTracksTemplateAndSourcePath(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		for _, change := range []string{"content-changed", "source-path-changed"} {
			t.Run(fmt.Sprintf("legacy=%v/%s", legacy, change), func(t *testing.T) {
				server, handler := newPolicyTestServer(t, "purpose_dependency")
				adminCookie := issueTestSessionCookie(t, server, testAdminUsername)
				id := fmt.Sprintf("review3-cache-%v-%s", legacy, change)
				base := purposeRaceTemplate(id, change == "content-changed")
				var rule rulelib.Rule
				var err error
				if legacy {
					rule, err = rulelib.ParseNuclei(base)
				} else {
					rule, err = rulelib.ParseNucleiOriginal(base)
				}
				if err != nil {
					t.Fatal(err)
				}
				rule.Enabled = true
				if err = normalizeNucleiDefinition(&rule); err != nil {
					t.Fatal(err)
				}
				if change == "content-changed" {
					next := purposeRaceTemplate(id, false)
					var replacement rulelib.Rule
					if legacy {
						replacement, err = rulelib.ParseNuclei(next)
					} else {
						replacement, err = rulelib.ParseNucleiOriginal(next)
					}
					if err != nil {
						t.Fatal(err)
					}
					rule.Template, rule.Definition, rule.Nuclei = replacement.Template, replacement.Definition, replacement.Nuclei
				} else {
					rule.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Revision: strings.Repeat("a", 40), Path: "http/technologies/acme.yaml", SHA256: strings.Repeat("b", 64)}
				}
				if err = rulelib.Validate(rule); err != nil {
					t.Fatalf("fixture must be valid: %v", err)
				}
				purpose, err := pocpolicy.Classify(rule)
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := json.Marshal(rule)
				if _, err = server.db.Exec(context.Background(), `INSERT INTO rule_library(id,rule,seed_version) VALUES($1,$2,1)`, rule.ID, raw); err != nil {
					t.Fatal(err)
				}
				var displayed, filtered struct {
					Items []ruleSummary `json:"items"`
					Total int           `json:"total"`
				}
				callAdminAPI(t, handler, http.MethodGet, "/api/library?q="+rule.ID, adminCookie, nil, http.StatusOK, &displayed)
				callAdminAPI(t, handler, http.MethodGet, "/api/library?q="+rule.ID+"&purpose_class="+purpose.Class, adminCookie, nil, http.StatusOK, &filtered)
				current, err := server.loadLibraryRule(context.Background(), rule.ID)
				if err != nil {
					t.Fatal(err)
				}
				if len(displayed.Items) != 1 || displayed.Items[0].PurposeClass != purpose.Class ||
					filtered.Total != 1 || len(filtered.Items) != 1 || current.PolicyClass != purpose.Class ||
					!purposeMetadataCurrent(current) {
					t.Fatalf("classification dependency did not converge: actual=%s displayed=%+v filtered=%+v current=%+v", purpose.Class, displayed, filtered, current)
				}
			})
		}
	}
}
