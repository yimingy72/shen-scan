package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	scanagent "scanplatform/internal/agent"
	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/rulesource"
	"scanplatform/internal/webevidence"
)

// Integration fixture: only the declared TEST-NET task endpoint is replaced
// with our local server before claim. A fixture-only permit route grants local
// requests; the production handler still rejects them. Helpers, uploads, PoC
// derivation, official Nuclei execution, and result APIs run without mocks.
func TestIntegrationHTTPToNucleiClosure(t *testing.T) {
	t.Run("explicit_unknown", func(t *testing.T) { integrationHTTPToNucleiClosure(t, false, true) })
	t.Run("automatic_exposure", func(t *testing.T) { integrationHTTPToNucleiClosure(t, true, true) })
	t.Run("no_product_no_dispatch", func(t *testing.T) { integrationHTTPToNucleiClosure(t, true, false) })
}
func integrationHTTPToNucleiClosure(t *testing.T, automatic, recognize bool) {
	binary := os.Getenv("NUCLEI_TEST_BINARY")
	if binary == "" || os.Getenv("TEST_WEB_PROBE_BINARY") == "" || os.Getenv("TEST_FINGERPRINT_BINARY") == "" {
		t.Skip("real binary required")
	}
	s, h := newPolicyTestServer(t, "review_real")
	t.Setenv("WEB_PROBE_BINARY", os.Getenv("TEST_WEB_PROBE_BINARY"))
	t.Setenv("FINGERPRINT_WORKER_BINARY", os.Getenv("TEST_FINGERPRINT_BINARY"))
	t.Setenv("FINGERPRINT_CACHE_DIR", t.TempDir())
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE rule_library SET rule=jsonb_set(rule,'{enabled}','false')`)
	var mu sync.Mutex
	hits := map[string]int{}
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		if r.URL.Path == "/login" && recognize {
			fmt.Fprint(w, "Acme Portal")
			return
		}
		fmt.Fprint(w, "ready root:x:0:0:root:/root:/bin/sh")
	}))
	defer fixture.Close()
	positiveWord, negativeWord := "ready", "absent"
	if automatic {
		positiveWord, negativeWord = "root:x:0:0", "BEGIN PRIVATE KEY"
	}
	var explicitIDs []string
	for _, spec := range []struct{ id, tags, word, path string }{
		{"review-positive", "cve-2026-12345", positiveWord, "positive"},
		{"review-negative", "cve-2026-12346", negativeWord, "negative"},
		{"review-intrusive", "cve-2026-12347,intrusive", "root:x:0:0", "denied-risk"},
		{"review-unknown", "cve-2026-12348", "ready", "denied-unknown"},
		{"review-mixed", "cve-2026-12349", "Acme Portal", "denied-mixed"},
	} {
		src := fmt.Sprintf("id: %s\ninfo:\n  name: Review issue\n  author: reviewer\n  severity: info\n  tags: %s\n  metadata:\n    product: acme\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/%s\"]\n    matchers:\n      - type: word\n        part: body\n        words: [\"%s\"]\n", spec.id, spec.tags, spec.path, spec.word)
		if spec.id == "review-mixed" {
			src = strings.Replace(src, "name: Review issue", "name: Acme detector", 1)
		}
		if spec.id == "review-positive" {
			src = strings.Replace(src, "type: word", "type: regex", 1)
			src = strings.Replace(src, "words:", "regex:", 1)
		}
		callAPI(t, h, "POST", "/api/library/import", "admin-policy", map[string]any{"format": "nuclei", "content": src, "execution_profile": "http-basic-v1"}, 201, nil)
		r, err := rulelib.ParseNucleiOriginal(src)
		if err != nil {
			t.Fatal(err)
		}
		if spec.id == "review-positive" || spec.id == "review-negative" {
			explicitIDs = append(explicitIDs, r.ID)
		}
		callAPI(t, h, "PATCH", "/api/library/"+r.ID, "admin-policy", map[string]any{"enabled": true, "expected_revision": 1}, 200, nil)
	}
	// Use actual catalog conversion/import to retain provenance in the HTTP snapshot.
	catalog, err := rulesource.ConvertNuclei(map[string][]byte{"LICENSE.md": []byte("MIT License"), "http/technologies/acme.yaml": []byte(fingerprintNucleiFixture)})
	if err != nil || len(catalog.Rules) != 1 {
		t.Fatalf("catalog: %+v %v", catalog, err)
	}
	catalog.Revision = "9aa34110d3bf2700e6078380540c1712b05c2b24"
	catalog.Rules[0].Upstream.Revision = catalog.Revision
	if err = s.applyRuleSourceCatalog(ctx, rulesource.NucleiID, catalog); err != nil {
		t.Fatal(err)
	}
	var fp rulelib.Rule
	callAPI(t, h, "GET", "/api/library/sources/nuclei-templates/catalog/"+catalog.Rules[0].ID, "admin-policy", nil, 200, &fp)
	fpRaw, _ := json.Marshal(fp)
	callAPI(t, h, "POST", "/api/library/import", "admin-policy", map[string]any{"format": "json", "content": string(fpRaw)}, 201, nil)
	callAPI(t, h, "PATCH", "/api/library/"+fp.ID, "admin-policy", map[string]any{"enabled": true, "expected_revision": 1}, 200, &fp)
	callAPI(t, h, "POST", "/api/runs", "admin-policy", map[string]any{"name": "reject explicit fingerprint", "targets": []string{"http://93.184.217.80/"}, "modes": []string{"http"}, "poc_enabled": true, "poc_rule_ids": []string{fp.ID}}, 400, nil)
	// Production run API protection remains enabled.
	callAPI(t, h, "POST", "/api/runs", "admin-policy", map[string]any{"name": "reject loopback", "targets": []string{fixture.URL}, "modes": []string{"http"}}, 400, nil)
	// Publish a real, small historical package through the existing import API.
	packageBytes, err := os.ReadFile("../fingerprintbundle/testdata/baseline-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/library/fingerprint-bundles/import", bytes.NewReader(packageBytes))
	req.Header.Set("Authorization", "Bearer admin-policy")
	req.Header.Set("Content-Type", "application/json")
	receipt := httptest.NewRecorder()
	h.ServeHTTP(receipt, req)
	if receipt.Code != 200 {
		t.Fatalf("bundle import: %d %s", receipt.Code, receipt.Body.String())
	}
	var run Run
	// Admission-only declaration; the fixture below rewrites the task to its
	// owned loopback server before running an Agent. Never dial this public IP.
	runRequest := map[string]any{"name": "review actual binary", "targets": []string{"http://93.184.217.80/"}, "modes": []string{"http"}, "poc_enabled": true, "web_scan_options": webevidence.WebScanOptions{Active: true}}
	if !automatic {
		runRequest["poc_rule_ids"] = explicitIDs
	}
	callAPI(t, h, "POST", "/api/runs", "admin-policy", runRequest, 201, &run)
	callAPI(t, h, "GET", "/api/runs/"+run.ID+"/poc-policy", "", nil, 401, nil)
	callAPI(t, h, "GET", "/api/runs/not-found/poc-policy", "admin-policy", nil, 404, nil)
	callAPI(t, h, "GET", "/api/library?purpose_class=oops", "admin-policy", nil, 400, nil)
	var snapRaw []byte
	if err := s.db.QueryRow(ctx, `SELECT rules_snapshot FROM runs WHERE id=$1`, run.ID).Scan(&snapRaw); err != nil {
		t.Fatal(err)
	}
	var snap ruleSnapshot
	if err := json.Unmarshal(snapRaw, &snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.POC) != 2 {
		t.Fatalf("snapshot selected %d: %+v", len(snap.POC), snap.POCDecisions)
	}
	var policy struct {
		Decisions []pocpolicy.Decision `json:"decisions"`
	}
	callAPI(t, h, "GET", "/api/runs/"+run.ID+"/poc-policy", "admin-policy", nil, 200, &policy)
	if !reflect.DeepEqual(policy.Decisions, snap.POCDecisions) {
		t.Fatal("API decisions differ from frozen snapshot")
	}
	wantClass, wantSelection := "unknown", "explicit"
	if automatic {
		wantClass, wantSelection = "vulnerability", "auto"
	}
	selected := 0
	mixedSkipped := false
	mixedMode := "skipped"
	if !automatic {
		mixedMode = "not_selected"
	}
	for _, d := range snap.POCDecisions {
		if d.TemplateID == "review-mixed" {
			if d.Class != "mixed" || d.Selection != mixedMode {
				t.Fatalf("mixed intent lost or selected: %+v", d)
			}
			mixedSkipped = true
		}
		if d.Selection == wantSelection {
			selected++
			if d.Class != wantClass {
				t.Fatalf("unexpected selected class: %+v", d)
			}
		}
	}
	if selected != 2 || !mixedSkipped {
		t.Fatalf("selection trace=%+v", snap.POCDecisions)
	}
	// Prove frozen source bytes survive a subsequent ordinary library revision.
	frozen := snap.POC[0]
	for _, r := range snap.POC {
		if r.Nuclei.TemplateID == "review-positive" {
			frozen = r
		}
	}
	current := frozen
	current.Template = strings.ReplaceAll(current.Template, "/positive", "/changed-after-freeze")
	current.Description = "edited after run freeze"
	callAPI(t, h, "PUT", "/api/library/"+current.ID, "admin-policy", struct {
		rulelib.Rule
		ExpectedRevision int `json:"expected_revision"`
	}{current, current.Revision}, 200, nil)
	afterEdit, err := s.loadLibraryRule(ctx, current.ID)
	if err != nil || afterEdit.Revision != frozen.Revision+1 || afterEdit.Nuclei.ContentSHA256 == frozen.Nuclei.ContentSHA256 {
		t.Fatalf("library edit not applied: %+v %v", afterEdit, err)
	}
	var parent, key string
	var payload []byte
	if err := s.db.QueryRow(ctx, `SELECT id,target_key,payload FROM tasks WHERE run_id=$1 AND type='http'`, run.ID).Scan(&parent, &key, &payload); err != nil {
		t.Fatal(err)
	}
	// Fixture seam: replace only the queued local task's endpoint, before any lease.
	// No fabricated technologies, observations, accepted attempts or PoC tasks.
	var localPayload map[string]json.RawMessage
	if err := json.Unmarshal(payload, &localPayload); err != nil {
		t.Fatal(err)
	}
	localPayload["endpoints"], _ = json.Marshal([]taskEndpoint{{URL: fixture.URL, IP: "127.0.0.1", WorkKey: "integration-entry"}})
	payload, _ = json.Marshal(localPayload)
	exec(`UPDATE tasks SET payload=$2 WHERE id=$1`, parent, payload)
	exec(`UPDATE worker_pool SET enabled=true`)
	fixtureURL, _ := url.Parse(fixture.URL)
	fixturePort, _ := strconv.Atoi(fixtureURL.Port())
	permitRequests := 0
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/http-permit") {
			h.ServeHTTP(w, r)
			return
		}
		var permit httpPermitRequest
		if err := json.NewDecoder(r.Body).Decode(&permit); err != nil || permit.ConnectIP != "127.0.0.1" || permit.Host != "127.0.0.1" || permit.Port != fixturePort {
			t.Logf("fixture permit origin mismatch: %+v", permit)
			http.Error(w, "fixture origin mismatch", 400)
			return
		}
		// Assert the unmodified production guard still rejects this exact loopback.
		raw, _ := json.Marshal(permit)
		protected := r.Clone(r.Context())
		protected.Header.Del("Accept-Encoding")
		protected.Body = io.NopCloser(bytes.NewReader(raw))
		check := httptest.NewRecorder()
		h.ServeHTTP(check, protected)
		if check.Code != 400 || !strings.Contains(check.Body.String(), "connect IP is not authorized") {
			t.Logf("production guard response: %d %s", check.Code, check.Body.String())
			http.Error(w, "production guard changed", 500)
			return
		}
		mu.Lock()
		permitRequests++
		mu.Unlock()
		now := time.Now()
		writeJSON(w, 200, map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(time.Second)})
	}))
	defer central.Close()
	a, err := scanagent.New(scanagent.Config{ControlURL: central.URL, JoinToken: "join-policy", InstanceID: "review-fixture", Hostname: "local", SessionID: "review-session", PortExecutor: "connect", AllowPrivateTargets: true, NucleiBinary: binary, MaxTasks: 1, EndpointConcurrency: 1, MetadataURL: "off"})
	if err != nil {
		t.Fatal(err)
	}
	workerCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- a.Run(workerCtx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Logf("agent stop: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("agent did not stop")
		}
	}()
	deadline := time.Now().Add(90 * time.Second)
	var status string
	for time.Now().Before(deadline) {
		if err := s.db.QueryRow(ctx, `SELECT status FROM runs WHERE id=$1`, run.ID).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status == "completed" || status == "failed" || status == "partial" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	var findings struct {
		Total int `json:"total"`
		Items []struct {
			Observation
			ID              string   `json:"id"`
			TriggerReason   string   `json:"trigger_reason"`
			MatchedProducts []string `json:"matched_products"`
		} `json:"items"`
	}
	callAPI(t, h, "GET", "/api/runs/"+run.ID+"/findings?status=all", "admin-policy", nil, 200, &findings)
	mu.Lock()
	recordHits := make(map[string]int)
	for k, v := range hits {
		recordHits[k] = v
	}
	mu.Unlock()
	t.Logf("run status=%s hits=%v findings=%d", status, recordHits, len(findings.Items))
	if !recognize {
		var count int
		if err := s.db.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE run_id=$1 AND type='poc'`, run.ID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if status != "completed" || count != 0 || len(findings.Items) != 0 || recordHits["/login"] != 1 || recordHits["/positive"] != 0 || recordHits["/negative"] != 0 {
			t.Fatalf("nonmatch dispatched: %s %v %d", status, recordHits, count)
		}
		var ob json.RawMessage
		if err := s.db.QueryRow(ctx, `SELECT observation FROM assets WHERE task_id=$1`, parent).Scan(&ob); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.MarshalIndent(map[string]any{"status": status, "hits": recordHits, "poc_tasks": count, "http_observation": ob}, "", "  ")
		if out := os.Getenv("INTEGRATION_EVIDENCE_DIR"); out != "" {
			if err := os.WriteFile(out+"/no-product-no-dispatch.json", raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	if status != "completed" || len(findings.Items) != 2 || recordHits["/login"] != 1 || recordHits["/positive"] != 1 || recordHits["/negative"] != 1 || recordHits["/denied-risk"] != 0 || recordHits["/denied-unknown"] != 0 || recordHits["/denied-mixed"] != 0 || recordHits["/denied-fingerprint"] != 0 || recordHits["/changed-after-freeze"] != 0 {
		var diagnostics []byte
		_ = s.db.QueryRow(ctx, `SELECT json_build_object('tasks',(SELECT json_agg(t) FROM tasks t WHERE run_id=$1),'assets',(SELECT json_agg(a) FROM assets a WHERE run_id=$1))`, run.ID).Scan(&diagnostics)
		t.Fatalf("real closure mismatch: %s", diagnostics)
	}
	seen := map[string]string{}
	for i := range findings.Items {
		callAPI(t, h, "GET", "/api/observations/"+findings.Items[i].ID, "admin-policy", nil, 200, &findings.Items[i])
		o := findings.Items[i]
		seen[o.TemplateID] = o.FindingStatus
		var expected rulelib.Rule
		for _, r := range snap.POC {
			if r.ID == o.RuleID {
				expected = r
			}
		}
		digest := sha256.Sum256([]byte(expected.Template))
		if expected.Nuclei == nil || o.ContentSHA256 != hex.EncodeToString(digest[:]) || o.RuleRevision != expected.Revision {
			t.Fatalf("executed different bytes/revision: %+v", o)
		}
		if o.FindingStatus == "not_matched" && !o.CanProveNoMatch {
			t.Fatalf("negative without evidence guarantee: %+v", o)
		}
		if o.RequestRaw == "" || o.ResponseRaw == "" || o.EngineVersion != "3.11.1" || o.ContentSHA256 == "" || o.TriggerReason != "http_technology" || len(o.MatchedProducts) != 1 || o.MatchedProducts[0] != "acme" {
			t.Fatalf("bad evidence %+v", o)
		}
	}
	if seen["review-positive"] != "matched" || seen["review-negative"] != "not_matched" {
		t.Fatalf("results=%v", seen)
	}
	// Read the actual uploaded helper observation; preserve complete execution identity.
	var httpRaw []byte
	if err := s.db.QueryRow(ctx, `SELECT observation FROM assets WHERE task_id=$1 AND observation->>'kind'='http'`, parent).Scan(&httpRaw); err != nil {
		t.Fatal(err)
	}
	var httpObs Observation
	if err := json.Unmarshal(httpRaw, &httpObs); err != nil {
		t.Fatal(err)
	}
	unit := "nuclei:" + fp.ID + ":" + fp.Nuclei.ContentSHA256
	found := false
	for _, tech := range httpObs.Technologies {
		if tech.Name == "acme" {
			for _, id := range tech.RuleIDs {
				if id == unit {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("real HTTP recognition/source missing: %s", httpRaw)
	}
	var evidence struct {
		Fingerprint *webevidence.MatchResult `json:"fingerprint"`
	}
	if err := json.Unmarshal([]byte(httpObs.Evidence), &evidence); err != nil {
		t.Fatal(err)
	}
	found = false
	if evidence.Fingerprint != nil {
		for _, m := range evidence.Fingerprint.Matches {
			if m.RuleID == unit && m.Source == fp.Source {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("helper source evidence missing: %s", httpObs.Evidence)
	}
	if len(snap.HTTP) != 1 || snap.HTTP[0].Template != fp.Template || *snap.HTTP[0].Upstream != *fp.Upstream {
		t.Fatalf("HTTP snapshot changed: %+v", snap.HTTP)
	}
	for _, r := range snap.POC {
		if r.Kind != "poc" || r.ID == fp.ID {
			t.Fatal("HTTP fingerprint leaked to PoC")
		}
	}
	var derived json.RawMessage
	if err := s.db.QueryRow(ctx, `SELECT payload FROM tasks WHERE run_id=$1 AND type='poc'`, run.ID).Scan(&derived); err != nil {
		t.Fatal(err)
	}
	var completed int
	if err = s.db.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE run_id=$1 AND type='poc' AND state='completed' AND coverage='complete' AND accepted_attempt_no=attempt_no`, run.ID).Scan(&completed); err != nil || completed != 1 {
		t.Fatalf("task completion=%d err=%v", completed, err)
	}
	var finalSnap []byte
	if err = s.db.QueryRow(ctx, `SELECT rules_snapshot FROM runs WHERE id=$1`, run.ID).Scan(&finalSnap); err != nil {
		t.Fatal(err)
	}
	if string(snapRaw) != string(finalSnap) {
		t.Fatal("run snapshot changed after library edit/execution")
	}
	raw, _ := json.MarshalIndent(map[string]any{"automatic": automatic, "status": status, "hits": recordHits, "findings": findings, "decisions": snap.POCDecisions, "frozen_rules": snap.POC, "http_snapshot": snap.HTTP, "fixture_permit_requests": permitRequests, "http_observation": httpObs, "derived_poc_payload": derived, "fixture_task_payload": json.RawMessage(payload), "declared_target": "http://93.184.217.80/", "edited_library_rule": afterEdit, "completed_poc_tasks": completed}, "", "  ")
	if out := os.Getenv("INTEGRATION_EVIDENCE_DIR"); out != "" {
		if err := os.WriteFile(fmt.Sprintf("%s/real-control-automatic-%v.json", out, automatic), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// Match UpstreamCatalog's purpose_class/purpose/query/pagination contract against
// actual PG rows, then exercise its JSON import and the execution-library filter.
func TestIntegrationCatalogAndLibraryPurpose(t *testing.T) {
	s, h := newPolicyTestServer(t, "integration_catalog")
	ctx := context.Background()
	files := map[string][]byte{"LICENSE.md": []byte("MIT License")}
	for _, spec := range []struct{ path, id, tags, word string }{
		{"http/technologies/acme.yaml", "acme-detect", "tech", "Acme Portal"},
		{"http/technologies/acme2.yaml", "acme-second", "tech", "Acme Portal"},
		{"http/cves/2026/metadata.yaml", "metadata-only", "cve-2026-12345", "Acme Portal"},
		{"http/cves/2026/exposure.yaml", "exposure", "cve-2026-12346", "root:x:0:0"},
		{"http/cves/2026/mixed.yaml", "mixed-detector", "cve-2026-12347", "Acme Portal"},
	} {
		source := strings.Replace(fingerprintNucleiFixture, "acme-detect", spec.id, 1)
		source = strings.Replace(source, "tags: tech", "tags: "+spec.tags, 1)
		if spec.tags != "tech" && spec.id != "mixed-detector" {
			source = strings.Replace(source, "name: Acme detector", "name: Acme issue", 1)
		}
		source = strings.Replace(source, "Acme Portal", spec.word, 1)
		files[spec.path] = []byte(source)
	}
	catalog, err := rulesource.ConvertNuclei(files)
	if err != nil || len(catalog.Rules) != 5 {
		t.Fatalf("catalog %+v %v", catalog, err)
	}
	catalog.Revision = strings.Repeat("a", 40)
	for i := range catalog.Rules {
		catalog.Rules[i].Upstream.Revision = catalog.Revision
	}
	if err = s.applyRuleSourceCatalog(ctx, rulesource.NucleiID, catalog); err != nil {
		t.Fatal(err)
	}
	prefix := "/api/library/sources/nuclei-templates/catalog"
	transcript := map[string]any{}
	for _, tc := range []struct {
		query    string
		total, n int
		class    string
	}{
		{"purpose_class=fingerprint&limit=1&offset=0", 2, 1, "fingerprint"},
		{"purpose_class=fingerprint&limit=1&offset=1", 2, 1, "fingerprint"},
		{"purpose_class=fingerprint&limit=1&offset=2", 2, 0, "fingerprint"},
		{"purpose_class=unknown&limit=50&offset=0", 1, 1, "unknown"},
		{"purpose_class=vulnerability&limit=50&offset=0", 1, 1, "vulnerability"},
		{"purpose_class=mixed&limit=50&offset=0", 1, 1, "mixed"},
		{"purpose_class=fingerprint&purpose=verification", 0, 0, "fingerprint"},
		{"purpose_class=fingerprint&q=acme-second", 1, 1, "fingerprint"},
	} {
		var listed struct {
			Items     []ruleSummary `json:"items"`
			Total     int           `json:"total"`
			Revision  string        `json:"revision"`
			Converter string        `json:"converter_version"`
		}
		callAPI(t, h, "GET", prefix+"?"+tc.query, "admin-policy", nil, 200, &listed)
		if listed.Total != tc.total || len(listed.Items) != tc.n || listed.Revision != catalog.Revision || listed.Converter != rulesource.ConverterVersion {
			t.Fatalf("query %s: %+v", tc.query, listed)
		}
		for _, r := range listed.Items {
			if r.PurposeClass != tc.class {
				t.Fatalf("filter/display mismatch: %+v", r)
			}
		}
		transcript[tc.query] = listed
	}
	callAPI(t, h, "GET", prefix+"?purpose_class=invalid-value", "admin-policy", nil, 400, nil)
	var sources struct {
		Items []ruleSourceStatus `json:"items"`
	}
	callAPI(t, h, "GET", "/api/library/sources", "admin-policy", nil, 200, &sources)
	for _, source := range sources.Items {
		if source.ID == rulesource.NucleiID {
			a := source.Stats.Catalog
			if a == nil || a.Total != 5 || a.Purpose["fingerprint"] != 2 || a.Purpose["unknown"] != 1 || a.Purpose["vulnerability"] != 1 || a.Purpose["mixed"] != 1 {
				t.Fatalf("statistics: %+v", a)
			}
			transcript["source_stats"] = source
		}
	}
	var original rulelib.Rule
	for _, r := range catalog.Rules {
		if r.Nuclei.TemplateID == "acme-detect" {
			callAPI(t, h, "GET", prefix+"/"+r.ID, "admin-policy", nil, 200, &original)
		}
	}
	raw, _ := json.Marshal(original)
	callAPI(t, h, "POST", "/api/library/import", "admin-policy", map[string]any{"format": "json", "content": string(raw)}, 201, nil)
	var stored rulelib.Rule
	callAPI(t, h, "GET", "/api/library/"+original.ID, "admin-policy", nil, 200, &stored)
	if stored.Enabled || stored.Template != original.Template || *stored.Upstream != *original.Upstream {
		t.Fatalf("import: %+v", stored)
	}
	callAPI(t, h, "PATCH", "/api/library/"+stored.ID, "admin-policy", map[string]any{"enabled": true, "expected_revision": stored.Revision}, 200, &stored)
	callAPI(t, h, "PATCH", "/api/library/"+stored.ID, "admin-policy", map[string]any{"enabled": false, "expected_revision": stored.Revision}, 200, &stored)
	// A client may retain PoC-derived fields while editing/importing a fingerprint.
	// They must not override the HTTP classification in SQL filtering.
	stored.PolicyClass = "vulnerability"
	stored.PolicyClassVersion = pocpolicy.PurposePolicyVersion
	stored.PolicyContentSHA256 = stored.Nuclei.ContentSHA256
	stored.PolicySourcePath = stored.Upstream.Path
	stored.PolicyInputMD5 = purposeInputMD5(stored)
	stored.PolicyReasons = []string{"stale PoC classification"}
	stored.PolicyRiskFlags = []string{"intrusive"}
	stored.Template += "# local legitimate edit\n"
	var edited rulelib.Rule
	callAPI(t, h, "PUT", "/api/library/"+stored.ID, "admin-policy", struct {
		rulelib.Rule
		Expected int `json:"expected_revision"`
	}{stored, stored.Revision}, 200, &edited)
	stored = edited
	if stored.Revision != 4 || stored.Nuclei.ContentSHA256 != webevidence.SHA256([]byte(stored.Template)) || *stored.Upstream != *original.Upstream {
		t.Fatalf("edit identity: %+v", stored)
	}
	var library struct {
		Items []ruleSummary `json:"items"`
		Total int           `json:"total"`
	}
	callAPI(t, h, "GET", "/api/library?kind=http&purpose_class=fingerprint&q="+stored.ID, "admin-policy", nil, 200, &library)
	if library.Total != 1 || len(library.Items) != 1 || library.Items[0].PurposeClass != "fingerprint" {
		t.Fatalf("execution library filter: %+v", library)
	}
	if stored.PolicyClass != "" || stored.PolicyClassVersion != "" || stored.PolicyContentSHA256 != "" || stored.PolicySourcePath != "" || stored.PolicyInputMD5 != "" || len(stored.PolicyReasons) != 0 || len(stored.PolicyRiskFlags) != 0 {
		t.Fatalf("HTTP retained PoC cache: %+v", stored)
	}
	transcript["edited_library"] = stored
	transcript["execution_library"] = library
	if out := os.Getenv("INTEGRATION_EVIDENCE_DIR"); out != "" {
		raw, _ := json.MarshalIndent(transcript, "", "  ")
		if err := os.WriteFile(out+"/catalog-api.json", raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIntegrationBrowserAPI(t *testing.T) {
	node := os.Getenv("INTEGRATION_UI_NODE")
	if node == "" {
		t.Skip("set INTEGRATION_UI_NODE after building web/dist")
	}
	s, h := newPolicyTestServer(t, "integration_ui")
	unknown := strings.ReplaceAll(fingerprintNucleiFixture, "acme-detect", "acme-issue")
	unknown = strings.ReplaceAll(unknown, "Acme detector", "Acme issue")
	unknown = strings.ReplaceAll(unknown, "tags: tech", "tags: cve-2026-12345")
	catalog, err := rulesource.ConvertNuclei(map[string][]byte{"LICENSE.md": []byte("MIT License"), "http/technologies/acme.yaml": []byte(fingerprintNucleiFixture), "http/cves/2026/acme.yaml": []byte(unknown)})
	if err != nil {
		t.Fatal(err)
	}
	catalog.Revision = strings.Repeat("b", 40)
	for i := range catalog.Rules {
		catalog.Rules[i].Upstream.Revision = catalog.Revision
	}
	if err = s.applyRuleSourceCatalog(context.Background(), rulesource.NucleiID, catalog); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/api/", h)
	mux.Handle("/", http.FileServer(http.Dir("../../web/dist")))
	central := httptest.NewServer(mux)
	defer central.Close()
	command := exec.Command(node, "docs/validation/http-nuclei-integration/ui-check.mjs")
	command.Dir = "../.."
	command.Env = append(os.Environ(), "INTEGRATION_UI_URL="+central.URL)
	output, err := command.CombinedOutput()
	t.Logf("UI: %s", output)
	if err != nil {
		t.Fatal(err)
	}
}
