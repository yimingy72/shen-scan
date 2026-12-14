package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

func TestPostgresBrowserPhaseMergeBudgetAndFence(t *testing.T) {
	for _, variant := range []struct {
		name                                    string
		browserComplete, baseError, crossOrigin bool
	}{{"complete", true, false, false}, {"browser-unavailable", false, false, false}, {"base-error-preserved", true, true, false}, {"cross-origin", false, false, true}, {"cross-origin-base-error", false, true, true}, {"waf-blocked", false, false, false}} {
		t.Run(variant.name, func(t *testing.T) {
			s, h := newPolicyTestServer(t, "browser_phase")
			adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
			ctx := context.Background()
			_, _ = s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`)
			var transcript bytes.Buffer
			t.Cleanup(func() {
				if dir := os.Getenv("BROWSER_EVIDENCE_DIR"); dir != "" {
					_ = os.MkdirAll(dir, 0700)
					_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("browser-phase-%s-complete-http.md", variant.name)), transcript.Bytes(), 0600)
				}
			})
			call := func(label, method, path, token string, body any, want int) []byte {
				t.Helper()
				raw, _ := json.Marshal(body)
				r := httptest.NewRequest(method, "http://control.test"+path, bytes.NewReader(raw))
				r.Header.Set("Content-Type", "application/json")
				if token == "admin-cookie" {
					r.AddCookie(adminCookie)
					r.Header.Set("X-Requested-With", "XMLHttpRequest")
				} else if token != "" {
					r.Header.Set("Authorization", "Bearer "+token)
				}
				dump, _ := httputil.DumpRequest(r, true)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				response, _ := httputil.DumpResponse(w.Result(), true)
				fmt.Fprintf(&transcript, "\n### %s\n\n```http\n%s\n%s\n```\n", label, dump, response)
				if w.Code != want {
					t.Fatalf("%s: %d want %d: %s", label, w.Code, want, w.Body.String())
				}
				return w.Body.Bytes()
			}
			var worker struct {
				ID    string `json:"worker_id"`
				Token string `json:"worker_token"`
			}
			_ = json.Unmarshal(call("register", "POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": "browser-fixture", "hostname": "local", "session_id": "browser-session", "spec": map[string]int{"http_ownership_version": 1}}, 200), &worker)
			rule := rulelib.Rule{ID: "browser-source", Kind: "http", Name: "Browser fixture", Severity: "info", Revision: 1, Engine: "httpx-cff", Enabled: true, Definition: rulelib.Definition{Product: "BrowserFixture"}, Fingerprint: json.RawMessage(`{"js":{"fixture.version":"^1\\.0$"}}`)}
			snapshot := ruleSnapshot{HTTP: []rulelib.Rule{rule}, FingerprintBundle: webevidence.FingerprintBundle, WebExecutionProfile: webevidence.FullProfile, WebBrowserProfile: webevidence.BrowserProfile}
			cff, _, _ := browserCFF(snapshot)
			snapshotRaw, _ := json.Marshal(snapshot)
			_, err := s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status,rules_snapshot) VALUES('browser-run','browser','["93.184.216.90"]','{http}','running',$1)`, snapshotRaw)
			if err != nil {
				t.Fatal(err)
			}
			ep := taskEndpoint{IP: "93.184.216.90", URL: "http://93.184.216.90/", WorkKey: "browser-entry"}
			payload, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{ep}, "web_execution_profile": webevidence.FullProfile, "web_browser_profile": webevidence.BrowserProfile, "fingerprint_bundle": webevidence.FingerprintBundle})
			_, err = s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key) VALUES('browser-parent','browser-run','http',$1,'parent','93.184.216.90');`, payload)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = s.db.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) VALUES('browser-parent','93.184.216.90')`)
			useRulesRef := variant.name == "complete"
			claim := func(id, phase string) *Task {
				var out struct {
					Task *Task `json:"task"`
				}
				_ = json.Unmarshal(call(id, "POST", "/api/tasks/claim", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "browser-session", "request_id": id, "types": []string{"http"}, "supports_confirmed_stop": true, "supports_http_request_budget": true, "web_execution_profile": webevidence.FullProfile, "web_browser_profile": webevidence.BrowserProfile, "fingerprint_bundle": webevidence.FingerprintBundle, "http_phase": phase, "use_rule_sets": phase == "browser" && useRulesRef}, 200), &out)
				return out.Task
			}
			parent := claim("claim-parent", "")
			if parent == nil {
				t.Fatal("no parent")
			}
			var assignment fullHTTPPayload
			_ = json.Unmarshal(parent.Payload, &assignment)
			progress := *assignment.Progress
			progress.Complete = true
			identity := webevidence.ExecutionIdentity{EntryURL: progress.EntryURL, RulesRef: progress.RulesRef, SelectionProfileHash: progress.SelectionProfileHash, ManifestHash: progress.ManifestHash, TaskID: parent.ID, AttemptNo: parent.AttemptNo, EntryID: ep.WorkKey, Segment: progress.Segment}
			body := []byte("<html><title>Parent</title></html>")
			response := webevidence.Response{URL: ep.URL, ConnectIP: ep.IP, Host: ep.IP, StatusCode: 200, Headers: map[string][]string{"Content-Type": {"text/html"}}, Completeness: "full", Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body), RequestRaw: "GET / HTTP/1.1\r\nHost: 93.184.216.90\r\n\r\n", HeaderRaw: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"}
			if variant.crossOrigin {
				response.StatusCode = 302
				response.Headers.Set("Location", "https://external.example/login")
			}
			probe := webevidence.ProbeResult{ID: "parent-probe", Protocol: webevidence.Protocol, Profile: webevidence.FullProfile, ExecutionProfile: webevidence.FullProfile, Identity: identity, InputURL: ep.URL, Response: response, Requests: 1, CFFSHA256: webevidence.SHA256(cff), CapabilityGaps: []string{"wappalyzer-browser-js-dom"}}
			match := webevidence.MatchResult{Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile, Identity: identity, Active: &webevidence.ActiveResult{Complete: true}}
			evidence, _ := json.Marshal(map[string]any{"probe": probe, "fingerprint": match})
			base := Observation{Kind: "http", Target: ep.IP, IP: ep.IP, Port: 80, URL: ep.URL, WorkKey: ep.WorkKey, StatusCode: 200, Title: "Parent", BodyExcerpt: string(body), Technologies: []Technology{{Name: "parent-positive"}}, Coverage: "partial", Outcome: "incomplete", HTTPProgress: &progress, ExecutionProfile: webevidence.FullProfile, Evidence: string(evidence)}
			batch := func(task *Task, obs Observation, want int) {
				call("batch-"+task.ID, "POST", "/api/tasks/"+task.ID+"/batches", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "browser-session", "attempt_no": task.AttemptNo, "batch_seq": 0, "items": []Observation{obs}}, want)
			}
			complete := func(task *Task, want int) {
				call("complete-"+task.ID, "POST", "/api/tasks/"+task.ID+"/complete", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "browser-session", "attempt_no": task.AttemptNo, "last_batch_seq": 0}, want)
			}
			if variant.baseError {
				base.Error = "fingers stage incomplete"
			}
			base.StatusCode = response.StatusCode
			batch(parent, base, 200)
			complete(parent, 200)
			if variant.crossOrigin {
				var taskCoverage, observationCoverage, outcome, browserState string
				var children int
				if err = s.db.QueryRow(ctx, `SELECT t.coverage,t.outcome,a.observation->>'coverage',a.observation->'browser'->>'state',(SELECT count(*) FROM tasks WHERE run_id=t.run_id AND payload->>'phase'='browser') FROM tasks t JOIN assets a ON a.task_id=t.id WHERE t.id=$1`, parent.ID).Scan(&taskCoverage, &outcome, &observationCoverage, &browserState, &children); err != nil {
					t.Fatal(err)
				}
				wantCoverage, wantOutcome := "complete", "processed"
				if variant.baseError {
					wantCoverage, wantOutcome = "partial", "incomplete"
				}
				if taskCoverage != wantCoverage || observationCoverage != wantCoverage || outcome != wantOutcome || browserState != "not_applicable" || children != 0 {
					t.Fatal(taskCoverage, observationCoverage, outcome, browserState, children)
				}
				return
			}
			assertResult := func(wantBrowser bool) {
				t.Helper()
				var out struct {
					Items []struct {
						Title        string                    `json:"title"`
						Technologies []Technology              `json:"technologies"`
						Browser      *webevidence.BrowserStage `json:"browser"`
					} `json:"items"`
					Total int `json:"total"`
				}
				_ = json.Unmarshal(call("visible-http", "GET", "/api/runs/browser-run/http", "admin-cookie", nil, 200), &out)
				if out.Total != 1 || out.Items[0].Title != "Parent" {
					t.Fatalf("base result lost or duplicated: %+v", out)
				}
				found := false
				for _, v := range out.Items[0].Technologies {
					if v.Name == "parent-positive" {
						found = true
					}
				}
				if !found {
					t.Fatal("parent positive lost")
				}
				if wantBrowser && (out.Items[0].Browser == nil || out.Items[0].Browser.State != map[bool]string{true: "complete", false: "partial"}[variant.browserComplete]) {
					t.Fatalf("browser stage not complete: %+v", out)
				}
			}
			assertResult(false)
			if claim("ordinary-excludes-browser", "") != nil {
				t.Fatal("ordinary lane took browser")
			}
			child := claim("browser-independent", "browser")
			if child == nil {
				t.Fatal("browser child missing")
			}
			var declaration struct {
				RulesRef string         `json:"rules_ref"`
				Rules    []rulelib.Rule `json:"rules"`
			}
			if err = json.Unmarshal(child.Payload, &declaration); err != nil {
				t.Fatal(err)
			}
			if useRulesRef {
				if declaration.RulesRef != "browser-run:http" || declaration.Rules != nil {
					t.Fatalf("browser deadline erased claim rules reference: %s", child.Payload)
				}
				var frozen struct {
					Ref   string         `json:"ref"`
					Rules []rulelib.Rule `json:"rules"`
				}
				_ = json.Unmarshal(call("browser-reference-download", "GET", "/api/tasks/"+child.ID+"/rules?worker_id="+worker.ID+"&session_id=browser-session&attempt_no="+fmt.Sprint(child.AttemptNo), worker.Token, nil, 200), &frozen)
				referencedCFF, _, e := browserCFF(ruleSnapshot{HTTP: frozen.Rules})
				if e != nil || frozen.Ref != declaration.RulesRef || webevidence.SHA256(referencedCFF) != webevidence.SHA256(cff) {
					t.Fatal("browser reference no longer resolves frozen CFF")
				}
			} else {
				if declaration.RulesRef != "" || len(declaration.Rules) != 1 {
					t.Fatalf("browser deadline erased inline rules: %s", child.Payload)
				}
				inlineCFF, _, e := browserCFF(ruleSnapshot{HTTP: declaration.Rules})
				if e != nil || webevidence.SHA256(inlineCFF) != webevidence.SHA256(cff) {
					t.Fatal("browser inline CFF changed")
				}
			}
			replay := claim("browser-independent", "browser")
			if replay == nil {
				t.Fatal("browser claim replay lost task")
			}
			var firstPayload, replayPayload any
			_ = json.Unmarshal(child.Payload, &firstPayload)
			_ = json.Unmarshal(replay.Payload, &replayPayload)
			if !reflect.DeepEqual(firstPayload, replayPayload) || child.AttemptNo != replay.AttemptNo {
				t.Fatal("browser replay changed deadline/rules/identity")
			}
			var storedRef, storedRules bool
			if err = s.db.QueryRow(ctx, `SELECT payload ? 'rules_ref',payload ? 'rules' FROM tasks WHERE id=$1`, child.ID).Scan(&storedRef, &storedRules); err != nil || storedRef || storedRules {
				t.Fatal("claim-only rules were persisted to task payload")
			}
			if claim("one-browser-per-worker", "browser") != nil {
				t.Fatal("second browser slot claimed")
			}
			var p webevidence.BrowserAssignment
			_ = json.Unmarshal(child.Payload, &p)
			if p.BrowserSeed == nil {
				t.Fatal("complete tiny HTML seed was not retained")
			}
			// A leased browser cannot block a quick ordinary task even at the same target.
			fastRaw, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{{IP: ep.IP, URL: "http://93.184.216.90/fast", WorkKey: "fast"}}})
			_, err = s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key) VALUES('fast-http','browser-run','http',$1,'fast','93.184.216.90')`, fastRaw)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = s.db.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) VALUES('fast-http','93.184.216.90')`)
			fast := claim("fast-during-browser", "")
			if fast == nil || fast.ID != "fast-http" {
				t.Fatal("browser blocked ordinary HTTP")
			}
			batch(fast, Observation{Kind: "http", Target: ep.IP, IP: ep.IP, URL: ep.URL, WorkKey: "fast", Coverage: "complete", Outcome: "identified"}, 200)
			complete(fast, 200)
			permit := func(task *Task, seq int, want int) {
				// No browser/socket runs in this acceptance fixture: rate prefetch
				// is independent of the separately tested execution ownership.
				call("browser-permit", "POST", "/api/tasks/"+task.ID+"/http-permit", worker.Token, map[string]any{"ownership_version": 1, "worker_id": worker.ID, "session_id": "browser-session", "attempt_no": task.AttemptNo, "request_id": fmt.Sprint(seq), "connect_ip": ep.IP, "host": ep.IP, "port": 80}, want)
			}
			permit(child, 1, 200)
			// Releasing an attempt does not refund the grant or reset its deadline.
			call("browser-restart", "POST", "/api/tasks/"+child.ID+"/release", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "browser-session", "attempt_no": child.AttemptNo, "retryable": true, "reason": "local fixture restart", "stopped": true}, 200)
			old := *child
			child = claim("browser-reclaim", "browser")
			if child == nil {
				t.Fatal("no browser task after fixture restart")
			}
			var resumed webevidence.BrowserAssignment
			_ = json.Unmarshal(child.Payload, &resumed)
			if child.AttemptNo != old.AttemptNo+1 || resumed.BrowserRequestsUsed != 1 || !resumed.BrowserDeadline.Equal(p.BrowserDeadline) {
				t.Fatal("browser retry reset budget/deadline")
			}
			identity.TaskID, identity.AttemptNo, identity.Segment = child.ID, child.AttemptNo, 0
			result := webevidence.BrowserResult{ID: "browser-result", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, Identity: identity, Parent: p.BrowserParent, CFFSHA256: p.BrowserCFFSHA256, Engine: "fixture-browser", Complete: variant.browserComplete, PlanSHA256: webevidence.SHA256([]byte("fixture-plan")), TotalRules: 1, EvaluatedRules: 1, StopReason: "sample-window-complete", Matches: []webevidence.Match{{Name: "browser-positive", Engine: "fixture-browser"}}, Rules: []webevidence.RuleExecution{{RuleID: "js-fixture", Status: "matched"}}}
			if !variant.browserComplete {
				result.StopReason = "browser-unavailable"
				result.Error = "local fixture missing Chromium"
			}
			if variant.name == "waf-blocked" {
				result.StopReason, result.Error, result.Matches = "waf-blocked", "", nil
				result.WAF = &webevidence.WAFEvidence{URL: ep.URL, StatusCode: 403, Vendor: "Cloudflare", Blocked: true, Challenge: true}
				result.JSDOM = &webevidence.WebStage{State: "partial", StopReason: "waf-blocked"}
			}
			resultRaw, _ := json.Marshal(map[string]any{"browser": result})
			obs := Observation{Kind: "http", Target: ep.IP, IP: ep.IP, URL: ep.URL, Evidence: string(resultRaw)}
			batch(&old, obs, 409)
			_, _ = s.db.Exec(ctx, `UPDATE runs SET status='paused' WHERE id='browser-run'`)
			batch(child, obs, 409)
			_, _ = s.db.Exec(ctx, `UPDATE runs SET status='running' WHERE id='browser-run'`)
			_, _ = s.db.Exec(ctx, `UPDATE tasks SET lease_until=now()-interval '1 second' WHERE id=$1`, child.ID)
			batch(child, obs, 409)
			_, _ = s.db.Exec(ctx, `UPDATE tasks SET lease_until=now()+interval '1 minute' WHERE id=$1`, child.ID)
			_, _ = s.db.Exec(ctx, `UPDATE tasks SET completion_id='changed-parent-execution' WHERE id='browser-parent'`)
			batch(child, obs, 422)
			_, _ = s.db.Exec(ctx, `UPDATE tasks SET completion_id=$1 WHERE id='browser-parent'`, p.BrowserParent.CompletionID)
			// Grant accounting remains capped even across retries (do not issue 96 paced requests).
			_, _ = s.db.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{browser_requests_used}','96'::jsonb) WHERE id=$1`, child.ID)
			time.Sleep(110 * time.Millisecond)
			permit(child, 1, 409)
			_, _ = s.db.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{browser_requests_used}','1'::jsonb) WHERE id=$1`, child.ID)
			batch(child, obs, 200)
			complete(child, 200)
			assertResult(true)
			if variant.name == "waf-blocked" {
				var reason, savedWAF string
				err := s.db.QueryRow(ctx, `SELECT observation->'browser'->>'stop_reason',((observation->>'evidence')::jsonb)->'browser'->'waf'->>'waf_vendor' FROM assets WHERE task_id=$1 AND attempt_no=$2`, child.ID, child.AttemptNo).Scan(&reason, &savedWAF)
				if err != nil || reason != "waf-blocked" || savedWAF != "Cloudflare" {
					t.Fatal("merge lost WAF reason or evidence", reason, savedWAF, err)
				}
			}
			var status string
			_ = s.db.QueryRow(ctx, `SELECT status FROM runs WHERE id='browser-run'`).Scan(&status)
			if status != "completed" {
				t.Fatalf("all tasks completed browser run reported %s", status)
			}
			var obsCoverage string
			_ = s.db.QueryRow(ctx, `SELECT observation->>'coverage' FROM assets WHERE task_id=$1 AND attempt_no=$2`, child.ID, child.AttemptNo).Scan(&obsCoverage)
			wantObsCoverage := "complete"
			if !variant.browserComplete || variant.baseError {
				wantObsCoverage = "partial"
			}
			if obsCoverage != wantObsCoverage {
				t.Fatalf("observation coverage=%s want %s", obsCoverage, wantObsCoverage)
			}
			var count int
			_ = s.db.QueryRow(ctx, currentResults+` SELECT count(*) FROM ob WHERE observation->>'status_code'='200'`, "browser-run").Scan(&count)
			if count != 1 {
				t.Fatalf("parent/child endpoint duplicated: %d", count)
			}
			t.Log("PASS browser claim reference/inline and replay retained; no rule persistence; parent visible before browser; independent claim; cumulative budget; stale, paused, expired and changed-parent fences; merged positive preservation; one endpoint; effective final coverage")
		})
	}
}

func TestPostgresBrowserMetadataFrozenForMultipleEntries(t *testing.T) {
	s, h := newPolicyTestServer(t, "browser_metadata")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	var transcript bytes.Buffer
	originalHandler := h
	h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, _ := httputil.DumpRequest(r, true)
		recorded := httptest.NewRecorder()
		originalHandler.ServeHTTP(recorded, r)
		response, _ := httputil.DumpResponse(recorded.Result(), true)
		fmt.Fprintf(&transcript, "\n### %s %s\n\n```http\n%s\n%s\n```\n", r.Method, r.URL.String(), request, response)
		for key, values := range recorded.Header() {
			for _, v := range values {
				w.Header().Add(key, v)
			}
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(recorded.Body.Bytes())
	})
	t.Cleanup(func() {
		if dir := os.Getenv("BROWSER_EVIDENCE_DIR"); dir != "" {
			_ = os.MkdirAll(dir, 0700)
			_ = os.WriteFile(filepath.Join(dir, "browser-metadata-complete-http.md"), transcript.Bytes(), 0600)
		}
	})
	ctx := context.Background()
	rule := rulelib.Rule{ID: "browser-metadata-source", Kind: "http", Name: "Browser metadata fixture", Engine: "httpx-cff", Severity: "info", Enabled: true, Definition: rulelib.Definition{Service: "http", Product: "BrowserMetadataFixture"}, Fingerprint: json.RawMessage(`{"js":{"fixture.version":"^1$"}}`)}
	callAdminAPI(t, h, "POST", "/api/library", adminCookie, rule, 201, nil)
	var run Run
	callAdminAPI(t, h, "POST", "/api/runs", adminCookie, map[string]any{"name": "same frozen selection, two entries", "targets": []string{"http://example.test/first", "http://example.test/second"}, "modes": []string{"http"}, "web_scan_options": webevidence.WebScanOptions{Passive: true, Active: true, JSDOM: true}}, 201, &run)
	var raw []byte
	if err := s.db.QueryRow(ctx, `SELECT rules_snapshot FROM runs WHERE id=$1`, run.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var snapshot ruleSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	cff, needed, err := browserCFF(snapshot)
	if err != nil || !needed || snapshot.BrowserRulesRequired == nil || !*snapshot.BrowserRulesRequired || snapshot.BrowserCFFSHA256 != webevidence.SHA256(cff) {
		t.Fatalf("new run did not freeze exact CFF metadata: needed=%v snapshot=%+v err=%v", needed, snapshot, err)
	}
	rows, err := s.db.Query(ctx, `SELECT id,payload,target_key FROM tasks WHERE run_id=$1 AND type='http' ORDER BY id`, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	type entry struct {
		id, target string
		payload    []byte
	}
	var entries []entry
	for rows.Next() {
		var e entry
		if err = rows.Scan(&e.id, &e.payload, &e.target); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, e)
	}
	rows.Close()
	if len(entries) != 2 {
		t.Fatalf("multi-entry fixture has %d tasks", len(entries))
	}
	// A large HTTP rule array is deliberately undecodable after its metadata was
	// frozen. Both parent derivations must still use only the small metadata read.
	if _, err = s.db.Exec(ctx, `UPDATE runs SET rules_snapshot=jsonb_set(rules_snapshot,'{http}','"no full snapshot decode on derive"'::jsonb) WHERE id=$1`, run.ID); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for i, e := range entries {
		var p struct {
			Endpoints []taskEndpoint `json:"endpoints"`
		}
		_ = json.Unmarshal(e.payload, &p)
		response := webevidence.Response{URL: p.Endpoints[0].URL, ConnectIP: "192.0.2.110", Host: "example.test", StatusCode: 200, Completeness: "full", Headers: map[string][]string{"Content-Type": {"text/html"}}}
		probe := webevidence.ProbeResult{Response: response, CFFSHA256: snapshot.BrowserCFFSHA256, Identity: webevidence.ExecutionIdentity{TaskID: e.id, AttemptNo: 1, EntryURL: p.Endpoints[0].URL}}
		evidence, _ := json.Marshal(map[string]any{"probe": probe})
		observation, _ := json.Marshal(Observation{Kind: "http", Target: e.target, IP: response.ConnectIP, URL: response.URL, StatusCode: 200, WorkKey: fmt.Sprintf("entry-%d", i), Evidence: string(evidence)})
		if _, err = tx.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,target_key,observation) VALUES($1,$2,$3,1,0,0,$4,$5)`, newID(), run.ID, e.id, e.target, observation); err != nil {
			t.Fatal(err)
		}
		if err = deriveBrowserTasks(ctx, tx, e.id, run.ID, 1, "frozen-completion", e.payload); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	var consistent bool
	if err = tx.QueryRow(ctx, `SELECT count(*),bool_and(payload->>'browser_cff_sha256'=$2) FROM tasks WHERE run_id=$1 AND payload->>'phase'='browser'`, run.ID, snapshot.BrowserCFFSHA256).Scan(&count, &consistent); err != nil || count != 2 || !consistent {
		t.Fatalf("same-run metadata changed entry scope: count=%d consistent=%v err=%v", count, consistent, err)
	}
	t.Logf("PASS run creation froze CFF sha256=%s; two entry derivations reused metadata without decoding HTTP rules; URL/IP/Host/parent scope unchanged", snapshot.BrowserCFFSHA256)
}

func TestBrowserCrossOriginRedirectHelper(t *testing.T) {
	base, err := url.Parse("http://192.0.2.10:8080/start")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name            string
		status          int
		location        string
		wantCrossOrigin bool
		wantDest        string
	}{
		{"200-not-redirect", 200, "https://other.example/", false, ""},
		{"same-origin-relative", 302, "/login", false, ""},
		{"same-origin-absolute", 301, "http://192.0.2.10:8080/dashboard", false, ""},
		{"cross-host", 302, "http://other.example:8080/login", true, "http://other.example:8080/login"},
		{"same-port-https-upgrade", 301, "https://192.0.2.10:8080/login", false, ""},
		{"cross-port", 307, "http://192.0.2.10:8443/login", true, "http://192.0.2.10:8443/login"},
		{"no-location", 302, "", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			if tc.location != "" {
				headers.Set("Location", tc.location)
			}
			dest, got := browserCrossOriginRedirect(base, webevidence.Response{StatusCode: tc.status, Headers: headers})
			if got != tc.wantCrossOrigin || dest != tc.wantDest {
				t.Fatalf("got=(%q,%v) want=(%q,%v)", dest, got, tc.wantDest, tc.wantCrossOrigin)
			}
		})
	}
}

func TestPostgresBrowserUnsupportedRulesAndCrossOriginNotApplicable(t *testing.T) {
	s, h := newPolicyTestServer(t, "browser_unsupported_and_cross_origin")
	ctx := context.Background()
	_, _ = s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`)
	call := func(method, path, token string, body any, want int) []byte {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "http://control.test"+path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	var worker struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	_ = json.Unmarshal(call("POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": "browser-fix-worker", "hostname": "local", "session_id": "s1"}, 200), &worker)
	rule := rulelib.Rule{ID: "browser-source", Kind: "http", Name: "Browser fixture", Severity: "info", Revision: 1, Engine: "httpx-cff", Enabled: true, Definition: rulelib.Definition{Product: "BrowserFixture"}, Fingerprint: json.RawMessage(`{"js":{"fixture.version":"^1\\.0$"}}`)}
	snapshot := ruleSnapshot{HTTP: []rulelib.Rule{rule}, FingerprintBundle: webevidence.FingerprintBundle, WebExecutionProfile: webevidence.FullProfile, WebBrowserProfile: webevidence.BrowserProfile}
	cff, _, _ := browserCFF(snapshot)
	snapshotRaw, _ := json.Marshal(snapshot)
	_, err := s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status,rules_snapshot) VALUES('browser-fix-run','browser-fix','["192.0.2.91","192.0.2.92"]','{http}','running',$1)`, snapshotRaw)
	if err != nil {
		t.Fatal(err)
	}
	opts := &webevidence.WebScanOptions{Passive: true, Active: true, JSDOM: true, Screenshot: true}

	// Case 1: Cross-origin 302 parent does not spawn doomed browser child and marks not_applicable.
	epCross := taskEndpoint{IP: "192.0.2.91", URL: "http://192.0.2.91/", WorkKey: "cross-entry"}
	crossPayload, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{epCross}, "web_scan_options": opts, "web_execution_profile": webevidence.FullProfile, "web_browser_profile": webevidence.BrowserProfile, "fingerprint_bundle": webevidence.FingerprintBundle})
	_, err = s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,accepted_attempt_no,completion_id,derived_key,target_key) VALUES('parent-cross','browser-fix-run','http',$1,'completed',1,1,'comp-cross','parent-cross','192.0.2.91')`, crossPayload)
	if err != nil {
		t.Fatal(err)
	}
	crossResp := webevidence.Response{URL: epCross.URL, ConnectIP: epCross.IP, Host: epCross.IP, StatusCode: 302, Headers: http.Header{"Location": {"https://sso.external.example/login"}, "Content-Type": {"text/html"}}, Completeness: "full"}
	crossProbe := webevidence.ProbeResult{Response: crossResp, CFFSHA256: webevidence.SHA256(cff), Identity: webevidence.ExecutionIdentity{TaskID: "parent-cross", AttemptNo: 1, EntryID: epCross.WorkKey}, CapabilityGaps: []string{"wappalyzer-browser-js-dom"}}
	crossMatch := webevidence.MatchResult{Active: &webevidence.ActiveResult{Complete: true}}
	crossEv, _ := json.Marshal(map[string]any{"probe": crossProbe, "fingerprint": crossMatch})
	crossObs, _ := json.Marshal(Observation{Kind: "http", Target: epCross.IP, IP: epCross.IP, URL: epCross.URL, WorkKey: epCross.WorkKey, StatusCode: 302, Coverage: "partial", Outcome: "incomplete", HTTPProgress: &webevidence.EntryProgress{Complete: true}, WebScanOptions: opts, Browser: &webevidence.BrowserStage{Profile: webevidence.BrowserProfile, State: "pending"}, Screenshot: &webevidence.ScreenshotMetadata{WebStage: webevidence.WebStage{State: "pending"}}, Evidence: string(crossEv)})
	_, err = s.db.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,target_key,observation) VALUES('asset-cross','browser-fix-run','parent-cross',1,0,0,'192.0.2.91',$1)`, crossObs)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = deriveBrowserTasks(ctx, tx, "parent-cross", "browser-fix-run", 1, "comp-cross", crossPayload); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var childCount int
	_ = s.db.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE run_id='browser-fix-run' AND payload->>'phase'='browser'`).Scan(&childCount)
	if childCount != 0 {
		t.Fatalf("cross-origin 302 unexpectedly spawned %d browser child tasks", childCount)
	}
	var updatedRaw []byte
	_ = s.db.QueryRow(ctx, `SELECT observation FROM assets WHERE id='asset-cross'`).Scan(&updatedRaw)
	var updatedObs Observation
	if err = json.Unmarshal(updatedRaw, &updatedObs); err != nil {
		t.Fatal(err)
	}
	if updatedObs.Screenshot == nil || updatedObs.Screenshot.State != "not_applicable" || updatedObs.Screenshot.StopReason != "cross-origin-redirect" || updatedObs.Screenshot.URL != "https://sso.external.example/login" {
		t.Fatalf("cross-origin screenshot metadata invalid: %+v", updatedObs.Screenshot)
	}
	if updatedObs.Browser == nil || updatedObs.Browser.State != "not_applicable" || updatedObs.Coverage != "complete" {
		t.Fatalf("cross-origin browser/coverage not cleanly marked not_applicable/complete: browser=%+v coverage=%s", updatedObs.Browser, updatedObs.Coverage)
	}

	// Case 2: Static unsupported rules with 0 incomplete rules and up to 96 requests merge as complete.
	epOK := taskEndpoint{IP: "192.0.2.92", URL: "http://192.0.2.92/", WorkKey: "ok-entry"}
	okOpts := &webevidence.WebScanOptions{Passive: true, Active: true, JSDOM: true}
	okPayload, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{epOK}, "web_scan_options": okOpts, "web_execution_profile": webevidence.FullProfile, "web_browser_profile": webevidence.BrowserProfile, "fingerprint_bundle": webevidence.FingerprintBundle})
	_, err = s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,accepted_attempt_no,completion_id,derived_key,target_key) VALUES('parent-ok','browser-fix-run','http',$1,'completed',1,1,'comp-ok','parent-ok','192.0.2.92')`, okPayload)
	if err != nil {
		t.Fatal(err)
	}
	okIdentity := webevidence.ExecutionIdentity{TaskID: "parent-ok", AttemptNo: 1, EntryID: epOK.WorkKey}
	okResp := webevidence.Response{URL: epOK.URL, ConnectIP: epOK.IP, Host: epOK.IP, StatusCode: 200, Headers: http.Header{"Content-Type": {"text/html"}}, Completeness: "full"}
	okProbe := webevidence.ProbeResult{Response: okResp, CFFSHA256: webevidence.SHA256(cff), Identity: okIdentity, CapabilityGaps: []string{"wappalyzer-browser-js-dom"}}
	okMatch := webevidence.MatchResult{Active: &webevidence.ActiveResult{Complete: true}}
	okEv, _ := json.Marshal(map[string]any{"probe": okProbe, "fingerprint": okMatch})
	okObs, _ := json.Marshal(Observation{Kind: "http", Target: epOK.IP, IP: epOK.IP, URL: epOK.URL, WorkKey: epOK.WorkKey, StatusCode: 200, Coverage: "partial", Outcome: "incomplete", HTTPProgress: &webevidence.EntryProgress{Complete: true}, WebScanOptions: okOpts, Evidence: string(okEv)})
	_, err = s.db.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,target_key,observation) VALUES('asset-ok','browser-fix-run','parent-ok',1,0,0,'192.0.2.92',$1)`, okObs)
	if err != nil {
		t.Fatal(err)
	}
	tx2, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = deriveBrowserTasks(ctx, tx2, "parent-ok", "browser-fix-run", 1, "comp-ok", okPayload); err != nil {
		tx2.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx2.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var childID string
	var childPayload []byte
	if err = s.db.QueryRow(ctx, `SELECT id,payload FROM tasks WHERE run_id='browser-fix-run' AND payload->>'phase'='browser'`).Scan(&childID, &childPayload); err != nil {
		t.Fatal(err)
	}
	var p webevidence.BrowserAssignment
	_ = json.Unmarshal(childPayload, &p)
	p.BrowserDeadline = time.Now().Add(time.Minute)
	p.BrowserRequestsUsed = 48
	childPayloadWithDeadline, _ := json.Marshal(p)
	childIdentity := okIdentity
	childIdentity.TaskID, childIdentity.AttemptNo, childIdentity.Segment = childID, 1, 0
	browserRes := webevidence.BrowserResult{
		ID:               "res-unsupported-ok",
		Protocol:         webevidence.Protocol,
		Profile:          webevidence.BrowserProfile,
		Identity:         childIdentity,
		Parent:           p.BrowserParent,
		CFFSHA256:        p.BrowserCFFSHA256,
		Engine:           "fixture-browser",
		Complete:         true,
		PlanSHA256:       webevidence.SHA256([]byte("fixture-plan")),
		TotalRules:       7075,
		EvaluatedRules:   7072,
		UnsupportedRules: 3,
		IncompleteRules:  0,
		Requests:         48,
		StopReason:       "sample-window-complete",
		JSDOM:            &webevidence.WebStage{State: "complete"},
		Rules:            []webevidence.RuleExecution{{RuleID: "wapp-browser:1", Status: "not_applicable", Error: "unsupported upstream rule"}},
	}
	resEv, _ := json.Marshal(map[string]any{"browser": browserRes})
	item := Observation{Kind: "http", Target: epOK.IP, IP: epOK.IP, URL: epOK.URL, Evidence: string(resEv)}
	tx3, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx3.Rollback(ctx)
	if err = mergeBrowserObservation(ctx, tx3, childID, 1, childPayloadWithDeadline, &item); err != nil {
		t.Fatalf("mergeBrowserObservation rejected 48 requests or static unsupported rules: %v", err)
	}
	if item.Browser == nil || item.Browser.State != "complete" || item.Coverage != "complete" || item.Outcome != "identified" {
		t.Fatalf("static unsupported rules falsely marked observation incomplete: browser=%+v coverage=%s outcome=%s", item.Browser, item.Coverage, item.Outcome)
	}
	// Renewed permits consume the same cumulative server budget, not additional
	// logical requests. Old results above keep their original validation path.
	grants := 48
	browserRes.Requests = 1
	browserRes.PermitGrants = &grants
	resEv, _ = json.Marshal(map[string]any{"browser": browserRes})
	item.Evidence = string(resEv)
	if err = mergeBrowserObservation(ctx, tx3, childID, 1, childPayloadWithDeadline, &item); err != nil {
		t.Fatal("renewed grants rejected logical request", err)
	}
	if item.Browser.Requests != 1 || item.Browser.PermitGrants == nil || *item.Browser.PermitGrants != 48 {
		t.Fatal("lost count meanings", item.Browser)
	}
	for _, invalid := range []int{-1, 47, 49, 97} {
		browserRes.PermitGrants = &invalid
		resEv, _ = json.Marshal(map[string]any{"browser": browserRes})
		item.Evidence = string(resEv)
		if err = mergeBrowserObservation(ctx, tx3, childID, 1, childPayloadWithDeadline, &item); err != nil {
			t.Fatal("accounting drift discarded trusted DOM", invalid, err)
		}
		var evidence struct {
			Accounting webevidence.BrowserAccounting `json:"browser_accounting"`
		}
		_ = json.Unmarshal([]byte(item.Evidence), &evidence)
		if !evidence.Accounting.Mismatch || evidence.Accounting.ControlCharged != 48 || item.Browser.State != "complete" || item.Coverage != "partial" {
			t.Fatal("lost independent accounting diagnosis or trusted DOM", evidence, item.Browser)
		}
	}
}

func TestHTTPBaseCompleteWhenActiveDisabledOrNoJSRules(t *testing.T) {
	resp := webevidence.Response{URL: "http://192.0.2.10/", StatusCode: 200, Completeness: "full"}
	probe := webevidence.ProbeResult{Response: resp, CapabilityGaps: []string{"wappalyzer-browser-js-dom"}}
	obs := Observation{
		StatusCode:     200,
		WebScanOptions: &webevidence.WebScanOptions{Passive: true, Active: false, JSDOM: true},
		HTTPProgress:   &webevidence.EntryProgress{Complete: true, StopReason: "active-disabled"},
	}
	if !httpBaseComplete(obs, probe, webevidence.MatchResult{}) {
		t.Fatal("expected passive-only 200 observation with no active rules to be baseComplete")
	}
}
