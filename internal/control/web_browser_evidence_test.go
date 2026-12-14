package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

func TestPostgresWAFNonHTMLDispatchEvidence(t *testing.T) {
	for _, body := range []string{`{"error":"blocked"}`, ""} {
		t.Run(map[bool]string{true: "empty", false: "json"}[body == ""], func(t *testing.T) {
			s, _ := newPolicyTestServer(t, "review_waf_dispatch")
			adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
			ctx := context.Background()
			tx, err := s.db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			_, err = tx.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status,rules_snapshot) VALUES('review','review','[]','{http}','completed','{}'); INSERT INTO tasks(id,run_id,type,payload,state,derived_key,attempt_no,accepted_attempt_no,completion_id) VALUES('parent','review','http','{}','completed','parent',1,1,'done')`)
			if err != nil {
				t.Fatal(err)
			}
			options := &webevidence.WebScanOptions{Screenshot: true}
			response := webevidence.Response{URL: "https://fixture.test/", Host: "fixture.test", ConnectIP: "127.0.0.1", StatusCode: 403, Completeness: "full", Headers: http.Header{"Content-Type": {"application/json"}, "Cf-Mitigated": {"challenge"}}, Body: []byte(body), DecodedBytes: len(body), BodySHA256: webevidence.SHA256([]byte(body))}
			if webevidence.DetectWAF(response) == nil {
				t.Fatal("review fixture must be a detected WAF block")
			}
			rawEvidence, _ := json.Marshal(map[string]any{"probe": webevidence.ProbeResult{Response: response}, "fingerprint": webevidence.MatchResult{Active: &webevidence.ActiveResult{Complete: true}}})
			base := Observation{Kind: "http", URL: response.URL, Target: "fixture.test", StatusCode: 403, BodyExcerpt: body, WebScanOptions: options, HTTPProgress: &webevidence.EntryProgress{Complete: true}, Evidence: string(rawEvidence), Coverage: "partial", Outcome: "incomplete"}
			rawBase, _ := json.Marshal(base)
			_, err = tx.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation) VALUES('asset','review','parent',1,0,0,$1)`, rawBase)
			if err != nil {
				t.Fatal(err)
			}
			payload, _ := json.Marshal(webevidence.BrowserAssignment{WebBrowserProfile: webevidence.BrowserProfile, WebScanOptions: options})
			if err = deriveBrowserTasks(ctx, tx, "parent", "review", 1, "done", payload); err != nil {
				t.Fatal(err)
			}
			var saved []byte
			if err = tx.QueryRow(ctx, `SELECT observation FROM assets WHERE id='asset'`).Scan(&saved); err != nil {
				t.Fatal(err)
			}
			var result Observation
			_ = json.Unmarshal(saved, &result)
			t.Logf("coverage=%s outcome=%s screenshot=%+v evidence=%s", result.Coverage, result.Outcome, result.Screenshot, result.Evidence)
			var envelope struct {
				Browser webevidence.BrowserResult `json:"browser"`
			}
			_ = json.Unmarshal([]byte(result.Evidence), &envelope)
			if envelope.Browser.WAF == nil || !envelope.Browser.WAF.Blocked {
				t.Error("detected WAF block must survive dispatch skip into visible evidence")
			}
			if result.Coverage == "complete" {
				t.Error("WAF block must not promote site coverage to complete")
			}
			if result.Browser == nil || result.Browser.StopReason != "waf-blocked" || result.Screenshot.State != "not_applicable" || result.StatusCode != 403 || envelope.Browser.WAF.StatusCode != 403 || envelope.Browser.WAF.ResponseSHA256 != response.BodySHA256 {
				t.Fatal("lost block/render/status/body identity", result)
			}
			var children int
			if err = tx.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE payload->>'phase'='browser'`).Scan(&children); err != nil || children != 0 {
				t.Fatal("non HTML triggered browser", children, err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			var listed struct {
				Items []Observation `json:"items"`
			}
			callAdminAPI(t, s.Handler(), "GET", "/api/runs/review/http", adminCookie, nil, 200, &listed)
			var detail Observation
			callAdminAPI(t, s.Handler(), "GET", "/api/observations/asset", adminCookie, nil, 200, &detail)
			if len(listed.Items) != 1 || listed.Items[0].Coverage != "partial" || listed.Items[0].Browser.StopReason != "waf-blocked" || listed.Items[0].Screenshot.StopReason != result.Screenshot.StopReason || detail.Evidence != result.Evidence || detail.StatusCode != 403 {
				t.Fatal("API read lost stored WAF evidence", listed, detail)
			}
			t.Logf("committed + read list/detail: HTTP=403 coverage=partial block=waf-blocked render=%s browser tasks=0", result.Screenshot.StopReason)
		})
	}
}

func TestPostgresHTTPStageSummaryProjection(t *testing.T) {
	s, h := newPolicyTestServer(t, "stage_projection")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	_, err := s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status,rules_snapshot) VALUES('summary','summary','[]','{http}','completed','{}'); INSERT INTO tasks(id,run_id,type,payload,state,derived_key,attempt_no,accepted_attempt_no,completion_id) VALUES('summary-task','summary','http','{}','completed','summary',1,1,'done')`)
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"complete", "partial", "not-selected", "historical"} {
		progress := &webevidence.EntryProgress{Complete: name == "complete", StopReason: "cumulative-budget", Matches: []webevidence.Match{{Name: "heavy detail omitted"}}, CompletedRuleIDs: []string{"heavy rule omitted"}}
		options := &webevidence.WebScanOptions{Active: name != "not-selected"}
		if name == "historical" {
			progress = nil
			options = nil
		}
		raw, _ := json.Marshal(Observation{Kind: "http", URL: "https://fixture.test/" + name, StatusCode: 200, WebScanOptions: options, HTTPProgress: progress, Evidence: "invalid historical raw evidence", BodyExcerpt: "do not ship this"})
		_, err = s.db.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation) VALUES($1,'summary','summary-task',1,0,$2,$3)`, name, i, raw)
		if err != nil {
			t.Fatal(err)
		}
	}
	var listed struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	callAdminAPI(t, h, "GET", "/api/runs/summary/http", adminCookie, nil, 200, &listed)
	if len(listed.Items) != 4 {
		t.Fatal(listed)
	}
	for _, row := range listed.Items {
		if row["evidence"] != nil || row["body_excerpt"] != nil {
			t.Fatal("list leaked detailed evidence", row)
		}
		if p := row["http_progress"]; p != nil {
			var fields map[string]any
			_ = json.Unmarshal(p, &fields)
			if len(fields) != 2 || fields["complete"] == nil {
				t.Fatal("not a bounded stage summary", fields)
			}
		}
	}
	t.Log("list projects only accepted complete/stop_reason; complete, partial, disabled and historical records read without decoding raw evidence")
}

func TestPostgresScreenshotDocumentAndArtifactEvidence(t *testing.T) {
	for _, name := range []string{"captured", "invalid", "summary-only", "missing", "legacy"} {
		t.Run(name, func(t *testing.T) {
			s, h := newPolicyTestServer(t, "document_artifact")
			adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
			ctx := context.Background()
			options := &webevidence.WebScanOptions{Screenshot: true}
			entry := "http://fixture.test/start"
			finalURL := "http://fixture.test/captured#actual-fragment"
			shot := &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "complete"}, PNG: rendererArtifact(t, "chrome-static"), Width: 1280, Height: 720, MediaType: "image/png"}
			if name == "captured" && os.Getenv("BROWSER_DOCUMENT_EVIDENCE_DIR") != "" {
				dir := os.Getenv("BROWSER_DOCUMENT_EVIDENCE_DIR")
				raw, err := os.ReadFile(filepath.Join(dir, "redirect-waf.json"))
				if err != nil {
					t.Fatal(err)
				}
				var actual struct {
					InputURL  string                    `json:"input_url"`
					ActualURL string                    `json:"actual_screenshot_url"`
					Result    webevidence.BrowserResult `json:"result"`
				}
				if err = json.Unmarshal(raw, &actual); err != nil {
					t.Fatal(err)
				}
				entry, finalURL, shot = actual.InputURL, actual.Result.FinalURL, actual.Result.Screenshot
				if finalURL == "" || finalURL != actual.ActualURL {
					t.Fatal("helper did not record actual capture URL", actual)
				}
				shot.PNG, err = os.ReadFile(filepath.Join(dir, "redirect-waf.webp"))
				if err != nil {
					t.Fatal(err)
				}
				t.Log("using actual screenshot-only redirect WAF helper artifact and verified document URL")
			}
			if name == "invalid" {
				shot.PNG = []byte("invalid screenshot")
			}
			shot.SHA256 = webevidence.SHA256(shot.PNG)
			if name == "summary-only" {
				shot.PNG = nil
			}
			if name == "missing" {
				shot = nil
			}
			if name == "legacy" {
				finalURL = ""
			}
			_, err := s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status,rules_snapshot) VALUES('doc','doc','[]','{http}','completed','{}'); INSERT INTO tasks(id,run_id,type,payload,state,derived_key,attempt_no,accepted_attempt_no,completion_id) VALUES('parent','doc','http','{}','completed','parent',1,1,'done')`)
			if err != nil {
				t.Fatal(err)
			}
			response := webevidence.Response{URL: entry, Host: "fixture.test", ConnectIP: "127.0.0.1", StatusCode: 200, Completeness: "full"}
			evidence, _ := json.Marshal(map[string]any{"probe": webevidence.ProbeResult{Response: response}, "fingerprint": webevidence.MatchResult{Active: &webevidence.ActiveResult{Complete: true}}})
			base, _ := json.Marshal(Observation{Kind: "http", URL: entry, Target: "fixture.test", StatusCode: 200, HTTPProgress: &webevidence.EntryProgress{Complete: true}, WebScanOptions: options, Evidence: string(evidence)})
			_, err = s.db.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation) VALUES('source','doc','parent',1,0,0,$1)`, base)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.db.QueryRow(ctx, `SELECT observation FROM assets WHERE id='source'`).Scan(&base); err != nil {
				t.Fatal(err)
			}
			p := webevidence.BrowserAssignment{WebScanOptions: options, BrowserParent: webevidence.BrowserParentIdentity{TaskID: "parent", AttemptNo: 1, CompletionID: "done", ObservationID: "source", ObservationSHA256: webevidence.SHA256(base)}, BrowserURL: entry, BrowserConnectIP: "127.0.0.1", BrowserDeadline: time.Now().Add(time.Minute)}
			payload, _ := json.Marshal(map[string]any{"phase": "browser", "source_task_id": "parent", "source_attempt_no": 1, "source_completion_id": "done", "browser_parent": p.BrowserParent})
			_, err = s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,state,derived_key,attempt_no,accepted_attempt_no,completion_id) VALUES('child','doc','http',$1,'completed','child',1,1,'child-done')`, payload)
			if err != nil {
				t.Fatal(err)
			}
			b := webevidence.BrowserResult{ID: "result", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, Identity: webevidence.ExecutionIdentity{TaskID: "child", AttemptNo: 1}, Parent: p.BrowserParent, Engine: "fixture", FinalURL: finalURL, Screenshot: shot, WAF: &webevidence.WAFEvidence{URL: entry, Blocked: true, StatusCode: 403, Vendor: "Cloudflare"}}
			raw, _ := json.Marshal(map[string]any{"browser": b})
			item := Observation{Evidence: string(raw)}
			assignment, _ := json.Marshal(p)
			tx, err := s.db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if err = mergeBrowserObservation(ctx, tx, "child", 1, assignment, &item); err != nil {
				t.Fatal(err)
			}
			raw, _ = json.Marshal(item)
			_, err = tx.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation) VALUES('result','doc','child',1,0,0,$1)`, raw)
			if err != nil {
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			var listed struct {
				Items []Observation `json:"items"`
			}
			var detail Observation
			callAdminAPI(t, h, "GET", "/api/runs/doc/http", adminCookie, nil, 200, &listed)
			callAdminAPI(t, h, "GET", "/api/observations/result", adminCookie, nil, 200, &detail)
			if len(listed.Items) != 1 || !reflect.DeepEqual(listed.Items[0].Screenshot, detail.Screenshot) || detail.Coverage != "partial" {
				t.Fatal("list/detail screenshot mismatch", listed, detail)
			}
			durable := name == "captured" || name == "legacy"
			if durable != (detail.Screenshot.ID != "" && detail.Screenshot.SHA256 != "" && detail.Screenshot.Bytes > 0) || detail.Screenshot.URL != finalURL {
				t.Fatal("artifact or document identity lost", detail.Screenshot)
			}
			req := httptest.NewRequest("GET", "/api/observations/result/screenshot", nil)
			req.AddCookie(adminCookie)
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			want := 404
			if durable {
				want = 200
			}
			if out.Code != want {
				t.Fatal("artifact readability differs from metadata", out.Code, want)
			}
			if durable && webevidence.SHA256(out.Body.Bytes()) != detail.Screenshot.SHA256 {
				t.Fatal("served bytes differ from accepted metadata")
			}
			if name == "captured" && os.Getenv("BROWSER_DOCUMENT_EVIDENCE_DIR") != "" {
				raw, _ := json.MarshalIndent(detail, "", "  ")
				if err := os.WriteFile(filepath.Join(os.Getenv("BROWSER_DOCUMENT_EVIDENCE_DIR"), "persisted-document.json"), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var saved struct {
				Browser webevidence.BrowserResult `json:"browser"`
			}
			_ = json.Unmarshal([]byte(detail.Evidence), &saved)
			if saved.Browser.WAF == nil || !saved.Browser.WAF.Blocked || saved.Browser.FinalURL != finalURL {
				t.Fatal("merge lost WAF or document reason", saved)
			}
			t.Logf("list/detail agree: durable=%v image API=%d screenshot=%+v block=waf-blocked final_url=%q", durable, out.Code, detail.Screenshot, finalURL)
		})
	}
}

func TestRejectedWAFImageEvidence(t *testing.T) {
	data := []byte("invalid screenshot")
	shot := &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "complete", StopReason: "waf-blocked"}, PNG: data, SHA256: webevidence.SHA256(data), Width: 1280, Height: 720, MediaType: "image/webp"}
	metadata, err := storeBrowserScreenshot(context.Background(), nil, "", 1, webevidence.BrowserAssignment{}, shot)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("durable metadata=%+v indexed browser screenshot=%+v", metadata, shot)
	if metadata.SHA256 != "" || shot.SHA256 != "" || len(shot.PNG) != 0 || metadata.StopReason != "invalid-screenshot" {
		t.Fatal("invalid image accepted")
	}
	// Mirrors the envelope serialized by mergeBrowserObservation after storage.
	raw, _ := json.Marshal(map[string]any{"browser": webevidence.BrowserResult{WAF: &webevidence.WAFEvidence{URL: "https://fixture.test/", Blocked: true, Vendor: "Cloudflare"}, Screenshot: shot}})
	t.Logf("persisted evidence=%s", raw)
}
