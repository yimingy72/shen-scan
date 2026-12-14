package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scanplatform/internal/webevidence"
)

func TestPostgresWAFCompactedBodyIdentity(t *testing.T) {
	fixtures := map[string]Observation{}
	if file := os.Getenv("WAF_PARENT_FIXTURES"); file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var captured []Observation
		if err = json.Unmarshal(raw, &captured); err != nil {
			t.Fatal(err)
		}
		for _, parent := range captured {
			fixtures[parent.WorkKey] = parent
		}
		if len(fixtures) != 3 {
			t.Fatal("actual Agent fixtures missing", len(fixtures))
		}
		t.Log("loading actual Agent webProbeObservation/fullWebObservation/compactProbe output")
	} else {
		// Ordinary PG-only runs still exercise the wire shape; the locked review
		// runner supplies the actual Agent-generated records above.
		for _, tc := range []struct{ name, body string }{
			{"long-json", `{"error":"blocked","padding":"` + strings.Repeat("x", 160<<10) + `"}`},
			{"small-json", `{"error":"blocked"}`}, {"empty", ""},
		} {
			r := webevidence.Response{URL: "https://fixture.test/", Host: "fixture.test", ConnectIP: "127.0.0.1", StatusCode: 403, Headers: http.Header{"Content-Type": {"application/json"}, "Cf-Mitigated": {"challenge"}}, BodyStorage: "hash_only", BodySHA256: webevidence.SHA256([]byte(tc.body)), DecodedBytes: len(tc.body), Completeness: "full"}
			evidence, _ := json.Marshal(map[string]any{"probe": webevidence.ProbeResult{Response: r}, "fingerprint": webevidence.MatchResult{Active: &webevidence.ActiveResult{Complete: true}}})
			fixtures[tc.name] = Observation{Kind: "http", URL: r.URL, Target: "fixture.test", StatusCode: 403, BodyExcerpt: tc.body[:min(len(tc.body), 128<<10)], WebScanOptions: &webevidence.WebScanOptions{Screenshot: true}, HTTPProgress: &webevidence.EntryProgress{Complete: true}, Evidence: string(evidence)}
		}
	}
	for _, tc := range []struct {
		name, source, storage string
		preview               int
		dom                   bool
	}{
		{"long-json", "long-json", "hash_only", 0, false},
		{"small-json", "small-json", "inline", 19, false},
		{"empty", "empty", "inline", 0, false},
		{"missing-bytes", "small-json", "hash_only", 0, false},
		{"short-excerpt", "long-json", "hash_only", 0, false},
		{"missing-hash", "small-json", "unknown", 0, false},
		{"invalid-hash", "long-json", "unknown", 0, false},
		{"missing-metadata", "empty", "unknown", 0, false},
		{"stored-prefix", "long-json", "prefix", 64 << 10, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := fixtures[tc.source]
			var envelope struct {
				Probe       webevidence.ProbeResult `json:"probe"`
				Fingerprint webevidence.MatchResult `json:"fingerprint"`
			}
			if err := json.Unmarshal([]byte(parent.Evidence), &envelope); err != nil {
				t.Fatal(err)
			}
			r := &envelope.Probe.Response
			switch tc.name {
			case "missing-bytes":
				parent.BodyExcerpt = ""
			case "short-excerpt":
				parent.BodyExcerpt = parent.BodyExcerpt[:32]
			case "missing-hash", "missing-metadata":
				r.BodySHA256 = ""
				parent.ContentSHA256 = ""
			case "invalid-hash":
				r.BodySHA256 = "invalid"
				parent.ContentSHA256 = ""
			case "stored-prefix":
				r.Body = []byte(parent.BodyExcerpt)
				r.BodyStorage = "prefix"
			}
			if tc.name == "long-json" && (r.DecodedBytes != 163872 || len(parent.BodyExcerpt) != 128<<10 || len(r.Body) != 0 || r.BodyStorage != "hash_only" || r.BodySHA256 != "1816d0913f08c3451c2117947de42d355c1630092d868922fdae0e8b4f398c3d") {
				t.Fatal("review body or actual compressed shape changed")
			}
			raw, _ := json.Marshal(envelope)
			parent.Evidence = string(raw)
			excerpt := parent.BodyExcerpt
			s, h := newPolicyTestServer(t, "waf_body_identity")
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
			raw, _ = json.Marshal(parent)
			_, err = tx.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation) VALUES('asset','review','parent',1,0,0,$1)`, raw)
			if err != nil {
				t.Fatal(err)
			}
			payload, _ := json.Marshal(webevidence.BrowserAssignment{WebBrowserProfile: webevidence.BrowserProfile, WebScanOptions: parent.WebScanOptions})
			if err = deriveBrowserTasks(ctx, tx, "parent", "review", 1, "done", payload); err != nil {
				t.Fatal(err)
			}
			var children int
			if err = tx.QueryRow(ctx, `SELECT count(*) FROM tasks WHERE payload->>'phase'='browser'`).Scan(&children); err != nil || children != 0 {
				t.Fatal("unexpected recollection", children, err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			var detail Observation
			callAdminAPI(t, h, "GET", "/api/observations/asset", adminCookie, nil, 200, &detail)
			var saved struct {
				Probe   webevidence.ProbeResult   `json:"probe"`
				Browser webevidence.BrowserResult `json:"browser"`
			}
			if err = json.Unmarshal([]byte(detail.Evidence), &saved); err != nil {
				t.Fatal(err)
			}
			w := saved.Browser.WAF
			wantDigest := r.BodySHA256
			if tc.name == "invalid-hash" {
				wantDigest = ""
			}
			if w == nil || !w.Blocked || w.StatusCode != 403 || w.ResponseSHA256 != wantDigest || w.ResponseBodyStorage != tc.storage || len(w.ResponseHTML) != tc.preview || saved.Probe.Response.BodySHA256 != r.BodySHA256 || saved.Probe.Response.DecodedBytes != r.DecodedBytes {
				t.Fatalf("parent/child response identity mismatch: parent=%s bytes=%d waf=%+v", r.BodySHA256, r.DecodedBytes, w)
			}
			if tc.dom {
				if w.DOMSource != "response-html" || w.DOMSHA256 != r.BodySHA256 || w.DOM != excerpt {
					t.Fatal("full observed body identity lost", w)
				}
			} else if w.DOM != "" || w.DOMSHA256 != "" || w.DOMSource != "" || w.DOMTruncated {
				t.Fatal("unobserved DOM claimed", w)
			}
			if tc.storage == "prefix" && (!w.ResponseTruncated || !bytes.Equal(w.ResponseHTML, []byte(excerpt)[:tc.preview])) {
				t.Fatal("partial preview claimed as complete", w)
			}
			if detail.BodyExcerpt != excerpt || detail.Coverage != "partial" || detail.Outcome != "incomplete" || detail.StatusCode != 403 || detail.Browser.StopReason != "waf-blocked" || detail.Screenshot.State != "not_applicable" || saved.Browser.StopReason != "waf-blocked" {
				t.Fatal("body retention, coverage or block reason changed")
			}
			var listed struct {
				Items []Observation `json:"items"`
			}
			callAdminAPI(t, h, "GET", "/api/runs/review/http", adminCookie, nil, 200, &listed)
			if len(listed.Items) != 1 || listed.Items[0].Coverage != "partial" || listed.Items[0].StatusCode != 403 || listed.Items[0].Browser.StopReason != "waf-blocked" {
				t.Fatal("list lost block status")
			}
			t.Logf("committed/read parent_sha=%s WAF_sha=%s decoded_bytes=%d excerpt_bytes=%d preview_bytes=%d storage=%s DOMsource=%q coverage=partial outcome=incomplete block=waf-blocked children=0", r.BodySHA256, w.ResponseSHA256, r.DecodedBytes, len(excerpt), len(w.ResponseHTML), w.ResponseBodyStorage, w.DOMSource)
			if dir := os.Getenv("WAF_BODY_RESULT_DIR"); dir != "" {
				raw, _ := json.MarshalIndent(map[string]any{"parent_sha256": saved.Probe.Response.BodySHA256, "decoded_bytes": saved.Probe.Response.DecodedBytes, "excerpt_bytes": len(detail.BodyExcerpt), "waf": w, "coverage": detail.Coverage, "outcome": detail.Outcome, "block_reason": detail.Browser.StopReason, "children": children}, "", "  ")
				if err = os.WriteFile(filepath.Join(dir, tc.name+".json"), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
