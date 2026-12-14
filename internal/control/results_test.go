package control

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestResultQueriesListPerformanceAndDetailFidelity(t *testing.T) {
	// Paginated HTTP list query must strip heavy packet/evidence fields.
	for _, field := range []string{"'request_raw'", "'response_raw'", "'body_excerpt'", "'headers'", "'evidence'", "'http_progress'"} {
		if !strings.Contains(httpResultPageQuery, "-"+field) {
			t.Fatalf("httpResultPageQuery missing heavy field projection strip %s", field)
		}
	}
	// Target list and overview alert queries must project observation once via jsonb_to_record
	// and must not perform repeated observation->... extractions or multiple assets scans.
	for _, tc := range []struct {
		name, query string
	}{
		{"targetResults", targetResults},
		{"targetResultWithAlertsPageQuery", targetResultWithAlertsPageQuery},
		{"runTargetAlertsQuery", runTargetAlertsQuery},
	} {
		if !strings.Contains(tc.query, "jsonb_to_record(a.observation)") {
			t.Fatalf("%s missing single jsonb_to_record(a.observation) projection", tc.name)
		}
		if strings.Contains(tc.query, "a.observation->") {
			t.Fatalf("%s performs direct a.observation-> JSONB extraction outside jsonb_to_record", tc.name)
		}
		if got := strings.Count(tc.query, "FROM assets a "); got != 1 {
			t.Fatalf("%s scans main assets %d times, want 1", tc.name, got)
		}
	}

	// Detail serialization must preserve full request_raw, response_raw (including
	// raw headers and >192KiB UTF-8 body), body_excerpt, and evidence.
	largeCN := strings.Repeat("应付职工薪酬", 40000) // ~720KB > 192KiB
	rawResp := "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n" + largeCN
	evidence := `{"probe":{"execution_profile":"web-full-v2","redirects":[{"from_url":"http://60.205.145.231/","to_url":"https://60.205.145.231/","status_code":301,"outcome":"followed","attempt_index":0}],"attempts":[{"url":"https://60.205.145.231/","status_code":200,"body":"5bqU5LuY6IGM5bel6Jaq6YWs","body_storage":"inline"}]}}`
	orig := Asset{
		ID:    "obs-1",
		RunID: "run-1",
		Observation: Observation{
			Kind:        "http",
			URL:         "https://60.205.145.231/",
			StatusCode:  200,
			RequestRaw:  "GET / HTTP/1.1\r\nHost: 60.205.145.231\r\n\r\n",
			ResponseRaw: rawResp,
			BodyExcerpt: largeCN[:12000],
			Evidence:    evidence,
		},
	}
	encoded, err := json.Marshal(orig)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Asset
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.RequestRaw != orig.RequestRaw || decoded.ResponseRaw != orig.ResponseRaw || decoded.BodyExcerpt != orig.BodyExcerpt || decoded.Evidence != orig.Evidence {
		t.Fatal("observation detail round-trip lost packet or evidence fields")
	}
}

func TestReadOnlyResultFacetsPostgres(t *testing.T) {
	s, handler := newPolicyTestServer(t, "result_facets")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	var run Run
	callAdminAPI(t, handler, "POST", "/api/runs", adminCookie, map[string]any{"name": "facets", "targets": []string{"facets.example.com"}, "modes": []string{"http"}}, 201, &run)
	var task string
	if err := s.db.QueryRow(ctx, `UPDATE tasks SET state='completed',attempt_no=2,accepted_attempt_no=2 WHERE run_id=$1 RETURNING id`, run.ID).Scan(&task); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		attempt := 2
		if i == 2 {
			attempt = 1
		} // A stale attempt must not enter any filtered count.
		raw, _ := json.Marshal(map[string]any{"kind": "http", "target": "facets.example.com", "url": fmt.Sprintf("https://facets.example.com/%d", i), "status_code": 403, "port": 443, "error": "request timeout", "technologies": []map[string]string{{"name": "Cloudflare"}}, "screenshot": map[string]any{"state": "partial", "id": "fixture-shot", "sha256": "fixture", "bytes": 100}, "response_raw": "heavy packet"})
		if _, err := s.db.Exec(ctx, `INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,target_key,observation) VALUES($1,$2,$3,$4,0,$5,'facets.example.com',$6)`, newID(), run.ID, task, attempt, i, raw); err != nil {
			t.Fatal(err)
		}
	}
	var page struct {
		Total int
		Items []map[string]any
	}
	path := "/api/runs/" + run.ID + "/http?code=4xx&screenshot=partial&waf=yes&error_kind=timeout&limit=1&offset=1"
	callAdminAPI(t, handler, "GET", path, adminCookie, nil, 200, &page)
	if page.Total != 2 || len(page.Items) != 1 || page.Items[0]["response_raw"] != nil {
		t.Fatalf("faceted page: %+v", page)
	}
	callAdminAPI(t, handler, "GET", "/api/runs/"+run.ID+"/http?code=200", adminCookie, nil, 200, &page)
	if page.Total != 0 {
		t.Fatal("status facet included a nonmatching response")
	}
	callAdminAPI(t, handler, "GET", "/api/runs/"+run.ID+"/results?q=443", adminCookie, nil, 200, &page)
	if page.Total != 1 {
		t.Fatal("target search did not find a port")
	}
	callAdminAPI(t, handler, "GET", "/api/runs/"+run.ID+"/ports?target=facets.example.com&q=ssh", adminCookie, nil, 200, &page)
	var overview struct {
		Stages []struct {
			Stage            string
			Total, Completed int
		}
		RecentFailures []any `json:"recent_failures"`
	}
	callAdminAPI(t, handler, "GET", "/api/runs/"+run.ID+"/overview", adminCookie, nil, 200, &overview)
	if len(overview.Stages) != 1 || overview.Stages[0].Stage != "http" || overview.Stages[0].Completed != 1 {
		t.Fatalf("overview: %+v", overview)
	}
}
