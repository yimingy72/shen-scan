package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
)

// The first four cases retain the reviewer's API counterexamples and controls.
// All cases claim the original explicit entry and spend permits on its port.
// Public-form IPs satisfy intake; responses below are synthesized, never fetched.
func TestPostgresHTTPExplicitNavigationChain(t *testing.T) {
	for _, variant := range []string{"valid", "fake_implicit", "unlinked_final", "unlinked_middle", "multihop_resources", "missing_pre_upgrade_hop", "missing_post_upgrade_hop", "nonadjacent_hop", "resource_as_primary", "same_url_resource_as_primary", "forged_terminal_digest"} {
		t.Run(variant, func(t *testing.T) {
			s, h := newPolicyTestServer(t, "navigation_chain")
			ctx := context.Background()
			call := earlyEvidenceCaller(t, h)
			adminCall := earlyEvidenceAdminCaller(t, s, h)
			if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
				t.Fatal(err)
			}
			var worker struct {
				ID    string `json:"worker_id"`
				Token string `json:"worker_token"`
			}
			call("POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": "navigation", "hostname": "fixture", "session_id": "navigation"}, 200, &worker)
			input := "http://93.184.216.199:8080/start"
			var run Run
			adminCall("POST", "/api/runs", map[string]any{"name": variant, "targets": []string{input}, "modes": []string{"http"}}, 201, &run)
			var out struct {
				Task *Task `json:"task"`
			}
			call("POST", "/api/tasks/claim", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "navigation", "request_id": "claim", "types": []string{"http"}, "supports_web_scan_options": true, "web_evidence_profile": webevidence.Profile, "web_enrichment_profile": webevidence.EnrichmentProfile, "fingerprint_bundle_schema": fb.Schema, "supports_confirmed_stop": true, "supports_http_request_budget": true, "web_execution_profile": webevidence.FullProfile, "fingerprint_bundle": webevidence.FingerprintBundle}, 200, &out)
			if out.Task == nil {
				t.Fatal("missing full-profile claim")
			}
			task := out.Task
			var p fullHTTPPayload
			if err := json.Unmarshal(task.Payload, &p); err != nil || p.Progress == nil || p.Endpoints[0].URL != input {
				t.Fatal("invalid trusted assignment", err, string(task.Payload))
			}
			progress := *p.Progress
			probe := navigationChainFixture(input, variant)
			probe.Identity = webevidence.ExecutionIdentity{EntryURL: progress.EntryURL, RulesRef: progress.RulesRef, ManifestHash: progress.ManifestHash, SelectionProfileHash: progress.SelectionProfileHash, TaskID: task.ID, AttemptNo: task.AttemptNo, EntryID: p.Endpoints[0].WorkKey, Segment: progress.Segment}
			for i := 1; i <= probe.Requests; i++ {
				deadline := time.Now().Add(5 * time.Second)
				for {
					var permit httpPermitResponse
					call("POST", "/api/tasks/"+task.ID+"/http-permit", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "navigation", "attempt_no": task.AttemptNo, "request_id": fmt.Sprint(i), "connect_ip": "93.184.216.199", "host": "93.184.216.199", "port": 8080, "segment": progress.Segment}, 200, &permit)
					if permit.Granted {
						break
					}
					if permit.RetryAfterMS < 1 || permit.RetryAfterMS > 5000 || time.Now().After(deadline) {
						t.Fatal("permit not granted", permit)
					}
					time.Sleep(time.Duration(permit.RetryAfterMS) * time.Millisecond)
				}
			}
			progress.RequestsUsed = probe.Requests
			evidence, _ := json.Marshal(map[string]any{"probe": probe})
			item := Observation{WebScanOptions: p.WebScanOptions, Kind: "http", Target: "93.184.216.199", IP: "93.184.216.199", Port: 8080, URL: probe.Response.URL, WorkKey: p.Endpoints[0].WorkKey, StatusCode: 200, Outcome: "incomplete", Coverage: "partial", ExecutionProfile: webevidence.FullProfile, Evidence: string(evidence), HTTPProgress: &progress}
			raw, _ := json.Marshal(map[string]any{"worker_id": worker.ID, "session_id": "navigation", "attempt_no": task.AttemptNo, "batch_seq": 0, "items": []Observation{item}})
			req := httptest.NewRequest("POST", "/api/tasks/"+task.ID+"/batches", bytes.NewReader(raw))
			req.Header.Set("Authorization", "Bearer "+worker.Token)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			var assets, grants int
			if err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM assets WHERE task_id=$1), (payload->'http_progress'->>'requests_used')::int FROM tasks WHERE id=$1`, task.ID).Scan(&assets, &grants); err != nil {
				t.Fatal(err)
			}
			wantCode, wantAssets := 422, 0
			if variant == "valid" || variant == "multihop_resources" {
				wantCode, wantAssets = 200, 1
			}
			t.Logf("variant=%s code=%d assets=%d grants=%d final=%s response=%s", variant, rec.Code, assets, grants, probe.Response.URL, rec.Body.String())
			if rec.Code != wantCode || assets != wantAssets || grants != probe.Requests {
				t.Fatalf("got status/assets/grants %d/%d/%d want %d/%d/%d", rec.Code, assets, grants, wantCode, wantAssets, probe.Requests)
			}
		})
	}
}

func navigationChainFixture(input, variant string) webevidence.ProbeResult {
	landing := "https://93.184.216.199:8080/landing"
	response := webevidence.Response{URL: landing, ConnectIP: "93.184.216.199", StatusCode: 200, Completeness: "full"}
	first := webevidence.Response{URL: input, ConnectIP: response.ConnectIP, StatusCode: 302, Headers: http.Header{"Location": {landing}}}
	p := webevidence.ProbeResult{ID: "navigation", Protocol: webevidence.Protocol, Profile: webevidence.FullProfile, ExecutionProfile: webevidence.FullProfile, InputURL: input, Response: response, Attempts: []webevidence.Response{first, response}, Redirects: []webevidence.RedirectStep{{FromURL: input, ToURL: landing, StatusCode: 302, AttemptIndex: 0, Outcome: "followed"}}}
	switch variant {
	case "valid":
	case "fake_implicit":
		p.InputURL, p.Attempts, p.Redirects = landing, []webevidence.Response{response}, nil
	case "unlinked_final":
		p.Response.URL = "https://93.184.216.199:8080/unlinked"
		p.Attempts = append(p.Attempts, p.Response)
	case "unlinked_middle":
		middle := first
		middle.URL = "http://93.184.216.199:8080/unlinked"
		first.StatusCode, first.Headers = 200, nil
		p.Attempts = []webevidence.Response{first, middle, response}
		p.Redirects[0].FromURL, p.Redirects[0].AttemptIndex = middle.URL, 1
	default:
		// Three navigation redirects (relative before and after the upgrade),
		// followed by a separate favicon redirect chain and a repeated page URL.
		urls := []string{input, "http://93.184.216.199:8080/pre?x=1", "https://93.184.216.199:8080/secure", landing, "https://93.184.216.199:8080/favicon.ico", "https://93.184.216.199:8080/icon", landing}
		statuses := []int{302, 307, 303, 200, 302, 200, 200}
		locations := []string{"/pre?x=1", urls[2], "/landing", "", "/icon", "", ""}
		p.Attempts, p.Redirects = nil, nil
		for i, raw := range urls {
			r := webevidence.Response{URL: raw, ConnectIP: response.ConnectIP, StatusCode: statuses[i], ObservedAt: time.Unix(1700000000+int64(i), 0).UTC(), BodySHA256: webevidence.SHA256([]byte(fmt.Sprint(i)))}
			if locations[i] != "" {
				r.Headers = http.Header{"Location": {locations[i]}}
				p.Redirects = append(p.Redirects, webevidence.RedirectStep{FromURL: raw, ToURL: urls[i+1], StatusCode: statuses[i], AttemptIndex: i, Outcome: "followed"})
			}
			p.Attempts = append(p.Attempts, r)
		}
		p.Response, p.Icons = p.Attempts[3], []webevidence.Response{p.Attempts[5], p.Attempts[6]}
		switch variant {
		case "missing_pre_upgrade_hop":
			p.Redirects = p.Redirects[1:]
		case "missing_post_upgrade_hop":
			p.Redirects = append(p.Redirects[:2], p.Redirects[3:]...)
		case "nonadjacent_hop":
			p.Attempts = append(p.Attempts[:3], append([]webevidence.Response{p.Attempts[5]}, p.Attempts[3:]...)...)
		case "resource_as_primary":
			p.Response = p.Attempts[5]
		case "same_url_resource_as_primary":
			p.Response = p.Attempts[6]
		case "forged_terminal_digest":
			p.Response.BodySHA256 = p.Attempts[6].BodySHA256
		}
	}
	p.Requests = len(p.Attempts)
	return p
}

// The Agent integration test writes actual helper output after validation and
// normal evidence compaction. This optional bridge checks the receiving contract
// without inventing a second model of the helper's navigation/resource ordering.
func TestFullHTTPRealNavigationEvidence(t *testing.T) {
	dir := os.Getenv("TEST_FULL_NAVIGATION_EVIDENCE_DIR")
	if dir == "" {
		t.Skip("set TEST_FULL_NAVIGATION_EVIDENCE_DIR to Agent fixture output")
	}
	for _, variant := range []string{"multihop_resources", "same_url_favicon", "finite_revisit_200", "finite_revisit_302", "multihop_icon"} {
		t.Run(variant, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(dir, variant+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var item Observation
			if err = json.Unmarshal(raw, &item); err != nil {
				t.Fatal(err)
			}
			var envelope struct {
				Probe webevidence.ProbeResult `json:"probe"`
			}
			if err = json.Unmarshal([]byte(item.Evidence), &envelope); err != nil {
				t.Fatal(err)
			}
			input, err := url.Parse(envelope.Probe.InputURL)
			if err != nil || input.Hostname() != "127.0.0.1" {
				t.Fatal("fixture must be loopback", err)
			}
			ep := taskEndpoint{URL: input.String(), IP: "127.0.0.1"}
			if err = validateFullHTTPEvidence(ep, &item); err != nil {
				t.Fatal("real compacted helper response rejected", err)
			}
			t.Logf("real helper accepted: attempts=%d redirects=%d final=%s", len(envelope.Probe.Attempts), len(envelope.Probe.Redirects), item.URL)
		})
	}
}
