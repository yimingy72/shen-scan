package control

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

func TestPostgresHTTPFailureRetainsReasonAndNoDerivedWork(t *testing.T) {
	s, h := newPolicyTestServer(t, "http_failure")
	ctx := context.Background()
	call := earlyEvidenceCaller(t, h)
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}
	var worker struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	call("POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": "failure", "hostname": "fixture", "session_id": "session"}, 200, &worker)
	snapshot, _ := json.Marshal(ruleSnapshot{POC: []rulelib.Rule{testPOCRule("fixture-negative", nil)}})
	ep := taskEndpoint{IP: "93.184.216.97", URL: "http://93.184.216.97/", WorkKey: "failure"}
	payload, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{ep}, "web_execution_profile": webevidence.FullProfile, "fingerprint_bundle": webevidence.FingerprintBundle})
	if _, err := s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status,poc_enabled,rules_snapshot) VALUES('failure','failure','["93.184.216.97"]','{http}','running',true,$1)`, snapshot); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key) VALUES('failure','failure','http',$1,'failure','93.184.216.97');`, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO task_targets(task_id,target_key) VALUES('failure','93.184.216.97')`); err != nil {
		t.Fatal(err)
	}
	var claimed struct {
		Task *Task `json:"task"`
	}
	call("POST", "/api/tasks/claim", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "session", "request_id": "claim", "types": []string{"http"}, "supports_confirmed_stop": true, "supports_http_request_budget": true, "web_execution_profile": webevidence.FullProfile, "fingerprint_bundle": webevidence.FingerprintBundle}, 200, &claimed)
	if claimed.Task == nil {
		t.Fatal("missing HTTP task")
	}
	var p fullHTTPPayload
	if err := json.Unmarshal(claimed.Task.Payload, &p); err != nil || p.Progress == nil {
		t.Fatal(err, p)
	}
	call("POST", "/api/tasks/failure/http-permit", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "session", "attempt_no": 1, "request_id": "1", "connect_ip": ep.IP, "host": ep.IP, "port": 80, "segment": p.Progress.Segment}, 200, nil)
	p.Progress.RequestsUsed = 1
	obs := Observation{Kind: "http", Target: ep.IP, IP: ep.IP, URL: ep.URL, WorkKey: ep.WorkKey, Outcome: "error", Coverage: "incomplete", Error: "web helper: httpx runner: connect: connection refused", ExecutionProfile: webevidence.FullProfile, HTTPProgress: p.Progress}
	call("POST", "/api/tasks/failure/batches", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "session", "attempt_no": 1, "batch_seq": 0, "items": []Observation{obs}}, 200, nil)
	call("POST", "/api/tasks/failure/complete", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "session", "attempt_no": 1, "last_batch_seq": 0}, 200, nil)
	var outcome, coverage, observationCoverage, reason string
	var children, webHits int
	if err := s.db.QueryRow(ctx, `SELECT t.outcome,t.coverage,a.observation->>'coverage',a.observation->>'error',
 (SELECT count(*) FROM tasks WHERE run_id='failure' AND id<>'failure'),
 (SELECT count(*) FROM assets WHERE run_id='failure' AND COALESCE((observation->>'status_code')::int,0)>0)
 FROM tasks t JOIN assets a ON a.task_id=t.id WHERE t.id='failure'`).Scan(&outcome, &coverage, &observationCoverage, &reason, &children, &webHits); err != nil {
		t.Fatal(err)
	}
	if outcome != "incomplete" || coverage != "partial" || observationCoverage != "incomplete" || reason != obs.Error || children != 0 || webHits != 0 {
		t.Fatal("failure invented success or downstream work", outcome, coverage, reason, children, webHits)
	}
}

func TestFullHTTPUpgradeEvidenceContract(t *testing.T) {
	for _, tc := range []struct {
		name, input, final string
		mutate             func(*webevidence.ProbeResult)
		valid              bool
	}{
		{"default_ports", "http://192.0.2.99/start", "https://192.0.2.99/final", nil, true},
		{"same_port", "http://192.0.2.99:8080/start", "https://192.0.2.99:8080/final", nil, true},
		{"cross_host", "http://192.0.2.99/start", "https://192.0.2.98/final", nil, false},
		{"arbitrary_port", "http://192.0.2.99/start", "https://192.0.2.99:8443/final", nil, false},
		{"port_change_after_upgrade", "http://192.0.2.99/start", "https://192.0.2.99/final", func(p *webevidence.ProbeResult) {
			middle := webevidence.Response{URL: "https://192.0.2.99:80/secure", ConnectIP: "192.0.2.99", StatusCode: 302, Headers: http.Header{"Location": {p.Response.URL}}}
			p.Attempts[0].Headers.Set("Location", middle.URL)
			p.Attempts = []webevidence.Response{p.Attempts[0], middle, p.Response}
			p.Redirects[0].ToURL = middle.URL
			p.Redirects = append(p.Redirects, webevidence.RedirectStep{FromURL: middle.URL, ToURL: p.Response.URL, StatusCode: 302, AttemptIndex: 1, Outcome: "followed"})
			p.Requests = 3
		}, false},
		{"no_chain", "http://192.0.2.99/start", "https://192.0.2.99/final", func(p *webevidence.ProbeResult) { p.Redirects = nil }, false},
		{"forged_location", "http://192.0.2.99/start", "https://192.0.2.99/final", func(p *webevidence.ProbeResult) { p.Attempts[0].Headers.Set("Location", "https://elsewhere.example/") }, false},
		{"forged_index", "http://192.0.2.99/start", "https://192.0.2.99/final", func(p *webevidence.ProbeResult) { p.Redirects[0].AttemptIndex = 1 }, false},
		{"changed_ip", "http://192.0.2.99/start", "https://192.0.2.99/final", func(p *webevidence.ProbeResult) { p.Response.ConnectIP = "192.0.2.98" }, false},
		{"downgrade", "https://192.0.2.99/start", "http://192.0.2.99/final", nil, false},
		{"downgrade_after_upgrade", "http://192.0.2.99/start", "https://192.0.2.99/final", func(p *webevidence.ProbeResult) {
			p.Attempts = append(p.Attempts, webevidence.Response{URL: "http://192.0.2.99/back", ConnectIP: "192.0.2.99", StatusCode: 200})
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep := taskEndpoint{IP: "192.0.2.99", URL: tc.input, WorkKey: "entry"}
			response := webevidence.Response{URL: tc.final, ConnectIP: ep.IP, StatusCode: 200, Completeness: "full"}
			p := webevidence.ProbeResult{Protocol: webevidence.Protocol, Profile: webevidence.FullProfile, ExecutionProfile: webevidence.FullProfile, InputURL: tc.input, Response: response, Requests: 2,
				Attempts:  []webevidence.Response{{URL: tc.input, ConnectIP: ep.IP, StatusCode: 302, Headers: http.Header{"Location": {tc.final}}}, response},
				Redirects: []webevidence.RedirectStep{{FromURL: tc.input, ToURL: tc.final, StatusCode: 302, AttemptIndex: 0, Outcome: "followed"}}}
			if tc.mutate != nil {
				tc.mutate(&p)
			}
			evidence, _ := json.Marshal(map[string]any{"probe": p})
			item := Observation{Kind: "http", IP: ep.IP, Target: ep.IP, URL: tc.final, WorkKey: ep.WorkKey, StatusCode: 200, Coverage: "partial", Outcome: "incomplete", ExecutionProfile: webevidence.FullProfile, Evidence: string(evidence), HTTPProgress: &webevidence.EntryProgress{}}
			payload, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{ep}, "web_execution_profile": webevidence.FullProfile})
			_, err := observationTarget("http", payload, ep.IP, &item)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t error=%v", tc.valid, err)
			}
		})
	}
}

func TestFullHTTPImplicitProtocolConfirmation(t *testing.T) {
	for _, first := range []int{-1, 0, 400} {
		t.Run(fmt.Sprint("initial_status=", first), func(t *testing.T) {
			ep := taskEndpoint{IP: "192.0.2.99", Port: 8080}
			input, final := "http://192.0.2.99:8080/", "https://192.0.2.99:8080/"
			response := webevidence.Response{URL: final, ConnectIP: ep.IP, StatusCode: 200}
			p := webevidence.ProbeResult{InputURL: input, Protocol: webevidence.Protocol, Profile: webevidence.FullProfile, ExecutionProfile: webevidence.FullProfile, Response: response, Attempts: []webevidence.Response{response}, Requests: 1}
			if first >= 0 {
				previous := webevidence.Response{URL: input, ConnectIP: ep.IP, StatusCode: first}
				if first == 0 {
					previous.Error = "protocol mismatch"
				}
				p.Attempts = append([]webevidence.Response{previous}, p.Attempts...)
				p.Requests++
			}
			raw, _ := json.Marshal(map[string]any{"probe": p})
			obs := Observation{Kind: "http", URL: final, IP: ep.IP, ExecutionProfile: webevidence.FullProfile, Evidence: string(raw), Outcome: "incomplete", Coverage: "partial", HTTPProgress: &webevidence.EntryProgress{}}
			if err := validateFullHTTPEvidence(ep, &obs); err != nil {
				t.Fatal("valid implicit protocol confirmation rejected", err)
			}
			// An explicit HTTP URL requires its actual redirect chain.
			ep.URL = input
			if err := validateFullHTTPEvidence(ep, &obs); err == nil {
				t.Fatal("explicit URL accepted unproven upgrade")
			}
		})
	}
}

func TestFullHTTPImplicitFailedHTTPSBeforePlainHTTP(t *testing.T) {
	ep := taskEndpoint{IP: "192.0.2.99", Port: 9680}
	input := "http://192.0.2.99:9680/"
	failedTLS := webevidence.Response{URL: "https://192.0.2.99:9680/", ConnectIP: ep.IP, StatusCode: 0, Error: "tls failed"}
	plainResp := webevidence.Response{URL: input, ConnectIP: ep.IP, StatusCode: 200, Completeness: "full"}
	p := webevidence.ProbeResult{
		InputURL: input, Protocol: webevidence.Protocol, Profile: webevidence.FullProfile,
		ExecutionProfile: webevidence.FullProfile, Response: plainResp,
		Attempts: []webevidence.Response{failedTLS, plainResp}, Requests: 2,
	}
	if err := validateFullHTTPUpgrade(ep, &p); err != nil {
		t.Fatalf("failed HTTPS probe before plain HTTP fallback rejected: %v", err)
	}
	// Once HTTPS responds (StatusCode > 0), subsequent HTTP must still be rejected.
	okTLS := webevidence.Response{URL: "https://192.0.2.99:9680/", ConnectIP: ep.IP, StatusCode: 200, Completeness: "full"}
	p.Attempts = []webevidence.Response{okTLS, plainResp}
	if err := validateFullHTTPUpgrade(ep, &p); err == nil {
		t.Fatal("accepted HTTP fallback after successful HTTPS response")
	}
}

func TestWorkerHeartbeatAndQuotaJitterToleranceConstants(t *testing.T) {
	if WorkerHeartbeatTimeout < 90*time.Second {
		t.Fatalf("WorkerHeartbeatTimeout=%v too tight for control-plane swap jitter", WorkerHeartbeatTimeout)
	}
	if rateDuration < 90*time.Second || leaseDuration <= rateDuration {
		t.Fatalf("rateDuration=%v leaseDuration=%v unsafe for jitter tolerance", rateDuration, leaseDuration)
	}
}

func TestHTTPFullProgressBounds(t *testing.T) {
	reserved := webevidence.EntryProgress{MaxRequests: 2048}
	reserveHTTPFullSegment(&reserved, 1)
	reserveHTTPFullSegment(&reserved, 1)
	reserveHTTPFullSegment(&reserved, 2)
	reserveHTTPFullSegment(&reserved, 3)
	if reserved.ReservedRequests != 2048 || reserved.SegmentRequestLimit != 0 {
		t.Fatal("unknown request budget was refunded or reservation replayed")
	}
	p := webevidence.EntryProgress{Segment: 1, MaxSegments: 32, MaxRequests: 16384, RequestsUsed: 3, Deadline: time.Now().UTC(), CompletedRuleIDs: []string{"one"}, Matches: []webevidence.Match{{Name: "positive", Engine: "fingers"}}}
	n := p
	n.Segment = 2
	n.RequestsUsed = 5
	n.CompletedRuleIDs = []string{"one", "two"}
	n.RemainingRuleIDs = []string{"three"}
	if err := validateHTTPProgress(p, n); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*webevidence.EntryProgress){func(x *webevidence.EntryProgress) { x.Deadline = x.Deadline.Add(time.Second) }, func(x *webevidence.EntryProgress) { x.MaxRequests++ }, func(x *webevidence.EntryProgress) { x.Segment = 33 }, func(x *webevidence.EntryProgress) { x.CompletedRuleIDs = nil }, func(x *webevidence.EntryProgress) { x.RemainingRuleIDs = []string{"one"} }, func(x *webevidence.EntryProgress) { x.Complete = true }, func(x *webevidence.EntryProgress) { x.Matches = nil }} {
		bad := n
		change(&bad)
		if validateHTTPProgress(p, bad) == nil {
			t.Fatal("accepted reset or lost positive")
		}
	}
}

func TestPostgresHTTPFullCheckpointClaimBudgetAndFence(t *testing.T) {
	s, h := newPolicyTestServer(t, "http_full_v2")
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}
	var transcript bytes.Buffer
	sequence := 0
	call := func(label, method, path, token string, body any, want int) []byte {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "http://control.test"+path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		dump, _ := httputil.DumpRequest(r, true)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		rdump, _ := httputil.DumpResponse(w.Result(), true)
		sequence++
		fmt.Fprintf(&transcript, "\n### %02d %s\n\n```http\n%s\n%s\n```\n", sequence, label, dump, rdump)
		if w.Code != want {
			t.Fatalf("%s got %d want %d: %s", label, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	t.Cleanup(func() {
		if dir := os.Getenv("HTTP_FULL_EVIDENCE_DIR"); dir != "" {
			_ = os.MkdirAll(dir, 0700)
			_ = os.WriteFile(filepath.Join(dir, "http-full-checkpoints-complete-http.md"), transcript.Bytes(), 0600)
		}
	})
	var worker struct {
		ID    string `json:"worker_id"`
		Token string `json:"worker_token"`
	}
	_ = json.Unmarshal(call("register", "POST", "/api/workers/register", "join-policy", map[string]any{"instance_id": "http-full", "hostname": "local", "session_id": "full-session", "spec": map[string]int{"http_ownership_version": 1}}, 200), &worker)
	_, packageBytes := fingerprintStorageFixture(t, strings.Repeat("b", 40))
	packageDigest := fb.Digest(packageBytes)
	packageValue, err := fb.Decode(packageBytes)
	if err != nil {
		t.Fatal(err)
	}
	packageManifest, err := packageValue.ManifestHash()
	if err != nil {
		t.Fatal(err)
	}
	ep := taskEndpoint{IP: "93.184.216.99", URL: "http://93.184.216.99/start", WorkKey: "stable-entry"}
	payload, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{ep}, "fingerprint_bundle": packageDigest, "fingerprint_bundle_schema": fb.Schema, "web_profile": webevidence.Profile, "web_enrichment_profile": webevidence.EnrichmentProfile, "web_execution_profile": webevidence.FullProfile})
	if _, err := s.db.Exec(ctx, `INSERT INTO fingerprint_bundles(digest,source_revision,engine_revision,package,stats,source_notice,manifest_hash)VALUES($1,$2,$3,$4,'{}','local scheduler fixture',$5)`, packageDigest, strings.Repeat("b", 40), fb.EngineRevision, packageBytes, packageManifest); err != nil {
		t.Fatal(err)
	}
	snapshot, _ := json.Marshal(ruleSnapshot{FingerprintBundle: packageDigest, FingerprintBundleSchema: fb.Schema, WebExecutionProfile: webevidence.FullProfile, WebProfile: webevidence.Profile, WebEnrichmentProfile: webevidence.EnrichmentProfile})
	_, err = s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status,rules_snapshot)VALUES('full-run','full','["93.184.216.99"]','{http}','running',$1);`, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key)VALUES('full-task','full-run','http',$1,'full-entry','93.184.216.99')`, payload)
	if err != nil {
		t.Fatal(err)
	}
	claim := func(id, profile string) *Task {
		var out struct {
			Task *Task `json:"task"`
		}
		_ = json.Unmarshal(call("claim-"+id, "POST", "/api/tasks/claim", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "full-session", "request_id": id, "types": []string{"http"}, "supports_confirmed_stop": true, "supports_http_request_budget": true, "web_evidence_profile": webevidence.Profile, "web_enrichment_profile": webevidence.EnrichmentProfile, "web_execution_profile": profile, "fingerprint_bundle_schema": fb.Schema, "fingerprint_bundle": webevidence.FingerprintBundle}, 200), &out)
		return out.Task
	}
	if claim("old-profile", "") != nil {
		t.Fatal("legacy capability claimed full work")
	}
	task := claim("full-profile", webevidence.FullProfile)
	if task == nil {
		t.Fatal("full capable worker got no task")
	}
	var config fullHTTPPayload
	if json.Unmarshal(task.Payload, &config) != nil || config.Progress == nil {
		t.Fatal("missing authoritative progress")
	}
	initial := *config.Progress
	initial.MaxRequests = 2048
	bounded, _ := json.Marshal(initial)
	if _, err = s.db.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{http_progress}',$1::jsonb) WHERE id='full-task'`, bounded); err != nil {
		t.Fatal(err)
	}
	responsePort := 80
	permit := func(seq, segment int, want int) {
		// This offline progress fixture opens no target sockets. Negotiate rate
		// prefetch explicitly rather than creating an unknown legacy executor.
		// startWebProbeAdmission bills permitted upgrades against the assigned
		// base port, retaining the central task binding and IP rate bucket.
		call("permit", "POST", "/api/tasks/full-task/http-permit", worker.Token, map[string]any{"ownership_version": 1, "worker_id": worker.ID, "session_id": "full-session", "attempt_no": task.AttemptNo, "request_id": fmt.Sprint(seq), "connect_ip": ep.IP, "host": ep.IP, "port": 80, "segment": segment}, want)
	}
	permit(1, 1, 200)
	// Build a real complete normalized request/response sample; the test exercises
	// acceptance and resume semantics without touching a target outside this fixture.
	response := webevidence.Response{URL: ep.URL, ConnectIP: ep.IP, Host: ep.IP, StatusCode: 200, Completeness: "full", RequestRaw: "GET /start HTTP/1.1\r\nHost: 93.184.216.99\r\n\r\n", HeaderRaw: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", Body: []byte("ok"), DecodedBytes: 2, BodySHA256: webevidence.SHA256([]byte("ok"))}
	upgrade := false
	checkpoint := func(p webevidence.EntryProgress) Observation {
		identity := webevidence.ExecutionIdentity{EntryURL: p.EntryURL, RulesRef: p.RulesRef, ManifestHash: p.ManifestHash, SelectionProfileHash: p.SelectionProfileHash, TaskID: task.ID, AttemptNo: task.AttemptNo, EntryID: ep.WorkKey, Segment: p.Segment}
		probe := webevidence.ProbeResult{ID: "probe", Protocol: webevidence.Protocol, Profile: webevidence.FullProfile, ExecutionProfile: webevidence.FullProfile, Identity: identity, InputURL: ep.URL, Response: response, Attempts: []webevidence.Response{response}, Requests: 1}
		if upgrade {
			probe.Requests = 2
			probe.Attempts = []webevidence.Response{{URL: ep.URL, ConnectIP: ep.IP, StatusCode: 302, Headers: http.Header{"Location": {response.URL}}}, response}
			probe.Redirects = []webevidence.RedirectStep{{FromURL: ep.URL, ToURL: response.URL, StatusCode: 302, AttemptIndex: 0, Outcome: "followed"}}
		}
		match := webevidence.MatchResult{ID: "match", Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile, Identity: identity, Bundle: packageDigest, Active: &webevidence.ActiveResult{Complete: p.Complete, CompletedRuleIDs: p.CompletedRuleIDs, RemainingRuleIDs: p.RemainingRuleIDs}}
		e, _ := json.Marshal(map[string]any{"probe": probe, "fingerprint": match})
		coverage, outcome := "partial", "incomplete"
		if p.Complete {
			coverage, outcome = "complete", "identified"
		}
		return Observation{Technologies: []Technology{{Name: "preserved-positive", RuleID: "source-one", RuleIDs: []string{"source-one", "source-two"}}}, Kind: "http", Target: ep.IP, IP: ep.IP, Port: responsePort, URL: response.URL, WorkKey: ep.WorkKey, StatusCode: 200, Coverage: coverage, Outcome: outcome, ExecutionProfile: webevidence.FullProfile, Evidence: string(e), HTTPProgress: &p}
	}
	batch := func(seq int, o Observation, want int) {
		call("checkpoint", "POST", "/api/tasks/full-task/batches", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "full-session", "attempt_no": task.AttemptNo, "batch_seq": seq, "items": []Observation{o}}, want)
	}
	p := initial
	p.Segment = 1
	p.RequestsUsed = 1
	p.CompletedRuleIDs = []string{"rule-one"}
	p.RemainingRuleIDs = []string{"rule-two"}
	p.Matches = []webevidence.Match{{Name: "preserved-positive", Engine: "fingers"}}
	batch(0, checkpoint(p), 200)
	batch(0, checkpoint(p), 200)
	var used, count int
	if err = s.db.QueryRow(ctx, `SELECT (payload->'http_progress'->>'requests_used')::int FROM tasks WHERE id='full-task'`).Scan(&used); err != nil || used != 1 {
		t.Fatalf("budget reset: %d %v", used, err)
	}
	oldAttempt := task.AttemptNo
	call("confirmed-stop-for-resume", "POST", "/api/tasks/full-task/release", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "full-session", "attempt_no": oldAttempt, "reason": "fixture restart", "retryable": true, "stopped": true}, 200)
	task = claim("resume", webevidence.FullProfile)
	if task == nil || task.AttemptNo != oldAttempt+1 {
		t.Fatal("resume did not advance execution fence")
	}
	var resumed fullHTTPPayload
	if json.Unmarshal(task.Payload, &resumed) != nil || resumed.Progress == nil || !resumed.Progress.Deadline.Equal(initial.Deadline) || resumed.Progress.RequestsUsed != 1 || resumed.Progress.ReservedRequests != 2048 || resumed.Progress.Segment != 2 || len(resumed.Progress.CompletedRuleIDs) != 1 {
		t.Fatalf("resume reset progress: %+v", resumed.Progress)
	}
	call("stale-old-attempt", "POST", "/api/tasks/full-task/batches", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "full-session", "attempt_no": oldAttempt, "batch_seq": 1, "items": []Observation{checkpoint(p)}}, 409)
	// A newer template segment replaces the current entry asset, preserving prior
	// completed IDs and positive evidence in its accepted checkpoint.
	time.Sleep(110 * time.Millisecond)
	permit(2, 2, 200)
	time.Sleep(110 * time.Millisecond)
	responsePort = 443
	permit(3, 2, 200)
	upgrade, response.URL = true, "https://93.184.216.99/final"
	p.Segment = 2
	p.RequestsUsed = 3
	p.CompletedRuleIDs = []string{"rule-one", "rule-two"}
	p.RemainingRuleIDs = nil
	p.Complete = true
	// The existing Agent admission contract grants this pinned-host upgrade;
	// result intake must accept its original input and actual redirect evidence.
	// A missing chain must still roll back without overwriting the prior asset.
	bad := checkpoint(p)
	var unbound map[string]json.RawMessage
	_ = json.Unmarshal([]byte(bad.Evidence), &unbound)
	var badProbe webevidence.ProbeResult
	_ = json.Unmarshal(unbound["probe"], &badProbe)
	badProbe.Redirects = nil
	unbound["probe"], _ = json.Marshal(badProbe)
	badRaw, _ := json.Marshal(unbound)
	bad.Evidence = string(badRaw)
	batch(0, bad, 422)
	batch(0, checkpoint(p), 200)
	permit(4, 3, 409)
	if err = s.db.QueryRow(ctx, `SELECT count(*) FROM assets WHERE task_id='full-task'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("segmentation duplicated asset: %d %v", count, err)
	}
	var sourceIDs []string
	if err = s.db.QueryRow(ctx, `SELECT ARRAY(SELECT jsonb_array_elements_text(observation->'technologies'->0->'rule_ids')) FROM assets WHERE task_id='full-task'`).Scan(&sourceIDs); err != nil || len(sourceIDs) != 2 {
		t.Fatalf("ingestion lost merged source IDs: %v %v", sourceIDs, err)
	}
	if _, err = s.db.Exec(ctx, `UPDATE runs SET status='paused' WHERE id='full-run'`); err != nil {
		t.Fatal(err)
	}
	call("paused-completion-fenced", "POST", "/api/tasks/full-task/complete", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "full-session", "attempt_no": task.AttemptNo, "last_batch_seq": 0}, 409)
	if _, err = s.db.Exec(ctx, `UPDATE runs SET status='running' WHERE id='full-run'`); err != nil {
		t.Fatal(err)
	}
	call("complete", "POST", "/api/tasks/full-task/complete", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "full-session", "attempt_no": task.AttemptNo, "last_batch_seq": 0}, 200)
	call("stale-attempt-batch", "POST", "/api/tasks/full-task/batches", worker.Token, map[string]any{"worker_id": worker.ID, "session_id": "full-session", "attempt_no": task.AttemptNo + 1, "batch_seq": 2, "items": []Observation{checkpoint(p)}}, 409)
	permit(4, 2, 409)
	legacy, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{{IP: "93.184.216.98", URL: "http://93.184.216.98/", WorkKey: "legacy"}}, "fingerprint_bundle": strings.Repeat("b", 64), "fingerprint_bundle_schema": fb.LegacySchema, "web_profile": webevidence.Profile, "web_enrichment_profile": webevidence.EnrichmentProfile})
	if _, err = s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status)VALUES('legacy-run','legacy','[]','{http}','running');`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key)VALUES('legacy-task','legacy-run','http',$1,'legacy-entry','93.184.216.98')`, legacy); err != nil {
		t.Fatal(err)
	}
	if task = claim("legacy-v1-compatible", webevidence.FullProfile); task == nil || task.ID != "legacy-task" {
		t.Fatal("v2 Agent cannot claim legacy v1 schema")
	}
	t.Logf("PASS full capability claim fence, fixed deadline, cumulative grants=%d, checkpoint replay, one entry asset=%d, paused/stale fences, completion receipt", p.RequestsUsed, count)
}

func TestReconcileFullHTTPObservationNoProgress(t *testing.T) {
	ep := taskEndpoint{IP: "192.0.2.50", URL: "http://192.0.2.50/", WorkKey: "entry"}
	payload, _ := json.Marshal(map[string]any{"endpoints": []taskEndpoint{ep}, "web_scan_options": webevidence.WebScanOptions{Passive: true, Active: true}})
	resp := webevidence.Response{URL: ep.URL, ConnectIP: ep.IP, Host: ep.IP, StatusCode: 200, Completeness: "full"}
	probe := webevidence.ProbeResult{Protocol: webevidence.Protocol, Profile: webevidence.FullProfile, ExecutionProfile: webevidence.FullProfile, InputURL: ep.URL, Response: resp, Requests: 1}

	// Case 1: no_progress with zero remaining rules promotes to complete/identified.
	ev1, _ := json.Marshal(map[string]any{
		"probe":       probe,
		"fingerprint": webevidence.MatchResult{Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile, Active: &webevidence.ActiveResult{Complete: false, StopReason: "no_progress", CompletedRuleIDs: []string{"r1"}}},
	})
	obs1 := Observation{
		Kind: "http", IP: ep.IP, Target: ep.IP, URL: ep.URL, WorkKey: ep.WorkKey, StatusCode: 200,
		Technologies: []Technology{{Name: "Nginx"}}, Outcome: "incomplete", Coverage: "partial",
		ExecutionProfile: webevidence.FullProfile, Evidence: string(ev1),
		HTTPProgress: &webevidence.EntryProgress{Complete: false, StopReason: "no_progress", CompletedRuleIDs: []string{"r1"}},
	}
	reconcileFullHTTPObservation(payload, &obs1)
	if !obs1.HTTPProgress.Complete || obs1.HTTPProgress.StopReason != "" || obs1.Coverage != "complete" || obs1.Outcome != "identified" {
		t.Fatalf("unexpected Case 1 reconciliation: %+v progress=%+v", obs1, obs1.HTTPProgress)
	}
	if err := validateFullHTTPEvidence(ep, &obs1); err != nil {
		t.Fatalf("Case 1 failed validateFullHTTPEvidence: %v", err)
	}

	// Case 2: no_progress with remaining rules keeps HTTPProgress.Complete=false and Coverage=partial, but sets Outcome=processed/identified.
	ev2, _ := json.Marshal(map[string]any{
		"probe":       probe,
		"fingerprint": webevidence.MatchResult{Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile, Active: &webevidence.ActiveResult{Complete: false, StopReason: "no_progress", CompletedRuleIDs: []string{"r1"}, RemainingRuleIDs: []string{"r2"}}},
	})
	obs2 := Observation{
		Kind: "http", IP: ep.IP, Target: ep.IP, URL: ep.URL, WorkKey: ep.WorkKey, StatusCode: 200,
		Outcome: "incomplete", Coverage: "partial",
		ExecutionProfile: webevidence.FullProfile, Evidence: string(ev2),
		HTTPProgress: &webevidence.EntryProgress{Complete: false, StopReason: "no_progress", CompletedRuleIDs: []string{"r1"}, RemainingRuleIDs: []string{"r2"}},
	}
	reconcileFullHTTPObservation(payload, &obs2)
	if obs2.HTTPProgress.Complete || obs2.Coverage != "partial" || obs2.Outcome != "processed" {
		t.Fatalf("unexpected Case 2 reconciliation: outcome=%s coverage=%s progress=%+v", obs2.Outcome, obs2.Coverage, obs2.HTTPProgress)
	}
	if err := validateFullHTTPEvidence(ep, &obs2); err != nil {
		t.Fatalf("Case 2 failed validateFullHTTPEvidence: %v", err)
	}
}
