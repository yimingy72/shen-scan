package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

func TestFullWebAdmissionUsesConfiguredCumulativeBound(t *testing.T) {
	base, _ := url.Parse("http://fixture.example:8080/")
	budget := &webEntryBudget{used: 7, maximum: 12}
	endpoint, token, closeAdmission, err := startWebAdmissionLimited(context.Background(), "full-entry", "192.0.2.1", base, false, &webAdmissionLimit{entry: budget, maxRequests: 12})
	if err != nil {
		t.Fatal(err)
	}
	defer closeAdmission()
	for n := 1; n <= 6; n++ {
		body := []byte(fmt.Sprintf(`{"id":"full-entry","url":"http://fixture.example:8080/path/%d","request_seq":%d}`, n, n))
		req, _ := http.NewRequest("POST", endpoint, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		want := 200
		if n == 6 {
			want = 429
		}
		if response.StatusCode != want {
			t.Fatalf("request %d got %d want %d", n, response.StatusCode, want)
		}
	}
	if budget.count() != 12 {
		t.Fatalf("budget not cumulative: %d", budget.count())
	}
}
func TestFullWebIdentityAndCoverage(t *testing.T) {
	response := webevidence.Response{URL: "https://logical.example/", ConnectIP: "192.0.2.1", StatusCode: 200, Completeness: "full", Body: []byte("ok"), DecodedBytes: 2, BodySHA256: webevidence.SHA256([]byte("ok"))}
	identity := webevidence.ExecutionIdentity{TaskID: "task", AttemptNo: 2, EntryID: "entry", Segment: 1}
	input := webevidence.ProbeRequest{ID: "id", Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile, Identity: identity, URL: response.URL, ConnectIP: response.ConnectIP, MaxRequests: 16, CFFSHA256: webevidence.SHA256(nil)}
	result := webevidence.ProbeResult{ID: input.ID, Protocol: input.Protocol, Profile: webevidence.FullProfile, ExecutionProfile: webevidence.FullProfile, Identity: identity, Response: response, Requests: 12, CFFSHA256: input.CFFSHA256}
	if err := validateFullWebResult(input, result); err != nil {
		t.Fatal(err)
	}
	result.Identity.AttemptNo--
	if validateFullWebResult(input, result) == nil {
		t.Fatal("accepted stale helper attempt")
	}
	result.Identity = identity
	result.Icons = []webevidence.Response{{URL: "https://foreign.example/favicon.ico", ConnectIP: response.ConnectIP}}
	if validateFullWebResult(input, result) == nil {
		t.Fatal("accepted foreign favicon")
	}
	result.Icons = nil
	progress := webevidence.EntryProgress{MaxRequests: 16384, MaxSegments: 32, Deadline: time.Now(), Matches: []webevidence.Match{{Name: "prior-positive", Engine: "fingers"}}}
	obs := fullWebObservation(Observation{Kind: "http", Coverage: "complete"}, result, webevidence.MatchResult{}, httpPayload{}, progress)
	if obs.Coverage != "partial" || obs.Outcome != "incomplete" || len(obs.Technologies) != 1 {
		t.Fatalf("unfinished execution lost positive or claimed coverage: %+v", obs)
	}
}

func TestCandidateTechnologyPromotesOnlyWithConfirmedEvidence(t *testing.T) {
	candidate := Technology{Name: "rdp", Version: "untrusted-version", Candidate: true, CandidateReason: "bare feature substring", RuleID: "goby:rdp", Evidence: "Goby feature rdp matches WordPress substring"}
	confirmed := Technology{Name: "RDP", RuleID: "native:rdp-handshake", Evidence: "confirmed RDP protocol response"}
	for _, group := range [][]Technology{{candidate, confirmed}, {confirmed, candidate}} {
		merged := mergeTechnologies(group)
		if len(merged) != 1 || merged[0].Candidate || merged[0].CandidateReason != "" || merged[0].Version != "" || !strings.Contains(merged[0].Evidence, candidate.Evidence) || !strings.Contains(merged[0].Evidence, confirmed.Evidence) {
			t.Fatalf("confirmed promotion lost quality/evidence: %+v", merged)
		}
	}
	only := mergeTechnologies([]Technology{candidate, candidate})
	if len(only) != 1 || !only[0].Candidate || only[0].Evidence != candidate.Evidence {
		t.Fatalf("candidate promoted without confirmation: %+v", only)
	}
	native := mergeFullMatches([]webevidence.Match{{Name: "rdp", Engine: "goby", Candidate: true, Evidence: json.RawMessage(`{"feature":"rdp"}`)}}, []webevidence.Match{{Name: "rdp", Engine: "goby", Evidence: json.RawMessage(`{"confirmed":true}`)}})
	if len(native) != 2 || !native[0].Candidate || native[1].Candidate {
		t.Fatalf("native source evidence was collapsed: %+v", native)
	}
}

func TestFullWebControlledHTTPSUpgradeValidationAndAdmission(t *testing.T) {
	identity := webevidence.ExecutionIdentity{TaskID: "task", AttemptNo: 1, EntryID: "entry", Segment: 1}
	input := webevidence.ProbeRequest{
		ID:               "upgrade-id",
		Protocol:         webevidence.Protocol,
		ExecutionProfile: webevidence.FullProfile,
		Identity:         identity,
		URL:              "http://60.205.145.231/",
		ConnectIP:        "60.205.145.231",
		MaxRequests:      16,
		CFFSHA256:        webevidence.SHA256(nil),
	}
	first := webevidence.Response{
		URL:          "http://60.205.145.231/",
		ConnectIP:    "60.205.145.231",
		StatusCode:   301,
		Completeness: "full",
		Body:         []byte("redirect"),
		DecodedBytes: 8,
		BodySHA256:   webevidence.SHA256([]byte("redirect")),
	}
	upgraded := webevidence.Response{
		URL:          "https://60.205.145.231/login",
		ConnectIP:    "60.205.145.231",
		StatusCode:   200,
		Completeness: "full",
		Body:         []byte("ok"),
		DecodedBytes: 2,
		BodySHA256:   webevidence.SHA256([]byte("ok")),
	}
	icon := webevidence.Response{
		URL:          "https://60.205.145.231/favicon.ico",
		ConnectIP:    "60.205.145.231",
		StatusCode:   200,
		Completeness: "full",
		Body:         []byte("ico"),
		DecodedBytes: 3,
		BodySHA256:   webevidence.SHA256([]byte("ico")),
	}
	result := webevidence.ProbeResult{
		ID:               input.ID,
		Protocol:         input.Protocol,
		Profile:          webevidence.FullProfile,
		ExecutionProfile: webevidence.FullProfile,
		Identity:         identity,
		Response:         upgraded,
		Attempts:         []webevidence.Response{first, upgraded, icon},
		Icons:            []webevidence.Response{icon},
		Requests:         3,
		CFFSHA256:        input.CFFSHA256,
	}
	if err := validateFullWebResult(input, result); err != nil {
		t.Fatalf("http:80 -> https:443 upgrade rejected: %v", err)
	}

	// Same-port HTTP -> HTTPS upgrade is also allowed.
	samePortInput := input
	samePortInput.URL = "http://60.205.145.231:8443/"
	samePortResult := result
	samePortResult.Attempts = []webevidence.Response{
		{URL: "http://60.205.145.231:8443/", ConnectIP: input.ConnectIP, StatusCode: 302, Completeness: "full", Body: []byte("r"), DecodedBytes: 1, BodySHA256: webevidence.SHA256([]byte("r"))},
		{URL: "https://60.205.145.231:8443/", ConnectIP: input.ConnectIP, StatusCode: 200, Completeness: "full", Body: []byte("ok"), DecodedBytes: 2, BodySHA256: webevidence.SHA256([]byte("ok"))},
	}
	samePortResult.Response = samePortResult.Attempts[1]
	samePortResult.Icons = nil
	if err := validateFullWebResult(samePortInput, samePortResult); err != nil {
		t.Fatalf("same-port http -> https upgrade rejected: %v", err)
	}

	// Cross-port (80 -> 8443), cross-host, and HTTPS -> HTTP downgrade must be rejected.
	for _, badURL := range []string{"https://60.205.145.231:8443/", "https://other.example/", "http://60.205.145.231:8080/"} {
		bad := result
		bad.Response.URL = badURL
		if validateFullWebResult(input, bad) == nil {
			t.Fatalf("unexpectedly accepted forbidden URL %s", badURL)
		}
	}
	downgradeInput := input
	downgradeInput.URL = "https://60.205.145.231/"
	downgradeResult := result
	downgradeResult.Attempts = []webevidence.Response{first}
	downgradeResult.Response = first
	downgradeResult.Icons = nil
	if validateFullWebResult(downgradeInput, downgradeResult) == nil {
		t.Fatal("unexpectedly accepted https -> http downgrade")
	}

	// Verify upgrade-aware admission permits http:80 -> https:443, blocks cross-host/port,
	// and bills the base task port (80) on central admission with the fixed ConnectIP.
	var mu sync.Mutex
	var permitPorts []int
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ConnectIP string `json:"connect_ip"`
			Port      int    `json:"port"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		permitPorts = append(permitPorts, body.Port)
		mu.Unlock()
		now := time.Now().UTC()
		_ = json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(500 * time.Millisecond)})
	}))
	defer central.Close()
	a := newHTTPXTestAgent(t, "unused")
	a.client.baseURL = central.URL
	ctx := a.withHTTPBudget(context.Background(), Task{ID: "upgrade-task", AttemptNo: 1})
	base, _ := url.Parse("http://60.205.145.231/")
	budget := &webEntryBudget{maximum: 10}
	endpoint, token, closeAdmission, err := startWebProbeAdmission(ctx, "upgrade-id", "60.205.145.231", base, false, &webAdmissionLimit{entry: budget, maxRequests: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer closeAdmission()

	admitID := "upgrade-id"
	post := func(seq int, rawURL string) int {
		body := []byte(fmt.Sprintf(`{"id":%q,"url":%q,"request_seq":%d}`, admitID, rawURL, seq))
		req, _ := http.NewRequest("POST", endpoint, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post(1, "http://60.205.145.231/"); code != 200 {
		t.Fatalf("base http request got %d", code)
	}
	if code := post(2, "https://60.205.145.231/login"); code != 200 {
		t.Fatalf("https upgrade request got %d", code)
	}
	if code := post(3, "http://60.205.145.231/downgraded"); code != 400 {
		t.Fatalf("https->http downgrade admission got %d, want 400", code)
	}
	if code := post(3, "https://60.205.145.231:8443/bad"); code != 400 {
		t.Fatalf("cross-port upgrade got %d, want 400", code)
	}
	if code := post(3, "https://outside.invalid/"); code != 400 {
		t.Fatalf("cross-host redirect got %d, want 400", code)
	}
	// Active execution starts a new admission at the verified HTTPS origin,
	// while its central budget still belongs to the original port 80 entry.
	activeBase, _ := url.Parse("https://60.205.145.231/login")
	admitID = "active-id"
	activeAdmission, activeToken, closeActive, err := startWebProbeAdmission(ctx, admitID, "60.205.145.231", activeBase, false, &webAdmissionLimit{entry: budget, maxRequests: 8, permitPort: "80"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeActive()
	endpoint, token = activeAdmission, activeToken
	if code := post(1, "http://60.205.145.231/active"); code != 400 {
		t.Fatalf("new active admission lost HTTPS floor: %d", code)
	}
	if code := post(1, "https://60.205.145.231/active"); code != 200 {
		t.Fatalf("verified HTTPS active origin rejected: %d", code)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(permitPorts) != 3 || permitPorts[0] != 80 || permitPorts[1] != 80 || permitPorts[2] != 80 {
		t.Fatalf("unexpected central permit ports: %v", permitPorts)
	}

	// Verify validateFullWebResult rejects http -> https -> http downgrade chains
	// and rejects contradictory blocked redirects whose target was still fetched.
	downgraded := webevidence.Response{
		URL:          "http://60.205.145.231/downgraded",
		ConnectIP:    "60.205.145.231",
		StatusCode:   200,
		Completeness: "full",
		Body:         []byte("plain"),
		DecodedBytes: 5,
		BodySHA256:   webevidence.SHA256([]byte("plain")),
	}
	downgradeChain := result
	downgradeChain.Attempts = []webevidence.Response{first, upgraded, downgraded}
	downgradeChain.Response = downgraded
	downgradeChain.Icons = nil
	downgradeChain.Redirects = []webevidence.RedirectStep{
		{FromURL: first.URL, ToURL: upgraded.URL, StatusCode: 301, Outcome: "followed", AttemptIndex: 0},
		{FromURL: upgraded.URL, ToURL: downgraded.URL, StatusCode: 302, Outcome: "blocked_downgrade", AttemptIndex: 1},
	}
	if validateFullWebResult(input, downgradeChain) == nil {
		t.Fatal("validateFullWebResult accepted http -> https -> http downgrade chain")
	}

	// Valid chain that stops cleanly at the HTTPS 302 with blocked_downgrade must pass.
	stoppedHTTPS := webevidence.Response{
		URL:          "https://60.205.145.231/step2",
		ConnectIP:    "60.205.145.231",
		StatusCode:   302,
		Headers:      http.Header{"Location": []string{"http://60.205.145.231/downgraded"}},
		Completeness: "full",
		Body:         []byte("redirect"),
		DecodedBytes: 8,
		BodySHA256:   webevidence.SHA256([]byte("redirect")),
	}
	validStopped := result
	validStopped.Attempts = []webevidence.Response{first, stoppedHTTPS}
	validStopped.Response = stoppedHTTPS
	validStopped.Icons = nil
	validStopped.Requests = 2
	validStopped.Redirects = []webevidence.RedirectStep{
		{FromURL: first.URL, ToURL: stoppedHTTPS.URL, StatusCode: 301, Outcome: "followed", AttemptIndex: 0},
		{FromURL: stoppedHTTPS.URL, ToURL: downgraded.URL, StatusCode: 302, Outcome: "blocked_downgrade", AttemptIndex: 1},
	}
	if err := validateFullWebResult(input, validStopped); err != nil {
		t.Fatalf("valid stopped downgrade chain rejected: %v", err)
	}
}

func TestFullActiveResponsesStayAtVerifiedOrigin(t *testing.T) {
	entry, _ := parseWebURL("https://fixture.test/secure")
	response := webevidence.Response{URL: "https://fixture.test/active", ConnectIP: "127.0.0.1"}
	if err := validateFullActiveResponses(entry, response.ConnectIP, []webevidence.Response{response}); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"http://fixture.test/active", "https://fixture.test:80/active", "https://outside.invalid/active", "://invalid"} {
		bad := response
		bad.URL = raw
		if validateFullActiveResponses(entry, response.ConnectIP, []webevidence.Response{bad}) == nil {
			t.Fatal("accepted active response outside verified origin", raw)
		}
	}
	response.ConnectIP = "127.0.0.2"
	if validateFullActiveResponses(entry, "127.0.0.1", []webevidence.Response{response}) == nil {
		t.Fatal("accepted changed fixed IP")
	}
}

func TestStoreFullWebEvidenceStaysBelowBatchLimit(t *testing.T) {
	obs := Observation{
		Kind:        "http",
		StatusCode:  200,
		ResponseRaw: strings.Repeat("<", maxWebRawResponse), // expands ~6x in JSON escaping
		BodyExcerpt: strings.Repeat("<", maxWebBodyExcerpt),
	}
	attempts := make([]webevidence.Response, 6)
	for i := range attempts {
		attempts[i] = webevidence.Response{
			URL:          fmt.Sprintf("http://example.com/%d", i),
			Body:         bytes.Repeat([]byte("A"), maxAttemptBodyBytes),
			DecodedBytes: maxAttemptBodyBytes,
			BodyStorage:  "inline",
		}
	}
	env := webEvidenceEnvelope{
		Probe: webevidence.ProbeResult{Attempts: attempts},
	}
	storeFullWebEvidence(&obs, &env)
	raw, err := json.Marshal(obs)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw)+2 > maxBatchBytes-4096 {
		t.Fatalf("full observation exceeded batch limit: %d > %d", len(raw), maxBatchBytes-4096)
	}
}

func TestValidateFullWebResultAlternateSchemeFailedTLSBeforeHTTP(t *testing.T) {
	body := []byte("plain-ok")
	httpResp := webevidence.Response{
		URL: "http://192.0.2.80:8080/", ConnectIP: "192.0.2.80", StatusCode: 200,
		Completeness: "full", Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body),
	}
	failedTLS := webevidence.Response{
		URL: "https://192.0.2.80:8080/", ConnectIP: "192.0.2.80", StatusCode: 0, Error: "tls failed",
	}
	input := webevidence.ProbeRequest{
		ID: "alt-1", Protocol: webevidence.Protocol, Profile: webevidence.FullProfile,
		ExecutionProfile: webevidence.FullProfile, URL: "http://192.0.2.80:8080/",
		ConnectIP: "192.0.2.80", AlternateScheme: true, MaxRequests: 4, CFFSHA256: "abc",
	}
	valid := webevidence.ProbeResult{
		ID: "alt-1", Protocol: webevidence.Protocol, Profile: webevidence.FullProfile,
		ExecutionProfile: webevidence.FullProfile, CFFSHA256: "abc",
		InputURL: input.URL, Requests: 2, Attempts: []webevidence.Response{failedTLS, httpResp}, Response: httpResp,
	}
	if err := validateFullWebResult(input, valid); err != nil {
		t.Fatalf("failed TLS probe before HTTP fallback was rejected: %v", err)
	}
	// Real HTTPS response (StatusCode > 0) followed by HTTP attempt must still be rejected.
	okTLS := webevidence.Response{
		URL: "https://192.0.2.80:8080/", ConnectIP: "192.0.2.80", StatusCode: 200,
		Completeness: "full", Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body),
	}
	downgraded := valid
	downgraded.Attempts = []webevidence.Response{okTLS, httpResp}
	if validateFullWebResult(input, downgraded) == nil {
		t.Fatal("accepted HTTP after established HTTPS response")
	}
}

func TestWebFullActiveRespondedBoundaryAcrossSegments(t *testing.T) {
	entry, _ := parseWebURL("http://127.0.0.1:8080/")
	probe200 := webevidence.Response{URL: "http://127.0.0.1:8080/", ConnectIP: "127.0.0.1", StatusCode: 200}
	probe0 := webevidence.Response{}
	seg1OK := []webevidence.Response{{URL: "http://127.0.0.1:8080/prev", ConnectIP: "127.0.0.1", StatusCode: 200}}

	if !hasVerifiedActiveOriginResponse(entry, "127.0.0.1", probe200, nil) {
		t.Fatal("entry 200 did not mark origin as responded")
	}
	if !hasVerifiedActiveOriginResponse(entry, "127.0.0.1", probe0, seg1OK) {
		t.Fatal("prior segment 200 did not mark origin as responded")
	}
	if hasVerifiedActiveOriginResponse(entry, "127.0.0.1", probe0, nil) {
		t.Fatal("unresponded origin falsely marked responded")
	}
	if hasVerifiedActiveOriginResponse(entry, "127.0.0.2", probe200, nil) {
		t.Fatal("different IP response falsely marked responded")
	}

	// Verify startHTTPFetch initialized with responded=true survives 3 consecutive path resets and serves 4th.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/reset") {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					if tcp, ok := conn.(*net.TCPConn); ok {
						_ = tcp.SetLinger(0)
					}
					_ = conn.Close()
				}
			}
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "seg-ok")
	}))
	defer srv.Close()

	_, ctx, identity, _ := fetchFixture(t, srv.URL+"/")
	b := ctx.Value(httpBudgetKey{}).(*httpTaskBudget)
	b.fetchRateProfile = webevidence.HTTPRateFast
	base, _ := url.Parse(srv.URL + "/")
	ep, closeFetch, err := startHTTPFetch(ctx, identity, "127.0.0.1", base, false, &webAdmissionLimit{networkTimeout: time.Second, noRetry: true, responded: true})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFetch()

	for seq := int64(1); seq <= 3; seq++ {
		res := fetchCall(t, ep, webevidence.FetchRequest{
			ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: seq,
			ConnectIP: "127.0.0.1", Host: base.Host, SNI: "127.0.0.1",
			Method: http.MethodGet, URL: fmt.Sprintf("%s/reset/%d", srv.URL, seq),
		})
		if res.Response != nil {
			t.Fatalf("expected reset failure at seq=%d, got %+v", seq, res)
		}
	}
	res4 := fetchCall(t, ep, webevidence.FetchRequest{
		ExecutionIdentity: identity, OwnerEpoch: ep.OwnerEpoch, LogicalSeq: 4,
		ConnectIP: "127.0.0.1", Host: base.Host, SNI: "127.0.0.1",
		Method: http.MethodGet, URL: srv.URL + "/ok4",
	})
	if res4.Response == nil || res4.Response.StatusCode != 200 || res4.StopReason == "fetch_circuit_open" {
		t.Fatalf("responded-seeded active fetch tripped permanent circuit on 4th path: %+v", res4)
	}
}

func TestFullProbeWebScanOptionsWithoutCFF(t *testing.T) {
	orig := &webevidence.WebScanOptions{Passive: true, Active: true, FingerprintMode: "balanced"}
	got := fullProbeWebScanOptions(orig, nil)
	if got == orig || got == nil || got.Passive || !got.Active || got.FingerprintMode != "balanced" {
		t.Fatalf("unexpected probe options without CFF: %+v", got)
	}
	if !orig.Passive {
		t.Fatal("caller options mutated")
	}
	if same := fullProbeWebScanOptions(orig, []byte(`{"apps":{"x":{}}}`)); same != orig {
		t.Fatalf("expected original pointer when CFF is present, got %+v", same)
	}
	if nilGot := fullProbeWebScanOptions(nil, nil); nilGot == nil || nilGot.Passive {
		t.Fatalf("expected Passive=false copy when options and CFF are nil, got %+v", nilGot)
	}
}
