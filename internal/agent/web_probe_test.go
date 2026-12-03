package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

func TestRealWebProbeHelpers(t *testing.T) {
	binary := os.Getenv("TEST_WEB_PROBE_BINARY")
	fingerprint := os.Getenv("TEST_FINGERPRINT_BINARY")
	if binary == "" || fingerprint == "" {
		t.Skip("set TEST_WEB_PROBE_BINARY and TEST_FINGERPRINT_BINARY to built helpers")
	}
	t.Setenv("WEB_PROBE_BINARY", binary)
	t.Setenv("FINGERPRINT_WORKER_BINARY", fingerprint)
	t.Cleanup(func() { sharedFingerprints.stop() })
	if profile, bundle, _ := discoverWebCapabilities(); profile != webevidence.Profile || bundle != webevidence.FingerprintBundle {
		t.Fatalf("capability not verified: %s %s", profile, bundle)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Server", "nginx")
		w.Write([]byte(`<title>Agent Fixture</title>fixture-marker<meta name="generator" content="WordPress 6.4"><script src="/wp-includes/fixture.js"></script>`))
	}))
	defer server.Close()
	a := newHTTPXTestAgent(t, "unused")
	rules := []rulelib.Rule{httpxRule("fixture", "Fixture", true, `{"html":["fixture-marker"]}`)}
	var results []Observation
	payload := httpPayload{Endpoints: []Endpoint{{URL: server.URL + "/one", WorkKey: "one"}, {URL: server.URL + "/two", WorkKey: "two"}}, Rules: rules}
	if err := a.runWebProbe(context.Background(), Task{}, payload, binary, func(obs Observation) error { results = append(results, obs); return nil }); err != nil {
		t.Fatal(err)
	}
	if metrics := a.resources.metrics(); metrics["fingerprint_processes"] != 1 {
		t.Fatalf("resident fingerprint helper untracked: %+v", metrics)
	}
	if len(results) != 2 {
		t.Fatalf("results: %d", len(results))
	}
	for _, obs := range results {
		if obs.Error != "" || obs.StatusCode != 200 || obs.WorkKey == "" || obs.Coverage != "complete" {
			t.Fatalf("incomplete observation: %+v", obs)
		}
		if !strings.Contains(obs.Evidence, "fingerprint") || len(obs.Technologies) == 0 {
			t.Fatal("matcher result/provenance missing")
		}
		var evidence struct {
			Fingerprint webevidence.MatchResult `json:"fingerprint"`
		}
		if err := json.Unmarshal([]byte(obs.Evidence), &evidence); err != nil {
			t.Fatal(err)
		}
		if len(evidence.Fingerprint.Bundle) != 64 || len(evidence.Fingerprint.Matches) == 0 {
			t.Fatal("fingers did not return bundle/hits")
		}
	}
}

func TestCompactProbeDoesNotDiscardMatcherInput(t *testing.T) {
	input := webevidence.ProbeResult{Response: webevidence.Response{Body: []byte("body")}, Icons: []webevidence.Response{{Body: []byte("icon")}}}
	persisted := compactProbe(input)
	if string(input.Icons[0].Body) != "icon" || string(input.Response.Body) != "body" {
		t.Fatal("persisted preview mutated live matcher input")
	}
	if persisted.Response.BodyStorage != "hash_only" || persisted.Icons[0].BodyStorage != "hash_only" || len(persisted.Icons[0].Body) != 0 {
		t.Fatal("persistence completeness not explicit")
	}
}

func TestWebProbeProcessReuseCancellationAndIdentity(t *testing.T) {
	binary := os.Getenv("TEST_WEB_PROBE_BINARY")
	if binary == "" {
		t.Skip("set TEST_WEB_PROBE_BINARY to built helper")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(time.Second):
			}
		}
		fmt.Fprint(w, "fixture")
	}))
	defer server.Close()
	process := webProbeProcess{slot: make(chan struct{}, 1)}
	defer process.stop()
	request := webevidence.ProbeRequest{Protocol: webevidence.Protocol, URL: server.URL, ConnectIP: "127.0.0.1", CFFSHA256: webevidence.SHA256(nil)}
	var pid int
	for _, id := range []string{"one", "two"} {
		request.ID = id
		raw, err := process.run(context.Background(), binary, request)
		if err != nil {
			t.Fatal(err)
		}
		var result webevidence.ProbeResult
		if json.Unmarshal(raw, &result) != nil || result.ID != id {
			t.Fatal("item identity lost")
		}
		if pid != 0 && process.cmd.Process.Pid != pid {
			t.Fatal("helper was restarted for a successful item")
		}
		pid = process.cmd.Process.Pid
	}
	request.ID = "cancelled"
	request.URL = server.URL + "/slow"
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	_, err := process.run(ctx, binary, request)
	cancel()
	if err == nil || process.cmd != nil {
		t.Fatalf("cancel did not stop and reap process: %v", err)
	}
	request.ID = "after-cancel"
	request.URL = server.URL
	if _, err = process.run(context.Background(), binary, request); err != nil {
		t.Fatal(err)
	}
	if process.cmd.Process.Pid == pid {
		t.Fatal("cancelled process reused")
	}
	process.stop()
	t.Setenv("HTTP_BUDGET_TEST_SECRET", "must-not-inherit")
	bad := filepath.Join(t.TempDir(), "wrong-reply")
	script := `#!/bin/sh
if [ "$1" = "--capabilities" ]; then
 echo '{"request_admission":"loopback-v2","stream_protocol":"jsonl-item-v1"}'
 exit 0
fi
if [ -n "$HTTP_BUDGET_TEST_SECRET" ]; then exit 9; fi
read item
echo '{"protocol":"shen-web-v1","id":"wrong"}'
`
	if err = os.WriteFile(bad, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err = process.run(context.Background(), bad, request); err == nil || !strings.Contains(err.Error(), "identity") || process.cmd != nil {
		t.Fatalf("unrelated envelope accepted or process retained: %v", err)
	}
	request.ID = "after-bad"
	if _, err = process.run(context.Background(), binary, request); err != nil {
		t.Fatalf("bad item poisoned next entry: %v", err)
	}
}

func TestWebProbePermitsTLSPageAndIcons(t *testing.T) {
	t.Cleanup(func() { sharedWebProbe.stop() })
	binary := os.Getenv("TEST_WEB_PROBE_BINARY")
	if binary == "" {
		t.Skip("set TEST_WEB_PROBE_BINARY to built helper")
	}
	var permits, requests atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<title>fixture</title><link rel="icon" href="/icon">`)
		} else {
			fmt.Fprint(w, "icon")
		}
	}))
	defer target.Close()
	a := newHTTPXTestAgent(t, "unused")
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		permits.Add(1)
		now := time.Now().UTC()
		json.NewEncoder(w).Encode(map[string]any{"granted": true, "server_time": now, "valid_until": now.Add(500 * time.Millisecond)})
	}))
	defer central.Close()
	a.client.baseURL = central.URL
	ctx := a.withHTTPBudget(context.Background(), Task{ID: "fixture", AttemptNo: 1})
	parsed, _ := url.Parse(target.URL)
	admission, token, closeAdmission, err := startWebAdmission(ctx, "tls-page", "127.0.0.1", parsed, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAdmission()
	request := webevidence.ProbeRequest{ID: "tls-page", Protocol: webevidence.Protocol, URL: target.URL, ConnectIP: "127.0.0.1", CFFSHA256: webevidence.SHA256(nil), AdmissionURL: admission, AdmissionToken: token}
	input, _ := json.Marshal(request)
	output, err := runWebHelper(ctx, binary, input)
	if err != nil {
		t.Fatal(err)
	}
	var result webevidence.ProbeResult
	if json.Unmarshal(output, &result) != nil {
		t.Fatal("invalid helper response")
	}
	if result.Requests != 3 || requests.Load() != 3 || permits.Load() != 3 || result.Response.TLS == nil || result.Response.TLS.Source != "same_http_connection" {
		t.Fatalf("page/icon budget or actual TLS evidence lost: requests=%d permits=%d result=%+v", requests.Load(), permits.Load(), result)
	}
	request.AdmissionToken = "wrong-token"
	input, _ = json.Marshal(request)
	output, err = runWebHelper(ctx, binary, input)
	if err != nil {
		t.Fatal(err)
	}
	result = webevidence.ProbeResult{}
	if json.Unmarshal(output, &result) != nil || result.Response.StatusCode != 0 || !strings.Contains(result.Response.Error, "admission") || requests.Load() != 3 || permits.Load() != 3 {
		t.Fatalf("denied helper callback emitted traffic: actual=%d permits=%d result=%+v", requests.Load(), permits.Load(), result)
	}
}

func TestNormalizedWebResponsePreservesRawHeaders(t *testing.T) {
	headerRaw := "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nContent-Length: 999\r\nX-Custom: raw-header\r\n\r\n"
	body := []byte("<html>应付职工薪酬</html>")
	got := string(normalizedWebResponse(webevidence.Response{
		StatusCode: 200,
		Proto:      "HTTP/1.1",
		HeaderRaw:  headerRaw,
		Headers:    http.Header{"Content-Encoding": []string{"gzip"}, "X-Custom": []string{"raw-header"}},
		Body:       body,
	}))
	if got != headerRaw+string(body) {
		t.Fatalf("normalizedWebResponse rewrote raw headers:\ngot:  %q\nwant: %q", got, headerRaw+string(body))
	}
	for _, want := range []string{"Content-Encoding: gzip", "Transfer-Encoding: chunked", "Content-Length: 999", "应付职工薪酬"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}

	// Fallback when HeaderRaw is empty still constructs readable response.
	fallback := string(normalizedWebResponse(webevidence.Response{
		StatusCode: 200,
		Proto:      "HTTP/1.1",
		Headers:    http.Header{"Server": []string{"nginx"}, "Content-Encoding": []string{"gzip"}},
		Body:       []byte("hello"),
	}))
	if !strings.HasPrefix(fallback, "HTTP/1.1 200 OK\r\n") || !strings.Contains(fallback, "Content-Encoding: gzip") || !strings.HasSuffix(fallback, "\r\n\r\nhello") {
		t.Fatalf("unexpected fallback response: %q", fallback)
	}
}

func TestCompactProbePreservesBoundedUTF8AttemptBodies(t *testing.T) {
	smallBody := []byte("<html>小响应体</html>")
	// Construct a >64KiB body where byte 65536 lands inside a 3-byte Chinese rune.
	largeBody := append(bytes.Repeat([]byte("a"), maxAttemptBodyBytes-1), []byte("薪酬结束")...)
	extraBody := bytes.Repeat([]byte("b"), maxAttemptBodyBytes)

	input := webevidence.ProbeResult{
		Response: webevidence.Response{Body: smallBody, DecodedBytes: len(smallBody), BodySHA256: webevidence.SHA256(smallBody), Completeness: "full"},
		Attempts: []webevidence.Response{
			{URL: "http://example.com/1", Body: append([]byte(nil), smallBody...), DecodedBytes: len(smallBody), BodySHA256: webevidence.SHA256(smallBody), Completeness: "full"},
			{URL: "http://example.com/2", Body: append([]byte(nil), largeBody...), DecodedBytes: len(largeBody), BodySHA256: webevidence.SHA256(largeBody), Completeness: "full"},
			{URL: "http://example.com/3", Body: append([]byte(nil), extraBody...), DecodedBytes: len(extraBody), BodySHA256: webevidence.SHA256(extraBody), Completeness: "full"},
			{URL: "http://example.com/4", Body: append([]byte(nil), extraBody...), DecodedBytes: len(extraBody), BodySHA256: webevidence.SHA256(extraBody), Completeness: "full"},
			{URL: "http://example.com/5", Body: append([]byte(nil), extraBody...), DecodedBytes: len(extraBody), BodySHA256: webevidence.SHA256(extraBody), Completeness: "full"},
			{URL: "http://example.com/6", Body: append([]byte(nil), extraBody...), DecodedBytes: len(extraBody), BodySHA256: webevidence.SHA256(extraBody), Completeness: "full"},
		},
		Icons: []webevidence.Response{{Body: []byte("icon"), DecodedBytes: 4, BodySHA256: webevidence.SHA256([]byte("icon"))}},
	}

	persisted := compactProbe(input)
	// First attempt kept in full.
	if persisted.Attempts[0].BodyStorage != "inline" || !bytes.Equal(persisted.Attempts[0].Body, smallBody) {
		t.Fatalf("attempt 0 wrong: storage=%s len=%d", persisted.Attempts[0].BodyStorage, len(persisted.Attempts[0].Body))
	}
	// Second attempt truncated cleanly at UTF-8 boundary with original DecodedBytes & SHA256 preserved.
	a1 := persisted.Attempts[1]
	if a1.BodyStorage != "inline_truncated" || len(a1.Body) != maxAttemptBodyBytes-1 || !utf8.Valid(a1.Body) {
		t.Fatalf("attempt 1 UTF-8 truncation failed: storage=%s len=%d valid=%v", a1.BodyStorage, len(a1.Body), utf8.Valid(a1.Body))
	}
	if a1.DecodedBytes != len(largeBody) || a1.BodySHA256 != webevidence.SHA256(largeBody) {
		t.Fatalf("attempt 1 lost original metadata: decoded=%d sha=%s", a1.DecodedBytes, a1.BodySHA256)
	}
	// Later attempt after 256KiB total budget falls back to hash_only while preserving metadata.
	last := persisted.Attempts[5]
	if last.BodyStorage != "hash_only" || len(last.Body) != 0 || last.DecodedBytes != len(extraBody) || last.BodySHA256 != webevidence.SHA256(extraBody) {
		t.Fatalf("attempt 5 did not fall back to hash_only cleanly: storage=%s len=%d decoded=%d", last.BodyStorage, len(last.Body), last.DecodedBytes)
	}
	// Caller input must remain untouched.
	if len(input.Attempts[5].Body) != len(extraBody) || len(input.Attempts[1].Body) != len(largeBody) {
		t.Fatal("compactProbe mutated input attempts")
	}
}

func TestWebCapabilityTimeoutRetryAndErrorDistinction(t *testing.T) {
	if webCapabilityTimeout != 12*time.Second {
		t.Fatalf("webCapabilityTimeout = %v, want 12s", webCapabilityTimeout)
	}
	oldTimeout := webCapabilityTimeout
	webCapabilityTimeout = 150 * time.Millisecond
	t.Cleanup(func() { webCapabilityTimeout = oldTimeout })

	t.Run("retry_recovers_after_first_timeout", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "attempt1")
		helper := filepath.Join(dir, "flaky-helper")
		script := fmt.Sprintf(`#!/bin/sh
if [ ! -f %q ]; then
  touch %q
  sleep 1
fi
echo '{"request_admission":"loopback-v2","stream_protocol":"jsonl-item-v1"}'
`, marker, marker)
		if err := os.WriteFile(helper, []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
		raw, err := runHelperCapabilities(context.Background(), helper, "--capabilities")
		if err != nil {
			t.Fatalf("expected retry to recover from first timeout, got %v", err)
		}
		if !strings.Contains(string(raw), "loopback-v2") {
			t.Fatalf("unexpected capability output: %s", raw)
		}
	})

	t.Run("persistent_timeout_is_distinct_from_missing_capability", func(t *testing.T) {
		dir := t.TempDir()
		slow := filepath.Join(dir, "slow-helper")
		if err := os.WriteFile(slow, []byte("#!/bin/sh\nsleep 2\n"), 0700); err != nil {
			t.Fatal(err)
		}
		var proc webProbeProcess
		err := proc.start(context.Background(), slow)
		if err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("expected timeout error distinct from capability mismatch, got %v", err)
		}

		missing := filepath.Join(dir, "old-helper")
		if err := os.WriteFile(missing, []byte("#!/bin/sh\necho '{}'\n"), 0700); err != nil {
			t.Fatal(err)
		}
		err = proc.start(context.Background(), missing)
		if err == nil || errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "lacks request admission/item isolation capability") {
			t.Fatalf("expected real capability mismatch error, got %v", err)
		}
	})
}

func TestControlBytes600KiBObservationStaysWithinBatchLimit(t *testing.T) {
	// 600 KiB of 0x01 control bytes expands ~6x in JSON (\u0001 -> ~3.6 MiB before shrinking).
	body600K := bytes.Repeat([]byte{0x01}, 600<<10)
	// Mix Chinese UTF-8 characters near boundaries to verify UTF-8 safety too.
	mixedBody := append(append([]byte("<html><title>财务</title>"), bytes.Repeat([]byte("应付职工薪酬\x01\x02"), 32000)...), []byte("</html>")...)

	for _, tc := range []struct {
		name string
		body []byte
	}{
		{name: "600KiB_0x01", body: body600K},
		{name: "mixed_utf8_and_control", body: mixedBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := webevidence.Response{
				URL:          "https://60.205.145.231/",
				ConnectIP:    "60.205.145.231",
				StatusCode:   200,
				Proto:        "HTTP/1.1",
				HeaderRaw:    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\n\r\n",
				Headers:      http.Header{"Content-Type": []string{"text/html; charset=utf-8"}, "Server": []string{"nginx"}},
				RequestRaw:   "GET / HTTP/1.1\r\nHost: 60.205.145.231\r\n\r\n",
				Body:         tc.body,
				DecodedBytes: len(tc.body),
				BodySHA256:   webevidence.SHA256(tc.body),
				Completeness: "full",
			}
			probe := webevidence.ProbeResult{
				ID:               "ctrl-600k",
				Protocol:         webevidence.Protocol,
				Profile:          webevidence.FullProfile,
				ExecutionProfile: webevidence.FullProfile,
				Response:         resp,
				Attempts:         []webevidence.Response{resp, resp},
				Requests:         2,
			}

			// 1. Direct webProbeObservation (non-enriched path).
			obs := webProbeObservation(Endpoint{URL: resp.URL}, probe, nil)
			raw, err := json.Marshal(obs)
			if err != nil {
				t.Fatal(err)
			}
			if len(raw)+2 > maxBatchBytes-4096 {
				t.Fatalf("webProbeObservation exceeded batch limit: %d > %d", len(raw)+2, maxBatchBytes-4096)
			}
			if !obs.Truncated || obs.StatusCode != 200 || obs.URL != resp.URL {
				t.Fatalf("unexpected observation metadata: truncated=%v status=%d url=%s", obs.Truncated, obs.StatusCode, obs.URL)
			}
			if !utf8.ValidString(obs.ResponseRaw) || !utf8.ValidString(obs.BodyExcerpt) || strings.ContainsRune(obs.ResponseRaw, utf8.RuneError) || strings.ContainsRune(obs.BodyExcerpt, utf8.RuneError) {
				t.Fatal("webProbeObservation produced invalid UTF-8 or U+FFFD")
			}

			// 2. Enriched & non-enriched storeWebEvidence + enforceObservationBatchLimit.
			for _, bounded := range []bool{false, true} {
				obsCopy := obs
				obsCopy.ResponseRaw, _ = truncateBytes(normalizedWebResponse(resp), maxWebRawResponse)
				obsCopy.BodyExcerpt, _ = truncateBytes(resp.Body, maxWebBodyExcerpt)
				env := webEvidenceEnvelope{Probe: compactProbe(probe), AssignedBundle: webevidence.FingerprintBundle}
				storeWebEvidence(&obsCopy, &env, bounded)
				enforceObservationBatchLimit(&obsCopy, &env)
				raw, err = json.Marshal(obsCopy)
				if err != nil {
					t.Fatal(err)
				}
				if len(raw)+2 > maxBatchBytes-4096 {
					t.Fatalf("storeWebEvidence(bounded=%v) exceeded batch limit: %d > %d", bounded, len(raw)+2, maxBatchBytes-4096)
				}
				if !utf8.ValidString(obsCopy.ResponseRaw) || !utf8.ValidString(obsCopy.BodyExcerpt) || strings.ContainsRune(obsCopy.ResponseRaw, utf8.RuneError) || strings.ContainsRune(obsCopy.BodyExcerpt, utf8.RuneError) {
					t.Fatalf("storeWebEvidence(bounded=%v) produced invalid UTF-8 or U+FFFD", bounded)
				}
			}

			// 3. Full web observation (web-full-v2).
			fullObs := fullWebObservation(obs, probe, webevidence.MatchResult{}, httpPayload{FingerprintBundle: webevidence.FingerprintBundle}, webevidence.EntryProgress{Complete: true})
			raw, err = json.Marshal(fullObs)
			if err != nil {
				t.Fatal(err)
			}
			if len(raw)+2 > maxBatchBytes-4096 {
				t.Fatalf("fullWebObservation exceeded batch limit: %d > %d", len(raw)+2, maxBatchBytes-4096)
			}
			if !utf8.ValidString(fullObs.ResponseRaw) || !utf8.ValidString(fullObs.BodyExcerpt) || strings.ContainsRune(fullObs.ResponseRaw, utf8.RuneError) || strings.ContainsRune(fullObs.BodyExcerpt, utf8.RuneError) {
				t.Fatal("fullWebObservation produced invalid UTF-8 or U+FFFD")
			}
		})
	}
}

func TestWebProbeObservation400KiBChineseAndStage1TruncationFlag(t *testing.T) {
	cnBody := []byte("<html><title>财务报表</title>" + strings.Repeat("应付职工薪酬测试", 16500) + "</html>")
	resp := webevidence.Response{
		URL:          "https://124.221.207.30/",
		ConnectIP:    "124.221.207.30",
		StatusCode:   200,
		Proto:        "HTTP/1.1",
		HeaderRaw:    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\n\r\n",
		Headers:      http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
		RequestRaw:   "GET / HTTP/1.1\r\nHost: 124.221.207.30\r\n\r\n",
		Body:         cnBody,
		DecodedBytes: len(cnBody),
		BodySHA256:   webevidence.SHA256(cnBody),
		Completeness: "full",
	}
	probe := webevidence.ProbeResult{
		ID:               "cn-400k",
		Protocol:         webevidence.Protocol,
		Profile:          webevidence.FullProfile,
		ExecutionProfile: webevidence.FullProfile,
		Response:         resp,
		Attempts:         []webevidence.Response{resp},
		Requests:         1,
	}
	obs := webProbeObservation(Endpoint{URL: resp.URL}, probe, nil)
	if obs.Truncated {
		t.Fatal("400 KiB Chinese HTML should fit within 512 KiB maxWebRawResponse without truncation")
	}
	if len(obs.ResponseRaw) <= maxRawResponse || !strings.Contains(obs.ResponseRaw, string(cnBody)) {
		t.Fatalf("webProbeObservation did not capture full 400 KiB Chinese response: len=%d", len(obs.ResponseRaw))
	}
	if len(obs.BodyExcerpt) <= maxBodyExcerpt || len(obs.BodyExcerpt) > maxWebBodyExcerpt {
		t.Fatalf("webProbeObservation BodyExcerpt length = %d, want in (32KiB, 128KiB]", len(obs.BodyExcerpt))
	}
	if !utf8.ValidString(obs.ResponseRaw) || !utf8.ValidString(obs.BodyExcerpt) || strings.ContainsRune(obs.ResponseRaw, utf8.RuneError) || strings.ContainsRune(obs.BodyExcerpt, utf8.RuneError) {
		t.Fatal("webProbeObservation produced invalid UTF-8 or U+FFFD")
	}

	// Stage 1 shedding of attempt bodies must mark obs.Truncated = true even if
	// ResponseRaw itself does not need to be shrunk.
	stage1Obs := Observation{
		Kind:        "http",
		StatusCode:  200,
		RequestRaw:  "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
		ResponseRaw: "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("A", 300<<10),
		BodyExcerpt: "short excerpt",
		Truncated:   false,
	}
	largeAttempts := make([]webevidence.Response, 24)
	for i := range largeAttempts {
		largeAttempts[i] = webevidence.Response{
			URL:          fmt.Sprintf("https://example.com/%d", i),
			StatusCode:   200,
			Body:         bytes.Repeat([]byte("Z"), 96<<10),
			DecodedBytes: 96 << 10,
			BodyStorage:  "inline",
		}
	}
	env := webEvidenceEnvelope{Probe: webevidence.ProbeResult{Attempts: largeAttempts}}
	storeWebEvidence(&stage1Obs, &env, false)
	enforceObservationBatchLimit(&stage1Obs, &env)
	raw, err := json.Marshal(stage1Obs)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw)+2 > maxBatchBytes-4096 {
		t.Fatalf("stage 1 shedding exceeded batch limit: %d", len(raw)+2)
	}
	if !stage1Obs.Truncated {
		t.Fatal("expected Stage 1 shedding of attempt bodies to set obs.Truncated=true")
	}
	if stage1Obs.RequestRaw == "" || stage1Obs.BodyExcerpt != "short excerpt" {
		t.Fatal("Stage 1 shedding unexpectedly modified RequestRaw or BodyExcerpt")
	}
}
