package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

func fullInput(serverURL string) webevidence.ProbeRequest {
	return webevidence.ProbeRequest{ID: "full-synthetic", Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile, URL: serverURL, ConnectIP: "127.0.0.1", CFF: []byte(`{"apps":{"FullFixture":{"html":["full-marker"]}}}`), TimeoutMillis: 1000, EntryTimeoutMillis: 5000}
}

func TestFullRunnerOversizeFaviconPreservesPrimary(t *testing.T) {
	icon := append([]byte{0, 0, 1, 0, 1, 0}, bytes.Repeat([]byte("i"), webevidence.MaxIcon)...)
	target, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.Header().Set("Content-Type", "image/x-icon")
			w.Write(icon)
			return
		}
		fmt.Fprint(w, `<html>full-marker<link rel="icon" href="/favicon.ico"></html>`)
	})
	result, err := probeFull(context.Background(), fullInput(target.URL))
	if err != nil || result.Response.Completeness != "full" || len(result.Technologies) == 0 || len(result.Icons) != 1 {
		t.Fatalf("primary evidence discarded: %+v %v", result, err)
	}
	got := result.Icons[0]
	if got.Completeness != "partial" || got.BodyStorage != "skipped_oversize" || len(got.Body) != 0 || got.BodySHA256 != "" {
		t.Fatalf("oversize icon was hashed or kept: %+v", got)
	}
	var metadata struct {
		Hash string `json:"favicon"`
		MD5  string `json:"favicon_md5"`
	}
	if json.Unmarshal(result.SDKResult, &metadata) != nil || metadata.Hash != "" || metadata.MD5 != "" {
		t.Fatal("SDK published an oversize icon hash")
	}
}

func TestFullRunnerNetworkFailureEvidence(t *testing.T) {
	for _, slow := range []bool{false, true} {
		t.Run(fmt.Sprint("slow=", slow), func(t *testing.T) {
			var requests atomic.Int32
			target, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				select {
				case <-r.Context().Done():
				case <-time.After(time.Second):
				}
			})
			if !slow {
				target.Close()
			}
			input := fullInput(target.URL)
			input.TimeoutMillis = 100
			input.EntryTimeoutMillis = 1000
			result, err := probeFull(context.Background(), input)
			if err == nil || strings.Contains(err.Error(), "without OnResult") || !strings.Contains(err.Error(), "httpx runner:") {
				t.Fatalf("lost network failure: %v", err)
			}
			if result.Response.StatusCode != 0 || len(result.Technologies) != 0 || result.Requests != 1 || (slow && requests.Load() != 1) {
				t.Fatalf("failure changed request scope or invented response: %+v requests=%d", result, requests.Load())
			}
			var native struct {
				Failed bool   `json:"failed"`
				Error  string `json:"error"`
			}
			if json.Unmarshal(result.SDKResult, &native) != nil || !native.Failed || native.Error == "" {
				t.Fatalf("missing failed SDK evidence: %s", result.SDKResult)
			}
			t.Logf("requests=%d network_failure=%v", result.Requests, err)
		})
	}
}

func TestFullRunnerImplicitTLSConfirmation(t *testing.T) {
	target, _ := enrichmentFixture(t, true, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "full-marker") })
	input := fullInput(strings.Replace(target.URL, "https://", "http://", 1))
	input.AlternateScheme = true
	result, err := probeFull(context.Background(), input)
	if err != nil || result.Response.StatusCode != 200 || !strings.HasPrefix(result.Response.URL, "https://") {
		t.Fatal(err, result.Response)
	}
	for i, a := range result.Attempts {
		t.Logf("attempt=%d url=%s status=%d error=%s", i, a.URL, a.StatusCode, a.Error)
	}
}

func TestFullTransportTLSOnAssignedHTTPPort(t *testing.T) {
	var hits atomic.Int32
	target, _ := enrichmentFixture(t, true, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "full-marker")
	})
	entry, _ := url.Parse("http://fixture.test:80/")
	capture := &fullCapture{ctx: context.Background(), target: entry, host: entry.Host, timeout: time.Second,
		input: webevidence.ProbeRequest{URL: entry.String(), ConnectIP: "127.0.0.1", AlternateScheme: true}}
	// This unit check maps port 80 to an ephemeral TLS server. The PG contract
	// fixture additionally exercises actual port 80 in a loopback-only namespace.
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != "fixture.test:80" {
				t.Error("changed assigned port", address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(target.URL, "https://"))
		}}
	client := &http.Client{Transport: capture.wrap(transport)}
	response, err := client.Get("https://fixture.test:80/")
	if err != nil {
		t.Fatal("TLS on port 80 incorrectly treated as downgrade", err)
	}
	response.Body.Close()
	if response.TLS == nil || hits.Load() != 1 || len(capture.attempts) != 1 {
		t.Fatal("missing real TLS transaction")
	}
	if _, err := client.Get(entry.String()); err == nil || hits.Load() != 1 || len(capture.attempts) != 1 {
		t.Fatal("plaintext request escaped HTTPS lock", err)
	}
}

func TestFullTransportCrossPortRequiresObservedRedirect(t *testing.T) {
	entry, _ := url.Parse("http://fixture.test:80/")
	var dials atomic.Int32
	capture := &fullCapture{ctx: context.Background(), target: entry, host: entry.Host, timeout: time.Second,
		input: webevidence.ProbeRequest{URL: entry.String(), ConnectIP: "127.0.0.1", AlternateScheme: true}}
	transport := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("fixture connection failure")
	}}
	client := &http.Client{Transport: capture.wrap(transport)}
	if _, err := client.Get("https://fixture.test/"); err == nil || dials.Load() != 0 || len(capture.attempts) != 0 {
		t.Fatal("cross-port TLS first probe reached dial", err)
	}
	if _, err := client.Get(entry.String()); err == nil || dials.Load() != 1 {
		t.Fatal("fixture did not record HTTP connection failure", err)
	}
	if _, err := client.Get("https://fixture.test/"); err == nil || dials.Load() != 1 || len(capture.attempts) != 1 {
		t.Fatal("failed HTTP attempt enabled unbound cross-port retry", err)
	}
}

func TestFullRunnerTLSFaviconAdmission(t *testing.T) {
	icon := []byte{0, 0, 1, 0, 1, 0, 0xff, 0xfe, 0, 0x80, 0x13, 0x37}
	var requests, permits atomic.Int32
	target, _ := enrichmentFixture(t, true, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Host != "virtual.fixture.test" || r.TLS.ServerName != "sni.fixture.test" {
			t.Errorf("identity lost: %s / %s", r.Host, r.TLS.ServerName)
		}
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Location", "/final")
			w.WriteHeader(302)
			fmt.Fprint(w, "redirect-body")
		case "/final":
			fmt.Fprint(w, `<html><title>full runner</title>full-marker<link rel="icon" href="/favicon.ico"></html>`)
		default:
			w.Header().Set("Content-Type", "image/x-icon")
			w.Write(icon)
		}
	})
	callback, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
		var frame struct {
			Seq int `json:"request_seq"`
		}
		if json.NewDecoder(r.Body).Decode(&frame) != nil || frame.Seq != int(permits.Add(1)) {
			t.Errorf("admission sequence: %+v", frame)
		}
		json.NewEncoder(w).Encode(map[string]int64{"valid_for_ms": 475, "waited_ms": 0})
	})
	input := fullInput(strings.Replace(target.URL, "127.0.0.1", "logical.fixture.test", 1) + "/start")
	input.Host = "virtual.fixture.test"
	input.SNI = "sni.fixture.test"
	input.AdmissionURL = callback.URL
	input.AdmissionToken = "synthetic-token"
	result, err := probe(context.Background(), input)
	if err != nil {
		t.Fatalf("runner failed: %v %+v", err, result)
	}
	if result.Profile != webevidence.FullProfile || result.Response.StatusCode != 200 || result.Title != "full runner" || len(result.Technologies) != 1 || result.Technologies[0] != "FullFixture" {
		t.Fatalf("runner evidence incomplete: %+v", result)
	}
	if len(result.Icons) != 1 || !bytes.Equal(result.Icons[0].Body, icon) {
		t.Fatalf("favicon bytes lost: %+v", result.Icons)
	}
	if result.Requests != 3 || requests.Load() != 3 || permits.Load() != 3 {
		t.Fatalf("not all requests gated: result=%d actual=%d permits=%d", result.Requests, requests.Load(), permits.Load())
	}
	if result.Response.TLS == nil || len(result.Response.TLS.PeerCertificates) == 0 || len(result.SDKResult) == 0 {
		t.Fatal("native TLS/metadata lost")
	}
	if len(result.Redirects) != 1 || result.Redirects[0].Outcome != "followed" {
		t.Fatalf("redirect evidence lost: %+v", result.Redirects)
	}
}

func TestFullRunnerTruncationAndCancellation(t *testing.T) {
	for _, kind := range []string{"encoded", "decoded", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			target, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
				if kind == "canceled" {
					<-r.Context().Done()
					return
				}
				if r.URL.Path == "/favicon.ico" {
					w.Write([]byte{0, 0, 1, 0})
					return
				}
				if kind == "decoded" {
					w.Header().Set("Content-Encoding", "gzip")
					var data bytes.Buffer
					writer := gzip.NewWriter(&data)
					writer.Write(bytes.Repeat([]byte("x"), webevidence.MaxBody+100))
					writer.Close()
					w.Write(data.Bytes())
					return
				}
				w.Write(bytes.Repeat([]byte("x"), webevidence.MaxBody+100))
			})
			input := fullInput(target.URL)
			ctx := context.Background()
			if kind == "canceled" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 80*time.Millisecond)
				defer cancel()
			}
			started := time.Now()
			result, err := probe(ctx, input)
			if kind == "canceled" {
				if err == nil || time.Since(started) > 2*time.Second {
					t.Fatalf("cancel failed: %v %v", err, time.Since(started))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if result.Response.Completeness != "partial" || result.Response.Error == "" || len(result.Response.Body) != webevidence.MaxBody {
				t.Fatalf("truncation not explicit: %+v", metadata(result.Response))
			}
		})
	}
}

func TestFullRunnerRetryAndSlowTLSPermits(t *testing.T) {
	t.Run("no_retry_on_close", func(t *testing.T) {
		target, rec := enrichmentFixture(t, false, func(http.ResponseWriter, *http.Request) {})
		var permits atomic.Int32
		callback, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
			var frame struct {
				Seq int `json:"request_seq"`
			}
			json.NewDecoder(r.Body).Decode(&frame)
			if frame.Seq != int(permits.Add(1)) {
				t.Errorf("request not independently gated: %+v", frame)
			}
			json.NewEncoder(w).Encode(map[string]int64{"valid_for_ms": 475, "waited_ms": 0})
		})
		input := fullInput(target.URL + "/close")
		input.AdmissionURL = callback.URL
		input.AdmissionToken = "synthetic"
		result, err := probe(context.Background(), input)
		rec.mu.Lock()
		actual := len(rec.exchanges)
		rec.mu.Unlock()
		if err == nil || result.Requests != 1 || permits.Load() != 1 || actual != 1 {
			t.Fatalf("dead-port retry should be disabled (Retries=0): %v result=%d actual=%d permits=%d", err, result.Requests, actual, permits.Load())
		}
	})
	t.Run("alternate_scheme_timeout_cap", func(t *testing.T) {
		explicit := fullRequestTimeout(webevidence.ProbeRequest{TimeoutMillis: 8000, AlternateScheme: false})
		if explicit != 8*time.Second {
			t.Fatalf("explicit timeout = %v, want 8s", explicit)
		}
		alt := fullRequestTimeout(webevidence.ProbeRequest{TimeoutMillis: 8000, AlternateScheme: true})
		if alt != 5*time.Second {
			t.Fatalf("alternate scheme timeout = %v, want 5s", alt)
		}
		altSmall := fullRequestTimeout(webevidence.ProbeRequest{TimeoutMillis: 2000, AlternateScheme: true})
		if altSmall != 2*time.Second {
			t.Fatalf("alternate scheme custom smaller timeout = %v, want 2s", altSmall)
		}
	})
	t.Run("slow_tls", func(t *testing.T) {
		var actual, permits atomic.Int32
		target, _ := enrichmentFixture(t, true, func(w http.ResponseWriter, r *http.Request) { actual.Add(1); fmt.Fprint(w, "full-marker") }, 600*time.Millisecond)
		callback, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
			var frame struct {
				Seq int `json:"request_seq"`
			}
			json.NewDecoder(r.Body).Decode(&frame)
			n := permits.Add(1)
			if frame.Seq != int((n+1)/2) {
				t.Errorf("renewal charged new request: seq=%d callbacks=%d", frame.Seq, n)
			}
			json.NewEncoder(w).Encode(map[string]int64{"valid_for_ms": 475, "waited_ms": 0})
		})
		input := fullInput(target.URL)
		input.TimeoutMillis = 2000
		input.AdmissionURL = callback.URL
		input.AdmissionToken = "synthetic"
		result, err := probe(context.Background(), input)
		if err != nil || result.Requests != 2 || actual.Load() != 2 || permits.Load() != 4 {
			t.Fatalf("slow TLS gate mismatch: %v result=%d actual=%d permits=%d", err, result.Requests, actual.Load(), permits.Load())
		}
	})
}

func TestFullRunnerCapabilityGaps(t *testing.T) {
	for _, test := range []struct {
		name, cff string
		wantGap   bool
	}{
		{name: "response_only", cff: `{"apps":{"Fixture":{"html":["full-marker"]}}}`},
		{name: "js_property", cff: `{"apps":{"Fixture":{"html":["full-marker"],"js":{"fixture.version":""}}}}`, wantGap: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			target, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "full-marker") })
			input := fullInput(target.URL)
			input.CFF = []byte(test.cff)
			result, err := probe(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			if test.wantGap {
				if len(result.CapabilityGaps) != 1 || result.CapabilityGaps[0] != "wappalyzer-browser-js-dom" {
					t.Fatalf("selected JS requirement missing: %v", result.CapabilityGaps)
				}
			} else if len(result.CapabilityGaps) != 0 {
				t.Fatalf("response-only CFF falsely incomplete: %v", result.CapabilityGaps)
			}
		})
	}
}

func TestFullRunnerControlledHTTPSUpgradeAndCrossHostBlock(t *testing.T) {
	t.Run("policy_matrix", func(t *testing.T) {
		base80, _ := url.Parse("http://60.205.145.231/")
		u443, _ := url.Parse("https://60.205.145.231/login")
		u8443, _ := url.Parse("https://60.205.145.231:8443/")
		uOther, _ := url.Parse("https://outside.invalid/")
		if !allowedFullRequestURL(base80, u443, false) || !allowedFullDialPort(base80, "443") {
			t.Fatal("http:80 -> https:443 same-host upgrade should be allowed")
		}
		if allowedFullRequestURL(base80, u8443, false) || allowedFullDialPort(base80, "8443") {
			t.Fatal("http:80 -> https:8443 arbitrary port upgrade must be blocked")
		}
		if allowedFullRequestURL(base80, uOther, false) {
			t.Fatal("cross-host upgrade must be blocked")
		}
		if allowedFullRequestURL(u443, base80, false) {
			t.Fatal("https -> http downgrade must be blocked when AlternateScheme is false")
		}
		baseSamePort, _ := url.Parse("http://60.205.145.231:8443/")
		if !allowedFullRequestURL(baseSamePort, u8443, false) {
			t.Fatal("same-port http -> https upgrade should be allowed")
		}
		if next, outcome := redirectDestination(base80, "https://60.205.145.231/login"); outcome != "" || next == nil || next.String() != "https://60.205.145.231/login" {
			t.Fatalf("redirectDestination rejected 80->443 upgrade: next=%v outcome=%q", next, outcome)
		}
		if next, outcome := redirectDestination(base80, "https://outside.invalid/x"); outcome != "blocked_cross_origin" || next == nil || next.String() != "https://outside.invalid/x" {
			t.Fatalf("redirectDestination failed to report cross-origin block: next=%v outcome=%q", next, outcome)
		}
		capture := &fullCapture{target: base80, host: "60.205.145.231:80"}
		if got := capture.requestHost(u443); got != "60.205.145.231" {
			t.Fatalf("requestHost did not strip :80 on 443 upgrade: %q", got)
		}
	})

	t.Run("end_to_end_80_to_443_with_fixed_ip", func(t *testing.T) {
		httpServer, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://fixture.test/secure")
			w.WriteHeader(301)
			fmt.Fprint(w, "upgrade-to-https")
		})
		httpsServer, _ := enrichmentFixture(t, true, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/secure" {
				t.Errorf("unexpected upgraded path: %s", r.URL.Path)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><title>安全页</title>应付职工薪酬</html>")
		})
		httpAddr := strings.TrimPrefix(httpServer.URL, "http://")
		httpsAddr := strings.TrimPrefix(httpsServer.URL, "https://")
		target, _ := url.Parse("http://fixture.test/")
		capture := &fullCapture{
			ctx:     context.Background(),
			input:   webevidence.ProbeRequest{ID: "up", Protocol: webevidence.Protocol, URL: target.String(), ConnectIP: "127.0.0.1", MaxRequests: 4},
			target:  target,
			timeout: 3 * time.Second,
			host:    "fixture.test:80",
		}
		baseTransport := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				dest := httpAddr
				if port == "443" {
					dest = httpsAddr
				}
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, dest)
			},
		}
		rt := capture.wrap(baseTransport)
		client := &http.Client{Transport: rt}
		resp, err := client.Get("http://fixture.test/")
		if err != nil {
			t.Fatalf("http:80 -> https:443 follow failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 || resp.Request.URL.String() != "https://fixture.test/secure" {
			t.Fatalf("unexpected final response: status=%d url=%s", resp.StatusCode, resp.Request.URL)
		}
		if len(capture.attempts) != 2 || capture.attempts[0].StatusCode != 301 || capture.attempts[1].StatusCode != 200 || capture.attempts[1].TLS == nil {
			t.Fatalf("attempts/TLS mismatch: %+v", capture.attempts)
		}
		if string(capture.attempts[1].Body) != "<html><title>安全页</title>应付职工薪酬</html>" {
			t.Fatalf("upgraded attempt body mismatch: %q", string(capture.attempts[1].Body))
		}
		// Ensure cross-host request through the wrapped transport is still blocked.
		if _, err := client.Get("https://outside.invalid/"); err == nil {
			t.Fatal("cross-host request was not blocked")
		}
	})

	t.Run("cross_host_redirect_recorded_without_connecting", func(t *testing.T) {
		var outsideHits atomic.Int32
		outside, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
			outsideHits.Add(1)
			fmt.Fprint(w, "should-not-be-fetched")
		})
		target, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/favicon.ico" {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("Location", strings.Replace(outside.URL, "127.0.0.1", "outside.invalid", 1)+"/landing")
			w.WriteHeader(302)
			fmt.Fprint(w, "redirect-notice")
		})
		input := fullInput(strings.Replace(target.URL, "127.0.0.1", "origin.fixture.test", 1) + "/start")
		result, err := probe(context.Background(), input)
		if err != nil {
			t.Fatalf("probeFull failed on cross-host redirect: %v", err)
		}
		if outsideHits.Load() != 0 {
			t.Fatalf("cross-host target was contacted %d times", outsideHits.Load())
		}
		if len(result.Redirects) != 1 {
			t.Fatalf("expected 1 recorded redirect, got %+v", result.Redirects)
		}
		step := result.Redirects[0]
		if step.FromURL != input.URL || step.StatusCode != 302 || !strings.HasPrefix(step.ToURL, "http://outside.invalid:") || step.Outcome != "blocked_cross_origin" {
			t.Fatalf("cross-host redirect metadata incomplete: %+v", step)
		}
	})

	t.Run("http_to_https_to_http_downgrade_blocked_before_network", func(t *testing.T) {
		var downgradedHits atomic.Int32
		httpServer, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/downgraded" {
				downgradedHits.Add(1)
				w.WriteHeader(200)
				fmt.Fprint(w, "must-not-be-fetched")
				return
			}
			w.Header().Set("Location", "https://fixture.test/step2")
			w.WriteHeader(301)
			fmt.Fprint(w, "upgrade")
		})
		httpsServer, _ := enrichmentFixture(t, true, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://fixture.test/downgraded")
			w.WriteHeader(302)
			fmt.Fprint(w, "downgrade-attempt")
		})
		httpAddr := strings.TrimPrefix(httpServer.URL, "http://")
		httpsAddr := strings.TrimPrefix(httpsServer.URL, "https://")
		target, _ := url.Parse("http://fixture.test/")
		capture := &fullCapture{
			ctx:     context.Background(),
			input:   webevidence.ProbeRequest{ID: "dg", Protocol: webevidence.Protocol, URL: target.String(), ConnectIP: "127.0.0.1", MaxRequests: 6},
			target:  target,
			timeout: 3 * time.Second,
			host:    "fixture.test",
		}
		baseTransport := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				dest := httpAddr
				if port == "443" {
					dest = httpsAddr
				}
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, dest)
			},
		}
		client := &http.Client{Transport: capture.wrap(baseTransport)}
		_, err := client.Get("http://fixture.test/")
		if !errors.Is(err, errBlockedDowngrade) {
			t.Fatalf("expected errBlockedDowngrade on http->https->http chain, got %v", err)
		}
		if downgradedHits.Load() != 0 {
			t.Fatalf("downgraded HTTP endpoint was contacted %d times", downgradedHits.Load())
		}
		if len(capture.attempts) != 2 || capture.attempts[0].StatusCode != 301 || capture.attempts[1].StatusCode != 302 {
			t.Fatalf("unexpected attempts (downgrade must not be recorded/fetched): %+v", capture.attempts)
		}
		redirects, err := reconcileFullRedirects(context.Background(), target, false, capture.attempts)
		if err != nil {
			t.Fatalf("reconcileFullRedirects failed: %v", err)
		}
		if len(redirects) != 2 || redirects[0].Outcome != "followed" || redirects[1].Outcome != "blocked_downgrade" || redirects[1].ToURL != "http://fixture.test/downgraded" {
			t.Fatalf("unexpected reconciled redirects: %+v", redirects)
		}
	})

	t.Run("probeFull_https_to_http_downgrade_retains_terminal_302", func(t *testing.T) {
		var downgradedHits atomic.Int32
		httpsServer, _ := enrichmentFixture(t, true, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/downgraded" {
				downgradedHits.Add(1)
				fmt.Fprint(w, "must-not-reach")
				return
			}
			w.Header().Set("Location", "http://"+r.Host+"/downgraded")
			w.WriteHeader(302)
			fmt.Fprint(w, "<title>HTTPS Redirect</title>full-marker")
		})
		input := fullInput(strings.Replace(httpsServer.URL, "127.0.0.1", "secure.fixture.test", 1) + "/start")
		result, err := probe(context.Background(), input)
		if err != nil {
			t.Fatalf("probeFull failed instead of preserving terminal 302: %v", err)
		}
		if downgradedHits.Load() != 0 {
			t.Fatalf("downgraded URL was fetched %d times", downgradedHits.Load())
		}
		if result.Response.StatusCode != 302 || len(result.Attempts) != 1 || len(result.Redirects) != 1 {
			t.Fatalf("unexpected result on blocked downgrade: status=%d attempts=%d redirects=%+v", result.Response.StatusCode, len(result.Attempts), result.Redirects)
		}
		if result.Redirects[0].Outcome != "blocked_downgrade" || !strings.HasPrefix(result.Redirects[0].ToURL, "http://secure.fixture.test:") {
			t.Fatalf("wrong downgrade redirect trace: %+v", result.Redirects[0])
		}
	})
}

func TestFullRunnerAlternateSchemePlainHTTPFallbackAndPortIsolation(t *testing.T) {
	plain, _ := enrichmentFixture(t, false, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.WriteHeader(404)
			return
		}
		if r.URL.Path == "/next" {
			fmt.Fprint(w, "<html><title>Plain OK</title>full-marker</html>")
			return
		}
		w.Header().Set("Location", "/next")
		w.WriteHeader(302)
	})
	secure, _ := enrichmentFixture(t, true, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/downgrade" {
			t.Error("HTTPS downgrade reached network")
			return
		}
		w.Header().Set("Location", "http://"+r.Host+"/downgrade")
		w.WriteHeader(302)
		fmt.Fprint(w, "<title>TLS Only</title>full-marker")
	})

	t.Run("unknown_scheme_http_entry_falls_back_after_failed_https_probe", func(t *testing.T) {
		input := fullInput(plain.URL)
		input.AlternateScheme = true
		result, err := probeFull(context.Background(), input)
		if err != nil {
			t.Fatalf("plain HTTP fallback blocked after TLS probe failed: %v (attempts=%+v)", err, result.Attempts)
		}
		if result.Response.StatusCode != 200 || !strings.HasPrefix(result.Response.URL, "http://") {
			t.Fatalf("unexpected response: %+v", result.Response)
		}
		if len(result.Redirects) != 1 || result.Redirects[0].Outcome != "followed" {
			t.Fatalf("plain HTTP redirect trace corrupted: %+v", result.Redirects)
		}
	})

	t.Run("guessed_https_entry_falls_back_to_plain_http", func(t *testing.T) {
		input := fullInput(strings.Replace(plain.URL, "http://", "https://", 1))
		input.AlternateScheme = true
		result, err := probeFull(context.Background(), input)
		if err != nil {
			t.Fatalf("guessed HTTPS entry failed plain HTTP fallback: %v (attempts=%+v)", err, result.Attempts)
		}
		if result.Response.StatusCode != 200 || !strings.HasPrefix(result.Response.URL, "http://") {
			t.Fatalf("unexpected response: %+v", result.Response)
		}
	})

	t.Run("same_ip_https_port_does_not_lock_sibling_http_port", func(t *testing.T) {
		// Probe HTTPS port (which also tries a downgrade redirect that must be blocked),
		// then probe sibling plain HTTP port on the same IP 127.0.0.1.
		secInput := fullInput(secure.URL)
		secResult, err := probeFull(context.Background(), secInput)
		if err != nil || secResult.Response.StatusCode != 302 || len(secResult.Redirects) != 1 || secResult.Redirects[0].Outcome != "blocked_downgrade" {
			t.Fatalf("HTTPS port did not enforce downgrade block: err=%v res=%+v", err, secResult)
		}
		plainInput := fullInput(plain.URL)
		plainInput.AlternateScheme = true
		plainResult, err := probeFull(context.Background(), plainInput)
		if err != nil || plainResult.Response.StatusCode != 200 || !strings.HasPrefix(plainResult.Response.URL, "http://") {
			t.Fatalf("sibling HTTP port on same IP was cross-locked: err=%v res=%+v", err, plainResult)
		}
	})
}
