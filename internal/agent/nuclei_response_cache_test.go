package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

type nucleiCacheTestTransport struct {
	calls   atomic.Int32
	headers http.Header
}

func (b *nucleiCacheTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	b.calls.Add(1)
	return &http.Response{StatusCode: 200, Header: b.headers.Clone(), Body: io.NopCloser(strings.NewReader("complete read-only fixture")), ContentLength: 26}, nil
}

func TestNucleiMicrocacheIdentityTTLAndMutationIsolation(t *testing.T) {
	scope := nucleiCacheScope{"run", "source", "worker", "session", 1}
	r, _ := http.NewRequest("GET", "https://fixture.test/path", nil)
	r.Header.Set("Accept-Encoding", "identity")
	key := nucleiResponseKey(scope, "127.0.0.1", r)
	if key == "" {
		t.Fatal("missing identity")
	}
	cache := &nucleiResponseCache{}
	cache.put(key, nucleiCachedResponse{time.Now(), 200, http.Header{"X-Test": {"original"}}, []byte("original")})
	got := cache.get(key, r)
	if got == nil {
		t.Fatal("miss")
	}
	got.Header.Set("X-Test", "mutated")
	got.Body.Close()
	if next := cache.get(key, r); next == nil || next.Header.Get("X-Test") != "original" {
		t.Fatal("cache response mutated")
	} else {
		next.Body.Close()
	}
	for _, changed := range []nucleiCacheScope{{"other", "source", "worker", "session", 1}, {"run", "source", "worker", "session", 2}, {"run", "source", "worker", "other", 1}, {"run", "other", "worker", "session", 1}, {"run", "source", "other", "session", 1}} {
		if cache.get(nucleiResponseKey(changed, "127.0.0.1", r), r) != nil {
			t.Fatal("crossed execution fence")
		}
	}
	changed := r.Clone(context.Background())
	changed.URL.Scheme = "http"
	if cache.get(nucleiResponseKey(scope, "127.0.0.1", changed), changed) != nil {
		t.Fatal("crossed HTTPS lock")
	}
	changed = r.Clone(context.Background())
	changed.Header.Set("Accept-Language", "other")
	if cache.get(nucleiResponseKey(scope, "127.0.0.1", changed), changed) != nil {
		t.Fatal("crossed header identity")
	}
	cache.Lock()
	old := cache.entries[key]
	old.at = time.Now().Add(-nucleiCacheTTL)
	cache.entries[key] = old
	cache.Unlock()
	if cache.get(key, r) != nil || cache.bytes != 0 {
		t.Fatal("TTL did not expire")
	}
}

func TestNucleiMicrocacheRejectsStateAndBounds(t *testing.T) {
	scope := nucleiCacheScope{"run", "source", "worker", "session", 1}
	for _, header := range []string{"Cookie", "Authorization", "Proxy-Authorization", "X-Api-Key", "Range", "If-None-Match"} {
		r, _ := http.NewRequest("GET", "http://fixture.test/path", nil)
		r.Header.Set(header, "present")
		if nucleiResponseKey(scope, "127.0.0.1", r) != "" {
			t.Fatalf("cached stateful %s", header)
		}
	}
	for _, method := range []string{"POST", "HEAD", "PUT", "DELETE"} {
		r, _ := http.NewRequest(method, "http://fixture.test/path", nil)
		if nucleiResponseKey(scope, "127.0.0.1", r) != "" {
			t.Fatalf("cached %s", method)
		}
	}
	r, _ := http.NewRequest("GET", "http://fixture.test/path", strings.NewReader("state"))
	if nucleiResponseKey(scope, "127.0.0.1", r) != "" {
		t.Fatal("cached GET body")
	}
	for _, headers := range []http.Header{{"Set-Cookie": {"session=state"}}, {"Vary": {"Accept", "*"}}, {"Cache-Control": {"private"}}, {"Cache-Control": {"public, no-store"}}, {"Cache-Control": {"no-cache"}}} {
		cache := &nucleiResponseCache{}
		cache.put("key", nucleiCachedResponse{time.Now(), 200, headers, []byte("body")})
		if len(cache.entries) != 0 {
			t.Fatalf("cached stateful response %v", headers)
		}
	}
	cache := &nucleiResponseCache{}
	var workers sync.WaitGroup
	for i := 0; i < 128; i++ {
		workers.Add(1)
		go func(i int) {
			defer workers.Done()
			key := fmt.Sprint(i)
			cache.put(key, nucleiCachedResponse{time.Now(), 200, http.Header{}, make([]byte, nucleiCacheBody)})
			if response := cache.get(key, r); response != nil {
				response.Body.Close()
			}
		}(i)
	}
	workers.Wait()
	if cache.bytes > nucleiCacheBytes || len(cache.entries) > 64 {
		t.Fatal("cache exceeded bounded storage")
	}
}

func TestNucleiCacheAcceptsOnlyCompleteCurrentFingerprintEvidence(t *testing.T) {
	a := &Agent{workerID: "worker", cfg: Config{SessionID: "session"}, policy: targetPolicy{allowPrivate: true}}
	task := Task{ID: "source", RunID: "run", AttemptNo: 2}
	body := []byte("complete read-only fixture")
	response := webevidence.Response{URL: "http://fixture.test/path", ConnectIP: "127.0.0.1", Host: "fixture.test", ObservedAt: time.Now(), StatusCode: 200, Completeness: "full", RequestRaw: "GET /path HTTP/1.1\r\nHost: fixture.test\r\nUser-Agent: fixture\r\n\r\n", Body: body, BodySHA256: webevidence.SHA256(body)}
	evidence, _ := json.Marshal(webEvidenceEnvelope{Probe: webevidence.ProbeResult{Response: response}})
	obs := Observation{Kind: "http", Evidence: string(evidence), WebScanOptions: &webevidence.WebScanOptions{FingerprintMode: "fast-v1"}}
	a.retainFingerprintObservation(context.Background(), task, &obs)
	request, _ := http.NewRequest("GET", response.URL, nil)
	request.Header.Set("User-Agent", "fixture")
	ctx := context.WithValue(context.Background(), nucleiCacheScopeKey{}, nucleiCacheScope{"run", "source", "worker", "session", 2})
	base := &nucleiCacheTestTransport{}
	got, err := a.nucleiCachedRoundTrip(ctx, Endpoint{IP: response.ConnectIP}, request, base)
	if err != nil || got == nil || base.calls.Load() != 0 {
		t.Fatalf("retained response not reused: %v calls=%d", err, base.calls.Load())
	}
	got.Body.Close()
	response.BodySHA256 = "tampered"
	evidence, _ = json.Marshal(webEvidenceEnvelope{Probe: webevidence.ProbeResult{Response: response}})
	obs.Evidence = string(evidence)
	a.nucleiResponses = nucleiResponseCache{}
	a.retainFingerprintObservation(context.Background(), task, &obs)
	if len(a.nucleiResponses.entries) != 0 {
		t.Fatal("accepted tampered body")
	}
}

func TestClusterReceiptCanBroadcastButCannotInventExchange(t *testing.T) {
	proxy := &scopeProxy{}
	request := "GET /health HTTP/1.1\r\nHost: fixture.test\r\n\r\n"
	response := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	if proxy.hasUpstreamExchange(request, response) {
		t.Fatal("invented upstream receipt")
	}
	proxy.recordExchange(request, response, false)
	for i := 0; i < 32; i++ {
		if !proxy.hasUpstreamExchange(request, response) {
			t.Fatal("cluster lost immutable exchange")
		}
	}
	if proxy.hasUpstreamExchange(request, strings.Replace(response, "ok", "no", 1)) {
		t.Fatal("accepted changed body")
	}
}

func TestNucleiCacheCannotBypassCancellationOrControlEndpointGuard(t *testing.T) {
	scope := nucleiCacheScope{"run", "source", "worker", "session", 1}
	ctx := context.WithValue(context.Background(), nucleiCacheScopeKey{}, scope)
	request, _ := http.NewRequest("GET", "http://control.test:8080/health", nil)
	a := &Agent{policy: targetPolicy{allowPrivate: true, controlHost: "control.test", controlPort: "8080"}}
	a.nucleiResponses.put(nucleiResponseKey(scope, "127.0.0.1", request), nucleiCachedResponse{time.Now(), 200, http.Header{}, []byte("ready")})
	base := &nucleiCacheTestTransport{}
	if response, err := a.nucleiCachedRoundTrip(ctx, Endpoint{IP: "127.0.0.1"}, request, base); err == nil || response != nil || base.calls.Load() != 0 {
		t.Fatal("cached control-plane endpoint bypassed target guard")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if response, err := a.nucleiCachedRoundTrip(cancelled, Endpoint{IP: "127.0.0.1"}, request, base); err == nil || response != nil || base.calls.Load() != 0 {
		t.Fatal("cancelled execution reused evidence or reached transport")
	}
}
