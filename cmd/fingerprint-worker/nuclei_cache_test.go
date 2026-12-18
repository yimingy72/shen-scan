package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"scanplatform/internal/webevidence"
)

func TestNucleiCompiledCacheIdentityAndBound(t *testing.T) {
	input := webevidence.MatchRequest{Templates: []webevidence.FingerprintTemplate{{ID: "cache-fixture", Template: nucleiIdentityFixture, SHA256: webevidence.SHA256([]byte(nucleiIdentityFixture)), Source: "first"}}}
	first, err := nucleiUnits(input)
	if err != nil {
		t.Fatal(err)
	}
	input.Templates[0].Source = "second"
	second, err := nucleiUnits(input)
	if err != nil {
		t.Fatal(err)
	}
	if first[0].template != second[0].template || second[0].source != "second" {
		t.Fatal("compiled template not reused or source metadata leaked")
	}
	input.Templates[0].Template = strings.ReplaceAll(nucleiIdentityFixture, "Acme Portal", "Acme Portal v2")
	input.Templates[0].SHA256 = webevidence.SHA256([]byte(input.Templates[0].Template))
	changed, err := nucleiUnits(input)
	if err != nil {
		t.Fatal(err)
	}
	if first[0].template == changed[0].template {
		t.Fatal("cache ignored the content digest")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			u, err := nucleiUnits(input)
			if err != nil {
				t.Error(err)
			} else if u[0].template != changed[0].template {
				t.Error("concurrent cache miss")
			}
		}()
	}
	wg.Wait()
	for i := 0; i < maxNucleiCacheEntries+1; i++ {
		input.Templates[0].ID = fmt.Sprintf("cache-bound-%d", i)
		if _, err := nucleiUnits(input); err != nil {
			t.Fatal(err)
		}
	}
	nucleiCache.Lock()
	defer nucleiCache.Unlock()
	if len(nucleiCache.entries) > maxNucleiCacheEntries || nucleiCache.bytes > maxNucleiCacheBytes {
		t.Fatalf("unbounded cache: entries=%d bytes=%d", len(nucleiCache.entries), nucleiCache.bytes)
	}
	if _, ok := nucleiCache.entries["cache-fixture:"+first[0].hash]; ok {
		t.Fatal("old compiled template not evicted")
	}
}

func TestNuclei546BatchZeroThrashPassiveZeroRequestsAndActivePathDedup(t *testing.T) {
	// Reset cache state for deterministic accounting.
	nucleiCache.Lock()
	nucleiCache.entries = make(map[string]cachedNucleiUnit)
	nucleiCache.order = nil
	nucleiCache.bytes = 0
	nucleiCache.Unlock()

	if maxNucleiCacheEntries < 546 {
		t.Fatalf("maxNucleiCacheEntries=%d must hold at least 546 auto-synced templates without thrashing", maxNucleiCacheEntries)
	}

	templates := make([]webevidence.FingerprintTemplate, 546)
	for i := 0; i < 546; i++ {
		path := fmt.Sprintf("/probe-%d", i)
		if i < 200 {
			path = "/"
		} else if i < 250 {
			path = "/shared-login"
		}
		raw := fmt.Sprintf(`id: acme-batch-%d
info:
  name: Acme Batch %d
  author: shen-test
  severity: info
  tags: tech
  metadata:
    product: acme-batch-%d
http:
  - method: GET
    path: ["{{BaseURL}}%s"]
    matchers:
      - type: word
        part: body
        words: ["acme-batch-%d"]
`, i, i, i, path, i)
		templates[i] = webevidence.FingerprintTemplate{
			ID:       fmt.Sprintf("nt-batch-%d", i),
			Template: raw,
			SHA256:   webevidence.SHA256([]byte(raw)),
			Source:   "nuclei-templates",
		}
	}

	first, err := nucleiUnits(webevidence.MatchRequest{Templates: templates})
	if err != nil {
		t.Fatal(err)
	}
	second, err := nucleiUnits(webevidence.MatchRequest{Templates: templates})
	if err != nil {
		t.Fatal(err)
	}
	for i := range first {
		if first[i].template != second[i].template {
			t.Fatalf("template %d thrashed out of nucleiCache", i)
		}
	}
	nucleiCache.Lock()
	entries, bytes := len(nucleiCache.entries), nucleiCache.bytes
	nucleiCache.Unlock()
	if entries != 546 || bytes > maxNucleiCacheBytes {
		t.Fatalf("unexpected cache state for 546 templates: entries=%d bytes=%d", entries, bytes)
	}

	// Passive replay must never make network requests across all 546 templates.
	var passiveHits atomic.Int64
	passiveServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		passiveHits.Add(1)
	}))
	defer passiveServer.Close()

	var passiveOut []webevidence.Match
	passiveReq := webevidence.MatchRequest{
		Templates: templates,
		Response: webevidence.Response{
			URL:          passiveServer.URL + "/",
			StatusCode:   200,
			Completeness: "full",
			Body:         []byte("acme-batch-0"),
		},
	}
	if err := appendPassiveNuclei(passiveReq, &passiveOut); err != nil {
		t.Fatal(err)
	}
	if passiveHits.Load() != 0 {
		t.Fatalf("passive Nuclei replay made %d network requests, want 0", passiveHits.Load())
	}
	if len(passiveOut) != 1 || passiveOut[0].Name != "acme-batch-0" {
		t.Fatalf("unexpected passive matches: %+v", passiveOut)
	}

	// Active execution must deduplicate same-path GET requests via shared activeTransport.cache.
	var activeRootHits, activeSharedHits atomic.Int64
	input, _ := activeFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			activeRootHits.Add(1)
			fmt.Fprint(w, "acme-batch-0")
		case "/shared-login":
			activeSharedHits.Add(1)
			fmt.Fprint(w, "acme-batch-200")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	input.Templates = append([]webevidence.FingerprintTemplate{}, templates[:10]...)
	input.Templates = append(input.Templates, templates[200:210]...)
	engine := fixtureEngine(t, `[]`, `[]`, `{"fingerprint":[]}`)
	matches, out, err := executeActive(engine, input)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Complete || len(out.CompletedRuleIDs) != 20 {
		t.Fatalf("incomplete active Nuclei batch: %+v", out)
	}
	if activeRootHits.Load() != 1 || activeSharedHits.Load() != 1 || out.Requests != 2 {
		t.Fatalf("same-path Nuclei requests were not deduplicated: root=%d shared=%d out.Requests=%d",
			activeRootHits.Load(), activeSharedHits.Load(), out.Requests)
	}
	if out.ReusedRequests == nil || *out.ReusedRequests < 18 {
		t.Fatalf("expected >=18 reused requests across 20 shared-path rules, got %v", out.ReusedRequests)
	}
	if len(matches) != 2 {
		t.Fatalf("expected 2 matched products (acme-batch-0 and acme-batch-200), got %+v", matches)
	}
}
