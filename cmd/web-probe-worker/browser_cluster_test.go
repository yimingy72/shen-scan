package main

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
	"scanplatform/webprobe/browserfp"
)

func clusterFixture() webevidence.BrowserRequest {
	body := []byte(`<html><head><title>Default gateway</title></head><body><h1>Ready</h1></body></html>`)
	seed := staticSeedFixture(body, "text/html; charset=utf-8")
	return webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: "original", URL: seed.URL, CFFSHA256: "rules", WebScanOptions: &webevidence.WebScanOptions{Screenshot: true}}, Parent: webevidence.BrowserParentIdentity{TaskID: "parent", AttemptNo: 1, CompletionID: "completion", ObservationID: "source-asset"}, Seed: &seed}
}

func staticSeedFixture(body []byte, contentType string) webevidence.Response {
	headers := http.Header{}
	if contentType != "" {
		headers.Set("Content-Type", contentType)
	}
	return webevidence.Response{URL: "http://cluster.test/a", Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body), Completeness: "full", StatusCode: 200, Headers: headers}
}

func TestRenderClusterProofAndIsolation(t *testing.T) {
	input := clusterFixture()
	key, sig := renderClusterKey(input, true)
	if key == "" || len(sig) != 16 {
		t.Fatal("static page not indexed")
	}
	copyInput := input
	copySeed := *input.Seed
	copyInput.Seed = &copySeed
	copyInput.URL = "http://cluster.test/b"
	copySeed.URL = copyInput.URL
	copyInput.ID = "other"
	copyInput.Parent.ObservationID = "new-asset"
	if k, _ := renderClusterKey(copyInput, true); k != key {
		t.Fatal("byte-identical sibling was not grouped")
	}
	copyInput.Parent.AttemptNo++
	if k, _ := renderClusterKey(copyInput, true); k == key {
		t.Fatal("reused across parent attempts")
	}
	if k, _ := renderClusterKey(input, false); k != "" {
		t.Fatal("location-dependent JS globals eligible for reuse")
	}
	retry := input
	retry.Identity.AttemptNo++
	if k, _ := renderClusterKey(retry, true); k == key {
		t.Fatal("reused evidence across child lease attempts")
	}
	for _, unsafe := range []string{`<script>1</script>`, `<link rel="stylesheet" href="/a.css">`, `<form action="/login">`, `<img src="/logo">`, `<style>@import '/a.css';</style>`, `<p style="background:image-set('/a.png' 1x)">`, `<p style="background:u\72l('/a.png')">`, `<p onclick="x()">`, `<meta http-equiv="refresh" content="0">`, `<svg></svg>`, `<img srcset="data:, 1x, /external.png 2x">`, `<input autofocus>`, `<style>a:visited{color:red}</style>`, `<link rel="stylesheet" href="data:text/css,body{}">`} {
		if _, ok := staticStructure(staticSeedFixture([]byte(unsafe), "text/html; charset=utf-8")); ok {
			t.Fatalf("unsafe template eligible: %s", unsafe)
		}
	}
	changed := input
	changedSeed := *input.Seed
	changed.Seed = &changedSeed
	changedSeed.Body = []byte(strings.ReplaceAll(string(input.Seed.Body), "Ready", "Other"))
	changedSeed.DecodedBytes = len(changedSeed.Body)
	changedSeed.BodySHA256 = webevidence.SHA256(changedSeed.Body)
	if k, s := renderClusterKey(changed, true); s != sig || k == key {
		t.Fatal("same SimHash incorrectly proves equal content")
	}
}

func TestWAFBlockPageNeverReusesStaticRender(t *testing.T) {
	input := clusterFixture()
	input.Seed.Headers.Set("Cf-Mitigated", "challenge")
	if key, _ := renderClusterKey(input, true); key != "" {
		t.Fatal("a WAF challenge reused a sibling screenshot")
	}
}

func TestStaticDefaultPageStyleAndNavigation(t *testing.T) {
	for _, plan := range []browserfp.Plan{
		{JS: []browserfp.JSPath{{Key: "location.href"}}},
		{DOM: []browserfp.DOMSelector{{Selector: "a", Properties: []string{"href"}}}},
		{DOM: []browserfp.DOMSelector{{Selector: "input:focus"}}},
	} {
		if staticBrowserPlan(plan) {
			t.Fatal("origin or interaction dependent plan eligible for reuse")
		}
	}
	if !staticBrowserPlan(browserfp.Plan{DOM: []browserfp.DOMSelector{{Selector: "#ready", Text: true}}}) {
		t.Fatal("static text plan rejected")
	}
	body := []byte(`<html><head><style>body{width:35em;margin:0 auto;font-family:Tahoma,Verdana,Arial,sans-serif}</style></head><body><h1>Welcome to nginx!</h1><a href="http://nginx.org/">nginx.org</a></body></html>`)
	seed := staticSeedFixture(body, "text/html; charset=utf-8")
	if _, ok := staticStructureAt(seed, "http://cluster.test/a"); !ok {
		t.Fatal("self-contained default page rejected")
	}
	if _, ok := staticStructureAt(seed, "http://nginx.org/a"); ok {
		t.Fatal("origin-dependent visited navigation accepted")
	}
	input := clusterFixture()
	input.Seed.Headers.Set("Refresh", "1;url=/next")
	if key, _ := renderClusterKey(input, true); key != "" {
		t.Fatal("HTTP refresh page eligible")
	}
	var cache renderCache
	e, _, _ := cache.borrow(context.Background(), "network")
	cache.finish("network", "sig", e, webevidence.BrowserResult{Complete: true, Requests: 1}, nil, "body")
	if len(e.raw) != 0 {
		t.Fatal("network-dependent render was cached")
	}
}

func TestRenderCacheConcurrentOwnerFailureAndBound(t *testing.T) {
	var cache renderCache
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	owner, isOwner, err := cache.borrow(ctx, "one")
	if err != nil || !isOwner {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e, owner, err := cache.borrow(ctx, "one")
			if err != nil || owner || e == nil {
				t.Error("singleflight owner leak", err)
			}
		}()
	}
	result := webevidence.BrowserResult{ID: "original", Complete: true, Parent: clusterFixture().Parent, Screenshot: &webevidence.BrowserScreenshot{PNG: []byte("bounded-image")}}
	cache.finish("one", "signature", owner, result, nil, "body-hash")
	wg.Wait()
	hit := reusedRender(owner, clusterFixture())
	hit.Screenshot.PNG[0] = 'X'
	if string(reusedRender(owner, clusterFixture()).Screenshot.PNG) != "bounded-image" || hit.Requests != 0 || hit.RenderSource.ID != "original" {
		t.Fatal("cache aliases mutable evidence or loses source")
	}
	e, _, _ := cache.borrow(ctx, "failure")
	cache.finish("failure", "", e, result, context.Canceled, "")
	_, owner2, _ := cache.borrow(ctx, "failure")
	if !owner2 {
		t.Fatal("failed owner poisoned cache")
	}
	for i := 0; i < 80; i++ {
		e, own, err := cache.borrow(ctx, strings.Repeat("k", i+1))
		if err != nil {
			t.Fatal(err)
		}
		if own {
			cache.finish(strings.Repeat("k", i+1), "", e, result, nil, "")
		}
	}
	cache.Lock()
	defer cache.Unlock()
	if len(cache.entries) > 64 || cache.bytes > 8<<20 {
		t.Fatal("cache exceeded bounds")
	}
}
