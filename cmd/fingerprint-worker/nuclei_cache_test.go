package main

import (
	"fmt"
	"strings"
	"sync"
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
