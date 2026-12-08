package main

import (
	"runtime"
	"testing"

	"github.com/chainreactors/fingers"
	"github.com/chainreactors/fingers/resources"
)

func TestActiveHTTPEngineSkipsPassiveDFAs(t *testing.T) {
	origFingers := resources.FingersHTTPData
	origHub := resources.FingerprinthubWebData
	origEhole := resources.EholeData
	origGoby := resources.GobyData
	origAliases := resources.AliasesData
	p := mustEmbeddedIRBundle(t)
	resources.FingersHTTPData = p.Files["resources/fingers_http.json.gz"].Effective
	resources.FingerprinthubWebData = p.Files["resources/fingerprinthub_web.json.gz"].Effective
	resources.EholeData = p.Files["resources/ehole.json.gz"].Effective
	resources.GobyData = p.Files["resources/goby.json.gz"].Effective
	resources.AliasesData = p.Files["resources/aliases.yaml"].Effective
	defer func() {
		resources.FingersHTTPData = origFingers
		resources.FingerprinthubWebData = origHub
		resources.EholeData = origEhole
		resources.GobyData = origGoby
		resources.AliasesData = origAliases
	}()

	eng, err := fingers.NewActiveHTTPEngine(fingers.FingersEngine, fingers.FingerPrintEngine)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if ms.HeapAlloc > 80<<20 {
		t.Fatalf("expected active engine HeapAlloc <= 80 MiB, got %.1f MiB", float64(ms.HeapAlloc)/(1<<20))
	}
	units := activeUnits(eng)
	if len(units) != 3192 {
		t.Fatalf("expected 3192 active units, got %d", len(units))
	}
	wanted := map[string]bool{}
	for _, u := range units {
		if eng.FingerPrintHub().IsSharedResponseTemplate(u.id) {
			wanted[u.id] = true
			if len(wanted) >= 16 {
				break
			}
		}
	}
	if _, err := eng.FingerPrintHub().MatchSimpleRootTemplates([]byte("HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<html></html>"), nil, "http://127.0.0.1/", "http://127.0.0.1/", wanted); err != nil {
		t.Fatalf("MatchSimpleRootTemplates failed without AC DFA: %v", err)
	}
	runtime.KeepAlive(eng)
}
