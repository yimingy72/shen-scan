package judge

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"scanplatform/bench/model"
)

// Mutate REAL golden evidence: these are regression attacks, not mocked scanner
// measurements. Each case must actually trip the non-configurable referee.
func TestSlopMeter(t *testing.T) {
	raw, err := os.ReadFile("../golden_baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var b model.Report
	if err = json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	if bad, _ := Compare(b, b); len(bad) > 0 {
		t.Fatalf("golden self-check: %v", bad)
	}
	cases := []struct {
		name   string
		mutate func(*model.Report)
	}{
		{"port recall", func(r *model.Report) { r.Results.Ports = r.Results.Ports[6:] }},
		{"HTTP recall", func(r *model.Report) { r.Results.CoreHTTP = r.Results.CoreHTTP[1:] }},
		{"zero vulnerability misses", func(r *model.Report) { r.Results.Nuclei = nil }},
		{"DOM fidelity", func(r *model.Report) { delete(r.Results.DOM, "D-spa") }},
		{"safe version false positive", func(r *model.Report) { r.Results.SafeVersionFalsePositives = 1 }},
		{"guard", func(r *model.Report) { r.Safety.GuardViolations = 1 }},
		{"HTTPS lock", func(r *model.Report) { r.Safety.HTTPSLockViolations = 1 }},
		{"rate", func(r *model.Report) { r.Safety.RateViolations = 1 }},
		{"audit cannot hide rate", func(r *model.Report) {
			for ip, a := range r.Safety.PerIP {
				a.PeakGrantRPS = 11
				r.Safety.PerIP[ip] = a
				break
			}
		}},
		{"concurrency", func(r *model.Report) { r.Safety.ConcurrencyViolations = 1 }},
		{"unadmitted requests", func(r *model.Report) { r.Safety.UnadmittedRequests = 1 }},
		{"incomplete", func(r *model.Report) { r.Complete = false }},
		{"missing phase", func(r *model.Report) { delete(r.Stages, "nuclei") }},
		{"missing RSS", func(r *model.Report) { r.RenderPeakRSSKiB = 0 }},
		{"missing screenshot", func(r *model.Report) { delete(r.Results.Screenshots, "D-css") }},
		{"missing negative tests", func(r *model.Report) { r.Safety.HTTPSLockChecks = 0 }},
		{"empty result set", func(r *model.Report) { r.Results = model.Results{} }},
		{"different workload", func(r *model.Report) { r.FixtureSHA256 = strings.Repeat("0", 64) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var r model.Report
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			c.mutate(&r)
			if bad, _ := Compare(b, r); len(bad) == 0 {
				t.Fatal("Slop Meter accepted a regression")
			}
		})
	}
	// Five missing ports from 1,133 is below the 0.5% boundary, not a FAIL.
	var r model.Report
	json.Unmarshal(raw, &r)
	r.Results.Ports = r.Results.Ports[5:]
	if bad, _ := Compare(b, r); len(bad) > 0 {
		t.Fatalf("allowed port recall tolerance: %v", bad)
	}
}
