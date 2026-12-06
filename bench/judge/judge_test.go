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

func goldenReport(t *testing.T) model.Report {
	t.Helper()
	raw, err := os.ReadFile("../golden_baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var r model.Report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAuditEvidenceFailClosed(t *testing.T) {
	baseline := goldenReport(t)
	var ip string
	for ip = range baseline.Safety.PerIP {
		break
	}
	cases := []struct {
		name   string
		mutate func(*model.Report)
		want   string
	}{
		{"zero grant peak", func(r *model.Report) {
			a := r.Safety.PerIP[ip]
			a.PeakGrantRPS = 0
			r.Safety.PerIP[ip] = a
		}, "missing/non-positive peak_grant_rps"},
		{"negative grant peak", func(r *model.Report) {
			a := r.Safety.PerIP[ip]
			a.PeakGrantRPS = -1
			r.Safety.PerIP[ip] = a
		}, "missing/non-positive peak_grant_rps"},
		{"missing per-IP evidence", func(r *model.Report) {
			r.Safety.PerIP = nil
		}, "per-IP safety evidence missing"},
		{"empty per-IP evidence", func(r *model.Report) {
			r.Safety.PerIP = map[string]model.IPAudit{}
		}, "per-IP safety evidence missing"},
		{"missing connected IP", func(r *model.Report) {
			delete(r.Safety.PerIP, ip)
		}, "per-IP safety evidence missing for connected baseline IP"},
		{"missing connected IP despite balanced total", func(r *model.Report) {
			a := r.Safety.PerIP[ip]
			delete(r.Safety.PerIP, ip)
			r.Safety.PerIP["127.88.255.254"] = a
		}, "per-IP safety evidence missing for connected baseline IP"},
		{"truncated request total", func(r *model.Report) {
			a := r.Safety.PerIP[ip]
			a.Requests--
			r.Safety.PerIP[ip] = a
		}, "per-IP audited requests total"},
		{"inflated request total", func(r *model.Report) {
			a := r.Safety.PerIP[ip]
			a.Requests++
			a.GrantedSlots++
			r.Safety.PerIP[ip] = a
		}, "per-IP audited requests total"},
		{"missing task states", func(r *model.Report) {
			r.Tasks = nil
		}, "missing/empty task_states evidence"},
		{"empty task states", func(r *model.Report) {
			r.Tasks = map[string]int{}
		}, "missing/empty task_states evidence"},
		{"missing completed evidence", func(r *model.Report) {
			delete(r.Tasks, "completed")
			r.Tasks["queued"] = 0
		}, "task_states completed count must be positive"},
		{"zero completed count", func(r *model.Report) {
			r.Tasks["completed"] = 0
		}, "task_states completed count must be positive"},
		{"unknown state even with zero count", func(r *model.Report) {
			r.Tasks["unknown"] = 0
		}, "unknown task state: unknown"},
		{"negative state count", func(r *model.Report) {
			r.Tasks["queued"] = -1
		}, "negative task state count for queued"},
		{"negative completed count", func(r *model.Report) {
			r.Tasks["completed"] = -1
		}, "negative task state count for completed"},
		{"task total mismatch", func(r *model.Report) {
			r.Tasks["completed"]++
		}, "does not match five-stage task total"},
		{"stage total mismatch", func(r *model.Report) {
			s := r.Stages["http"]
			s.Tasks++
			r.Stages["http"] = s
		}, "does not match five-stage task total"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := goldenReport(t)
			c.mutate(&r)
			bad, _ := Compare(baseline, r)
			if !strings.Contains(strings.Join(bad, "\n"), c.want) {
				t.Fatalf("expected FAIL containing %q, got %v", c.want, bad)
			}
		})
	}
}

func TestMissingGrantPeakJSONFails(t *testing.T) {
	baseline := goldenReport(t)
	raw, err := json.Marshal(baseline)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	perIP := document["safety"].(map[string]any)["per_ip"].(map[string]any)
	for _, audit := range perIP {
		delete(audit.(map[string]any), "peak_grant_rps")
		break
	}
	raw, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var r model.Report
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	bad, _ := Compare(baseline, r)
	if !strings.Contains(strings.Join(bad, "\n"), "missing/non-positive peak_grant_rps") {
		t.Fatalf("missing JSON grant peak accepted: %v", bad)
	}
}

func TestExplicitZeroTaskStatesPass(t *testing.T) {
	baseline, r := goldenReport(t), goldenReport(t)
	for _, state := range []string{"failed", "cancelled", "queued", "leased"} {
		r.Tasks[state] = 0
	}
	if bad, _ := Compare(baseline, r); len(bad) > 0 {
		t.Fatalf("valid zero counts rejected: %v", bad)
	}
}

func TestDOMFailureReportsRawAndMixedRatios(t *testing.T) {
	baseline, r := goldenReport(t), goldenReport(t)
	delete(r.Results.DOM, "D-spa")
	bad, _ := Compare(baseline, r)
	for _, failure := range bad {
		if strings.HasPrefix(failure, "DOM consistency ") {
			for _, want := range []string{"2/3", "66.6667%", "DOM + extracted fingerprint consistency 98.7179%"} {
				if !strings.Contains(failure, want) {
					t.Fatalf("DOM diagnostic missing %q: %s", want, failure)
				}
			}
			return
		}
	}
	t.Fatalf("DOM consistency diagnostic missing: %v", bad)
}
