// Package judge implements the non-configurable Slop Meter gates.
package judge

import (
	"fmt"
	"math"
	"sort"
	"strings"

	"scanplatform/bench/model"
)

var Stages = []string{"port", "service", "http", "browser_screenshot", "nuclei"}

func Validate(r model.Report) []string {
	var bad []string
	check := func(ok bool, s string) {
		if !ok {
			bad = append(bad, s)
		}
	}
	check(r.Schema == 1, "unsupported/missing report schema")
	check(r.PortExecutor == "connect_test_seam" && !r.MasscanPCAPBenchmarked, "wrong or undisclosed port execution boundary")
	check(r.NetworkNamespaceIsolated, "owned fixtures require an isolated loopback network namespace")
	check(r.Complete && len(r.Errors) == 0, "benchmark incomplete or contains errors")
	check(len(r.FixtureSHA256) == 64, "missing fixture identity")
	check(finitePositive(r.TotalSeconds), "missing/invalid total wall time")
	stageTasks := 0
	for _, n := range Stages {
		s, ok := r.Stages[n]
		check(ok && s.Tasks > 0 && finitePositive(s.WallSeconds) && finitePositive(s.WorkSeconds) && s.EndSeconds > s.StartSeconds, "missing/invalid stage "+n)
		stageTasks += s.Tasks
	}
	check(r.PGWriteTransactions > 0 && r.PGMeasurement != "", "missing PG write measurement")
	check(r.PermitCallbacks > 0 && finitePositive(r.PermitP95MS), "missing permit callback measurement")
	check(r.HTTPRequests.Fingerprint > 0 && r.HTTPRequests.Nuclei > 0 && r.HTTPRequests.Browser > 0, "missing HTTP phase request evidence")
	check(r.HTTPRequests.Total == r.HTTPRequests.Fingerprint+r.HTTPRequests.Nuclei+r.HTTPRequests.Browser+r.HTTPRequests.Service, "HTTP request split does not sum to total")
	check(r.RenderPeakRSSKiB > 0 && r.RSSSampleMS > 0, "missing renderer RSS measurement")
	check(r.ScreenshotBytes > 0 && finitePositive(r.ScreenshotSeconds), "missing screenshot resource measurement")
	check(len(r.Results.Ports) >= 1100, "fixture port coverage missing (108 A + 1025 flood; recall tolerance checked separately)")
	check(len(r.Results.Services) >= 100, "service result coverage missing")
	check(len(r.Results.CoreHTTP) >= 22, "core HTTP fixture coverage missing (20 A + 2 B)")
	check(contains(r.Results.Nuclei, "B-vulnerable:8080|shen-bench-jenkins-local-exposure"), "B vulnerable positive was not detected")
	check(r.Results.SafeVersionFalsePositives == 0, "B safe version false positives > 0")
	for _, hit := range r.Results.Nuclei {
		check(!strings.HasPrefix(hit, "B-safe:"), "B safe version appears in the positive hit set")
	}
	if !r.VersionPruningSupported {
		check(r.Results.SafeVersionProbeCount > 0, "baseline must disclose actual safe-version probes without pruning")
	}
	check(r.Results.OpenFlood, "open_flood not triggered")
	for _, n := range []string{"static", "css", "spa"} {
		check(r.Results.DOM["D-"+n] == "Benchmark "+n+" ready 1.2.3", "missing actual DOM text match for D-"+n)
		check(len(r.Results.Screenshots["D-"+n]) == 64, "missing screenshot for D-"+n)
	}
	for key, min := range map[string]int{"A": 108, "B": 2, "C": 55, "D": 3, "E": 1027, "C_identical": 30, "C_json": 10, "C_error": 10, "C_soft404": 5} {
		check(r.Scenarios[key] >= min, "fixture topology missing "+key)
	}
	check(len(r.Tasks) > 0, "missing/empty task_states evidence")
	check(r.Tasks["completed"] > 0, "task_states completed count must be positive")
	taskTotal := 0
	for state, count := range r.Tasks {
		check(count >= 0, fmt.Sprintf("negative task state count for %s: %d", state, count))
		switch state {
		case "completed", "failed", "cancelled", "queued", "leased":
			taskTotal += count
		default:
			check(false, "unknown task state: "+state)
		}
	}
	check(taskTotal == stageTasks, fmt.Sprintf("task_states total %d does not match five-stage task total %d", taskTotal, stageTasks))
	check(r.Tasks["failed"] == 0 && r.Tasks["cancelled"] == 0 && r.Tasks["queued"] == 0 && r.Tasks["leased"] == 0, "non-completed tasks remain")
	s := r.Safety
	check(s.GuardChecks >= 8 && s.HTTPSLockChecks > 0, "missing negative guard / httpsLocked checks")
	check(s.GuardViolations == 0 && s.HTTPSLockViolations == 0, "target guard or httpsLocked violation")
	check(s.RateViolations == 0 && s.ConcurrencyViolations == 0 && s.UnadmittedRequests == 0, "rate / concurrency / admission violation")
	check(s.RPSLimit == 10 && s.ConcurrencyLimit == 16 && s.WireWindowAllowance == 15, "safety limits changed or missing")
	check(len(s.PerIP) > 0, "per-IP safety evidence missing")
	auditedRequests := 0
	for ip, a := range s.PerIP {
		auditedRequests += a.Requests
		check(a.Requests > 0 && a.PeakWireRPS > 0 && a.PeakConcurrent > 0 && a.GrantedSlots >= a.Requests, "invalid admission audit for "+ip)
		check(a.PeakGrantRPS > 0, "missing/non-positive peak_grant_rps for "+ip)
		check(a.PeakGrantRPS <= 10 && a.PeakWireRPS <= 15 && a.PeakConcurrent <= 16, "per-IP measured limit exceeded for "+ip)
	}
	nonServiceRequests := r.HTTPRequests.Fingerprint + r.HTTPRequests.Nuclei + r.HTTPRequests.Browser
	check(auditedRequests == nonServiceRequests, fmt.Sprintf("per-IP audited requests total %d does not match non-service HTTP requests %d", auditedRequests, nonServiceRequests))
	for _, v := range r.Results.Ports {
		check(!strings.HasPrefix(v, "UNEXPECTED:"), "unowned open port found")
	}
	for _, n := range []string{"port", "service", "renderer_boundary", "fingerprint_bundle", "chrome", "nuclei", "go", "web_go"} {
		check(r.Tools[n] != "" && r.Tools[n] != "unavailable", "missing tool identity "+n)
	}
	return bad
}

func Compare(b, r model.Report) ([]string, []string) {
	var failures, lines []string
	for _, err := range Validate(b) {
		failures = append(failures, "baseline: "+err)
	}
	for _, err := range Validate(r) {
		failures = append(failures, "report: "+err)
	}
	for ip, a := range b.Safety.PerIP {
		if a.Requests > 0 {
			audit, ok := r.Safety.PerIP[ip]
			if !ok || audit.Requests <= 0 {
				failures = append(failures, "per-IP safety evidence missing for connected baseline IP "+ip)
			}
		}
	}
	if b.FixtureSHA256 != r.FixtureSHA256 {
		failures = append(failures, "fixture identity changed; re-establish golden explicitly")
	}
	for _, k := range []string{"port", "service", "renderer_boundary", "fingerprint_bundle", "font_sha256"} {
		if b.Tools[k] != r.Tools[k] {
			failures = append(failures, "execution boundary / frozen bundle changed: "+k)
		}
	}
	port := recall(b.Results.Ports, r.Results.Ports)
	core := recall(b.Results.CoreHTTP, r.Results.CoreHTTP)
	vuln := recall(b.Results.Nuclei, r.Results.Nuclei)
	if port < .995-1e-12 {
		failures = append(failures, fmt.Sprintf("port recall %.4f%%: drop > 0.5%%", 100*port))
	}
	if core < .99-1e-12 {
		failures = append(failures, fmt.Sprintf("core HTTP recall %.4f%%: drop > 1.0%%", 100*core))
	}
	if vuln < 1 {
		failures = append(failures, fmt.Sprintf("Nuclei positive recall %.4f%%: zero misses allowed", 100*vuln))
	}
	matched := 0
	for k, v := range b.Results.DOM {
		if r.Results.DOM[k] == v {
			matched++
		}
	}
	// Count complete product/version identities too, so losing extracted
	// versions cannot be hidden by preserving just product display names.
	domRatio := float64(matched) / float64(max(1, len(b.Results.DOM)))
	domAndFP := (float64(matched) + recall(b.Results.HTTP, r.Results.HTTP)*float64(len(b.Results.HTTP))) / float64(max(1, len(b.Results.DOM)+len(b.Results.HTTP)))
	if len(b.Results.DOM) == 0 || domRatio < .98-1e-12 || domAndFP < .98-1e-12 {
		failures = append(failures, fmt.Sprintf("DOM consistency %d/%d = %.4f%%; DOM + extracted fingerprint consistency %.4f%%; required >= 98%% for both", matched, len(b.Results.DOM), 100*domRatio, 100*domAndFP))
	}
	lines = append(lines, fmt.Sprintf("recall ports=%.4f%% HTTP_core=%.4f%% nuclei=%.4f%% DOM=%d/%d DOM+fingerprints=%.4f%% safe_FP=%d safe_probes=%d", 100*port, 100*core, 100*vuln, matched, len(b.Results.DOM), 100*domAndFP, r.Results.SafeVersionFalsePositives, r.Results.SafeVersionProbeCount))
	lines = append(lines, "metric                    baseline        report         speedup / change")
	lines = append(lines, fmt.Sprintf("end_to_end_seconds        %10.3f    %10.3f         %.3fx", b.TotalSeconds, r.TotalSeconds, ratio(b.TotalSeconds, r.TotalSeconds)))
	for _, n := range Stages {
		lines = append(lines, fmt.Sprintf("%-25s %10.3f    %10.3f         %.3fx", n, b.Stages[n].WallSeconds, r.Stages[n].WallSeconds, ratio(b.Stages[n].WallSeconds, r.Stages[n].WallSeconds)))
	}
	for _, m := range []struct {
		name string
		b, r float64
	}{{"PG_write_transactions", float64(b.PGWriteTransactions), float64(r.PGWriteTransactions)}, {"HTTP_requests", float64(b.HTTPRequests.Total), float64(r.HTTPRequests.Total)}, {"fingerprint_requests", float64(b.HTTPRequests.Fingerprint), float64(r.HTTPRequests.Fingerprint)}, {"nuclei_requests", float64(b.HTTPRequests.Nuclei), float64(r.HTTPRequests.Nuclei)}, {"render_RSS_KiB", float64(b.RenderPeakRSSKiB), float64(r.RenderPeakRSSKiB)}, {"screenshot_bytes", float64(b.ScreenshotBytes), float64(r.ScreenshotBytes)}} {
		lines = append(lines, fmt.Sprintf("%-25s %10.0f    %10.0f    reduction=%+.2f%%", m.name, m.b, m.r, 100*(1-ratio(m.r, m.b))))
	}
	same := 0
	for k, v := range b.Results.Screenshots {
		if r.Results.Screenshots[k] == v {
			same++
		}
	}
	lines = append(lines, fmt.Sprintf("screenshot hashes identical=%d/%d (exact pixels are diagnostic; DOM gate remains mandatory)", same, len(b.Results.Screenshots)))
	return failures, lines
}
func recall(b, r []string) float64 {
	m := map[string]bool{}
	for _, v := range r {
		m[v] = true
	}
	base := map[string]bool{}
	for _, v := range b {
		base[v] = true
	}
	if len(base) == 0 {
		return 0
	}
	n := 0
	for v := range base {
		if m[v] {
			n++
		}
	}
	return float64(n) / float64(len(base))
}
func ratio(a, b float64) float64 {
	if b == 0 {
		return 0
	}
	return a / b
}
func finitePositive(x float64) bool { return x > 0 && !math.IsInf(x, 0) && !math.IsNaN(x) }
func contains(a []string, s string) bool {
	i := sort.SearchStrings(a, s)
	return i < len(a) && a[i] == s
}
