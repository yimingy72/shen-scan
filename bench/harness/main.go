// harness runs the production Control + PostgreSQL + Agent pipeline against
// owned fixtures. The only substituted processes are disclosed local adapters.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"scanplatform/bench/model"
	"scanplatform/internal/agent"
	"scanplatform/internal/control"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}
func run() error {
	owned := flag.Bool("owned-local", false, "explicit authorization for the owned loopback lab only")
	race := flag.Bool("race-tests", false, "run all module race tests using an isolated native PostgreSQL")
	reportPath := flag.String("report", "bench/report.json", "output report")
	flag.Parse()
	if !*owned || os.Getenv("SHEN_BENCH_OWNED_LOCAL") != "1" {
		return fmt.Errorf("both --owned-local and SHEN_BENCH_OWNED_LOCAL=1 are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	setup := time.Now()
	base, closePG, err := database(ctx)
	if err != nil {
		return err
	}
	defer closePG()
	if *race {
		return raceTests(ctx, base)
	}
	db, dsn, closeDB, err := isolatedDB(ctx, base)
	if err != nil {
		return err
	}
	defer closeDB()
	adminPass, join := token(), token()
	os.Setenv("SCAN_ADMIN_USERNAME", "admin")
	os.Setenv("SCAN_ADMIN_PASSWORD", adminPass)
	// Prove default admission rejects protected literals before the lab opts in.
	os.Setenv("SCAN_ALLOW_PRIVATE_TARGETS", "false")
	defaultServer, err := control.New(ctx, dsn, join)
	if err != nil {
		return err
	}
	guards, violations := guardChecks(defaultServer.Handler(), adminPass)
	defaultServer.Close()
	os.Setenv("SCAN_ALLOW_PRIVATE_TARGETS", "true")
	server, err := control.New(ctx, dsn, join)
	if err != nil {
		return err
	}
	defer server.Close()
	lab, err := startLab()
	if err != nil {
		return err
	}
	defer lab.Close()
	obs := newObserver(server.Handler())
	central := httptest.NewServer(obs)
	defer central.Close()
	sessionCookie, err := loginHarness(ctx, central.URL, "admin", adminPass)
	if err != nil {
		return err
	}
	api := func(method, path string, in, out any) error {
		return call(ctx, central.URL, sessionCookie, method, path, in, out)
	}
	// Local Nuclei template is a synthetic versioned exposure, never a CVE claim.
	raw, err := os.ReadFile("bench/templates/jenkins-local-exposure.yaml")
	if err != nil {
		return err
	}
	rule, err := rulelib.ParseNucleiOriginal(string(raw))
	if err != nil {
		return err
	}
	rule.Enabled = true
	if err = api("POST", "/api/library", rule, &rule); err != nil {
		return err
	}
	for _, kind := range []string{"static", "css", "spa"} {
		p := "Bench DOM " + kind
		fp, _ := json.Marshal(map[string]any{"dom": map[string]any{"#bench-key": map[string]string{"text": "^Benchmark " + kind + ` ready 1\.2\.3$`}}})
		r := rulelib.Rule{ID: "bench-dom-" + kind, Kind: "http", Name: p, Engine: "httpx-cff", Severity: "info", Enabled: true, Revision: 1, Fingerprint: fp, Definition: rulelib.Definition{Product: p}}
		if err = api("POST", "/api/library", r, nil); err != nil {
			return err
		}
	}
	if err = installWriteObserver(ctx, db); err != nil {
		return err
	}
	if _, err = db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		return err
	}
	// Exclude setup and pool configuration from the measured transaction window.
	if _, err = db.Exec(ctx, `TRUNCATE bench_write_transactions`); err != nil {
		return err
	}
	r := model.Report{Schema: 1, Tools: toolVersions(), SetupSeconds: time.Since(setup).Seconds(), PGMeasurement: "committed row-writing transactions in this isolated schema; transactional AFTER ROW receipt triggers, including observer overhead; setup excluded", RSSSampleMS: 25, Scenarios: lab.scenarioCounts(), Errors: []string{}, OSFirewallIsolationVerified: false, VersionPruningSupported: false}
	r.PortExecutor = "connect_test_seam"
	r.Tools["runtime_gomaxprocs"] = strconv.Itoa(runtime.GOMAXPROCS(0))
	r.Tools["runtime_num_cpu"] = strconv.Itoa(runtime.NumCPU())
	r.NetworkNamespaceIsolated = os.Getenv("SHEN_BENCH_NETNS") == "1"
	r.Tools["font_sha256"] = fmt.Sprintf("%x", sha256.Sum256(lab.font))
	r.Boundaries = []string{"existing Agent connect TEST executor; benchmark-only claim wrapper fills test_ports with the complete dispatched interval; no Masscan / pcap / raw SYN measurement or forged capture statistics; TCP test executor does not model Masscan packet pacing", "native greeting/TLS/HTTP service adapter, not Nmap -sV", "real production Control, PostgreSQL, task/attempt/session fences, quotas, permits, Agent, frozen embedded fingerprint bundle, HTTP helper and Nuclei CLI", "owned-local Go TEST browser IPC via overlay with real Chrome, Fetch interception, Agent admission and PG PNG upload; production root/UID/firewall preflight is NOT verified", "B safe versions are actually probed: the baseline has product routing but no version pruning", "stage spans overlap; work_seconds sums leased task durations, including admission and queueing; not serial CPU time", "HTTP counts are received requests at all owned fixture origins, split by phase; failed pre-HTTP connections are not counted as HTTP messages", "RSS is sampled renderer IPC process plus Chrome descendant VmRSS sum; shared pages may be double counted and sub-25ms peaks can be missed"}
	r.Boundaries = append(r.Boundaries, "production Go service prefilter and fast/slow lanes precede the unchanged native adapter; native service HTTP uses the same actual-IP admission and the existing service traffic tag; credit observer reconstructs the returned lease slot schedule; passive full-profile rate pooling remains bounded by each pre-reserved claim segment")
	r.FixtureSHA256, err = fixtureHash()
	if err != nil {
		return err
	}
	started := time.Now()
	os.Remove("bench/.cache/screenshot-events.jsonl")
	obs.epoch = started
	var runIDs []string
	create := func(name string, targets, modes []string, opt webevidence.WebScanOptions, poc bool) error {
		var rr control.Run
		in := map[string]any{"name": "bench-" + name, "targets": targets, "modes": modes, "web_scan_options": opt, "poc_enabled": poc}
		if poc {
			in["poc_rule_ids"] = []string{rule.ID}
		}
		if e := api("POST", "/api/runs", in, &rr); e != nil {
			return e
		}
		runIDs = append(runIDs, rr.ID)
		return nil
	}
	full := webevidence.WebScanOptions{Passive: true}
	var assetIPs, noise, b, d, slow []string
	for h := 0; h < 4; h++ {
		assetIPs = append(assetIPs, fmt.Sprintf("127.88.0.%d", 10+h))
	}
	assetIPs = append(assetIPs, "127.88.2.10")
	for _, e := range lab.endpoints {
		switch {
		case strings.HasPrefix(e.ID, "B-"):
			b = append(b, e.URL())
		case strings.HasPrefix(e.ID, "C-"):
			noise = append(noise, e.URL())
		case strings.HasPrefix(e.ID, "D-"):
			d = append(d, e.URL())
		case e.Kind == "tarpit":
			slow = append(slow, e.URL())
		}
	}
	if err = create("assets", assetIPs, []string{"port", "http"}, full, false); err != nil {
		return err
	}
	if err = create("nuclei-active", b[:1], []string{"http"}, webevidence.WebScanOptions{Passive: true, Active: true}, true); err != nil {
		return err
	}
	if err = create("nuclei-safe", b[1:], []string{"http"}, full, true); err != nil {
		return err
	}
	if err = create("noise", noise, []string{"http"}, full, false); err != nil {
		return err
	}
	if err = create("render", d, []string{"http"}, webevidence.WebScanOptions{Passive: true, JSDOM: true, Screenshot: true}, false); err != nil {
		return err
	}
	if err = create("tarpits", slow, []string{"http"}, webevidence.WebScanOptions{Passive: true}, false); err != nil {
		return err
	}
	workerID := token()
	events, err := os.OpenFile("bench/.cache/agent-events.jsonl", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer events.Close()
	a, err := agent.New(agent.Config{ControlURL: central.URL, JoinToken: join, InstanceID: "bench-" + workerID, Hostname: "owned-local", SessionID: workerID, PortExecutor: "connect", NmapBinary: os.Getenv("SHEN_BENCH_SERVICE_BIN"), ServiceProbeUserAgent: "shen-bench-service", NucleiBinary: os.Getenv("SHEN_NUCLEI_BIN"), AllowPrivateTargets: true, MaxTasks: 17, EndpointConcurrency: 16, MetadataURL: "off", Logger: slog.New(slog.NewJSONHandler(events, nil))})
	if err != nil {
		return err
	}
	wctx, wcancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- a.Run(wctx) }()
	defer func() {
		if done == nil {
			return
		}
		wcancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
		}
	}()
	rssStop := make(chan struct{})
	rssDone := make(chan int64, 1)
	go func() { rssDone <- sampleRendererRSS(rssStop) }()
	defer func() {
		if rssStop != nil {
			close(rssStop)
			<-rssDone
		}
	}()
	deadline := started.Add(175 * time.Second)
	for {
		var pending, failed int
		if err = db.QueryRow(ctx, `SELECT count(*) FILTER(WHERE state IN('queued','leased')),count(*) FILTER(WHERE state IN('failed','cancelled')) FROM tasks WHERE run_id=ANY($1)`, runIDs).Scan(&pending, &failed); err != nil {
			return err
		}
		if pending == 0 {
			if failed > 0 {
				r.Errors = append(r.Errors, fmt.Sprintf("%d failed/cancelled tasks", failed))
			}
			break
		}
		select {
		case err = <-done:
			return fmt.Errorf("Agent ended early: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			r.Errors = append(r.Errors, fmt.Sprintf("175s scan deadline reached with %d pending tasks", pending))
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	wcancel()
	select {
	case stopErr := <-done:
		if stopErr != nil {
			r.Errors = append(r.Errors, "Agent shutdown: "+stopErr.Error())
		}
		done = nil
	case <-time.After(15 * time.Second):
		r.Errors = append(r.Errors, "Agent shutdown did not finish")
	}
	r.TotalSeconds = time.Since(started).Seconds()
	close(rssStop)
	r.RenderPeakRSSKiB = <-rssDone
	rssStop = nil
	if err = collect(ctx, db, lab, obs, started, runIDs, &r); err != nil {
		r.Errors = append(r.Errors, "evidence collection: "+err.Error())
	}
	if err = diagnostics(ctx, db, obs, started, runIDs); err != nil {
		r.Errors = append(r.Errors, "diagnostics: "+err.Error())
	}
	r.Safety.GuardChecks, r.Safety.GuardViolations = guards, violations
	r.Complete = len(r.Errors) == 0
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(*reportPath, append(data, '\n'), 0644); err != nil {
		return err
	}
	printSummary(r)
	if !r.Complete {
		return fmt.Errorf("incomplete benchmark; inspect %s", *reportPath)
	}
	return nil
}

func token() string {
	b := make([]byte, 24)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func loginHarness(ctx context.Context, base, username, password string) (*http.Cookie, error) {
	b, err := json.Marshal(map[string]string{"username": username, "password": password})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/auth/login", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return nil, fmt.Errorf("POST /api/auth/login: %d %s", res.StatusCode, body)
	}
	io.Copy(io.Discard, res.Body)
	for _, c := range res.Cookies() {
		if c.Name == "shen_session" {
			return c, nil
		}
	}
	return nil, fmt.Errorf("POST /api/auth/login: missing shen_session cookie")
}
func call(ctx context.Context, base string, sessionCookie *http.Cookie, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return err
	}
	if sessionCookie != nil {
		req.AddCookie(sessionCookie)
	}
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 8192))
		return fmt.Errorf("%s %s: %d %s", method, path, res.StatusCode, b)
	}
	if out != nil {
		return json.NewDecoder(res.Body).Decode(out)
	}
	io.Copy(io.Discard, res.Body)
	return nil
}
func guardChecks(h http.Handler, adminPass string) (checks, violations int) {
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": adminPass})
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-Requested-With", "XMLHttpRequest")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	var sessionCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == "shen_session" {
			sessionCookie = c
			break
		}
	}
	// Construct protected literals from protocol octets: never production targets.
	for _, target := range []string{"127.0.0.1", "10.1.2.3", "192.0.2.1", "198.51.100.1", "203.0.113.1", "169.254.169.254", "[::1]", "[2001:db8::1]"} {
		b, _ := json.Marshal(map[string]any{"name": "bench-guard-negative", "targets": []string{"http://" + target + "/"}, "modes": []string{"http"}})
		req := httptest.NewRequest("POST", "/api/runs", bytes.NewReader(b))
		if sessionCookie != nil {
			req.AddCookie(sessionCookie)
		}
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		checks++
		if rec.Code != 400 {
			violations++
		}
	}
	return
}
func fixtureHash() (string, error) {
	h := sha256.New()
	paths := []string{"bench/harness/fixtures.go", "bench/templates/jenkins-local-exposure.yaml", "bench/fingerprints.json"}
	for _, p := range paths {
		b, e := os.ReadFile(p)
		if e != nil {
			return "", e
		}
		h.Write([]byte(p))
		h.Write([]byte{0})
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func toolVersions() map[string]string {
	m := map[string]string{"port": "connect_test_seam", "service": "owned-loopback-native-banner-v1", "renderer_boundary": "owned-local-test-ipc"}
	for k, p := range map[string]string{"chrome": os.Getenv("SHEN_CHROME_BIN"), "nuclei": os.Getenv("SHEN_NUCLEI_BIN"), "go": os.Getenv("SHEN_GO_BIN"), "web_go": os.Getenv("SHEN_WEB_GO_BIN")} {
		arg := "--version"
		if k == "nuclei" {
			arg = "-version"
		}
		if strings.Contains(k, "go") {
			arg = "version"
		}
		raw, err := exec.Command(p, arg).CombinedOutput()
		if err != nil {
			m[k] = "unavailable"
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		m[k] = lines[0]
	}
	if b, e := exec.Command(os.Getenv("FINGERPRINT_WORKER_BINARY"), "--bundle").Output(); e == nil {
		m["fingerprint_bundle"] = strings.TrimSpace(string(b))
	}
	return m
}
func raceTests(ctx context.Context, dsn string) error {
	modules := []string{".", "cmd/fingerprint-worker", "cmd/web-probe-worker"}
	var failed []string
	for _, dir := range modules {
		bin := os.Getenv("SHEN_GO_BIN")
		if dir == "cmd/web-probe-worker" || dir == "third_party/httpx" {
			bin = os.Getenv("SHEN_WEB_GO_BIN")
		}
		fmt.Printf("RACE module=%s\n", dir)
		name := strings.ReplaceAll(dir, "/", "-")
		if name == "." {
			name = "root"
		}
		log, err := os.Create("bench/.cache/race-" + name + ".json")
		if err != nil {
			return err
		}
		cmd := exec.CommandContext(ctx, bin, "test", "-race", "-p", "1", "-json", "./...")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CONTROL_TEST_DATABASE_URL="+dsn)
		cmd.Stdout, cmd.Stderr = log, os.Stderr
		err = cmd.Run()
		log.Close()
		f, e := os.Open("bench/.cache/race-" + name + ".json")
		if e != nil {
			return e
		}
		dec := json.NewDecoder(f)
		skipped, passed := 0, 0
		for {
			var event struct {
				Action, Package, Test, Output string
				Elapsed                       float64
			}
			e = dec.Decode(&event)
			if e == io.EOF {
				break
			}
			if e != nil {
				f.Close()
				return e
			}
			if event.Action == "pass" && event.Test == "" {
				fmt.Printf("ok %s %.3fs\n", event.Package, event.Elapsed)
			}
			if event.Action == "pass" && event.Test != "" {
				passed++
			}
			if event.Action == "skip" && event.Test != "" {
				skipped++
				fmt.Printf("SKIP %s %s\n", event.Package, event.Test)
			}
			if event.Action == "fail" {
				fmt.Printf("FAIL %s %s %.3fs (raw output in bench/.cache/race-%s.json)\n", event.Package, event.Test, event.Elapsed, name)
			}
		}
		f.Close()
		fmt.Printf("RACE module=%s passed_tests=%d skipped_tests=%d exit_ok=%v\n", dir, passed, skipped, err == nil)
		if err != nil {
			failed = append(failed, dir+": "+err.Error())
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("race failures: %s", strings.Join(failed, "; "))
	}
	return nil
}
func printSummary(r model.Report) {
	fmt.Printf("benchmark complete=%v total=%.3fs setup=%.3fs PG_writes=%d permits=%d p95=%.3fms HTTP=%d RSS=%dKiB screenshots=%dB\n", r.Complete, r.TotalSeconds, r.SetupSeconds, r.PGWriteTransactions, r.PermitCallbacks, r.PermitP95MS, r.HTTPRequests.Total, r.RenderPeakRSSKiB, r.ScreenshotBytes)
	for _, name := range []string{"port", "service", "http", "browser_screenshot", "nuclei"} {
		s := r.Stages[name]
		fmt.Printf("%-20s wall=%8.3fs work=%8.3fs wall/total=%6.2f%% tasks=%d\n", name, s.WallSeconds, s.WorkSeconds, s.SharePercent, s.Tasks)
	}
	fmt.Printf("results ports=%d services=%d HTTP=%d core=%d nuclei=%d DOM=%d screenshots=%d safe_probes=%d safe_FP=%d open_flood=%v\n", len(r.Results.Ports), len(r.Results.Services), len(r.Results.HTTP), len(r.Results.CoreHTTP), len(r.Results.Nuclei), len(r.Results.DOM), len(r.Results.Screenshots), r.Results.SafeVersionProbeCount, r.Results.SafeVersionFalsePositives, r.Results.OpenFlood)
	for _, e := range r.Errors {
		fmt.Println("ERROR", e)
	}
}

// Keep filesystem report identities stable: tool paths and random session/DB
// identifiers never enter committed evidence.
func unique(v []string) []string {
	sort.Strings(v)
	out := []string{}
	for _, s := range v {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}
