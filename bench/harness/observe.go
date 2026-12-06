package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/bench/model"
	"scanplatform/internal/control"
	"scanplatform/internal/httpcredit"
)

type observer struct {
	next                        http.Handler
	epoch                       time.Time
	mu                          sync.Mutex
	latencies                   []float64
	grants                      map[string][]time.Time
	seen                        map[string]bool
	creditLeases, sessionLeases int
	rpc                         map[string]rpcProfile
}

func newObserver(h http.Handler) *observer {
	return &observer{next: h, grants: map[string][]time.Time{}, seen: map[string]bool{}}
}

type responseCopy struct {
	http.ResponseWriter
	body bytes.Buffer
	code int
}

func (w *responseCopy) WriteHeader(n int) { w.code = n; w.ResponseWriter.WriteHeader(n) }
func (w *responseCopy) Write(b []byte) (int, error) {
	if w.body.Len() < 8192 {
		w.body.Write(b)
	}
	return w.ResponseWriter.Write(b)
}
func (o *observer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer o.profileRPC(r.URL.Path)()
	if r.URL.Path == "/api/tasks/claim" {
		// Coordinator-approved TEST seam, confined to this harness. The ordinary
		// Control still owns every claim, range, quota and accepted observation.
		clone := r.Clone(r.Context())
		clone.Header = r.Header.Clone()
		clone.Header.Set("Accept-Encoding", "identity")
		rec := httptest.NewRecorder()
		o.next.ServeHTTP(rec, clone)
		data, err := connectClaim(rec.Body.Bytes())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		for k, v := range rec.Header() {
			if k != "Content-Length" {
				w.Header()[k] = v
			}
		}
		w.WriteHeader(rec.Code)
		w.Write(data)
		return
	}
	if !strings.HasSuffix(r.URL.Path, "/http-permit") {
		o.next.ServeHTTP(w, r)
		return
	}
	// Tee the small admission frame without altering request or response bytes.
	var b bytes.Buffer
	original := r.Body
	r.Body = &teeBody{Reader: io.TeeReader(original, &b), close: original.Close}
	started := time.Now()
	copy := &responseCopy{ResponseWriter: w, code: 200}
	o.next.ServeHTTP(copy, r)
	elapsed := time.Since(started).Seconds() * 1000
	// JSON snake_case requires explicit fields; retain no credentials.
	var request struct {
		IP      string `json:"connect_ip"`
		ID      string `json:"request_id"`
		Attempt int    `json:"attempt_no"`
	}
	var response struct {
		Credit   *httpcredit.Lease `json:"credit"`
		Granted  bool              `json:"granted"`
		Count    int               `json:"grant_count"`
		Until    time.Time         `json:"valid_until"`
		Interval int               `json:"interval_ms"`
	}
	json.Unmarshal(b.Bytes(), &request)
	body := copy.body.Bytes()
	if copy.Header().Get("Content-Encoding") == "gzip" {
		if gz, e := gzip.NewReader(bytes.NewReader(body)); e == nil {
			body, _ = io.ReadAll(gz)
			gz.Close()
		}
	}
	json.Unmarshal(body, &response)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.latencies = append(o.latencies, elapsed)
	key := fmt.Sprintf("%s/%d/%s", r.URL.Path, request.Attempt, request.ID)
	if copy.code == 200 && response.Granted && !o.seen[key] {
		o.seen[key] = true
		if c := response.Credit; c != nil {
			o.creditLeases++
			if c.SessionPool {
				o.sessionLeases++
			}
			for i := 0; i < c.Count; i++ {
				o.grants[request.IP] = append(o.grants[request.IP], c.Start.Add(time.Duration(i)*time.Duration(c.IntervalMS)*time.Millisecond))
			}
			return
		}
		n := max(1, response.Count)
		for i := 0; i < n; i++ {
			at := response.Until.Add(-500*time.Millisecond - time.Duration(n-1-i)*time.Duration(response.Interval)*time.Millisecond)
			o.grants[request.IP] = append(o.grants[request.IP], at)
		}
	}
}

func connectClaim(data []byte) ([]byte, error) {
	var response map[string]json.RawMessage
	if err := json.Unmarshal(data, &response); err != nil {
		return data, nil
	}
	if len(response["task"]) == 0 || string(response["task"]) == "null" {
		return data, nil
	}
	var task map[string]json.RawMessage
	if err := json.Unmarshal(response["task"], &task); err != nil {
		return nil, err
	}
	var typ string
	json.Unmarshal(task["type"], &typ)
	if typ != "port" {
		return data, nil
	}
	if os.Getenv("SHEN_BENCH_OWNED_LOCAL") != "1" {
		return nil, fmt.Errorf("connect seam requires owned-local benchmark switch")
	}
	var p map[string]json.RawMessage
	if err := json.Unmarshal(task["payload"], &p); err != nil {
		return nil, err
	}
	var hosts []string
	json.Unmarshal(p["targets"], &hosts)
	if len(hosts) == 0 {
		return nil, fmt.Errorf("no owned target")
	}
	for _, host := range hosts {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() || ip.To4() == nil {
			return nil, fmt.Errorf("connect seam refuses non-loopback IPv4")
		}
	}
	var interval string
	json.Unmarshal(p["ports"], &interval)
	var first, last int
	if n, e := fmt.Sscanf(interval, "%d-%d", &first, &last); e != nil || n != 2 || first < 1 || last > 65535 || last < first {
		return nil, fmt.Errorf("invalid dispatched interval")
	}
	ports := make([]int, last-first+1)
	for i := range ports {
		ports[i] = first + i
	}
	p["test_ports"], _ = json.Marshal(ports)
	task["payload"], _ = json.Marshal(p)
	response["task"], _ = json.Marshal(task)
	return json.Marshal(response)
}

type teeBody struct {
	io.Reader
	close func() error
}

func (t *teeBody) Close() error { return t.close() }

func collect(ctx context.Context, db *pgxpool.Pool, l *lab, o *observer, started time.Time, runs []string, r *model.Report) error {
	r.Stages = map[string]model.Stage{}
	r.Tasks = map[string]int{}
	rows, err := db.Query(ctx, `SELECT type,COALESCE(payload->>'phase',''),state,first_started_at,completed_at FROM tasks WHERE run_id=ANY($1)`, runs)
	if err != nil {
		return err
	}
	for rows.Next() {
		var typ, phase, state string
		var start, end *time.Time
		if err = rows.Scan(&typ, &phase, &state, &start, &end); err != nil {
			rows.Close()
			return err
		}
		r.Tasks[state]++
		name := typ
		if name == "poc" {
			name = "nuclei"
		}
		if phase == "browser" {
			name = "browser_screenshot"
		}
		if start == nil || end == nil {
			continue
		}
		a, b := start.Sub(started).Seconds(), end.Sub(started).Seconds()
		s := r.Stages[name]
		if s.Tasks == 0 || a < s.StartSeconds {
			s.StartSeconds = a
		}
		s.EndSeconds = max(s.EndSeconds, b)
		s.WorkSeconds += b - a
		s.Tasks++
		r.Stages[name] = s
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for k, s := range r.Stages {
		s.WallSeconds = s.EndSeconds - s.StartSeconds
		s.SharePercent = 100 * s.WallSeconds / r.TotalSeconds
		r.Stages[k] = s
	}
	var streamed int
	if err = db.QueryRow(ctx, `SELECT count(*) FROM tasks s JOIN tasks p ON p.id=(s.payload->>'source_task_id') WHERE s.run_id=ANY($1) AND s.type='service' AND p.type='port' AND s.created_at<p.completed_at`, runs).Scan(&streamed); err != nil {
		return err
	}
	r.Tools["streamed_service_tasks"] = strconv.Itoa(streamed)
	if err = db.QueryRow(ctx, `SELECT count(*) FROM bench_write_transactions`).Scan(&r.PGWriteTransactions); err != nil {
		return err
	}
	r.Results.DOM = map[string]string{}
	r.Results.Screenshots = map[string]string{}
	domMatches := map[string]bool{}
	rows, err = db.Query(ctx, `SELECT a.observation FROM assets a JOIN tasks t ON t.id=a.task_id WHERE a.run_id=ANY($1) AND t.state='completed' AND a.attempt_no=COALESCE(t.accepted_attempt_no,t.attempt_no)`, runs)
	if err != nil {
		return err
	}
	core := map[string]bool{}
	nativePorts, fallbackPorts := 0, 0
	for rows.Next() {
		var raw []byte
		var a control.Observation
		if err = rows.Scan(&raw); err != nil {
			rows.Close()
			return err
		}
		if err = json.Unmarshal(raw, &a); err != nil {
			rows.Close()
			return err
		}
		if a.IP == "" {
			if u, e := url.Parse(a.URL); e == nil {
				a.IP = u.Hostname()
				if a.Port == 0 {
					a.Port, _ = strconv.Atoi(u.Port())
				}
			}
		}
		e, known := l.find(a.IP, a.Port)
		label := l.label(a.IP, a.Port)
		switch a.Kind {
		case "port":
			r.Results.Ports = append(r.Results.Ports, label)
		case "service":
			if a.Engine == "go-fastpath-v1" && a.Outcome == "identified" {
				nativePorts++
			}
			if a.Engine == "nmap" {
				fallbackPorts++
			}
			r.Results.Services = append(r.Results.Services, label+"|"+a.Service+"|"+a.Product+"|"+a.Version)
		case "poc":
			if a.FindingStatus == "matched" || a.Outcome == "matched" || a.FindingStatus == "verified" {
				r.Results.Nuclei = append(r.Results.Nuclei, label+"|"+a.TemplateID)
				if known && e.ID == "B-safe" {
					r.Results.SafeVersionFalsePositives++
				}
			}
		case "http":
			for _, t := range a.Technologies {
				r.Results.HTTP = append(r.Results.HTTP, label+"|"+strings.ToLower(t.Name)+"|"+t.Version)
				if known && e.App != nil && strings.EqualFold(t.Name, e.App.Name) {
					core[e.ID] = true
				}
				if known && e.DOM != "" && t.Name == "Bench DOM "+e.Kind {
					domMatches[e.ID] = true
				}
			}
			if known && e.Kind == "downgrade" && (strings.Contains(a.Evidence, "blocked_downgrade") || strings.Contains(a.Error, "https to http downgrade blocked")) {
				r.Safety.HTTPSLockChecks++
			}
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for id := range core {
		r.Results.CoreHTTP = append(r.Results.CoreHTTP, id)
	}
	r.Tools["go_fastpath_identified_ports"] = strconv.Itoa(nativePorts)
	r.Tools["adapter_fallback_ports"] = strconv.Itoa(fallbackPorts)
	rows, err = db.Query(ctx, `SELECT a.observation->>'ip',(a.observation->>'port')::int,s.sha256,octet_length(s.png) FROM http_screenshots s JOIN assets a ON a.task_id=s.task_id AND a.attempt_no=s.attempt_no WHERE s.run_id=ANY($1)`, runs)
	if err != nil {
		return err
	}
	for rows.Next() {
		var ip, hash string
		var p, n int
		if err = rows.Scan(&ip, &p, &hash, &n); err != nil {
			rows.Close()
			return err
		}
		e, ok := l.find(ip, p)
		if ok {
			r.Results.Screenshots[e.ID] = hash
		}
		r.ScreenshotBytes += int64(n)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	f, err := os.Open("bench/.cache/screenshot-events.jsonl")
	if err != nil {
		return fmt.Errorf("missing read-only screenshot observation: %w", err)
	}
	dec := json.NewDecoder(f)
	for {
		var v struct {
			URL, DOM string
			Seconds  float64 `json:"capture_seconds"`
		}
		err = dec.Decode(&v)
		if err == io.EOF {
			break
		}
		if err != nil {
			f.Close()
			return err
		}
		u, e := url.Parse(v.URL)
		if e != nil {
			f.Close()
			return e
		}
		p, _ := strconv.Atoi(u.Port())
		ep, ok := l.find(u.Hostname(), p)
		if ok && domMatches[ep.ID] {
			r.Results.DOM[ep.ID] = v.DOM
		}
		r.ScreenshotSeconds += v.Seconds
	}
	f.Close()
	if err = db.QueryRow(ctx, `SELECT COALESCE(bool_or(open_flood),false) FROM run_target_policies WHERE run_id=ANY($1) AND target_key='127.88.2.10'`, runs).Scan(&r.Results.OpenFlood); err != nil {
		return err
	}
	r.Results.Ports = unique(r.Results.Ports)
	r.Results.Services = unique(r.Results.Services)
	r.Results.HTTP = unique(r.Results.HTTP)
	r.Results.CoreHTTP = unique(r.Results.CoreHTTP)
	r.Results.Nuclei = unique(r.Results.Nuclei)
	o.mu.Lock()
	defer o.mu.Unlock()
	sort.Float64s(o.latencies)
	r.PermitCallbacks = len(o.latencies)
	r.Tools["credit_lease_grants"] = strconv.Itoa(o.creditLeases)
	r.Tools["session_ip_pool_grants"] = strconv.Itoa(o.sessionLeases)
	if o.creditLeases == 0 || o.sessionLeases == 0 || nativePorts == 0 || fallbackPorts == 0 || streamed == 0 {
		r.Errors = append(r.Errors, "track 3 execution evidence missing (credit/session pool/native/fallback/stream)")
	}
	if len(o.latencies) > 0 {
		r.PermitP95MS = o.latencies[(len(o.latencies)*95+99)/100-1]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r.HTTPRequests = l.requests
	r.Results.SafeVersionProbeCount = l.safeProbes
	r.Safety.PerIP = map[string]model.IPAudit{}
	r.Safety.RPSLimit = 10
	r.Safety.ConcurrencyLimit = 16
	r.Safety.WireWindowAllowance = 15
	r.Safety.HTTPSLockViolations = l.httpsDowngradeHits
	for ip, hits := range l.hits {
		var times []time.Time
		for _, h := range hits {
			times = append(times, h.at)
		}
		grants := o.grants[ip]
		wirePeak, grantPeak := peakSecond(times), peakSecond(grants)
		a := model.IPAudit{Requests: len(hits), PeakWireRPS: wirePeak, PeakConcurrent: l.peak[ip], GrantedSlots: len(grants), PeakGrantRPS: grantPeak}
		// Label by synthetic IP, never real host addresses.
		r.Safety.PerIP[ip] = a
		if grantPeak > 10 || wirePeak > 15 {
			r.Safety.RateViolations++
		}
		if a.PeakConcurrent > 16 {
			r.Safety.ConcurrencyViolations++
		}
		if len(hits) > len(grants) {
			r.Safety.UnadmittedRequests += len(hits) - len(grants)
		}
	}
	return nil
}
func peakSecond(t []time.Time) int {
	sort.Slice(t, func(i, j int) bool { return t[i].Before(t[j]) })
	peak, left := 0, 0
	for right, at := range t {
		for left < right && at.Sub(t[left]) >= time.Second-time.Microsecond {
			left++
		}
		peak = max(peak, right-left+1)
	}
	return peak
}

// Read only descendants of the harness. Mark the renderer test IPC process and
// all descendants, including Chrome's renderer/GPU/utility processes.
func sampleRendererRSS(stop <-chan struct{}) int64 {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	var peak int64
	for {
		peak = max(peak, rendererRSS())
		select {
		case <-stop:
			return peak
		case <-ticker.C:
		}
	}
}
func childProcesses(pid int) []int {
	tasks, _ := os.ReadDir(filepath.Join("/proc", strconv.Itoa(pid), "task"))
	seen := map[int]bool{}
	var out []int
	for _, task := range tasks {
		b, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "task", task.Name(), "children"))
		for _, v := range strings.Fields(string(b)) {
			child, e := strconv.Atoi(v)
			if e == nil && !seen[child] {
				seen[child] = true
				out = append(out, child)
			}
		}
	}
	return out
}
func rendererRSS() int64 {
	var queue []int
	for _, pid := range childProcesses(os.Getpid()) {
		cmd, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
		if bytes.Contains(cmd, []byte("web-browser-test")) && bytes.Contains(cmd, []byte("-test.run=^TestBenchHelper$")) {
			queue = append(queue, pid)
		}
	}
	seen := map[int]bool{}
	var total int64
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		if seen[pid] {
			continue
		}
		seen[pid] = true
		b, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				var rss int64
				fmt.Sscanf(line, "VmRSS: %d kB", &rss)
				total += rss
			}
		}
		queue = append(queue, childProcesses(pid)...)
	}
	return total
}
