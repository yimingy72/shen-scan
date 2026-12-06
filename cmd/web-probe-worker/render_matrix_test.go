package main

// Controlled Stage A experiment, deliberately using the existing owned-local
// fixture harness. This is not evidence of production UID/firewall isolation.
import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/proto"
	"scanplatform/internal/webevidence"
)

func TestRenderEngineMatrix(t *testing.T) {
	if os.Getenv("RENDER_MATRIX_OUTPUT") == "" {
		t.Skip("controlled render experiment only")
	}
	backend := os.Getenv("WEB_SCREENSHOT_ENGINE")
	if backend == "" {
		backend = "chrome"
	}
	localScreenshotRuntime(t, backend)
	var permits atomic.Int64
	var uncontrolled atomic.Int64
	allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { permits.Add(1); fmt.Fprint(w, `{"valid_for_ms":475}`) }))
	defer allow.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.UserAgent() != "shen-scan/3" {
			uncontrolled.Add(1)
			http.Error(w, "fixture requires admitted Go transport", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/style.css":
			w.Header().Set("Content-Type", "text/css")
			background := `linear-gradient(31deg,#273747 0%,#456785 37%,#cedde7 100%)`
			if os.Getenv("RENDER_MATRIX_STRESS") == "1" {
				background = `repeating-linear-gradient(31deg,#273747 0px,#456785 3px,#cedde7 6px)`
			}
			fmt.Fprintf(w, `body{margin:0;font-family:serif;background:%s;color:white}main{display:grid;grid-template-columns:repeat(4,1fr);gap:19px;padding:30px}section{background:linear-gradient(57deg,#123c,#f93a);box-shadow:3px 5px 9px #0008;border-radius:15px;padding:20px;min-height:220px}h1{font-size:36px;text-shadow:2px 2px #000}`, background)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `window.Matrix={version:'7.2'};setTimeout(()=>{document.querySelector('#ready').textContent='SPA ready';document.body.dataset.ready='yes'},40)`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	cff := []byte(`{"apps":{"Matrix":{"dom":{"#ready":{"text":"ready"}}},"MatrixSPA":{"dom":{"body[data-ready=\"yes\"]":{"exists":""}}}}}`)
	if os.Getenv("RENDER_MATRIX_FULL_JS") == "1" {
		cff = []byte(`{"apps":{"Matrix":{"dom":{"#ready":{"text":"ready"}}},"MatrixSPA":{"dom":{"body[data-ready=\"yes\"]":{"exists":""}}},"MatrixRuntime":{"js":{"Matrix.version":"^7\\.2$"}}}}`)
	}
	type measurement struct {
		Case       string  `json:"case"`
		Millis     float64 `json:"ms"`
		Bytes      int     `json:"bytes"`
		Complete   bool    `json:"complete"`
		DOM        bool    `json:"dom"`
		SPA        bool    `json:"spa_ready,omitempty"`
		JS         bool    `json:"js_ready,omitempty"`
		Error      string  `json:"error,omitempty"`
		DHash      string  `json:"dhash,omitempty"`
		StopReason string  `json:"stop_reason,omitempty"`
	}
	var rows []measurement
	skipped, reused, rendered := 0, 0, 0
	var peak atomic.Uint64
	stop, sampled := make(chan struct{}), make(chan struct{})
	pid := controlledBrowser.launcher.PID()
	go func() {
		defer close(sampled)
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				rss, _ := browserProcTreeRSS(pid)
				for old := peak.Load(); rss > old && !peak.CompareAndSwap(old, rss); old = peak.Load() {
				}
			}
		}
	}()
	started := time.Now()
	for i := 0; i < 100; i++ {
		kind, body, media, status := "clone", `<!doctype html><html><head><title>Default gateway</title><link rel="icon" href="data:,"></head><body style="margin:0;background:#234567;color:white"><h1 id="ready">Gateway ready</h1><p>Controlled default service page</p></body></html>`, "text/html", 200
		if i < 30 {
			kind, body, media = "api", `{"status":"ok"}`, "application/json"
		} else if i < 60 {
			kind, body, media, status = "empty404", "", "text/html", 404
		} else if i >= 96 {
			kind = "static-css"
			body = `<!doctype html><html><head><title>CSS fixture</title><link rel="icon" href="data:,"><link rel="stylesheet" href="/style.css"></head><body><h1 id="ready">CSS ready</h1><main>`
			for j := 0; j < 12; j++ {
				body += fmt.Sprintf(`<section><h2>Card %d</h2><p>Typography, spacing and gradients</p><p>Controlled rendering fidelity</p></section>`, j)
			}
			body += `</main>`
			if i%2 == 1 {
				kind = "spa"
				body += `<script src="/app.js"></script>`
			}
			body += `</body></html>`
		}
		u := fmt.Sprintf("%s/page/%d", srv.URL, i)
		seed := webevidence.Response{URL: u, StatusCode: status, Headers: http.Header{"Content-Type": {media}}, Body: []byte(body), DecodedBytes: len(body), BodySHA256: webevidence.SHA256([]byte(body)), Completeness: "full"}
		in := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: fmt.Sprintf("matrix-%d", i), Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: u, ConnectIP: "127.0.0.1", CFF: cff, CFFSHA256: webevidence.SHA256(cff), MaxRequests: 16, AdmissionURL: allow.URL, AdmissionToken: "matrix-fixture", WebScanOptions: &webevidence.WebScanOptions{JSDOM: true, Screenshot: os.Getenv("RENDER_MATRIX_DOM_ONLY") == ""}}, Seed: &seed, Parent: webevidence.BrowserParentIdentity{TaskID: "matrix-parent", AttemptNo: 1, CompletionID: "matrix-completion"}}
		before := time.Now()
		result, err := probeBrowser(context.Background(), in)
		row := measurement{Case: kind, Millis: float64(time.Since(before).Microseconds()) / 1000, Complete: result.Complete}
		row.StopReason = result.StopReason
		if result.RenderSource != nil {
			reused++
		} else if result.BrowserVersion != "" {
			rendered++
		} else if result.Complete {
			skipped++
		}
		if result.Screenshot != nil {
			row.Bytes = len(result.Screenshot.PNG)
			row.DHash = result.Screenshot.DHash
			if result.Screenshot.Error != "" {
				row.Error = result.Screenshot.Error
			}
			if i >= 96 && row.Bytes > 0 {
				label := strings.TrimSuffix(filepath.Base(os.Getenv("RENDER_MATRIX_OUTPUT")), ".json")
				extension := "png"
				if result.Screenshot.MediaType == "image/webp" {
					extension = "webp"
				}
				if err := os.WriteFile(filepath.Join(filepath.Dir(os.Getenv("RENDER_MATRIX_OUTPUT")), fmt.Sprintf("%s-%d.%s", label, i, extension)), result.Screenshot.PNG, 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, m := range result.Matches {
			if m.Name == "Matrix" {
				row.DOM = true
			}
			if m.Name == "MatrixSPA" {
				row.SPA = true
			}
			if m.Name == "MatrixRuntime" {
				row.JS = true
			}
		}
		if err != nil {
			row.Error = err.Error()
		}
		rows = append(rows, row)
		// Keep the finite local harness alive past the production recycle count.
		controlledBrowser.mu.Lock()
		controlledBrowser.uses = 0
		controlledBrowser.mu.Unlock()
	}
	wall := time.Since(started)
	close(stop)
	<-sampled
	latencies := make([]float64, 0, len(rows))
	bytes, matched, good := 0, 0, 0
	for _, r := range rows {
		latencies = append(latencies, r.Millis)
		bytes += r.Bytes
		if r.DOM {
			matched++
		}
		if r.Complete {
			good++
		}
	}
	sort.Float64s(latencies)
	report := map[string]any{"engine": backend, "wall_ms": float64(wall.Microseconds()) / 1000, "p95_ms": latencies[94], "peak_tree_rss_bytes": peak.Load(), "screenshot_bytes": bytes, "dom_matches": matched, "complete": good, "permits": permits.Load(), "rows": rows, "isolation": "existing owned-local fixture; production preflight not exercised"}
	report["unadmitted_requests"] = uncontrolled.Load()
	report["engine_version"] = controlledBrowser.version
	report["skipped"], report["reused"], report["rendered"] = skipped, reused, rendered
	report["corpus"] = "bounded-gradient"
	report["profile"] = "dom-plan"
	if os.Getenv("RENDER_MATRIX_FULL_JS") == "1" {
		report["profile"] = "full-js"
	}
	if os.Getenv("RENDER_MATRIX_STRESS") == "1" {
		report["corpus"] = "high-frequency-stress"
	}
	if targets, err := (proto.TargetGetTargets{}).Call(controlledBrowser.engine); err == nil {
		pages := 0
		for _, target := range targets.TargetInfos {
			if target.Type == "page" {
				pages++
			}
		}
		report["remaining_pages"] = pages
	}
	raw, _ := json.MarshalIndent(report, "", "  ")
	if err := os.WriteFile(os.Getenv("RENDER_MATRIX_OUTPUT"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s wall=%s p95_ms=%.1f rss=%d images=%d DOM=%d complete=%d permits=%d", backend, wall, latencies[94], peak.Load(), bytes, matched, good, permits.Load())
}
