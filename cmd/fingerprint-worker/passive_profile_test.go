package main

import (
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"testing"
	"time"

	fingers "github.com/chainreactors/fingers"
	"github.com/chainreactors/fingers/resources"
	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
)

// Opt-in profiling includes the complete embedded HTTP rule collection. It
// makes no requests; CPU profiles distinguish initialization from matching.
func TestPassivePipelineProfile(t *testing.T) {
	if os.Getenv("FP_PROFILE") != "1" {
		t.Skip("set FP_PROFILE=1 to profile the embedded passive pipeline")
	}
	started := time.Now()
	decoded, err := fb.DecodeRaw("resources/goby.json.gz", resources.GobyData)
	if err != nil {
		t.Fatal(err)
	}
	resources.GobyData, _, err = filterJSON(decoded, false, checkGoby)
	if err != nil {
		t.Fatal(err)
	}
	newEngine := fingers.NewEngine
	if os.Getenv("FP_HTTP_ONLY") == "1" {
		newEngine = fingers.NewHTTPEngine
	}
	engine, err := newEngine(engines...)
	if err != nil {
		t.Fatal(err)
	}
	engine.EnableMatchDetail()
	_ = activeUnits(engine)
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(256 << 20)
	runtime.GC()
	debug.FreeOSMemory()
	t.Logf("initialization=%s", time.Since(started))
	started = time.Now()
	pages := []string{
		`<title>Welcome to nginx!</title><h1>Login</h1><form>WAF login default</form>`,
		`<meta name="generator" content="WordPress 6.4"><script src="/wp-includes/test.js"></script>`,
		`{"status":"ok","version":"1.2.3"}`,
		`<title>Missing</title>not found nonce=abcdef1234567890`,
	}
	hits := 0
	for i := 0; i < 80; i++ {
		input := webevidence.MatchRequest{Response: webevidence.Response{URL: "http://fixture.invalid/", StatusCode: 200, Proto: "HTTP/1.1", Completeness: "full", Headers: http.Header{"Server": {"nginx/1.26.0"}, "Content-Type": {"text/html"}}, Body: []byte(pages[i%len(pages)])}}
		matches, e := match(engine, input)
		if e != nil {
			t.Fatal(e)
		}
		hits += len(matches)
	}
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	t.Logf("80 responses=%s hits=%d heap=%dMiB GC=%d", time.Since(started), hits, memory.HeapAlloc>>20, memory.NumGC)
}
