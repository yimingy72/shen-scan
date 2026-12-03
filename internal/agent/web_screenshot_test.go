package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

func TestScreenshotEngineReachesHelperAndCapabilityQuery(t *testing.T) {
	helper := filepath.Join(t.TempDir(), "helper")
	script := `#!/bin/sh
case "$1" in
 --capabilities) printf '{"js_dom_runtime":{"engine":"chrome","ready":true,"version":"Chrome fixture"},"screenshot_runtime":{"engine":"%s","ready":true,"version":"%s"}}\n' "$WEB_SCREENSHOT_ENGINE" "$WEB_SCREENSHOT_ENGINE" ;;
 --browser-worker) while IFS= read -r line; do printf '{"engine":"%s","secret":"%s"}\n' "$WEB_SCREENSHOT_ENGINE" "${SCREENSHOT_TEST_SECRET:-}"; done ;;
esac
`
	if err := os.WriteFile(helper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_PROBE_BINARY", helper)
	t.Setenv("WEB_SCREENSHOT_ENGINE", "obscura")
	t.Setenv("SCREENSHOT_TEST_SECRET", "must-not-be-inherited")
	a, err := New(Config{ControlURL: "http://127.0.0.1:1", JoinToken: "join", InstanceID: "test", Hostname: "test", SessionID: "test", MaxTasks: 1})
	if err != nil {
		t.Fatal(err)
	}
	if status := a.browserAvailability(); !status.Ready || status.Screenshot.Version != "obscura" || status.JSDOM.Engine != "chrome" {
		t.Fatalf("configuration lost at capability query: %+v", status)
	}
	var p browserProcess
	defer p.stop()
	raw, err := p.run(context.Background(), helper, webevidence.BrowserRequest{}, a.resources)
	if err != nil {
		t.Fatal(err)
	}
	var result struct{ Engine, Secret string }
	if json.Unmarshal(raw, &result) != nil || result.Engine != "obscura" || result.Secret != "" {
		t.Fatalf("invalid helper environment: %s", raw)
	}
	dir := p.dir
	p.stop()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("helper temporary directory retained")
	}
}

func TestObscuraCapabilityQueryAllowsCombinedChecks(t *testing.T) {
	helper := filepath.Join(t.TempDir(), "helper")
	// Models sequential Chrome + Obscura preflight exceeding the old Agent 3s
	// budget; no renderer, firewall or native binary is used by this fixture.
	script := `#!/bin/sh
sleep 3.3
printf '{"js_dom_runtime":{"engine":"chrome","ready":true},"screenshot_runtime":{"engine":"obscura","ready":true,"version":"Obscura fixture"}}\n'
`
	if err := os.WriteFile(helper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_PROBE_BINARY", helper)
	t.Setenv("WEB_SCREENSHOT_ENGINE", "obscura")
	a := &Agent{}
	started := time.Now()
	status := a.browserAvailability()
	t.Logf("elapsed=%s ready=%v reason=%q", time.Since(started), status.Ready, status.UnavailableReason)
	if !status.Ready || status.Screenshot.Version != "Obscura fixture" {
		t.Fatalf("combined checks truncated: %+v", status)
	}
	started = time.Now()
	if !a.browserAvailability().Ready || time.Since(started) > time.Second {
		t.Fatal("capability query was not cached")
	}
}

func TestObscuraCapabilityQueryRemainsBounded(t *testing.T) {
	helper := filepath.Join(t.TempDir(), "helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nexec sleep 30\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_PROBE_BINARY", helper)
	t.Setenv("WEB_SCREENSHOT_ENGINE", "obscura")
	a := &Agent{}
	started := time.Now()
	status := a.browserAvailability()
	elapsed := time.Since(started)
	t.Logf("elapsed=%s ready=%v reason=%q", elapsed, status.Ready, status.UnavailableReason)
	if status.Ready || status.Screenshot.Ready || elapsed < webevidence.ObscuraHelperCapabilityTimeout || elapsed > webevidence.ObscuraHelperCapabilityTimeout+time.Second {
		t.Fatalf("unbounded or truncated capability check: elapsed=%s status=%+v", elapsed, status)
	}
}
