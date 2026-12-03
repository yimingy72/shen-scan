package main

import (
	"context"
	"os"
	"path/filepath"
	"scanplatform/internal/webevidence"
	"strings"
	"testing"
	"time"
)

func TestRendererCapabilityMatrix(t *testing.T) {
	for _, test := range []struct {
		name, config                               string
		chrome, obscura, wantJS, wantShot, wantAll bool
	}{
		{"chrome-only", "obscura", true, false, true, false, false},
		{"obscura-only", "obscura", false, true, false, true, false},
		{"both", "obscura", true, true, true, true, true},
		{"neither", "obscura", false, false, false, false, false},
		{"default-chrome", "", true, false, true, true, true},
		{"chrome-selected", "chrome", false, true, false, false, false},
		{"invalid-config", "typo", true, true, true, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("WEB_SCREENSHOT_ENGINE", test.config)
			calls := map[string]int{}
			status := browserCapabilityStatusWith(context.Background(), func(_ context.Context, engine string) webevidence.RendererCapability {
				calls[engine]++
				ready := test.chrome
				if engine == "obscura" {
					ready = test.obscura
				}
				return webevidence.RendererCapability{Engine: engine, Ready: ready, Version: engine + " fixture", UnavailableReason: engine + " unavailable"}
			})
			if status.Ready != test.wantAll || status.JSDOM.Ready != test.wantJS || status.Screenshot.Ready != test.wantShot {
				t.Fatalf("incorrect selection readiness: %+v JS=%+v screenshot=%+v", status, status.JSDOM, status.Screenshot)
			}
			if status.JSDOM.Engine != "chrome" || calls["chrome"] != 1 || calls["obscura"] > 1 {
				t.Fatalf("runtime preflight conflated: %v %+v", calls, status)
			}
			if !status.Ready && (!strings.Contains(status.UnavailableReason, "JS/DOM (chrome)") || !strings.Contains(status.UnavailableReason, "screenshot")) {
				t.Fatalf("unreadable summary: %q", status.UnavailableReason)
			}
		})
	}
}

func TestWebProbeCapabilitiesWithoutBrowser(t *testing.T) {
	t.Setenv("WEB_BROWSER_EXECUTABLE", filepath.Join(t.TempDir(), "not-installed"))
	capabilities := webProbeCapabilities(context.Background())
	if capabilities["web_scan_options_profile"] != webevidence.WebScanOptionsProfile {
		t.Fatal("independent options profile missing")
	}
	ready, ok := capabilities["browser_ready"].(bool)
	if !ok || ready {
		t.Fatal("missing isolation runtime reported ready")
	}
	reason, _ := capabilities["browser_unavailable_reason"].(string)
	if reason == "" {
		t.Fatal("unavailable reason missing")
	}
	if _, ok := capabilities["browser_version"].(string); !ok {
		t.Fatal("browser version has wrong type")
	}
	full, _ := capabilities["full_capabilities"].(string)
	if !strings.Contains(full, "favicon") || capabilities["request_admission"] != "loopback-v2" {
		t.Fatal("browser absence removed ordinary HTTP capability")
	}
}

func TestObscuraCapabilityAllowsSlowPreflight(t *testing.T) {
	wrapper := isolationCheckFixture(t, "sleep 2.2\necho '"+validIsolationProof+"'\n")
	var profile string
	started := time.Now()
	// Exercise the real capability deadline, subprocess and proof validation.
	// Only root ownership/chown are outside this unprivileged local fixture.
	status := rendererCapabilityStatusWithLauncher(context.Background(), "obscura", func(ctx context.Context, dir, backend string) (string, error) {
		profile = dir
		_, err := browserIsolationCheck(ctx, wrapper, backend)
		return wrapper, err
	})
	t.Logf("elapsed=%s ready=%v reason=%q", time.Since(started), status.Ready, status.UnavailableReason)
	if !status.Ready || status.Version != obscuraVersion || status.UnavailableReason != "" {
		t.Fatalf("slow installed check rejected: %+v", status)
	}
	if _, err := os.Stat(profile); !os.IsNotExist(err) {
		t.Fatal("capability profile retained")
	}
}

func TestObscuraCapabilityPreflightFailure(t *testing.T) {
	wrapper := isolationCheckFixture(t, "echo '"+validIsolationProof+"'\nexit 23\n")
	status := rendererCapabilityStatusWithLauncher(context.Background(), "obscura", func(ctx context.Context, _, backend string) (string, error) {
		_, err := browserIsolationCheck(ctx, wrapper, backend)
		return wrapper, err
	})
	if status.Ready || status.Version != "" || !strings.Contains(status.UnavailableReason, "exit status 23") {
		t.Fatalf("failed check reported ready: %+v", status)
	}
}

func TestChromeCapabilityAllowsSlowPreflight(t *testing.T) {
	wrapper := isolationCheckFixture(t, "sleep 2.2\necho '"+validIsolationProof+"'\n")
	started := time.Now()
	status := rendererCapabilityStatusWithLauncher(context.Background(), "chrome", func(ctx context.Context, _, backend string) (string, error) {
		_, err := browserIsolationCheck(ctx, wrapper, backend)
		return wrapper, err
	})
	t.Logf("elapsed=%s ready=%v reason=%q", time.Since(started), status.Ready, status.UnavailableReason)
	if strings.Contains(status.UnavailableReason, "deadline exceeded") {
		t.Fatalf("slow Chrome preflight was truncated by capability timeout: %+v", status)
	}
}
