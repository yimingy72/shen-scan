package main

import (
	"context"
	"os"
	"os/exec"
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

func TestHeadlessShellExplicitCapabilitySelection(t *testing.T) {
	t.Setenv("WEB_SCREENSHOT_ENGINE", "headless-shell")
	calls := map[string]int{}
	status := browserCapabilityStatusWith(context.Background(), func(_ context.Context, engine string) webevidence.RendererCapability {
		calls[engine]++
		return webevidence.RendererCapability{Engine: engine, Ready: engine == "headless-shell"}
	})
	if status.Ready || status.JSDOM.Ready || !status.Screenshot.Ready || calls["chrome"] != 1 || calls["headless-shell"] != 1 || selectedScreenshotEngine() != headlessShellScreenshotEngine {
		t.Fatal("headless shell fell back or changed JS-only selection", status, calls)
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
	t.Setenv("PATH", "/usr/local/bin:/usr/bin:/bin")
	if got := rendererCapabilityTimeout("chrome"); got != webevidence.ChromeRendererCapabilityTimeout {
		t.Fatalf("full-env Chrome capability timeout = %s, want %s", got, webevidence.ChromeRendererCapabilityTimeout)
	}
	if minCombined := webevidence.ChromeRendererCapabilityTimeout + webevidence.ObscuraRendererCapabilityTimeout + time.Second; webevidence.ObscuraHelperCapabilityTimeout < minCombined {
		t.Fatalf("ObscuraHelperCapabilityTimeout (%s) < Chrome+Obscura+1s (%s)", webevidence.ObscuraHelperCapabilityTimeout, minCombined)
	}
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

func TestChromeCapabilityMinimalEnvBoundedUnderThreeSeconds(t *testing.T) {
	sleepBin, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep binary unavailable")
	}
	t.Setenv("PATH", "")
	t.Setenv("WEB_BROWSER_EXECUTABLE", "")
	t.Setenv("WEB_SCREENSHOT_ENGINE", "")
	if !isMinimalHelperCapabilityEnv() {
		t.Fatal("expected minimal helper capability environment detection")
	}
	if got := rendererCapabilityTimeout("chrome"); got != minimalCapabilitiesChromeTimeout {
		t.Fatalf("minimal-env Chrome capability timeout = %s, want %s", got, minimalCapabilitiesChromeTimeout)
	}
	// Simulate a slow preflight exceeding HTTP helper's 3s --capabilities timeout.
	wrapper := isolationCheckFixture(t, sleepBin+" 4\nprintf '%s\\n' '"+validIsolationProof+"'\n")
	started := time.Now()
	status := rendererCapabilityStatusWithLauncher(context.Background(), "chrome", func(ctx context.Context, _, backend string) (string, error) {
		_, err := browserIsolationCheck(ctx, wrapper, backend)
		return wrapper, err
	})
	elapsed := time.Since(started)
	t.Logf("minimal-env elapsed=%s ready=%v reason=%q", elapsed, status.Ready, status.UnavailableReason)
	if status.Ready || !strings.Contains(status.UnavailableReason, "deadline exceeded") {
		t.Fatalf("minimal-env slow preflight should fail cleanly on deadline: %+v", status)
	}
	if elapsed < minimalCapabilitiesChromeTimeout || elapsed >= 3*time.Second {
		t.Fatalf("minimal-env capability check elapsed %s, want within [2s, 3s)", elapsed)
	}
}
