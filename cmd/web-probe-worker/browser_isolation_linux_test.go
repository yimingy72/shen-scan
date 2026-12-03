package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

// Run the real root-only consumers in a private user/mount namespace. This
// installs only a synthetic failing preflight in a private tmpfs, never a
// renderer or a host wrapper. Positive proof parsing is covered separately.
func TestObscuraPreflightConsumers(t *testing.T) {
	if os.Getenv("SHEN_PREFLIGHT_TEST_NAMESPACE") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "unshare", "-Ur", "-m", "sh", "-c", `mount -t tmpfs tmpfs /usr/local || exit 90
mkdir -p /usr/local/libexec
printf isolated-preflight-test > /usr/local/.shen-preflight-test
exec "$@"`, "fixture", os.Args[0], "-test.run=^TestObscuraPreflightConsumers$", "-test.v")
		cmd.Env = append(os.Environ(), "SHEN_PREFLIGHT_TEST_NAMESPACE=1")
		raw, err := cmd.CombinedOutput()
		if err != nil && (strings.Contains(string(raw), "Operation not permitted") || strings.Contains(string(raw), "permission denied") || strings.Contains(err.Error(), "executable file not found")) {
			t.Skipf("private user/mount namespaces unavailable: %s %v", raw, err)
		}
		t.Logf("private namespace results:\n%s", raw)
		if err != nil {
			t.Fatalf("consumer regression: %v", err)
		}
		return
	}
	marker, err := os.ReadFile("/usr/local/.shen-preflight-test")
	if err != nil || string(marker) != "isolated-preflight-test" || os.Geteuid() != 0 {
		t.Fatal("missing isolated test mount")
	}
	// Keep profiles private as well; the test executable is already loaded.
	if err := syscall.Mount("tmpfs", "/tmp", "tmpfs", 0, ""); err != nil {
		t.Fatal(err)
	}

	// Exit 23 after the old deadlines, rather than launch anything. A timeout
	// must not hide this real verification rejection in either consumer.
	script := "#!/bin/sh\nset -eu\ntest \"$1\" = --shen-browser-isolation-check\nsleep 2.2\nexit 23\n"
	if err := os.WriteFile("/usr/local/libexec/shen-obscura", []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_SCREENSHOT_ENGINE", "obscura")
	for _, consumer := range []string{"capabilities", "screenshot"} {
		t.Run(consumer, func(t *testing.T) {
			started := time.Now()
			if consumer == "capabilities" {
				status := webProbeCapabilities(context.Background())["screenshot_runtime"].(*webevidence.RendererCapability)
				if status.Ready || !strings.Contains(status.UnavailableReason, "exit status 23") {
					t.Fatalf("capability did not consume slow failed check: %+v", status)
				}
			} else {
				input := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{
					ID: "slow-preflight", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile,
					URL: "http://127.0.0.1:1/", ConnectIP: "127.0.0.1", MaxRequests: 1,
					EntryTimeoutMillis: 10000, WebScanOptions: &webevidence.WebScanOptions{Screenshot: true},
				}}
				result, err := probeBrowser(context.Background(), input)
				if err == nil || !strings.Contains(err.Error(), "exit status 23") || result.Complete || result.StopReason != "browser-unavailable" || result.Requests != 0 || result.Screenshot == nil || result.Screenshot.State != "failed" {
					t.Fatalf("screenshot did not fail closed after slow check: %+v %v", result, err)
				}
				if controlledBrowser.engine != nil || controlledBrowser.launcher != nil || controlledBrowser.proxy != nil || controlledBrowser.profile != "" {
					t.Fatal("failed startup retained runtime resources")
				}
			}
			after, err := filepath.Glob("/tmp/shen-browser-*")
			if err != nil {
				t.Fatal(err)
			}
			if len(after) != 0 {
				t.Errorf("profiles remained after preflight: %v", after)
			}
			t.Logf("elapsed=%s slow check rejection preserved", time.Since(started))
		})
	}
}
