package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"scanplatform/internal/webevidence"
)

func webProbeCapabilities(ctx context.Context) map[string]any {
	capabilities := map[string]any{"web_scan_options_profile": webevidence.WebScanOptionsProfile, "protocol": webevidence.Protocol, "profile": webevidence.Profile, "engine": "httpx-sdk-v1.12.0/bounded-transport+wappalyzergo-v0.2.96", "request_admission": "loopback-v2", "stream_protocol": "jsonl-item-v1", "enrichment_profile": webevidence.EnrichmentProfile, "full_profile": webevidence.FullProfile, "browser_profile": webevidence.BrowserProfile, "browser_engine": browserEngine, "browser_stream_protocol": "jsonl-item-v1", "full_engine": fullEngine, "full_capabilities": "runner,title,headers,tls,redirects,hashes,wappalyzer,favicon", "full_capability_gaps": "wappalyzer-browser-js-dom (when selected CFF requires it)"}
	capabilities["concurrent_probe_items"] = 16
	capabilities["concurrent_browser_items"] = 4
	if selectedScreenshotEngine() == obscuraScreenshotEngine {
		capabilities["concurrent_browser_items"] = 1
	}
	capabilities["screenshot_engine"] = selectedScreenshotEngine()
	status := browserCapabilityStatus(ctx)
	capabilities["browser_ready"] = status.Ready
	capabilities["browser_version"] = status.Version
	capabilities["browser_unavailable_reason"] = status.UnavailableReason
	capabilities["js_dom_runtime"] = status.JSDOM
	capabilities["screenshot_runtime"] = status.Screenshot
	return capabilities
}

// Only inspect the installed runtime: no Chrome launch, profile reuse, socket
// listener or browser download occurs during capability discovery.
func browserCapabilityStatus(parent context.Context) webevidence.BrowserCapability {
	return browserCapabilityStatusWith(parent, rendererCapabilityStatus)
}

func browserCapabilityStatusWith(ctx context.Context, check func(context.Context, string) webevidence.RendererCapability) webevidence.BrowserCapability {
	chrome := check(ctx, "chrome")
	shot := chrome
	backend, err := screenshotBackend(true)
	if err != nil {
		shot = webevidence.RendererCapability{Engine: "invalid", UnavailableReason: err.Error()}
	} else if backend != "chrome" {
		shot = check(ctx, backend)
	}
	status := webevidence.BrowserCapability{JSDOM: &chrome, Screenshot: &shot}
	status.Summarize()
	return status
}

func rendererCapabilityStatus(parent context.Context, backend string) webevidence.RendererCapability {
	status := webevidence.RendererCapability{Engine: backend}
	if runtime.GOOS != "linux" {
		status.UnavailableReason = "verified browser egress isolation unavailable on this platform"
		return status
	}
	if os.Geteuid() != 0 {
		status.UnavailableReason = "browser isolation requires root helper with non-root renderer wrapper"
		return status
	}
	return rendererCapabilityStatusWithLauncher(parent, backend, browserIsolatedLauncherFor)
}

const minimalCapabilitiesChromeTimeout = 2 * time.Second

// HTTP helper contract probes run with a 3s outer timeout and a stripped
// environment (NO_COLOR=1 only, no PATH, WEB_BROWSER_EXECUTABLE or
// WEB_SCREENSHOT_ENGINE). Keep Chrome preflight bounded to 2s in that minimal
// environment so ordinary HTTP helper startup never times out on slow preflight.
func isMinimalHelperCapabilityEnv() bool {
	return os.Getenv("PATH") == "" && os.Getenv("WEB_BROWSER_EXECUTABLE") == "" && os.Getenv("WEB_SCREENSHOT_ENGINE") == ""
}

func rendererCapabilityTimeout(backend string) time.Duration {
	if backend == "obscura" {
		return webevidence.ObscuraRendererCapabilityTimeout
	}
	if isMinimalHelperCapabilityEnv() {
		return minimalCapabilitiesChromeTimeout
	}
	return webevidence.ChromeRendererCapabilityTimeout
}

func rendererCapabilityStatusWithLauncher(parent context.Context, backend string, isolatedLauncher func(context.Context, string, string) (string, error)) webevidence.RendererCapability {
	status := webevidence.RendererCapability{Engine: backend}
	timeout := rendererCapabilityTimeout(backend)
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	profile, err := os.MkdirTemp(os.TempDir(), "shen-browser-capability-*")
	if err != nil {
		status.UnavailableReason = err.Error()
		return status
	}
	defer os.RemoveAll(profile)
	// Reuse the exact startup preflight: root-owned wrapper verifies ready marker,
	// installed minimum version and both real UID firewall chains before its proof.
	wrapper, err := isolatedLauncher(ctx, profile, backend)
	if err != nil {
		status.UnavailableReason = err.Error()
		return status
	}
	if backend == "obscura" {
		status.Ready, status.Version = true, obscuraVersion
		return status
	}
	if backend == "headless-shell" {
		raw, versionErr := exec.CommandContext(ctx, wrapper, "--version").Output()
		if versionErr != nil {
			status.UnavailableReason = versionErr.Error()
			return status
		}
		status.Version = strings.Join(strings.Fields(string(raw)), " ")
		status.Ready = strings.HasPrefix(status.Version, "Google Chrome for Testing ") || strings.HasPrefix(status.Version, "HeadlessChrome/") || strings.HasPrefix(status.Version, "Chromium ")
		if !status.Ready {
			status.UnavailableReason = "headless shell returned invalid version"
		}
		return status
	}
	raw, err := exec.CommandContext(ctx, "/usr/bin/google-chrome-stable", "--version").Output()
	if err != nil {
		status.UnavailableReason = fmt.Sprintf("system Chrome version query failed: %v", err)
		return status
	}
	version := strings.Join(strings.Fields(string(raw)), " ")
	if !strings.HasPrefix(version, "Google Chrome ") || len(version) > 128 {
		status.UnavailableReason = "system Chrome returned invalid version"
		return status
	}
	status.Ready = true
	status.Version = version
	return status
}
