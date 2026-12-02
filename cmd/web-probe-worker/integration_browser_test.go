package main

import (
	"os"
	"testing"
)

// Test-only IPC entry point for the integration Agent. It injects the existing
// owned-local renderer harness, not the production UID/firewall preflight.
// The production serveBrowser loop retains Fetch, identity, admission, idle
// recycling, cancellation through the process group and PNG validation.
func TestIntegrationBrowserIPC(t *testing.T) {
	if os.Getenv("OBSCURA_INTEGRATION_IPC") != "owned-local-fixture" {
		t.Skip("explicit local integration entry point")
	}
	localScreenshotRuntime(t, os.Getenv("WEB_SCREENSHOT_ENGINE"))
	if err := serveBrowser(os.Stdin, os.Stdout); err != nil {
		t.Fatal(err)
	}
}
