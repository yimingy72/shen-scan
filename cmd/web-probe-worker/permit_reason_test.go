package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"scanplatform/internal/webevidence"
)

// A terminal /admit answer carries a bounded reason category from the Agent.
// The helper must surface it in the task error so a permanent rejection is not
// confused with a target failure, while still treating every non-200 as
// terminal (only 429 on wait=false is a queue signal).
func TestLocalAdmissionSurfacesTerminalReason(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "admission rejected by control", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	target, err := url.Parse("https://fixture.test/")
	if err != nil {
		t.Fatal(err)
	}
	input := webevidence.ProbeRequest{ID: "fixture", AdmissionURL: server.URL, AdmissionToken: "local-token"}
	err = admit(context.Background(), input, target)
	if err == nil || !strings.Contains(err.Error(), "503 Service Unavailable") || !strings.Contains(err.Error(), "admission rejected by control") {
		t.Fatalf("terminal admission reason was lost: %v", err)
	}
}
