package agent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestPortClaimDoesNotLaunchHTTPServiceOrPoCTools(t *testing.T) {
	helper := filepath.Join(t.TempDir(), "unexpected-tool")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nprintf 'called\\n' >> \"$0.calls\"\nexit 42\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_PROBE_BINARY", helper)
	t.Setenv("FINGERPRINT_WORKER_BINARY", helper)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/tasks/claim" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"task":null}`)
	}))
	defer server.Close()
	a, err := New(Config{ControlURL: server.URL, JoinToken: "fixture", InstanceID: "fixture", Hostname: "fixture", SessionID: "fixture", NmapBinary: helper, NucleiBinary: helper})
	if err != nil {
		t.Fatal(err)
	}
	if task, err := a.claim(context.Background(), []string{"port"}); err != nil || task != nil {
		t.Fatalf("empty port claim=%+v %v", task, err)
	}
	if _, err := os.Stat(helper + ".calls"); !os.IsNotExist(err) {
		t.Fatal("port claim launched an unrelated capability subprocess", err)
	}
}
