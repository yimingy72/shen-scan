//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/process"
	"scanplatform/internal/webevidence"
)

// Exercise the existing test-only IPC entry and the actual leakless process
// owner: killing its Go controller must also kill and reap its renderer group.
func TestRenderHelperGroupKillOwnedLocal(t *testing.T) {
	if os.Getenv("OBSCURA_TEST_LAUNCHER") == "" {
		t.Skip("uses existing owned-local IPC harness")
	}
	engines := []string{"chrome"}
	if _, err := exec.LookPath("chrome-headless-shell"); err == nil {
		engines = append(engines, "headless-shell")
	}
	for _, engine := range engines {
		t.Run(engine, func(t *testing.T) {
			started := make(chan struct{})
			var once sync.Once
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.UserAgent() != "shen-scan/3" {
					t.Error("uncontrolled renderer request")
				}
				once.Do(func() { close(started) })
				fmt.Fprint(w, "ok")
			}))
			defer target.Close()
			allow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"valid_for_ms":475}`) }))
			defer allow.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestIntegrationBrowserIPC$")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
			cmd.WaitDelay = time.Second
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GOMAXPROCS=1", "GOMEMLIMIT=600MiB", "OBSCURA_INTEGRATION_IPC=owned-local-fixture", "WEB_SCREENSHOT_ENGINE=" + engine}
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			cmd.Stdout = &output
			cmd.Stderr = &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waited := make(chan struct{})
			var waitErr error
			go func() { waitErr = cmd.Wait(); close(waited) }()
			t.Cleanup(func() {
				select {
				case <-waited:
					return
				default:
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
					stdin.Close()
					<-waited
				}
			})
			body := []byte(`<!doctype html><link rel="icon" href="data:,"><script>window.SpinMarker=1;fetch('/spin-start').then(()=>{while(true){}})</script>`)
			u := strings.Replace(target.URL, "127.0.0.1", "group.fixture", 1) + "/page"
			seed := &webevidence.Response{URL: u, StatusCode: 200, Headers: http.Header{"Content-Type": {"text/html"}}, Body: body, BodySHA256: webevidence.SHA256(body), DecodedBytes: len(body), Completeness: "full"}
			input := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: "group-kill", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: u, ConnectIP: "127.0.0.1", CFF: []byte(`{"apps":{"Spin":{"js":{"SpinMarker":"1"}}}}`), MaxRequests: 4, EntryTimeoutMillis: 10000, AdmissionURL: allow.URL, AdmissionToken: "group-fixture", WebScanOptions: &webevidence.WebScanOptions{JSDOM: true, Screenshot: true}}, Seed: seed}
			if err := json.NewEncoder(stdin).Encode(input); err != nil {
				t.Fatal(err)
			}
			select {
			case <-started:
			case <-waited:
				t.Fatal("controller exited before the loop", waitErr, output.String())
			case <-ctx.Done():
				t.Fatal("controller never reached the loop")
			}
			ids := browserOwnedPIDs(t, cmd.Process.Pid)
			type owned struct {
				pid   int32
				birth int64
			}
			var alive []owned
			profiles := map[string]bool{}
			for _, pid := range ids {
				if p, err := process.NewProcess(pid); err == nil {
					birth, birthErr := p.CreateTime()
					if birthErr == nil && birth > 0 {
						alive = append(alive, owned{pid, birth})
					}
					args, _ := p.CmdlineSlice()
					for _, arg := range args {
						if strings.HasPrefix(arg, "--user-data-dir=") {
							dir := strings.TrimPrefix(arg, "--user-data-dir=")
							if strings.HasPrefix(filepath.Base(dir), "shen-browser-test-") {
								profiles[dir] = true
							}
						}
					}
				}
			}
			t.Cleanup(func() {
				for _, item := range alive {
					if p, err := process.NewProcess(item.pid); err == nil {
						birth, birthErr := p.CreateTime()
						if birthErr == nil && birth > 0 && birth == item.birth {
							_ = p.Kill()
						}
					}
				}
				for dir := range profiles {
					_ = os.RemoveAll(dir)
				}
			})
			killStart := time.Now()
			if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
				t.Fatal(err)
			}
			stdin.Close()
			<-waited
			if waitErr == nil {
				t.Fatal("controller did not receive forced termination")
			}
			assertBrowserPIDsReaped(t, ids)
			t.Logf("engine=%s helper_group_kill=%s reaped_pids=%d", engine, time.Since(killStart), len(ids))
		})
	}
}
