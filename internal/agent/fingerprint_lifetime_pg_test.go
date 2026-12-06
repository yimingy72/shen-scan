package agent

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
)

func TestPostgresFingerprintTLSClosureCertificateAndHandoff(t *testing.T) {
	binary := os.Getenv("TEST_FINGERPRINT_LIFETIME_BINARY")
	if binary == "" {
		t.Skip("set TEST_FINGERPRINT_LIFETIME_BINARY to the race-instrumented Fingerprint test executable")
	}
	for _, closeError := range []bool{false, true} {
		t.Run(fmt.Sprint("close_error=", closeError), func(t *testing.T) {
			f := newInflightFixture(t)
			var live, peak atomic.Int32
			enter := func() func() {
				n := live.Add(1)
				for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
				}
				return func() { live.Add(-1) }
			}
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			hello, physicalClose := make(chan struct{}), make(chan struct{})
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				end := enter()
				var first [1]byte
				if _, err = io.ReadFull(conn, first[:]); err == nil {
					close(hello)
				}
				io.Copy(io.Discard, conn)
				end()
				close(physicalClose)
			}()
			raw := "https://" + listener.Addr().String() + "/stalled-handshake"
			ctxA := f.task(f.a, "fingerprint-physical", raw)
			base, _ := url.Parse(raw)
			admission, token, stop, err := startWebAdmission(ctxA, "lifetime-item", "127.0.0.1", base, false)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			dir := t.TempDir()
			mode := "closed"
			if closeError {
				mode = "close-error"
			}
			quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
			wrapper := filepath.Join(dir, "fingerprint-lifetime-helper")
			script := "#!/bin/sh\nexec " + quote(binary) + " -test.run=^TestActiveLifetimeIPCChild$ -- active-lifetime-child " + quote(dir) + " " + quote(mode) + "\n"
			if err = os.WriteFile(wrapper, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("FINGERPRINT_WORKER_BINARY", wrapper)
			defer f.a.quiesceHTTPHelpers()
			defer func() { os.WriteFile(filepath.Join(dir, "release"), []byte("release"), 0600) }()
			input := webevidence.MatchRequest{ID: "lifetime-item", Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile, ExpectedBundle: fb.EmbeddedBundle,
				Active: &webevidence.ActiveRequest{EntryURL: raw, ConnectIP: "127.0.0.1", Host: base.Host, AdmissionURL: admission, AdmissionToken: token, TimeoutMillis: 3000, Deadline: time.Now().Add(15 * time.Second), SegmentDeadline: time.Now().Add(time.Second), MaxRequests: 8, SegmentMaxRequests: 8}}
			type reply struct {
				result webevidence.MatchResult
				err    error
			}
			done := make(chan reply, 1)
			go func() { r, err := f.a.matchHTTPBundle(ctxA, input, "", nil); done <- reply{r, err} }()
			select {
			case <-hello:
			case r := <-done:
				t.Fatalf("helper returned before TLS began: %+v %v", r.result, r.err)
			case <-time.After(5 * time.Second):
				t.Fatal("real ClientHello was not observed")
			}
			until := time.Now().Add(5 * time.Second)
			for {
				if _, err := os.Stat(filepath.Join(dir, "close-entered")); err == nil {
					break
				}
				if time.Now().After(until) {
					t.Fatal("physical Close barrier was not entered")
				}
				time.Sleep(5 * time.Millisecond)
			}
			select {
			case r := <-done:
				t.Fatalf("IPC certified or returned during blocked Close: %+v %v", r.result, r.err)
			case <-time.After(75 * time.Millisecond):
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				end := enter()
				defer end()
				fmt.Fprint(w, "remote owner")
			}))
			defer server.Close()
			nativeURL := aliasURL(server, "native.example.test")
			ctxB := f.task(f.b, "remote-after-fingerprint", nativeURL)
			remote := make(chan error, 1)
			go func() { remote <- fetchInflight(ctxB, f.b, nativeURL) }()
			if !closeError {
				f.maintain(f.a)
			}
			mustStillWait(t, remote, 350*time.Millisecond)
			var owners int
			if err := f.db.QueryRow(f.ctx, `SELECT count(*) FROM http_inflight_owners o JOIN target_quotas q ON q.epoch=o.id WHERE o.worker_id=$1 AND q.state<>'released'`, f.b.workerID).Scan(&owners); err != nil || owners != 0 {
				t.Fatalf("remote epoch escaped physical Close barrier: owners=%d err=%v", owners, err)
			}
			if err := os.WriteFile(filepath.Join(dir, "release"), []byte("release"), 0600); err != nil {
				t.Fatal(err)
			}
			r := <-done
			if r.err != nil || r.result.SocketsClosed == closeError || r.result.Active == nil || r.result.Active.Complete {
				t.Fatalf("wrong partial-execution closure proof: %+v %v", r.result, r.err)
			}
			select {
			case <-physicalClose:
			case <-time.After(time.Second):
				t.Fatal("old TLS socket still exists after closure join")
			}
			if closeError {
				mustStillWait(t, remote, 150*time.Millisecond)
				f.a.httpOwners.mu.Lock()
				o := f.a.httpOwners.ips["127.0.0.1"]
				pinned := o != nil && o.retained && o.pinned
				f.a.httpOwners.mu.Unlock()
				if !pinned {
					t.Fatal("failed physical Close did not retain the Agent owner pin")
				}
				f.a.quiesceHTTPHelpers() // Real process-group kill and Wait.
				f.a.releaseIdleHTTPOwners(f.ctx, true)
			}
			awaitInflight(t, remote)
			if peak.Load() != 1 {
				t.Fatalf("cross-Agent socket/request overlap: peak=%d", peak.Load())
			}
			t.Logf("close_error=%v certificate=%v remote_epoch_blocked=true peak=%d", closeError, r.result.SocketsClosed, peak.Load())
		})
	}
}
