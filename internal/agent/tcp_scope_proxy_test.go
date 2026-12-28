package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/httpcredit"
	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

func TestTCPScopeProxyTargetGuardLimitsAndCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Blocked private/loopback/metadata/documentation targets when allowPrivate=false.
	strictPolicy := newTargetPolicy("https://control.example.test:8443", false)
	for _, blocked := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.100.100.200", "192.0.2.10"} {
		if _, err := startTCPScopeProxy(ctx, blocked, 22, nil, tcpScopeProxyOptions{Policy: strictPolicy}); err == nil {
			t.Fatalf("expected target guard to block %s", blocked)
		}
	}

	// Start a local harmless TCP banner echo server.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var serverPort int
	_, _ = fmt.Sscanf(portStr, "%d", &serverPort)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("HELLO-BANNER\r\n" + strings.Repeat("X", 256)))
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	var budgetCalls atomic.Int32
	baseGoroutines := runtime.NumGoroutine()
	proxy, err := startTCPScopeProxy(ctx, "127.0.0.1", serverPort, func(ctx context.Context, ip string, port int) error {
		budgetCalls.Add(1)
		return nil
	}, tcpScopeProxyOptions{
		Policy:         targetPolicy{allowPrivate: true, resolver: net.DefaultResolver},
		TargetHost:     "target.test",
		MaxConnections: 2,
		MaxConnBytes:   64,
		MaxTotalBytes:  128,
		IOTimeout:      2 * time.Second,
	})
	if err != nil {
		t.Fatalf("startTCPScopeProxy failed: %v", err)
	}

	// Connection 1 succeeds and truncates at MaxConnBytes (64).
	c1, err := net.DialTimeout("tcp", proxy.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy 1 failed: %v", err)
	}
	data1, _ := io.ReadAll(c1)
	_ = c1.Close()
	if len(data1) > 64 || !strings.HasPrefix(string(data1), "HELLO-BANNER") {
		t.Fatalf("unexpected proxied payload 1: len=%d data=%q", len(data1), string(data1))
	}
	if !proxy.Truncated() {
		t.Fatal("expected Truncated()=true after MaxConnBytes limit")
	}

	// Connection 2 succeeds.
	c2, err := net.DialTimeout("tcp", proxy.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy 2 failed: %v", err)
	}
	_, _ = io.ReadAll(c2)
	_ = c2.Close()

	// Connection 3 exceeds MaxConnections=2 and is refused/closed with error recorded.
	c3, err := net.DialTimeout("tcp", proxy.Addr(), 2*time.Second)
	if err == nil {
		_, _ = io.ReadAll(c3)
		_ = c3.Close()
	}
	if proxy.ConnCount() != 2 || budgetCalls.Load() != 2 {
		t.Fatalf("unexpected ConnCount=%d budgetCalls=%d, want 2", proxy.ConnCount(), budgetCalls.Load())
	}
	if err := proxy.Close(); err != nil {
		t.Fatalf("proxy.Close: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && runtime.NumGoroutine() > baseGoroutines+2 {
		time.Sleep(20 * time.Millisecond)
	}
	if leaked := runtime.NumGoroutine() - baseGoroutines; leaked > 2 {
		t.Fatalf("goroutine leak after proxy.Close(): extra=%d", leaked)
	}
}

func TestRunNucleiTCPPoCEndToEndMock(t *testing.T) {
	// Start harmless local TCP mock server returning an OpenSSH banner.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var serverPort int
	_, _ = fmt.Sscanf(portStr, "%d", &serverPort)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_7.4 mock-vuln\r\n"))
			}(c)
		}
	}()

	tmpDir := t.TempDir()
	mockNuclei := filepath.Join(tmpDir, "nuclei")
	// Harmless mock nuclei script: implements -h, -version, connects to -target 127.0.0.1:<proxyPort>
	// via nc/bash /dev/tcp or python3, verifies banner, and emits Nuclei JSONL event.
	script := `#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
  if [[ "$arg" == "-h" ]]; then
    echo "-matcher-status -include-rr -proxy-internal -no-httpx -auth -disable-clustering"
    exit 0
  fi
  if [[ "$arg" == "-version" ]]; then
    echo "[INF] Nuclei Engine Version: v3.11.1"
    exit 0
  fi
done
target=""
tpl=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -target|-u) target="$2"; shift 2;;
    -templates|-t) tpl="$2"; shift 2;;
    *) shift;;
  esac
done
host="${target%%:*}"
port="${target##*:}"
banner=$(python3 -c "import socket; s=socket.create_connection(('$host', int('$port')), 3); data=s.recv(1024); s.close(); print(data.decode('utf-8','replace').strip())")
matched="false"
if [[ "$banner" == *"OpenSSH_7.4"* ]]; then
  matched="true"
fi
python3 - "$target" "$matched" "$banner" <<'PY'
import json, sys
target, matched_str, banner = sys.argv[1], sys.argv[2], sys.argv[3]
ev = {
  "template-id": "mock-ssh-tcp-vuln",
  "info": {"name": "Mock SSH TCP Check", "severity": "medium"},
  "host": "127.0.0.1",
  "matched-at": target,
  "matcher-name": "ssh-banner",
  "request": "",
  "response": banner,
  "matcher-status": (matched_str == "true"),
}
print(json.dumps(ev))
PY
`
	if err := os.WriteFile(mockNuclei, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	tplText := `id: mock-ssh-tcp-vuln
info:
  name: Mock SSH TCP Check
  author: test
  severity: medium
  tags: cve,ssh
  metadata:
    product: OpenSSH
tcp:
  - host:
      - "{{Hostname}}"
    matchers:
      - type: word
        words:
          - "OpenSSH_7.4"
`
	rule, err := rulelib.ParseNucleiOriginalWithProducts(tplText, []string{"OpenSSH"})
	if err != nil {
		t.Fatal(err)
	}
	rule.Enabled = true
	rule.Nuclei.CatalogOnly = false
	rule.Nuclei.PurposeClass = pocpolicy.ClassVulnerability
	sum := sha256.Sum256([]byte(tplText))
	if fmt.Sprintf("%x", sum[:]) != rule.Nuclei.ContentSHA256 {
		t.Fatalf("unexpected digest mismatch")
	}

	ag, err := New(Config{
		ControlURL:          "http://127.0.0.1:1",
		JoinToken:           "join",
		InstanceID:          "test",
		Hostname:            "test",
		SessionID:           "test",
		AgentVersion:        "test",
		AllowPrivateTargets: true,
		NucleiBinary:        mockNuclei,
	})
	if err != nil {
		t.Fatal(err)
	}
	allowHTTPFixture(t, ag)
	payloadBytes, err := json.Marshal(map[string]any{
		"endpoint": Endpoint{Host: "ssh.target.test", IP: "127.0.0.1", Port: serverPort},
		"rules":    []rulelib.Rule{rule},
	})
	if err != nil {
		t.Fatal(err)
	}
	task := Task{ID: "t-tcp-1", RunID: "run-tcp-1", Type: "poc", Payload: payloadBytes}
	var obsList []Observation
	if err := ag.runPoC(context.Background(), task, func(obs Observation) error {
		obsList = append(obsList, obs)
		return nil
	}); err != nil {
		t.Fatalf("ag.runPoC failed: %v", err)
	}
	if len(obsList) != 1 {
		t.Fatalf("expected 1 observation, got %d", len(obsList))
	}
	out := obsList[0]

	if out.Error != "" || out.FindingStatus != "matched" {
		t.Fatalf("expected matched TCP PoC observation, got status=%q err=%q obs=%+v", out.FindingStatus, out.Error, out)
	}
	wantHostPort := fmt.Sprintf("ssh.target.test:%d", serverPort)
	if out.MatchedAt != wantHostPort || out.Host != "ssh.target.test" {
		t.Fatalf("proxy loopback not restored cleanly: MatchedAt=%q Host=%q want=%q", out.MatchedAt, out.Host, wantHostPort)
	}
	if strings.Contains(out.MatchedAt, "127.0.0.1") || strings.Contains(out.Evidence, "127.0.0.1") {
		t.Fatalf("observation leaked 127.0.0.1 loopback proxy address: %+v", out)
	}
	if !strings.Contains(out.ResponseRaw, "OpenSSH_7.4") {
		t.Fatalf("expected response banner in ResponseRaw, got %q", out.ResponseRaw)
	}
	if out.EvidenceProfile != nucleiTCPResponseProfile {
		t.Fatalf("EvidenceProfile = %q, want %q", out.EvidenceProfile, nucleiTCPResponseProfile)
	}
}

func TestRunNucleiTCPPoCLocalFetchV1(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var serverPort int
	_, _ = fmt.Sscanf(portStr, "%d", &serverPort)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_7.4 local-fetch-vuln\r\n"))
			}(c)
		}
	}()

	tmpDir := t.TempDir()
	mockNuclei := filepath.Join(tmpDir, "nuclei")
	script := `#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
  if [[ "$arg" == "-h" ]]; then
    echo "-matcher-status -include-rr -proxy-internal -no-httpx -auth -disable-clustering"
    exit 0
  fi
  if [[ "$arg" == "-version" ]]; then
    echo "[INF] Nuclei Engine Version: v3.11.1"
    exit 0
  fi
done
target=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -target|-u) target="$2"; shift 2;;
    *) shift;;
  esac
done
host="${target%%:*}"
port="${target##*:}"
banner=$(python3 -c "import socket; s=socket.create_connection(('$host', int('$port')), 3); data=s.recv(1024); s.close(); print(data.decode('utf-8','replace').strip())")
matched="false"
if [[ "$banner" == *"OpenSSH_7.4"* ]]; then
  matched="true"
fi
python3 - "$target" "$matched" "$banner" <<'PY'
import json, sys
target, matched_str, banner = sys.argv[1], sys.argv[2], sys.argv[3]
print(json.dumps({
  "template-id": "mock-ssh-local-fetch",
  "info": {"name": "Mock SSH LocalFetch", "severity": "medium"},
  "host": "127.0.0.1",
  "matched-at": target,
  "matcher-name": "ssh-banner",
  "request": "",
  "response": banner,
  "matcher-status": (matched_str == "true"),
}))
PY
`
	if err := os.WriteFile(mockNuclei, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	tplText := `id: mock-ssh-local-fetch
info:
  name: Mock SSH LocalFetch
  author: test
  severity: medium
  tags: cve,ssh
  metadata:
    product: OpenSSH
tcp:
  - host:
      - "{{Hostname}}"
    matchers:
      - type: word
        words:
          - "OpenSSH_7.4"
`
	rule, err := rulelib.ParseNucleiOriginalWithProducts(tplText, []string{"OpenSSH"})
	if err != nil {
		t.Fatal(err)
	}
	rule.Enabled = true
	rule.Nuclei.CatalogOnly = false
	rule.Nuclei.PurposeClass = pocpolicy.ClassVulnerability

	for _, tc := range []struct {
		name             string
		ownershipVersion int
		rateProfile      string
	}{
		{name: "local-fetch-v1 without ownership v1", ownershipVersion: 0, rateProfile: webevidence.HTTPRateSafe},
		{name: "local-fetch-v1 with ownership v1 lanes", ownershipVersion: 1, rateProfile: webevidence.HTTPRateFast},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ownershipHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/http-ownership") {
					ownershipHits.Add(1)
					var req httpcredit.OwnershipRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					if req.FetchVersion != 1 {
						t.Errorf("expected FetchVersion=1, got %d", req.FetchVersion)
					}
					_ = json.NewEncoder(w).Encode(httpcredit.OwnershipResponse{
						Granted:          true,
						ID:               req.ID,
						FetchVersion:     1,
						FetchLanes:       []int{0, 1},
						FetchMaxRequests: 16,
					})
					return
				}
				t.Errorf("unexpected HTTP permit call under local-fetch-v1: %s", r.URL.Path)
				http.Error(w, "unexpected", http.StatusBadRequest)
			}))
			defer srv.Close()

			ag, err := New(Config{
				ControlURL:          srv.URL,
				JoinToken:           "join",
				InstanceID:          "test",
				Hostname:            "test",
				SessionID:           "sess-1",
				AgentVersion:        "test",
				AllowPrivateTargets: true,
				NucleiBinary:        mockNuclei,
			})
			if err != nil {
				t.Fatal(err)
			}
			ag.workerID = "worker-1"
			ag.creditNonce = "nonce-1"

			payloadBytes, err := json.Marshal(map[string]any{
				"endpoint":           Endpoint{Host: "ssh.target.test", IP: "127.0.0.1", Port: serverPort},
				"rules":              []rulelib.Rule{rule},
				"http_fetch_profile": webevidence.FetchProfile,
				"http_rate_profile":  tc.rateProfile,
			})
			if err != nil {
				t.Fatal(err)
			}
			task := Task{
				ID:                   "t-tcp-lf",
				RunID:                "run-tcp-lf",
				Type:                 "poc",
				AttemptNo:            1,
				HTTPOwnershipVersion: tc.ownershipVersion,
				Payload:              payloadBytes,
			}
			var got []Observation
			if err := ag.runPoC(context.Background(), task, func(obs Observation) error {
				got = append(got, obs)
				return nil
			}); err != nil {
				t.Fatalf("ag.runPoC failed: %v", err)
			}
			if len(got) != 1 || got[0].Error != "" || got[0].FindingStatus != "matched" {
				t.Fatalf("local-fetch-v1 TCP PoC failed: got=%+v", got)
			}
			if strings.Contains(got[0].Error, "local-fetch task must send through /fetch") {
				t.Fatalf("unexpected /fetch rejection: %+v", got[0])
			}
			if tc.ownershipVersion == 1 && ownershipHits.Load() == 0 {
				t.Fatal("expected /http-ownership collaborative admission under HTTPOwnershipVersion=1")
			}
		})
	}
}
