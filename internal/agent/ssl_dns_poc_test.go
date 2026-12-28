package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/httpcredit"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

func startHarmlessTLSServer(t *testing.T, cn string) (int, func()) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	return port, func() {
		_ = ln.Close()
		<-done
	}
}

func TestDNSGuardRejectsPrivateLocalAndBareIP(t *testing.T) {
	bad := []string{
		"",
		"198.51.100.1",
		"::1",
		"localhost",
		"api.localhost",
		"db.local",
		"metadata.internal",
		"printer.localdomain",
		"100.51.198.in-addr.arpa",
		"intranet",
		"example.com:53",
		"dns://example.com",
		"-bad.example.com",
		"bad.-example.com",
		"123.456",
	}
	for _, raw := range bad {
		if got, err := validatePublicDNSDomain(raw); err == nil {
			t.Fatalf("expected validatePublicDNSDomain(%q) error, got %q", raw, got)
		}
	}
	good, err := validatePublicDNSDomain("Sub.Example.COM.")
	if err != nil || good != "sub.example.com" {
		t.Fatalf("expected sub.example.com, got (%q, %v)", good, err)
	}

	ag, err := New(Config{
		ControlURL:          "http://127.0.0.1:18080",
		JoinToken:           "join",
		InstanceID:          "test",
		Hostname:            "test",
		SessionID:           "sess-1",
		AgentVersion:        "test",
		AllowPrivateTargets: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ag.admitDNSTarget(context.Background(), Endpoint{Host: "example.com", IP: "127.0.0.1"}, "example.com"); err == nil {
		t.Fatalf("expected private ep.IP on DNS endpoint to be rejected when AllowPrivateTargets=false")
	}
}

func TestSSLBasicV1ClosedLoopLocalFetchAndHTTPPermit(t *testing.T) {
	serverPort, stopTLS := startHarmlessTLSServer(t, "ssl.target.test")
	defer stopTLS()

	mockNuclei := filepath.Join(t.TempDir(), "mock-nuclei")
	script := `#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-version" ]]; then
  echo "Nuclei Engine Version: v3.11.1"
  exit 0
fi
if [[ "${1:-}" == "-help" || "${1:-}" == "-h" ]]; then
  echo "-disable-update-check -no-interactsh -matcher-status -include-rr -jsonl -proxy-internal -no-httpx -auth"
  exit 0
fi
target=""
proto=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -target|-u) target="$2"; shift 2;;
    -type) proto="$2"; shift 2;;
    *) shift;;
  esac
done
if [[ "$proto" != "ssl" ]]; then
  echo "expected -type ssl, got $proto" >&2
  exit 2
fi
host="${target%%:*}"
port="${target##*:}"
subj=$(python3 - "$host" "$port" <<'PY'
import socket, ssl, sys
ctx = ssl._create_unverified_context()
with socket.create_connection((sys.argv[1], int(sys.argv[2])), 3) as sock:
    with ctx.wrap_socket(sock, server_hostname="ssl.target.test") as ssock:
        cert = ssock.getpeercert(True)
        print(f"TLS_DER_BYTES={len(cert)} CIPHER={ssock.cipher()[0]}")
PY
)
python3 - "$target" "$subj" <<'PY'
import json, sys
target, subj = sys.argv[1], sys.argv[2]
print(json.dumps({
  "template-id": "mock-ssl-cert-test",
  "info": {"name": "Mock SSL Cert Test", "severity": "info"},
  "host": "127.0.0.1",
  "matched-at": target,
  "matcher-name": "tls-handshake",
  "extracted-results": [target],
  "request": "ClientHello",
  "response": subj,
  "matcher-status": True,
}))
PY
`
	if err := os.WriteFile(mockNuclei, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	tplText := `id: mock-ssl-cert-test
info:
  name: Mock SSL Cert Test
  author: test
  severity: info
  tags: ssl,tls
ssl:
  - address: "{{Hostname}}"
    matchers:
      - type: word
        words:
          - "TLS_DER_BYTES"
`
	rule, err := rulelib.ParseNucleiOriginalWithProducts(tplText, []string{"ssl/tls"})
	if err != nil {
		t.Fatal(err)
	}
	rule.Enabled = true
	rule.Nuclei.CatalogOnly = false

	for _, tc := range []struct {
		name             string
		httpFetchProfile string
		ownershipVersion int
	}{
		{name: "local-fetch-v1", httpFetchProfile: webevidence.FetchProfile, ownershipVersion: 1},
		{name: "http_permit", httpFetchProfile: "", ownershipVersion: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ownershipHits, permitHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/http-ownership"):
					ownershipHits.Add(1)
					var req httpcredit.OwnershipRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					_ = json.NewEncoder(w).Encode(httpcredit.OwnershipResponse{
						Granted: true, ID: req.ID, FetchVersion: 1, FetchLanes: []int{0}, FetchMaxRequests: 16,
					})
				case strings.HasSuffix(r.URL.Path, "/http-permit"):
					permitHits.Add(1)
					now := time.Now().UTC()
					_ = json.NewEncoder(w).Encode(map[string]any{
						"granted":     true,
						"grant_count": 1,
						"interval_ms": 100,
						"server_time": now,
						"valid_until": now.Add(600 * time.Millisecond),
					})
				case strings.HasSuffix(r.URL.Path, "/http-permit/release"):
					w.WriteHeader(http.StatusOK)
				default:
					http.Error(w, "unexpected path: "+r.URL.Path, http.StatusBadRequest)
				}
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
				"endpoint":           Endpoint{Host: "ssl.target.test", IP: "127.0.0.1", Port: serverPort},
				"rules":              []rulelib.Rule{rule},
				"http_fetch_profile": tc.httpFetchProfile,
				"http_rate_profile":  webevidence.HTTPRateSafe,
			})
			if err != nil {
				t.Fatal(err)
			}
			var observations []Observation
			task := Task{
				ID:                   "task-ssl-1",
				RunID:                "run-ssl-1",
				Type:                 "poc",
				AttemptNo:            1,
				HTTPOwnershipVersion: tc.ownershipVersion,
				Payload:              payloadBytes,
			}
			taskCtx := context.Background()
			if err := ag.runPoC(taskCtx, task, func(obs Observation) error {
				observations = append(observations, obs)
				return nil
			}); err != nil {
				t.Fatalf("runPoC: %v", err)
			}
			if len(observations) != 1 {
				t.Fatalf("expected 1 observation, got %d", len(observations))
			}
			obs := observations[0]
			if obs.FindingStatus != "matched" || obs.Protocol != "ssl" || obs.Port != serverPort {
				t.Fatalf("unexpected ssl observation: %+v", obs)
			}
			wantURL := fmt.Sprintf("ssl://ssl.target.test:%d", serverPort)
			wantHostPort := fmt.Sprintf("ssl.target.test:%d", serverPort)
			if obs.URL != wantURL || obs.MatchedAt != wantHostPort || obs.Host != "ssl.target.test" {
				t.Fatalf("expected restored ssl host/port, got url=%q matched_at=%q host=%q", obs.URL, obs.MatchedAt, obs.Host)
			}
			if strings.Contains(obs.Evidence, "127.0.0.1:") || strings.Contains(obs.ResponseRaw, "127.0.0.1:") {
				t.Fatalf("loopback proxy address leaked in evidence/response: %+v", obs)
			}
			if tc.httpFetchProfile == webevidence.FetchProfile && ownershipHits.Load() == 0 {
				t.Fatalf("expected ownership call under local-fetch-v1")
			}
			if tc.httpFetchProfile == "" && permitHits.Load() == 0 {
				t.Fatalf("expected http-permit call when http_fetch_profile is empty")
			}
		})
	}
}

func TestDNSBasicV1ClosedLoopWithMockNuclei(t *testing.T) {
	tplText := `id: mock-dns-dmarc
info:
  name: Mock DNS DMARC Check
  author: test
  severity: info
  tags: dns,dmarc
dns:
  - name: "_dmarc.{{FQDN}}"
    type: TXT
    matchers:
      - type: word
        words:
          - "v=DMARC1"
`
	rule, err := rulelib.ParseNucleiOriginalWithProducts(tplText, []string{"dns"})
	if err != nil {
		t.Fatal(err)
	}
	rule.Enabled = true
	rule.Nuclei.CatalogOnly = false
	wantSHA := fmt.Sprintf("%x", sha256.Sum256([]byte(tplText)))

	for _, tc := range []struct {
		name           string
		outMatchedAt   string
		wantStatus     string
		wantErrContain string
	}{
		{name: "valid matched dns subdomain", outMatchedAt: "_dmarc.example.com", wantStatus: "matched"},
		{name: "out-of-scope dns result rejected", outMatchedAt: "_dmarc.evil.org", wantStatus: "error", wantErrContain: "out-of-scope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockNuclei := filepath.Join(t.TempDir(), "mock-nuclei-dns")
			script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-version" ]]; then
  echo "Nuclei Engine Version: v3.11.1"
  exit 0
fi
if [[ "${1:-}" == "-help" || "${1:-}" == "-h" ]]; then
  echo "-disable-update-check -no-interactsh -matcher-status -include-rr -jsonl -proxy-internal -no-httpx -auth"
  exit 0
fi
args=" $* "
for flag in " -jsonl " " -matcher-status " " -include-rr " " -no-interactsh " " -disable-update-check "; do
  if [[ "$args" != *"$flag"* ]]; then
    echo "missing flag $flag in $args" >&2
    exit 3
  fi
done
tpl=""
domain=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -t) tpl="$2"; shift 2;;
    -u) domain="$2"; shift 2;;
    *) shift;;
  esac
done
got_sha=$(sha256sum "$tpl" | awk '{print $1}')
if [[ "$got_sha" != %q ]]; then
  echo "sha mismatch $got_sha" >&2
  exit 4
fi
if [[ "$domain" != "example.com" ]]; then
  echo "unexpected domain $domain" >&2
  exit 5
fi
python3 - <<'PY'
import json
print(json.dumps({
  "template-id": "mock-dns-dmarc",
  "info": {"name": "Mock DNS DMARC Check", "severity": "info"},
  "host": "example.com",
  "matched-at": %q,
  "matcher-name": "txt-dmarc",
  "request": ";_dmarc.example.com. IN TXT",
  "response": "_dmarc.example.com. 300 IN TXT \"v=DMARC1; p=reject\"",
  "matcher-status": True,
}))
PY
`, wantSHA, tc.outMatchedAt)
			if err := os.WriteFile(mockNuclei, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			ag, err := New(Config{
				ControlURL:          "http://127.0.0.1:18080",
				JoinToken:           "join",
				InstanceID:          "test",
				Hostname:            "test",
				SessionID:           "sess-1",
				AgentVersion:        "test",
				AllowPrivateTargets: false,
				NucleiBinary:        mockNuclei,
			})
			if err != nil {
				t.Fatal(err)
			}
			payloadBytes, err := json.Marshal(map[string]any{
				"endpoint": Endpoint{Host: "example.com", URL: "dns://example.com"},
				"rules":    []rulelib.Rule{rule},
			})
			if err != nil {
				t.Fatal(err)
			}
			var observations []Observation
			task := Task{ID: "task-dns-1", Type: "poc", AttemptNo: 1, Payload: payloadBytes}
			if err := ag.runPoC(context.Background(), task, func(obs Observation) error {
				observations = append(observations, obs)
				return nil
			}); err != nil {
				t.Fatalf("runPoC: %v", err)
			}
			if len(observations) != 1 {
				t.Fatalf("expected 1 observation, got %d", len(observations))
			}
			obs := observations[0]
			if obs.FindingStatus != tc.wantStatus {
				t.Fatalf("finding_status=%q (error=%q), want %q", obs.FindingStatus, obs.Error, tc.wantStatus)
			}
			if tc.wantErrContain != "" && !strings.Contains(obs.Error, tc.wantErrContain) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErrContain, obs.Error)
			}
			if tc.wantStatus == "matched" {
				if obs.Protocol != "dns" || obs.URL != "dns://example.com" || obs.EvidenceProfile != nucleiDNSResponseProfile {
					t.Fatalf("unexpected matched DNS obs: %+v", obs)
				}
			}
		})
	}
}
