package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

// Serve HTTP and HTTPS on the same ephemeral loopback port: the real helper can
// perform an authorized upgrade without privileged ports or a dial override.
type navigationListener struct {
	net.Listener
	tls *tls.Config
}

type navigationConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *navigationConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (l *navigationListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	reader := bufio.NewReader(c)
	first, err := reader.Peek(1)
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetReadDeadline(time.Time{})
	buffered := &navigationConn{Conn: c, reader: reader}
	if first[0] == 0x16 {
		return tls.Server(buffered, l.tls), nil
	}
	return buffered, nil
}

func TestFullWebRealNavigationEvidence(t *testing.T) {
	binary := helperForEnrichment(t)
	certificate := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	config := certificate.TLS.Clone()
	certificate.Close()
	for _, variant := range []string{"multihop_resources", "same_url_favicon"} {
		t.Run(variant, func(t *testing.T) {
			var hits, landingHits atomic.Int32
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				switch r.URL.Path {
				case "/start":
					w.Header().Set("Location", "/pre?x=1")
					w.WriteHeader(302)
				case "/pre":
					w.Header().Set("Location", "https://"+r.Host+"/secure")
					w.WriteHeader(307)
				case "/secure":
					if r.TLS == nil {
						t.Error("upgrade did not use TLS")
					}
					w.Header().Set("Location", "/landing")
					w.WriteHeader(303)
				case "/landing":
					if landingHits.Add(1) > 1 {
						w.Header().Set("Content-Type", "image/x-icon")
						w.Write([]byte{0, 0, 1, 0, 0xff, 0x80})
						return
					}
					icon := "/favicon.ico"
					if variant == "same_url_favicon" {
						icon = "/landing"
					}
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprintf(w, `<html><title>navigation</title><link rel="icon" href="%s"><p>真实主响应</p></html>`, icon)
				case "/favicon.ico":
					w.Header().Set("Location", "/icon")
					w.WriteHeader(302)
				case "/icon":
					w.Header().Set("Content-Type", "image/x-icon")
					w.Write([]byte{0, 0, 1, 0, 0xff, 0x80})
				default:
					t.Errorf("unexpected resource %s", r.URL)
					w.WriteHeader(404)
				}
			}))
			target.Listener = &navigationListener{Listener: target.Listener, tls: config}
			target.Start()
			defer target.Close()
			parsed, _ := url.Parse(target.URL + "/start")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			budget := &webEntryBudget{maximum: 16}
			admission, token, closeAdmission, err := startWebProbeAdmission(ctx, variant, "127.0.0.1", parsed, false, &webAdmissionLimit{entry: budget, maxRequests: 16})
			if err != nil {
				t.Fatal(err)
			}
			defer closeAdmission()
			options := &webevidence.WebScanOptions{}
			input := webevidence.ProbeRequest{ID: variant, Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile, URL: parsed.String(), ConnectIP: "127.0.0.1", Identity: webevidence.ExecutionIdentity{TaskID: "navigation", AttemptNo: 1, EntryID: "entry", Segment: 1}, CFFSHA256: webevidence.SHA256(nil), MaxRequests: 16, TimeoutMillis: 1000, EntryTimeoutMillis: 5000, AdmissionURL: admission, AdmissionToken: token, WebScanOptions: options}
			process := webProbeProcess{slot: make(chan struct{}, 1)}
			defer process.stop()
			raw, err := process.run(ctx, binary, input)
			if err != nil {
				t.Fatal(err)
			}
			var probe webevidence.ProbeResult
			if err = json.Unmarshal(raw, &probe); err != nil || probe.Error != "" {
				t.Fatalf("helper failure: %v %s", err, raw)
			}
			if err = validateFullWebResult(input, probe); err != nil {
				t.Fatal("Agent rejected actual helper", err)
			}
			if len(probe.Attempts) < 5 {
				t.Fatalf("main navigation/auxiliary attempts missing: %d", len(probe.Attempts))
			}
			if len(probe.Icons) != 1 || len(probe.Redirects) < 3 || probe.Requests != int(hits.Load()) || probe.Requests != budget.count() {
				t.Errorf("fixture coverage: requests=%d hits=%d permits=%d attempts=%d icons=%d redirects=%d", probe.Requests, hits.Load(), budget.count(), len(probe.Attempts), len(probe.Icons), len(probe.Redirects))
			}
			terminal := probe.Attempts[3]
			if probe.Response.URL != terminal.URL || !probe.Response.ObservedAt.Equal(terminal.ObservedAt) || probe.Response.BodySHA256 != terminal.BodySHA256 {
				t.Errorf("auxiliary response replaced navigation terminal: primary_time=%s terminal_time=%s primary_sha=%s terminal_sha=%s", probe.Response.ObservedAt, terminal.ObservedAt, probe.Response.BodySHA256, terminal.BodySHA256)
			}
			payload := httpPayload{BrowserAssignment: webevidence.BrowserAssignment{WebScanOptions: options}}
			obs := fullWebObservation(webProbeObservation(Endpoint{IP: "127.0.0.1", URL: input.URL, WorkKey: "entry"}, probe, nil), probe, webevidence.MatchResult{}, payload, webevidence.EntryProgress{RequestsUsed: budget.count()})
			if dir := os.Getenv("TEST_FULL_NAVIGATION_EVIDENCE_DIR"); dir != "" {
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				data, err := json.MarshalIndent(obs, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(dir, variant+".json"), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("real helper: requests=%d permits=%d redirects=%d attempts=%d primary_index=3 primary=%s last=%s", probe.Requests, budget.count(), len(probe.Redirects), len(probe.Attempts), probe.Response.URL, probe.Attempts[len(probe.Attempts)-1].URL)
		})
	}
}
