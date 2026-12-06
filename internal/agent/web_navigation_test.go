package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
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
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		reader := bufio.NewReader(c)
		first, err := reader.Peek(1)
		if err != nil {
			// A canceled, unsent admission attempt is an ordinary client close.
			// Returning its EOF from Accept would permanently stop the HTTP server.
			c.Close()
			continue
		}
		c.SetReadDeadline(time.Time{})
		buffered := &navigationConn{Conn: c, reader: reader}
		if first[0] == 0x16 {
			return tls.Server(buffered, l.tls), nil
		}
		return buffered, nil
	}
}

func TestFullWebInlinePNGUsesVerifiedNavigationSource(t *testing.T) {
	binary := helperForEnrichment(t)
	var icon bytes.Buffer
	if err := png.Encode(&icon, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	if _, err := png.Decode(bytes.NewReader(icon.Bytes())); err != nil {
		t.Fatal(err)
	}
	certificate := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	config := certificate.TLS.Clone()
	certificate.Close()
	var hits atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/start" {
			w.Header().Set("Location", "https://"+r.Host+"/secure")
			w.WriteHeader(302)
			return
		}
		if r.URL.Path != "/secure" || r.TLS == nil {
			t.Error("unexpected transaction", r.URL)
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><link rel="icon" href="data:image/png;base64,%s"></html>`, base64.StdEncoding.EncodeToString(icon.Bytes()))
	}))
	target.Listener = &navigationListener{Listener: target.Listener, tls: config}
	target.Start()
	defer target.Close()
	input := webevidence.ProbeRequest{ID: "inline-png", Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile,
		URL: target.URL + "/start", ConnectIP: "127.0.0.1", MaxRequests: 2, TimeoutMillis: 1000, EntryTimeoutMillis: 5000,
		CFFSHA256: webevidence.SHA256(nil), WebScanOptions: &webevidence.WebScanOptions{}}
	process := webProbeProcess{slot: make(chan struct{}, 1)}
	defer process.stop()
	raw, err := process.run(context.Background(), binary, input)
	if err != nil {
		t.Fatal(err)
	}
	var result webevidence.ProbeResult
	if err := json.Unmarshal(raw, &result); err != nil || result.Error != "" {
		t.Fatal("helper failed", err, string(raw))
	}
	if err := validateFullWebResult(input, result); err != nil {
		t.Fatal("Agent rejected valid inline PNG after HTTPS upgrade", err)
	}
	if hits.Load() != 2 || result.Requests != 2 || len(result.Icons) != 1 {
		t.Fatal("inline icon invented a target transaction", hits.Load(), result.Requests, len(result.Icons))
	}
	got := result.Icons[0]
	if got.URL != result.Response.URL || got.Host != result.Response.Host || got.ConnectIP != result.Response.ConnectIP ||
		!got.ObservedAt.Equal(result.Response.ObservedAt) || got.BodyStorage != "inline-favicon-data-url" || got.StatusCode != 0 ||
		!bytes.Equal(got.Body, icon.Bytes()) || got.BodySHA256 != webevidence.SHA256(icon.Bytes()) {
		t.Fatal("inline PNG lost verified source or bytes", got)
	}
}

func TestFullWebRealNavigationEvidence(t *testing.T) {
	binary := helperForEnrichment(t)
	certificate := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	config := certificate.TLS.Clone()
	certificate.Close()
	for _, variant := range []string{"multihop_resources", "same_url_favicon", "finite_revisit_200", "finite_revisit_302", "multihop_icon"} {
		t.Run(variant, func(t *testing.T) {
			var hits, landingHits atomic.Int32
			revisit := variant == "finite_revisit_200" || variant == "finite_revisit_302"
			iconPath := "/favicon.ico"
			if variant == "same_url_favicon" {
				iconPath = "/landing"
			}
			mainBody := []byte(fmt.Sprintf(`<html><title>navigation</title><link rel="icon" href="%s"><p>真实主响应</p></html>`, iconPath))
			iconBody := []byte{0, 0, 1, 0, 0xff, 0x80, 0x20, 0x0a}
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Fixture-Transaction", fmt.Sprint(hits.Add(1)))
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
					n := landingHits.Add(1)
					if revisit && n == 1 {
						w.Header().Set("Location", "/bounce")
						w.WriteHeader(302)
						w.Write([]byte("earlier redirect body"))
						return
					}
					if variant == "same_url_favicon" && n > 1 {
						w.Header().Set("Content-Type", "image/x-icon")
						w.Write(iconBody)
						return
					}
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					if variant == "finite_revisit_302" {
						w.WriteHeader(302) // No Location: a valid terminal response.
					}
					w.Write(mainBody)
				case "/bounce":
					w.Header().Set("Location", "/landing")
					w.WriteHeader(303)
				case "/favicon.ico":
					w.Header().Set("Location", "/icon")
					w.WriteHeader(302)
				case "/icon":
					if variant == "multihop_icon" {
						w.Header().Set("Location", "/actual-icon")
						w.WriteHeader(307)
						return
					}
					w.Header().Set("Content-Type", "image/x-icon")
					w.Write(iconBody)
				case "/actual-icon":
					w.Header().Set("Content-Type", "image/x-icon")
					w.Write(iconBody)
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
			requests, terminalIndex := 6, 3
			if variant == "same_url_favicon" {
				requests = 5
			} else if revisit {
				requests, terminalIndex = 8, 5
			} else if variant == "multihop_icon" {
				requests = 7
			}
			if len(probe.Attempts) != requests || len(probe.Icons) != 1 || probe.Requests != requests || probe.Requests != int(hits.Load()) || probe.Requests != budget.count() {
				t.Fatalf("fixture coverage: requests=%d hits=%d permits=%d attempts=%d icons=%d want=%d", probe.Requests, hits.Load(), budget.count(), len(probe.Attempts), len(probe.Icons), requests)
			}
			assertNavigationTransaction(t, probe.Response, probe.Attempts[terminalIndex], mainBody, terminalIndex)
			assertNavigationTransaction(t, probe.Icons[0], probe.Attempts[requests-1], iconBody, requests-1)
			// Redirecting resource responses stay intact in the attempt ledger;
			// their empty bodies must not be replaced by the terminal icon bytes.
			for i, attempt := range probe.Attempts {
				if attempt.Headers.Get("Location") == "" {
					continue
				}
				found := false
				for _, step := range probe.Redirects {
					if step.AttemptIndex == i && step.FromURL == attempt.URL && step.StatusCode == attempt.StatusCode && step.Outcome == "followed" {
						found = true
					}
				}
				if !found {
					t.Errorf("lost redirect transaction %d", i)
				}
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
				if err = os.WriteFile(filepath.Join(dir, variant+"-raw.json"), raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("real helper: requests=%d hits=%d permits=%d redirects=%d primary_index=%d primary=%s icon=%s", probe.Requests, hits.Load(), budget.count(), len(probe.Redirects), terminalIndex, probe.Response.URL, probe.Icons[0].URL)
		})
	}
}

func assertNavigationTransaction(t *testing.T, got, captured webevidence.Response, body []byte, index int) {
	t.Helper()
	// Includes URL, status, headers, observed_at, raw request/headers, TLS,
	// lengths, completeness and bytes/hash, not just URL/status or a body match.
	if !reflect.DeepEqual(got, captured) {
		t.Errorf("response fields do not belong to captured transaction %d: got=%+v captured=%+v", index, got, captured)
	}
	if got.Headers.Get("X-Fixture-Transaction") != strconv.Itoa(index+1) || got.Headers.Get("Content-Length") != strconv.Itoa(len(body)) || !bytes.Equal(got.Body, body) || got.BodySHA256 != webevidence.SHA256(body) {
		t.Errorf("transaction %d lost fixture headers/bytes: headers=%v body=%x sha=%s", index, got.Headers, got.Body, got.BodySHA256)
	}
}
