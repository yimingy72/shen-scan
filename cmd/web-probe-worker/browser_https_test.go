package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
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

	"scanplatform/internal/renderimage"
	"scanplatform/internal/webevidence"
)

func browserTLSCertificate(t *testing.T, expired, mismatch bool) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "browser.fixture.test"}, DNSNames: []string{"browser.fixture.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if expired {
		cert.NotBefore, cert.NotAfter = now.Add(-48*time.Hour), now.Add(-24*time.Hour)
	}
	if mismatch {
		cert.DNSNames = []string{"different.fixture.test"}
	}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private}))
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "browser.fixture.test"}); err == nil {
		t.Fatal("invalid certificate fixture unexpectedly trusted")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	_, verifyErr := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "browser.fixture.test"})
	if (expired || mismatch) != (verifyErr != nil) {
		t.Fatalf("fixture validity/hostname does not match its case: expired=%v mismatch=%v error=%v", expired, mismatch, verifyErr)
	}
	return pair
}

// A real HTTP/TLS listener on one ephemeral port exercises the existing
// same-port upgrade policy without dial overrides or privileged port aliases.
type browserTLSListener struct {
	net.Listener
	config *tls.Config
}
type browserBufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *browserBufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (l *browserTLSListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		reader := bufio.NewReader(conn)
		first, err := reader.Peek(1)
		if err != nil {
			conn.Close()
			continue
		}
		conn.SetReadDeadline(time.Time{})
		buffered := &browserBufferedConn{Conn: conn, reader: reader}
		if first[0] == 0x16 {
			return tls.Server(buffered, l.config), nil
		}
		return buffered, nil
	}
}

func browserTestEngines(t *testing.T, run func(*testing.T, string)) {
	t.Helper()
	for _, engine := range []string{"chrome", "obscura"} {
		t.Run(engine, func(t *testing.T) {
			if engine == "obscura" && os.Getenv("OBSCURA_TEST_LAUNCHER") == "" {
				t.Skip("set OBSCURA_TEST_LAUNCHER for owned local Obscura fixtures")
			}
			t.Setenv("WEB_SCREENSHOT_ENGINE", engine)
			localScreenshotRuntime(t, engine)
			run(t, engine)
		})
	}
}

func assertBrowserWebPOnDisk(t *testing.T, shot *webevidence.BrowserScreenshot) {
	t.Helper()
	if shot == nil || len(shot.PNG) == 0 || shot.MediaType != "image/webp" || !bytes.HasPrefix(shot.PNG, []byte("RIFF")) {
		t.Fatalf("missing WebP: %+v", shot)
	}
	file := filepath.Join(t.TempDir(), "screenshot.webp")
	if err := os.WriteFile(file, shot.PNG, 0600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(data, shot.PNG) || shot.SHA256 != webevidence.SHA256(data) {
		t.Fatal("WebP disk bytes/digest changed", err)
	}
	copyShot := *shot
	copyShot.PNG = data
	img, err := renderimage.DecodeScreenshot(&copyShot)
	if err != nil || img.Bounds().Dx() != 1280 || img.Bounds().Dy() != 720 {
		t.Fatal("invalid persisted WebP", err)
	}
	r, g, b, _ := img.At(1000, 600).RGBA()
	if !pixelNear(r, 20) || !pixelNear(g, 100) || !pixelNear(b, 180) {
		t.Fatalf("blank/wrong WebP pixels: %d,%d,%d", r>>8, g>>8, b>>8)
	}
}

func TestBrowserTLSCertificatesAndUpgradeScreenshots(t *testing.T) {
	browserTestEngines(t, func(t *testing.T, engine string) {
		for _, tc := range []struct {
			name                       string
			version                    uint16
			expired, mismatch, upgrade bool
		}{
			{"self-signed-tls13", tls.VersionTLS13, false, false, false},
			{"expired-tls12", tls.VersionTLS12, true, false, false},
			{"san-mismatch-tls11", tls.VersionTLS11, false, true, false},
			{"self-signed-tls10", tls.VersionTLS10, false, false, false},
			{"unauthenticated-401", tls.VersionTLS12, false, false, false},
			{"self-signed-ip-target", tls.VersionTLS13, false, false, false},
			{"http-https-self-signed", tls.VersionTLS12, false, false, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var hits, permits atomic.Int32
				config := &tls.Config{Certificates: []tls.Certificate{browserTLSCertificate(t, tc.expired, tc.mismatch)}, MinVersion: tc.version, MaxVersion: tc.version}
				target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					if r.URL.Path == "/start" && tc.upgrade {
						if r.TLS != nil {
							t.Error("HTTP redirect fixture unexpectedly TLS")
						}
						http.Redirect(w, r, "https://"+r.Host+"/secure#ready", 302)
						return
					}
					wantSNI, hostPrefix := "browser.fixture.test", "browser.fixture.test:"
					if tc.name == "self-signed-ip-target" {
						wantSNI, hostPrefix = "", "127.0.0.1:"
					}
					if r.TLS == nil || r.TLS.ServerName != wantSNI || r.TLS.Version != tc.version || !strings.HasPrefix(r.Host, hostPrefix) {
						t.Errorf("fixed TLS identity lost: Host=%q TLS=%+v", r.Host, r.TLS)
					}
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					if tc.name == "unauthenticated-401" {
						w.Header().Set("WWW-Authenticate", `Basic realm="owned-fixture"`)
						w.WriteHeader(http.StatusUnauthorized)
					}
					fmt.Fprint(w, `<!doctype html><html><head><link rel="icon" href="data:,"></head><body style="margin:0;background:rgb(20,100,180)"><h1>Unauthenticated TLS evidence</h1><div id="ready">ready</div></body></html>`)
				}))
				if tc.upgrade {
					target.Listener = &browserTLSListener{Listener: target.Listener, config: config}
					target.Start()
				} else {
					target.TLS = config
					target.StartTLS()
				}
				defer target.Close()
				admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					permits.Add(1)
					fmt.Fprint(w, `{"valid_for_ms":475,"waited_ms":0}`)
				}))
				defer admission.Close()
				url := strings.Replace(target.URL, "127.0.0.1", "browser.fixture.test", 1) + "/secure"
				if tc.name == "self-signed-ip-target" {
					url = target.URL + "/secure"
				}
				if tc.upgrade {
					url = strings.TrimSuffix(url, "/secure") + "/start"
				}
				input := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: tc.name, Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: url, ConnectIP: "127.0.0.1", MaxRequests: 8, EntryTimeoutMillis: 10000, AdmissionURL: admission.URL, AdmissionToken: "owned-tls-fixture", WebScanOptions: &webevidence.WebScanOptions{JSDOM: true, Screenshot: true}, CFF: []byte(`{"apps":{"TLSFixture":{"dom":{"#ready":{"text":"ready"}}}}}`)}}
				result, err := probeBrowser(context.Background(), input)
				if err != nil || !result.Complete || result.Screenshot == nil || result.Screenshot.State != "complete" || len(result.Matches) != 1 {
					t.Fatalf("TLS screenshot failed: %v complete=%v stop=%s js=%+v shot=%+v blocked=%+v", err, result.Complete, result.StopReason, result.JSDOM, result.Screenshot, result.Blocked)
				}
				want := int32(1)
				if tc.upgrade {
					want = 2
				}
				if hits.Load() != want || permits.Load() != want || result.Requests != int(want) {
					t.Fatalf("accounting hits=%d permits=%d requests=%d want=%d", hits.Load(), permits.Load(), result.Requests, want)
				}
				if tc.upgrade {
					var evidence struct {
						FinalURL string `json:"final_url"`
					}
					if err := json.Unmarshal(result.Matches[0].Evidence, &evidence); err != nil || !strings.HasSuffix(evidence.FinalURL, "#ready") {
						t.Fatal("redirect fragment lost from browser document", evidence.FinalURL, err)
					}
				}
				assertBrowserWebPOnDisk(t, result.Screenshot)
				t.Logf("engine=%s case=%s HTTP=%d permits=%d WebP=%d dimensions=%dx%d", engine, tc.name, hits.Load(), permits.Load(), len(result.Screenshot.PNG), result.Screenshot.Width, result.Screenshot.Height)
			})
		}
	})
}

func TestBrowserRedirectSafetyRealRequests(t *testing.T) {
	browserTestEngines(t, func(t *testing.T, engine string) {
		var outsideHits atomic.Int32
		outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outsideHits.Add(1) }))
		defer outside.Close()
		for _, downgrade := range []bool{false, true} {
			var hits, permits atomic.Int32
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				dest := strings.Replace(outside.URL, "127.0.0.1", "other.fixture.test", 1)
				if downgrade {
					dest = "http://" + r.Host + "/forbidden-plaintext"
				}
				http.Redirect(w, r, dest, 302)
			}))
			if downgrade {
				target.StartTLS()
			} else {
				target.Start()
			}
			admission := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				permits.Add(1)
				fmt.Fprint(w, `{"valid_for_ms":475,"waited_ms":0}`)
			}))
			input := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: "redirect-safety", Protocol: webevidence.Protocol, Profile: webevidence.BrowserProfile, URL: strings.Replace(target.URL, "127.0.0.1", "browser.fixture.test", 1) + "/", ConnectIP: "127.0.0.1", MaxRequests: 4, AdmissionURL: admission.URL, AdmissionToken: "owned-redirect-fixture", WebScanOptions: &webevidence.WebScanOptions{Screenshot: true}}}
			result, err := probeBrowser(context.Background(), input)
			admission.Close()
			target.Close()
			want := "cross-origin-redirect"
			if downgrade {
				want = "tls-downgrade-blocked"
			}
			if err != nil || result.StopReason != want || result.Screenshot == nil || result.Screenshot.State != "not_applicable" || len(result.Screenshot.PNG) != 0 || hits.Load() != 1 || permits.Load() != 1 || outsideHits.Load() != 0 {
				t.Fatalf("unsafe redirect followed: error=%v stop=%s screenshot=%+v HTTP=%d permits=%d outside=%d", err, result.StopReason, result.Screenshot, hits.Load(), permits.Load(), outsideHits.Load())
			}
			t.Logf("engine=%s stop=%s HTTP=%d permits=%d outside=%d", engine, result.StopReason, hits.Load(), permits.Load(), outsideHits.Load())
		}
	})
}
