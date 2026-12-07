package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func serviceFixture(t *testing.T, port int, serve func(net.Conn)) Endpoint {
	t.Helper()
	l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.2", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var connections []net.Conn
	done := make(chan struct{})
	var wg sync.WaitGroup
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			connections = append(connections, c)
			mu.Unlock()
			wg.Add(1)
			go func() { defer wg.Done(); defer c.Close(); c.SetDeadline(time.Now().Add(2 * time.Second)); serve(c) }()
		}
	}()
	t.Cleanup(func() {
		l.Close()
		<-done
		mu.Lock()
		for _, c := range connections {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return Endpoint{IP: "127.0.0.2", Port: l.Addr().(*net.TCPAddr).Port}
}

func mysqlFixtureGreeting() []byte {
	p := append([]byte{10}, []byte("8.0.36-fixture\x00")...)
	p = append(p, []byte{1, 0, 0, 0}...)
	p = append(p, []byte("12345678\x00\xff\xff")...)
	p = append(p, []byte{0x21, 2, 0, 8, 0, 21}...)
	p = append(p, make([]byte, 10)...)
	p = append(p, []byte("abcdefghijkL\x00mysql_native_password\x00")...)
	return append([]byte{byte(len(p)), 0, 0, 0}, p...)
}

func postgresFixtureError() []byte {
	p := []byte("SFATAL\x00C0A000\x00Munsupported frontend protocol 0.0\x00\x00")
	b := make([]byte, 5)
	b[0] = 'E'
	binary.BigEndian.PutUint32(b[1:], uint32(len(p)+4))
	return append(b, p...)
}

func TestFastServiceProtocolFixtures(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	for _, tc := range []struct {
		name, want string
		port       int
		banner     []byte
		active     bool
	}{
		{"SSH", "ssh", 0, []byte("SSH-2.0-OpenSSH_9.6p1\r\n"), false},
		{"MySQL", "mysql", 0, mysqlFixtureGreeting(), false},
		{"FTP", "ftp", 0, []byte("220 (vsFTPd 3.0.5)\r\n"), false},
		{"SMTP", "smtp", 0, []byte("220 mail.fixture ESMTP Postfix\r\n"), false},
		{"Redis", "redis", 6379, []byte("+PONG\r\n"), true},
		{"PostgreSQL", "postgresql", 5432, postgresFixtureError(), true},
		{"RDP", "ms-wbt-server", 3389, []byte{3, 0, 0, 19, 14, 208, 0, 0, 0, 0, 0, 2, 0, 8, 0, 1, 0, 0, 0}, true},
		{"HTTP", "http", 0, []byte("HTTP/1.1 200 OK\r\nServer: nginx/1.26.0\r\nContent-Length: 0\r\n\r\n"), true},
		{"common banner", "imap", 0, []byte("* OK fixture IMAP ready\r\n"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep := serviceFixture(t, tc.port, func(c net.Conn) {
				if tc.active {
					buf := make([]byte, 4096)
					_, _ = c.Read(buf)
				}
				for _, piece := range [][]byte{tc.banner[:4], tc.banner[4:]} {
					_, _ = c.Write(piece)
					time.Sleep(time.Millisecond)
				}
				io.Copy(io.Discard, c)
			})
			ep.WorkKey = "fixture:" + tc.name
			start := time.Now()
			obs, known := a.fastService(context.Background(), ep)
			if !known || obs.Service != tc.want || obs.ServiceConfidence != confirmedServiceConfidence || obs.WorkKey != ep.WorkKey || obs.Coverage != "complete" {
				t.Fatal(known, obs)
			}
			if time.Since(start) > fastServiceTimeout+100*time.Millisecond {
				t.Fatal("fast deadline exceeded")
			}
			if nonWebServices[tc.want] && (obs.WebCandidate == nil || *obs.WebCandidate) {
				t.Fatal("non-Web service was not rejected")
			}
		})
	}
}

func TestFastTLSALPNSNIAndHTTPS(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	var sni atomic.Value
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Server", "fixture"); w.WriteHeader(204) }))
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) { sni.Store(hello.ServerName); return nil, nil }}
	s.StartTLS()
	defer s.Close()
	ep := Endpoint{IP: "127.0.0.1", Host: "service.fixture.test", Port: s.Listener.Addr().(*net.TCPAddr).Port}
	obs, known := a.fastService(context.Background(), ep)
	if !known || obs.Service != "https" || obs.ServiceTunnel != "ssl" || sni.Load() != "service.fixture.test" {
		t.Fatal(known, obs, sni.Load())
	}
}

func TestFastProtocolParsersRejectTruncationAndGuesses(t *testing.T) {
	for _, banner := range []string{"SSH-2.0-   \r\n", "HTTP/1.1 nope\r\n\r\n", "220 arbitrary appliance\r\n", "-ERR arbitrary service error\r\n", "Welcome to the SMTP documentation server\r\n"} {
		obs := Observation{Port: 6379}
		if confirmFastBanner(&obs, []byte(banner)) {
			t.Fatal("low confidence banner confirmed", banner)
		}
	}
	for _, frame := range [][]byte{mysqlFixtureGreeting(), postgresFixtureError(), {3, 0, 0, 19, 14, 208, 0, 0, 0, 0, 0, 2, 0, 8, 0, 1, 0, 0, 0}} {
		for n := 0; n < len(frame); n++ {
			b := frame[:n]
			if postgresErrorFrame(b) || rdpConfirmFrame(b) || mysqlGreetingFrame(b) {
				t.Fatalf("truncated frame of %d/%d confirmed", n, len(frame))
			}
		}
	}
}

func TestFastServiceGuardAndTarpitDeadline(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	for _, address := range []string{"192.0.2.1", "::ffff:192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8::1", "3fff::1", "100.100.100.200", "169.254.169.254"} {
		if a.policy.validateIP(netip.MustParseAddr(address)) == nil {
			t.Fatal("target guard bypass", address)
		}
	}
	ep := serviceFixture(t, 0, func(c net.Conn) { io.Copy(io.Discard, c) })
	start := time.Now()
	obs, known := a.fastService(context.Background(), ep)
	if known || time.Since(start) > fastServiceTimeout+100*time.Millisecond {
		t.Fatal("tarpit escaped fast budget", known, obs, time.Since(start))
	}
}

func TestServiceLanesIsolationCancellationAndMicro(t *testing.T) {
	endpoints := make([]Endpoint, 24)
	for i := range endpoints {
		endpoints[i] = Endpoint{IP: fmt.Sprintf("127.0.0.%d", i+2), Port: 10000 + i}
	}
	fast := func(ctx context.Context, ep Endpoint) (Observation, bool) {
		return Observation{IP: ep.IP, Port: ep.Port, Kind: "service", Outcome: "identified", Coverage: "complete"}, ep.Port >= 10004
	}
	var active, peak atomic.Int32
	slow := func(ctx context.Context, ep Endpoint) Observation {
		n := active.Add(1)
		defer active.Add(-1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		select {
		case <-time.After(150 * time.Millisecond):
		case <-ctx.Done():
		}
		return Observation{IP: ep.IP, Port: ep.Port, Kind: "service", Coverage: "incomplete"}
	}
	start := time.Now()
	var latestFast time.Duration
	var seen int
	err := runServiceLanes(context.Background(), endpoints, make(chan struct{}, 3), make(chan struct{}, 1), 3*time.Second, fast, slow, func(obs Observation) error {
		seen++
		if obs.Outcome == "identified" {
			latestFast = time.Since(start)
		}
		return nil
	})
	elapsed := time.Since(start)
	if err != nil || seen != 24 || peak.Load() > 1 || latestFast > 100*time.Millisecond {
		t.Fatal("slow lane blocked fast evidence", err, seen, peak.Load(), latestFast)
	}
	// Replay an undivided serial queue with identical fixture costs.
	baseline := time.Now()
	for _, ep := range endpoints {
		if _, known := fast(context.Background(), ep); !known {
			slow(context.Background(), ep)
		}
	}
	old := time.Since(baseline)
	t.Logf("fast_identified=20/24 fallback=4/24 fast_completion=%s lane_total=%s undivided_fast_completion=%s fast_evidence_speedup=%.1fx (injected protocol cost fixture)", latestFast, elapsed, old, float64(old)/float64(max(time.Nanosecond, latestFast)))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runServiceLanes(ctx, endpoints, make(chan struct{}, 2), make(chan struct{}, 1), 3*time.Second, fast, slow, func(Observation) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal("lane cancellation", err)
	}
	sentinel := errors.New("emit failed")
	if err := runServiceLanes(context.Background(), endpoints, make(chan struct{}, 2), make(chan struct{}, 1), 3*time.Second, fast, slow, func(Observation) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatal("emission failure", err)
	}
}

func TestFastPathNetworkMicro(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	a.cfg.NmapBinary = "unavailable-fixture-nmap"
	var endpoints []Endpoint
	for i := 0; i < 20; i++ {
		banner := []byte("SSH-2.0-OpenSSH_9.6p1\r\n")
		if i%4 == 0 {
			banner = mysqlFixtureGreeting()
		}
		endpoints = append(endpoints, serviceFixture(t, 0, func(c net.Conn) { c.Write(banner); io.Copy(io.Discard, c) }))
	}
	start := time.Now()
	identified := 0
	err := a.runFastService(context.Background(), servicePayload{Endpoints: endpoints}, func(obs Observation) error {
		if obs.Engine == "go-fastpath-v1" && obs.Outcome == "identified" {
			identified++
		}
		return nil
	})
	if err != nil || identified != len(endpoints) {
		t.Fatal("network fast-path coverage", identified, err)
	}
	t.Logf("loopback_network_ports=%d fast_identified=%d fallback=%d elapsed=%s", len(endpoints), identified, len(endpoints)-identified, time.Since(start))
}

// Opt-in real process comparison, entirely on loopback. The same discovered
// ports and silent responders are used by both paths; no timings are injected
// into Nmap and its existing arguments/probe database are unchanged.
func TestFastPathRealNmapMicro(t *testing.T) {
	binary := os.Getenv("STAGE_A_NMAP_BINARY")
	if binary == "" {
		t.Skip("set STAGE_A_NMAP_BINARY for real Nmap service comparison")
	}
	a := newHTTPXTestAgent(t, "unused")
	a.cfg.NmapBinary = binary
	var endpoints []Endpoint
	for i := 0; i < 20; i++ {
		i := i
		endpoints = append(endpoints, serviceFixture(t, 0, func(c net.Conn) {
			c.SetDeadline(time.Now().Add(90 * time.Second))
			if i < 16 {
				banner := []byte("SSH-2.0-OpenSSH_9.6p1\r\n")
				if i%2 == 1 {
					banner = mysqlFixtureGreeting()
				}
				c.Write(banner)
			}
			io.Copy(io.Discard, c)
		}))
	}
	payload := servicePayload{Endpoints: endpoints, TimeoutSeconds: 25}
	discover := func(emit func(Observation) error) error {
		r, w := io.Pipe()
		done := make(chan error, 1)
		go func() {
			defer w.Close()
			for _, ep := range endpoints {
				time.Sleep(25 * time.Millisecond)
				if _, err := fmt.Fprintf(w, "open tcp %d %s\n", ep.Port, ep.IP); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
		err := scanMasscan(r, emit)
		r.Close()
		producerErr := <-done
		if err != nil {
			return err
		}
		return producerErr
	}
	start := time.Now()
	legacyCount := 0
	var discovered []Endpoint
	if err := discover(func(obs Observation) error {
		discovered = append(discovered, Endpoint{IP: obs.IP, Port: obs.Port})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	payload.Endpoints = discovered
	if err := a.runNmapService(context.Background(), payload, func(Observation) error { legacyCount++; return nil }); err != nil {
		t.Fatal(err)
	}
	legacy := time.Since(start)
	start = time.Now()
	fastCount, identified, fallback := 0, 0, 0
	var mu sync.Mutex
	emit := func(obs Observation) error {
		mu.Lock()
		defer mu.Unlock()
		fastCount++
		if obs.Engine == "go-fastpath-v1" && obs.Outcome == "identified" {
			identified++
		}
		if obs.Engine == "nmap" {
			fallback++
		}
		return nil
	}
	var wg sync.WaitGroup
	problems := make(chan error, 5)
	launch := func(batch []Endpoint) {
		batch = append([]Endpoint(nil), batch...)
		wg.Add(1)
		go func() {
			defer wg.Done()
			problems <- a.runFastService(context.Background(), servicePayload{Endpoints: batch, TimeoutSeconds: 25}, emit)
		}()
	}
	var batch []Endpoint
	err := discover(func(obs Observation) error {
		batch = append(batch, Endpoint{IP: obs.IP, Port: obs.Port})
		if len(batch) == 4 {
			launch(batch)
			batch = nil
		}
		return nil
	})
	if len(batch) > 0 {
		launch(batch)
	}
	wg.Wait()
	close(problems)
	for problem := range problems {
		if problem != nil {
			err = problem
		}
	}
	fast := time.Since(start)
	if err != nil || legacyCount != 20 || fastCount != 20 || identified != 16 {
		t.Fatal("micro coverage", legacyCount, fastCount, identified, err)
	}
	ratio := float64(legacy) / float64(fast)
	t.Logf("streamed_ports=20 discovery=20x25ms real_nmap=true native_identified=%d eligible_unknown=%d actual_nmap_ports=%d fallback_reduction=%.1f%% barrier_baseline=%s streamed_fast=%s joint_speedup=%.2fx", identified, 20-identified, fallback, 100*float64(identified)/20, legacy, fast, ratio)
	if ratio < 5 {
		t.Fatalf("service speedup %.2fx below 5x", ratio)
	}
}

func FuzzServiceFrames(f *testing.F) {
	f.Add(mysqlFixtureGreeting())
	f.Add(postgresFixtureError())
	f.Add([]byte("SSH-2.0-OpenSSH_9.6p1\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			return
		}
		_ = postgresErrorFrame(b)
		_ = rdpConfirmFrame(b)
		_ = mysqlGreetingFrame(b)
		var obs Observation
		_ = confirmFastBanner(&obs, b)
		_ = bytes.IndexByte(b, 0)
	})
}
