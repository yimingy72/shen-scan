package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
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

func TestFastServiceBlackholeVsWebCandidate(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	// Closed/refused high port -> pure network error, WebCandidate must become false.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	closedLn.Close()
	obsRefused, known := a.fastService(context.Background(), Endpoint{IP: "127.0.0.1", Port: closedPort})
	if known || obsRefused.WebCandidate == nil || *obsRefused.WebCandidate {
		t.Fatalf("refused non-web port should clear WebCandidate: known=%t obs=%+v", known, obsRefused)
	}
	// Blackhole TCP port (accepts, sends 0 bytes, drops/times out) -> WebCandidate false.
	blackhole := serviceFixture(t, 0, func(c net.Conn) { io.Copy(io.Discard, c) })
	obsBlackhole, known := a.fastService(context.Background(), blackhole)
	if known || obsBlackhole.WebCandidate == nil || *obsBlackhole.WebCandidate {
		t.Fatalf("0-byte blackhole high port should clear WebCandidate: known=%t obs=%+v", known, obsBlackhole)
	}
	// HTTP response bytes on non-standard port -> WebCandidate true.
	http403 := serviceFixture(t, 0, func(c net.Conn) {
		buf := make([]byte, 512)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
	})
	obs403, known := a.fastService(context.Background(), http403)
	if !known || obs403.WebCandidate == nil || !*obs403.WebCandidate || obs403.StatusCode != 403 {
		t.Fatalf("HTTP 403 port lost WebCandidate: known=%t obs=%+v", known, obs403)
	}
	// Parent context cancelled -> transient internal cancellation keeps WebCandidate true.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	obsCanceled, _ := a.fastService(canceledCtx, blackhole)
	if obsCanceled.WebCandidate == nil || !*obsCanceled.WebCandidate {
		t.Fatalf("canceled probe lost WebCandidate: %+v", obsCanceled)
	}
}

func mysqlFixtureErrorPacket(errCode uint16, body string) []byte {
	payload := make([]byte, 3+len(body))
	payload[0] = 0xff
	binary.LittleEndian.PutUint16(payload[1:3], errCode)
	copy(payload[3:], body)
	hdr := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), 0}
	return append(hdr, payload...)
}

func mysqlxFixtureNotice() []byte {
	// Mysqlx.Notice.Frame{type: 3 (SESSION_STATE_CHANGED), scope: 2 (LOCAL), payload: {param: 11}}
	inner := []byte{0x08, 0x0b}
	notice := append([]byte{0x08, 0x03, 0x10, 0x02, 0x1a, byte(len(inner))}, inner...)
	b := make([]byte, 5+len(notice))
	binary.LittleEndian.PutUint32(b[0:4], uint32(1+len(notice)))
	b[4] = 11
	copy(b[5:], notice)
	return b
}

func TestExpandedServiceProbesAndPortPriority(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")

	// 1. MySQL 0xff error packets (without and with SQLSTATE) + truncation rejection.
	for _, pkt := range [][]byte{
		mysqlFixtureErrorPacket(1130, "Host '192.0.2.10' is not allowed to connect to this MySQL server"),
		mysqlFixtureErrorPacket(1040, "#08004Too many connections (MariaDB)"),
	} {
		for n := 0; n < len(pkt); n++ {
			if mysqlErrorFrame(pkt[:n]) {
				t.Fatalf("truncated mysql error packet %d/%d accepted", n, len(pkt))
			}
		}
		ep := serviceFixture(t, 0, func(c net.Conn) {
			_, _ = c.Write(pkt)
			io.Copy(io.Discard, c)
		})
		obs, known := a.fastService(context.Background(), ep)
		if !known || obs.Service != "mysql" || obs.WebCandidate == nil || *obs.WebCandidate {
			t.Fatalf("mysql 0xff error packet not identified: known=%t obs=%+v", known, obs)
		}
	}

	// 2. MySQL X passive Notice (0x0b), Chargen (RFC 864), VNC 4.0, rsync.
	for _, tc := range []struct {
		name, want string
		banner     []byte
	}{
		{"MySQLX_Notice", "mysqlx", mysqlxFixtureNotice()},
		{"Chargen", "chargen", []byte("!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefgh\r\n")},
		{"VNC4", "vnc", []byte("RFB 004.000\n")},
		{"Rsync", "rsync", []byte("@RSYNCD: 31.0\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ep := serviceFixture(t, 0, func(c net.Conn) {
				_, _ = c.Write(tc.banner)
				io.Copy(io.Discard, c)
			})
			obs, known := a.fastService(context.Background(), ep)
			if !known || obs.Service != tc.want || obs.WebCandidate == nil || *obs.WebCandidate {
				t.Fatalf("%s failed: known=%t obs=%+v", tc.name, known, obs)
			}
		})
	}

	// 3. Echo 2-step verification via net.Pipe (reusing single connection).
	t.Run("EchoPipe", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() {
			buf := make([]byte, 64)
			for range 2 {
				n, err := c2.Read(buf)
				if err != nil {
					return
				}
				_, _ = c2.Write(buf[:n])
			}
		}()
		obs, known := a.fastEchoOnConn(context.Background(), c1, nmapObservation(Endpoint{IP: "127.0.0.2", Port: 7}))
		if !known || obs.Service != "echo" || obs.WebCandidate == nil || *obs.WebCandidate {
			t.Fatalf("echo pipe failed: known=%t obs=%+v", known, obs)
		}
	})

	// 4. Port-priority dispatch on DCE/RPC ephemeral port (49664): first connection must receive DCE/RPC Bind, no HTTP HEAD.
	t.Run("MSRPC_PortPriority_49664", func(t *testing.T) {
		var conns atomic.Int32
		ep := serviceFixture(t, 49664, func(c net.Conn) {
			conns.Add(1)
			buf := make([]byte, 256)
			n, err := c.Read(buf)
			if err != nil || n != 72 || !bytes.Equal(buf[:n], msrpcBindProbe()) {
				return
			}
			// BindNak response with echoed correlation ID.
			nak := make([]byte, 18)
			nak[0], nak[1], nak[2], nak[3], nak[4] = 5, 0, 13, 3, 0x10
			binary.LittleEndian.PutUint16(nak[8:10], 18)
			binary.LittleEndian.PutUint32(nak[12:16], catalogCorrelation)
			_, _ = c.Write(nak)
			io.Copy(io.Discard, c)
		})
		obs, known := a.fastService(context.Background(), ep)
		if !known || obs.Service != "msrpc" || conns.Load() != 1 {
			t.Fatalf("msrpc 49664 priority failed: known=%t conns=%d obs=%+v", known, conns.Load(), obs)
		}
	})

	// 5. Additional protocol response variants: NetBIOS 0x83 negative, SMB3/SMB1, RustDesk Relay, RDP 11-byte CC.
	if !netbiosSSNResponse([]byte{0x83, 0, 0, 1, 0x82}) {
		t.Fatal("netbios negative session response rejected")
	}
	smb3 := catalogFixtureResponse("microsoft-ds")
	binary.LittleEndian.PutUint16(smb3[72:74], 0x0311)
	if !smbNegotiateResponse(smb3) {
		t.Fatal("SMB 3.1.1 negotiate response rejected")
	}
	smbErr := make([]byte, 76)
	binary.BigEndian.PutUint32(smbErr[0:4], 72)
	copy(smbErr[4:10], []byte{0xfe, 'S', 'M', 'B', 64, 0})
	binary.LittleEndian.PutUint32(smbErr[12:16], 0xc00000bb)
	binary.LittleEndian.PutUint32(smbErr[20:24], 1)
	binary.LittleEndian.PutUint16(smbErr[68:70], 9)
	if !smbNegotiateResponse(smbErr) {
		t.Fatal("SMB2 error response rejected")
	}
	smb1 := make([]byte, 39)
	binary.BigEndian.PutUint32(smb1[0:4], 35)
	copy(smb1[4:8], []byte{0xff, 'S', 'M', 'B'})
	smb1[8], smb1[13] = 0x72, 0x88
	if !smbNegotiateResponse(smb1) {
		t.Fatal("SMBv1 negotiate response rejected")
	}
	if !rdpConfirmFrame([]byte{3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0}) {
		t.Fatal("11-byte RDP X.224 CC rejected")
	}
	relayReason := []byte{0x22, 5, 'e', 'r', 'r', 'o', 'r'}
	relayMsg := append([]byte{0x9a, 0x01, byte(len(relayReason))}, relayReason...)
	if !rustdeskResponse(append([]byte{byte(len(relayMsg) << 2)}, relayMsg...)) {
		t.Fatal("rustdesk RelayResponse(19) rejected")
	}
	// Official RegisterPeerResponse(7){request_pk(2): true} must match; wrong subfield 1 must not match.
	regPeerOK := []byte{0x10, 0x3a, 0x02, 0x10, 0x01}
	if !rustdeskResponse(regPeerOK) {
		t.Fatal("rustdesk RegisterPeerResponse(7){request_pk(2):true} rejected")
	}
	wrongRegSub := []byte{0x10, 0x3a, 0x02, 0x08, 0x01}
	if rustdeskResponse(wrongRegSub) {
		t.Fatal("RegisterPeerResponse with wrong subfield 1 must be rejected")
	}

	// 6. WinRM HTTP & HTTPS (Microsoft-HTTPAPI/2.0 on 5985/5986).
	t.Run("WinRM_HTTP_And_TLS", func(t *testing.T) {
		obsHTTP := Observation{Port: 5985}
		if !confirmFastBanner(&obsHTTP, []byte("HTTP/1.1 404 Not Found\r\nServer: Microsoft-HTTPAPI/2.0\r\nContent-Length: 0\r\n\r\n")) || obsHTTP.Service != "winrm" || obsHTTP.Version != "2.0" {
			t.Fatalf("WinRM 5985 HTTP banner mismatch: %+v", obsHTTP)
		}
		obsTLS := Observation{Port: 5986}
		if !confirmFastBanner(&obsTLS, []byte("HTTP/1.1 401 Unauthorized\r\nServer: Microsoft-HTTPAPI/2.0\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n")) || obsTLS.Service != "winrm" || obsTLS.StatusCode != 401 {
			t.Fatalf("WinRM 5986 HTTPS banner mismatch: %+v", obsTLS)
		}
	})
}

func TestShortBannerDeepFallbackAndBlackholeWebCandidate(t *testing.T) {
	// Live port with <4 byte unexplained banner must reach bounded deep fallback, while 0-byte silence must not.
	slots := make(chan struct{}, 64)
	pool := &serviceProbePool{}
	var deepPorts []int
	fast := func(_ context.Context, ep Endpoint) (Observation, bool) {
		obs := nmapObservation(ep)
		obs.Service, obs.Outcome, obs.Coverage, obs.WebCandidate = "unknown", "unknown", "incomplete", webCandidate(true)
		if ep.Port == 20001 {
			obs.Banner = "\xab\xcd" // <4 bytes unexplained response
		}
		return obs, false
	}
	deep := func(_ context.Context, ep Endpoint, obs Observation) Observation {
		deepPorts = append(deepPorts, ep.Port)
		return obs
	}
	err := runServiceLanes(context.Background(), []Endpoint{{IP: "127.0.0.2", Port: 20001}, {IP: "127.0.0.3", Port: 20002}}, slots, pool, time.Second, fast, deep, func(Observation) error { return nil })
	if err != nil || len(deepPorts) != 1 || deepPorts[0] != 20001 {
		t.Fatalf("short banner deep fallback mismatch: err=%v deepPorts=%v", err, deepPorts)
	}

	// Open-flood 0-byte blackhole where HTTP client timed out with "request canceled" must still clear WebCandidate.
	obs := Observation{Port: 12345, Service: "unknown", Outcome: "unknown", WebCandidate: webCandidate(true), Error: `Head "http://127.0.0.2:12345/": net/http: request canceled`}
	maybeClearBlackholeWebCandidate(context.Background(), Endpoint{IP: "127.0.0.2", Port: 12345}, &obs)
	if obs.WebCandidate == nil || *obs.WebCandidate {
		t.Fatalf("0-byte blackhole timeout stayed WebCandidate=true: %+v", obs)
	}
}

func TestServiceProbesMySQLXMySQLAndRustDeskGaps(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")

	// 1. 33060 mysqlx: exact PG multi-frame banner (SERVER_HELLO Notice + Capabilities) and passive SERVER_HELLO -> CapabilitiesGet.
	t.Run("MySQLX_33060_RealMultiFrame", func(t *testing.T) {
		serverHello := []byte{0x05, 0x00, 0x00, 0x00, 0x0b, 0x08, 0x05, 0x1a, 0x00}
		// Capabilities frame matching PG structure: tls(bool=false), authentication.mechanisms
		tlsCap := []byte{0x0a, 0x0f, 0x0a, 0x03, 't', 'l', 's', 0x12, 0x08, 0x08, 0x01, 0x12, 0x04, 0x08, 0x07, 0x40, 0x00}
		authCap := []byte{0x0a, 0x18, 0x0a, 0x12, 'a', 'u', 't', 'h', 'e', 'n', 't', 'i', 'c', 'a', 't', 'i', 'o', 'n', '.', 'm', 'e', 'c', 0x12, 0x02, 0x08, 0x01}
		capPayload := append(tlsCap, authCap...)
		capFrame := make([]byte, 5+len(capPayload))
		binary.LittleEndian.PutUint32(capFrame[0:4], uint32(1+len(capPayload)))
		capFrame[4] = 2
		copy(capFrame[5:], capPayload)
		combined := append(append([]byte(nil), serverHello...), capFrame...)

		if !mysqlxFrame(combined) {
			t.Fatal("combined SERVER_HELLO + Capabilities frame rejected")
		}
		if mysqlxFrame(serverHello) {
			t.Fatal("bare 9-byte SERVER_HELLO without Capabilities should wait for Capabilities")
		}
		ep := serviceFixture(t, 0, func(c net.Conn) {
			_, _ = c.Write(combined)
			io.Copy(io.Discard, c)
		})
		obs, known := a.fastService(context.Background(), ep)
		if !known || obs.Service != "mysqlx" || obs.WebCandidate == nil || *obs.WebCandidate {
			t.Fatalf("mysqlx 33060 multi-frame not identified: known=%v obs=%+v", known, obs)
		}

		// Passive SERVER_HELLO-only followed by active CapabilitiesGet -> Capabilities.
		epActive := serviceFixture(t, 0, func(c net.Conn) {
			_, _ = c.Write(serverHello)
			buf := make([]byte, 16)
			n, err := c.Read(buf)
			if err == nil && bytes.Equal(buf[:n], []byte{1, 0, 0, 0, 1}) {
				_, _ = c.Write(capFrame)
			}
			io.Copy(io.Discard, c)
		})
		obsActive, knownActive := a.fastService(context.Background(), epActive)
		if !knownActive || obsActive.Service != "mysqlx" || obsActive.WebCandidate == nil || *obsActive.WebCandidate {
			t.Fatalf("mysqlx 33060 active CapabilitiesGet not identified: known=%v obs=%+v", knownActive, obsActive)
		}
	})

	// 2. 3306 mysql: delayed greeting (120ms), seq=1 UTF-8 ERR_Packet, and active COM_PING fallback.
	t.Run("MySQL_3306_SlowAndErrorVariants", func(t *testing.T) {
		t.Run("slow-greeting", func(t *testing.T) {
			epSlow := serviceFixture(t, 3306, func(c net.Conn) {
				time.Sleep(120 * time.Millisecond)
				_, _ = c.Write(mysqlFixtureGreeting())
				io.Copy(io.Discard, c)
			})
			obsSlow, knownSlow := a.fastService(context.Background(), epSlow)
			if !knownSlow || obsSlow.Service != "mysql" || obsSlow.WebCandidate == nil || *obsSlow.WebCandidate {
				t.Fatalf("delayed 3306 mysql greeting missed: known=%v obs=%+v", knownSlow, obsSlow)
			}
		})

		errSeq1 := mysqlFixtureErrorPacket(1156, "Got packets out of order\x00")
		errSeq1[3] = 1
		if !mysqlErrorFrame(errSeq1) {
			t.Fatal("seq=1 MySQL ERR_Packet rejected")
		}
		t.Run("active-com-ping", func(t *testing.T) {
			epPing := serviceFixture(t, 3306, func(c net.Conn) {
				buf := make([]byte, 16)
				n, err := c.Read(buf)
				if err == nil && bytes.Equal(buf[:n], []byte{1, 0, 0, 0, 0x0e}) {
					_, _ = c.Write(errSeq1)
				}
				io.Copy(io.Discard, c)
			})
			obsPing, knownPing := a.fastService(context.Background(), epPing)
			if !knownPing || obsPing.Service != "mysql" || obsPing.WebCandidate == nil || *obsPing.WebCandidate {
				t.Fatalf("3306 mysql active COM_PING fallback missed: known=%v obs=%+v", knownPing, obsPing)
			}
		})
	})

	// 3. 21115-21119 rustdesk: RegisterPeer(6)/RegisterPeerResponse(7{request_pk=2}), PunchHoleRequest(8)/PunchHoleResponse(11), TestNatRequest(20)/TestNatResponse(21), RequestRelay(18)/RelayResponse(19), and no raw WebSocket bypass on 21118/21119.
	t.Run("RustDesk_OfficialProtoFieldsAndNoWSBypass", func(t *testing.T) {
		// 21115 RegisterPeer(6) -> RegisterPeerResponse(7){request_pk(2): true}
		t.Run("RegisterPeer_21115", func(t *testing.T) {
			regSub := []byte{0x10, 0x01}
			regMsg := append([]byte{0x3a, byte(len(regSub))}, regSub...)
			regFrame := append([]byte{byte(len(regMsg) << 2)}, regMsg...)
			ep21115 := serviceFixture(t, 21115, func(c net.Conn) {
				buf := make([]byte, 32)
				for i := 0; i < 4; i++ {
					n, err := c.Read(buf)
					if err != nil {
						break
					}
					if bytes.Equal(buf[:n], []byte{0x20, 0x32, 0x06, 0x0a, 0x04, 's', 'h', 'e', 'n'}) {
						_, _ = c.Write(regFrame)
						break
					}
				}
				io.Copy(io.Discard, c)
			})
			obs21115, known21115 := a.fastService(context.Background(), ep21115)
			if !known21115 || obs21115.Service != "rustdesk" || obs21115.WebCandidate == nil || *obs21115.WebCandidate {
				t.Fatalf("rustdesk 21115 RegisterPeerResponse(7) missed: known=%v obs=%+v", known21115, obs21115)
			}
		})

		// 21116 PunchHoleRequest(8) -> PunchHoleResponse(11){failure(3): 1}
		punchSub := []byte{0x18, 0x01}
		punchMsg := append([]byte{0x5a, byte(len(punchSub))}, punchSub...)
		punchFrame := append([]byte{byte(len(punchMsg) << 2)}, punchMsg...)
		ep21116 := serviceFixture(t, 21116, func(c net.Conn) {
			buf := make([]byte, 32)
			for i := 0; i < 4; i++ {
				n, err := c.Read(buf)
				if err != nil {
					break
				}
				if bytes.Equal(buf[:n], []byte{0x20, 0x42, 0x06, 0x0a, 0x04, 's', 'h', 'e', 'n'}) {
					_, _ = c.Write(punchFrame)
					break
				}
			}
			io.Copy(io.Discard, c)
		})
		obs21116, known21116 := a.fastService(context.Background(), ep21116)
		if !known21116 || obs21116.Service != "rustdesk" || obs21116.WebCandidate == nil || *obs21116.WebCandidate {
			t.Fatalf("rustdesk 21116 PunchHoleResponse(11) missed: known=%v obs=%+v", known21116, obs21116)
		}

		// 21115 TestNatRequest(20) -> TestNatResponse(21){port(1): 21115}
		t.Run("TestNat_21115", func(t *testing.T) {
			natFrame := catalogFixtureResponse("rustdesk")
			ep21115Nat := serviceFixture(t, 21115, func(c net.Conn) {
				buf := make([]byte, 32)
				n, err := c.Read(buf)
				if err == nil && bytes.Equal(buf[:n], []byte{0x14, 0xa2, 0x01, 0x02, 0x08, 0x01}) {
					_, _ = c.Write(natFrame)
				}
				io.Copy(io.Discard, c)
			})
			obsNat, knownNat := a.fastService(context.Background(), ep21115Nat)
			if !knownNat || obsNat.Service != "rustdesk" || obsNat.WebCandidate == nil || *obsNat.WebCandidate {
				t.Fatalf("rustdesk 21115 TestNatResponse(21) missed: known=%v obs=%+v", knownNat, obsNat)
			}
		})

		// 21117 RequestRelay(18) -> RelayResponse(19){refuse_reason(6): "Invalid licence key"}
		reason := "Invalid licence key"
		relaySub := append([]byte{0x32, byte(len(reason))}, reason...)
		relayMsg := append([]byte{0x9a, 0x01, byte(len(relaySub))}, relaySub...)
		relayFrame := append([]byte{byte(len(relayMsg) << 2)}, relayMsg...)
		ep21117 := serviceFixture(t, 21117, func(c net.Conn) {
			buf := make([]byte, 32)
			n, err := c.Read(buf)
			if err == nil && bytes.Equal(buf[:n], []byte{0x24, 0x92, 0x01, 0x06, 0x12, 0x04, 's', 'h', 'e', 'n'}) {
				_, _ = c.Write(relayFrame)
			}
			io.Copy(io.Discard, c)
		})
		obs21117, known21117 := a.fastService(context.Background(), ep21117)
		if !known21117 || obs21117.Service != "rustdesk" || obs21117.WebCandidate == nil || *obs21117.WebCandidate {
			t.Fatalf("rustdesk 21117 RelayResponse(19) missed: known=%v obs=%+v", known21117, obs21117)
		}

		// RegisterPkResponse(16) and SoftwareUpdate(17) unit checks.
		pkResp := []byte{0x14, 0x82, 0x01, 0x02, 0x08, 0x01}
		if !rustdeskResponse(pkResp) {
			t.Fatal("rustdesk RegisterPkResponse(16) rejected")
		}
		swUpdate := []byte{0x28, 0x8a, 0x01, 0x07, 0x0a, 0x05, 'h', 't', 't', 'p', 's'}
		if !rustdeskResponse(swUpdate) {
			t.Fatal("rustdesk SoftwareUpdate(17) rejected")
		}

		// 21118 must not send raw HTTP Upgrade: websocket outside controlled HTTP admission.
		var sawRawWSUpgrade atomic.Bool
		ep21118 := serviceFixture(t, 21118, func(c net.Conn) {
			buf := make([]byte, 512)
			n, err := c.Read(buf)
			if err == nil && strings.Contains(strings.ToLower(string(buf[:n])), "upgrade: websocket") {
				sawRawWSUpgrade.Store(true)
			}
			io.Copy(io.Discard, c)
		})
		_, _ = a.fastService(context.Background(), ep21118)
		if sawRawWSUpgrade.Load() {
			t.Fatal("fastService must not send raw HTTP Upgrade: websocket bypassing HTTP admission on 21118")
		}
	})
}
