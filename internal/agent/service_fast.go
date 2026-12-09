package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	fastServiceTimeout          = 1500 * time.Millisecond
	serviceHTTPAdmissionTimeout = 7 * time.Second
)

// A protocol decision requires bytes from a parser, never a port-table guess.
// Unknown banners survive in the fallback observation and remain Web candidates.
func (a *Agent) fastService(ctx context.Context, ep Endpoint) (Observation, bool) {
	obs := nmapObservation(ep)
	obs.Engine = "go-fastpath-v1"
	obs.Service, obs.Outcome, obs.Coverage, obs.WebCandidate = "unknown", "unknown", "incomplete", webCandidate(true)
	parentCtx := ctx
	netCtx, cancel := context.WithTimeout(parentCtx, fastServiceTimeout)
	defer cancel()
	if strings.ContainsAny(serviceHost(ep), "\r\n\x00") {
		obs.Error = "invalid service host"
		return obs, true
	}
	ip, err := netip.ParseAddr(ep.IP)
	if err != nil || !ip.Is4() || ep.Port < 1 || ep.Port > 65535 {
		obs.Error = "service endpoint requires a pinned IPv4 address and valid TCP port"
		return obs, true
	}
	port := strconv.Itoa(ep.Port)
	if err = a.policy.validateIP(ip); err != nil {
		obs.Error = err.Error()
		return obs, true
	}
	if err = a.policy.validateEndpoint(netCtx, ep.IP, port); err != nil {
		obs.Error = err.Error()
		return obs, true
	}
	// Version detection on raw printing ports can print probe data. Preserve the
	// Nmap exclusion instead of introducing a new active-probe bypass.
	if ep.Port == 9100 {
		obs.Outcome = "skipped_by_policy"
		obs.WebCandidate = webCandidate(false)
		obs.Error = "excluded by version-detection profile"
		return obs, true
	}
	if isTLSPort(ep.Port) {
		if value, known := a.fastTLS(netCtx, ep, obs); known {
			return value, true
		}
	}
	conn, err := a.safeDialer(ep.IP)(netCtx, "tcp", net.JoinHostPort(ep.IP, port))
	if err != nil {
		obs.Error = err.Error()
		maybeClearBlackholeWebCandidate(parentCtx, ep, &obs)
		return obs, false
	}
	defer conn.Close()
	stop := context.AfterFunc(netCtx, func() { conn.Close() })
	defer stop()
	_ = conn.SetReadDeadline(contextDeadline(netCtx, initialBannerTimeout(ep.Port)))
	banner := readServiceFrame(conn)
	obs.Banner = string(banner)
	if confirmFastBanner(&obs, banner) {
		return obs, true
	}
	if postgresErrorFrame(banner) {
		confirmFastService(&obs, "postgresql", "PostgreSQL", "")
		return obs, true
	}
	if confirmCatalogPassive(&obs, banner) {
		return obs, true
	}
	// A closed, incomplete binary greeting is evidence, never an HTTP target
	// guess. Do not spend HTTP credit or send TLS on a truncated server frame.
	if bytes.IndexByte(banner, 0) >= 0 && !mysqlxServerHelloNoticeOnly(banner) {
		obs.Error = "incomplete binary protocol greeting"
		return obs, false
	}
	skipIdx := -1
	if len(banner) == 0 || mysqlxServerHelloNoticeOnly(banner) {
		switch {
		case ep.Port == 5432 && len(banner) == 0:
			if value, known := a.fastPostgres(netCtx, conn, ep, obs); known {
				return value, true
			}
		case ep.Port == 7 && len(banner) == 0:
			if value, known := a.fastEchoOnConn(netCtx, conn, obs); known {
				return value, true
			}
		case !serviceHTTPPort(ep.Port) && !isWinRMPort(ep.Port):
			if idx, probe, ok := firstPreferredCatalogProbe(ep.Port); ok {
				b := exchangeCatalogOnConn(netCtx, conn, probe.request, probe.service, 200*time.Millisecond)
				if confirmCatalogResponse(&obs, probe.service, b) {
					return obs, true
				}
				if len(b) > 0 && bytes.Equal(b, probe.request) {
					conn.Close()
					if verified, ok := a.fastEchoVerify(netCtx, ep, obs); ok {
						return verified, true
					}
				}
				if len(b) > 0 && obs.Banner == "" {
					obs.Banner = string(b)
				}
				skipIdx = idx
			}
		}
	}
	// No socket is held while another protocol or HTTP admission is attempted.
	conn.Close()
	// Hints change ordering only: a common Web or WinRM port still gets the native
	// catalog when neither HTTP nor TLS produces a valid protocol response.
	httpFirst := serviceHTTPPort(ep.Port) || isWinRMPort(ep.Port)
	if httpFirst {
		value, known := a.fastHTTPService(parentCtx, ep, obs)
		if known {
			return value, true
		}
		obs = value
	}
	catalogCtx := netCtx
	var catalogCancel context.CancelFunc
	if httpFirst && netCtx.Err() != nil && parentCtx.Err() == nil {
		catalogCtx, catalogCancel = context.WithTimeout(parentCtx, 300*time.Millisecond)
	}
	value, known := a.fastCatalogProbe(catalogCtx, ep, obs, banner, skipIdx)
	if catalogCancel != nil {
		catalogCancel()
	}
	if known {
		return value, true
	}
	obs = value
	if httpFirst {
		if !serviceHTTPPort(ep.Port) {
			maybeClearBlackholeWebCandidate(parentCtx, ep, &obs)
		}
		return obs, false
	}
	obs, known = a.fastHTTPService(parentCtx, ep, obs)
	if !known {
		maybeClearBlackholeWebCandidate(parentCtx, ep, &obs)
	}
	return obs, known
}

func isWinRMPort(port int) bool {
	return port == 5985 || port == 5986 || port == 47001
}

func initialBannerTimeout(port int) time.Duration {
	switch port {
	case 7, 135, 139, 389, 445, 554, 593, 1080, 1099, 1433, 1521, 1883, 2181,
		3389, 5005, 5432, 5672, 5985, 6379, 8009, 8554, 9092, 11211,
		21115, 21116, 21117, 21118, 21119, 27017, 33060, 47001, 50051:
		return 20 * time.Millisecond
	case 3306:
		return 300 * time.Millisecond
	case 5900, 5901, 5902:
		return 120 * time.Millisecond
	}
	return 75 * time.Millisecond
}

func maybeClearBlackholeWebCandidate(parentCtx context.Context, ep Endpoint, obs *Observation) {
	if serviceHTTPPort(ep.Port) || len(obs.Banner) > 0 || obs.StatusCode > 0 || obs.ServiceTunnel != "" ||
		(obs.Service != "" && obs.Service != "unknown") || parentCtx.Err() != nil ||
		obs.Error == "" || isInternalServiceProbeError(obs.Error) {
		return
	}
	obs.WebCandidate = webCandidate(false)
}

func isInternalServiceProbeError(errText string) bool {
	lower := strings.ToLower(errText)
	for _, marker := range []string{
		"http-ownership", "ownership", "admission", "budget", "local fetch",
		"fetch_canceled", "fetch_request_budget", "revoked",
		"outside fetch task scope", "target address guard", "private/reserved",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func (a *Agent) fastHTTPService(ctx context.Context, ep Endpoint, obs Observation) (Observation, bool) {
	value, known := a.fastHTTPProbe(ctx, ep, obs, false)
	if known && value.StatusCode != 400 && value.StatusCode != 426 {
		return value, true
	}
	if secured, tlsKnown := a.fastHTTPServiceTLS(ctx, ep, obs); tlsKnown {
		return secured, true
	}
	return value, known
}

func (a *Agent) fastHTTPProbe(ctx context.Context, ep Endpoint, obs Observation, secured bool) (Observation, bool) {
	// Keep the 250ms network timer below; allow the full HTTP-ownership
	// admission budget for control-plane queueing/jitter before dialing.
	ctx, cancel := context.WithTimeout(ctx, serviceHTTPAdmissionTimeout)
	defer cancel()
	ctx = context.WithValue(ctx, httpPermitBatchLimitKey{}, httpPermitBatchLimit{remaining: 1})
	transport := &http.Transport{DialContext: a.safeDialer(ep.IP, serviceHost(ep)), DisableKeepAlives: true, MaxResponseHeaderBytes: 4096,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, ServerName: serviceHost(ep)}} // scanner accepts self-signed certificates
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: budgetHTTPTransport{transport: transport, timeout: 250 * time.Millisecond, singleAttempt: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	scheme := "http"
	if secured {
		scheme = "https"
	}
	raw := scheme + "://" + net.JoinHostPort(serviceHost(ep), strconv.Itoa(ep.Port)) + "/"
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, raw, nil)
	if err != nil {
		obs.Error = err.Error()
		return obs, false
	}
	request.Header.Set("User-Agent", a.cfg.ServiceProbeUserAgent)
	response, err := client.Do(request)
	if err != nil {
		obs.Error = err.Error()
		return obs, false
	}
	banner, err := httputil.DumpResponse(response, false)
	response.Body.Close()
	if err == nil && len(banner) > 0 && obs.Banner == "" {
		obs.Banner = string(banner)
	}
	if err != nil || !confirmFastBanner(&obs, banner) {
		obs.Error = "incomplete HTTP service response"
		return obs, false
	}
	if secured {
		obs.ServiceTunnel = "ssl"
		if obs.Service == "http" {
			obs.Service = "https"
		}
	}
	return obs, true
}

func (a *Agent) fastHTTPServiceTLS(ctx context.Context, ep Endpoint, obs Observation) (Observation, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	return a.fastTLS(probeCtx, ep, obs)
}

// SSLRequest plus an invalid protocol StartupMessage uses no login or query.
// A single S/N byte is never a protocol decision: confirmation requires the
// complete structured ErrorResponse, with optional TLS between the messages.
func (a *Agent) fastPostgres(ctx context.Context, conn net.Conn, ep Endpoint, obs Observation) (Observation, bool) {
	_ = conn.SetDeadline(contextDeadline(ctx, 120*time.Millisecond))
	if _, err := conn.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
		return obs, false
	}
	frame := readPostgresReply(conn)
	if postgresErrorFrame(frame) {
		confirmFastService(&obs, "postgresql", "PostgreSQL", "")
		return obs, true
	}
	if len(frame) != 1 || frame[0] != 'S' && frame[0] != 'N' {
		return obs, false
	}
	if frame[0] == 'S' {
		_ = conn.SetDeadline(contextDeadline(ctx, 120*time.Millisecond))
		tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, ServerName: serviceHost(ep)})
		if tlsConn.HandshakeContext(ctx) != nil {
			return obs, false
		}
		conn = tlsConn
	}
	_ = conn.SetDeadline(contextDeadline(ctx, 120*time.Millisecond))
	if _, err := conn.Write([]byte{0, 0, 0, 8, 0, 0, 0, 0}); err != nil {
		return obs, false
	}
	frame = readPostgresReply(conn)
	if !postgresErrorFrame(frame) {
		return obs, false
	}
	obs.Banner = string(frame)
	confirmFastService(&obs, "postgresql", "PostgreSQL", "")
	return obs, true
}

func readPostgresReply(conn net.Conn) []byte {
	var first [1]byte
	if _, err := io.ReadFull(conn, first[:]); err != nil {
		return nil
	}
	if first[0] == 'S' || first[0] == 'N' {
		return first[:]
	}
	if first[0] != 'E' {
		return nil
	}
	var length [4]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil
	}
	n := int(binary.BigEndian.Uint32(length[:]))
	if n < 4 || n > 4095 {
		return nil
	}
	frame := make([]byte, n+1)
	frame[0] = 'E'
	copy(frame[1:], length[:])
	if _, err := io.ReadFull(conn, frame[5:]); err != nil {
		return nil
	}
	return frame
}

func serviceHost(ep Endpoint) string {
	if ep.Host != "" {
		return ep.Host
	}
	return ep.IP
}

func (a *Agent) fastTLS(ctx context.Context, ep Endpoint, obs Observation) (Observation, bool) {
	conn, err := a.safeDialer(ep.IP)(ctx, "tcp", net.JoinHostPort(ep.IP, strconv.Itoa(ep.Port)))
	if err != nil {
		return obs, false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(contextDeadline(ctx, 150*time.Millisecond))
	tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, ServerName: serviceHost(ep), NextProtos: []string{"h2", "http/1.1"}}) // scanner accepts self-signed certificates
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		return obs, false
	}
	state := tlsConn.ConnectionState()
	confirmFastService(&obs, "tls", "TLS", tlsVersion(state.Version))
	obs.ServiceTunnel = "ssl"
	obs.Evidence = fmt.Sprintf("TLS %s ALPN=%q SNI=%q", obs.Version, state.NegotiatedProtocol, serviceHost(ep))
	if value, known := a.fastCatalogTLS(ctx, ep, tlsConn, obs); known {
		return value, true
	}
	// TLS alone is evidence of TLS, not proof of a non-Web protocol. The Web
	// candidate remains true, including when the HTTP follow-up is rate limited.
	conn.Close()
	if value, known := a.fastHTTPProbe(ctx, ep, obs, true); known {
		return value, true
	}
	return obs, true
}

func confirmFastService(obs *Observation, service, product, version string) {
	obs.Service, obs.Product, obs.Version = service, product, version
	obs.Outcome, obs.Coverage, obs.Error = "identified", "complete", ""
	obs.ServiceConfidence, obs.ServiceMethod = confirmedServiceConfidence, "probed"
	obs.WebCandidate = webCandidate(!nonWebServices[service])
}

func confirmFastBanner(obs *Observation, banner []byte) bool {
	if len(banner) == 0 {
		return false
	}
	if confirmCatalogHTTP(obs, banner) {
		return true
	}
	text := string(banner)
	service, product, version := identifyService(obs.Port, text)
	if service == "" {
		return false
	}
	if service != "mysql" && !bytes.ContainsRune(banner, '\n') {
		return false
	}
	if service == "http" || service == "winrm" {
		resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(bytes.NewReader(banner), 4096)), nil)
		if err != nil || resp.StatusCode < 100 || resp.StatusCode > 599 {
			return false
		}
		obs.StatusCode = resp.StatusCode
		resp.Body.Close()
	}
	if service == "ssh" && !strings.HasPrefix(text, "SSH-2.0-") && !strings.HasPrefix(text, "SSH-1.99-") {
		return false
	}
	if service == "ssh" && len(strings.SplitN(firstBannerLine(text), "-", 3)[2]) == 0 {
		return false
	}
	if service == "mysql" && !mysqlGreetingFrame(banner) && !mysqlErrorFrame(banner) {
		return false
	}
	obs.Banner = text
	confirmFastService(obs, service, product, version)
	obs.Evidence = service + " protocol response"
	return true
}

// Read a complete bounded banner/frame without waiting for EOF on keep-alive
// protocols. Fragmented MySQL/PostgreSQL/RDP packets require their whole frame.
func readServiceFrame(conn net.Conn) []byte {
	buf := make([]byte, 4096)
	n := 0
	for n < len(buf) {
		read, err := conn.Read(buf[n:])
		n += read
		b := buf[:n]
		if n >= 5 && ((b[3] == 0 && (b[4] == 10 || b[4] == 0xff)) || (b[3] == 1 && b[4] == 0xff)) {
			size := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
			if size >= 3 && size <= 4092 && n >= size+4 {
				return b[:size+4]
			}
		}
		if n >= 7 && b[3] == 0 && (b[4] == 1 || b[4] == 2 || b[4] == 11) {
			if mysqlxFrame(b[:n]) {
				return b[:n]
			}
			size := int(binary.LittleEndian.Uint32(b[0:4]))
			if size >= 3 && size <= 4092 && n >= size+4 && mysqlxFrame(b[:size+4]) {
				return b[:size+4]
			}
		}
		if n >= 5 && b[0] == 'E' {
			size := int(binary.BigEndian.Uint32(b[1:5]))
			if size >= 4 && size <= 4095 && n >= size+1 {
				return b[:size+1]
			}
		}
		if n >= 4 && b[0] == 3 && b[1] == 0 {
			size := int(binary.BigEndian.Uint16(b[2:4]))
			if size >= 7 && size <= 4096 && n >= size {
				return b[:size]
			}
		}
		if bytes.Contains(b, []byte("\r\n\r\n")) {
			return b
		}
		binaryFrame := n >= 4 && b[3] == 0 || n >= 5 && b[0] == 'E' || n >= 2 && b[0] == 3 && b[1] == 0
		if bytes.IndexByte(b, '\n') >= 0 && !binaryFrame && !bytes.HasPrefix(b, []byte("HTTP/")) {
			return b
		}
		if err != nil {
			return b
		}
	}
	return buf[:n]
}

func mysqlGreetingFrame(b []byte) bool {
	if !isMySQLHandshake(b) {
		return false
	}
	if int(b[0])|int(b[1])<<8|int(b[2])<<16 != len(b)-4 {
		return false
	}
	end := bytes.IndexByte(b[5:], 0) + 5
	if end < 6 || !mysqlVersionPattern.Match(b[5:end]) {
		return false
	}
	// HandshakeV10 fixed prefix: connection ID, scramble, filler, capabilities.
	return end+1+4+8+1+2 <= len(b) && b[end+1+4+8] == 0
}

func mysqlErrorFrame(b []byte) bool {
	if len(b) < 9 || (b[3] != 0 && b[3] != 1) || b[4] != 0xff {
		return false
	}
	size := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
	if size < 5 || size != len(b)-4 {
		return false
	}
	errCode := binary.LittleEndian.Uint16(b[5:7])
	if errCode < 1000 || errCode > 5000 {
		return false
	}
	msg := b[7:]
	if msg[0] == '#' {
		if len(msg) < 7 {
			return false
		}
		for _, c := range msg[1:6] {
			if (c < '0' || c > '9') && (c < 'A' || c > 'Z') {
				return false
			}
		}
		msg = msg[6:]
	}
	if len(msg) > 0 && msg[len(msg)-1] == 0 {
		msg = msg[:len(msg)-1]
	}
	if len(msg) < 5 || !utf8.Valid(msg) {
		return false
	}
	for _, r := range string(msg) {
		if (r < 0x20 && r != '\t' && r != '\r' && r != '\n') || r == 0x7f {
			return false
		}
	}
	return true
}

func mysqlErrorProduct(b []byte) string {
	if len(b) > 7 && strings.Contains(strings.ToLower(string(b[7:])), "mariadb") {
		return "MariaDB"
	}
	return "MySQL"
}

func postgresErrorFrame(b []byte) bool {
	if len(b) < 6 || b[0] != 'E' || int(binary.BigEndian.Uint32(b[1:5])) != len(b)-1 || b[len(b)-1] != 0 {
		return false
	}
	fields := map[byte]string{}
	for pos := 5; pos < len(b)-1; {
		kind := b[pos]
		pos++
		end := bytes.IndexByte(b[pos:], 0)
		if kind == 0 || end < 0 {
			return false
		}
		fields[kind] = string(b[pos : pos+end])
		pos += end + 1
	}
	for _, c := range fields['C'] {
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return (fields['S'] == "FATAL" || fields['S'] == "ERROR") && len(fields['C']) == 5 && fields['M'] != ""
}

func rdpConfirmFrame(b []byte) bool {
	if len(b) == 11 && b[0] == 3 && b[1] == 0 && int(binary.BigEndian.Uint16(b[2:4])) == 11 && b[4] == 6 && b[5] == 0xd0 {
		return true
	}
	if len(b) != 19 || b[0] != 3 || b[1] != 0 || int(binary.BigEndian.Uint16(b[2:4])) != len(b) || b[4] != 14 || b[5] != 0xd0 || b[11] != 2 && b[11] != 3 || binary.LittleEndian.Uint16(b[13:15]) != 8 {
		return false
	}
	value := binary.LittleEndian.Uint32(b[15:19])
	if b[11] == 3 {
		return value >= 1 && value <= 7
	}
	return value <= 0x0f
}

func (a *Agent) runFastService(ctx context.Context, payload servicePayload, emit func(Observation) error) error {
	seen := map[string]bool{}
	for _, ep := range payload.Endpoints {
		ip, err := netip.ParseAddr(ep.IP)
		if err != nil || !ip.Is4() || ep.Port < 1 || ep.Port > 65535 {
			return &TaskError{Reason: "service endpoints require a pinned IPv4 address and valid TCP port"}
		}
		if err = a.policy.validateIP(ip); err != nil {
			return &TaskError{Reason: err.Error()}
		}
		if strings.ContainsAny(serviceHost(ep), "\r\n\x00") {
			return &TaskError{Reason: "invalid service host"}
		}
		key := net.JoinHostPort(ep.IP, strconv.Itoa(ep.Port))
		if seen[key] {
			return &TaskError{Reason: "duplicate service endpoint"}
		}
		seen[key] = true
	}
	pool := a.serviceProbePool()
	deepBudget := min(boundedTimeout(payload.TimeoutSeconds, 4*time.Second), 4*time.Second)
	deep := func(ctx context.Context, ep Endpoint, obs Observation) Observation {
		path, err := exec.LookPath(a.cfg.NmapBinary)
		if err != nil {
			obs.Error = "nmap unavailable for deep protocol identification"
			return obs
		}
		if err = a.policy.validateEndpoint(ctx, ep.IP, strconv.Itoa(ep.Port)); err != nil {
			obs.Error = err.Error()
			return obs
		}
		previous := obs
		err = a.runNmapBatch(ctx, path, []Endpoint{ep}, deepBudget, func(value Observation) error {
			obs = value
			if obs.Banner == "" {
				obs.Banner = previous.Banner
			}
			return nil
		})
		if err != nil {
			obs.Service, obs.Outcome, obs.Coverage, obs.Error = "unknown", "unknown", "incomplete", err.Error()
			obs.WebCandidate = webCandidate(true)
		} else if obs.Coverage == "incomplete" && obs.ServiceConfidence != confirmedServiceConfidence {
			obs.Service, obs.Outcome, obs.WebCandidate = "unknown", "unknown", webCandidate(true)
		}
		return obs
	}
	fast := func(ctx context.Context, ep Endpoint) (Observation, bool) {
		ctx, cancel := context.WithTimeout(ctx, min(boundedTimeout(payload.TimeoutSeconds, serviceHTTPAdmissionTimeout), serviceHTTPAdmissionTimeout))
		defer cancel()
		return a.fastService(ctx, ep)
	}
	if payload.Executor == "builtin" {
		deep = nil
	}
	return runServiceLanes(ctx, payload.Endpoints, a.endpointSlots, pool, deepBudget, fast, deep, emit)
}
