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
)

const fastServiceTimeout = 350 * time.Millisecond

// A protocol decision requires bytes from a parser, never a port-table guess.
// Unknown banners survive in the fallback observation and remain Web candidates.
func (a *Agent) fastService(ctx context.Context, ep Endpoint) (Observation, bool) {
	entryCtx := ctx
	obs := nmapObservation(ep)
	obs.Engine = "go-fastpath-v1"
	obs.Outcome, obs.Coverage, obs.WebCandidate = "unknown", "incomplete", webCandidate(true)
	ctx, cancel := context.WithTimeout(ctx, fastServiceTimeout)
	defer cancel()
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
	if err = a.policy.validateEndpoint(ctx, ep.IP, port); err != nil {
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
		return a.fastTLS(ctx, ep, obs)
	}
	conn, err := a.safeDialer(ep.IP)(ctx, "tcp", net.JoinHostPort(ep.IP, port))
	if err != nil {
		obs.Error = err.Error()
		return obs, false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetReadDeadline(contextDeadline(ctx, 35*time.Millisecond))
	banner := readServiceFrame(conn)
	obs.Banner = string(banner)
	if confirmFastBanner(&obs, banner) {
		return obs, true
	}
	if postgresErrorFrame(banner) {
		confirmFastService(&obs, "postgresql", "PostgreSQL", "")
		return obs, true
	}
	// A closed, incomplete binary greeting is evidence, never an HTTP target
	// guess. Do not spend HTTP credit or send TLS on a truncated server frame.
	if bytes.IndexByte(banner, 0) >= 0 {
		obs.Error = "incomplete binary protocol greeting"
		return obs, false
	}
	var probe []byte
	respHint := len(banner) > 0 && bytes.Contains(banner, []byte("\r\n")) && strings.ContainsRune("+-:$*", rune(banner[0]))
	switch {
	case ep.Port == 5432:
		return a.fastPostgres(ctx, conn, ep, obs)
	case ep.Port == 3389:
		probe = []byte{3, 0, 0, 19, 14, 224, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}
	case ep.Port == 6379 || respHint:
		probe = []byte("*1\r\n$4\r\nPING\r\n")
	case ep.Port == 11211:
		probe = []byte("version\r\n")
	default:
		// Queue without a target socket. The common transport owns the actual
		// IP through physical Close and starts its network timer after admission.
		// Keeping the 350ms protocol timer around Control RPCs loses coverage
		// under ordinary queueing, then exhausts the shared slow-lane budget.
		conn.Close()
		return a.fastHTTPService(entryCtx, ep, obs)
	}
	_ = conn.SetDeadline(contextDeadline(ctx, 120*time.Millisecond))
	if _, err = conn.Write(probe); err != nil {
		obs.Error = err.Error()
		return obs, false
	}
	banner = readServiceFrame(conn)
	if confirmFastBanner(&obs, banner) {
		if obs.Service == "http" && (obs.StatusCode == 400 || obs.StatusCode == 426) {
			conn.Close()
			if secured, known := a.fastTLS(ctx, ep, obs); known {
				return secured, true
			}
		}
		return obs, true
	}
	if ep.Port == 5432 && postgresErrorFrame(banner) {
		confirmFastService(&obs, "postgresql", "PostgreSQL", "")
		return obs, true
	}
	if ep.Port == 3389 && rdpConfirmFrame(banner) {
		confirmFastService(&obs, "ms-wbt-server", "RDP", "")
		return obs, true
	}
	if len(banner) > 0 {
		obs.Banner = string(banner)
	}
	// A nonstandard TLS service gets one bounded ClientHello, with SNI/ALPN.
	if ep.Port != 5432 && ep.Port != 3389 && ep.Port != 6379 && ep.Port != 11211 && !respHint && ctx.Err() == nil {
		conn.Close()
		return a.fastTLS(ctx, ep, obs)
	}
	return obs, false
}

func (a *Agent) fastHTTPService(ctx context.Context, ep Endpoint, obs Observation) (Observation, bool) {
	ctx = context.WithValue(ctx, httpPermitBatchLimitKey{}, httpPermitBatchLimit{remaining: 1})
	transport := &http.Transport{DialContext: a.safeDialer(ep.IP, serviceHost(ep)), DisableKeepAlives: true, MaxResponseHeaderBytes: 4096}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: budgetHTTPTransport{transport: transport, timeout: 120 * time.Millisecond},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	raw := "http://" + net.JoinHostPort(serviceHost(ep), strconv.Itoa(ep.Port)) + "/"
	request, err := http.NewRequestWithContext(ctx, http.MethodHead, raw, nil)
	if err != nil {
		obs.Error = err.Error()
		return obs, false
	}
	request.Header.Set("User-Agent", a.cfg.ServiceProbeUserAgent)
	response, err := client.Do(request)
	if err != nil {
		obs.Error = err.Error()
		return a.fastHTTPServiceTLS(ctx, ep, obs)
	}
	banner, err := httputil.DumpResponse(response, false)
	response.Body.Close()
	if err != nil || !confirmFastBanner(&obs, banner) {
		obs.Error = "incomplete HTTP service response"
		return a.fastHTTPServiceTLS(ctx, ep, obs)
	}
	if obs.StatusCode == 400 || obs.StatusCode == 426 {
		if secured, known := a.fastHTTPServiceTLS(ctx, ep, obs); known {
			return secured, true
		}
	}
	return obs, true
}

func (a *Agent) fastHTTPServiceTLS(ctx context.Context, ep Endpoint, obs Observation) (Observation, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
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
	if state.NegotiatedProtocol == "h2" || state.NegotiatedProtocol == "http/1.1" {
		obs.Service = "https"
		return obs, true
	}
	// TLS alone is evidence of TLS, not proof of a non-Web protocol. The Web
	// candidate remains true, including when the HTTP follow-up is rate limited.
	release, lockErr := beginHTTPRequest(ctx, ep.IP, serviceHost(ep), strconv.Itoa(ep.Port))
	if lockErr != nil {
		return obs, true
	}
	defer func() { conn.Close(); release() }()
	permitCtx := context.WithValue(ctx, nativeHTTPOwnerKey{}, true)
	permitCtx = context.WithValue(permitCtx, httpPermitBatchLimitKey{}, httpPermitBatchLimit{remaining: 1})
	deadline, permitErr := admitHTTPPermit(permitCtx, ep.IP, serviceHost(ep), strconv.Itoa(ep.Port))
	if permitErr == nil && time.Now().Before(deadline) {
		_ = tlsConn.SetDeadline(contextDeadline(ctx, 120*time.Millisecond))
		_, err = io.WriteString(tlsConn, "HEAD / HTTP/1.0\r\nHost: "+serviceHost(ep)+"\r\nUser-Agent: "+a.cfg.ServiceProbeUserAgent+"\r\n\r\n")
		if err == nil {
			banner := readServiceFrame(tlsConn)
			if confirmFastBanner(&obs, banner) {
				obs.Service = "https"
				obs.ServiceTunnel = "ssl"
			}
		}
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
	text := string(banner)
	service, product, version := identifyService(obs.Port, text)
	if service == "" {
		return false
	}
	if service != "mysql" && !bytes.ContainsRune(banner, '\n') {
		return false
	}
	if service == "http" {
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
	if service == "mysql" && !mysqlGreetingFrame(banner) {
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
		if n >= 5 && b[3] == 0 && b[4] == 10 {
			size := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
			if size >= 3 && size <= 4092 && n >= size+4 {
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
	if len(b) != 19 || b[0] != 3 || b[1] != 0 || int(binary.BigEndian.Uint16(b[2:4])) != len(b) || b[4] != 14 || b[5] != 0xd0 || b[11] != 2 && b[11] != 3 || binary.LittleEndian.Uint16(b[13:15]) != 8 {
		return false
	}
	value := binary.LittleEndian.Uint32(b[15:19])
	if b[11] == 3 {
		return value >= 1 && value <= 7
	}
	return value == 0 || value == 1 || value == 2 || value == 4 || value == 8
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
	slowBudget := boundedTimeout(payload.TimeoutSeconds, 60*time.Second)
	slow := func(ctx context.Context, ep Endpoint) Observation {
		obs := nmapObservation(ep)
		obs.Outcome, obs.Coverage, obs.WebCandidate = "unknown", "incomplete", webCandidate(true)
		path, err := exec.LookPath(a.cfg.NmapBinary)
		if err != nil {
			obs.Error = "nmap unavailable for unknown protocol"
			return obs
		}
		if err = a.policy.validateEndpoint(ctx, ep.IP, strconv.Itoa(ep.Port)); err != nil {
			obs.Error = err.Error()
			return obs
		}
		err = a.runNmapBatch(ctx, path, []Endpoint{ep}, slowBudget, func(value Observation) error { obs = value; return nil })
		if err != nil {
			obs.Error = err.Error()
			obs.Outcome = "timeout"
			obs.Coverage = "incomplete"
		}
		return obs
	}
	fast := func(ctx context.Context, ep Endpoint) (Observation, bool) {
		select {
		case a.endpointSlots <- struct{}{}:
		case <-ctx.Done():
			return nmapObservation(ep), false
		}
		defer func() { <-a.endpointSlots }()
		obs, known := a.fastService(ctx, ep)
		if !known {
			a.log.Info("native service fallback", "ip", ep.IP, "port", ep.Port, "error", obs.Error)
		}
		return obs, known
	}
	boundedSlow := func(ctx context.Context, ep Endpoint) Observation {
		if cap(a.endpointSlots) < 2 {
			obs := nmapObservation(ep)
			obs.Outcome, obs.Coverage, obs.Error, obs.WebCandidate = "unknown", "incomplete", "slow lane requires a spare connection slot", webCandidate(true)
			return obs
		}
		select {
		case a.endpointSlots <- struct{}{}:
		case <-ctx.Done():
			obs := nmapObservation(ep)
			obs.Outcome, obs.Coverage, obs.Error = "timeout", "incomplete", context.Cause(ctx).Error()
			return obs
		}
		defer func() { <-a.endpointSlots }()
		return slow(ctx, ep)
	}
	return runServiceLanes(ctx, payload.Endpoints, a.serviceFastSlots, a.serviceSlowSlots, slowBudget, fast, boundedSlow, emit)
}
