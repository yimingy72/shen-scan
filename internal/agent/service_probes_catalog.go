package agent

// Tier 1 deliberately implements bounded protocol handshakes, not Nmap's
// probe language. Every match below requires response bytes; port hints only
// reorder probes. Unknown and partial frames remain eligible for HTTP/Tier 2.
import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const catalogCorrelation = 0x5348454e

var ldapBindProbe = []byte{0x30, 0x0c, 2, 1, 1, 0x60, 7, 2, 1, 3, 4, 0, 0x80, 0}

type serviceProtocolProbe struct {
	service   string
	ports     []int          // Scheduling only. The matcher never receives a port.
	portMatch func(int) bool // Optional range scheduling hint.
	request   []byte
}

var serviceProtocolProbes = []serviceProtocolProbe{
	{service: "msrpc", ports: []int{135, 593}, portMatch: func(p int) bool { return p >= 49152 && p <= 65535 }, request: msrpcBindProbe()},
	{service: "netbios-ssn", ports: []int{139}, request: netbiosSessionRequestProbe()},
	{service: "microsoft-ds", ports: []int{445}, request: smbNegotiateProbe()},
	{service: "mysqlx", ports: []int{33060}, request: []byte{1, 0, 0, 0, 1}},
	{service: "mysql", ports: []int{3306}, request: []byte{1, 0, 0, 0, 0x0e}},
	{service: "redis", ports: []int{6379}, request: []byte("*1\r\n$4\r\nPING\r\n")},
	{service: "memcached", ports: []int{11211}, request: []byte("version\r\n")},
	{service: "postgresql", ports: []int{5432}, request: []byte{0, 0, 0, 8, 0, 0, 0, 0}},
	{service: "ms-wbt-server", ports: []int{3389}, request: []byte{3, 0, 0, 19, 14, 224, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}},
	{service: "ldap", ports: []int{389}, request: ldapBindProbe},
	{service: "socks5", ports: []int{1080}, request: []byte{5, 1, 0}},
	// Reserved command 0, zero destination: a refusal identifies SOCKS4
	// without asking the proxy to connect or bind any destination.
	{service: "socks4", ports: []int{1080}, request: []byte{4, 0, 0, 0, 0, 0, 0, 0, 0}},
	// Zero client ID + CleanSession=0 MUST be rejected, so this never
	// attaches to, replaces or persists a valid client's MQTT session.
	{service: "mqtt", ports: []int{1883}, request: []byte{0x10, 12, 0, 4, 'M', 'Q', 'T', 'T', 4, 0, 0, 1, 0, 0}},
	// A 0-9-1 server sends Connection.Start; a 1.0 server may return its
	// different supported header. An echo of this request is never a match.
	{service: "amqp", ports: []int{5672}, request: []byte{'A', 'M', 'Q', 'P', 0, 0, 9, 1}},
	{service: "kafka", ports: []int{9092}, request: kafkaAPIVersionsProbe()},
	{service: "mongodb", ports: []int{27017}, request: mongoHelloProbe()},
	{service: "ms-sql-s", ports: []int{1433}, request: tdsPreloginProbe()},
	{service: "oracle-tns", ports: []int{1521}, request: tnsVersionProbe()},
	{service: "rtsp", ports: []int{554, 8554}, request: []byte("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")},
	{service: "zookeeper", ports: []int{2181}, request: []byte("stat")},
	{service: "ajp13", ports: []int{8009}, request: []byte{0x12, 0x34, 0x00, 0x01, 0x0a}},
	{service: "jdwp", ports: []int{8000, 5005}, request: jdwpProbe()},
	{service: "java-rmi", ports: []int{1099}, request: []byte{'J', 'R', 'M', 'I', 0x00, 0x02, 0x4b}},
	{service: "weblogic-t3", ports: []int{7001, 7002}, request: []byte("t3 12.2.1\nAS:255\nHL:19\nMS:10000000\n\n")},
	{service: "rustdesk", ports: []int{21115, 21116}, request: []byte{0x10, 0x72, 0x02, 0x08, 0x01}},
	{service: "rustdesk", ports: []int{21115, 21116}, request: []byte{0x20, 0x32, 0x06, 0x0a, 0x04, 's', 'h', 'e', 'n'}},
	{service: "rustdesk", ports: []int{21117}, request: []byte{0x20, 0x52, 0x06, 0x12, 0x04, 's', 'h', 'e', 'n'}},
	{service: "http2", ports: []int{50051, 9090}, request: []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")},
	{service: "smtp", ports: []int{25, 587}, request: []byte("EHLO shen.invalid\r\n")},
	{service: "imap", ports: []int{143}, request: []byte("a001 CAPABILITY\r\n")},
	{service: "pop3", ports: []int{110}, request: []byte("CAPA\r\n")},
}

func probeMatchesPort(probe serviceProtocolProbe, port int) bool {
	for _, p := range probe.ports {
		if p == port {
			return true
		}
	}
	return probe.portMatch != nil && probe.portMatch(port)
}

func firstPreferredCatalogProbe(port int) (int, serviceProtocolProbe, bool) {
	for idx, probe := range serviceProtocolProbes {
		if probeMatchesPort(probe, port) {
			return idx, probe, true
		}
	}
	return -1, serviceProtocolProbe{}, false
}

func catalogConfirm(obs *Observation, b []byte, service, product, version string) bool {
	obs.Banner = string(b)
	confirmFastService(obs, service, product, version)
	obs.Evidence = service + " structured protocol response"
	return true
}

// Reserve at least half of the endpoint budget for HTTP/TLS admission. Each
// speculative protocol uses a fresh pinned connection:
// bytes from one failed handshake must never contaminate the next parser.
func (a *Agent) fastCatalogProbe(ctx context.Context, ep Endpoint, obs Observation, banner []byte, skipIdx int) (Observation, bool) {
	if confirmCatalogPassive(&obs, banner) {
		return obs, true
	}
	if ep.Port == 9100 || (bytes.IndexByte(banner, 0) >= 0 && !mysqlxServerHelloNoticeOnly(banner)) {
		return obs, false
	}
	deadline, ok := ctx.Deadline()
	budget := 750 * time.Millisecond
	if ok {
		until := time.Until(deadline)
		if until <= 0 {
			return obs, false
		}
		budget = min(budget, until*2/3)
	}
	probeCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	// When an ambiguous ASCII greeting arrived (e.g. 220 / +OK / * OK), probe only
	// preferred or greeting-matching protocols instead of blasting binary probes.
	greetingOnly := len(banner) > 0
	// First pass prioritizes a port hint; the second covers nonstandard ports.
	for _, preferred := range []bool{true, false} {
		if greetingOnly && !preferred {
			for _, probe := range serviceProtocolProbes {
				if !bannerMatchesActiveGreeting(banner, probe.service) || probeCtx.Err() != nil {
					continue
				}
				attempt, stop := context.WithTimeout(probeCtx, 80*time.Millisecond)
				b := a.catalogExchange(attempt, ep, probe.request, probe.service, 80*time.Millisecond)
				stop()
				if confirmCatalogResponse(&obs, probe.service, b) {
					return obs, true
				}
			}
			break
		}
		for idx, probe := range serviceProtocolProbes {
			if idx == skipIdx {
				continue
			}
			hinted := probeMatchesPort(probe, ep.Port)
			if hinted != preferred || probeCtx.Err() != nil {
				continue
			}
			attemptBudget := 30 * time.Millisecond
			if preferred {
				attemptBudget = 120 * time.Millisecond
			}
			attempt, stop := context.WithTimeout(probeCtx, attemptBudget)
			b := a.catalogExchange(attempt, ep, probe.request, probe.service, attemptBudget)
			stop()
			if confirmCatalogResponse(&obs, probe.service, b) {
				return obs, true
			}
			if len(b) > 0 && confirmFastBanner(&obs, b) {
				return obs, true
			}
			if len(b) > 0 && bytes.Equal(b, probe.request) {
				if verified, ok := a.fastEchoVerify(probeCtx, ep, obs); ok {
					return verified, true
				}
			}
			if len(b) > 0 && obs.Banner == "" {
				obs.Banner = string(b)
			}
		}
		if preferred && (ep.Port == 21118 || ep.Port == 21119) && probeCtx.Err() == nil {
			attempt, stop := context.WithTimeout(probeCtx, 120*time.Millisecond)
			wsObs, ok := a.fastRustDeskWebSocket(attempt, ep, obs)
			stop()
			if ok {
				return wsObs, true
			}
		}
	}
	return obs, false
}

func bannerMatchesActiveGreeting(banner []byte, service string) bool {
	switch service {
	case "mysqlx":
		return mysqlxServerHelloNoticeOnly(banner)
	case "smtp":
		return bytes.HasPrefix(banner, []byte("220 ")) || bytes.HasPrefix(banner, []byte("220-"))
	case "pop3":
		return bytes.HasPrefix(banner, []byte("+OK"))
	case "imap":
		return bytes.HasPrefix(banner, []byte("* OK"))
	}
	return false
}

func (a *Agent) catalogExchange(ctx context.Context, ep Endpoint, request []byte, service string, limit time.Duration) []byte {
	conn, err := a.safeDialer(ep.IP)(ctx, "tcp", net.JoinHostPort(ep.IP, strconv.Itoa(ep.Port)))
	if err != nil {
		return nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	return exchangeCatalogOnConn(ctx, conn, request, service, limit)
}

func exchangeCatalogOnConn(ctx context.Context, conn net.Conn, request []byte, service string, limit time.Duration) []byte {
	_ = conn.SetDeadline(contextDeadline(ctx, limit))
	if _, err := conn.Write(request); err != nil {
		return nil
	}
	return readCatalogReply(conn, service)
}

func (a *Agent) fastEchoVerify(ctx context.Context, ep Endpoint, obs Observation) (Observation, bool) {
	conn, err := a.safeDialer(ep.IP)(ctx, "tcp", net.JoinHostPort(ep.IP, strconv.Itoa(ep.Port)))
	if err != nil {
		return obs, false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	return a.fastEchoOnConn(ctx, conn, obs)
}

func (a *Agent) fastEchoOnConn(ctx context.Context, conn net.Conn, obs Observation) (Observation, bool) {
	_ = conn.SetDeadline(contextDeadline(ctx, 150*time.Millisecond))
	for _, probe := range [][]byte{[]byte("SHEN-ECHO-1\r\n"), []byte("SHEN-ECHO-2\r\n")} {
		if _, err := conn.Write(probe); err != nil {
			return obs, false
		}
		buf := make([]byte, 64)
		n, err := io.ReadAtLeast(conn, buf, len(probe))
		if err != nil || n != len(probe) || !bytes.Equal(buf[:n], probe) {
			return obs, false
		}
	}
	catalogConfirm(&obs, []byte("SHEN-ECHO-1\r\n"), "echo", "Echo", "")
	return obs, true
}

// Never stop on a newline inside a binary frame. A validated complete frame
// can finish on keep-alive without waiting for EOF or spending the read budget.
func readCatalogReply(conn net.Conn, service string) []byte {
	b := make([]byte, 4096)
	n := 0
	for n < len(b) {
		count, err := conn.Read(b[n:])
		n += count
		if confirmCatalogResponse(&Observation{}, service, b[:n]) {
			break
		}
		if err != nil || count == 0 {
			break
		}
	}
	return b[:n]
}

func confirmCatalogPassive(obs *Observation, b []byte) bool {
	if len(b) == 12 && bytes.HasPrefix(b, []byte("RFB 00")) && (b[6] == '3' || b[6] == '4' || b[6] == '5') && b[7] == '.' && isASCIIDigits(b[8:11]) && b[11] == '\n' {
		return catalogConfirm(obs, b, "vnc", "VNC", string(b[4:11]))
	}
	// A complete IAC WILL/WONT/DO/DONT negotiation, not a login prompt.
	if len(b) >= 3 && b[0] == 255 && b[1] >= 251 && b[1] <= 254 && b[2] != 255 {
		return catalogConfirm(obs, b, "telnet", "Telnet", "")
	}
	if chargenBanner(b) {
		return catalogConfirm(obs, b, "chargen", "Chargen", "")
	}
	if bytes.HasPrefix(b, []byte("@RSYNCD: ")) && bytes.HasSuffix(b, []byte("\n")) {
		ver := strings.TrimSpace(strings.TrimPrefix(firstBannerLine(string(b)), "@RSYNCD: "))
		if ver != "" && ver[0] >= '0' && ver[0] <= '9' {
			return catalogConfirm(obs, b, "rsync", "rsync", ver)
		}
	}
	if mysqlxFrame(b) {
		return catalogConfirm(obs, b, "mysqlx", "MySQL X", "")
	}
	return confirmCatalogHTTP(obs, b)
}

func isASCIIDigits(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func chargenBanner(b []byte) bool {
	if len(b) < 32 {
		return false
	}
	line := b
	if idx := bytes.IndexAny(b, "\r\n"); idx >= 0 {
		line = b[:idx]
	}
	if len(line) < 32 {
		return false
	}
	for i := 0; i < len(line); i++ {
		if line[i] < 0x20 || line[i] > 0x7e {
			return false
		}
		if i > 0 {
			prev, cur := line[i-1], line[i]
			if cur != prev+1 && !(prev == '~' && (cur == ' ' || cur == '!')) {
				return false
			}
		}
	}
	return true
}

func confirmCatalogResponse(obs *Observation, service string, b []byte) bool {
	if len(b) == 0 {
		return false
	}
	product, version, matched := "", "", false
	switch service {
	case "msrpc":
		matched, product = msrpcResponse(b), "Microsoft Windows RPC"
	case "netbios-ssn":
		matched, product = netbiosSSNResponse(b), "NetBIOS-ssn"
	case "mysqlx":
		matched, product = mysqlxFrame(b), "MySQL X"
	case "mysql":
		if mysqlGreetingFrame(b) {
			product, version = mysqlHandshakeProduct(b)
			matched = true
		} else if mysqlErrorFrame(b) {
			product, matched = mysqlErrorProduct(b), true
		}
	case "redis":
		lower := bytes.ToLower(b)
		matched = bytes.Equal(b, []byte("+PONG\r\n")) ||
			(bytes.HasPrefix(b, []byte("-NOAUTH ")) && bytes.HasSuffix(b, []byte("\r\n"))) ||
			(bytes.HasPrefix(b, []byte("-NOPERM ")) && bytes.Contains(lower, []byte("ping")) && bytes.HasSuffix(b, []byte("\r\n")))
		product = "Redis"
	case "memcached":
		if bytes.HasSuffix(b, []byte("\r\n")) && memcachedVersionPattern.MatchString(firstBannerLine(string(b))) {
			matched, product, version = true, "Memcached", memcachedVersionPattern.FindStringSubmatch(firstBannerLine(string(b)))[1]
		}
	case "postgresql":
		matched, product = postgresErrorFrame(b), "PostgreSQL"
	case "ms-wbt-server":
		matched, product = rdpConfirmFrame(b), "RDP"
	case "ldap":
		matched, product = ldapBindResponse(b), "LDAP"
	case "socks5":
		matched = len(b) == 2 && b[0] == 5 && (b[1] == 0 || b[1] == 255)
		product = "SOCKS5"
	case "socks4":
		matched = len(b) == 8 && b[0] == 0 && b[1] >= 91 && b[1] <= 93
		product = "SOCKS4"
	case "mqtt":
		matched = len(b) == 4 && b[0] == 0x20 && b[1] == 2 && b[2] == 0 && b[3] <= 5
		product = "MQTT"
	case "amqp":
		product = "AMQP"
		matched = bytes.Equal(b, []byte{'A', 'M', 'Q', 'P', 0, 1, 0, 0})
		if len(b) >= 12 && b[0] == 1 && binary.BigEndian.Uint16(b[1:3]) == 0 && int(binary.BigEndian.Uint32(b[3:7])) == len(b)-8 && b[len(b)-1] == 0xce && binary.BigEndian.Uint16(b[7:9]) == 10 && binary.BigEndian.Uint16(b[9:11]) == 10 {
			// Connection.Start: version, server-properties table, mechanisms,
			// locales; all length fields must fit before the frame terminator.
			product, version, matched = amqpStartFrame(b[11 : len(b)-1])
		}
	case "kafka":
		matched, product = kafkaAPIVersionsResponse(b), "Apache Kafka"
	case "mongodb":
		matched, product = mongoHelloResponse(b), "MongoDB"
	case "ms-sql-s":
		version, matched = tdsPreloginResponse(b)
		product = "Microsoft SQL Server"
	case "microsoft-ds":
		matched, product = smbNegotiateResponse(b), "SMB"
	case "oracle-tns":
		matched, product = tnsResponse(b), "Oracle TNS"
	case "rtsp":
		if bytes.HasPrefix(b, []byte("RTSP/1.0 ")) {
			response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(append([]byte("HTTP/1.0 "), b[9:]...))), nil)
			if err == nil {
				matched = response.StatusCode >= 100 && response.StatusCode <= 599 && response.Header.Get("CSeq") == "1"
				response.Body.Close()
			}
		}
		product = "RTSP"
	case "zookeeper":
		text := string(b)
		matched = strings.HasPrefix(text, "Zookeeper version: ") && strings.Contains(text, "\nMode: ") && strings.HasSuffix(text, "\n")
		product = "ZooKeeper"
		if matched {
			version = strings.TrimPrefix(firstBannerLine(text), "Zookeeper version: ")
		}
	case "ajp13":
		matched, product = bytes.Equal(b, []byte{0x41, 0x42, 0x00, 0x01, 0x09}), "Apache JServ Protocol"
	case "jdwp":
		matched, product = jdwpResponse(b), "Java Debug Wire Protocol"
	case "java-rmi":
		matched, product = javaRMIResponse(b), "Java RMI"
	case "weblogic-t3":
		version, matched = weblogicT3Response(b)
		product = "Oracle WebLogic T3"
	case "rustdesk":
		matched, product = rustdeskResponse(b), "RustDesk"
	case "http2":
		matched, product = http2Response(b), "HTTP/2"
	case "smtp":
		matched, product = smtpEHLOResponse(b), "SMTP"
	case "imap":
		matched, product = imapCapabilityResponse(b), "IMAP"
	case "pop3":
		matched, product = pop3CapaResponse(b), "POP3"
	}
	if !matched {
		return false
	}
	return catalogConfirm(obs, b, service, product, version)
}

// Definite-length BER only, bounded by the caller. Reject incomplete TLVs.
func serviceBER(b []byte) (tag byte, value, rest []byte, ok bool) {
	if len(b) < 2 {
		return
	}
	tag, size, offset := b[0], int(b[1]), 2
	if size >= 128 {
		count := size & 127
		if count == 0 || count > 2 || len(b) < 2+count || b[2] == 0 {
			return 0, nil, nil, false
		}
		size = 0
		for _, v := range b[2 : 2+count] {
			size = size<<8 | int(v)
		}
		offset += count
	}
	if size > len(b)-offset {
		return 0, nil, nil, false
	}
	return tag, b[offset : offset+size], b[offset+size:], true
}

func ldapBindResponse(b []byte) bool {
	tag, seq, rest, ok := serviceBER(b)
	if !ok || tag != 0x30 || len(rest) != 0 {
		return false
	}
	tag, id, seq, ok := serviceBER(seq)
	if !ok || tag != 2 || !bytes.Equal(id, []byte{1}) {
		return false
	}
	tag, reply, rest, ok := serviceBER(seq)
	if !ok || tag != 0x61 || len(rest) != 0 {
		return false
	}
	tag, code, reply, ok := serviceBER(reply)
	if !ok || tag != 10 || len(code) != 1 || code[0] > 80 {
		return false
	}
	for i := 0; i < 2; i++ { // matchedDN, diagnosticMessage
		tag, _, reply, ok = serviceBER(reply)
		if !ok || tag != 4 {
			return false
		}
	}
	return len(reply) == 0
}

func amqpStartFrame(b []byte) (product, version string, ok bool) {
	if len(b) < 6 || b[0] != 0 || b[1] != 9 {
		return "", "", false
	}
	b = b[2:]
	product = "AMQP"
	for i := 0; i < 3; i++ {
		if len(b) < 4 {
			return "", "", false
		}
		n := uint64(binary.BigEndian.Uint32(b))
		if n > uint64(len(b)-4) {
			return "", "", false
		}
		if i == 0 {
			fields, valid := amqpProperties(b[4:4+int(n)], 0)
			if !valid {
				return "", "", false
			}
			if fields["product"] == "RabbitMQ" {
				product, version = "RabbitMQ", fields["version"]
			}
		}
		b = b[4+int(n):]
	}
	return product, version, len(b) == 0
}

func amqpProperties(b []byte, depth int) (map[string]string, bool) {
	if depth > 4 {
		return nil, false
	}
	fields := map[string]string{}
	for len(b) > 0 {
		n := int(b[0])
		if n == 0 || n+2 > len(b) {
			return nil, false
		}
		key, kind := string(b[1:1+n]), b[1+n]
		b = b[n+2:]
		n = 0
		switch kind {
		case 'S', 'F':
			if len(b) < 4 || uint64(binary.BigEndian.Uint32(b)) > uint64(len(b)-4) {
				return nil, false
			}
			n = 4 + int(binary.BigEndian.Uint32(b))
			if kind == 'F' {
				if _, ok := amqpProperties(b[4:n], depth+1); !ok {
					return nil, false
				}
			} else {
				fields[key] = string(b[4:n])
			}
		case 't', 'b', 'B':
			n = 1
		case 's', 'u':
			n = 2
		case 'I', 'i', 'f':
			n = 4
		case 'l', 'L', 'T', 'd':
			n = 8
		case 'V':
		default:
			return nil, false
		}
		if n > len(b) {
			return nil, false
		}
		b = b[n:]
	}
	return fields, true
}

func kafkaAPIVersionsProbe() []byte {
	b := []byte{0, 0, 0, 14, 0, 18, 0, 0, 0, 0, 0, 0, 0, 4, 's', 'h', 'e', 'n'}
	binary.BigEndian.PutUint32(b[8:12], catalogCorrelation)
	return b
}

func kafkaAPIVersionsResponse(b []byte) bool {
	if len(b) < 14 || int(binary.BigEndian.Uint32(b)) != len(b)-4 || binary.BigEndian.Uint32(b[4:8]) != catalogCorrelation || binary.BigEndian.Uint16(b[8:10]) != 0 {
		return false
	}
	n := int(binary.BigEndian.Uint32(b[10:14]))
	if n < 1 || n > 512 || len(b) != 14+6*n {
		return false
	}
	seen, apiVersions := map[uint16]bool{}, false
	for pos := 14; pos < len(b); pos += 6 {
		key := binary.BigEndian.Uint16(b[pos:])
		if seen[key] || binary.BigEndian.Uint16(b[pos+2:]) > binary.BigEndian.Uint16(b[pos+4:]) {
			return false
		}
		seen[key], apiVersions = true, apiVersions || key == 18
	}
	return apiVersions
}

func mongoHelloProbe() []byte {
	// BSON { hello: int32(1), $db: "admin" }. No credentials, query or write.
	doc := []byte{31, 0, 0, 0, 0x10, 'h', 'e', 'l', 'l', 'o', 0, 1, 0, 0, 0, 2, '$', 'd', 'b', 0, 6, 0, 0, 0, 'a', 'd', 'm', 'i', 'n', 0, 0}
	b := make([]byte, 21)
	binary.LittleEndian.PutUint32(b, uint32(len(b)+len(doc)))
	binary.LittleEndian.PutUint32(b[4:8], catalogCorrelation)
	binary.LittleEndian.PutUint32(b[12:16], 2013)
	return append(b, doc...)
}

func mongoHelloResponse(b []byte) bool {
	if len(b) < 26 || int(binary.LittleEndian.Uint32(b)) != len(b) || binary.LittleEndian.Uint32(b[8:12]) != catalogCorrelation || binary.LittleEndian.Uint32(b[12:16]) != 2013 || b[20] != 0 {
		return false
	}
	flags := binary.LittleEndian.Uint32(b[16:20])
	if flags&0xffff != flags&1 { // No moreToCome or unknown required flags.
		return false
	}
	if flags&1 != 0 {
		if len(b) < 30 || crc32.Checksum(b[:len(b)-4], crc32.MakeTable(crc32.Castagnoli)) != binary.LittleEndian.Uint32(b[len(b)-4:]) {
			return false
		}
		b = b[:len(b)-4]
	}
	fields, ok := serviceBSON(b[21:], 0)
	if !ok || fields["ok"] != float64(1) {
		return false
	}
	wireVersion, wire := fields["maxWireVersion"].(float64)
	_, primary := fields["isWritablePrimary"].(bool)
	_, legacy := fields["ismaster"].(bool)
	return wire && wireVersion >= 0 && (primary || legacy || fields["msg"] == "isdbgrid")
}

// Validate/skip the BSON types used by hello responses without a database
// driver dependency. Unsupported types keep the endpoint unknown.
func serviceBSON(b []byte, depth int) (map[string]any, bool) {
	if depth > 6 || len(b) < 5 || int(binary.LittleEndian.Uint32(b)) != len(b) || b[len(b)-1] != 0 {
		return nil, false
	}
	fields := map[string]any{}
	for pos := 4; pos < len(b)-1; {
		kind := b[pos]
		pos++
		end := bytes.IndexByte(b[pos:], 0)
		if end < 1 {
			return nil, false
		}
		key := string(b[pos : pos+end])
		if _, duplicate := fields[key]; duplicate {
			return nil, false
		}
		pos += end + 1
		if pos > len(b)-1 {
			return nil, false
		}
		n, value := 0, any(nil)
		remaining := b[pos : len(b)-1]
		switch kind {
		case 1, 9, 17, 18:
			n = 8
			if len(remaining) >= n {
				if kind == 1 {
					value = math.Float64frombits(binary.LittleEndian.Uint64(remaining))
				} else {
					value = float64(int64(binary.LittleEndian.Uint64(remaining)))
				}
			}
		case 2:
			if len(remaining) < 4 {
				return nil, false
			}
			size := uint64(binary.LittleEndian.Uint32(remaining))
			if size < 1 || size > uint64(len(remaining)-4) || remaining[3+int(size)] != 0 {
				return nil, false
			}
			n, value = 4+int(size), string(remaining[4:3+int(size)])
		case 3, 4:
			if len(remaining) < 4 {
				return nil, false
			}
			size := uint64(binary.LittleEndian.Uint32(remaining))
			if size > uint64(len(remaining)) {
				return nil, false
			}
			var valid bool
			value, valid = serviceBSON(remaining[:int(size)], depth+1)
			if !valid {
				return nil, false
			}
			n = int(size)
		case 5:
			if len(remaining) < 5 || uint64(binary.LittleEndian.Uint32(remaining)) > uint64(len(remaining)-5) {
				return nil, false
			}
			n = 5 + int(binary.LittleEndian.Uint32(remaining))
		case 7:
			n = 12
		case 8:
			n = 1
			if len(remaining) < n || remaining[0] > 1 {
				return nil, false
			}
			value = remaining[0] == 1
		case 10:
		case 16:
			n = 4
			if len(remaining) >= n {
				value = float64(int32(binary.LittleEndian.Uint32(remaining)))
			}
		case 19:
			n = 16
		default:
			return nil, false
		}
		if n > len(remaining) {
			return nil, false
		}
		pos += n
		fields[key] = value
	}
	return fields, true
}

func tdsPreloginProbe() []byte {
	// VERSION and ENCRYPTION only. No Login7 packet follows.
	return []byte{0x12, 1, 0, 26, 0, 0, 1, 0, 0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 255, 15, 0, 0, 0, 0, 0, 0}
}

func tdsPreloginResponse(b []byte) (string, bool) {
	if len(b) < 9 || b[0] != 4 || b[1] != 1 || int(binary.BigEndian.Uint16(b[2:4])) != len(b) || b[6] != 1 || b[7] != 0 {
		return "", false
	}
	payload := b[8:]
	values := map[byte][]byte{}
	tableEnd := 0
	for pos := 0; pos < len(payload); pos += 5 {
		if payload[pos] == 255 {
			tableEnd = pos + 1
			break
		}
		if pos+5 > len(payload) {
			return "", false
		}
		offset, size := int(binary.BigEndian.Uint16(payload[pos+1:])), int(binary.BigEndian.Uint16(payload[pos+3:]))
		if offset > len(payload) || size > len(payload)-offset || values[payload[pos]] != nil {
			return "", false
		}
		values[payload[pos]] = payload[offset : offset+size]
	}
	if tableEnd == 0 || len(values[0]) != 6 || len(values[1]) != 1 || values[1][0] > 3 {
		return "", false
	}
	for pos := 0; pos < tableEnd-1; pos += 5 {
		if int(binary.BigEndian.Uint16(payload[pos+1:])) < tableEnd {
			return "", false
		}
	}
	v := values[0]
	return fmt.Sprintf("%d.%d.%d", v[0], v[1], binary.BigEndian.Uint16(v[2:4])), true
}

func smbNegotiateProbe() []byte {
	b := make([]byte, 4+64+36+8)
	binary.BigEndian.PutUint32(b, uint32(len(b)-4))
	copy(b[4:], []byte{0xfe, 'S', 'M', 'B', 64, 0})
	// Negotiate is the first request on a fresh SMB connection (MessageId 0).
	p := b[68:]
	binary.LittleEndian.PutUint16(p, 36)
	binary.LittleEndian.PutUint16(p[2:], 4)
	binary.LittleEndian.PutUint16(p[4:], 1)
	copy(p[12:28], []byte("shen-probe-guid1"))
	binary.LittleEndian.PutUint16(p[36:], 0x0202)
	binary.LittleEndian.PutUint16(p[38:], 0x0210)
	binary.LittleEndian.PutUint16(p[40:], 0x0300)
	binary.LittleEndian.PutUint16(p[42:], 0x0302)
	return b
}

func smbNegotiateResponse(b []byte) bool {
	if len(b) < 39 || b[0] != 0 || int(binary.BigEndian.Uint32(b)) != len(b)-4 {
		return false
	}
	// Legacy SMBv1 Negotiate response (e.g. older Samba or appliances).
	if bytes.Equal(b[4:8], []byte{0xff, 'S', 'M', 'B'}) {
		return b[8] == 0x72 && b[13]&0x80 != 0
	}
	if len(b) < 76 || !bytes.Equal(b[4:10], []byte{0xfe, 'S', 'M', 'B', 64, 0}) ||
		binary.LittleEndian.Uint16(b[16:18]) != 0 || binary.LittleEndian.Uint32(b[20:24])&1 == 0 ||
		binary.LittleEndian.Uint64(b[28:36]) != 0 {
		return false
	}
	status := binary.LittleEndian.Uint32(b[12:16])
	structSize := binary.LittleEndian.Uint16(b[68:70])
	if status != 0 {
		return structSize == 9
	}
	if len(b) < 132 || structSize != 65 {
		return false
	}
	dialect := binary.LittleEndian.Uint16(b[72:74])
	switch dialect {
	case 0x0202, 0x0210, 0x02ff, 0x0300, 0x0302, 0x0311:
	default:
		return false
	}
	offset, size := int(binary.LittleEndian.Uint16(b[124:126])), int(binary.LittleEndian.Uint16(b[126:128]))
	return size == 0 || offset >= 128 && offset <= len(b)-4 && size <= len(b)-4-offset
}

func tnsVersionProbe() []byte {
	descriptor := []byte("(CONNECT_DATA=(COMMAND=version))")
	b := make([]byte, 58)
	binary.BigEndian.PutUint16(b, uint16(len(b)+len(descriptor)))
	b[4] = 1
	binary.BigEndian.PutUint16(b[8:], 0x136)
	binary.BigEndian.PutUint16(b[10:], 0x12c)
	binary.BigEndian.PutUint16(b[14:], 2048)
	binary.BigEndian.PutUint16(b[16:], 32767)
	binary.BigEndian.PutUint16(b[18:], 0x7f08)
	binary.BigEndian.PutUint16(b[22:], 1)
	binary.BigEndian.PutUint16(b[24:], uint16(len(descriptor)))
	binary.BigEndian.PutUint16(b[26:], 58)
	return append(b, descriptor...)
}

func tnsResponse(b []byte) bool {
	if len(b) < 12 || int(binary.BigEndian.Uint16(b)) != len(b) || b[5] != 0 {
		return false
	}
	switch b[4] {
	case 2: // ACCEPT, with a negotiated TNS version and bounded data region.
		if len(b) < 24 || binary.BigEndian.Uint16(b[8:10]) < 0x12c || binary.BigEndian.Uint16(b[8:10]) > 0x200 {
			return false
		}
		n, offset := int(binary.BigEndian.Uint16(b[18:20])), int(binary.BigEndian.Uint16(b[20:22]))
		return n == 0 || offset >= 24 && offset <= len(b) && n <= len(b)-offset
	case 4: // REFUSE, reason bytes followed by the listener's descriptor.
		n := int(binary.BigEndian.Uint16(b[10:12]))
		return n == len(b)-12 && bytes.HasPrefix(b[12:], []byte("(DESCRIPTION=")) && bytes.Contains(b[12:], []byte("(ERR=")) && b[len(b)-1] == ')'
	}
	return false
}

// TLS ALPN is sufficient evidence of HTTP/2 transport, never of gRPC.
// Non-ALPN TLS gets a bounded anonymous LDAP bind on the already pinned socket.
func (a *Agent) fastCatalogTLS(ctx context.Context, ep Endpoint, conn *tls.Conn, obs Observation) (Observation, bool) {
	alpn := conn.ConnectionState().NegotiatedProtocol
	if alpn == "h2" || alpn == "http/1.1" {
		obs.Service = "https"
		return obs, true
	}
	if alpn != "" {
		return obs, false
	}
	_ = conn.SetReadDeadline(contextDeadline(ctx, 20*time.Millisecond))
	banner := readServiceFrame(conn)
	if confirmFastBanner(&obs, banner) {
		if obs.Service == "http" {
			obs.Service = "https"
		}
		obs.ServiceTunnel = "ssl"
		return obs, true
	}
	_ = conn.SetDeadline(contextDeadline(ctx, 20*time.Millisecond))
	if _, err := conn.Write(ldapBindProbe); err != nil {
		return obs, false
	}
	b := readCatalogReply(conn, "ldap")
	if ldapBindResponse(b) {
		catalogConfirm(&obs, b, "ldaps", "LDAP", "")
		obs.ServiceTunnel = "ssl"
		return obs, true
	}
	for _, tc := range []struct {
		port    int
		service string
		tlsName string
		product string
		request []byte
	}{
		{465, "smtp", "smtps", "SMTP", []byte("EHLO shen.invalid\r\n")},
		{993, "imap", "imaps", "IMAP", []byte("a001 CAPABILITY\r\n")},
		{995, "pop3", "pop3s", "POP3", []byte("CAPA\r\n")},
	} {
		if ep.Port != tc.port && !bannerMatchesActiveGreeting(banner, tc.service) {
			continue
		}
		_ = conn.SetDeadline(contextDeadline(ctx, 40*time.Millisecond))
		if _, err := conn.Write(tc.request); err != nil {
			return obs, false
		}
		reply := readCatalogReply(conn, tc.service)
		if confirmCatalogResponse(&obs, tc.service, reply) {
			catalogConfirm(&obs, reply, tc.tlsName, tc.product, obs.Version)
			obs.ServiceTunnel = "ssl"
			return obs, true
		}
	}
	return obs, false
}

func confirmCatalogHTTP(obs *Observation, b []byte) bool {
	if !bytes.HasPrefix(b, []byte("HTTP/")) {
		return false
	}
	response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil || response.StatusCode < 100 || response.StatusCode > 599 {
		return false
	}
	defer response.Body.Close()
	obs.StatusCode = response.StatusCode
	header := response.Header
	mediaType, _, _ := mime.ParseMediaType(header.Get("Content-Type"))
	service, product, version := "", "", ""
	switch {
	case mediaType == "application/grpc" || strings.HasPrefix(mediaType, "application/grpc+"):
		service, product = "grpc", "gRPC"
	case strings.EqualFold(header.Get("X-Elastic-Product"), "Elasticsearch"):
		service, product = "elasticsearch", "Elasticsearch"
	case header.Get("Docker-Experimental") != "" && header.Get("API-Version") != "":
		service, product, version = "docker", "Docker Engine", header.Get("API-Version")
	case header.Get("X-Etcd-Cluster-Id") != "" && header.Get("X-Etcd-Index") != "":
		service, product = "etcd", "etcd"
	case header.Get("X-Consul-Index") != "" && header.Get("X-Consul-Knownleader") != "":
		service, product = "consul", "Consul"
	case response.StatusCode == 407 && header.Get("Proxy-Authenticate") != "":
		service, product = "http-proxy", "HTTP Proxy"
	}
	// Product confirmation from JSON requires a complete bounded body, never
	// a substring in a login/error page. Header-only HEAD remains generic HTTP.
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
	if readErr == nil && len(body) <= 4096 && response.StatusCode == 200 {
		var document map[string]json.RawMessage
		if json.Unmarshal(body, &document) == nil && document != nil {
			field := func(key string) string { var value string; _ = json.Unmarshal(document[key], &value); return value }
			switch {
			case field("tagline") == "You Know, for Search" && document["version"] != nil:
				var v struct {
					Number string `json:"number"`
				}
				if json.Unmarshal(document["version"], &v) == nil && v.Number != "" {
					service, product, version = "elasticsearch", "Elasticsearch", v.Number
				}
			case field("gitVersion") != "" && field("major") != "" && field("minor") != "":
				service, product, version = "kubernetes-api", "Kubernetes API", field("gitVersion")
			case field("ApiVersion") != "" && field("Version") != "" && document["Components"] != nil:
				service, product, version = "docker", "Docker Engine", field("Version")
			case field("etcdserver") != "" && field("etcdcluster") != "":
				service, product, version = "etcd", "etcd", field("etcdserver")
			}
		}
	}
	if service == "" {
		return false
	}
	return catalogConfirm(obs, b, service, product, version)
}

func msrpcBindProbe() []byte {
	b := make([]byte, 72)
	b[0], b[1] = 5, 0
	b[2], b[3] = 11, 0x03
	b[4] = 0x10
	binary.LittleEndian.PutUint16(b[8:10], 72)
	binary.LittleEndian.PutUint32(b[12:16], catalogCorrelation)
	binary.LittleEndian.PutUint16(b[16:18], 5840)
	binary.LittleEndian.PutUint16(b[18:20], 5840)
	b[24] = 1
	b[30] = 1
	// EPM v3.0 abstract syntax + NDR32 v2.0 transfer syntax.
	copy(b[32:52], []byte{0x08, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11, 0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa, 3, 0, 0, 0})
	copy(b[52:72], []byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0})
	return b
}

func msrpcResponse(b []byte) bool {
	if len(b) < 16 || b[0] != 5 || b[1] != 0 || b[5] > 3 || b[6] != 0 || b[7] != 0 {
		return false
	}
	ptype := b[2]
	if ptype != 12 && ptype != 13 && ptype != 3 && ptype != 15 {
		return false
	}
	var fragLen uint16
	var callID uint32
	if b[4]&0x10 != 0 {
		fragLen = binary.LittleEndian.Uint16(b[8:10])
		callID = binary.LittleEndian.Uint32(b[12:16])
	} else {
		fragLen = binary.BigEndian.Uint16(b[8:10])
		callID = binary.BigEndian.Uint32(b[12:16])
	}
	if int(fragLen) != len(b) || callID != catalogCorrelation {
		return false
	}
	switch ptype {
	case 12, 15, 3:
		return len(b) >= 24
	case 13:
		return len(b) >= 18
	}
	return false
}

func encodeNetBIOSName(name string) []byte {
	var raw [16]byte
	for i := range raw {
		raw[i] = ' '
	}
	copy(raw[:], name)
	out := make([]byte, 32)
	for i, c := range raw {
		out[2*i] = 'A' + (c >> 4)
		out[2*i+1] = 'A' + (c & 0x0f)
	}
	return out
}

func netbiosSessionRequestProbe() []byte {
	b := make([]byte, 72)
	b[0] = 0x81
	binary.BigEndian.PutUint16(b[2:4], 68)
	b[4] = 0x20
	copy(b[5:37], encodeNetBIOSName("*SMBSERVER"))
	b[38] = 0x20
	copy(b[39:71], encodeNetBIOSName("SHENSCAN"))
	return b
}

func netbiosSSNResponse(b []byte) bool {
	if len(b) < 4 || b[1]&0xfe != 0 {
		return false
	}
	size := int(b[1]&1)<<16 | int(binary.BigEndian.Uint16(b[2:4]))
	if len(b) != 4+size {
		return false
	}
	switch b[0] {
	case 0x82:
		return size == 0
	case 0x83:
		return size == 1 && (b[4] == 0x80 || b[4] == 0x81 || b[4] == 0x82 || b[4] == 0x83 || b[4] == 0x8f)
	case 0x84:
		return size == 6
	}
	return false
}

type pbField struct {
	num    uint64
	wire   byte
	varint uint64
	bytes  []byte
}

func parseProtobufVarint(data []byte) (uint64, int, bool) {
	var val uint64
	for i := 0; i < len(data) && i < 10; i++ {
		b := data[i]
		if i == 9 && b > 1 {
			return 0, 0, false
		}
		val |= uint64(b&0x7f) << (7 * i)
		if b < 0x80 {
			return val, i + 1, true
		}
	}
	return 0, 0, false
}

func parseProtobufFields(data []byte) ([]pbField, bool) {
	var fields []pbField
	for pos := 0; pos < len(data); {
		tag, n, ok := parseProtobufVarint(data[pos:])
		if !ok || tag>>3 == 0 {
			return nil, false
		}
		pos += n
		f := pbField{num: tag >> 3, wire: byte(tag & 7)}
		switch f.wire {
		case 0:
			v, m, ok := parseProtobufVarint(data[pos:])
			if !ok {
				return nil, false
			}
			f.varint = v
			pos += m
		case 1:
			if pos+8 > len(data) {
				return nil, false
			}
			f.bytes = data[pos : pos+8]
			pos += 8
		case 2:
			size, m, ok := parseProtobufVarint(data[pos:])
			if !ok || size > uint64(len(data)-pos-m) {
				return nil, false
			}
			pos += m
			f.bytes = data[pos : pos+int(size)]
			pos += int(size)
		case 5:
			if pos+4 > len(data) {
				return nil, false
			}
			f.bytes = data[pos : pos+4]
			pos += 4
		default:
			return nil, false
		}
		fields = append(fields, f)
	}
	return fields, len(fields) > 0
}

func mysqlxServerHelloNoticeOnly(b []byte) bool {
	return bytes.Equal(b, []byte{0x05, 0x00, 0x00, 0x00, 0x0b, 0x08, 0x05, 0x1a, 0x00})
}

func mysqlxFrame(b []byte) bool {
	if len(b) < 7 {
		return false
	}
	hasStrong := false
	for pos := 0; pos < len(b); {
		if len(b)-pos < 7 {
			return false
		}
		size := int(binary.LittleEndian.Uint32(b[pos : pos+4]))
		if size < 3 || size > len(b)-pos-4 {
			return false
		}
		strong, serverHello, ok := mysqlxSingleFrame(b[pos : pos+4+size])
		if !ok || (!strong && !serverHello) {
			return false
		}
		if strong {
			hasStrong = true
		}
		pos += 4 + size
	}
	return hasStrong
}

func mysqlxSingleFrame(b []byte) (strong, serverHello, ok bool) {
	if len(b) < 7 {
		return false, false, false
	}
	size := int(binary.LittleEndian.Uint32(b[0:4]))
	if size < 3 || size != len(b)-4 {
		return false, false, false
	}
	fields, parsed := parseProtobufFields(b[5:])
	if !parsed {
		return false, false, false
	}
	switch b[4] {
	case 1: // Mysqlx.Error
		return mysqlxErrorFields(fields), false, mysqlxErrorFields(fields)
	case 2: // Mysqlx.Connection.Capabilities
		caps := 0
		for _, f := range fields {
			if f.num != 1 || f.wire != 2 {
				continue
			}
			sub, subOK := parseProtobufFields(f.bytes)
			if !subOK {
				return false, false, false
			}
			var name string
			hasVal := false
			for _, sf := range sub {
				if sf.num == 1 && sf.wire == 2 {
					name = string(sf.bytes)
				} else if sf.num == 2 && sf.wire == 2 {
					anySub, anyOK := parseProtobufFields(sf.bytes)
					if !anyOK || anySub[0].num != 1 || anySub[0].wire != 0 || anySub[0].varint < 1 || anySub[0].varint > 5 {
						return false, false, false
					}
					hasVal = true
				}
			}
			if !isPrintableIdentifier(name) || !hasVal {
				return false, false, false
			}
			caps++
		}
		return caps > 0, false, caps > 0
	case 11: // Mysqlx.Notice.Frame
		var noticeType uint64
		var hasType, hasScope, hasPayload bool
		var payload []byte
		for _, f := range fields {
			switch {
			case f.num == 1 && f.wire == 0:
				noticeType, hasType = f.varint, true
			case f.num == 2 && f.wire == 0:
				hasScope = f.varint >= 1 && f.varint <= 2
			case f.num == 3 && f.wire == 2:
				payload, hasPayload = f.bytes, true
			}
		}
		if !hasType || noticeType < 1 || noticeType > 5 {
			return false, false, false
		}
		if !hasScope && len(payload) == 0 {
			if noticeType == 5 && hasPayload {
				return false, true, true
			}
			return false, false, false
		}
		if len(payload) > 0 {
			sub, subOK := parseProtobufFields(payload)
			if !subOK {
				return false, false, false
			}
			if noticeType == 1 && !mysqlxErrorFields(sub) {
				return false, false, false
			}
		}
		return true, false, true
	}
	return false, false, false
}

func mysqlxErrorFields(fields []pbField) bool {
	var hasCode, hasMsg, hasState bool
	for _, f := range fields {
		switch {
		case f.num == 1 && f.wire == 0:
			if f.varint > 1 {
				return false
			}
		case f.num == 2 && f.wire == 0:
			hasCode = f.varint > 0
		case f.num == 3 && f.wire == 2:
			hasMsg = len(f.bytes) > 0 && isPrintableASCII(f.bytes)
		case f.num == 4 && f.wire == 2:
			if len(f.bytes) != 5 {
				return false
			}
			valid := true
			for _, c := range f.bytes {
				if (c < '0' || c > '9') && (c < 'A' || c > 'Z') {
					valid = false
					break
				}
			}
			hasState = valid
		}
	}
	return hasCode && hasMsg && hasState
}

func isPrintableIdentifier(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return len(b) > 0
}

func jdwpProbe() []byte {
	b := make([]byte, 25)
	copy(b, "JDWP-Handshake")
	binary.BigEndian.PutUint32(b[14:18], 11)
	binary.BigEndian.PutUint32(b[18:22], catalogCorrelation)
	b[22], b[23], b[24] = 0, 1, 7 // flags=0, VirtualMachine.IDSizes
	return b
}

func jdwpResponse(b []byte) bool {
	if len(b) < 25 || !bytes.HasPrefix(b, []byte("JDWP-Handshake")) {
		return false
	}
	pkt := b[14:]
	pktLen := int(binary.BigEndian.Uint32(pkt[0:4]))
	if pktLen != len(pkt) || binary.BigEndian.Uint32(pkt[4:8]) != catalogCorrelation || pkt[8] != 0x80 {
		return false
	}
	errCode := binary.BigEndian.Uint16(pkt[9:11])
	if errCode != 0 {
		return pktLen == 11
	}
	if pktLen != 31 {
		return false
	}
	for pos := 11; pos < 31; pos += 4 {
		sz := binary.BigEndian.Uint32(pkt[pos : pos+4])
		if sz == 0 || sz > 8 {
			return false
		}
	}
	return true
}

func javaRMIResponse(b []byte) bool {
	if len(b) < 8 || b[0] != 0x4e {
		return false
	}
	hostLen := int(binary.BigEndian.Uint16(b[1:3]))
	if hostLen < 1 || hostLen > 255 || len(b) != 7+hostLen {
		return false
	}
	if !isPrintableIdentifier(strings.ReplaceAll(string(b[3:3+hostLen]), ":", "")) {
		return false
	}
	port := binary.BigEndian.Uint32(b[3+hostLen:])
	return port >= 1 && port <= 65535
}

func weblogicT3Response(b []byte) (string, bool) {
	if !bytes.HasPrefix(b, []byte("HELO:")) || !bytes.HasSuffix(b, []byte("\n\n")) {
		return "", false
	}
	line := firstBannerLine(string(b))
	ver := strings.TrimPrefix(line, "HELO:")
	ver = strings.TrimSuffix(strings.TrimSuffix(ver, ".false"), ".true")
	if ver == "" || !strings.Contains(ver, ".") {
		return "", false
	}
	for i := 0; i < len(ver); i++ {
		c := ver[i]
		if (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return "", false
		}
	}
	return ver, true
}

func rustdeskResponse(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	hdrLen := int(b[0]&3) + 1
	if len(b) < hdrLen+2 {
		return false
	}
	var raw uint32
	for i := 0; i < hdrLen; i++ {
		raw |= uint32(b[i]) << (8 * i)
	}
	payloadLen := int(raw >> 2)
	if payloadLen < 2 || len(b) != hdrLen+payloadLen {
		return false
	}
	fields, ok := parseProtobufFields(b[hdrLen:])
	if !ok || len(fields) != 1 || fields[0].wire != 2 {
		return false
	}
	sub, ok := parseProtobufFields(fields[0].bytes)
	if !ok {
		return false
	}
	switch fields[0].num {
	case 15: // TestNatResponse: field 1 port (0..65535), optional field 2 cu
		if sub[0].num == 1 && sub[0].wire == 0 {
			if sub[0].varint >= 1 && sub[0].varint <= 65535 {
				return true
			}
			return sub[0].varint == 0 && len(sub) >= 2
		}
		return false
	case 11: // RelayResponse: socket_addr(1), uuid(2), relay_server(3), id(4), pk(5), refuse_reason(6), version(7), feedback(8)
		for _, sf := range sub {
			switch sf.num {
			case 1, 5:
				if sf.wire == 2 && len(sf.bytes) > 0 {
					return true
				}
			case 2, 3, 4, 6, 7:
				if sf.wire == 2 && len(sf.bytes) > 0 && utf8.Valid(sf.bytes) && isPrintableUTF8(sf.bytes) {
					return true
				}
			case 8:
				if sf.wire == 0 {
					return true
				}
			}
		}
	case 7: // PunchHoleResponse: socket_addr(1), pk(2), failure(3), relay_server(4), feedback(6)
		for _, sf := range sub {
			switch sf.num {
			case 1, 2:
				if sf.wire == 2 && len(sf.bytes) > 0 {
					return true
				}
			case 3:
				if sf.wire == 0 && sf.varint <= 10 {
					return true
				}
			case 4:
				if sf.wire == 2 && isPrintableASCII(sf.bytes) {
					return true
				}
			case 6:
				if sf.wire == 0 {
					return true
				}
			}
		}
	case 5: // RegisterPeerResponse: request_pk bool
		return sub[0].num == 1 && sub[0].wire == 0 && sub[0].varint <= 1
	case 9: // RegisterPkResponse: result enum
		return sub[0].num == 1 && sub[0].wire == 0 && sub[0].varint <= 6
	case 18: // SoftwareUpdate: url string
		return sub[0].num == 1 && sub[0].wire == 2 && (len(sub[0].bytes) == 0 || isPrintableASCII(sub[0].bytes))
	}
	return false
}

func isPrintableUTF8(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (a *Agent) fastRustDeskWebSocket(ctx context.Context, ep Endpoint, obs Observation) (Observation, bool) {
	conn, err := a.safeDialer(ep.IP)(ctx, "tcp", net.JoinHostPort(ep.IP, strconv.Itoa(ep.Port)))
	if err != nil {
		return obs, false
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(contextDeadline(ctx, 120*time.Millisecond))
	const wsKey = "c2hlbi1zY2FuLXByb2JlLTE="
	host := net.JoinHostPort(serviceHost(ep), strconv.Itoa(ep.Port))
	handshake := "GET / HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + wsKey + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, handshake); err != nil {
		return obs, false
	}
	reader := bufio.NewReaderSize(io.LimitReader(conn, 8192), 4096)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		return obs, false
	}
	resp.Body.Close()
	sum := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	wantAccept := base64.StdEncoding.EncodeToString(sum[:])
	if resp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") || resp.Header.Get("Sec-WebSocket-Accept") != wantAccept {
		return obs, false
	}
	probe := []byte{0x10, 0x72, 0x02, 0x08, 0x01} // TestNatRequest for 21118 (hbbs)
	if ep.Port == 21119 {
		probe = []byte{0x20, 0x52, 0x06, 0x12, 0x04, 's', 'h', 'e', 'n'} // RequestRelay for 21119 (hbbr)
	}
	mask := [4]byte{0x53, 0x48, 0x45, 0x4e}
	frame := make([]byte, 2+4+len(probe))
	frame[0], frame[1] = 0x82, 0x80|byte(len(probe))
	copy(frame[2:6], mask[:])
	for i, c := range probe {
		frame[6+i] = c ^ mask[i%4]
	}
	if _, err := conn.Write(frame); err != nil {
		return obs, false
	}
	var hdr [2]byte
	if _, err := io.ReadFull(reader, hdr[:]); err != nil {
		return obs, false
	}
	if hdr[0]&0x0f != 2 {
		return obs, false
	}
	length := int(hdr[1] & 0x7f)
	if length == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(reader, ext[:]); err != nil {
			return obs, false
		}
		length = int(binary.BigEndian.Uint16(ext[:]))
	} else if length == 127 || length < 4 {
		return obs, false
	}
	if length > 4096 {
		return obs, false
	}
	var srvMask [4]byte
	if hdr[1]&0x80 != 0 {
		if _, err := io.ReadFull(reader, srvMask[:]); err != nil {
			return obs, false
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return obs, false
	}
	if hdr[1]&0x80 != 0 {
		for i := range payload {
			payload[i] ^= srvMask[i%4]
		}
	}
	if !rustdeskResponse(payload) {
		return obs, false
	}
	catalogConfirm(&obs, payload, "rustdesk", "RustDesk", "")
	return obs, true
}

func http2Response(b []byte) bool {
	if len(b) < 15 {
		return false
	}
	pos := 0
	sawSettings := false
	for pos < len(b) {
		if len(b)-pos < 9 {
			return false
		}
		frameLen := int(b[pos])<<16 | int(b[pos+1])<<8 | int(b[pos+2])
		frameType := b[pos+3]
		flags := b[pos+4]
		if b[pos+5]&0x80 != 0 || frameLen > len(b)-pos-9 {
			return false
		}
		streamID := binary.BigEndian.Uint32(b[pos+5:pos+9]) & 0x7fffffff
		payload := b[pos+9 : pos+9+frameLen]
		switch frameType {
		case 4: // SETTINGS
			if streamID != 0 || flags > 1 || frameLen%6 != 0 || frameLen > 120 {
				return false
			}
			if flags&1 != 0 && frameLen != 0 {
				return false
			}
			if flags == 0 && frameLen == 0 {
				return false
			}
			for i := 0; i < len(payload); i += 6 {
				id := binary.BigEndian.Uint16(payload[i : i+2])
				if (id == 0 || id > 9) && id < 0xfe00 {
					return false
				}
			}
			sawSettings = true
		case 7: // GOAWAY
			if streamID != 0 || frameLen < 8 {
				return false
			}
		case 8: // WINDOW_UPDATE
			if frameLen != 4 {
				return false
			}
		default:
			return false
		}
		pos += 9 + frameLen
	}
	return sawSettings && pos == len(b)
}

func smtpEHLOResponse(b []byte) bool {
	if !bytes.HasSuffix(b, []byte("\r\n")) {
		return false
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\r\n"), "\r\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[len(lines)-1], "250 ") || len(lines[len(lines)-1]) < 5 {
		return false
	}
	hasKeyword := false
	for i, line := range lines {
		if i < len(lines)-1 && strings.HasPrefix(line, "250 ") {
			return false
		}
		if strings.HasPrefix(line, "250-") || strings.HasPrefix(line, "250 ") {
			upper := strings.ToUpper(line[4:])
			for _, kw := range []string{"PIPELINING", "SIZE", "STARTTLS", "AUTH", "8BITMIME", "SMTPUTF8", "ENHANCEDSTATUSCODES", "DSN", "CHUNKING", "HELP", "VRFY", "ETRN", "HELLO", "XOAUTH2"} {
				if strings.Contains(upper, kw) {
					hasKeyword = true
					break
				}
			}
		}
	}
	return hasKeyword
}

func imapCapabilityResponse(b []byte) bool {
	if !bytes.HasSuffix(b, []byte("\r\n")) {
		return false
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\r\n"), "\r\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[len(lines)-1], "a001 OK") {
		return false
	}
	for _, line := range lines {
		if strings.HasPrefix(line, "* CAPABILITY ") && strings.Contains(line, "IMAP4") {
			return true
		}
	}
	return false
}

func pop3CapaResponse(b []byte) bool {
	if !bytes.HasSuffix(b, []byte("\r\n.\r\n")) {
		return false
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\r\n.\r\n"), "\r\n")
	if len(lines) < 2 {
		return false
	}
	sawOK, hasCap := false, false
	for _, line := range lines {
		if line == "." {
			return false
		}
		if strings.HasPrefix(line, "+OK") {
			sawOK = true
			continue
		}
		if sawOK {
			token := strings.Fields(strings.ToUpper(line))
			if len(token) > 0 {
				switch token[0] {
				case "USER", "UIDL", "TOP", "SASL", "STLS", "RESP-CODES", "PIPELINING", "IMPLEMENTATION", "EXPIRE":
					hasCap = true
				}
			}
		}
	}
	return sawOK && hasCap
}
