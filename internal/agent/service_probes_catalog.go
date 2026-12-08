package agent

// Tier 1 deliberately implements bounded protocol handshakes, not Nmap's
// probe language. Every match below requires response bytes; port hints only
// reorder probes. Unknown and partial frames remain eligible for HTTP/Tier 2.
import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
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
)

const catalogCorrelation = 0x5348454e

var ldapBindProbe = []byte{0x30, 0x0c, 2, 1, 1, 0x60, 7, 2, 1, 3, 4, 0, 0x80, 0}

type serviceProtocolProbe struct {
	service string
	ports   []int // Scheduling only. The matcher never receives a port.
	request []byte
}

var serviceProtocolProbes = []serviceProtocolProbe{
	{"redis", []int{6379}, []byte("*1\r\n$4\r\nPING\r\n")},
	{"memcached", []int{11211}, []byte("version\r\n")},
	{"postgresql", []int{5432}, []byte{0, 0, 0, 8, 0, 0, 0, 0}},
	{"ms-wbt-server", []int{3389}, []byte{3, 0, 0, 19, 14, 224, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0}},
	{"ldap", []int{389}, ldapBindProbe},
	{"socks5", []int{1080}, []byte{5, 1, 0}},
	// Reserved command 0, zero destination: a refusal identifies SOCKS4
	// without asking the proxy to connect or bind any destination.
	{"socks4", []int{1080}, []byte{4, 0, 0, 0, 0, 0, 0, 0, 0}},
	// Zero client ID + CleanSession=0 MUST be rejected, so this never
	// attaches to, replaces or persists a valid client's MQTT session.
	{"mqtt", []int{1883}, []byte{0x10, 12, 0, 4, 'M', 'Q', 'T', 'T', 4, 0, 0, 1, 0, 0}},
	// A 0-9-1 server sends Connection.Start; a 1.0 server may return its
	// different supported header. An echo of this request is never a match.
	{"amqp", []int{5672}, []byte{'A', 'M', 'Q', 'P', 0, 0, 9, 1}},
	{"kafka", []int{9092}, kafkaAPIVersionsProbe()},
	{"mongodb", []int{27017}, mongoHelloProbe()},
	{"ms-sql-s", []int{1433}, tdsPreloginProbe()},
	{"microsoft-ds", []int{445}, smbNegotiateProbe()},
	{"oracle-tns", []int{1521}, tnsVersionProbe()},
	{"rtsp", []int{554, 8554}, []byte("OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")},
	{"zookeeper", []int{2181}, []byte("stat")},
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
func (a *Agent) fastCatalogProbe(ctx context.Context, ep Endpoint, obs Observation, banner []byte) (Observation, bool) {
	if confirmCatalogPassive(&obs, banner) {
		return obs, true
	}
	if len(banner) != 0 || ep.Port == 9100 {
		return obs, false
	}
	deadline, ok := ctx.Deadline()
	budget := 750 * time.Millisecond
	if ok {
		budget = min(budget, time.Until(deadline)/2)
	}
	probeCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	// First pass prioritizes a port hint; the second covers nonstandard ports.
	for _, preferred := range []bool{true, false} {
		for _, probe := range serviceProtocolProbes {
			hinted := false
			for _, port := range probe.ports {
				hinted = hinted || ep.Port == port
			}
			if hinted != preferred || probeCtx.Err() != nil {
				continue
			}
			attemptBudget := 40 * time.Millisecond
			if preferred {
				attemptBudget = 100 * time.Millisecond
			}
			attempt, stop := context.WithTimeout(probeCtx, attemptBudget)
			b := a.catalogExchange(attempt, ep, probe.request, probe.service)
			stop()
			if confirmCatalogResponse(&obs, probe.service, b) {
				return obs, true
			}
			if len(b) > 0 {
				obs.Banner = string(b)
			}
		}
	}
	return obs, false
}

func (a *Agent) catalogExchange(ctx context.Context, ep Endpoint, request []byte, service string) []byte {
	conn, err := a.safeDialer(ep.IP)(ctx, "tcp", net.JoinHostPort(ep.IP, strconv.Itoa(ep.Port)))
	if err != nil {
		return nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(contextDeadline(ctx, 100*time.Millisecond))
	if _, err = conn.Write(request); err != nil {
		return nil
	}
	return readCatalogReply(conn, service)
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
	if len(b) == 12 && bytes.HasPrefix(b, []byte("RFB 003.")) && b[11] == '\n' && (string(b[8:11]) == "003" || string(b[8:11]) == "007" || string(b[8:11]) == "008") {
		return catalogConfirm(obs, b, "vnc", "VNC", string(b[4:11]))
	}
	// A complete IAC WILL/WONT/DO/DONT negotiation, not a login prompt.
	if len(b) >= 3 && b[0] == 255 && b[1] >= 251 && b[1] <= 254 && b[2] != 255 {
		return catalogConfirm(obs, b, "telnet", "Telnet", "")
	}
	return confirmCatalogHTTP(obs, b)
}

func confirmCatalogResponse(obs *Observation, service string, b []byte) bool {
	if len(b) == 0 {
		return false
	}
	product, version, matched := "", "", false
	switch service {
	case "redis":
		matched = bytes.Equal(b, []byte("+PONG\r\n")) || bytes.HasPrefix(b, []byte("-NOAUTH ")) && bytes.HasSuffix(b, []byte("\r\n"))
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
		matched = len(b) == 4 && b[0] == 0x20 && b[1] == 2 && b[2] == 0 && b[3] >= 1 && b[3] <= 5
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
	b := make([]byte, 4+64+36+4)
	binary.BigEndian.PutUint32(b, uint32(len(b)-4))
	copy(b[4:], []byte{0xfe, 'S', 'M', 'B', 64, 0})
	// Negotiate is the first request on a fresh SMB connection (MessageId 0).
	p := b[68:]
	binary.LittleEndian.PutUint16(p, 36)
	binary.LittleEndian.PutUint16(p[2:], 2)
	binary.LittleEndian.PutUint16(p[4:], 1)
	copy(p[12:28], []byte("shen-probe-guid01"))
	binary.LittleEndian.PutUint16(p[36:], 0x0202)
	binary.LittleEndian.PutUint16(p[38:], 0x0210)
	return b
}

func smbNegotiateResponse(b []byte) bool {
	if len(b) < 132 || b[0] != 0 || int(binary.BigEndian.Uint32(b)) != len(b)-4 || !bytes.Equal(b[4:10], []byte{0xfe, 'S', 'M', 'B', 64, 0}) || binary.LittleEndian.Uint32(b[12:16]) != 0 || binary.LittleEndian.Uint16(b[16:18]) != 0 || binary.LittleEndian.Uint32(b[20:24])&1 == 0 || binary.LittleEndian.Uint64(b[28:36]) != 0 || binary.LittleEndian.Uint16(b[68:70]) != 65 {
		return false
	}
	dialect := binary.LittleEndian.Uint16(b[72:74])
	offset, size := int(binary.LittleEndian.Uint16(b[124:126])), int(binary.LittleEndian.Uint16(b[126:128]))
	return (dialect == 0x0202 || dialect == 0x0210) && (size == 0 || offset >= 128 && offset <= len(b)-4 && size <= len(b)-4-offset)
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
