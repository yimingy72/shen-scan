package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"scanplatform/internal/servicecatalog"
)

func catalogFixtureResponse(service string) []byte {
	switch service {
	case "redis":
		return []byte("+PONG\r\n")
	case "memcached":
		return []byte("VERSION 1.6.32\r\n")
	case "postgresql":
		return postgresFixtureError()
	case "ms-wbt-server":
		return []byte{3, 0, 0, 19, 14, 208, 0, 0, 0, 0, 0, 2, 0, 8, 0, 1, 0, 0, 0}
	case "ldap":
		return []byte{0x30, 12, 2, 1, 1, 0x61, 7, 10, 1, 0, 4, 0, 4, 0}
	case "socks5":
		return []byte{5, 0}
	case "socks4":
		return []byte{0, 91, 0, 0, 0, 0, 0, 0}
	case "mqtt":
		return []byte{0x20, 2, 0, 2}
	case "amqp":
		// Connection.Start with real field-table encoding. No Start-OK or
		// authentication follows this server greeting.
		properties := []byte{7, 'p', 'r', 'o', 'd', 'u', 'c', 't', 'S', 0, 0, 0, 8, 'R', 'a', 'b', 'b', 'i', 't', 'M', 'Q', 7, 'v', 'e', 'r', 's', 'i', 'o', 'n', 'S', 0, 0, 0, 5, '4', '.', '0', '.', '5'}
		payload := []byte{0, 10, 0, 10, 0, 9, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(payload[6:], uint32(len(properties)))
		payload = append(payload, properties...)
		payload = append(payload, []byte{0, 0, 0, 5, 'P', 'L', 'A', 'I', 'N', 0, 0, 0, 5, 'e', 'n', '_', 'U', 'S'}...)
		b := make([]byte, 7)
		b[0] = 1
		binary.BigEndian.PutUint32(b[3:], uint32(len(payload)))
		return append(append(b, payload...), 0xce)
	case "kafka":
		b := make([]byte, 20)
		binary.BigEndian.PutUint32(b, 16)
		binary.BigEndian.PutUint32(b[4:], catalogCorrelation)
		binary.BigEndian.PutUint32(b[10:], 1)
		binary.BigEndian.PutUint16(b[14:], 18)
		binary.BigEndian.PutUint16(b[18:], 3)
		return b
	case "mongodb":
		doc := []byte{0, 0, 0, 0, 1, 'o', 'k', 0, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f, 16}
		doc = append(doc, []byte("maxWireVersion\x00")...)
		doc = append(doc, 21, 0, 0, 0, 8)
		doc = append(doc, []byte("isWritablePrimary\x00")...)
		doc = append(doc, 1, 0)
		binary.LittleEndian.PutUint32(doc, uint32(len(doc)))
		b := make([]byte, 21)
		binary.LittleEndian.PutUint32(b, uint32(len(b)+len(doc)))
		binary.LittleEndian.PutUint32(b[8:], catalogCorrelation)
		binary.LittleEndian.PutUint32(b[12:], 2013)
		return append(b, doc...)
	case "ms-sql-s":
		b := append([]byte(nil), tdsPreloginProbe()...)
		b[0], b[19] = 4, 16
		return b
	case "microsoft-ds":
		b := make([]byte, 132)
		binary.BigEndian.PutUint32(b, 128)
		copy(b[4:], []byte{0xfe, 'S', 'M', 'B', 64, 0})
		binary.LittleEndian.PutUint32(b[20:], 1)
		binary.LittleEndian.PutUint16(b[68:], 65)
		binary.LittleEndian.PutUint16(b[72:], 0x0210)
		return b
	case "oracle-tns":
		data := []byte("(DESCRIPTION=(ERR=12514))")
		b := make([]byte, 12)
		binary.BigEndian.PutUint16(b, uint16(len(b)+len(data)))
		b[4], b[8] = 4, 34
		binary.BigEndian.PutUint16(b[10:], uint16(len(data)))
		return append(b, data...)
	case "rtsp":
		return []byte("RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n")
	case "zookeeper":
		return []byte("Zookeeper version: 3.9.3-fixture\nClients:\n\nLatency min/avg/max: 0/0/0\nMode: standalone\n")
	case "msrpc":
		b := make([]byte, 24)
		b[0], b[1] = 5, 0
		b[2], b[3] = 12, 0x03 // BindAck
		b[4] = 0x10
		binary.LittleEndian.PutUint16(b[8:10], 24)
		binary.LittleEndian.PutUint32(b[12:16], catalogCorrelation)
		binary.LittleEndian.PutUint16(b[16:18], 5840)
		binary.LittleEndian.PutUint16(b[18:20], 5840)
		return b
	case "netbios-ssn":
		return []byte{0x82, 0x00, 0x00, 0x00}
	case "mysqlx":
		// Mysqlx.Connection.Capabilities with Capability{name: "tls", value: Any{type: SCALAR(1)}}
		anyMsg := []byte{0x08, 0x01}
		capMsg := append([]byte{0x0a, 3, 't', 'l', 's', 0x12, byte(len(anyMsg))}, anyMsg...)
		payload := append([]byte{0x0a, byte(len(capMsg))}, capMsg...)
		b := make([]byte, 5+len(payload))
		binary.LittleEndian.PutUint32(b[0:4], uint32(1+len(payload)))
		b[4] = 2
		copy(b[5:], payload)
		return b
	case "mysql":
		return mysqlFixtureGreeting()
	case "ajp13":
		return []byte{0x41, 0x42, 0x00, 0x01, 0x09}
	case "jdwp":
		b := make([]byte, 14+31)
		copy(b, "JDWP-Handshake")
		pkt := b[14:]
		binary.BigEndian.PutUint32(pkt[0:4], 31)
		binary.BigEndian.PutUint32(pkt[4:8], catalogCorrelation)
		pkt[8] = 0x80
		for pos := 11; pos < 31; pos += 4 {
			binary.BigEndian.PutUint32(pkt[pos:pos+4], 8)
		}
		return b
	case "java-rmi":
		host := "127.0.0.1"
		b := make([]byte, 7+len(host))
		b[0] = 0x4e
		binary.BigEndian.PutUint16(b[1:3], uint16(len(host)))
		copy(b[3:3+len(host)], host)
		binary.BigEndian.PutUint32(b[3+len(host):], 1099)
		return b
	case "weblogic-t3":
		return []byte("HELO:12.2.1.3.0.false\nAS:2048\nHL:19\n\n")
	case "rustdesk":
		// BytesCodec + RendezvousMessage{TestNatResponse(21): {port(1): 21115}}
		sub := []byte{0x08, 0xfb, 0xa4, 0x01}
		msg := append([]byte{0xaa, 0x01, byte(len(sub))}, sub...)
		return append([]byte{byte(len(msg) << 2)}, msg...)
	case "http2":
		b := make([]byte, 15)
		b[2], b[3] = 6, 4 // len=6, SETTINGS
		binary.BigEndian.PutUint16(b[9:11], 3) // MAX_CONCURRENT_STREAMS
		binary.BigEndian.PutUint32(b[11:15], 100)
		return b
	case "smtp":
		return []byte("220 mail.fixture\r\n250-mail.fixture\r\n250 PIPELINING\r\n")
	case "imap":
		return []byte("* OK fixture ready\r\n* CAPABILITY IMAP4rev1 IDLE\r\na001 OK CAPABILITY completed\r\n")
	case "pop3":
		return []byte("+OK fixture ready\r\n+OK Capability list follows\r\nUSER\r\nUIDL\r\n.\r\n")
	}
	panic("missing protocol fixture: " + service)
}

func TestServiceCatalogFramesAndNonstandardPorts(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	for _, probe := range serviceProtocolProbes {
		t.Run(probe.service, func(t *testing.T) {
			response := catalogFixtureResponse(probe.service)
			if !confirmCatalogResponse(&Observation{}, probe.service, response) {
				t.Fatal("complete protocol frame rejected")
			}
			for size := 0; size < len(response); size++ {
				obs := Observation{Outcome: "unknown", WebCandidate: webCandidate(true)}
				if confirmCatalogResponse(&obs, probe.service, response[:size]) || !*obs.WebCandidate || obs.Outcome != "unknown" {
					t.Fatalf("truncated %d/%d frame confirmed", size, len(response))
				}
			}
			for _, invalid := range [][]byte{probe.request, []byte("HTTP/1.1 200 OK\r\n\r\n"), bytes.Repeat([]byte{0}, len(response))} {
				if confirmCatalogResponse(&Observation{}, probe.service, invalid) {
					t.Fatal("echo or unrelated bytes confirmed")
				}
			}
			ep := serviceFixture(t, 0, func(c net.Conn) {
				request := make([]byte, len(probe.request))
				if _, err := io.ReadFull(c, request); err != nil || !bytes.Equal(request, probe.request) {
					return
				}
				c.Write(response[:1])
				time.Sleep(time.Millisecond)
				c.Write(response[1:])
				io.Copy(io.Discard, c)
			})
			ep.WorkKey = "native-" + probe.service
			obs, known := a.fastService(context.Background(), ep)
			wantWeb := !nonWebServices[probe.service]
			if !known || obs.Service != probe.service || obs.ServiceConfidence != confirmedServiceConfidence || obs.WorkKey != ep.WorkKey || obs.WebCandidate == nil || *obs.WebCandidate != wantWeb {
				t.Fatalf("nonstandard port identification: known=%v observation=%+v", known, obs)
			}
		})
	}
	for _, banner := range []string{"+OK arbitrary result\r\n", "* OK ambiguous\r\n", "-ERR arbitrary error\r\n", "RFB 003.008", "\xff\xfb", "abcdefg\r\n"} {
		obs := Observation{Port: 110, WebCandidate: webCandidate(true)}
		if confirmFastBanner(&obs, []byte(banner)) || confirmCatalogPassive(&obs, []byte(banner)) || !*obs.WebCandidate {
			t.Fatal("ambiguous passive bytes confirmed", banner)
		}
	}
	for _, service := range []string{"mongodb", "kafka", "microsoft-ds", "msrpc", "jdwp"} {
		b := catalogFixtureResponse(service)
		switch service {
		case "mongodb":
			b[8] ^= 1
		case "kafka":
			b[4] ^= 1
		case "microsoft-ds":
			b[28] ^= 1
		case "msrpc":
			b[12] ^= 1
		case "jdwp":
			b[18] ^= 1
		}
		if confirmCatalogResponse(&Observation{}, service, b) {
			t.Fatal("response correlation ignored", service)
		}
	}
}

func TestServiceCatalogParity(t *testing.T) {
	specs := servicecatalog.ActiveProbes()
	if len(specs) != len(serviceProtocolProbes) {
		t.Fatalf("servicecatalog.ActiveProbes() len=%d != serviceProtocolProbes len=%d", len(specs), len(serviceProtocolProbes))
	}
	for i, probe := range serviceProtocolProbes {
		if specs[i].Service != probe.service {
			t.Fatalf("probe[%d] service=%q != catalog %q", i, probe.service, specs[i].Service)
		}
	}
}
