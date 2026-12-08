package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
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
			if !known || obs.Service != probe.service || obs.ServiceConfidence != confirmedServiceConfidence || obs.WorkKey != ep.WorkKey || obs.WebCandidate == nil || *obs.WebCandidate {
				t.Fatalf("nonstandard port identification: known=%v observation=%+v", known, obs)
			}
		})
	}
	for _, banner := range []string{"+OK arbitrary result\r\n", "* OK ambiguous\r\n", "-ERR arbitrary error\r\n", "RFB 003.008", "\xff\xfb"} {
		obs := Observation{Port: 110, WebCandidate: webCandidate(true)}
		if confirmFastBanner(&obs, []byte(banner)) || confirmCatalogPassive(&obs, []byte(banner)) || !*obs.WebCandidate {
			t.Fatal("ambiguous passive bytes confirmed", banner)
		}
	}
	for _, service := range []string{"mongodb", "kafka", "microsoft-ds"} {
		b := catalogFixtureResponse(service)
		switch service {
		case "mongodb":
			b[8] ^= 1
		case "kafka":
			b[4] ^= 1
		case "microsoft-ds":
			b[28] ^= 1
		}
		if confirmCatalogResponse(&Observation{}, service, b) {
			t.Fatal("response correlation ignored", service)
		}
	}
}
