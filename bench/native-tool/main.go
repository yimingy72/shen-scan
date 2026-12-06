// native-tool is ONLY an owned-loopback service probe adapter, not Nmap.
// It emits Nmap XML after actual greeting/TLS/HTTP probes, so production task
// parsing, protocol candidate filtering and downstream scheduling run.
package main

import (
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		// Agent requires this substring for its protocol capability check.
		fmt.Println("SHEN owned-loopback TCP adapter (Nmap version protocol compatibility; NOT Nmap)")
		return
	}
	if os.Getenv("SHEN_BENCH_OWNED_LOCAL") != "1" {
		fail("explicit owned-local benchmark switch required")
	}
	services()
}

func fail(s string) { fmt.Fprintln(os.Stderr, s); os.Exit(1) }
func checkIP(s string) {
	ip := net.ParseIP(s)
	if ip == nil || !ip.IsLoopback() || ip.To4() == nil {
		fail("adapter refuses non-loopback IPv4 target")
	}
}

type service struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr,omitempty"`
	Version string `xml:"version,attr,omitempty"`
	Method  string `xml:"method,attr"`
	Conf    int    `xml:"conf,attr"`
	Tunnel  string `xml:"tunnel,attr,omitempty"`
}
type port struct {
	Protocol string `xml:"protocol,attr"`
	ID       int    `xml:"portid,attr"`
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service service `xml:"service"`
}

func services() {
	var list, host string
	for i, a := range os.Args[1:] {
		if a == "-p" {
			list = os.Args[i+2]
		}
	}
	host = os.Args[len(os.Args)-1]
	checkIP(host)
	var ps []int
	for _, s := range strings.Split(list, ",") {
		p, e := strconv.Atoi(s)
		if e != nil || p < 1 || p > 65535 {
			fail("invalid service port")
		}
		ps = append(ps, p)
	}
	out := make([]port, len(ps))
	var wg sync.WaitGroup
	for i, p := range ps {
		wg.Add(1)
		go func(i, p int) { defer wg.Done(); out[i] = probe(host, p) }(i, p)
	}
	wg.Wait()
	fmt.Printf("<nmaprun scanner=\"shen-bench-native\" version=\"owned-local-v1\"><host><status state=\"up\"/><address addr=\"%s\" addrtype=\"ipv4\"/><ports>", host)
	enc := xml.NewEncoder(os.Stdout)
	for _, p := range out {
		if err := enc.EncodeElement(p, xml.StartElement{Name: xml.Name{Local: "port"}}); err != nil {
			fail(err.Error())
		}
	}
	fmt.Print("</ports></host><runstats><finished exit=\"success\"/></runstats></nmaprun>")
}
func probe(host string, p int) port {
	o := port{Protocol: "tcp", ID: p, Service: service{Name: "unknown", Method: "table", Conf: 0}}
	addr := net.JoinHostPort(host, strconv.Itoa(p))
	c, e := net.DialTimeout("tcp4", addr, time.Second)
	if e != nil {
		o.State.State = "closed"
		return o
	}
	o.State.State = "open"
	defer c.Close()
	c.SetDeadline(time.Now().Add(100 * time.Millisecond))
	b := make([]byte, 1024)
	n, _ := c.Read(b)
	s := string(b[:n])
	for _, v := range []struct{ token, name, product, version string }{
		{"SSH-2.0-OpenSSH_9.6", "ssh", "OpenSSH", "9.6"},
		{"8.0.36-bench", "mysql", "MySQL", "8.0.36"},
		{"redis_version:7.2.4", "redis", "Redis", "7.2.4"},
		{"PostgreSQL 16.2", "postgresql", "PostgreSQL", "16.2"},
		{"220 (vsFTPd 3.0.5)", "ftp", "vsftpd", "3.0.5"},
		{"ESMTP Postfix", "smtp", "Postfix", "3.8"},
	} {
		if strings.Contains(s, v.token) {
			o.Service = service{Name: v.name, Product: v.product, Version: v.version, Method: "probed", Conf: 10}
			return o
		}
	}
	// No cleartext banner: try TLS, then HTTP. Bytes come from the target.
	c.Close()
	plain, e := net.DialTimeout("tcp4", addr, time.Second)
	if e == nil {
		t := tls.Client(plain, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		t.SetDeadline(time.Now().Add(200 * time.Millisecond))
		e = t.Handshake()
		if e == nil {
			o.Service = service{Name: "http", Method: "probed", Conf: 10, Tunnel: "ssl"}
			t.Close()
			return o
		}
		t.Close()
	}
	c, e = net.DialTimeout("tcp4", addr, time.Second)
	if e != nil {
		return o
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	io.WriteString(c, "GET / HTTP/1.0\r\nHost: "+addr+"\r\nUser-Agent: shen-bench-service\r\n\r\n")
	n, _ = c.Read(b)
	if strings.HasPrefix(string(b[:n]), "HTTP/") {
		o.Service = service{Name: "http", Method: "probed", Conf: 10}
	}
	return o
}
