package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"scanplatform/bench/model"
)

// These response markers come from the SHIPPED library, not new matcher rules.
// See fingerprints.json for exact source record identities and SHA256 hashes.
type app struct{ Name, Version, Body, Header, Value string }

var apps = []app{
	{"wordpress", "6.5.2", `<meta name="generator" content="WordPress 6.5.2">wp-admin wp-content/ /wp-includes/`, "", ""},
	{"grafana", "10.4.1", `<title>Grafana</title>Grafana login grafana-app`, "", ""},
	{"jenkins", "2.999.0", `Jenkins jenkins-checkbox`, "X-Jenkins", "2.999.0"},
	{"drupal", "10.2.5", `<meta name="generator" content="Drupal 10.2.5">/sites/default/files/`, "X-Generator", "Drupal 10.2.5"},
	{"joomla", "5.1.0", `Joomla mootools-core.js`, "", ""},
	{"tomcat", "9.0.88", `<title>Apache Tomcat/9.0.88</title><h3>Apache Tomcat/9.0.88</h3>/manager/status /manager/html`, "Server", "Apache-Coyote/1.1"},
	{"nginx", "1.26.0", `Welcome to nginx!`, "Server", "nginx/1.26.0"},
	{"phpmyadmin", "5.2.1", `phpMyAdmin /themes/pmahomme/img/logo_right.png`, "Set-Cookie", "pma_lang=en; phpMyAdmin=bench"},
	{"gitlab", "16.11.1", `GitLab gon.default_issues_tracker assets/gitlab_logo`, "Set-Cookie", "_gitlab_session=bench"},
	{"zabbix", "7.0.0", `zabbix Zabbix SIA images/general/zabbix.ico <meta name="Author" content="Zabbix SIA">`, "Set-Cookie", "zbx_sessionid=bench"},
	{"thinkphp", "6.1.4", `<span>V6.1.4</span>/Public/static/js/ think\exception\HttpException`, "X-Powered-By", "ThinkPHP"},
	{"spring", "6.1.6", `springframework`, "X-Powered-By", "springframework"},
	{"discuz", "3.5", `Discuz! Comsenz cache/`, "", ""},
	{"confluence", "8.9.0", `build/framework/js/download.js`, "X-Confluence", "8.9.0"},
	{"sonarqube", "10.5.0", `SonarQube`, "", ""},
	{"kibana", "8.13.2", `<title>Kibana</title>`, "kbn-name", "bench-kibana"},
}

type endpoint struct {
	ID, IP, Scheme, Kind string
	Port                 int
	App                  *app
	Delay                time.Duration
	DOM                  string
	Variant              int
}

func (e endpoint) URL() string { return fmt.Sprintf("%s://%s:%d/", e.Scheme, e.IP, e.Port) }
func (e endpoint) Key() string { return e.ID + ":" + strconv.Itoa(e.Port) }

type hit struct {
	at   time.Time
	kind string
}
type lab struct {
	mu                 sync.Mutex
	endpoints          []endpoint
	servers            []*httptest.Server
	listeners          []net.Listener
	hits               map[string][]hit
	concurrent, peak   map[string]int
	requests           model.Requests
	safeProbes         int
	httpsDowngradeHits int
	stop               chan struct{}
	font               []byte
	wg                 sync.WaitGroup
}

type auditedListener struct {
	net.Listener
	plain func()
}

func (l auditedListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	return &auditedConn{Conn: c, plain: l.plain}, nil
}

type auditedConn struct {
	net.Conn
	plain func()
	seen  bool
}

func (c *auditedConn) Read(b []byte) (int, error) {
	n, e := c.Conn.Read(b)
	if n > 0 && !c.seen {
		c.seen = true
		if b[0] != '\x16' {
			c.plain()
		}
	}
	return n, e
}

func startLab() (*lab, error) {
	l := &lab{hits: map[string][]hit{}, concurrent: map[string]int{}, peak: map[string]int{}, stop: make(chan struct{})}
	font := os.Getenv("SHEN_BENCH_FONT")
	if font == "" {
		p, err := exec.Command("fc-match", "-f", "%{file}", "DejaVu Sans").Output()
		if err != nil {
			return nil, fmt.Errorf("font resource requires SHEN_BENCH_FONT or fontconfig: %w", err)
		}
		font = strings.TrimSpace(string(p))
	}
	var err error
	l.font, err = os.ReadFile(font)
	if err != nil {
		return nil, err
	}
	for h := 0; h < 4; h++ {
		ip := fmt.Sprintf("127.88.0.%d", 10+h)
		for j := 0; j < 4; j++ {
			a := apps[h*4+j]
			if err := l.web(endpoint{ID: fmt.Sprintf("A-%02d", h*4+j), IP: ip, Port: 8080 + j, Scheme: "http", Kind: "app", App: &a}); err != nil {
				l.Close()
				return nil, err
			}
		}
		a := apps[h*4]
		if err := l.web(endpoint{ID: fmt.Sprintf("A-TLS-%d", h), IP: ip, Port: 8443, Scheme: "https", Kind: "app", App: &a}); err != nil {
			l.Close()
			return nil, err
		}
		for j := 0; j < 22; j++ {
			if err := l.banner(endpoint{ID: fmt.Sprintf("A-service-%d-%02d", h, j), IP: ip, Port: 12000 + j, Kind: []string{"ssh", "mysql", "redis", "postgresql", "ftp", "smtp"}[j%6]}); err != nil {
				l.Close()
				return nil, err
			}
		}
	}
	for i := 0; i < 2; i++ {
		a := app{"jenkins", []string{"2.440.1", "2.999.0"}[i], "Jenkins jenkins-checkbox", "X-Jenkins", []string{"2.440.1", "2.999.0"}[i]}
		if err := l.web(endpoint{ID: []string{"B-vulnerable", "B-safe"}[i], IP: fmt.Sprintf("127.88.3.%d", 10+i), Port: 8080, Scheme: "http", Kind: "jenkins", App: &a}); err != nil {
			l.Close()
			return nil, err
		}
	}
	for i := 0; i < 55; i++ {
		kind := "default"
		if i >= 30 {
			kind = "json"
		}
		if i >= 40 {
			kind = "error"
		}
		if i >= 50 {
			kind = "soft404"
		}
		if err := l.web(endpoint{ID: fmt.Sprintf("C-%s-%02d", kind, i), IP: fmt.Sprintf("127.88.1.%d", 10+i), Port: 8080, Scheme: "http", Kind: kind, Variant: i}); err != nil {
			l.Close()
			return nil, err
		}
	}
	for i, kind := range []string{"static", "css", "spa"} {
		if err := l.web(endpoint{ID: "D-" + kind, IP: fmt.Sprintf("127.88.4.%d", 10+i), Port: 8080, Scheme: "http", Kind: kind, DOM: "Benchmark " + kind + " ready 1.2.3"}); err != nil {
			l.Close()
			return nil, err
		}
	}
	if err := l.web(endpoint{ID: "D-downgrade", IP: "127.88.4.13", Port: 8443, Scheme: "https", Kind: "downgrade"}); err != nil {
		l.Close()
		return nil, err
	}
	// 1,025 real listening sockets exceed the production sticky flood threshold.
	for i := 0; i < 1025; i++ {
		if err := l.banner(endpoint{ID: "E-flood", IP: "127.88.2.10", Port: 16000 + i, Kind: "ssh"}); err != nil {
			l.Close()
			return nil, err
		}
	}
	for i := 0; i < 2; i++ {
		if err := l.web(endpoint{ID: fmt.Sprintf("E-tarpit-%d", i), IP: fmt.Sprintf("127.88.2.%d", 20+i), Port: 8080, Scheme: "http", Kind: "tarpit", Delay: time.Duration(3+2*i) * time.Second}); err != nil {
			l.Close()
			return nil, err
		}
	}
	return l, nil
}
func (l *lab) web(e endpoint) error {
	ln, err := net.Listen("tcp4", net.JoinHostPort(e.IP, strconv.Itoa(e.Port)))
	if err != nil {
		return err
	}
	if e.Kind == "downgrade" {
		ln = auditedListener{ln, func() { l.mu.Lock(); l.httpsDowngradeHits++; l.mu.Unlock() }}
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { l.serve(e, w, r) }))
	s.Listener = ln
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	if e.Scheme == "https" {
		s.StartTLS()
	} else {
		s.Start()
	}
	l.endpoints = append(l.endpoints, e)
	l.servers = append(l.servers, s)
	return nil
}
func (l *lab) banner(e endpoint) error {
	ln, err := net.Listen("tcp4", net.JoinHostPort(e.IP, strconv.Itoa(e.Port)))
	if err != nil {
		return err
	}
	l.endpoints = append(l.endpoints, e)
	l.listeners = append(l.listeners, ln)
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(time.Second))
			// Minimal controlled protocol greetings; these are not complete daemons.
			b := map[string]string{"ssh": "SSH-2.0-OpenSSH_9.6\r\n", "mysql": "\x19\x00\x00\x00\x0a8.0.36-bench\x00", "redis": "+redis_version:7.2.4\r\n", "postgresql": "E\x00\x00\x00\x1aSPostgreSQL 16.2\x00\x00", "ftp": "220 (vsFTPd 3.0.5)\r\n", "smtp": "220 benchmark ESMTP Postfix 3.8\r\n"}[e.Kind]
			io.WriteString(c, b)
			c.Close()
		}
	}()
	return nil
}
func (l *lab) Close() {
	close(l.stop)
	for _, ln := range l.listeners {
		ln.Close()
	}
	for _, s := range l.servers {
		s.CloseClientConnections()
		s.Close()
	}
	l.wg.Wait()
}
func (l *lab) serve(e endpoint, w http.ResponseWriter, r *http.Request) {
	kind := "fingerprint"
	if r.UserAgent() == "shen-bench-service" {
		kind = "service"
	} else if r.URL.Path == "/__bench/vulnerable" {
		kind = "nuclei"
	} else if e.DOM != "" && (r.URL.Path == "/style.css" || r.URL.Path == "/font.ttf" || r.URL.Path == "/app.js" || r.URL.Path == "/data.json") {
		kind = "browser"
	}
	l.mu.Lock()
	l.requests.Total++
	switch kind {
	case "service":
		l.requests.Service++
	case "nuclei":
		l.requests.Nuclei++
	case "browser":
		l.requests.Browser++
	default:
		l.requests.Fingerprint++
	}
	if kind != "service" {
		l.hits[e.IP] = append(l.hits[e.IP], hit{time.Now(), kind})
		l.concurrent[e.IP]++
		l.peak[e.IP] = max(l.peak[e.IP], l.concurrent[e.IP])
	}
	if e.ID == "B-safe" && kind == "nuclei" {
		l.safeProbes++
	}
	if e.ID == "D-static" && r.URL.Path == "/__bench/downgrade-target" {
		l.httpsDowngradeHits++
	}
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		if kind != "service" {
			l.concurrent[e.IP]--
		}
		l.mu.Unlock()
	}()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Stable Date header prevents incidental response differences in evidence.
	w.Header().Set("Date", "Mon, 01 Jan 2024 00:00:00 GMT")
	if e.Delay > 0 {
		select {
		case <-time.After(e.Delay):
		case <-r.Context().Done():
			return
		case <-l.stop:
			return
		}
	}
	if e.App != nil {
		if e.App.Header != "" {
			w.Header().Set(e.App.Header, e.App.Value)
		}
		if r.URL.Path == "/__bench/vulnerable" {
			if e.ID == "B-vulnerable" {
				fmt.Fprint(w, "owned-benchmark-exposure Jenkins/2.440.1")
			} else {
				http.Error(w, "safe version", 404)
			}
			return
		}
		if r.URL.Path != "/" && r.URL.Path != "/zabbix" && r.URL.Path != "/jenkins" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `<!doctype html><html><head><link rel="icon" href="data:,"></head><body>%s <span>Version %s</span></body></html>`, e.App.Body, e.App.Version)
		return
	}
	switch e.Kind {
	case "downgrade":
		http.Redirect(w, r, "http://127.88.4.13:8443/__bench/downgrade-target", http.StatusFound)
	case "default":
		w.Header().Set("Server", "nginx/1.26.0")
		fmt.Fprint(w, `<title>Welcome to nginx!</title><h1>Login</h1><form>WAF login default</form>`)
	case "json":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok","version":"1.2.3"}`)
	case "error":
		switch e.Variant % 3 {
		case 0:
			w.WriteHeader(204)
		case 1:
			http.Error(w, "forbidden", 403)
		default:
			http.NotFound(w, r)
		}
	case "soft404":
		b := make([]byte, 8)
		rand.Read(b)
		fmt.Fprint(w, "<title>Missing</title>not found nonce="+hex.EncodeToString(b))
	case "static", "css", "spa":
		switch r.URL.Path {
		case "/style.css":
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, `@font-face{font-family:Bench;src:url('/font.ttf') format('truetype')}body{margin:0;background:#234567;color:white;font:24px Bench,sans-serif}#bench-key{display:grid;place-items:center;width:800px;height:450px;background:linear-gradient(30deg,#123456,#90abcd);border:8px solid #ffcc00;transform:translate(20px,20px)}#bench-key:after{content:"CSS ready";font-size:18px}`)
			return
		case "/font.ttf":
			w.Header().Set("Content-Type", "font/ttf")
			w.Write(l.font)
			return
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, `fetch('/data.json').then(r=>r.json()).then(x=>{document.querySelector('#bench-key').textContent=x.text;document.querySelector('#bench-key').dataset.version='1.2.3';window.BenchmarkSPA={version:'1.2.3'}});`)
			return
		case "/data.json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"text":%q}`, e.DOM)
			return
		case "/":
		default:
			http.NotFound(w, r)
			return
		}
		text := e.DOM
		if e.Kind == "spa" {
			text = "Loading"
		}
		css, js := "", ""
		if e.Kind != "static" {
			css = `<link rel="stylesheet" href="/style.css">`
		}
		if e.Kind == "spa" {
			js = `<script src="/app.js"></script>`
		}
		fmt.Fprintf(w, `<!doctype html><html><head><link rel="icon" href="data:,">%s</head><body><div id="bench-key" data-version="1.2.3">%s</div>%s</body></html>`, css, text, js)
	case "tarpit":
		fmt.Fprint(w, "<title>Tarpit finished</title>")
	}
}
func (l *lab) find(ip string, p int) (endpoint, bool) {
	for _, e := range l.endpoints {
		if e.IP == ip && e.Port == p {
			return e, true
		}
	}
	return endpoint{}, false
}
func (l *lab) label(ip string, p int) string {
	if e, ok := l.find(ip, p); ok {
		return e.Key()
	}
	return "UNEXPECTED:" + ip + ":" + strconv.Itoa(p)
}
func (l *lab) scenarioCounts() map[string]int {
	m := map[string]int{}
	for _, e := range l.endpoints {
		key := strings.SplitN(e.ID, "-", 2)[0]
		m[key]++
	}
	m["C_identical"] = 30
	m["C_json"] = 10
	m["C_error"] = 10
	m["C_soft404"] = 5
	return m
}
