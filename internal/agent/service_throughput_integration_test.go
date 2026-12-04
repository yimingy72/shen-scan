package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Opt-in real Nmap, loopback only. The same 16 selected endpoints are scanned
// first as the old optimistic batch, then as four independent cold batches
// (within the unchanged four-service-jobs target allowance). No tool arguments,
// host/parent deadlines, probe data or per-process parallelism are changed.
func TestServiceThroughputRealNmapCoverage(t *testing.T) {
	binary := os.Getenv("SERVICE_THROUGHPUT_NMAP_BINARY")
	if binary == "" {
		t.Skip("set SERVICE_THROUGHPUT_NMAP_BINARY for real loopback Nmap coverage")
	}
	dir := os.Getenv("SERVICE_THROUGHPUT_EVIDENCE")
	if dir == "" {
		t.Fatal("SERVICE_THROUGHPUT_EVIDENCE is required")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	type connection struct {
		Case     string  `json:"case"`
		Port     int     `json:"port"`
		Accepted float64 `json:"accepted_seconds"`
		Closed   float64 `json:"closed_seconds"`
		Bytes    int64   `json:"rx_bytes"`
	}
	var mu sync.Mutex
	var events []*connection
	var listeners []net.Listener
	var open []net.Conn
	var wg sync.WaitGroup
	started := time.Now()
	label := "legacy16"
	var endpoints []Endpoint
	cleanup := func() {
		for _, l := range listeners {
			_ = l.Close()
		}
		mu.Lock()
		for _, c := range open {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
	defer cleanup()
	for i := 0; i < 16; i++ {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, l)
		port := l.Addr().(*net.TCPAddr).Port
		endpoints = append(endpoints, Endpoint{IP: "127.0.0.1", Port: port, WorkKey: fmt.Sprintf("loopback:%d", port)})
		ssh := i%4 == 3
		wg.Add(1)
		go func(l net.Listener, port int, ssh bool) {
			defer wg.Done()
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				mu.Lock()
				v := &connection{Case: label, Port: port, Accepted: time.Since(started).Seconds()}
				events = append(events, v)
				open = append(open, c)
				mu.Unlock()
				wg.Add(1)
				go func() {
					defer wg.Done()
					defer c.Close()
					if ssh {
						_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.3\r\n")
					}
					n, _ := io.Copy(io.Discard, c)
					mu.Lock()
					v.Bytes, v.Closed = n, time.Since(started).Seconds()
					mu.Unlock()
				}()
			}
		}(l, port, ssh)
	}
	type batch struct {
		Name         string        `json:"name"`
		Endpoints    []Endpoint    `json:"endpoints"`
		Args         []string      `json:"nmap_args"`
		XML          string        `json:"xml"`
		Observations []Observation `json:"observations"`
		Seconds      float64       `json:"seconds"`
		Error        string        `json:"error"`
	}
	run := func(name string, endpoints []Endpoint) batch {
		// The wrapper only tees stdout/stderr and records argv. It preserves
		// Nmap's exit code and remains in the tracked process group on timeout.
		xmlPath := filepath.Join(dir, name+".xml")
		stderrPath := filepath.Join(dir, name+".stderr")
		wrapper := filepath.Join(dir, name+"-nmap.py")
		b, _ := json.Marshal(binary)
		x, _ := json.Marshal(xmlPath)
		e, _ := json.Marshal(stderrPath)
		script := fmt.Sprintf("#!/usr/bin/python3\nimport os,subprocess,sys\nwith open(%s,'wb') as x, open(%s,'wb') as e:\n p=subprocess.Popen([%s]+sys.argv[1:],stdout=subprocess.PIPE,stderr=e)\n for data in iter(lambda:os.read(p.stdout.fileno(),65536),b''):\n  x.write(data);x.flush();sys.stdout.buffer.write(data);sys.stdout.buffer.flush()\n sys.exit(p.wait())\n", x, e, b)
		if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
			return batch{Name: name, Error: err.Error()}
		}
		a, err := New(Config{ControlURL: "http://127.0.0.1:1", JoinToken: "fixture", InstanceID: "fixture", Hostname: "fixture", SessionID: "fixture", AllowPrivateTargets: true, NmapBinary: wrapper})
		if err != nil {
			return batch{Name: name, Error: err.Error()}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		r := batch{Name: name, Endpoints: endpoints, Args: nmapArgs(endpoints, 60*time.Second), XML: xmlPath}
		start := time.Now()
		err = a.runNmapService(ctx, servicePayload{Endpoints: endpoints, TimeoutSeconds: 60}, func(o Observation) error { r.Observations = append(r.Observations, o); return nil })
		r.Seconds = time.Since(start).Seconds()
		if err != nil {
			r.Error = err.Error()
		}
		return r
	}
	legacy := run("legacy16", endpoints)
	mu.Lock()
	label = "safe4"
	mu.Unlock()
	safe := make([]batch, 4)
	safeStart := time.Now()
	var batches sync.WaitGroup
	for i := range safe {
		batches.Add(1)
		go func(i int) { defer batches.Done(); safe[i] = run(fmt.Sprintf("safe4-%d", i), endpoints[i*4:(i+1)*4]) }(i)
	}
	batches.Wait()
	safeSeconds := time.Since(safeStart).Seconds()
	cleanup()
	listeners, open = nil, nil
	raw, _ := json.MarshalIndent(map[string]any{"selected": endpoints, "legacy": legacy, "safe": safe, "safe_wall_seconds": safeSeconds, "connections": events}, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "loopback.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	complete, identified, unknown := 0, 0, 0
	for _, b := range safe {
		if b.Error != "" || len(b.Observations) != 4 {
			t.Fatalf("safe batch: %+v", b)
		}
		for _, o := range b.Observations {
			if o.Coverage == "complete" {
				complete++
			}
			if o.Outcome == "identified" {
				identified++
			}
			if o.Outcome == "unknown" {
				unknown++
			}
		}
	}
	legacyComplete := 0
	for _, o := range legacy.Observations {
		if o.Coverage == "complete" {
			legacyComplete++
		}
	}
	t.Logf("same_selected=16 legacy_complete=%d wall=%.3fs safe_complete=%d identified=%d unknown=%d wall=%.3fs", legacyComplete, legacy.Seconds, complete, identified, unknown, safeSeconds)
	if complete != 16 || identified != 4 || unknown != 12 || legacyComplete >= complete {
		t.Fatal("cold batches must restore full XML coverage for the same mixed slow/fast endpoints")
	}
}
