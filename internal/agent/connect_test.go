package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestConnectSweepPositiveRecallAndStoppedExecutor(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	var listeners []net.Listener
	var ports []int
	for i := 0; i < 24; i++ {
		l, err := net.Listen("tcp4", "127.0.0.2:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, l)
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}
	t.Cleanup(func() {
		for _, l := range listeners {
			l.Close()
		}
	})
	p := portPayload{Targets: []string{"127.0.0.2"}, TestPorts: ports}
	seen := map[int]bool{}
	if err := a.runConnectPorts(context.Background(), p, func(o Observation) error { seen[o.Port] = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(ports) {
		t.Fatalf("lost open-port evidence: %d/%d", len(seen), len(ports))
	}
	stopped := errors.New("sink stopped")
	calls := 0
	if err := a.runConnectPorts(context.Background(), p, func(o Observation) error { calls++; return stopped }); !errors.Is(err, stopped) {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal("executor emitted after sink stopped", calls)
	}
	a.policy.allowPrivate = false
	if err := a.runConnectPorts(context.Background(), p, func(Observation) error { t.Fatal("guarded target dialed"); return nil }); err == nil {
		t.Fatal("private-target guard bypassed")
	}
}

func TestConnectSweepRefusedPortsPreserveCrossTargetRecall(t *testing.T) {
	a := newHTTPXTestAgent(t, "unused")
	l, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	open := l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	ports := []int{1, 2, 3, open, 4, 5, 6}
	for _, width := range []int{1, 16} {
		a.cfg.EndpointConcurrency = width
		var got []Observation
		err := a.runConnectPorts(context.Background(), portPayload{Targets: []string{"127.0.0.3", "127.0.0.2", "127.0.0.3"}, TestPorts: ports}, func(o Observation) error { got = append(got, o); return nil })
		if err != nil || len(got) != 1 || got[0].IP != "127.0.0.2" || got[0].Port != open {
			t.Fatalf("width=%d reused socket lost target or completion identity: %+v %v", width, got, err)
		}
	}
}

// Explicit optional micro: the same actual TCP scan with one versus bounded
// workers, no fixture port shortcuts and no synthetic discovery receipts.
func TestConnectSweepMicro(t *testing.T) {
	if os.Getenv("STAGE_B_CONNECT_MICRO") != "1" {
		t.Skip("set STAGE_B_CONNECT_MICRO for actual full-range TCP micro")
	}
	a := newHTTPXTestAgent(t, "unused")
	ports := make([]int, 65535)
	for i := range ports {
		ports[i] = i + 1
	}
	l, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	wanted := l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			c.Close()
		}
	}()
	for _, workers := range []int{1, 16} {
		a.cfg.EndpointConcurrency = workers
		ctx, stop := context.WithTimeout(context.Background(), time.Minute)
		start := time.Now()
		found := false
		err = a.runConnectPorts(ctx, portPayload{Targets: []string{"127.0.0.2"}, TestPorts: ports}, func(o Observation) error { found = found || o.Port == wanted; return nil })
		stop()
		if err != nil || !found {
			t.Fatal("TCP scan failed", err, found)
		}
		t.Log("workers="+strconv.Itoa(workers), "ports=65535", "seconds=", time.Since(start).Seconds())
	}
}
