package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/httpadmission"
)

func TestDocumentationAddressGuard(t *testing.T) {
	for _, block := range []struct{ first, last, before, after string }{
		{"192.0.2.0", "192.0.2.255", "192.0.1.255", "192.0.3.0"},
		{"198.51.100.0", "198.51.100.255", "198.51.99.255", "198.51.101.0"},
		{"203.0.113.0", "203.0.113.255", "203.0.112.255", "203.0.114.0"},
		{"2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::"},
		{"3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:1000::"},
	} {
		for _, allowPrivate := range []bool{false, true} {
			for _, raw := range []string{block.first, block.last} {
				ip := netip.MustParseAddr(raw)
				forms := []netip.Addr{ip}
				if ip.Is4() {
					forms = append(forms, netip.AddrFrom16(ip.As16()))
				} else {
					forms = append(forms, ip.WithZone("fixture"))
				}
				for _, form := range forms {
					if allowedAddress(form, allowPrivate) {
						t.Errorf("documentation address %s accepted (allowPrivate=%v)", form, allowPrivate)
					}
				}
			}
			// Neighbors exercise prefix precision, not a claim of routability.
			for _, raw := range []string{block.before, block.after} {
				if !allowedAddress(netip.MustParseAddr(raw), allowPrivate) {
					t.Errorf("adjacent address %s changed", raw)
				}
			}
		}
	}
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.0.1", "::1", "fd00::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1"} {
		ip := netip.MustParseAddr(raw)
		if allowedAddress(ip, false) || !allowedAddress(ip, true) {
			t.Errorf("private opt-in contract changed: %s", ip)
		}
	}
	for _, raw := range []string{"0.0.0.0", "::", "224.0.0.1", "ff02::1", "169.254.169.254", "169.254.0.1", "fe80::1", "::ffff:169.254.169.254", "::ffff:0.0.0.0"} {
		for _, allowPrivate := range []bool{false, true} {
			if allowedAddress(netip.MustParseAddr(raw), allowPrivate) {
				t.Errorf("protected address accepted: %s allowPrivate=%v", raw, allowPrivate)
			}
		}
	}
	if allowedAddress(netip.Addr{}, true) {
		t.Fatal("invalid address accepted")
	}
}

func documentationTargets() []string {
	return []string{
		"192.0.2.1", "198.51.100.255", "203.0.113.0", "2001:db8::1", "3fff:fff::1",
		"http://192.0.2.1/", "https://198.51.100.1:8443/path?q=1", "http://203.0.113.1/",
		"http://[2001:DB8::1]/", "https://[3fff::1]/", "http://[2001:db8::1%25fixture]/",
		"::ffff:192.0.2.1", "http://[::ffff:c633:6401]/", "https://[::ffff:203.0.113.1]/",
		"192.0.2.7/30", "198.51.100.0/24", "203.0.112.0/23", "2001:db8::/126", "3fff::/126",
		"::ffff:192.0.2.0/126", "::ffff:198.51.100.0/120", "::ffff:203.0.113.1/128",
	}
}

func TestDocumentationTargetSeeds(t *testing.T) {
	for _, target := range documentationTargets() {
		for _, private := range []bool{false, true} {
			for _, modes := range [][]string{{"http"}, {"port"}, {"port", "http"}} {
				seeds, err := buildTaskSeeds([]string{"93.184.216.34", target}, modes, private)
				if err == nil || seeds != nil {
					t.Errorf("target=%s modes=%v private=%v: seeds=%d err=%v", target, modes, private, len(seeds), err)
				}
			}
		}
	}
}

func TestPostgresDocumentationIntake(t *testing.T) {
	t.Setenv("SCAN_ALLOW_PRIVATE_TARGETS", "false")
	s, handler := newPolicyTestServer(t, "documentation_intake")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	for _, target := range documentationTargets() {
		t.Run(target, func(t *testing.T) {
			body, _ := json.Marshal(map[string]any{"name": "guard", "targets": []string{"93.184.216.34", target}, "modes": []string{"http"}})
			req := httptest.NewRequest("POST", "/api/runs", bytes.NewReader(body))
			req.AddCookie(adminCookie)
			req.Header.Set("X-Requested-With", "XMLHttpRequest")
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, req)
			var runs, tasks int
			if err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM runs),(SELECT count(*) FROM tasks)`).Scan(&runs, &tasks); err != nil {
				t.Fatal(err)
			}
			t.Logf("status=%d runs=%d tasks=%d; no Agent or target transport attached", out.Code, runs, tasks)
			if out.Code != 400 || runs != 0 || tasks != 0 {
				t.Errorf("rejected intake must be atomic: status=%d runs=%d tasks=%d", out.Code, runs, tasks)
			}
			// Keep each old-code counterexample independent, too.
			if _, err := s.db.Exec(ctx, `DELETE FROM runs`); err != nil {
				t.Fatal(err)
			}
		})
	}
	// Declarations only: these APIs create pending tasks, never execute scans.
	for _, target := range []string{"93.184.216.34", "93.184.216.32/30", "2606:4700:4700::1111", "https://[2606:4700:4700::1111]/", "http://public.example.test/", "public.example.test"} {
		var run Run
		callAdminAPI(t, handler, "POST", "/api/runs", adminCookie, map[string]any{"name": "declaration only", "targets": []string{target}, "modes": []string{"http"}}, 201, &run)
		if run.TaskTotal == 0 {
			t.Fatalf("valid declaration produced no tasks: %s", target)
		}
	}
	// Local server instance only: the explicit opt-in still accepts private
	// declarations, while documentation and metadata never receive that opt-in.
	s.allowLocal = true
	for _, target := range []string{"127.0.0.1", "10.0.0.1", "::1", "fd00::1"} {
		callAdminAPI(t, handler, "POST", "/api/runs", adminCookie, map[string]any{"name": "private declaration", "targets": []string{target}, "modes": []string{"http"}}, 201, nil)
	}
	for _, target := range append(documentationTargets(), "169.254.169.254", "fe80::1", "224.0.0.1", "0.0.0.0") {
		callAdminAPI(t, handler, "POST", "/api/runs", adminCookie, map[string]any{"name": "still protected", "targets": []string{target}, "modes": []string{"http"}}, 400, nil)
	}
}

// Resolve through Go's DNS parser, using net.Pipe instead of any network DNS
// server. The returned A/AAAA records are controlled independently of intake.
func documentationResolver(ips []netip.Addr, queries *atomic.Int32) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(5 * time.Second))
			var size [2]byte
			if _, err := io.ReadFull(server, size[:]); err != nil {
				return
			}
			query := make([]byte, binary.BigEndian.Uint16(size[:]))
			if _, err := io.ReadFull(server, query); err != nil || len(query) < 16 {
				return
			}
			queries.Add(1)
			end := 12
			for end < len(query) && query[end] != 0 {
				end += 1 + int(query[end])
			}
			end += 5 // root label, QTYPE and QCLASS; omit optional EDNS records.
			if end > len(query) {
				return
			}
			typ := binary.BigEndian.Uint16(query[end-4:])
			answer := append([]byte(nil), query[:end]...)
			answer[2], answer[3] = 0x81, 0x80
			answer[10], answer[11] = 0, 0
			count := uint16(0)
			for _, ip := range ips {
				if typ == 1 && ip.Is4() || typ == 28 && ip.Is6() {
					data := ip.AsSlice()
					answer = append(answer, 0xc0, 0x0c, 0, byte(typ), 0, 1, 0, 0, 0, 0, 0, byte(len(data)))
					answer = append(answer, data...)
					count++
				}
			}
			binary.BigEndian.PutUint16(answer[6:8], count)
			binary.BigEndian.PutUint16(size[:], uint16(len(answer)))
			_, _ = server.Write(append(size[:], answer...))
		}()
		return client, nil
	}}
}

func TestPostgresDocumentationResolvedPermit(t *testing.T) {
	t.Setenv("SCAN_ALLOW_PRIVATE_TARGETS", "false")
	s, handler := newPolicyTestServer(t, "documentation_permit")
	ctx := context.Background()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	token := "offline-guard-worker"
	hash := sha256.Sum256([]byte(token))
	exec(`UPDATE worker_pool SET enabled=true`)
	exec(`INSERT INTO workers(id,instance_id,hostname,status,agent_version,session_id,token_hash) VALUES('w','w','fixture','running','test','s',$1)`, hash[:])
	exec(`INSERT INTO runs(id,name,targets,modes,status) VALUES('r','offline DNS fixture','["resolved.example.test"]','{http}','running')`)
	raws := []string{"192.0.2.1", "198.51.100.1", "203.0.113.1", "2001:db8::1", "3fff::1", "::ffff:192.0.2.1", "93.184.216.34", "2606:4700:4700::1111"}
	var mixedQueries atomic.Int32
	mixed, err := documentationResolver([]netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("::ffff:203.0.113.1"), netip.MustParseAddr("2001:db8::1")}, &mixedQueries).LookupNetIP(ctx, "ip", "mixed.example.test")
	if err != nil || len(mixed) != 4 {
		t.Fatalf("mixed A/AAAA resolution: %v %v", mixed, err)
	}
	// Exercise each possible selected final IP; another allowed DNS answer must
	// not authorize the documentation address selected for a connection.
	for _, ip := range mixed {
		raws = append(raws, ip.String())
	}
	t.Logf("isolated mixed A/AAAA answers=%v queries=%d", mixed, mixedQueries.Load())
	for i, raw := range raws {
		t.Run(raw, func(t *testing.T) {
			exec(`UPDATE http_cluster_budget SET next_at='epoch'; DELETE FROM http_ip_budgets`)
			id := fmt.Sprintf("t%d", i)
			kind := "http"
			if i%2 == 1 {
				kind = "poc"
			}
			exec(`INSERT INTO tasks(id,run_id,type,payload,state,attempt_no,worker_id,session_id,lease_until,rate_until,derived_key) VALUES($1,'r',$2,'{"endpoints":[{"url":"http://resolved.example.test/"}]}','leased',1,'w','s',now()+interval '1 minute',now()+interval '1 minute',$1)`, id, kind)
			exec(`INSERT INTO target_quotas(epoch,task_id,attempt_no,worker_id,instance_id,session_id,scope,dimension,amount,state,valid_until) VALUES($1,$1,1,'w','w','s','resolved.example.test','web_jobs',1,'active',now()+interval '1 minute')`, id)
			var queries, dials atomic.Int32
			resolver := documentationResolver([]netip.Addr{netip.MustParseAddr(raw)}, &queries)
			resolved, err := resolver.LookupNetIP(ctx, "ip", "resolved.example.test")
			if err != nil || len(resolved) != 1 || queries.Load() == 0 {
				t.Fatalf("isolated DNS: %v %v queries=%d", resolved, err, queries.Load())
			}
			status := 0
			base := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				// Same shared pre-dial gate used by Agent/native/HTTP helper.
				dialCtx, err := httpadmission.BeforeDial(ctx, resolved[0].String(), "resolved.example.test", "80")
				if err != nil {
					return nil, err
				}
				dials.Add(1)
				return httpadmission.AfterDial(dialCtx, nil, errors.New("offline sink: no socket opened"))
			}}
			defer base.CloseIdleConnections()
			transport := httpadmission.Transport{Base: base, Permit: func(ctx context.Context, ip, host, port string, wait bool) (time.Time, error) {
				body, _ := json.Marshal(httpPermitRequest{WorkerID: "w", SessionID: "s", AttemptNo: 1, RequestID: "1", ConnectIP: ip, Host: host, Port: 80})
				req := httptest.NewRequest("POST", "/api/tasks/"+id+"/http-permit", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+token)
				out := httptest.NewRecorder()
				handler.ServeHTTP(out, req)
				status = out.Code
				var permit httpPermitResponse
				_ = json.Unmarshal(out.Body.Bytes(), &permit)
				if status != 200 || !permit.Granted {
					return time.Time{}, fmt.Errorf("permit denied: %d %s", status, out.Body.String())
				}
				return permit.ValidUntil, nil
			}}
			req, _ := http.NewRequest("GET", "http://resolved.example.test/", nil)
			_, _ = transport.RoundTrip(req)
			var receipts, bindings int
			if err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM http_permit_receipts WHERE task_id=$1),(SELECT count(*) FROM http_endpoint_bindings WHERE task_id=$1)`, id).Scan(&receipts, &bindings); err != nil {
				t.Fatal(err)
			}
			t.Logf("resolved=%s kind=%s permit_status=%d DNS_queries=%d target_dial_attempts=%d receipts=%d bindings=%d", resolved[0], kind, status, queries.Load(), dials.Load(), receipts, bindings)
			if raw != "93.184.216.34" && raw != "2606:4700:4700::1111" {
				if status != 400 || dials.Load() != 0 || receipts != 0 || bindings != 0 {
					t.Error("documentation DNS result reached pre-dial admission")
				}
			} else if status != 200 || dials.Load() != 1 || receipts != 1 || bindings != 1 {
				t.Error("public declaration failed offline admission")
			}
		})
	}
}
