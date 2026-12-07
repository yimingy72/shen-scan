package agent

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scanplatform/internal/httpcredit"
	"scanplatform/internal/webevidence"
)

// Model repeated unusable deliveries, not a claim about the live run's RTT.
// The real Control still allocates and accounts for every burned rate lease.
type delayedServiceCredit struct {
	base   http.RoundTripper
	grants atomic.Int32
	queued chan struct{}
}

func (d *delayedServiceCredit) RoundTrip(r *http.Request) (*http.Response, error) {
	response, err := d.base.RoundTrip(r)
	if err != nil || !strings.HasSuffix(r.URL.Path, "/http-permit") {
		return response, err
	}
	raw, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		return nil, err
	}
	response.Body = io.NopCloser(strings.NewReader(string(raw)))
	var grant struct {
		Granted bool `json:"granted"`
	}
	if json.Unmarshal(raw, &grant) == nil && grant.Granted {
		if err := waitHTTPPermit(r.Context(), httpcredit.Window); err != nil {
			response.Body.Close()
			return nil, err
		}
		if d.grants.Add(1) == 2 {
			close(d.queued)
		}
	}
	return response, nil
}

// Live regression: an unsent native service probe must not own the IP for
// its entire credit retry loop while a shorter browser-phase task waits.
// The second Agent uses the real helper/loopback admission and Control Handler;
// browser and bounded helpers acquire the same outer execution ownership scope.
func TestPostgresServiceCreditQueueDoesNotBlockHelperOwnership(t *testing.T) {
	binary := os.Getenv("TEST_WEB_PROBE_BINARY")
	if binary == "" {
		t.Skip("set TEST_WEB_PROBE_BINARY to built helper")
	}
	f := newInflightFixture(t)
	f.maintain(f.a)
	f.maintain(f.b)
	var serviceRequests, helperRequests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			serviceRequests.Add(1)
		} else {
			helperRequests.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "<html><title>queued service peer</title></html>")
	}))
	defer target.Close()
	ep := Endpoint{IP: "127.0.0.1", Port: target.Listener.Addr().(*net.TCPAddr).Port}
	serviceCtx, stopService := context.WithTimeout(coverageServiceTask(f, f.a, "queued-service", ep), 8*time.Second)
	delay := &delayedServiceCredit{base: f.a.client.control.Transport, queued: make(chan struct{})}
	f.a.client.control.Transport = delay
	serviceDone := make(chan Observation, 1)
	go func() { obs, _ := f.a.fastService(serviceCtx, ep); serviceDone <- obs }()
	defer func() {
		stopService()
		select {
		case obs := <-serviceDone:
			if obs.Error == "" {
				t.Error("cancelled unsent service lost its error")
			}
		case <-time.After(time.Second):
			t.Error("service credit queue ignored parent cancellation")
		}
	}()
	select {
	case <-delay.queued:
	case <-time.After(3 * time.Second):
		t.Fatal("service did not reach repeated unusable credit delivery")
	}
	if serviceRequests.Load() != 0 {
		t.Fatal("unusable service credit sent target traffic")
	}

	// A cumulative browser task has its own accounting, never the service pool.
	f.task(f.b, "browser-peer", target.URL)
	payload, _ := json.Marshal(map[string]any{
		"phase": "browser", "endpoints": []Endpoint{{IP: ep.IP, URL: target.URL}},
		"browser_deadline": time.Now().Add(5 * time.Second),
	})
	f.exec(`UPDATE tasks SET type='http',payload=$2 WHERE id=$1`, "browser-peer", payload)
	// Include cold helper startup while expiring well before the 8s service.
	peerCtx, stopPeer := context.WithTimeout(f.b.withHTTPBudget(f.ctx, Task{ID: "browser-peer", Type: "http", AttemptNo: 1, Payload: payload,
		HTTPCreditVersion: 1, HTTPOwnershipVersion: 1}), 4*time.Second)
	defer stopPeer()
	defer finishHTTPOwnershipBudget(peerCtx)
	defer settleHTTPBudget(peerCtx)
	base, _ := url.Parse(target.URL)
	input := webevidence.ProbeRequest{ID: "browser-peer-probe", Protocol: webevidence.Protocol,
		URL: target.URL, ConnectIP: ep.IP, CFFSHA256: webevidence.SHA256(nil), TimeoutMillis: 500, EntryTimeoutMillis: 4000, MaxRequests: 8}
	admission, token, closeAdmission, err := startWebAdmission(peerCtx, input.ID, ep.IP, base, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAdmission()
	input.AdmissionURL, input.AdmissionToken = admission, token
	started := time.Now()
	raw, err := f.b.runWebHelper(peerCtx, binary, input)
	var result webevidence.ProbeResult
	if err != nil || json.Unmarshal(raw, &result) != nil || result.Response.StatusCode != http.StatusOK || !result.SocketsClosed {
		var serviceOwners, helperOwners, helperCredits int
		if e := f.db.QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM target_quotas WHERE task_id='queued-service' AND dimension='http_inflight' AND state<>'released'),
 (SELECT count(*) FROM target_quotas WHERE task_id='browser-peer' AND dimension='http_inflight' AND state<>'released'),
 (SELECT count(*) FROM http_credit_leases WHERE task_id='browser-peer')`).Scan(&serviceOwners, &helperOwners, &helperCredits); e != nil {
			t.Fatal(e)
		}
		t.Fatalf("helper blocked: service_owners=%d helper_owners=%d helper_credit_rows=%d helper_wire=%d error=%v response=%s elapsed=%s",
			serviceOwners, helperOwners, helperCredits, helperRequests.Load(), err, raw, time.Since(started))
	}
	if serviceRequests.Load() != 0 || helperRequests.Load() == 0 {
		t.Fatal("credit queue invented service traffic or lost helper traffic", serviceRequests.Load(), helperRequests.Load())
	}
	t.Logf("agents=2 phases=service,browser unusable_service_grants=%d service_wire=0 helper_wire=%d helper_closed=true helper_elapsed=%s",
		delay.grants.Load(), helperRequests.Load(), time.Since(started))
}
