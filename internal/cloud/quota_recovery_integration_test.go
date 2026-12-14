package cloud

// Real Control/PG quota recovery with SDK writes intercepted by the pool fixture.
import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/internal/control"
)

type poolTestWorker struct {
	ID       string `json:"worker_id"`
	Token    string `json:"worker_token"`
	Instance string
}
type poolTestFixture struct {
	t              *testing.T
	ctx            context.Context
	s              *control.Server
	db             *pgxpool.Pool
	c              *controller
	visible        map[string]ecs.Instance
	deletes        [][]string
	request        int
	unknownDeletes bool
}

func poolTestNew(t *testing.T) *poolTestFixture {
	t.Helper()
	dsn := os.Getenv("CONTROL_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("CONTROL_TEST_DATABASE_URL is not set")
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Hostname() != "127.0.0.1" {
		t.Fatal("only explicit loopback PG is allowed")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("poolTest_%d", time.Now().UnixNano())
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, e := admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		if e != nil {
			t.Error(e)
		}
		admin.Close()
	})
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	t.Setenv("SCAN_ADMIN_USERNAME", cloudTestAdminUsername)
	t.Setenv("SCAN_ADMIN_PASSWORD", cloudTestAdminPassword)
	s, err := control.New(ctx, u.String(), "poolTest-join")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	db, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if _, err = db.Exec(ctx, cloudSchema+" UPDATE worker_pool SET enabled=true"); err != nil {
		t.Fatal(err)
	}
	f := &poolTestFixture{t: t, ctx: ctx, s: s, db: db, visible: map[string]ecs.Instance{}}
	cfg := fixtureAccount()
	cfg.poolID = "poolTest-only"
	useCloudFixture(t, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Query().Get("Action") {
		case "DescribeInstances":
			var filter []string
			if raw := r.URL.Query().Get("InstanceIds"); raw != "" {
				if err := json.Unmarshal([]byte(raw), &filter); err != nil {
					return nil, err
				}
			}
			items := []ecs.Instance{}
			for id, v := range f.visible {
				if filter == nil {
					items = append(items, v)
				} else {
					for _, want := range filter {
						if want == id {
							items = append(items, v)
						}
					}
				}
			}
			body, _ := json.Marshal(map[string]any{"Instances": map[string]any{"Instance": items}})
			return cloudFixtureResponse(string(body)), nil
		case "DeleteInstances":
			ids := []string{}
			for i := 1; ; i++ {
				id := r.URL.Query().Get(fmt.Sprintf("InstanceId.%d", i))
				if id == "" {
					break
				}
				ids = append(ids, id)
			}
			sort.Strings(ids)
			f.deletes = append(f.deletes, ids)
			var held int
			if err := db.QueryRow(ctx, "SELECT count(*) FROM target_quotas WHERE state<>'released'").Scan(&held); err != nil {
				return nil, err
			}
			t.Logf("utc=%s actual_fake_ECS_DeleteInstances ids=%v held_quota_rows_at_call=%d", time.Now().UTC().Format(time.RFC3339Nano), ids, held)
			if f.unknownDeletes {
				return nil, io.ErrUnexpectedEOF
			}
			return cloudFixtureResponse(`{"RequestId":"poolTest-fake-delete"}`), nil
		case "RunInstances":
			return nil, fmt.Errorf("fixture forbids resource creation")
		default:
			return successfulCloudResponse(r)
		}
	})
	ec, cm, vp, err := newAliyunClients(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.c = &controller{cfg: cfg, db: db, server: s, ecs: ec, cms: cm, vpc: vp}
	return f
}
func (f *poolTestFixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.db.Exec(f.ctx, sql, args...); err != nil {
		f.t.Fatal(err)
	}
}
func (f *poolTestFixture) api(path, token string, body, out any) {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		f.t.Fatalf("%s HTTP=%d body=%s", path, w.Code, w.Body.String())
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			f.t.Fatal(err)
		}
	}
}
func (f *poolTestFixture) adminAPI(path string, body, out any) {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
	r.AddCookie(loginCloudTestAdmin(f.t, f.s.Handler(), cloudTestAdminUsername, cloudTestAdminPassword))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Requested-With", "XMLHttpRequest")
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		f.t.Fatalf("%s HTTP=%d body=%s", path, w.Code, w.Body.String())
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			f.t.Fatal(err)
		}
	}
}
func (f *poolTestFixture) worker(id string, managed bool) poolTestWorker {
	var w poolTestWorker
	f.api("/api/workers/register", "poolTest-join", map[string]any{"instance_id": id, "hostname": "fixture", "session_id": "session47", "agent_version": "e9-fixture", "spec": map[string]any{}}, &w)
	w.Instance = id
	if managed {
		f.visible[id] = ecs.Instance{InstanceId: id, Status: "Running", CreationTime: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), Tags: ecs.TagsInDescribeInstances{Tag: []ecs.Tag{{TagKey: poolTag, TagValue: f.c.cfg.poolID}}}}
	}
	return w
}
func (f *poolTestFixture) run(id string, n int) {
	f.exec(`INSERT INTO runs(id,name,targets,modes,status) VALUES($1,$1,'["192.0.2.47"]',ARRAY['port'],'pending')`, id)
	for i := 0; i < n; i++ {
		f.exec(`INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key) VALUES($1,$2,'service','{"endpoints":[{"ip":"192.0.2.47","port":80}],"http_enabled":false}',$1,'192.0.2.47')`, fmt.Sprintf("%s-task-%d", id, i), id)
	}
}
func (f *poolTestFixture) claim(w poolTestWorker) *control.Task {
	f.request++
	var out struct {
		Task *control.Task `json:"task"`
	}
	f.api("/api/tasks/claim", w.Token, map[string]any{"worker_id": w.ID, "session_id": "session47", "request_id": fmt.Sprint(f.request), "types": []string{"service"}, "supports_confirmed_stop": true, "service_profile": "nmap-light-v1"}, &out)
	return out.Task
}
func (f *poolTestFixture) requiredClaim(w poolTestWorker) *control.Task {
	f.t.Helper()
	v := f.claim(w)
	if v == nil {
		f.t.Fatal("fixture real claim returned nil")
	}
	return v
}
func (f *poolTestFixture) heartbeat(w poolTestWorker) []string {
	var out struct {
		Stop []string `json:"stop_task_ids"`
	}
	f.api("/api/workers/heartbeat", w.Token, map[string]any{"worker_id": w.ID, "session_id": "session47", "status": "running", "metrics": map[string]int{"idle_helpers_reclaimed_total": 74, "browser_memory_paused": 1}}, &out)
	return out.Stop
}
func (f *poolTestFixture) release(w poolTestWorker, task *control.Task, stopped bool) {
	f.api("/api/tasks/"+task.ID+"/release", w.Token, map[string]any{"worker_id": w.ID, "session_id": "session47", "attempt_no": task.AttemptNo, "reason": "fixture executor exit", "stopped": stopped}, nil)
}
func (f *poolTestFixture) reconcile() {
	f.t.Helper()
	n := len(f.visible)
	if err := f.c.reconcileAliyun(f.ctx, control.Pool{Enabled: true, DesiredWorkers: n, Generation: 9}); err != nil {
		f.t.Fatal(err)
	}
}
func (f *poolTestFixture) count(sql string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRow(f.ctx, sql, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// Reproduces the three-instance selection with real HTTP/PG transitions, while
// preserving the safety freeze through accepted deletion and two absence checks.
func TestPoolCancelThreeAndQuotaEvidence(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(fmt.Sprintf("unknown=%t", unknown), func(t *testing.T) {
			f := poolTestNew(t)
			f.unknownDeletes = unknown
			workers := []poolTestWorker{f.worker("i-co", true), f.worker("i-cp", true), f.worker("i-cr", true), f.worker("i-acked", true)}
			f.run("run47", 4)
			tasks := make([]*control.Task, 4)
			for i, w := range workers {
				tasks[i] = f.requiredClaim(w)
			}
			f.adminAPI("/api/runs/run47/cancel", map[string]any{}, nil)
			if f.count("SELECT count(*) FROM target_quotas WHERE state='active'") != 4 {
				t.Fatal("logical cancel released quota")
			}
			for i, w := range workers {
				if i == 0 {
					f.exec("UPDATE workers SET last_heartbeat=now()-interval '61 seconds' WHERE id=$1", w.ID)
				} else if len(f.heartbeat(w)) != 1 {
					t.Fatal("heartbeat did not carry the exact canceled task stop request")
				}
			}
			// The fourth worker actually confirms process exit before this cloud tick.
			f.release(workers[3], tasks[3], true)
			f.reconcile()
			if len(f.deletes) != 1 || fmt.Sprint(f.deletes[0]) != "[i-co i-cp i-cr]" {
				t.Fatalf("actual fake calls=%v", f.deletes)
			}
			if f.count("SELECT count(*) FROM target_quotas WHERE state='revoking' AND revoke_deadline>now()") != 3 {
				t.Fatal("expected delete BEFORE the 90-second deadline, with three quotas still frozen")
			}
			for _, w := range workers[:3] {
				active, err := f.s.ActiveTasksForInstance(f.ctx, w.Instance)
				if err != nil || active != 0 {
					t.Fatal(active, err)
				}
			}
			// A fresh heartbeat is not stopped=true. A wrong execution session is not proof.
			f.heartbeat(workers[1])
			if err := f.s.ConfirmWorkerStopped(f.ctx, "i-cp", "wrong-session", "fixture wrong identity"); err != nil {
				t.Fatal(err)
			}
			// Neither a different session nor a different attempt can submit a stopped
			// ACK for these executions. Use the real authenticated release endpoint.
			for _, identity := range []struct {
				session string
				attempt int
				status  int
			}{{"wrong-session", tasks[1].AttemptNo, http.StatusUnauthorized}, {"session47", tasks[1].AttemptNo + 1, http.StatusConflict}} {
				raw, _ := json.Marshal(map[string]any{"worker_id": workers[1].ID, "session_id": identity.session, "attempt_no": identity.attempt, "stopped": true})
				r := httptest.NewRequest("POST", "/api/tasks/"+tasks[1].ID+"/release", bytes.NewReader(raw))
				r.Header.Set("Authorization", "Bearer "+workers[1].Token)
				r.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				f.s.Handler().ServeHTTP(w, r)
				if w.Code != identity.status {
					t.Fatalf("stale stop identity HTTP=%d want=%d body=%s", w.Code, identity.status, w.Body.String())
				}
			}
			if f.count("SELECT count(*) FROM target_quotas WHERE state='revoking'") != 3 {
				t.Fatal("wrong stop identity unfroze quota")
			}
			f.reconcile()
			if len(f.deletes) != 1 {
				t.Fatal("repeat reconcile duplicated ECS delete", f.deletes)
			}
			f.run("new47", 2)
			standby1, standby2 := f.worker("manual-standby-1", false), f.worker("manual-standby-2", false)
			f.requiredClaim(standby1) // only the one truly confirmed unit is reusable.
			if got := f.claim(standby2); got != nil {
				t.Fatal("suspect/revoking capacity reused early", got)
			}
			for _, w := range workers[:3] {
				delete(f.visible, w.Instance)
			}
			// Isolate terminal stop proof from a new pool scale-in. The original
			// fixture changed desired4 to desired1 here and also triggered the separate
			// target-capacity bug. These are the real next-cycle sync/quota phases.
			confirmAbsence := func() {
				instances, err := f.c.describeManaged(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err = f.c.syncInstances(f.ctx, 9, instances); err != nil {
					t.Fatal(err)
				}
				if err = f.c.reconcileQuotaStops(f.ctx, instances); err != nil {
					t.Fatal(err)
				}
			}
			confirmAbsence()
			if f.count("SELECT count(*) FROM cloud_instances WHERE missing_confirmations=1 AND NOT release_confirmed") != 3 || f.count("SELECT count(*) FROM target_quotas WHERE state='revoking'") != 3 {
				t.Fatal("first absence check prematurely released capacity")
			}
			if got := f.claim(standby2); got != nil {
				t.Fatal("one absence check permitted quota reuse")
			}
			confirmAbsence()
			if f.count("SELECT count(*) FROM cloud_instances WHERE missing_confirmations=2 AND release_confirmed") != 3 || f.count("SELECT count(*) FROM target_quotas WHERE state='released' AND stop_evidence LIKE '%2 direct absence checks%'") != 3 {
				t.Fatal("second direct absence did not record terminal evidence")
			}
			f.requiredClaim(standby2)
			f.reconcile()
			if len(f.deletes) != 1 {
				t.Fatal("terminal reconcile repeated delete")
			}
			t.Log("cancel -> fresh stop requests / one stopped ACK -> three early deletes -> held quota -> one absence held -> two absences release -> quota reusable; repeat reconcile idempotent")
		})
	}
}

func TestPoolCompletionAndSlowWorker(t *testing.T) {
	for _, mode := range []string{"normal_completion", "cancel_confirmed", "cancel_unconfirmed_release", "expired_quota_live_lease", "expired_quota_expired_lease"} {
		t.Run(mode, func(t *testing.T) {
			f := poolTestNew(t)
			w := f.worker("i-mode", true)
			f.run("run-mode", 1)
			task := f.requiredClaim(w)
			switch mode {
			case "normal_completion":
				f.api("/api/tasks/"+task.ID+"/batches", w.Token, map[string]any{"worker_id": w.ID, "session_id": "session47", "attempt_no": task.AttemptNo, "batch_seq": 0, "items": []control.Observation{{Kind: "service", IP: "192.0.2.47", Port: 80, Service: "http", Outcome: "identified"}}}, nil)
				f.api("/api/tasks/"+task.ID+"/complete", w.Token, map[string]any{"worker_id": w.ID, "session_id": "session47", "attempt_no": task.AttemptNo, "last_batch_seq": 0}, nil)
			case "cancel_confirmed", "cancel_unconfirmed_release":
				f.adminAPI("/api/runs/run-mode/cancel", map[string]any{}, nil)
				f.release(w, task, mode == "cancel_confirmed")
			default:
				f.exec("UPDATE target_quotas SET valid_until=now()-interval '1 second'")
				if mode == "expired_quota_expired_lease" {
					f.exec("UPDATE tasks SET lease_until=now()-interval '1 second'")
				}
			}
			f.reconcile()
			want := 0
			if mode == "cancel_unconfirmed_release" || mode == "expired_quota_expired_lease" {
				want = 1
			}
			if len(f.deletes) != want {
				t.Fatalf("deletes=%v want=%d", f.deletes, want)
			}
			if mode == "normal_completion" || mode == "cancel_confirmed" {
				if f.count("SELECT count(*) FROM target_quotas WHERE state='released'") != 1 {
					t.Fatal("confirmed stop did not release")
				}
			}
			if mode == "expired_quota_live_lease" {
				var out struct {
					Action string `json:"action"`
				}
				f.api("/api/tasks/"+task.ID+"/renew", w.Token, map[string]any{"worker_id": w.ID, "session_id": "session47", "attempt_no": task.AttemptNo}, &out)
				if out.Action != "stop" {
					t.Fatal("frozen quota still authorized renewal", out.Action)
				}
				f.exec("UPDATE cloud_instances SET drain_started=now()-interval '91 seconds'")
				f.reconcile()
				if len(f.deletes) != 1 {
					t.Fatal("90-second drain fallback did not delete")
				}
				if f.count("SELECT count(*) FROM target_quotas WHERE state='revoking'") != 1 {
					t.Fatal("delete accepted released quota without terminal proof")
				}
			}
		})
	}
}
