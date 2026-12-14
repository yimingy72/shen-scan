package cloud

// Real Control PATCH/CAS/callback, persisted operations and SDK calls. Only the
// ECS transport and stored clock ages are fixtures; cloud writes never leave here.
import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"scanplatform/internal/control"
)

type poolTestPoolCall struct {
	Action      string
	IDs         []string
	Amount      int
	ClientToken string
}
type poolTestPoolFixture struct {
	*poolTestFixture
	calls             []poolTestPoolCall
	disappearOnDelete bool
	deleteUnknown     bool
	created           int
	createUnknown     bool
	holdCreates       bool
	newInstances      map[string]ecs.Instance
	onList            chan struct{}
}

func poolTestPoolNew(t *testing.T) *poolTestPoolFixture {
	f := poolTestNew(t)
	p := &poolTestPoolFixture{poolTestFixture: f, newInstances: map[string]ecs.Instance{}}
	// Strings only, never downloaded or executed. SDK transport is always fake.
	cfg := f.c.cfg
	cfg.imageID = "fixture-image"
	cfg.securityGroupID = "fixture-security-group"
	cfg.vswitchIDs = []string{"fixture-vswitch"}
	cfg.instanceTypes = []string{"fixture-type"}
	cfg.controlURL = "https://127.0.0.1:1"
	cfg.agentPackageURL = "https://127.0.0.1:1/package.tar.gz"
	cfg.controlCAPEM = "-----BEGIN CERTIFICATE-----\ndGVzdA==\n-----END CERTIFICATE-----\n"
	cfg.agentPackageHash = strings.Repeat("a", 64)
	cfg.joinToken = "poolTest-fixture-join"
	f.c.cfg = cfg
	transport := cloudFixtureTransport(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		switch q.Get("Action") {
		case "DescribeInstances":
			if q.Get("InstanceIds") == "" && p.onList != nil {
				select {
				case p.onList <- struct{}{}:
				default:
				}
			}
			var filter []string
			if q.Get("InstanceIds") != "" {
				if err := json.Unmarshal([]byte(q.Get("InstanceIds")), &filter); err != nil {
					return nil, err
				}
			}
			items := []ecs.Instance{}
			for id, item := range f.visible {
				keep := filter == nil
				for _, wanted := range filter {
					keep = keep || wanted == id
				}
				if keep {
					items = append(items, item)
				}
			}
			body, _ := json.Marshal(map[string]any{"Instances": map[string]any{"Instance": items}})
			return cloudFixtureResponse(string(body)), nil
		case "DeleteInstances":
			ids := []string{}
			for i := 1; ; i++ {
				id := q.Get(fmt.Sprintf("InstanceId.%d", i))
				if id == "" {
					break
				}
				ids = append(ids, id)
			}
			sort.Strings(ids)
			p.calls = append(p.calls, poolTestPoolCall{Action: "delete", IDs: ids, ClientToken: q.Get("ClientToken")})
			if p.disappearOnDelete {
				for _, id := range ids {
					delete(f.visible, id)
				}
			}
			if p.deleteUnknown {
				return nil, io.ErrUnexpectedEOF
			}
			return cloudFixtureResponse(`{"RequestId":"poolTest-pool-delete"}`), nil
		case "RunInstances":
			amount, err := strconv.Atoi(q.Get("Amount"))
			if err != nil {
				return nil, err
			}
			ids := []string{}
			for i := 0; i < amount; i++ {
				p.created++
				id := fmt.Sprintf("i-new-%03d", p.created)
				ids = append(ids, id)
				p.newInstances[id] = ecs.Instance{InstanceId: id, Status: "Running", CreationTime: time.Now().UTC().Format(time.RFC3339), Tags: ecs.TagsInDescribeInstances{Tag: []ecs.Tag{{TagKey: poolTag, TagValue: f.c.cfg.poolID}, {TagKey: operationTag, TagValue: q.Get("ClientToken")}}}}
				if !p.holdCreates {
					f.visible[id] = p.newInstances[id]
				}
			}
			p.calls = append(p.calls, poolTestPoolCall{Action: "create", IDs: ids, Amount: amount, ClientToken: q.Get("ClientToken")})
			if p.createUnknown {
				return nil, io.ErrUnexpectedEOF
			}
			body, _ := json.Marshal(map[string]any{"RequestId": "poolTest-pool-create", "InstanceIdSets": map[string]any{"InstanceIdSet": ids}})
			return cloudFixtureResponse(string(body)), nil
		default:
			return successfulCloudResponse(r)
		}
	})
	f.c.ecs.SetTransport(transport)
	f.c.cms.SetTransport(transport)
	f.c.vpc.SetTransport(transport)
	for i := 0; i < 10; i++ {
		f.worker(fmt.Sprintf("i-worker-%02d", i), true)
	}
	f.exec("UPDATE worker_pool SET enabled=true,desired_workers=10,generation=9")
	return p
}

func (p *poolTestPoolFixture) tick(label string) {
	p.t.Helper()
	// Keep time/heartbeat loss out of the scale-in fixture. Draining state and
	// process-stop evidence are never rewritten by this timestamp-only fixture.
	p.exec("UPDATE workers SET last_heartbeat=now()")
	p.trace("before " + label)
	if err := p.c.Reconcile(p.ctx, control.Pool{Enabled: true, DesiredWorkers: 10, Generation: 9}); err != nil {
		p.t.Fatal(err)
	} // deliberately stale callback
	p.trace(label)
}

// Run the production periodic entry point's immediate pass, then cancel its
// timer. The list notification plus reconcile mutex joins the whole pass;
// there is no replacement planner, timer sleep or concurrent fixture mutation.
func (p *poolTestPoolFixture) periodicTick() {
	p.t.Helper()
	p.exec("UPDATE workers SET last_heartbeat=now()")
	p.onList = make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(p.ctx)
	p.c.ctx = ctx
	p.c.wg.Add(1)
	go p.c.loop(false)
	defer func() {
		cancel()
		p.c.wg.Wait()
		p.onList = nil
	}()
	select {
	case <-p.onList:
	case <-time.After(10 * time.Second):
		p.t.Fatal("production periodic pass did not list instances")
	}
	p.c.reconcile.Lock()
	p.c.reconcile.Unlock()
	cancel()
	p.c.wg.Wait()
	p.trace("production periodic pass")
}
func (p *poolTestPoolFixture) trace(label string) {
	p.t.Helper()
	instances := map[string]*managedInstance{}
	for id, v := range p.visible {
		instances[id] = &managedInstance{Instance: v}
	}
	reserved, err := p.c.reservedCapacity(p.ctx, instances)
	if err != nil {
		p.t.Fatal(err)
	}
	draining := p.count("SELECT count(*) FROM cloud_instances WHERE drain_started IS NOT NULL AND NOT release_confirmed")
	missing := p.count("SELECT count(*) FROM cloud_instances WHERE missing_confirmations=1 AND NOT release_confirmed")
	confirmed := p.count("SELECT count(*) FROM cloud_instances WHERE release_confirmed")
	var generation int
	var desired int
	if err := p.db.QueryRow(p.ctx, "SELECT desired_workers,generation FROM worker_pool WHERE singleton").Scan(&desired, &generation); err != nil {
		p.t.Fatal(err)
	}
	encoded, _ := json.Marshal(map[string]any{"label": label, "visible": len(p.visible), "reserved_after_tick": reserved, "unconfirmed_draining": draining, "one_absence": missing, "release_confirmed": confirmed, "desired": desired, "generation": generation, "actual_fake_SDK_calls": p.calls})
	p.t.Log(string(encoded))
}
func (p *poolTestPoolFixture) patch7() {
	p.patch(7, true, 9)
}
func (p *poolTestPoolFixture) patch(desired int, enabled bool, expected int64) {
	p.t.Helper()
	done := make(chan error, 1)
	p.s.SetPoolProvider("aliyun", p.c.configured, func(ctx context.Context, pool control.Pool) error {
		err := p.c.Reconcile(ctx, pool)
		done <- err
		return err
	})
	body, err := json.Marshal(map[string]any{"desired_workers": desired, "enabled": enabled, "expected_generation": expected})
	if err != nil {
		p.t.Fatal(err)
	}
	r := httptest.NewRequest("PATCH", "/api/worker-pool", bytes.NewReader(body))
	r.AddCookie(loginCloudTestAdmin(p.t, p.s.Handler(), cloudTestAdminUsername, cloudTestAdminPassword))
	r.Header.Set("X-Requested-With", "XMLHttpRequest")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	p.s.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		p.t.Fatalf("single PATCH HTTP=%d body=%s", w.Code, w.Body.String())
	}
	select {
	case err := <-done:
		if err != nil {
			p.t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		p.t.Fatal("real API reconciliation callback did not finish")
	}
	p.trace("single PATCH callback")
	if p.count("SELECT count(*) FROM worker_pool WHERE desired_workers=$1 AND enabled=$2 AND generation=$3", desired, enabled, expected+1) != 1 {
		p.t.Fatal("PATCH/CAS did not persist the exact next generation")
	}
}
func (p *poolTestPoolFixture) totals() (map[string]bool, int, int) {
	deleted := map[string]bool{}
	deleteCalls, creates := 0, 0
	for _, c := range p.calls {
		if c.Action == "delete" {
			deleteCalls++
			for _, id := range c.IDs {
				deleted[id] = true
			}
		} else {
			creates += c.Amount
		}
	}
	return deleted, deleteCalls, creates
}

// Intended regression: a single idle 10->7 request must delete exactly three
// distinct instances and never compensate for an unnecessary second deletion.
// This invariant fails against e9; it also protects the unchanged create freeze.
func TestPoolTarget7ConvergesWithoutExtraDrain(t *testing.T) {
	for _, mode := range []string{"missing_after_accepted_delete", "accepted_but_still_visible", "unknown_delete_still_visible"} {
		t.Run(mode, func(t *testing.T) {
			p := poolTestPoolNew(t)
			p.disappearOnDelete = mode == "missing_after_accepted_delete"
			p.deleteUnknown = mode == "unknown_delete_still_visible"
			p.patch7()
			deleted, calls, creates := p.totals()
			if len(deleted) != 3 || calls != 1 || creates != 0 {
				t.Fatalf("initial patch selection is not controlled: %v", p.calls)
			}
			for round := 1; round <= 4; round++ {
				if round == 1 {
					p.periodicTick()
				} else {
					p.tick(fmt.Sprintf("same-target stale callback round %d", round))
				}
			}
			deleted, calls, creates = p.totals()
			if len(deleted) != 3 {
				t.Errorf("normal scale-in over-drained: single 10->7 deleted %d distinct instances (want 3), calls=%v", len(deleted), p.calls)
			}
			if !p.deleteUnknown && calls != 1 {
				t.Errorf("accepted delete reissued under a changed batch identity: calls=%d want1", calls)
			}
			if p.deleteUnknown && calls != 1 {
				t.Errorf("uncertain delete should not bypass its 30s retry backoff with new IDs: calls=%d want1", calls)
			}
			if creates != 0 {
				t.Errorf("unnecessary compensation: created=%d want0", creates)
			}
			if p.count("SELECT count(*) FROM target_quotas") != 0 {
				t.Fatal("fixture unexpectedly involved task quota recovery")
			}
			first := p.calls[0]
			if first.ClientToken != operationKey(p.c.cfg.poolID, "delete:"+strings.Join(first.IDs, ","), 10, 0) || p.count("SELECT count(*) FROM cloud_operations WHERE generation<>10") != 0 {
				t.Fatal("old-generation callback changed the actual SDK identity", p.calls)
			}
			if p.count("SELECT count(*) FROM cloud_instances WHERE drain_started IS NOT NULL") != 3 {
				t.Error("same target expanded the persisted exit set")
			}
		})
	}
}

// Positive control: same target, exact batch retry identity, and conservative
// capacity accounting until two absence checks remain valid safety contracts.
func TestPoolDeletionSafetyAndRetryControl(t *testing.T) {
	p := poolTestPoolNew(t)
	p.tick("unchanged desired10")
	if len(p.calls) != 0 {
		t.Fatal("unchanged healthy pool wrote cloud resources", p.calls)
	}
	instances, err := p.c.describeManaged(p.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.c.syncInstances(p.ctx, 9, instances); err != nil {
		t.Fatal(err)
	}
	ids := []string{"i-worker-07", "i-worker-08", "i-worker-09"}
	for _, id := range ids {
		p.c.markDraining(p.ctx, instances[id], "fixture already authorized drain", nil)
	}
	p.deleteUnknown = true
	p.tick("explicit drain, delete result unknown")
	p.tick("repeat unknown batch before backoff")
	if len(p.calls) != 1 {
		t.Fatal("same exact delete intent bypassed backoff", p.calls)
	}
	if p.count("SELECT count(*) FROM cloud_instances WHERE release_confirmed") != 0 {
		t.Fatal("uncertain delete marked terminal release")
	}
	p.exec("UPDATE cloud_operations SET updated_at=now()-interval '31 seconds' WHERE operation='delete'")
	p.deleteUnknown = false
	p.tick("retry after backoff, same exact intent")
	if len(p.calls) != 2 || p.calls[0].ClientToken != p.calls[1].ClientToken || fmt.Sprint(p.calls[0].IDs) != fmt.Sprint(p.calls[1].IDs) {
		t.Fatal("retry changed idempotency identity", p.calls)
	}
	for _, id := range ids {
		delete(p.visible, id)
	}
	p.tick("one direct absence, occupancy still held")
	if p.created != 0 || p.count("SELECT count(*) FROM cloud_instances WHERE missing_confirmations=1 AND NOT release_confirmed") != 3 {
		t.Fatal("creation before terminal absence proof")
	}
	p.tick("two direct absences, legitimate replacement allowed")
	if p.created != 3 || p.count("SELECT count(*) FROM cloud_instances WHERE release_confirmed") != 3 {
		t.Fatal("confirmed explicit drain did not permit replacement")
	}
	p.tick("replacements visible, no duplicate create")
	if p.created != 3 {
		t.Fatal("duplicate replacement", p.calls)
	}
}
