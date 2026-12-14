package cloud

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"github.com/jackc/pgx/v5/pgxpool"

	"scanplatform/internal/control"
)

// Use the real reconcile/SDK/database path; all cloud requests terminate in a
// local transport, so this test cannot create or delete actual ECS resources.
func TestRegistrationTimeoutReconcile(t *testing.T) {
	databaseURL := os.Getenv("CONTROL_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CONTROL_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "registration_test_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	u, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	t.Setenv("SCAN_ADMIN_USERNAME", cloudTestAdminUsername)
	t.Setenv("SCAN_ADMIN_PASSWORD", cloudTestAdminPassword)
	server, err := control.New(ctx, u.String(), "fixture-join")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	db, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(ctx, cloudSchema); err != nil {
		t.Fatal(err)
	}
	cfg := fixtureAccount()
	cfg.poolID = "fixture-registration-pool"
	ec, cm, vp, err := newAliyunClients(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := controller{cfg: cfg, db: db, server: server, ecs: ec, cms: cm, vpc: vp}
	for _, tc := range []struct {
		name, timeout, reason string
		age                   time.Duration
		enabled               bool
		desired               int
	}{
		{"default_before_deadline", "", "", 11 * time.Minute, true, 1},
		{"default_expired", "", "worker failed to register", 13 * time.Minute, true, 1},
		{"extended_keeps_slow_boot", "30m", "", 13 * time.Minute, true, 1},
		{"extended_expired", "30m", "worker failed to register", 31 * time.Minute, true, 1},
		{"disabled_before_deadline", "30m", "worker pool disabled", time.Minute, false, 1},
		{"scaled_in_before_deadline", "30m", "worker pool scale in", time.Minute, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := db.Exec(ctx, "TRUNCATE cloud_instances, cloud_operations"); err != nil {
				t.Fatal(err)
			}
			c.cfg.registrationLimit = tc.timeout
			instance := ecs.Instance{
				InstanceId: "i-fixture", Status: "Running", CreationTime: time.Now().UTC().Add(-tc.age).Format(time.RFC3339),
				Tags: ecs.TagsInDescribeInstances{Tag: []ecs.Tag{{TagKey: poolTag, TagValue: cfg.poolID}}},
			}
			body, err := json.Marshal(map[string]any{"Instances": map[string]any{"Instance": []ecs.Instance{instance}}})
			if err != nil {
				t.Fatal(err)
			}
			deletes := 0
			transport := cloudFixtureTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Query().Get("Action") {
				case "DescribeInstances":
					return cloudFixtureResponse(string(body)), nil
				case "DeleteInstances":
					deletes++
					if r.URL.Query().Get("InstanceId.1") != instance.InstanceId {
						t.Error("delete did not preserve instance identity")
					}
					return cloudFixtureResponse(`{"RequestId":"fixture-delete"}`), nil
				default:
					return successfulCloudResponse(r)
				}
			})
			useCloudFixture(t, transport)
			ec.SetTransport(transport)
			cm.SetTransport(transport)
			vp.SetTransport(transport)
			if err := c.reconcileAliyun(ctx, control.Pool{Enabled: tc.enabled, DesiredWorkers: tc.desired, Generation: 1}); err != nil {
				t.Fatal(err)
			}
			var reason, creationTime, poolError string
			if err := db.QueryRow(ctx, `SELECT COALESCE(details->>'drain_reason',''), details->>'creation_time' FROM cloud_instances WHERE instance_id=$1`, instance.InstanceId).Scan(&reason, &creationTime); err != nil {
				t.Fatal(err)
			}
			if err := db.QueryRow(ctx, `SELECT error FROM worker_pool WHERE singleton`).Scan(&poolError); err != nil {
				t.Fatal(err)
			}
			if reason != tc.reason || (deletes == 1) != (tc.reason != "") || deletes > 1 || poolError != "" {
				t.Fatalf("reason=%q, deletes=%d, pool error=%q; want reason=%q", reason, deletes, poolError, tc.reason)
			}
			if creationTime != instance.CreationTime {
				t.Fatal("reconcile changed the real ECS creation time")
			}
		})
	}
}
