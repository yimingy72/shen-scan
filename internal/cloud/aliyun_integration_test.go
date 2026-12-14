package cloud

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"scanplatform/internal/control"
)

// Exercise the real SDK parser and retry -> aggregate -> database -> admin API
// path. Every HTTP request is intercepted; no cloud resource can be created.
func TestCreateRetryWarningsDoNotExposeSDKResponses(t *testing.T) {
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
	schema := "cloud_retry_test_" + strconv.FormatInt(time.Now().UnixNano(), 10)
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
	cfg.securityToken = "FIXTURETOKEN-PREFIX-" + strings.Repeat("z", 200) + "-VISIBLE-SUFFIX"
	cfg.poolID = "fixture-retry-pool"
	cfg.controlURL = "https://control.example.com"
	cfg.controlCAPEM = "-----BEGIN CERTIFICATE-----\ndGVzdA==\n-----END CERTIFICATE-----\n"
	cfg.agentPackageURL = "https://packages.example.com/fixture.tar.gz"
	cfg.agentPackageHash = strings.Repeat("a", 64)
	cfg.joinToken = "fixture-join-only"
	ec, cm, vp, err := newAliyunClients(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := controller{cfg: cfg, db: db, server: server, ecs: ec, cms: cm, vpc: vp}
	serverBody, _ := json.Marshal(map[string]string{
		"Code": "InternalError", "RequestId": "fixture-retry-request",
		"Message": "fixture-private-message " + cfg.securityToken,
	})
	type failure struct {
		key, body   string
		status      int // Zero means invalid local operation details, no SDK call.
		diagnostics []string
	}
	failures := []failure{
		{"fixture-prefix", `{"InstanceIdSets":` + cfg.securityToken + `}`, 200, []string{"SDK.ClientError", "SDK.JsonUnmarshalError"}},
		{"fixture-suffix", `{"error":"rejected SecurityToken=` + cfg.securityToken, 200, []string{"SDK.ClientError", "SDK.JsonUnmarshalError"}},
		{"fixture-server", string(serverBody), 500, []string{"SDK.ServerError", "InternalError", "HTTP 500", "fixture-retry-request"}},
		{"fixture-local", "", 0, []string{"decode create operation fixture-local", "cannot unmarshal string"}},
	}
	for _, tc := range []struct {
		name     string
		failures []failure
	}{
		{"client_prefix", failures[:1]},
		{"client_suffix", failures[1:2]},
		{"server_message_cookie", failures[2:3]},
		{"multiple_SDK_and_local_errors", failures},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := db.Exec(ctx, "DELETE FROM cloud_operations"); err != nil {
				t.Fatal(err)
			}
			byKey := map[string]failure{}
			for _, f := range tc.failures {
				details := `{"instance_type":"fixture-type","vswitch_id":"fixture-vswitch"}`
				if f.status == 0 {
					details = `"invalid fixture details"`
				} else {
					byKey[f.key] = f
				}
				if _, err := db.Exec(ctx, `INSERT INTO cloud_operations(idempotency_key,provider,pool_id,operation,state,generation,amount,details)
					VALUES($1,'aliyun',$2,'create','prepared',1,1,$3)`, f.key, cfg.poolID, details); err != nil {
					t.Fatal(err)
				}
			}
			runCalls := 0
			transport := cloudFixtureTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Query().Get("Action") {
				case "DescribeInstances":
					return cloudFixtureResponse(`{"Instances":{"Instance":[]}}`), nil
				case "RunInstances":
					runCalls++
					f, ok := byKey[r.URL.Query().Get("ClientToken")]
					if !ok {
						t.Error("RunInstances did not reuse a pending operation's idempotency key")
					}
					response := cloudFixtureResponse(f.body)
					response.StatusCode = f.status
					response.Header.Set("Set-Cookie", "fixture-private-cookie")
					return response, nil
				default:
					return successfulCloudResponse(r)
				}
			})
			useCloudFixture(t, transport)
			ec.SetTransport(transport)
			cm.SetTransport(transport)
			vp.SetTransport(transport)
			assertSafe := func(name, value string) {
				t.Helper()
				for _, fragment := range []string{cfg.securityToken, "FIXTURETOKEN", "PREFIX", "SUFFIX", strings.Repeat("z", 10), "fixture-private-"} {
					if strings.Contains(value, fragment) {
						t.Errorf("%s exposed synthetic credential, message or cookie content", name)
					}
				}
			}
			assertDiagnostics := func(name, value string, diagnostics []string) {
				t.Helper()
				for _, diagnostic := range diagnostics {
					if !strings.Contains(value, diagnostic) {
						t.Errorf("%s lost safe diagnostic %s", name, diagnostic)
					}
				}
			}
			for round, phase := range []string{"prepared", "cooldown", "eligible_retry"} {
				if round == 2 {
					if _, err := db.Exec(ctx, "UPDATE cloud_operations SET updated_at=now()-interval '31 seconds' WHERE state='unknown'"); err != nil {
						t.Fatal(err)
					}
				}
				pool := control.Pool{Enabled: true, DesiredWorkers: len(tc.failures), Generation: 1}
				if err := c.reconcileAliyun(ctx, pool); err != nil {
					t.Fatal(err)
				}
				wantCalls := len(byKey)
				if round == 2 {
					wantCalls *= 2
				}
				if runCalls != wantCalls {
					t.Fatalf("%s: mock RunInstances calls=%d, want %d", phase, runCalls, wantCalls)
				}
				persisted, err := c.loadPool(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if persisted.StartingWorkers != len(tc.failures) {
					t.Fatal("pending operations stopped reserving capacity")
				}
				assertSafe("pool warning", persisted.Error)
				for _, f := range tc.failures {
					var state, operationError string
					if err := db.QueryRow(ctx, "SELECT state,error FROM cloud_operations WHERE idempotency_key=$1", f.key).Scan(&state, &operationError); err != nil {
						t.Fatal(err)
					}
					wantState := "unknown"
					if f.status == 0 {
						wantState = "prepared"
					} else {
						assertDiagnostics("operation error", operationError, f.diagnostics)
					}
					if state != wantState {
						t.Errorf("%s: operation state=%s, want %s", f.key, state, wantState)
					}
					assertSafe("operation error", operationError)
					if round != 1 || f.status == 0 {
						assertDiagnostics("pool warning", persisted.Error, f.diagnostics)
						if f.status != 0 {
							assertDiagnostics("pool warning", persisted.Error, []string{"retry create operation " + f.key})
						}
					}
				}
				adminCookie := loginCloudTestAdmin(t, server.Handler(), cloudTestAdminUsername, cloudTestAdminPassword)
				r := httptest.NewRequest("GET", "/api/worker-pool", nil)
				r.AddCookie(adminCookie)
				w := httptest.NewRecorder()
				server.Handler().ServeHTTP(w, r)
				if w.Code != http.StatusOK {
					t.Fatalf("pool API status=%d", w.Code)
				}
				assertSafe("pool API", w.Body.String())
				t.Logf("%s: mock_calls=%d reserved_capacity=%d diagnostics_checked=true", phase, runCalls, persisted.StartingWorkers)
			}
		})
	}
}
