package cloud

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"scanplatform/internal/control"
)

const (
	cloudTestAdminUsername = "admin"
	cloudTestAdminPassword = "cloud-fixture-admin-pass-123"
)

func loginCloudTestAdmin(t *testing.T, handler http.Handler, username, password string) *http.Cookie {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(string(body)))
	req.RemoteAddr = "198.51.100.10:12345"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cloud test login = %d %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "shen_session" {
			return c
		}
	}
	t.Fatal("cloud test login missing shen_session cookie")
	return nil
}

func TestCloudAccountAPI(t *testing.T) {
	databaseURL := os.Getenv("CONTROL_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CONTROL_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	adminDB, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer adminDB.Close()
	schema := "cloud_account_test_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if _, err = adminDB.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	defer adminDB.Exec(ctx, `DROP SCHEMA `+schema+` CASCADE`)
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
	t.Setenv("SCAN_CREDENTIAL_KEY_FILE", filepath.Join(t.TempDir(), "credentials.key"))
	c := &controller{cfg: fixtureAccount(), db: db, server: server}
	server.SetPoolProvider("aliyun", c.configured, c.Reconcile)
	server.SetCloudAdmin(c.adminSettings)
	handler := server.Handler()
	adminCookie := loginCloudTestAdmin(t, handler, cloudTestAdminUsername, cloudTestAdminPassword)
	call := func(requestCtx context.Context, method, path string, cookie *http.Cookie, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(requestCtx)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		r.Header.Set("X-Requested-With", "XMLHttpRequest")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	check := func(w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status {
			t.Fatalf("API status = %d, want %d", w.Code, status)
		}
		for _, secret := range []string{"fixture-id", "fixture-secret", "fixture-token", "renewed-fixture", "different-secret"} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatal("API exposed fixture credentials")
			}
		}
	}
	var calls atomic.Int32
	respond := successfulCloudResponse
	useCloudFixture(t, func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return respond(r)
	})
	const accountPath = "/api/cloud/aliyun"
	check(call(ctx, "POST", accountPath+"/verify", nil, `{}`), 401)
	if calls.Load() != 0 {
		t.Fatal("unauthorized request called cloud API")
	}
	// Read-only checks bypass reconciliation and do not change persisted state.
	c.reconcile.Lock()
	verified := make(chan *httptest.ResponseRecorder, 1)
	go func() { verified <- call(ctx, "POST", accountPath+"/verify", adminCookie, `{}`) }()
	select {
	case w := <-verified:
		c.reconcile.Unlock()
		check(w, 200)
	case <-time.After(time.Second):
		c.reconcile.Unlock()
		<-verified
		t.Fatal("read-only verification blocked on reconciliation")
	}
	if c.account.Revision != 0 || c.account.VerifiedAt != nil {
		t.Fatal("test connection mutated the saved account")
	}
	check(call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":0,"security_token":"fixture-token"}`), 200)
	if c.account.Revision != 1 {
		t.Fatal("first save did not advance revision")
	}
	check(call(ctx, "GET", accountPath, adminCookie, ""), 200)
	var raw []byte
	if err = db.QueryRow(ctx, `SELECT settings FROM cloud_account_settings WHERE provider='aliyun'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "fixture-secret") || strings.Contains(string(raw), "fixture-token") {
		t.Fatal("database stored plaintext credentials")
	}
	restored := config{accessKeyID: "ignored-environment-id"}
	account, saved, err := loadAccount(ctx, db, &restored)
	if err != nil || !saved || account.Revision != 1 || restored.accessKeyID != c.cfg.accessKeyID || restored.accessKeySecret != c.cfg.accessKeySecret || restored.securityToken != "fixture-token" {
		t.Fatalf("saved credentials did not survive reload: %v", err)
	}
	before := calls.Load()
	check(call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":0}`), 409)
	if calls.Load() != before {
		t.Fatal("stale revision unnecessarily called cloud API")
	}
	// An expired credential must not overwrite a previously usable account.
	respond = func(r *http.Request) (*http.Response, error) {
		response := cloudFixtureResponse(`{"Code":"InvalidSecurityToken.Expired","RequestId":"fixture-expired","Message":"fixture-secret"}`)
		response.StatusCode = 403
		return response, nil
	}
	check(call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":1,"security_token":"expired-fixture"}`), 422)
	if c.account.Revision != 1 || c.cfg.securityToken != "fixture-token" {
		t.Fatal("failed verification changed in-memory account")
	}
	// A client cancellation or deadline stops the SDK before any save transaction.
	for _, deadline := range []bool{false, true} {
		requestCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
		respond = func(r *http.Request) (*http.Response, error) {
			if !deadline {
				cancel()
			}
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		want := 408
		if deadline {
			want = 504
		}
		check(call(requestCtx, "PUT", accountPath, adminCookie, `{"expected_revision":1}`), want)
		cancel()
	}
	var unchanged []byte
	if err = db.QueryRow(ctx, `SELECT settings FROM cloud_account_settings WHERE provider='aliyun'`).Scan(&unchanged); err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(unchanged) || c.account.Revision != 1 {
		t.Fatal("failed/cancelled save changed persisted account")
	}
	// Two saves of one revision cannot overwrite each other. Busy calls fail
	// promptly, and a later duplicate is rejected by the revision fence.
	entered, release := make(chan struct{}), make(chan struct{})
	respond = func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("Action") == "GetCallerIdentity" {
			close(entered)
			<-release
		}
		return successfulCloudResponse(r)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":1,"name":"updated"}`)
	}()
	<-entered
	check(call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":1}`), 409)
	close(release)
	check(<-done, 200)
	check(call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":1}`), 409)
	if c.account.Revision != 2 || c.account.Name != "updated" {
		t.Fatal("concurrent saves did not preserve the successful revision")
	}
	respond = successfulCloudResponse
	if _, err = db.Exec(ctx, `UPDATE worker_pool SET enabled=true WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	// Renew an expired STS session without requiring instance release through the
	// expired credentials. Changing account/region/zone remains forbidden.
	check(call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":2,"security_token":"renewed-fixture"}`), 200)
	if c.account.Revision != 3 || c.cfg.securityToken != "renewed-fixture" {
		t.Fatal("same-account STS renewal was blocked by the running pool")
	}
	check(call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":3,"zone":"cn-hangzhou-i"}`), 422)
	respond = func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("Action") == "DescribeEndpoints" && r.URL.Query().Get("Id") == "cn-shanghai" {
			return cloudFixtureResponse(`{"Success":true,"Endpoints":{"Endpoint":[{"Endpoint":"metrics.cn-shanghai.aliyuncs.com"}]}}`), nil
		}
		if r.URL.Query().Get("Action") == "DescribeZones" {
			return cloudFixtureResponse(`{"Zones":{"Zone":[{"ZoneId":"cn-hangzhou-i"},{"ZoneId":"cn-shanghai-a"}]}}`), nil
		}
		return successfulCloudResponse(r)
	}
	check(call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":3,"zone":"cn-hangzhou-i"}`), 409)
	check(call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":3,"region":"cn-shanghai","zone":"cn-shanghai-a"}`), 409)
	respond = func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("Action") == "GetCallerIdentity" {
			return cloudFixtureResponse(`{"AccountId":"different-account"}`), nil
		}
		return successfulCloudResponse(r)
	}
	check(call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":3,"access_key_id":"different-id","access_key_secret":"different-secret"}`), 409)
	if c.account.Revision != 3 || c.account.AccountID != "fixture-account" || c.cfg.zone != "cn-hangzhou-h" {
		t.Fatal("scope change was accepted while the pool was enabled")
	}
	respond = successfulCloudResponse
	if _, err = db.Exec(ctx, `UPDATE worker_pool SET enabled=false WHERE singleton;
INSERT INTO cloud_instances(instance_id,provider,state,generation) VALUES('fixture-instance','aliyun','Running',0)`); err != nil {
		t.Fatal(err)
	}
	check(call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":3}`), 200)
	if c.account.Revision != 4 {
		t.Fatal("unreleased instances blocked same-account renewal")
	}
	// An environment-only account has no saved identity to prove ownership.
	c.account.AccountID = ""
	check(call(ctx, "PUT", accountPath, adminCookie, `{"expected_revision":4}`), 409)
	c.account.AccountID = "fixture-account"
	// Simultaneous read-only checks are independent and leave that revision alone.
	for range 2 {
		go func() { done <- call(ctx, "POST", accountPath+"/verify", adminCookie, `{}`) }()
	}
	for range 2 {
		check(<-done, 200)
	}
	var view struct {
		Account accountSettings `json:"account"`
	}
	w := call(ctx, "GET", accountPath, adminCookie, "")
	check(w, 200)
	if err = json.Unmarshal(w.Body.Bytes(), &view); err != nil || len(view.Account.Encrypted) != 0 || view.Account.Revision != 4 {
		t.Fatal("public account view exposed ciphertext or an incorrect revision")
	}
}

func TestZeroEnvAliyunDirectSetupAndCustomOverrides(t *testing.T) {
	databaseURL := os.Getenv("CONTROL_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("CONTROL_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	adminDB, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer adminDB.Close()
	schema := "cloud_zero_env_test_" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if _, err = adminDB.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	defer adminDB.Exec(ctx, `DROP SCHEMA `+schema+` CASCADE`)
	u, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()

	tempDir := t.TempDir()
	downloadsDir := filepath.Join(tempDir, "downloads")
	if err := os.MkdirAll(downloadsDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(downloadsDir, "shen-scan-ca.crt"), []byte(testPublicCAPEM), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(downloadsDir, "scan-agent-linux-amd64.tar.gz"), []byte("zero-env-agent-pkg"), 0644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SCAN_CLOUD_PROVIDER", "")
	t.Setenv("SCAN_CLOUD_SKIP_METADATA", "1")
	t.Setenv("SCAN_ALI_REGION", "")
	t.Setenv("SCAN_ALI_ZONE_ID", "")
	t.Setenv("SCAN_POOL_ID", "")
	t.Setenv("SCAN_CONTROL_PUBLIC_URL", "")
	t.Setenv("SCAN_CONTROL_CA_FILE", "")
	t.Setenv("SCAN_AGENT_PACKAGE_URL", "")
	t.Setenv("SCAN_AGENT_PACKAGE_SHA256", "")
	t.Setenv("SCAN_JOIN_TOKEN", "fixture-join")
	t.Setenv("SCAN_CREDENTIAL_KEY_FILE", filepath.Join(tempDir, "credentials.key"))
	t.Setenv("SCAN_ADMIN_USERNAME", cloudTestAdminUsername)
	t.Setenv("SCAN_ADMIN_PASSWORD", cloudTestAdminPassword)

	server, err := control.New(ctx, u.String(), "fixture-join")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.SetRuntimeHints(control.RuntimeHints{DownloadDir: downloadsDir})

	closeCloud, err := Start(ctx, u.String(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer closeCloud()

	useCloudFixture(t, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Query().Get("Action") {
		case "DescribeEndpoints":
			return cloudFixtureResponse(`{"Success":true,"Endpoints":{"Endpoint":[{"Endpoint":"metrics.cn-beijing.aliyuncs.com"}]}}`), nil
		case "DescribeZones":
			return cloudFixtureResponse(`{"Zones":{"Zone":[{"ZoneId":"cn-beijing-h"}]}}`), nil
		case "DescribeVpcs":
			return cloudFixtureResponse(`{"Vpcs":{"Vpc":[{"VpcId":"vpc-zero","CidrBlock":"10.77.0.0/16","Status":"Available","Tags":{"Tag":[{"Key":"scan-platform-pool","Value":"` + r.URL.Query().Get("Tag.1.Value") + `"}]}}]}}`), nil
		case "DescribeVSwitches":
			return cloudFixtureResponse(`{"VSwitches":{"VSwitch":[{"VSwitchId":"vsw-zero","CidrBlock":"10.77.1.0/24","ZoneId":"cn-beijing-h","Tags":{"Tag":[{"Key":"scan-platform-pool","Value":"` + r.URL.Query().Get("Tag.1.Value") + `"}]}}]}}`), nil
		case "DescribeSecurityGroups":
			return cloudFixtureResponse(`{"SecurityGroups":{"SecurityGroup":[{"SecurityGroupId":"sg-zero","Tags":{"Tag":[{"Key":"scan-platform-pool","Value":"` + r.URL.Query().Get("Tag.1.Value") + `"}]}}]}}`), nil
		case "DescribeImages", "DescribeAvailableResource":
			t.Errorf("Setup unexpectedly called auto-discovery %s despite custom image/types", r.URL.Query().Get("Action"))
			return cloudFixtureResponse(`{}`), nil
		default:
			return successfulCloudResponse(r)
		}
	})

	handler := server.Handler()
	adminCookie := loginCloudTestAdmin(t, handler, cloudTestAdminUsername, cloudTestAdminPassword)
	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "47.99.9.9:8443"
		r.Header.Set("X-Forwarded-Proto", "https")
		r.AddCookie(adminCookie)
		r.Header.Set("X-Requested-With", "XMLHttpRequest")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	// 1. Fresh zero-env startup starts in manual mode (auto unlocked).
	w := doReq("GET", "/api/cloud/aliyun", "")
	if w.Code != 200 {
		t.Fatalf("GET /api/cloud/aliyun = %d %s", w.Code, w.Body.String())
	}
	var initial map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &initial); err != nil {
		t.Fatal(err)
	}
	if initial["provider"] != "manual" || initial["provider_mode"] != "auto" || initial["manual_locked"] != false {
		t.Fatalf("unexpected initial state: %+v", initial)
	}
	initialPoolID := initial["runtime"].(map[string]any)["pool_id"].(string)
	if !strings.HasPrefix(initialPoolID, "shen-scan-pool-") {
		t.Fatalf("expected auto pool_id, got %q", initialPoolID)
	}

	// 2. Direct AK/SK login + custom image & instance types without any cloud env vars.
	w = doReq("PUT", "/api/cloud/aliyun", `{"access_key_id":"ak-zero","access_key_secret":"sk-zero","expected_revision":0,"image_id":"m-custom-ubuntu","instance_types":"ecs.c6.xlarge, ecs.g6.xlarge","public_bandwidth_mbit":20,"registration_timeout":"25m"}`)
	if w.Code != 200 {
		t.Fatalf("zero-env PUT /api/cloud/aliyun = %d %s", w.Code, w.Body.String())
	}

	// 3. Setup preserves custom image_id and instance_types and marks pool ready.
	w = doReq("POST", "/api/worker-pool/setup-cloud", `{}`)
	if w.Code != 200 {
		t.Fatalf("POST /api/worker-pool/setup-cloud = %d %s", w.Code, w.Body.String())
	}
	var setupResp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &setupResp); err != nil {
		t.Fatal(err)
	}
	if setupResp["image_id"] != "m-custom-ubuntu" || setupResp["custom_image"] != true || setupResp["custom_instance_types"] != true {
		t.Fatalf("Setup did not preserve custom overrides: %+v", setupResp)
	}

	// 4. Disable switches back to manual cleanly.
	w = doReq("DELETE", "/api/cloud/aliyun", "")
	if w.Code != 200 {
		t.Fatalf("DELETE /api/cloud/aliyun = %d %s", w.Code, w.Body.String())
	}
	w = doReq("GET", "/api/cloud/aliyun", "")
	if !strings.Contains(w.Body.String(), `"provider":"manual"`) {
		t.Fatalf("expected manual provider after DELETE, got %s", w.Body.String())
	}
}
