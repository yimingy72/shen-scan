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
	server, err := control.New(ctx, u.String(), "fixture-admin", "fixture-join")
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
	call := func(requestCtx context.Context, method, path, token, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(requestCtx)
		r.Header.Set("Authorization", "Bearer "+token)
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
	check(call(ctx, "POST", accountPath+"/verify", "incorrect-admin", `{}`), 401)
	if calls.Load() != 0 {
		t.Fatal("unauthorized request called cloud API")
	}
	// Read-only checks bypass reconciliation and do not change persisted state.
	c.reconcile.Lock()
	verified := make(chan *httptest.ResponseRecorder, 1)
	go func() { verified <- call(ctx, "POST", accountPath+"/verify", "fixture-admin", `{}`) }()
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
	check(call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":0,"security_token":"fixture-token"}`), 200)
	if c.account.Revision != 1 {
		t.Fatal("first save did not advance revision")
	}
	check(call(ctx, "GET", accountPath, "fixture-admin", ""), 200)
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
	check(call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":0}`), 409)
	if calls.Load() != before {
		t.Fatal("stale revision unnecessarily called cloud API")
	}
	// An expired credential must not overwrite a previously usable account.
	respond = func(r *http.Request) (*http.Response, error) {
		response := cloudFixtureResponse(`{"Code":"InvalidSecurityToken.Expired","RequestId":"fixture-expired","Message":"fixture-secret"}`)
		response.StatusCode = 403
		return response, nil
	}
	check(call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":1,"security_token":"expired-fixture"}`), 422)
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
		check(call(requestCtx, "PUT", accountPath, "fixture-admin", `{"expected_revision":1}`), want)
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
		done <- call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":1,"name":"updated"}`)
	}()
	<-entered
	check(call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":1}`), 409)
	close(release)
	check(<-done, 200)
	check(call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":1}`), 409)
	if c.account.Revision != 2 || c.account.Name != "updated" {
		t.Fatal("concurrent saves did not preserve the successful revision")
	}
	respond = successfulCloudResponse
	if _, err = db.Exec(ctx, `UPDATE worker_pool SET enabled=true WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	// Renew an expired STS session without requiring instance release through the
	// expired credentials. Changing account/region/zone remains forbidden.
	check(call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":2,"security_token":"renewed-fixture"}`), 200)
	if c.account.Revision != 3 || c.cfg.securityToken != "renewed-fixture" {
		t.Fatal("same-account STS renewal was blocked by the running pool")
	}
	check(call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":3,"zone":"cn-hangzhou-i"}`), 422)
	respond = func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("Action") == "DescribeEndpoints" && r.URL.Query().Get("Id") == "cn-shanghai" {
			return cloudFixtureResponse(`{"Success":true,"Endpoints":{"Endpoint":[{"Endpoint":"metrics.cn-shanghai.aliyuncs.com"}]}}`), nil
		}
		if r.URL.Query().Get("Action") == "DescribeZones" {
			return cloudFixtureResponse(`{"Zones":{"Zone":[{"ZoneId":"cn-hangzhou-i"},{"ZoneId":"cn-shanghai-a"}]}}`), nil
		}
		return successfulCloudResponse(r)
	}
	check(call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":3,"zone":"cn-hangzhou-i"}`), 409)
	check(call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":3,"region":"cn-shanghai","zone":"cn-shanghai-a"}`), 409)
	respond = func(r *http.Request) (*http.Response, error) {
		if r.URL.Query().Get("Action") == "GetCallerIdentity" {
			return cloudFixtureResponse(`{"AccountId":"different-account"}`), nil
		}
		return successfulCloudResponse(r)
	}
	check(call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":3,"access_key_id":"different-id","access_key_secret":"different-secret"}`), 409)
	if c.account.Revision != 3 || c.account.AccountID != "fixture-account" || c.cfg.zone != "cn-hangzhou-h" {
		t.Fatal("scope change was accepted while the pool was enabled")
	}
	respond = successfulCloudResponse
	if _, err = db.Exec(ctx, `UPDATE worker_pool SET enabled=false WHERE singleton;
INSERT INTO cloud_instances(instance_id,provider,state,generation) VALUES('fixture-instance','aliyun','Running',0)`); err != nil {
		t.Fatal(err)
	}
	check(call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":3}`), 200)
	if c.account.Revision != 4 {
		t.Fatal("unreleased instances blocked same-account renewal")
	}
	// An environment-only account has no saved identity to prove ownership.
	c.account.AccountID = ""
	check(call(ctx, "PUT", accountPath, "fixture-admin", `{"expected_revision":4}`), 409)
	c.account.AccountID = "fixture-account"
	// Simultaneous read-only checks are independent and leave that revision alone.
	for range 2 {
		go func() { done <- call(ctx, "POST", accountPath+"/verify", "fixture-admin", `{}`) }()
	}
	for range 2 {
		check(<-done, 200)
	}
	var view struct {
		Account accountSettings `json:"account"`
	}
	w := call(ctx, "GET", accountPath, "fixture-admin", "")
	check(w, 200)
	if err = json.Unmarshal(w.Body.Bytes(), &view); err != nil || len(view.Account.Encrypted) != 0 || view.Account.Revision != 4 {
		t.Fatal("public account view exposed ciphertext or an incorrect revision")
	}
}
