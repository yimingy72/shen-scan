package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	sdkerrors "github.com/aliyun/alibaba-cloud-sdk-go/sdk/errors"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/cms"
)

func TestManualModeCannotEnableCloudFromStoredSettings(t *testing.T) {
	c := controller{cfg: config{provider: "manual"}}
	w := httptest.NewRecorder()
	c.adminSettings(w, httptest.NewRequest("PUT", "/api/cloud/aliyun", strings.NewReader(`{}`)))
	if w.Code != 409 {
		t.Fatalf("manual mode allowed cloud reconfiguration: %d", w.Code)
	}
}

func TestAccountSaveDoesNotQueueBehindReconcile(t *testing.T) {
	c := controller{cfg: config{provider: "aliyun"}}
	c.reconcile.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.adminSettings(w, httptest.NewRequest("PUT", "/api/cloud/aliyun", strings.NewReader(`{}`)).WithContext(ctx))
	}()
	select {
	case <-done:
		c.reconcile.Unlock()
		if w.Code != http.StatusConflict {
			t.Fatalf("busy save status = %d, want 409", w.Code)
		}
	case <-time.After(200 * time.Millisecond):
		cancel()
		c.reconcile.Unlock()
		<-done
		t.Fatal("save queued behind cloud reconciliation instead of returning a retryable conflict")
	}
}

func TestAccountErrorRedactsBeforeTruncating(t *testing.T) {
	cfg := config{accessKeySecret: "CREDENTIAL-must-not-leak-at-truncation-boundary"}
	got := safeAccountError(errors.New(strings.Repeat("x", 990)+cfg.accessKeySecret), cfg).Error()
	if strings.Contains(got, "CREDENTIAL") {
		t.Fatal("truncation exposed a credential prefix")
	}
}

type cloudFixtureTransport func(*http.Request) (*http.Response, error)

func (f cloudFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func cloudFixtureResponse(body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

func fixtureAccount() config {
	return config{provider: "aliyun", region: "cn-hangzhou", zone: "cn-hangzhou-h", accessKeyID: "fixture-id", accessKeySecret: "fixture-secret"}
}

// All SDK requests in these tests terminate here; no cloud credentials or
// resources are used. Tests replacing the default transport must stay serial.
func useCloudFixture(t *testing.T, respond func(*http.Request) (*http.Response, error)) {
	t.Helper()
	previous := http.DefaultTransport
	previousClient := aliyunClientTransport
	transport := cloudFixtureTransport(respond)
	http.DefaultTransport = transport
	aliyunClientTransport = transport
	t.Cleanup(func() {
		http.DefaultTransport = previous
		aliyunClientTransport = previousClient
	})
}

func successfulCloudResponse(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		return nil, errors.New("verification attempted plaintext HTTP")
	}
	switch r.URL.Query().Get("Action") {
	case "DescribeEndpoints":
		// CMS SDK may discover its endpoint before falling back to its local map.
		return cloudFixtureResponse(`{"Success":false}`), nil
	case "GetCallerIdentity":
		return cloudFixtureResponse(`{"AccountId":"fixture-account","RequestId":"fixture-request"}`), nil
	case "DescribeZones":
		return cloudFixtureResponse(`{"Zones":{"Zone":[{"ZoneId":"cn-hangzhou-h"}]}}`), nil
	case "DescribeVpcs":
		return cloudFixtureResponse(`{"Vpcs":{"Vpc":[]}}`), nil
	case "DescribeSystemEventAttribute":
		return cloudFixtureResponse(`{"Success":"true","Code":"200","SystemEvents":{"SystemEvent":[]}}`), nil
	default:
		return nil, errors.New("unexpected cloud action in verification")
	}
}

func TestAliyunVerificationResponses(t *testing.T) {
	for _, tc := range []struct {
		name, action, body, wantError string
		status, calls                 int
		token                         string
	}{
		{name: "access key success", calls: 4},
		{name: "STS success", calls: 4, token: "fixture-token+/="},
		{name: "expired STS", action: "GetCallerIdentity", body: `{"Code":"InvalidSecurityToken.Expired","RequestId":"fixture-expired","Message":"fixture-secret"}`, status: 403, calls: 1, wantError: "InvalidSecurityToken.Expired", token: "expired-token"},
		{name: "invalid key", action: "GetCallerIdentity", body: `{"Code":"InvalidAccessKeyId.NotFound","RequestId":"fixture-invalid"}`, status: 403, calls: 1, wantError: "InvalidAccessKeyId.NotFound"},
		{name: "wrong secret", action: "GetCallerIdentity", body: `{"Code":"SignatureDoesNotMatch","RequestId":"fixture-signature","Message":"fixture-secret"}`, status: 403, calls: 1, wantError: "SignatureDoesNotMatch"},
		{name: "ECS denied", action: "DescribeZones", body: `{"Code":"Forbidden","RequestId":"fixture-ecs"}`, status: 403, calls: 2, wantError: "ECS 查询失败"},
		{name: "VPC denied", action: "DescribeVpcs", body: `{"Code":"Forbidden","RequestId":"fixture-vpc"}`, status: 403, calls: 3, wantError: "VPC 查询失败"},
		{name: "CMS denied with HTTP 200", action: "DescribeSystemEventAttribute", body: `{"Success":"false","Code":"Forbidden","RequestId":"fixture-cms","Message":"fixture-secret"}`, calls: 4, wantError: "Forbidden"},
		{name: "missing CMS success", action: "DescribeSystemEventAttribute", body: `{}`, calls: 4, wantError: "系统事件查询未成功"},
		{name: "missing identity", action: "GetCallerIdentity", body: `{}`, calls: 1, wantError: "未返回账号 ID"},
		{name: "wrong zone", action: "DescribeZones", body: `{"Zones":{"Zone":[]}}`, calls: 2, wantError: "没有指定的可用区"},
		{name: "transient service error", action: "DescribeVpcs", body: `{"Code":"InternalError","RequestId":"fixture-retry"}`, status: 503, calls: 3, wantError: "InternalError"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			useCloudFixture(t, func(r *http.Request) (*http.Response, error) {
				if r.URL.Query().Get("Action") != "DescribeEndpoints" {
					calls++
				}
				if r.URL.Query().Get("SecurityToken") != tc.token || r.URL.Query().Get("Signature") == "" {
					t.Error("SDK did not sign with the supplied credential type")
				}
				if r.URL.Query().Get("Action") == tc.action {
					response := cloudFixtureResponse(tc.body)
					if tc.status != 0 {
						response.StatusCode = tc.status
					}
					response.Header.Set("Set-Cookie", "fixture-session=do-not-expose")
					return response, nil
				}
				return successfulCloudResponse(r)
			})
			cfg := fixtureAccount()
			cfg.securityToken = tc.token
			id, err := verifyAliyun(context.Background(), cfg)
			if tc.wantError == "" {
				if err != nil || id != "fixture-account" {
					t.Fatalf("verification failed: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) || id != "" {
				t.Fatalf("verification result: id=%q err=%v", id, err)
			}
			if err != nil && (strings.Contains(err.Error(), "fixture-secret") || strings.Contains(err.Error(), "do-not-expose")) {
				t.Fatal("SDK error leaked credentials or response cookies")
			}
			if calls != tc.calls {
				t.Fatalf("verification calls = %d, want %d; failures must not be retried automatically", calls, tc.calls)
			}
		})
	}
}

func TestAliyunVerificationCancellation(t *testing.T) {
	for _, stage := range []string{"GetCallerIdentity", "DescribeZones", "DescribeVpcs", "DescribeEndpoints", "DescribeSystemEventAttribute"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			useCloudFixture(t, func(r *http.Request) (*http.Response, error) {
				if r.URL.Query().Get("Action") != stage {
					return successfulCloudResponse(r)
				}
				cancel()
				select {
				case <-r.Context().Done():
					return nil, r.Context().Err()
				case <-time.After(time.Second):
					t.Error("request cancellation did not reach SDK transport")
					return nil, errors.New("fixture cancellation timeout")
				}
			})
			if _, err := verifyAliyun(ctx, fixtureAccount()); !errors.Is(err, context.Canceled) {
				t.Fatalf("verification cancellation = %v", err)
			}
		})
	}
}

func TestVerificationTransportBodyCancellation(t *testing.T) {
	// SDK reads response bodies after RoundTrip returns.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := &http.Client{Transport: accountVerificationTransport{ctx: ctx, base: http.DefaultTransport}, Timeout: time.Second}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	_, err = io.ReadAll(response.Body)
	response.Body.Close()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("body read continued after cancellation: %v", err)
	}
}

func TestVerificationTransportPreservesClientTimeout(t *testing.T) {
	transport := accountVerificationTransport{ctx: context.Background(), base: cloudFixtureTransport(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	client := &http.Client{Transport: transport, Timeout: 20 * time.Millisecond}
	_, err := client.Get("https://fixture.invalid")
	var timeoutErr interface{ Timeout() bool }
	if !errors.As(err, &timeoutErr) || !timeoutErr.Timeout() {
		t.Fatalf("SDK/client timeout was lost: %v", err)
	}
}

func TestVerificationRedactsEncodedCredentials(t *testing.T) {
	cfg := fixtureAccount()
	cfg.securityToken = "fixture-token+/="
	err := safeAccountError(errors.New("network error "+url.QueryEscape(cfg.securityToken)), cfg)
	if strings.Contains(err.Error(), "fixture-token") {
		t.Fatal("URL-encoded token leaked")
	}
}

func TestMalformedSDKResponsesDoNotExposeCredentialFragments(t *testing.T) {
	cfg := fixtureAccount()
	cfg.securityToken = "REVIEWTOKEN-PREFIX-" + strings.Repeat("t", 200) + "-VISIBLE-SUFFIX"
	for _, body := range []struct{ name, text string }{
		{"unquoted prefix", `{"AccountId":` + cfg.securityToken + `}`},
		{"truncated suffix", `{"error":"rejected SecurityToken=` + cfg.securityToken},
	} {
		for action, stage := range map[string]string{
			"GetCallerIdentity": "账号身份验证失败", "DescribeZones": "ECS 查询失败",
			"DescribeVpcs": "VPC 查询失败", "DescribeSystemEventAttribute": "系统事件查询失败",
		} {
			t.Run(body.name+"/"+action, func(t *testing.T) {
				useCloudFixture(t, func(r *http.Request) (*http.Response, error) {
					if r.URL.Query().Get("Action") == action {
						return cloudFixtureResponse(body.text), nil
					}
					return successfulCloudResponse(r)
				})
				c := controller{cfg: cfg}
				w := httptest.NewRecorder()
				// Empty input revalidates credentials known only to the server.
				c.adminSettings(w, httptest.NewRequest("POST", "/api/cloud/aliyun/verify", strings.NewReader(`{}`)))
				if w.Code != 422 {
					t.Fatalf("malformed SDK response returned HTTP %d", w.Code)
				}
				assertSafeSDKClientError(t, w.Body.String(), cfg.securityToken)
				if !strings.Contains(w.Body.String(), stage) {
					t.Fatal("verification error lost its stage")
				}
			})
		}
		t.Run(body.name+"/background CMS", func(t *testing.T) {
			client, err := cms.NewClientWithStsToken(cfg.region, cfg.accessKeyID, cfg.accessKeySecret, cfg.securityToken)
			if err != nil {
				t.Fatal(err)
			}
			client.SetTransport(cloudFixtureTransport(func(r *http.Request) (*http.Response, error) {
				return cloudFixtureResponse(body.text), nil
			}))
			c := controller{cms: client}
			err = c.pollInterruptionEvents(context.Background(), nil)
			var clientErr *sdkerrors.ClientError
			if !errors.As(err, &clientErr) || clientErr.ErrorCode() != sdkerrors.JsonUnmarshalErrorCode {
				t.Fatal("fixture did not exercise the SDK JSON parser")
			}
			// Match the scheduler's warning formatting, including wrapped errors.
			warning := joinErrors(fmt.Errorf("poll interruption events: %s", shortError(fmt.Errorf("CMS: %w", err))))
			assertSafeSDKClientError(t, warning, cfg.securityToken)
			assertSafeSDKClientError(t, safeAccountError(err, cfg).Error(), cfg.securityToken)
			if !strings.Contains(warning, "poll interruption events") {
				t.Fatal("pool warning lost its operation")
			}
		})
	}
}

func assertSafeSDKClientError(t *testing.T, text, token string) {
	t.Helper()
	for _, fragment := range []string{token, "REVIEW", "PREFIX", "SUFFIX", strings.Repeat("t", 10)} {
		if strings.Contains(text, fragment) {
			t.Fatal("SDK error exposed a credential value or fragment")
		}
	}
	if !strings.Contains(text, "SDK.ClientError") || !strings.Contains(text, sdkerrors.JsonUnmarshalErrorCode) {
		t.Fatal("SDK error lost its safe type or code")
	}
}

func TestCloudServerErrorKeepsSafeDiagnostics(t *testing.T) {
	client, err := cms.NewClientWithAccessKey("cn-hangzhou", "fixture-id", "fixture-secret")
	if err != nil {
		t.Fatal(err)
	}
	client.SetTransport(cloudFixtureTransport(func(r *http.Request) (*http.Response, error) {
		response := cloudFixtureResponse(`{"Code":"Forbidden","RequestId":"fixture-request","Message":"sensitive-fragment"}`)
		response.StatusCode = 403
		response.Header.Set("Set-Cookie", "sensitive-cookie")
		return response, nil
	}))
	c := controller{cms: client}
	err = c.pollInterruptionEvents(context.Background(), nil)
	text := shortError(fmt.Errorf("CMS: %w", err))
	for _, diagnostic := range []string{"SDK.ServerError", "Forbidden", "403", "fixture-request"} {
		if !strings.Contains(text, diagnostic) {
			t.Fatalf("cloud error lost safe diagnostic %s", diagnostic)
		}
	}
	if strings.Contains(text, "sensitive-") {
		t.Fatal("cloud error exposed a server response message or cookie")
	}
}

func TestSystemEventBusinessFailure(t *testing.T) {
	client, err := cms.NewClientWithAccessKey("cn-hangzhou", "fixture-id", "fixture-secret")
	if err != nil {
		t.Fatal(err)
	}
	client.SetTransport(cloudFixtureTransport(func(r *http.Request) (*http.Response, error) {
		return cloudFixtureResponse(`{"Success":"false","Code":"Forbidden","RequestId":"fixture-request","Message":"denied"}`), nil
	}))
	c := controller{cms: client}
	err = c.pollInterruptionEvents(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "Forbidden") || !strings.Contains(err.Error(), "fixture-request") {
		t.Fatalf("business failure must preserve diagnostic code and request ID: %v", err)
	}
}

func TestCredentialStorageAndRedaction(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	v := accountCredentials{"test-id-123456", "test-secret-abcdefghijkl", "token-value"}
	encrypted, err := sealCredentials(key, v)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted, []byte(v.Secret)) {
		t.Fatal("stored plaintext secret")
	}
	recovered, err := openCredentials(key, encrypted)
	if err != nil || recovered != v {
		t.Fatalf("credential round trip: %v", err)
	}
	encrypted[len(encrypted)-1] ^= 1
	if _, err = openCredentials(key, encrypted); err == nil {
		t.Fatal("accepted modified ciphertext")
	}
	cfg := config{accessKeyID: v.ID, accessKeySecret: v.Secret, securityToken: v.Token, region: "cn-hangzhou", zone: "cn-hangzhou-h"}
	if err := applyAccountInput(&cfg, accountRequest{AccessKeyID: "another-id"}); err == nil {
		t.Fatal("accepted new ID with old secret")
	}
	if err := applyAccountInput(&cfg, accountRequest{Region: "https://example.com"}); err == nil {
		t.Fatal("accepted invalid region")
	}
	raw, _ := json.Marshal(map[string]any{"error": safeAccountError(errors.New(v.ID+v.Secret+v.Token), cfg).Error(), "masked": maskedKey(v.ID)})
	if bytes.Contains(raw, []byte(v.Secret)) || bytes.Contains(raw, []byte(v.ID)) || bytes.Contains(raw, []byte(v.Token)) {
		t.Fatal("credentials leaked in response")
	}
}
