package cloud

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	sdkerrors "github.com/aliyun/alibaba-cloud-sdk-go/sdk/errors"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
)

func TestJoinErrorsPreservesEachSafeDiagnostic(t *testing.T) {
	clientErr := sdkerrors.NewClientError(sdkerrors.JsonUnmarshalErrorCode, "fixture-private-message", errors.New("fixture-private-origin"))
	serverErr := sdkerrors.NewServerError(500, `{"Code":"InternalError","RequestId":"fixture-request-1","Message":"fixture-private-message"}`, "fixture-private-comment")
	secondServerErr := sdkerrors.NewServerError(503, `{"Code":"ServiceUnavailable","RequestId":"fixture-request-2","Message":"fixture-private-message"}`, "")
	localErr := fmt.Errorf("decode create operation fixture-local: %w", errors.New("invalid details"))
	text := joinErrors(nil, clientErr, serverErr, secondServerErr, localErr)
	for _, diagnostic := range []string{"SDK.ClientError", sdkerrors.JsonUnmarshalErrorCode, "SDK.ServerError", "InternalError", "HTTP 500", "fixture-request-1", "ServiceUnavailable", "HTTP 503", "fixture-request-2", localErr.Error()} {
		if !strings.Contains(text, diagnostic) {
			t.Fatalf("aggregate lost safe diagnostic %s", diagnostic)
		}
	}
	if strings.Contains(text, "fixture-private-") {
		t.Fatal("aggregate exposed SDK message, origin or response context")
	}
	if joinErrors(nil, nil) != "" {
		t.Fatal("nil errors should not create a warning")
	}
}

func TestBootstrapScript(t *testing.T) {
	script, err := BootstrapScript(BootstrapConfig{
		ControlURL:       "https://control.example.com",
		ControlCAPEM:     "-----BEGIN CERTIFICATE-----\ndGVzdA==\n-----END CERTIFICATE-----\n",
		AgentPackageURL:  "https://packages.example.com/scan-agent.tar.gz",
		AgentPackageHash: strings.Repeat("a", 64),
		JoinToken:        "test-join-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"sha256sum -c", "/opt/scan-agent/scan-agent", "agent-bootstrap.sh /opt/scan-agent", "AGENT_CA_FILE", "AGENT_VERSION=bundle-aaaaaaaaaaaa"} {
		if !strings.Contains(script, required) {
			t.Fatalf("bootstrap script missing %q", required)
		}
	}
	if strings.Contains(script, "test-join-token") {
		t.Fatal("bootstrap script contains the join token as plaintext")
	}
	redacted := shortError(assertError("request?AccessKeyId=secret-id&Signature=secret-signature&SecurityToken=secret-token"))
	if strings.Contains(redacted, "secret-") {
		t.Fatalf("cloud error was not redacted: %s", redacted)
	}
}

func TestRegistrationTimeoutConfig(t *testing.T) {
	t.Setenv("SCAN_CLOUD_PROVIDER", "manual")
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"", 12 * time.Minute}, {"  ", 12 * time.Minute},
		{"5m", 5 * time.Minute}, {" 30m ", 30 * time.Minute},
		{"1800s", 30 * time.Minute}, {"1h", time.Hour},
		{"4m59s", 0}, {"60m1s", 0}, {"0", 0}, {"-5m", 0},
		{"30", 0}, {"unlimited", 0}, {"999999999999999999h", 0},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("SCAN_ALI_REGISTRATION_TIMEOUT", tc.value)
			cfg, err := configFromEnv()
			if tc.want == 0 {
				if err == nil || !strings.Contains(err.Error(), "SCAN_ALI_REGISTRATION_TIMEOUT") {
					t.Fatalf("invalid timeout accepted: %v", err)
				}
				// A saved account must not erase the invalid environment setting
				// when startup validates again after restoring its credentials.
				cfg.provider = "aliyun"
				if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "SCAN_ALI_REGISTRATION_TIMEOUT") {
					t.Fatalf("account revalidation lost timeout error: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := cfg.registrationWait()
			if err != nil || got != tc.want {
				t.Fatalf("registrationWait = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

type assertError string

func (e assertError) Error() string { return string(e) }

func TestInstanceIsSpot(t *testing.T) {
	for _, tc := range []struct {
		strategy string
		legacy   bool
		want     bool
	}{
		{"SpotAsPriceGo", false, true},
		{"SpotWithPriceLimit", false, true},
		{"NoSpot", true, false},
		{"", true, true},
		{"", false, false},
		{"unknown", true, false},
	} {
		t.Run(tc.strategy+"/"+strconv.FormatBool(tc.legacy), func(t *testing.T) {
			got := instanceIsSpot(ecs.Instance{SpotStrategy: tc.strategy, IsSpot: tc.legacy})
			if got != tc.want {
				t.Fatalf("instanceIsSpot() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCloudClientsRequireHTTPS(t *testing.T) {
	e, c, v, err := newAliyunClients(config{region: "cn-hangzhou", accessKeyID: "test-id", accessKeySecret: "test-secret"})
	if err != nil {
		t.Fatal(err)
	}
	for name, scheme := range map[string]string{"ecs": e.GetConfig().Scheme, "cms": c.GetConfig().Scheme, "vpc": v.GetConfig().Scheme} {
		if scheme != "HTTPS" {
			t.Fatalf("%s configured with %s", name, scheme)
		}
	}
}

func TestParseInterruptionContent(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"object", `{"action":"delete","instanceId":"i-one"}`, "i-one"},
		{"string wrapper", `{"content":"{\"action\":\"delete\",\"instanceId\":\"i-two\"}"}`, "i-two"},
		{"array wrapper", `[{"content":{"action":"delete","instanceIds":["i-three"]}}]`, "i-three"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deleted, ids := parseInterruptionContent(tc.raw)
			if !deleted || len(ids) != 1 || ids[0] != tc.want {
				t.Fatalf("parseInterruptionContent() = %v, %v", deleted, ids)
			}
		})
	}
	instance := ecs.Instance{Tags: ecs.TagsInDescribeInstances{Tag: []ecs.Tag{{TagKey: poolTag, TagValue: "pool-real"}}}}
	if got := tagValue(instance, poolTag); got != "pool-real" {
		t.Fatalf("tagValue() = %q, want TagKey/TagValue response", got)
	}
	if got := capacityDeficit(1, 0, 3); got != 0 {
		t.Fatalf("capacityDeficit() = %d; unconfirmed instances must prevent creation", got)
	}
	want := time.Date(2026, 10, 16, 16, 7, 0, 0, time.UTC)
	if got := instanceCreatedAt(ecs.Instance{CreationTime: "2026-10-16T16:07Z"}); !got.Equal(want) {
		t.Fatalf("instanceCreatedAt() = %s, want %s", got, want)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAliyunSpotDurationFallbackAndSKURotation(t *testing.T) {
	cfg := config{
		region:          "cn-beijing",
		zone:            "cn-beijing-h",
		accessKeyID:     "test-id",
		accessKeySecret: "test-secret",
		poolID:          "pool-spot-test",
		imageID:         "ubuntu_22_04_x64",
		securityGroupID: "sg-test",
		instanceTypes:   []string{"ecs.e-c1m1.large", "ecs.u1-c1m1.large", "ecs.c6.large"},
		vswitchIDs:      []string{"vsw-a"},
		publicBandwidth: 5,
	}
	type recordedCall struct {
		token        string
		instanceType string
		spotDuration string
		spotStrategy string
		amount       string
	}
	var calls []recordedCall
	tokens := map[string]bool{}
	prevTransport := aliyunClientTransport
	aliyunClientTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		call := recordedCall{
			token:        q.Get("ClientToken"),
			instanceType: q.Get("InstanceType"),
			spotDuration: q.Get("SpotDuration"),
			spotStrategy: q.Get("SpotStrategy"),
			amount:       q.Get("Amount"),
		}
		calls = append(calls, call)
		if tokens[call.token] {
			t.Fatalf("reused ClientToken across distinct RunInstances parameters: %s", call.token)
		}
		tokens[call.token] = true
		resp := func(status int, body string) *http.Response {
			return &http.Response{
				StatusCode: status,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}
		}
		// Simulate ecs.e-c1m1.large rejecting SpotDuration=1 -> fallback SpotDuration=0 succeeds;
		// Simulate ecs.u1-c1m1.large out of stock -> fallback to ecs.c6.large (SpotDuration=1) succeeds.
		if call.instanceType == "ecs.e-c1m1.large" && call.spotDuration == "1" {
			return resp(400, `{"Code":"InvalidSpotDuration.NotSupported","RequestId":"req-sd","Message":"unsupported"}`), nil
		}
		if call.instanceType == "ecs.u1-c1m1.large" {
			return resp(403, `{"Code":"OperationDenied.NoStock","RequestId":"req-ns","Message":"no stock"}`), nil
		}
		return resp(200, fmt.Sprintf(`{"RequestId":"req-ok","InstanceIdSets":{"InstanceIdSet":["i-spot-%d"]}}`, len(calls))), nil
	})
	defer func() { aliyunClientTransport = prevTransport }()

	ecsClient, _, _, err := newAliyunClients(cfg)
	if err != nil {
		t.Fatal(err)
	}
	countsByType := map[string]int{}
	err = createInstancesLoop(context.Background(), cfg, 1, 10, 0, func(ctx context.Context, key string, opAmount int, details createDetails) (string, error) {
		req := buildRunInstancesRequest(cfg, operation{Key: key, Amount: opAmount}, details, "#!/bin/sh\necho ok\n")
		_, callErr := ecsClient.RunInstances(req)
		if callErr == nil {
			countsByType[details.InstanceType] += opAmount
			return "done", nil
		}
		var serverErr *sdkerrors.ServerError
		if errors.As(callErr, &serverErr) && serverErr.HttpStatus() > 0 && serverErr.HttpStatus() < 500 {
			return "failed", callErr
		}
		return "unknown", callErr
	})
	if err != nil {
		t.Fatalf("createInstancesLoop failed: %v", err)
	}
	totalCreated := 0
	for _, n := range countsByType {
		totalCreated += n
	}
	if totalCreated != 10 {
		t.Fatalf("created %d instances, want 10 (counts=%v)", totalCreated, countsByType)
	}
	if countsByType["ecs.e-c1m1.large"] == 0 || countsByType["ecs.c6.large"] == 0 {
		t.Fatalf("expected multi-SKU spread and NoStock fallback, got %v", countsByType)
	}
	if calls[0].spotStrategy != "SpotAsPriceGo" || calls[0].spotDuration != "1" || calls[1].instanceType != "ecs.e-c1m1.large" || calls[1].spotDuration != "0" {
		t.Fatalf("expected SpotDuration=1 then immediate fallback to SpotDuration=0 on same SKU, got calls[0..1]=%+v", calls[:2])
	}
	// Verify SpotDuration=1 unsupported memory skips repeated SpotDuration=1 failures on ecs.e-c1m1.large.
	eSpot1Calls := 0
	for _, c := range calls {
		if c.instanceType == "ecs.e-c1m1.large" && c.spotDuration == "1" {
			eSpot1Calls++
		}
	}
	if eSpot1Calls != 1 {
		t.Fatalf("expected SpotDuration=1 retried 0 extra times on unsupported SKU, got %d calls", eSpot1Calls)
	}
}
