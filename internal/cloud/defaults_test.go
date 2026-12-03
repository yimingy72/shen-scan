package cloud

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scanplatform/internal/control"
)

const testPublicCAPEM = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtest\n-----END CERTIFICATE-----\n"

func TestProviderAutoModeAndManualLock(t *testing.T) {
	t.Run("unset defaults to auto unlocked", func(t *testing.T) {
		t.Setenv("SCAN_CLOUD_PROVIDER", "")
		cfg, err := configFromEnv()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.providerMode != "auto" || cfg.provider != "manual" || cfg.isManualLocked() {
			t.Fatalf("got mode=%q provider=%q locked=%v; want auto/manual/false", cfg.providerMode, cfg.provider, cfg.isManualLocked())
		}
	})

	t.Run("explicit auto is unlocked", func(t *testing.T) {
		t.Setenv("SCAN_CLOUD_PROVIDER", "auto")
		cfg, err := configFromEnv()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.providerMode != "auto" || cfg.isManualLocked() {
			t.Fatalf("explicit auto should not be locked")
		}
	})

	t.Run("explicit manual is locked", func(t *testing.T) {
		t.Setenv("SCAN_CLOUD_PROVIDER", "manual")
		cfg, err := configFromEnv()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !cfg.isManualLocked() {
			t.Fatalf("explicit manual should be locked")
		}
	})

	t.Run("auto mode allows verify without env gate", func(t *testing.T) {
		useCloudFixture(t, func(r *http.Request) (*http.Response, error) {
			switch r.URL.Query().Get("Action") {
			case "DescribeEndpoints":
				return cloudFixtureResponse(`{"Success":true,"Endpoints":{"Endpoint":[{"Endpoint":"metrics.cn-beijing.aliyuncs.com"}]}}`), nil
			case "DescribeZones":
				return cloudFixtureResponse(`{"Zones":{"Zone":[{"ZoneId":"cn-beijing-h"}]}}`), nil
			default:
				return successfulCloudResponse(r)
			}
		})
		t.Setenv("SCAN_CLOUD_PROVIDER", "")
		t.Setenv("SCAN_CLOUD_SKIP_METADATA", "1")
		cfg, err := configFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		c := controller{cfg: cfg}
		w := httptest.NewRecorder()
		body := `{"access_key_id":"ak-zero-env","access_key_secret":"sk-zero-env"}`
		c.adminSettings(w, httptest.NewRequest(http.MethodPost, "/api/cloud/aliyun/verify", strings.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("zero-env verify status = %d, body = %s; want 200", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"verified":true`) {
			t.Fatalf("unexpected verify body: %s", w.Body.String())
		}
	})
}

func TestMetadataAutoDetectionAndFallback(t *testing.T) {
	t.Setenv("SCAN_CLOUD_SKIP_METADATA", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest/meta-data/region-id":
			_, _ = w.Write([]byte("cn-shanghai"))
		case "/latest/meta-data/zone-id":
			_, _ = w.Write([]byte("cn-shanghai-b"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	prev := metadataBaseURL
	metadataBaseURL = srv.URL
	t.Cleanup(func() { metadataBaseURL = prev })

	r, z := detectAliyunMetadata(context.Background())
	if r != "cn-shanghai" || z != "cn-shanghai-b" {
		t.Fatalf("detectAliyunMetadata = (%q, %q), want (cn-shanghai, cn-shanghai-b)", r, z)
	}

	// Slow server must respect <= 400ms timeout and return empty.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(time.Second):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	metadataBaseURL = slow.URL
	start := time.Now()
	r, z = detectAliyunMetadata(context.Background())
	elapsed := time.Since(start)
	if r != "" || z != "" {
		t.Fatalf("slow metadata should return empty, got (%q, %q)", r, z)
	}
	if elapsed > 700*time.Millisecond {
		t.Fatalf("metadata probe took too long: %v", elapsed)
	}
}

func TestDeriveControlPublicURL(t *testing.T) {
	cases := []struct {
		name   string
		origin control.RequestOrigin
		want   string
	}{
		{"direct tls public ip", control.RequestOrigin{Host: "47.99.1.2:8443", TLS: true}, "https://47.99.1.2:8443"},
		{"forwarded https domain", control.RequestOrigin{Host: "127.0.0.1:8080", ForwardedProto: "https", ForwardedHost: "scan.example.com"}, "https://scan.example.com"},
		{"plaintext http rejected", control.RequestOrigin{Host: "47.99.1.2:8080", TLS: false}, ""},
		{"loopback ipv4 rejected", control.RequestOrigin{Host: "127.0.0.1:8443", TLS: true}, ""},
		{"loopback ipv6 rejected", control.RequestOrigin{Host: "[::1]:8443", TLS: true}, ""},
		{"localhost rejected", control.RequestOrigin{Host: "localhost:8443", TLS: true}, ""},
		{"unspecified rejected", control.RequestOrigin{Host: "0.0.0.0:8443", TLS: true}, ""},
		{"malformed host rejected", control.RequestOrigin{Host: "evil.com/path", TLS: true}, ""},
		{"query in host rejected", control.RequestOrigin{Host: "scan.example.com?x=1", TLS: true}, ""},
		{"fragment in host rejected", control.RequestOrigin{Host: "scan.example.com#frag", TLS: true}, ""},
		{"port zero rejected", control.RequestOrigin{Host: "scan.example.com:0", TLS: true}, ""},
		{"port over 65535 rejected", control.RequestOrigin{Host: "scan.example.com:65536", TLS: true}, ""},
		{"non-numeric port rejected", control.RequestOrigin{Host: "scan.example.com:abc", TLS: true}, ""},
		{"trailing colon rejected", control.RequestOrigin{Host: "scan.example.com:", TLS: true}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := deriveControlPublicURL(tc.origin); got != tc.want {
				t.Fatalf("deriveControlPublicURL() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDetectControlCARejectsPrivateKey(t *testing.T) {
	dir := t.TempDir()
	badPath := filepath.Join(dir, "ca.crt")
	badContent := testPublicCAPEM + "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n"
	if err := os.WriteFile(badPath, []byte(badContent), 0600); err != nil {
		t.Fatal(err)
	}
	// Explicit env file with private key must error.
	if _, _, _, err := detectControlCA(badPath, dir, ""); err == nil {
		t.Fatal("expected error when CA file contains PRIVATE KEY")
	}
	// Auto-probing skips files with PRIVATE KEY and falls back to valid TLS cert.
	goodPath := filepath.Join(dir, "server.crt")
	if err := os.WriteFile(goodPath, []byte(testPublicCAPEM), 0644); err != nil {
		t.Fatal(err)
	}
	caPath, pem, src, err := detectControlCA("", dir, goodPath)
	if err != nil || caPath != goodPath || src != "auto" || !strings.Contains(pem, "BEGIN CERTIFICATE") {
		t.Fatalf("detectControlCA fallback = (%q, %q, %v)", caPath, src, err)
	}
	// BootstrapScript also rejects private keys in CA PEM.
	_, err = BootstrapScript(BootstrapConfig{
		ControlURL:       "https://47.99.1.2:8443",
		ControlCAPEM:     badContent,
		AgentPackageURL:  "https://47.99.1.2:8443/downloads/scan-agent-linux-amd64.tar.gz",
		AgentPackageHash: strings.Repeat("a", 64),
		JoinToken:        "join-token",
	})
	if err == nil || !strings.Contains(err.Error(), "private key") {
		t.Fatalf("BootstrapScript accepted CA with private key: %v", err)
	}
}

func TestAgentPackageAutoDiscoveryAndCacheRefresh(t *testing.T) {
	dir := t.TempDir()
	scanner := newPackageScanner()

	// Fallback to newest scan-agent-*.tar.gz when canonical name absent.
	oldFile := filepath.Join(dir, "scan-agent-v1.tar.gz")
	newFile := filepath.Join(dir, "scan-agent-v2.tar.gz")
	if err := os.WriteFile(oldFile, []byte("old-bundle"), 0644); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	_ = os.Chtimes(oldFile, past, past)
	if err := os.WriteFile(newFile, []byte("new-bundle"), 0644); err != nil {
		t.Fatal(err)
	}
	pkg, err := scanner.discover(dir, "https://scan.example.com:8443")
	if err != nil || !pkg.Found || pkg.Filename != "scan-agent-v2.tar.gz" {
		t.Fatalf("discover newest fallback = %+v, %v", pkg, err)
	}
	sumNew := sha256.Sum256([]byte("new-bundle"))
	if pkg.SHA256 != hex.EncodeToString(sumNew[:]) || pkg.URL != "https://scan.example.com:8443/downloads/scan-agent-v2.tar.gz" {
		t.Fatalf("unexpected pkg hash/url: %+v", pkg)
	}

	// Canonical scan-agent-linux-amd64.tar.gz takes priority.
	canon := filepath.Join(dir, "scan-agent-linux-amd64.tar.gz")
	if err := os.WriteFile(canon, []byte("canonical-v1"), 0644); err != nil {
		t.Fatal(err)
	}
	pkg1, err := scanner.discover(dir, "https://scan.example.com:8443")
	if err != nil || !pkg1.Found || pkg1.Filename != "scan-agent-linux-amd64.tar.gz" {
		t.Fatalf("canonical discover = %+v, %v", pkg1, err)
	}
	sum1 := sha256.Sum256([]byte("canonical-v1"))
	if pkg1.SHA256 != hex.EncodeToString(sum1[:]) {
		t.Fatalf("canonical hash mismatch: %s", pkg1.SHA256)
	}

	// Replacing the file updates the cached SHA-256 automatically.
	if err := os.WriteFile(canon, []byte("canonical-v2-upgraded"), 0644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(canon, future, future)
	pkg2, err := scanner.discover(dir, "https://scan.example.com:8443")
	if err != nil {
		t.Fatal(err)
	}
	sum2 := sha256.Sum256([]byte("canonical-v2-upgraded"))
	if pkg2.SHA256 != hex.EncodeToString(sum2[:]) || pkg2.SHA256 == pkg1.SHA256 {
		t.Fatalf("cache did not refresh hash after upgrade: got %s want %s", pkg2.SHA256, hex.EncodeToString(sum2[:]))
	}
}

func TestResolveRuntimeZeroEnvAndPrecedence(t *testing.T) {
	dir := t.TempDir()
	downloads := filepath.Join(dir, "downloads")
	if err := os.MkdirAll(downloads, 0755); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(downloads, "shen-scan-ca.crt")
	if err := os.WriteFile(caPath, []byte(testPublicCAPEM), 0644); err != nil {
		t.Fatal(err)
	}
	pkgPath := filepath.Join(downloads, "scan-agent-linux-amd64.tar.gz")
	if err := os.WriteFile(pkgPath, []byte("agent-tar-payload"), 0644); err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.Sum256([]byte("agent-tar-payload"))

	t.Setenv("SCAN_CLOUD_PROVIDER", "")
	t.Setenv("SCAN_CLOUD_SKIP_METADATA", "1")
	t.Setenv("SCAN_ALI_REGION", "")
	t.Setenv("SCAN_ALI_ZONE_ID", "")
	t.Setenv("SCAN_POOL_ID", "")
	t.Setenv("SCAN_CONTROL_PUBLIC_URL", "")
	t.Setenv("SCAN_CONTROL_CA_FILE", "")
	t.Setenv("SCAN_AGENT_PACKAGE_URL", "")
	t.Setenv("SCAN_AGENT_PACKAGE_SHA256", "")
	t.Setenv("SCAN_JOIN_TOKEN", "zero-env-join-token")

	cfg, err := configFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.downloadDir = downloads
	cfg.provider = "aliyun"
	cfg.accessKeyID = "ak-test"
	cfg.accessKeySecret = "sk-test"

	origin := control.RequestOrigin{Host: "47.99.8.8:8443", TLS: true}
	res := cfg.resolveRuntime(context.Background(), newPackageScanner(), origin, false)
	if cfg.region != "cn-beijing" || cfg.zone != "cn-beijing-h" {
		t.Fatalf("default region/zone = %s/%s, want cn-beijing/cn-beijing-h", cfg.region, cfg.zone)
	}
	if !strings.HasPrefix(cfg.poolID, "shen-scan-pool-") {
		t.Fatalf("auto poolID = %q", cfg.poolID)
	}
	if cfg.controlURL != "https://47.99.8.8:8443" || res.ControlPublicURLSource != "auto" {
		t.Fatalf("controlURL = %q (%s)", cfg.controlURL, res.ControlPublicURLSource)
	}
	if cfg.controlCAFile != caPath || !res.ControlCAReady {
		t.Fatalf("controlCAFile = %q ready=%v", cfg.controlCAFile, res.ControlCAReady)
	}
	if cfg.agentPackageURL != "https://47.99.8.8:8443/downloads/scan-agent-linux-amd64.tar.gz" || cfg.agentPackageHash != hex.EncodeToString(wantHash[:]) {
		t.Fatalf("agent package = %q / %q", cfg.agentPackageURL, cfg.agentPackageHash)
	}
	if cfg.registrationLimit != "30m" {
		t.Fatalf("default runtime registrationLimit = %q, want 30m", cfg.registrationLimit)
	}
	if err := cfg.validate(); err != nil {
		t.Fatalf("zero-env resolved config should pass validate(): %v", err)
	}

	// Custom external agent_package_url must NOT silently inherit local file's SHA-256.
	cfg.dbAgentPackageURL = "https://cdn.example.com/custom-agent.tar.gz"
	cfg.dbAgentPackageHash = ""
	res2 := cfg.resolveRuntime(context.Background(), newPackageScanner(), origin, false)
	if res2.AgentPackageSHA256 != "" || res2.AgentPackageSHA256Source != "missing" {
		t.Fatalf("custom package URL inherited local SHA256: %+v", res2)
	}
}

func TestOptionalResourceInputsAndCustomPreservation(t *testing.T) {
	cfg := config{
		provider:        "aliyun",
		providerMode:    "auto",
		region:          "cn-beijing",
		zone:            "cn-beijing-h",
		accessKeyID:     "ak-1",
		accessKeySecret: "sk-1",
		imageID:         "ubuntu_22_04_x64_auto",
		instanceTypes:   []string{"ecs.c6.large"},
		minMemoryGiB:    2,
		publicBandwidth: 10,
	}

	// 1. Saving bandwidth while image_id="" and customImageID=="" must NOT erase auto-discovered imageID.
	var req accountRequest
	if err := json.Unmarshal([]byte(`{"image_id":"","instance_types":"","public_bandwidth_mbit":20,"min_memory_gib":4,"price_limit":0.25,"registration_timeout":"25m"}`), &req); err != nil {
		t.Fatal(err)
	}
	if err := applyAccountInput(&cfg, req); err != nil {
		t.Fatalf("applyAccountInput failed: %v", err)
	}
	if cfg.imageID != "ubuntu_22_04_x64_auto" {
		t.Fatalf("auto-discovered imageID was wiped: %q", cfg.imageID)
	}
	if len(cfg.instanceTypes) != 1 || cfg.instanceTypes[0] != "ecs.c6.large" {
		t.Fatalf("auto-discovered instanceTypes was wiped: %v", cfg.instanceTypes)
	}
	if cfg.publicBandwidth != 20 || cfg.minMemoryGiB != 4 || cfg.priceLimit == nil || *cfg.priceLimit != 0.25 || cfg.registrationLimit != "25m" {
		t.Fatalf("scheduling options not applied: bw=%d mem=%v price=%v reg=%s", cfg.publicBandwidth, cfg.minMemoryGiB, cfg.priceLimit, cfg.registrationLimit)
	}

	// 2. Setting custom image_id and comma-separated instance_types overrides and persists.
	var reqCustom accountRequest
	if err := json.Unmarshal([]byte(`{"image_id":"m-custom-image-001","instance_types":"ecs.g6.xlarge, ecs.c6.xlarge, ecs.g6.xlarge","price_limit":null}`), &reqCustom); err != nil {
		t.Fatal(err)
	}
	if err := applyAccountInput(&cfg, reqCustom); err != nil {
		t.Fatalf("custom override failed: %v", err)
	}
	if cfg.customImageID != "m-custom-image-001" || cfg.imageID != "m-custom-image-001" {
		t.Fatalf("custom image not set: custom=%q eff=%q", cfg.customImageID, cfg.imageID)
	}
	if len(cfg.customInstanceTypes) != 2 || cfg.customInstanceTypes[0] != "ecs.g6.xlarge" || cfg.customInstanceTypes[1] != "ecs.c6.xlarge" {
		t.Fatalf("custom instance types not deduplicated/set: %v", cfg.customInstanceTypes)
	}
	if cfg.priceLimit != nil {
		t.Fatalf("null price_limit did not clear price limit")
	}

	// 3. Clearing custom image_id resets customImageID and imageID so Setup re-discovers Ubuntu.
	var reqClear accountRequest
	if err := json.Unmarshal([]byte(`{"image_id":"","instance_types":[]}`), &reqClear); err != nil {
		t.Fatal(err)
	}
	if err := applyAccountInput(&cfg, reqClear); err != nil {
		t.Fatal(err)
	}
	if cfg.customImageID != "" || cfg.imageID != "" || len(cfg.customInstanceTypes) != 0 || len(cfg.instanceTypes) != 0 {
		t.Fatalf("clearing custom overrides failed: img=%q/%q types=%v/%v", cfg.customImageID, cfg.imageID, cfg.customInstanceTypes, cfg.instanceTypes)
	}

	// 4. Invalid values rejected.
	for _, bad := range []string{
		`{"image_id":"bad image with space"}`,
		`{"instance_types":["bad/spec"]}`,
		`{"min_memory_gib":0.5}`,
		`{"public_bandwidth_mbit":101}`,
		`{"price_limit":-1}`,
		`{"registration_timeout":"2m"}`,
		`{"agent_package_url":"http://insecure.example.com/a.tar.gz"}`,
		`{"agent_package_sha256":"not-64-hex"}`,
		`{"pool_id":"bad pool!"}`,
	} {
		var r accountRequest
		if err := json.Unmarshal([]byte(bad), &r); err != nil {
			t.Fatalf("unmarshal %s: %v", bad, err)
		}
		copied := cfg
		if err := applyAccountInput(&copied, r); err == nil {
			t.Fatalf("expected validation error for %s", bad)
		}
	}
}

func TestGetCloudSettingsReportsDefaultsAndRuntime(t *testing.T) {
	dir := t.TempDir()
	downloads := filepath.Join(dir, "downloads")
	if err := os.MkdirAll(downloads, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(downloads, "shen-scan-ca.crt"), []byte(testPublicCAPEM), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(downloads, "scan-agent-linux-amd64.tar.gz"), []byte("bundle"), 0644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("SCAN_CLOUD_PROVIDER", "")
	t.Setenv("SCAN_CLOUD_SKIP_METADATA", "1")
	t.Setenv("SCAN_JOIN_TOKEN", "join-ok")
	cfg, err := configFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.downloadDir = downloads

	c := controller{cfg: cfg, pkgScanner: newPackageScanner()}
	req := httptest.NewRequest(http.MethodGet, "/api/cloud/aliyun", nil)
	req.Host = "47.99.2.3:8443"
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	c.adminSettings(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/cloud/aliyun status=%d body=%s", w.Code, w.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["provider_mode"] != "auto" || payload["manual_locked"] != false {
		t.Fatalf("unexpected provider metadata: %v", payload)
	}
	rt := payload["runtime"].(map[string]any)
	if rt["detected_control_public_url"] != "https://47.99.2.3:8443" || rt["agent_package_detected"] != true || rt["control_ca_ready"] != true {
		t.Fatalf("unexpected runtime clues: %+v", rt)
	}
	opts := payload["options"].(map[string]any)
	if opts["registration_timeout"] != "30m" || opts["min_memory_gib"] != float64(2) || opts["public_bandwidth_mbit"] != float64(10) {
		t.Fatalf("unexpected default options: %+v", opts)
	}
}

func TestStoredSettingsRoundTripAndScopeReset(t *testing.T) {
	price := 0.35
	prev := providerSettings{
		Region:        "cn-beijing",
		Zone:          "cn-beijing-h",
		VPCID:         "vpc-old",
		VSwitchIDs:    []string{"vsw-old"},
		SecurityGroup: "sg-old",
		ImageID:       "ubuntu-old",
		InstanceTypes: []string{"ecs.c6.large"},
		PoolID:        "shen-scan-pool-12345678",
	}
	cfg := config{
		provider:            "aliyun",
		providerMode:        "auto",
		region:              "cn-shanghai",
		zone:                "cn-shanghai-a",
		dbPoolID:            "shen-scan-pool-12345678",
		poolID:              "shen-scan-pool-12345678",
		dbControlURL:        "https://scan.example.com:8443",
		controlURL:          "https://scan.example.com:8443",
		customImageID:       "m-custom-shanghai",
		imageID:             "m-custom-shanghai",
		customInstanceTypes: []string{"ecs.g6.xlarge"},
		instanceTypes:       []string{"ecs.g6.xlarge"},
		minMemoryGiB:        4,
		publicBandwidth:     25,
		priceLimit:          &price,
		registrationLimit:   "20m",
	}
	// Reset network when region changes, but preserve pool_id, control_public_url, custom options.
	saved := buildProviderSettings(prev, cfg, "acct-123", true)
	if saved.VPCID != "" || len(saved.VSwitchIDs) != 0 || saved.SecurityGroup != "" {
		t.Fatalf("expected network resources reset on scope change: %+v", saved)
	}
	if saved.PoolID != "shen-scan-pool-12345678" || saved.ControlPublicURL != "https://scan.example.com:8443" {
		t.Fatalf("lost pool_id or control_public_url across scope reset: %+v", saved)
	}
	if saved.CustomImageID != "m-custom-shanghai" || len(saved.CustomInstanceTypes) != 1 || saved.CustomInstanceTypes[0] != "ecs.g6.xlarge" {
		t.Fatalf("lost custom image/types: %+v", saved)
	}

	var restored config
	restored.region = "cn-shanghai"
	applyStoredSettings(saved, &restored)
	if restored.dbPoolID != "shen-scan-pool-12345678" || restored.dbControlURL != "https://scan.example.com:8443" {
		t.Fatalf("applyStoredSettings did not restore pool/url: %+v", restored)
	}
	if restored.customImageID != "m-custom-shanghai" || restored.imageID != "m-custom-shanghai" {
		t.Fatalf("applyStoredSettings did not restore custom image: %+v", restored)
	}
	if len(restored.customInstanceTypes) != 1 || restored.customInstanceTypes[0] != "ecs.g6.xlarge" {
		t.Fatalf("applyStoredSettings did not restore custom instance types: %+v", restored)
	}
	if restored.minMemoryGiB != 4 || restored.publicBandwidth != 25 || restored.priceLimit == nil || *restored.priceLimit != 0.35 || restored.registrationLimit != "20m" {
		t.Fatalf("applyStoredSettings did not restore scheduling params: %+v", restored)
	}
}

func TestTryLockReconcileBoundedWait(t *testing.T) {
	var c controller
	c.reconcile.Lock()
	go func() {
		time.Sleep(25 * time.Millisecond)
		c.reconcile.Unlock()
	}()
	if !c.tryLockReconcile(context.Background(), 120*time.Millisecond) {
		t.Fatal("tryLockReconcile did not acquire lock after brief contention")
	}
	c.reconcile.Unlock()

	// Context cancellation aborts wait promptly.
	c.reconcile.Lock()
	defer c.reconcile.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if c.tryLockReconcile(ctx, time.Second) {
		t.Fatal("tryLockReconcile unexpectedly acquired held lock")
	}
	if elapsed := time.Since(start); elapsed > 150*time.Millisecond {
		t.Fatalf("tryLockReconcile ignored context cancellation: %v", elapsed)
	}
}
