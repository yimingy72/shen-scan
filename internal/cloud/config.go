package cloud

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"scanplatform/internal/control"
)

type config struct {
	provider          string
	providerMode      string // "auto", "manual", "aliyun"; "" in direct struct tests
	envParseErr       error
	accessKeyID       string
	accessKeySecret   string
	securityToken     string
	region            string
	zone              string
	imageID           string
	vswitchIDs        []string
	instanceTypes     []string
	securityGroupID   string
	poolID            string
	controlURL        string
	controlCAFile     string
	controlCAPEM      string
	agentPackageURL   string
	agentPackageHash  string
	joinToken         string
	priceLimit        *float64
	minMemoryGiB      float64
	publicBandwidth   int
	registrationLimit string
	validationFixture bool

	// Environment values (preserved so precedence env > db > auto is unambiguous).
	envRegion            string
	envZone              string
	envPoolID            string
	envControlURL        string
	envControlCAFile     string
	envAgentPackageURL   string
	envAgentPackageHash  string
	envImageID           string
	envInstanceTypes     []string
	envMinMemoryGiB      *float64
	envPublicBandwidth   *int
	envPriceLimit        *float64
	envRegistrationLimit string

	// Persisted DB overrides from cloud_provider_settings.
	dbPoolID            string
	dbControlURL        string
	dbAgentPackageURL   string
	dbAgentPackageHash  string
	customImageID       string
	customInstanceTypes []string

	// Runtime hints from control server and metadata discovery.
	downloadDir    string
	tlsCertFile    string
	detectedRegion string
	detectedZone   string
	regionSource   string
}

type runtimeResolution struct {
	PoolID                   string
	PoolIDSource             string
	ControlPublicURL         string
	ControlPublicURLSource   string
	DetectedControlPublicURL string
	ControlCAFile            string
	ControlCASource          string
	ControlCAReady           bool
	ControlCAErr             error
	AgentPackageURL          string
	AgentPackageURLSource    string
	AgentPackageSHA256       string
	AgentPackageSHA256Source string
	AgentPackageFile         string
	AgentPackageDetected     bool
	DownloadDir              string
	JoinTokenReady           bool
	RegionSource             string
}

// BootstrapConfig contains the values needed to install and register one Agent.
// JoinToken is written only to the instance's root-readable environment file.
type BootstrapConfig struct {
	ControlURL        string
	ControlCAPEM      string
	AgentPackageURL   string
	AgentPackageHash  string
	JoinToken         string
	ValidationFixture bool
}

func configFromEnv() (config, error) {
	rawProvider := strings.ToLower(strings.TrimSpace(os.Getenv("SCAN_CLOUD_PROVIDER")))
	providerMode := rawProvider
	provider := rawProvider
	switch rawProvider {
	case "", "auto":
		providerMode = "auto"
		provider = "manual"
	case "manual", "aliyun":
		providerMode = rawProvider
		provider = rawProvider
	}
	envRegion := strings.TrimSpace(os.Getenv("SCAN_ALI_REGION"))
	envZone := strings.TrimSpace(env("SCAN_ALI_ZONE_ID", os.Getenv("SCAN_ALI_ZONE")))
	envPoolID := strings.TrimSpace(os.Getenv("SCAN_POOL_ID"))
	envControlURL := strings.TrimRight(strings.TrimSpace(os.Getenv("SCAN_CONTROL_PUBLIC_URL")), "/")
	envControlCAFile := strings.TrimSpace(os.Getenv("SCAN_CONTROL_CA_FILE"))
	envAgentPackageURL := strings.TrimSpace(os.Getenv("SCAN_AGENT_PACKAGE_URL"))
	envAgentPackageHash := strings.ToLower(strings.TrimSpace(os.Getenv("SCAN_AGENT_PACKAGE_SHA256")))
	envImageID := strings.TrimSpace(os.Getenv("SCAN_ALI_IMAGE_ID"))
	envInstanceTypes := csv(os.Getenv("SCAN_ALI_INSTANCE_TYPES"))
	envRegistrationLimit := strings.TrimSpace(os.Getenv("SCAN_ALI_REGISTRATION_TIMEOUT"))

	c := config{
		provider:             provider,
		providerMode:         providerMode,
		accessKeyID:          strings.TrimSpace(os.Getenv("ALIBABA_CLOUD_ACCESS_KEY_ID")),
		accessKeySecret:      strings.TrimSpace(os.Getenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET")),
		securityToken:        strings.TrimSpace(os.Getenv("ALIBABA_CLOUD_SECURITY_TOKEN")),
		region:               envRegion,
		zone:                 envZone,
		imageID:              envImageID,
		vswitchIDs:           csv(os.Getenv("SCAN_ALI_VSWITCH_IDS")),
		instanceTypes:        append([]string(nil), envInstanceTypes...),
		securityGroupID:      strings.TrimSpace(os.Getenv("SCAN_ALI_SECURITY_GROUP_ID")),
		poolID:               envPoolID,
		controlURL:           envControlURL,
		controlCAFile:        envControlCAFile,
		agentPackageURL:      envAgentPackageURL,
		agentPackageHash:     envAgentPackageHash,
		joinToken:            os.Getenv("SCAN_JOIN_TOKEN"),
		minMemoryGiB:         defaultMinMemoryGiB,
		publicBandwidth:      defaultPublicBandwidthMbit,
		registrationLimit:    envRegistrationLimit,
		validationFixture:    parseBool(os.Getenv("SCAN_AGENT_VALIDATION_FIXTURE")),
		envRegion:            envRegion,
		envZone:              envZone,
		envPoolID:            envPoolID,
		envControlURL:        envControlURL,
		envControlCAFile:     envControlCAFile,
		envAgentPackageURL:   envAgentPackageURL,
		envAgentPackageHash:  envAgentPackageHash,
		envImageID:           envImageID,
		envInstanceTypes:     envInstanceTypes,
		envRegistrationLimit: envRegistrationLimit,
		downloadDir:          strings.TrimSpace(os.Getenv("SCAN_DOWNLOAD_DIR")),
		tlsCertFile:          strings.TrimSpace(os.Getenv("SCAN_TLS_CERT")),
	}
	if c.providerMode != "auto" && c.providerMode != "manual" && c.providerMode != "aliyun" {
		return c, fmt.Errorf("unsupported SCAN_CLOUD_PROVIDER %q", rawProvider)
	}
	if _, err := c.registrationWait(); err != nil {
		c.envParseErr = err
		return c, err
	}
	if value := strings.TrimSpace(os.Getenv("SCAN_ALI_PRICE_LIMIT")); value != "" {
		price, err := strconv.ParseFloat(value, 64)
		if err != nil || price <= 0 {
			c.envParseErr = errors.New("SCAN_ALI_PRICE_LIMIT must be a positive number")
			return c, c.envParseErr
		}
		c.priceLimit = &price
		copied := price
		c.envPriceLimit = &copied
	}
	if value := strings.TrimSpace(os.Getenv("SCAN_ALI_MIN_MEMORY_GIB")); value != "" {
		memory, err := strconv.ParseFloat(value, 64)
		if err != nil || memory < 1 || memory > 64 {
			c.envParseErr = errors.New("SCAN_ALI_MIN_MEMORY_GIB must be a number between 1 and 64")
			return c, c.envParseErr
		}
		c.minMemoryGiB = memory
		copied := memory
		c.envMinMemoryGiB = &copied
	}
	if value := strings.TrimSpace(os.Getenv("SCAN_ALI_PUBLIC_BANDWIDTH_MBIT")); value != "" {
		bandwidth, err := strconv.Atoi(value)
		if err != nil || bandwidth < 1 || bandwidth > 100 {
			c.envParseErr = errors.New("SCAN_ALI_PUBLIC_BANDWIDTH_MBIT must be an integer between 1 and 100")
			return c, c.envParseErr
		}
		c.publicBandwidth = bandwidth
		copied := bandwidth
		c.envPublicBandwidth = &copied
	}
	if c.provider == "manual" {
		return c, nil
	}
	err := c.validate()
	return c, err
}

func (c config) isManualLocked() bool {
	return c.provider == "manual" && c.providerMode != "auto"
}

func (c *config) resolveRuntime(ctx context.Context, scanner *packageScanner, origin control.RequestOrigin, probeMetadata bool) runtimeResolution {
	res := runtimeResolution{
		JoinTokenReady: c.joinToken != "" && !strings.ContainsAny(c.joinToken, "\r\n\x00"),
	}

	// 1. Region & Zone defaults (metadata only when unset and requested).
	if probeMetadata && c.region == "" && c.envRegion == "" && c.detectedRegion == "" {
		r, z := detectAliyunMetadata(ctx)
		if r != "" {
			c.detectedRegion = r
			c.detectedZone = z
			c.regionSource = "metadata"
		}
	}
	if c.region == "" {
		switch {
		case c.envRegion != "":
			c.region = c.envRegion
			c.regionSource = "env"
		case c.detectedRegion != "":
			c.region = c.detectedRegion
			c.regionSource = "metadata"
		default:
			c.region = defaultRegion
			c.regionSource = "default"
		}
	} else if c.regionSource == "" {
		if c.region == c.envRegion && c.envRegion != "" {
			c.regionSource = "env"
		} else {
			c.regionSource = "saved"
		}
	}
	if c.zone == "" || !strings.HasPrefix(c.zone, c.region+"-") {
		switch {
		case c.envZone != "" && strings.HasPrefix(c.envZone, c.region+"-"):
			c.zone = c.envZone
		case c.detectedZone != "" && strings.HasPrefix(c.detectedZone, c.region+"-"):
			c.zone = c.detectedZone
		default:
			c.zone = defaultZoneForRegion(c.region)
		}
	}
	res.RegionSource = c.regionSource

	// 2. Pool ID: env > db > existing > generated.
	switch {
	case c.envPoolID != "":
		c.poolID = c.envPoolID
		res.PoolIDSource = "env"
	case c.dbPoolID != "":
		c.poolID = c.dbPoolID
		res.PoolIDSource = "saved"
	case c.poolID != "":
		res.PoolIDSource = "auto"
	default:
		c.poolID = generatePoolID()
		res.PoolIDSource = "auto"
	}
	res.PoolID = c.poolID

	// 3. Control Public URL: env > db > request origin (HTTPS non-loopback).
	res.DetectedControlPublicURL = deriveControlPublicURL(origin)
	switch {
	case c.envControlURL != "":
		c.controlURL = c.envControlURL
		res.ControlPublicURLSource = "env"
	case c.dbControlURL != "":
		c.controlURL = c.dbControlURL
		res.ControlPublicURLSource = "saved"
	case res.DetectedControlPublicURL != "":
		c.controlURL = res.DetectedControlPublicURL
		res.ControlPublicURLSource = "auto"
	case c.controlURL != "" && c.providerMode == "":
		res.ControlPublicURLSource = "saved"
	default:
		if c.providerMode != "" {
			c.controlURL = ""
		}
		res.ControlPublicURLSource = "missing"
	}
	res.ControlPublicURL = c.controlURL

	// 4. Control CA file: env > auto probe common paths (strictly public PEM, no private key).
	if c.envControlCAFile != "" {
		caPath, caPEM, src, err := detectControlCA(c.envControlCAFile, c.downloadDir, c.tlsCertFile)
		c.controlCAFile = caPath
		c.controlCAPEM = caPEM
		res.ControlCAFile = caPath
		res.ControlCASource = src
		res.ControlCAReady = err == nil && caPEM != ""
		res.ControlCAErr = err
	} else if c.controlCAPEM != "" && c.controlCAFile == "" && c.providerMode == "" {
		res.ControlCASource = "inline"
		res.ControlCAReady = strings.Contains(c.controlCAPEM, "-----BEGIN CERTIFICATE-----") && !strings.Contains(c.controlCAPEM, "PRIVATE KEY")
	} else {
		caPath, caPEM, src, err := detectControlCA("", c.downloadDir, c.tlsCertFile)
		if err == nil && caPEM != "" {
			c.controlCAFile = caPath
			c.controlCAPEM = caPEM
			res.ControlCAFile = caPath
			res.ControlCASource = src
			res.ControlCAReady = true
		} else {
			if c.providerMode != "" {
				c.controlCAFile = ""
				c.controlCAPEM = ""
			}
			res.ControlCASource = "missing"
			res.ControlCAReady = false
			res.ControlCAErr = err
		}
	}

	// 5. Agent package URL & SHA-256: env > db > auto-scan downloadDir.
	pkg, _ := scanner.discover(c.downloadDir, c.controlURL)
	res.DownloadDir = pkg.Dir
	res.AgentPackageFile = pkg.Filename
	res.AgentPackageDetected = pkg.Found

	usingAutoPackageURL := false
	switch {
	case c.envAgentPackageURL != "":
		c.agentPackageURL = c.envAgentPackageURL
		res.AgentPackageURLSource = "env"
	case c.dbAgentPackageURL != "":
		c.agentPackageURL = c.dbAgentPackageURL
		res.AgentPackageURLSource = "saved"
	case pkg.Found && pkg.URL != "":
		c.agentPackageURL = pkg.URL
		res.AgentPackageURLSource = "auto"
		usingAutoPackageURL = true
	case c.agentPackageURL != "" && c.providerMode == "":
		res.AgentPackageURLSource = "saved"
	default:
		if c.providerMode != "" {
			c.agentPackageURL = ""
		}
		res.AgentPackageURLSource = "missing"
	}
	res.AgentPackageURL = c.agentPackageURL

	switch {
	case c.envAgentPackageHash != "":
		c.agentPackageHash = c.envAgentPackageHash
		res.AgentPackageSHA256Source = "env"
	case c.dbAgentPackageHash != "":
		c.agentPackageHash = c.dbAgentPackageHash
		res.AgentPackageSHA256Source = "saved"
	case usingAutoPackageURL && pkg.Found && pkg.SHA256 != "":
		c.agentPackageHash = pkg.SHA256
		res.AgentPackageSHA256Source = "auto"
	case !usingAutoPackageURL && c.agentPackageURL == "" && pkg.Found && pkg.SHA256 != "":
		// Package exists locally, waiting only for control_public_url to build URL.
		c.agentPackageHash = pkg.SHA256
		res.AgentPackageSHA256Source = "auto"
	case c.agentPackageHash != "" && c.providerMode == "":
		res.AgentPackageSHA256Source = "saved"
	default:
		if c.providerMode != "" {
			c.agentPackageHash = ""
		}
		res.AgentPackageSHA256Source = "missing"
	}
	res.AgentPackageSHA256 = c.agentPackageHash

	// 6. Optional instance/scheduling defaults.
	if c.minMemoryGiB <= 0 {
		c.minMemoryGiB = defaultMinMemoryGiB
	}
	if c.publicBandwidth <= 0 {
		c.publicBandwidth = defaultPublicBandwidthMbit
	}
	if c.registrationLimit == "" && c.envParseErr == nil {
		if c.envRegistrationLimit != "" {
			c.registrationLimit = c.envRegistrationLimit
		} else {
			c.registrationLimit = defaultRegistrationTimeout
		}
	}
	if c.customImageID != "" {
		c.imageID = c.customImageID
	} else if c.imageID == "" && c.envImageID != "" {
		c.imageID = c.envImageID
	}
	if len(c.customInstanceTypes) > 0 {
		c.instanceTypes = append([]string(nil), c.customInstanceTypes...)
	} else if len(c.instanceTypes) == 0 && len(c.envInstanceTypes) > 0 {
		c.instanceTypes = append([]string(nil), c.envInstanceTypes...)
	}

	return res
}

func (c *config) validate() error {
	if c.envParseErr != nil {
		return c.envParseErr
	}
	if c.provider == "manual" {
		return nil
	}
	// Revalidate after loading a stored account as well as at process startup.
	if _, err := c.registrationWait(); err != nil {
		return err
	}
	var missing []string
	for _, item := range []struct {
		name, value string
	}{
		{"ALIBABA_CLOUD_ACCESS_KEY_ID", c.accessKeyID},
		{"ALIBABA_CLOUD_ACCESS_KEY_SECRET", c.accessKeySecret},
		{"region (SCAN_ALI_REGION)", c.region},
		{"pool_id (SCAN_POOL_ID)", c.poolID},
		{"control_public_url (控制面 HTTPS 公网地址)", c.controlURL},
		{"control_ca_file (公开 CA 证书)", c.controlCAFile},
		{"agent_package_url (Agent 发布包地址)", c.agentPackageURL},
		{"agent_package_sha256 (Agent 发布包 SHA-256)", c.agentPackageHash},
		{"SCAN_JOIN_TOKEN", c.joinToken},
	} {
		if item.value == "" {
			if item.name == "control_ca_file (公开 CA 证书)" && c.controlCAPEM != "" {
				continue
			}
			missing = append(missing, item.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing Alibaba Cloud configuration: %s", strings.Join(missing, ", "))
	}
	if c.controlCAFile != "" {
		pem, err := readPublicCAPEM(c.controlCAFile)
		if err != nil {
			return fmt.Errorf("read control CA file %s: %w", c.controlCAFile, err)
		}
		c.controlCAPEM = pem
	}
	_, err := BootstrapScript(BootstrapConfig{
		ControlURL: c.controlURL, ControlCAPEM: c.controlCAPEM, AgentPackageURL: c.agentPackageURL,
		AgentPackageHash: c.agentPackageHash, JoinToken: c.joinToken, ValidationFixture: c.validationFixture,
	})
	return err
}

// The budget includes cloud-init download and tool installation, measured from
// the ECS creation time. Empty preserves the original twelve-minute default for
// direct unit tests; runtime defaults set 30m during platform startup.
func (c config) registrationWait() (time.Duration, error) {
	if c.registrationLimit == "" {
		return 12 * time.Minute, nil
	}
	wait, err := time.ParseDuration(c.registrationLimit)
	if err != nil || wait < 5*time.Minute || wait > time.Hour {
		return 0, errors.New("SCAN_ALI_REGISTRATION_TIMEOUT must be a duration between 5m and 60m")
	}
	return wait, nil
}

func (c config) readyError() error {
	var missing []string
	if c.imageID == "" {
		missing = append(missing, "系统镜像（或在资源配置页点击一键准备网络）")
	}
	if c.securityGroupID == "" {
		missing = append(missing, "安全组（请在资源配置页点击一键准备网络）")
	}
	if len(c.vswitchIDs) == 0 {
		missing = append(missing, "交换机（请在资源配置页点击一键准备网络）")
	}
	if len(c.instanceTypes) == 0 {
		missing = append(missing, "候选实例规格（或在资源配置页点击一键准备网络）")
	}
	if len(missing) > 0 {
		return fmt.Errorf("Alibaba Cloud worker resources are not configured: %s", strings.Join(missing, ", "))
	}
	return nil
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func csv(value string) []string {
	var out []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func parseBool(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// BootstrapScript returns cloud-init user data without logging or persisting its secrets.
func BootstrapScript(c BootstrapConfig) (string, error) {
	if err := validHTTPURL("SCAN_CONTROL_PUBLIC_URL", c.ControlURL, false); err != nil {
		return "", err
	}
	if err := validHTTPURL("SCAN_AGENT_PACKAGE_URL", c.AgentPackageURL, true); err != nil {
		return "", err
	}
	if len(c.AgentPackageHash) != sha256.Size*2 {
		return "", errors.New("SCAN_AGENT_PACKAGE_SHA256 must contain 64 hexadecimal characters")
	}
	if _, err := hex.DecodeString(c.AgentPackageHash); err != nil {
		return "", errors.New("SCAN_AGENT_PACKAGE_SHA256 must contain 64 hexadecimal characters")
	}
	if c.JoinToken == "" || strings.ContainsAny(c.JoinToken, "\r\n\x00") {
		return "", errors.New("SCAN_JOIN_TOKEN must be non-empty and single-line")
	}
	if !strings.Contains(c.ControlCAPEM, "-----BEGIN CERTIFICATE-----") {
		return "", errors.New("SCAN_CONTROL_CA_FILE must contain a PEM certificate")
	}
	if strings.Contains(c.ControlCAPEM, "PRIVATE KEY") {
		return "", errors.New("SCAN_CONTROL_CA_FILE must not contain a private key")
	}
	encode := func(value string) string { return base64.StdEncoding.EncodeToString([]byte(value)) }
	fixture := "false"
	if c.ValidationFixture {
		fixture = "true"
	}
	script := `#!/bin/sh
set -eu
umask 077
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT
package_url=$(printf '%s' '` + encode(c.AgentPackageURL) + `' | base64 -d)
printf '%s' '` + encode(c.ControlCAPEM) + `' | base64 -d > "$tmp_dir/control-ca.crt"
curl --cacert "$tmp_dir/control-ca.crt" -fsSL --retry 4 --retry-connrefused "$package_url" -o "$tmp_dir/scan-agent.tar.gz"
printf '%s  %s\n' '` + c.AgentPackageHash + `' "$tmp_dir/scan-agent.tar.gz" | sha256sum -c -
install -d -m 0755 /opt/scan-agent
tar -xzf "$tmp_dir/scan-agent.tar.gz" -C /opt/scan-agent
if [ ! -x /opt/scan-agent/scan-agent ] && [ -x /opt/scan-agent/agent ]; then
  ln -sf agent /opt/scan-agent/scan-agent
fi
test -x /opt/scan-agent/scan-agent
test -x /opt/scan-agent/agent-bootstrap.sh
test -s /opt/scan-agent/ca.crt
control_url=$(printf '%s' '` + encode(c.ControlURL) + `' | base64 -d)
join_token=$(printf '%s' '` + encode(c.JoinToken) + `' | base64 -d)
{
  printf 'AGENT_CONTROL_URL=%s\n' "$control_url"
  printf 'SCAN_JOIN_TOKEN=%s\n' "$join_token"
  printf 'AGENT_CA_FILE=/opt/scan-agent/ca.crt\n'
  printf 'AGENT_VALIDATION_FIXTURE=` + fixture + `\n'
  printf 'AGENT_VERSION=bundle-` + c.AgentPackageHash[:12] + `\n'
} > /opt/scan-agent/agent.env
chmod 0600 /opt/scan-agent/agent.env
/opt/scan-agent/agent-bootstrap.sh /opt/scan-agent
`
	if len(script) > 32<<10 {
		return "", errors.New("generated Alibaba Cloud user data exceeds 32 KiB")
	}
	return script, nil
}

func validHTTPURL(name, value string, requireTLS bool) error {
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("%s must be an absolute HTTP(S) URL", name)
	}
	if requireTLS && u.Scheme != "https" {
		return fmt.Errorf("%s must use HTTPS", name)
	}
	return nil
}
