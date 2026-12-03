package cloud

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"scanplatform/internal/control"
)

const (
	defaultRegion              = "cn-beijing"
	defaultZone                = "cn-beijing-h"
	defaultMinMemoryGiB        = 2.0
	defaultPublicBandwidthMbit = 10
	defaultRegistrationTimeout = "30m"
	metadataTimeout            = 350 * time.Millisecond
)

var (
	// Injectable for tests.
	metadataBaseURL = "http://100.100.100.200"

	imageIDPattern      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,127}$`)
	instanceTypePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$`)
	poolIDPattern       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$`)
)

func defaultZoneForRegion(region string) string {
	switch strings.TrimSpace(region) {
	case "", "cn-beijing":
		return "cn-beijing-h"
	case "cn-hangzhou":
		return "cn-hangzhou-h"
	default:
		return strings.TrimSpace(region) + "-a"
	}
}

func detectAliyunMetadata(ctx context.Context) (region, zone string) {
	if parseBool(os.Getenv("SCAN_CLOUD_SKIP_METADATA")) {
		return "", ""
	}
	base := strings.TrimRight(metadataBaseURL, "/")
	if base == "" {
		return "", ""
	}
	probeCtx, cancel := context.WithTimeout(ctx, metadataTimeout)
	defer cancel()
	client := &http.Client{
		Timeout: metadataTimeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout: 200 * time.Millisecond,
			}).DialContext,
		},
	}
	fetch := func(path string) string {
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, base+path, nil)
		if err != nil {
			return ""
		}
		resp, err := client.Do(req)
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return ""
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 128))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(raw))
	}
	r := fetch("/latest/meta-data/region-id")
	if !regionPattern.MatchString(r) {
		return "", ""
	}
	z := fetch("/latest/meta-data/zone-id")
	if !strings.HasPrefix(z, r+"-") || len(z) > 60 {
		z = ""
	}
	return r, z
}

func generatePoolID() string {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("shen-scan-pool-%08x", time.Now().UnixNano()&0xffffffff)
	}
	return "shen-scan-pool-" + hex.EncodeToString(buf[:])
}

func firstCommaValue(value string) string {
	if idx := strings.IndexByte(value, ','); idx >= 0 {
		value = value[:idx]
	}
	return strings.TrimSpace(value)
}

func requestOriginFromHTTP(r *http.Request) control.RequestOrigin {
	if r == nil {
		return control.RequestOrigin{}
	}
	return control.RequestOrigin{
		Host:           r.Host,
		TLS:            r.TLS != nil,
		ForwardedProto: r.Header.Get("X-Forwarded-Proto"),
		ForwardedHost:  r.Header.Get("X-Forwarded-Host"),
	}
}

// deriveControlPublicURL derives an external HTTPS base URL from an incoming
// admin request, rejecting plaintext HTTP, loopback, and malformed hosts.
func deriveControlPublicURL(origin control.RequestOrigin) string {
	isHTTPS := origin.TLS || strings.EqualFold(firstCommaValue(origin.ForwardedProto), "https")
	if !isHTTPS {
		return ""
	}
	rawHost := firstCommaValue(origin.ForwardedHost)
	if rawHost == "" {
		rawHost = strings.TrimSpace(origin.Host)
	}
	if rawHost == "" || strings.ContainsAny(rawHost, " \t\r\n/@\\?#") {
		return ""
	}
	host := rawHost
	if h, port, err := net.SplitHostPort(rawHost); err == nil {
		if port == "" || strings.TrimLeft(port, "0123456789") != "" {
			return ""
		}
		portNum, convErr := strconv.Atoi(port)
		if convErr != nil || portNum < 1 || portNum > 65535 {
			return ""
		}
		host = h
	} else if strings.Count(rawHost, ":") > 0 && !(strings.HasPrefix(rawHost, "[") && strings.HasSuffix(rawHost, "]")) {
		// Reject malformed host:port (e.g. trailing colon or unbracketed IPv6).
		return ""
	}
	host = strings.Trim(host, "[]")
	lower := strings.ToLower(host)
	if lower == "" || lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return ""
		}
	}
	candidate := "https://" + rawHost
	u, err := url.Parse(candidate)
	if err != nil || u.Scheme != "https" || u.Host != rawHost || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	return strings.TrimRight(candidate, "/")
}

func readPublicCAPEM(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 256<<10))
	if err != nil {
		return "", err
	}
	content := string(raw)
	if !strings.Contains(content, "-----BEGIN CERTIFICATE-----") {
		return "", errors.New("must contain a PEM certificate")
	}
	if strings.Contains(content, "PRIVATE KEY") {
		return "", errors.New("must not contain a private key")
	}
	return content, nil
}

// detectControlCA resolves the public CA certificate file.
// Priority: SCAN_CONTROL_CA_FILE env > tls/ca.crt > <downloadDir>/shen-scan-ca.crt >
// <downloadDir>/ca.crt > downloads/shen-scan-ca.crt > downloads/ca.crt > tlsCertFile.
func detectControlCA(envPath, downloadDir, tlsCertFile string) (caPath, caPEM, source string, err error) {
	envPath = strings.TrimSpace(envPath)
	if envPath != "" {
		pem, readErr := readPublicCAPEM(envPath)
		if readErr != nil {
			return envPath, "", "env", fmt.Errorf("read SCAN_CONTROL_CA_FILE (%s): %w", envPath, readErr)
		}
		return envPath, pem, "env", nil
	}
	var candidates []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		for _, existing := range candidates {
			if existing == p {
				return
			}
		}
		candidates = append(candidates, p)
	}
	add("tls/ca.crt")
	if downloadDir != "" {
		add(filepath.Join(downloadDir, "shen-scan-ca.crt"))
		add(filepath.Join(downloadDir, "ca.crt"))
	}
	add("downloads/shen-scan-ca.crt")
	add("downloads/ca.crt")
	add(tlsCertFile)
	add(os.Getenv("SCAN_TLS_CERT"))

	for _, candidate := range candidates {
		pem, readErr := readPublicCAPEM(candidate)
		if readErr == nil {
			return candidate, pem, "auto", nil
		}
	}
	return "", "", "missing", nil
}

type packageScanner struct {
	mu      sync.Mutex
	path    string
	size    int64
	modTime time.Time
	sha256  string
}

func newPackageScanner() *packageScanner {
	return &packageScanner{}
}

type discoveredPackage struct {
	Dir      string
	Filename string
	Path     string
	URL      string
	SHA256   string
	Found    bool
}

func resolveDownloadDir(hint string) string {
	for _, candidate := range []string{strings.TrimSpace(hint), strings.TrimSpace(os.Getenv("SCAN_DOWNLOAD_DIR")), "downloads"} {
		if candidate == "" {
			continue
		}
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
	}
	if strings.TrimSpace(hint) != "" {
		return strings.TrimSpace(hint)
	}
	return strings.TrimSpace(os.Getenv("SCAN_DOWNLOAD_DIR"))
}

func (s *packageScanner) discover(downloadDir, controlPublicURL string) (discoveredPackage, error) {
	dir := resolveDownloadDir(downloadDir)
	out := discoveredPackage{Dir: dir}
	if dir == "" {
		return out, nil
	}
	preferredPath := filepath.Join(dir, "scan-agent-linux-amd64.tar.gz")
	var chosenName, chosenPath string
	var chosenInfo os.FileInfo
	if info, err := os.Stat(preferredPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		chosenName = "scan-agent-linux-amd64.tar.gz"
		chosenPath = preferredPath
		chosenInfo = info
	} else {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				return out, nil
			}
			return out, err
		}
		type item struct {
			name string
			path string
			info os.FileInfo
		}
		var matches []item
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasPrefix(name, "scan-agent-") || !strings.HasSuffix(name, ".tar.gz") {
				continue
			}
			full := filepath.Join(dir, name)
			info, statErr := os.Stat(full)
			if statErr != nil || !info.Mode().IsRegular() || info.Size() == 0 {
				continue
			}
			matches = append(matches, item{name: name, path: full, info: info})
		}
		if len(matches) == 0 {
			return out, nil
		}
		sort.Slice(matches, func(i, j int) bool {
			ti, tj := matches[i].info.ModTime(), matches[j].info.ModTime()
			if !ti.Equal(tj) {
				return ti.After(tj)
			}
			return matches[i].name > matches[j].name
		})
		chosenName = matches[0].name
		chosenPath = matches[0].path
		chosenInfo = matches[0].info
	}
	digest, err := s.hashFile(chosenPath, chosenInfo)
	if err != nil {
		return out, err
	}
	out.Filename = chosenName
	out.Path = chosenPath
	out.SHA256 = digest
	out.Found = true
	if base := strings.TrimRight(strings.TrimSpace(controlPublicURL), "/"); base != "" {
		out.URL = base + "/downloads/" + chosenName
	}
	return out, nil
}

func (s *packageScanner) hashFile(path string, info os.FileInfo) (string, error) {
	if s != nil {
		s.mu.Lock()
		if s.path == path && s.size == info.Size() && s.modTime.Equal(info.ModTime()) && s.sha256 != "" {
			cached := s.sha256
			s.mu.Unlock()
			return cached, nil
		}
		s.mu.Unlock()
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if s != nil {
		s.mu.Lock()
		s.path = path
		s.size = info.Size()
		s.modTime = info.ModTime()
		s.sha256 = digest
		s.mu.Unlock()
	}
	return digest, nil
}

func validateImageID(value string) error {
	if !imageIDPattern.MatchString(value) {
		return errors.New("镜像 ID 格式不正确（仅允许字母、数字、点、下划线和连字符）")
	}
	return nil
}

func validateInstanceTypes(items []string) ([]string, error) {
	if len(items) > 20 {
		return nil, errors.New("候选实例规格最多支持 20 个")
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if !instanceTypePattern.MatchString(item) {
			return nil, fmt.Errorf("实例规格 %q 格式不正确", item)
		}
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out, nil
}

func validatePoolID(value string) error {
	if !poolIDPattern.MatchString(value) {
		return errors.New("Pool ID 格式不正确（2-64 位字母、数字、点、下划线或连字符）")
	}
	return nil
}

func validateRegistrationTimeoutString(value string) error {
	wait, err := time.ParseDuration(value)
	if err != nil || wait < 5*time.Minute || wait > time.Hour {
		return errors.New("节点注册超时必须是 5m 到 60m 之间的时长（例如 30m）")
	}
	return nil
}

// Tri-state optional JSON fields for partial updates & explicit clearing.
type optString struct {
	Set   bool
	Null  bool
	Value string
}

func (o *optString) UnmarshalJSON(data []byte) error {
	o.Set = true
	if string(data) == "null" {
		o.Null = true
		o.Value = ""
		return nil
	}
	return json.Unmarshal(data, &o.Value)
}

type optFloat64 struct {
	Set   bool
	Null  bool
	Value float64
}

func (o *optFloat64) UnmarshalJSON(data []byte) error {
	o.Set = true
	if string(data) == "null" || string(data) == `""` {
		o.Null = true
		o.Value = 0
		return nil
	}
	return json.Unmarshal(data, &o.Value)
}

type optInt struct {
	Set   bool
	Null  bool
	Value int
}

func (o *optInt) UnmarshalJSON(data []byte) error {
	o.Set = true
	if string(data) == "null" || string(data) == `""` {
		o.Null = true
		o.Value = 0
		return nil
	}
	return json.Unmarshal(data, &o.Value)
}

type optStringList struct {
	Set   bool
	Null  bool
	Value []string
}

func (o *optStringList) UnmarshalJSON(data []byte) error {
	o.Set = true
	if string(data) == "null" {
		o.Null = true
		o.Value = nil
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err == nil {
		o.Value = list
		return nil
	}
	var raw string
	if err := json.Unmarshal(data, &raw); err == nil {
		raw = strings.ReplaceAll(raw, "\n", ",")
		raw = strings.ReplaceAll(raw, "，", ",")
		o.Value = csv(raw)
		return nil
	}
	return errors.New("instance_types must be a string array or comma-separated string")
}
