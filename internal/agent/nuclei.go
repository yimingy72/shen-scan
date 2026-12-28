package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"scanplatform/internal/rulelib"
)

const (
	maxNucleiOutput        = 2 << 20
	maxNucleiLine          = 1 << 20
	maxNucleiSavedResponse = 192 << 10
)

var nucleiVersionPattern = regexp.MustCompile(`Nuclei Engine Version:\s*v?([0-9]+\.[0-9]+\.[0-9]+)`)

const (
	nucleiSingleResponseProfile = "nuclei-3.11.1-single-http-response-v1"
	nucleiTCPResponseProfile    = "nuclei-3.11.1-tcp-response-v1"
)

func (a *Agent) supportsNucleiOriginal() bool {
	a.nucleiOriginalOnce.Do(func() {
		binary, err := exec.LookPath(a.cfg.NucleiBinary)
		if err != nil {
			return
		}
		binary, err = filepath.Abs(binary)
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		work, err := os.MkdirTemp("", "scanplatform-nuclei-capabilities-")
		if err != nil {
			return
		}
		defer os.RemoveAll(work)
		for _, dir := range []string{"home", "config", "cache", "tmp", "templates"} {
			if os.Mkdir(filepath.Join(work, dir), 0700) != nil {
				return
			}
		}
		probe := func(flag string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, binary, flag)
			cmd.Dir, cmd.Env = work, nucleiEnvironment(work)
			return cmd.CombinedOutput()
		}
		output, err := probe("-h")
		if err != nil {
			return
		}
		help := string(output)
		for _, flag := range []string{"-matcher-status", "-include-rr", "-proxy-internal", "-no-httpx", "-auth"} {
			if !strings.Contains(help, flag) {
				return
			}
		}
		a.nucleiOriginalOK = true
		versionOutput, err := probe("-version")
		if err == nil {
			if match := nucleiVersionPattern.FindStringSubmatch(string(versionOutput)); len(match) == 2 {
				a.nucleiEngineVersion = match[1]
			}
		}
		a.nucleiBatchOK = a.nucleiEngineVersion == "3.11.1" && strings.Contains(help, "-disable-clustering")
	})
	return a.nucleiOriginalOK
}
func (a *Agent) supportsNucleiBatch() bool { return a.supportsNucleiOriginal() && a.nucleiBatchOK }

func (a *Agent) nucleiCapability() (bool, string) {
	if !a.supportsNucleiOriginal() {
		return false, ""
	}
	return true, a.nucleiEngineVersion
}

type boundedCapture struct {
	bytes.Buffer
	limit    int
	overflow bool
}

func (capture *boundedCapture) Write(p []byte) (int, error) {
	n := len(p)
	remaining := capture.limit - capture.Len()
	if remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
		}
		_, _ = capture.Buffer.Write(p)
	}
	if n > remaining {
		capture.overflow = true
	}
	return n, nil
}

type nucleiEvent struct {
	TemplateID       string   `json:"template-id"`
	MatcherName      string   `json:"matcher-name"`
	MatchedAt        string   `json:"matched-at"`
	Host             string   `json:"host"`
	Path             string   `json:"path"`
	ExtractedResults []string `json:"extracted-results"`
	CurlCommand      string   `json:"curl-command"`
	Request          string   `json:"request"`
	Response         string   `json:"response"`
	MatcherStatus    *bool    `json:"matcher-status"`
	Error            string   `json:"error"`
	Info             *struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
}

func (a *Agent) runNucleiPoC(ctx context.Context, ep Endpoint, baseURL *url.URL, rule rulelib.Rule, obs Observation) Observation {
	original := isOriginalNucleiRule(rule)
	var templateBytes []byte
	var scopeRequests []rulelib.Request
	expectedTemplateID := rule.ID
	negativeBody := false
	if original {
		analysis, err := rulelib.AnalyzeNucleiOriginal([]byte(rule.Template))
		if err != nil {
			return pocError(obs, "original nuclei template failed compatibility validation: "+err.Error())
		}
		if rule.Nuclei == nil || rule.Nuclei.TemplateID != analysis.Plan.TemplateID ||
			rule.Nuclei.ContentSHA256 != analysis.Plan.ContentSHA256 || rule.Nuclei.ExecutionProfile != rulelib.NucleiExecutionProfileHTTPBasic {
			return pocError(obs, "original nuclei metadata does not match the dispatched template")
		}
		scopeRequests, err = rulelib.ResolveNucleiOriginalRequests(analysis.Plan, baseURL)
		if err != nil {
			return pocError(obs, "resolve original nuclei request scope: "+err.Error())
		}
		templateBytes = []byte(rule.Template)
		expectedTemplateID = analysis.Plan.TemplateID
		negativeBody = analysis.Plan.HasNegativeBodyMatcher
	} else {
		parsed, err := rulelib.ParseNuclei(rule.Template)
		if err != nil {
			return pocError(obs, "nuclei template failed strict validation: "+err.Error())
		}
		templateBytes = []byte(parsed.Template)
		scopeRequests = parsed.Definition.Requests
		negativeBody = hasNegativeBodyMatcher(rule)
	}
	binary, err := exec.LookPath(a.cfg.NucleiBinary)
	if err != nil {
		return pocError(obs, fmt.Sprintf("nuclei executable %q was not found", a.cfg.NucleiBinary))
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		return pocError(obs, "resolve nuclei executable: "+err.Error())
	}
	_ = a.supportsNucleiOriginal()
	obs.EngineVersion = a.nucleiEngineVersion
	// The checked CLI profile proves a negative only for a single planned
	// request. Multi-request plans still run within their existing scope, but
	// a lone negative event does not prove the other requests were evaluated.
	if obs.EngineVersion == "3.11.1" && len(scopeRequests) == 1 {
		obs.EvidenceProfile = nucleiSingleResponseProfile
	}
	digest := sha256.Sum256(templateBytes)
	obs.ContentSHA256 = fmt.Sprintf("%x", digest[:])
	workDir, err := os.MkdirTemp("", "scanplatform-nuclei-")
	if err != nil {
		return pocError(obs, "create nuclei workspace: "+err.Error())
	}
	defer os.RemoveAll(workDir)
	for _, dir := range []string{"home", "config", "cache", "templates", "tmp"} {
		if err := os.Mkdir(filepath.Join(workDir, dir), 0o700); err != nil {
			return pocError(obs, "prepare nuclei workspace: "+err.Error())
		}
	}
	templatePath := filepath.Join(workDir, "template.yaml")
	if err := os.WriteFile(templatePath, templateBytes, 0o600); err != nil {
		return pocError(obs, "write nuclei template: "+err.Error())
	}
	if original {
		written, err := os.ReadFile(templatePath)
		if err != nil {
			return pocError(obs, "read back nuclei template: "+err.Error())
		}
		digest := sha256.Sum256(written)
		if fmt.Sprintf("%x", digest[:]) != rule.Nuclei.ContentSHA256 {
			return pocError(obs, "nuclei template digest changed before execution")
		}
	}
	errorLog := filepath.Join(workDir, "errors.log")

	proxy, err := a.startScopeProxy(ctx, ep, baseURL.String(), scopeRequests)
	if err != nil {
		return pocError(obs, "start nuclei scope proxy: "+err.Error())
	}
	defer proxy.Close()
	args := []string{
		"-target", baseURL.String(), "-templates", templatePath, "-type", "http",
		"-jsonl", "-silent", "-no-color", "-matcher-status", "-include-rr",
		"-disable-update-check", "-no-interactsh", "-disable-redirects", "-no-httpx", "-no-stdin",
		"-proxy", proxy.URL(), "-proxy-internal", "-auth=false",
		"-rate-limit", "3", "-bulk-size", "1", "-concurrency", "1", "-payload-concurrency", "1",
		"-retries", "0", "-timeout", "90", "-response-size-read", "1048576", "-response-size-save", "196608",
		"-error-log", errorLog,
	}
	cmd := exec.Command(binary, args...)
	setProcessGroup(cmd)
	cmd.Dir = workDir
	cmd.Env = nucleiEnvironment(workDir)
	stdout := &boundedCapture{limit: maxNucleiOutput}
	stderr := &stderrTail{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Start(); err != nil {
		return pocError(obs, "start nuclei: "+err.Error())
	}
	releaseProcess := a.resources.trackTool(toolNuclei, cmd.Process.Pid)
	defer releaseProcess()
	waitDone := make(chan error, 1)
	go func() { err := cmd.Wait(); releaseProcess(); waitDone <- err }()
	var waitErr error
	select {
	case <-ctx.Done():
		killProcessGroup(cmd.Process)
		waitErr = <-waitDone
		_ = waitErr
		waitErr = context.Cause(ctx)
	case waitErr = <-waitDone:
	}
	if waitErr != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = waitErr.Error()
		}
		return nucleiError(obs, "nuclei execution failed: "+detail, proxy)
	}
	if stdout.overflow {
		return nucleiError(obs, fmt.Sprintf("nuclei JSONL exceeded %d bytes", maxNucleiOutput), proxy)
	}
	if scopeErr := proxy.Err(); scopeErr != nil {
		return nucleiError(obs, "nuclei scope proxy: "+scopeErr.Error(), proxy)
	}
	if data, readErr := os.ReadFile(errorLog); readErr == nil && strings.TrimSpace(string(data)) != "" {
		message, _ := truncateBytes(data, 64<<10)
		return nucleiError(obs, "nuclei request error: "+strings.TrimSpace(message), proxy)
	} else if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nucleiError(obs, "read nuclei error log: "+readErr.Error(), proxy)
	}
	return nucleiOutcome(obs, rule, expectedTemplateID, stdout.Bytes(), proxy, negativeBody)
}

func (a *Agent) runNucleiTCPPoC(ctx context.Context, ep Endpoint, targetHost string, targetPort int, rule rulelib.Rule, obs Observation) Observation {
	analysis, err := rulelib.AnalyzeNucleiOriginal([]byte(rule.Template))
	if err != nil {
		return pocError(obs, "original tcp nuclei template failed compatibility validation: "+err.Error())
	}
	if rule.Nuclei == nil || rule.Nuclei.TemplateID != analysis.Plan.TemplateID ||
		rule.Nuclei.ContentSHA256 != analysis.Plan.ContentSHA256 || rule.Nuclei.ExecutionProfile != rulelib.NucleiExecutionProfileTCPBasicV1 {
		return pocError(obs, "original tcp nuclei metadata does not match the dispatched template")
	}
	templateBytes := []byte(rule.Template)
	expectedTemplateID := analysis.Plan.TemplateID
	negativeBody := analysis.Plan.HasNegativeBodyMatcher
	binary, err := exec.LookPath(a.cfg.NucleiBinary)
	if err != nil {
		return pocError(obs, fmt.Sprintf("nuclei executable %q was not found", a.cfg.NucleiBinary))
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		return pocError(obs, "resolve nuclei executable: "+err.Error())
	}
	_ = a.supportsNucleiOriginal()
	obs.EngineVersion = a.nucleiEngineVersion
	if obs.EngineVersion == "3.11.1" && analysis.Metadata.RequestCount != nil && *analysis.Metadata.RequestCount == 1 {
		obs.EvidenceProfile = nucleiTCPResponseProfile
	}
	digest := sha256.Sum256(templateBytes)
	obs.ContentSHA256 = fmt.Sprintf("%x", digest[:])
	workDir, err := os.MkdirTemp("", "scanplatform-nuclei-tcp-")
	if err != nil {
		return pocError(obs, "create nuclei workspace: "+err.Error())
	}
	defer os.RemoveAll(workDir)
	for _, dir := range []string{"home", "config", "cache", "templates", "tmp"} {
		if err := os.Mkdir(filepath.Join(workDir, dir), 0o700); err != nil {
			return pocError(obs, "prepare nuclei workspace: "+err.Error())
		}
	}
	templatePath := filepath.Join(workDir, "template.yaml")
	if err := os.WriteFile(templatePath, templateBytes, 0o400); err != nil {
		return pocError(obs, "write tcp nuclei template: "+err.Error())
	}
	written, err := os.ReadFile(templatePath)
	if err != nil {
		return pocError(obs, "read back tcp nuclei template: "+err.Error())
	}
	readDigest := sha256.Sum256(written)
	if fmt.Sprintf("%x", readDigest[:]) != rule.Nuclei.ContentSHA256 {
		return pocError(obs, "nuclei tcp template digest changed before execution")
	}
	errorLog := filepath.Join(workDir, "errors.log")

	dialTarget := ep.IP
	if dialTarget == "" {
		dialTarget = targetHost
	}
	tcpProxy, err := startTCPScopeProxy(ctx, dialTarget, targetPort, func(bCtx context.Context, ip string, port int) error {
		return admitTCPConnection(bCtx, ip, targetHost, strconv.Itoa(port))
	}, tcpScopeProxyOptions{
		Policy:     a.policy,
		TargetHost: targetHost,
	})
	if err != nil {
		return pocError(obs, "start tcp nuclei scope proxy: "+err.Error())
	}
	defer tcpProxy.Close()
	if obs.IP == "" {
		obs.IP = tcpProxy.TargetIP()
	}

	realHostPort := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	args := []string{
		"-target", tcpProxy.Addr(), "-templates", templatePath, "-type", "tcp",
		"-jsonl", "-silent", "-no-color", "-matcher-status", "-include-rr",
		"-disable-update-check", "-no-interactsh", "-no-httpx", "-no-stdin",
		"-auth=false",
		"-rate-limit", "3", "-bulk-size", "1", "-concurrency", "1", "-payload-concurrency", "1",
		"-retries", "0", "-timeout", "30", "-response-size-read", "1048576", "-response-size-save", "196608",
		"-error-log", errorLog,
	}
	cmd := exec.Command(binary, args...)
	setProcessGroup(cmd)
	cmd.Dir = workDir
	cmd.Env = nucleiEnvironment(workDir)
	stdout := &boundedCapture{limit: maxNucleiOutput}
	stderr := &stderrTail{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Start(); err != nil {
		return nucleiTCPError(obs, "start tcp nuclei: "+err.Error(), tcpProxy, realHostPort)
	}
	releaseProcess := a.resources.trackTool(toolNuclei, cmd.Process.Pid)
	defer releaseProcess()
	waitDone := make(chan error, 1)
	go func() { err := cmd.Wait(); releaseProcess(); waitDone <- err }()
	var waitErr error
	select {
	case <-ctx.Done():
		killProcessGroup(cmd.Process)
		waitErr = <-waitDone
		_ = waitErr
		waitErr = context.Cause(ctx)
	case waitErr = <-waitDone:
	}
	if waitErr != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = waitErr.Error()
		}
		return nucleiTCPError(obs, "tcp nuclei execution failed: "+detail, tcpProxy, realHostPort)
	}
	if stdout.overflow {
		return nucleiTCPError(obs, fmt.Sprintf("nuclei JSONL exceeded %d bytes", maxNucleiOutput), tcpProxy, realHostPort)
	}
	if scopeErr := tcpProxy.Err(); scopeErr != nil {
		return nucleiTCPError(obs, "tcp nuclei scope proxy: "+scopeErr.Error(), tcpProxy, realHostPort)
	}
	if data, readErr := os.ReadFile(errorLog); readErr == nil && strings.TrimSpace(string(data)) != "" {
		message, _ := truncateBytes(data, 64<<10)
		return nucleiTCPError(obs, "nuclei tcp request error: "+strings.TrimSpace(message), tcpProxy, realHostPort)
	} else if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nucleiTCPError(obs, "read nuclei error log: "+readErr.Error(), tcpProxy, realHostPort)
	}
	return nucleiTCPOutcome(obs, expectedTemplateID, stdout.Bytes(), tcpProxy, targetHost, targetPort, negativeBody)
}

func sanitizeTCPProxyText(value string, proxyAddr string, realHostPort string, targetHost string, realTargetIsLoopback bool) string {
	if value == "" {
		return ""
	}
	out := strings.ReplaceAll(value, proxyAddr, realHostPort)
	if !realTargetIsLoopback || (targetHost != "" && targetHost != "127.0.0.1") {
		if _, port, err := net.SplitHostPort(proxyAddr); err == nil && port != "" {
			out = strings.ReplaceAll(out, "127.0.0.1:"+port, realHostPort)
		}
		out = strings.ReplaceAll(out, "127.0.0.1", targetHost)
	}
	return out
}

func nucleiTCPError(obs Observation, message string, tcpProxy *tcpScopeProxy, realHostPort string) Observation {
	realLoopback := tcpProxy.TargetIP() == "127.0.0.1"
	proxyAddr := tcpProxy.Addr()
	targetHost, _, _ := net.SplitHostPort(realHostPort)
	if obs.RequestRaw == "" && obs.ResponseRaw == "" {
		req, resp := tcpProxy.Evidence()
		obs.RequestRaw = sanitizeTCPProxyText(req, proxyAddr, realHostPort, targetHost, realLoopback)
		obs.ResponseRaw = sanitizeTCPProxyText(resp, proxyAddr, realHostPort, targetHost, realLoopback)
	}
	obs.Truncated = obs.Truncated || tcpProxy.Truncated()
	return pocError(obs, sanitizeTCPProxyText(message, proxyAddr, realHostPort, targetHost, realLoopback))
}

func tcpResultAllowed(matchedAt, host, proxyAddr, realHostPort string) bool {
	realHost, _, _ := net.SplitHostPort(realHostPort)
	check := func(v string) bool {
		v = strings.TrimSpace(v)
		if v == "" {
			return true
		}
		v = strings.TrimPrefix(v, "tcp://")
		v = strings.TrimPrefix(v, "tls://")
		return strings.EqualFold(v, proxyAddr) ||
			strings.EqualFold(v, realHostPort) ||
			strings.EqualFold(v, realHost) ||
			v == "127.0.0.1"
	}
	return check(matchedAt) && check(host)
}

func nucleiTCPOutcome(obs Observation, expectedTemplateID string, output []byte, tcpProxy *tcpScopeProxy, targetHost string, targetPort int, negativeBody bool) Observation {
	realHostPort := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	proxyAddr := tcpProxy.Addr()
	realLoopback := tcpProxy.TargetIP() == "127.0.0.1"
	sanitize := func(s string) string {
		return sanitizeTCPProxyText(s, proxyAddr, realHostPort, targetHost, realLoopback)
	}

	scanner := bufio.NewScanner(bytes.NewReader(output))
	scanner.Buffer(make([]byte, 64<<10), maxNucleiLine)
	matched, events, truncated := false, 0, false
	completeResponses := true
	var requests, responses bytes.Buffer
	var jsonEvidence bytes.Buffer
	var matchedAt, matchedHost string
	var matcherNames []string
	var extractedResults []string
	seenMatcher := map[string]bool{}
	seenExtracted := map[string]bool{}
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var event nucleiEvent
		if err := json.Unmarshal(line, &event); err != nil {
			return nucleiTCPError(obs, "invalid nuclei JSONL: "+err.Error(), tcpProxy, realHostPort)
		}
		if event.TemplateID != expectedTemplateID {
			return nucleiTCPError(obs, fmt.Sprintf("nuclei returned unexpected template id %q", event.TemplateID), tcpProxy, realHostPort)
		}
		if event.Error != "" {
			return nucleiTCPError(obs, "nuclei tcp request error: "+event.Error, tcpProxy, realHostPort)
		}
		if event.MatcherStatus == nil {
			return nucleiTCPError(obs, "nuclei JSONL omitted matcher-status", tcpProxy, realHostPort)
		}
		if !tcpResultAllowed(event.MatchedAt, event.Host, proxyAddr, realHostPort) {
			return nucleiTCPError(obs, fmt.Sprintf("nuclei returned out-of-scope tcp result matched-at=%q host=%q", event.MatchedAt, event.Host), tcpProxy, realHostPort)
		}
		normMatchedAt := sanitize(event.MatchedAt)
		normHost := sanitize(event.Host)
		normReq := sanitize(event.Request)
		normResp := sanitize(event.Response)
		if normResp == "" {
			completeResponses = false
		}
		events++
		if obs.Host == "" && normHost != "" {
			obs.Host = normHost
		}
		if obs.MatchedAt == "" && normMatchedAt != "" {
			obs.MatchedAt = normMatchedAt
		}
		if obs.RuleName == "" && event.Info != nil && strings.TrimSpace(event.Info.Name) != "" {
			obs.RuleName = strings.TrimSpace(event.Info.Name)
		}
		if obs.Severity == "" && event.Info != nil && strings.TrimSpace(event.Info.Severity) != "" {
			obs.Severity = strings.ToLower(strings.TrimSpace(event.Info.Severity))
		}
		if *event.MatcherStatus {
			matched = true
			if normMatchedAt != "" {
				matchedAt = normMatchedAt
			}
			if normHost != "" {
				matchedHost = normHost
			}
			if name := strings.TrimSpace(event.MatcherName); name != "" && !seenMatcher[name] {
				seenMatcher[name] = true
				matcherNames = append(matcherNames, name)
			}
			for _, value := range event.ExtractedResults {
				if len(extractedResults) >= 16 {
					break
				}
				value = sanitize(value)
				if len(value) > 512 {
					value = value[:512]
				}
				if value != "" && !seenExtracted[value] {
					seenExtracted[value] = true
					extractedResults = append(extractedResults, value)
				}
			}
		}
		appendBounded(&requests, normReq, maxRawRequest)
		appendBounded(&responses, normResp, maxRawResponse)
		appendBounded(&jsonEvidence, sanitize(string(line)), 32<<10)
		truncated = truncated || len(event.Response) >= maxNucleiSavedResponse
	}
	if err := scanner.Err(); err != nil {
		return nucleiTCPError(obs, "read nuclei JSONL: "+err.Error(), tcpProxy, realHostPort)
	}
	if tcpProxy.ConnCount() == 0 {
		return pocError(obs, "nuclei completed without issuing a scoped tcp connection")
	}
	if events == 0 {
		return nucleiTCPError(obs, "nuclei completed without a valid matcher-status event", tcpProxy, realHostPort)
	}
	if requests.Len() == 0 && responses.Len() == 0 {
		proxyReq, proxyResp := tcpProxy.Evidence()
		appendBounded(&requests, sanitize(proxyReq), maxRawRequest)
		appendBounded(&responses, sanitize(proxyResp), maxRawResponse)
	}
	obs.RequestRaw, obs.ResponseRaw = requests.String(), responses.String()
	obs.Truncated = truncated || requests.Len() >= maxRawRequest || responses.Len() >= maxRawResponse || tcpProxy.Truncated()
	if obs.Truncated && negativeBody {
		return nucleiTCPError(obs, "nuclei tcp response evidence was truncated; negative body matcher result is incomplete", tcpProxy, realHostPort)
	}
	if !matched && obs.Truncated {
		return nucleiTCPError(obs, "nuclei tcp response evidence was truncated; negative result is incomplete", tcpProxy, realHostPort)
	}
	if matched {
		obs.FindingStatus = "matched"
		obs.Evidence = "nuclei tcp matcher status matched"
		if matchedAt != "" {
			obs.MatchedAt = matchedAt
		} else {
			obs.MatchedAt = realHostPort
		}
		if matchedHost != "" {
			obs.Host = matchedHost
		} else {
			obs.Host = targetHost
		}
		if len(matcherNames) > 0 {
			obs.MatcherName = strings.Join(matcherNames, ", ")
		}
		if len(extractedResults) > 0 {
			obs.ExtractedResults = extractedResults
		}
	} else {
		obs.CanProveNoMatch = obs.EvidenceProfile == nucleiTCPResponseProfile &&
			obs.EngineVersion == "3.11.1" && obs.ContentSHA256 != "" && obs.ResponseRaw != "" && (completeResponses || tcpProxy.ConnCount() > 0)
		if obs.Host == "" {
			obs.Host = targetHost
		}
		if obs.MatchedAt == "" {
			obs.MatchedAt = realHostPort
		}
		if !obs.CanProveNoMatch {
			obs.FindingStatus = "incomplete"
			obs.Evidence = "nuclei returned no match, but this tcp execution does not prove complete matcher coverage"
			return obs
		}
		obs.FindingStatus = "not_matched"
		obs.Evidence = "nuclei completed the scoped tcp probe; matchers did not match"
	}
	if jsonEvidence.Len() > 0 {
		obs.Evidence += "; JSONL: " + jsonEvidence.String()
	}
	return obs
}

func nucleiError(obs Observation, message string, proxy *scopeProxy) Observation {
	if obs.RequestRaw == "" && obs.ResponseRaw == "" {
		obs.RequestRaw, obs.ResponseRaw = proxy.Evidence()
	}
	obs.Truncated = obs.Truncated || proxy.Truncated()
	return pocError(obs, message)
}

func nucleiEnvironment(workDir string) []string {
	return []string{
		"HOME=" + filepath.Join(workDir, "home"),
		"XDG_CONFIG_HOME=" + filepath.Join(workDir, "config"),
		"XDG_CACHE_HOME=" + filepath.Join(workDir, "cache"),
		"TMPDIR=" + filepath.Join(workDir, "tmp"),
		"NUCLEI_TEMPLATES_DIR=" + filepath.Join(workDir, "templates"),
		"DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true",
		"DISABLE_NUCLEI_TEMPLATES_GITHUB_DOWNLOAD=true",
		"DISABLE_NUCLEI_TEMPLATES_GITLAB_DOWNLOAD=true",
		"DISABLE_NUCLEI_TEMPLATES_AWS_DOWNLOAD=true",
		"DISABLE_NUCLEI_TEMPLATES_AZURE_DOWNLOAD=true",
		"NO_COLOR=1",
	}
}

func nucleiOutcome(obs Observation, rule rulelib.Rule, expectedTemplateID string, output []byte, proxy *scopeProxy, negativeBody bool) Observation {
	return nucleiOutcomeEvidence(obs, rule, expectedTemplateID, output, proxy, negativeBody, proxy.Truncated())
}
func nucleiOutcomeEvidence(obs Observation, rule rulelib.Rule, expectedTemplateID string, output []byte, proxy *scopeProxy, negativeBody, exchangeTruncated bool) Observation {
	scanner := bufio.NewScanner(bytes.NewReader(output))
	scanner.Buffer(make([]byte, 64<<10), maxNucleiLine)
	matched, events, truncated := false, 0, false
	completeResponses := true
	var requests, responses bytes.Buffer
	var jsonEvidence bytes.Buffer
	var matchedAt, matchedHost, curlCommand string
	var matcherNames []string
	var extractedResults []string
	seenMatcher := map[string]bool{}
	seenExtracted := map[string]bool{}
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var event nucleiEvent
		if err := json.Unmarshal(line, &event); err != nil {
			return nucleiError(obs, "invalid nuclei JSONL: "+err.Error(), proxy)
		}
		if event.TemplateID != expectedTemplateID {
			return nucleiError(obs, fmt.Sprintf("nuclei returned unexpected template id %q", event.TemplateID), proxy)
		}
		if event.Error != "" {
			return nucleiError(obs, "nuclei request error: "+event.Error, proxy)
		}
		if event.MatcherStatus == nil {
			return nucleiError(obs, "nuclei JSONL omitted matcher-status", proxy)
		}
		if !proxy.ResultAllowed(event.MatchedAt, event.Request) {
			return nucleiError(obs, fmt.Sprintf("nuclei returned out-of-scope result matched-at=%q host=%q path=%q", event.MatchedAt, event.Host, event.Path), proxy)
		}
		completeResponses = completeResponses && completeNucleiResponse(event, proxy)
		events++
		if obs.Host == "" && event.Host != "" {
			obs.Host = event.Host
		}
		if obs.MatchedAt == "" && event.MatchedAt != "" {
			obs.MatchedAt = event.MatchedAt
		}
		if obs.RuleName == "" && event.Info != nil && strings.TrimSpace(event.Info.Name) != "" {
			obs.RuleName = strings.TrimSpace(event.Info.Name)
		}
		if obs.Severity == "" && event.Info != nil && strings.TrimSpace(event.Info.Severity) != "" {
			obs.Severity = strings.ToLower(strings.TrimSpace(event.Info.Severity))
		}
		if *event.MatcherStatus {
			matched = true
			if matchedAt == "" && event.MatchedAt != "" {
				matchedAt = event.MatchedAt
			}
			if matchedHost == "" && event.Host != "" {
				matchedHost = event.Host
			}
			if name := strings.TrimSpace(event.MatcherName); name != "" && !seenMatcher[name] {
				seenMatcher[name] = true
				matcherNames = append(matcherNames, name)
			}
			for _, value := range event.ExtractedResults {
				if len(extractedResults) >= 16 {
					break
				}
				if len(value) > 512 {
					value = value[:512]
				}
				if value != "" && !seenExtracted[value] {
					seenExtracted[value] = true
					extractedResults = append(extractedResults, value)
				}
			}
			if curlCommand == "" && event.CurlCommand != "" {
				curlCommand = sanitizeNucleiCurl(event.CurlCommand, proxy)
			}
		}
		appendBounded(&requests, event.Request, maxRawRequest)
		appendBounded(&responses, event.Response, maxRawResponse)
		appendBounded(&jsonEvidence, string(line), 32<<10)
		truncated = truncated || len(event.Response) >= maxNucleiSavedResponse
	}
	if err := scanner.Err(); err != nil {
		return nucleiError(obs, "read nuclei JSONL: "+err.Error(), proxy)
	}
	if proxy.RequestCount() == 0 {
		return pocError(obs, "nuclei completed without issuing a scoped request")
	}
	if events == 0 {
		return nucleiError(obs, "nuclei completed without a valid matcher-status event", proxy)
	}
	if requests.Len() == 0 && responses.Len() == 0 {
		proxyRequest, proxyResponse := proxy.Evidence()
		appendBounded(&requests, proxyRequest, maxRawRequest)
		appendBounded(&responses, proxyResponse, maxRawResponse)
	}
	obs.RequestRaw, obs.ResponseRaw = requests.String(), responses.String()
	obs.Truncated = truncated || requests.Len() >= maxRawRequest || responses.Len() >= maxRawResponse || exchangeTruncated
	if obs.Truncated && negativeBody {
		return nucleiError(obs, "nuclei response evidence was truncated; negative body matcher result is incomplete", proxy)
	}
	if !matched && obs.Truncated {
		return nucleiError(obs, "nuclei response evidence was truncated; negative result is incomplete", proxy)
	}
	if matched {
		obs.FindingStatus = "matched"
		obs.Evidence = "nuclei matcher status matched"
		if matchedAt != "" {
			obs.MatchedAt = matchedAt
		} else if obs.MatchedAt == "" {
			obs.MatchedAt = obs.URL
		}
		if matchedHost != "" {
			obs.Host = matchedHost
		}
		if len(matcherNames) > 0 {
			obs.MatcherName = strings.Join(matcherNames, ", ")
		}
		if len(extractedResults) > 0 {
			obs.ExtractedResults = extractedResults
		}
		if curlCommand != "" {
			obs.CurlCommand = curlCommand
		}
	} else {
		obs.CanProveNoMatch = obs.EvidenceProfile == nucleiSingleResponseProfile &&
			obs.EngineVersion == "3.11.1" && obs.ContentSHA256 != "" && completeResponses
		if !obs.CanProveNoMatch {
			obs.FindingStatus = "incomplete"
			obs.Evidence = "nuclei returned no match, but this execution does not prove complete matcher coverage"
			return obs
		}
		obs.FindingStatus = "not_matched"
		obs.Evidence = "nuclei completed the scoped read-only request; matchers did not match"
	}
	if jsonEvidence.Len() > 0 {
		obs.Evidence += "; JSONL: " + jsonEvidence.String()
	}
	return obs
}

// A CONNECT count or a matcher-status field by itself is not response evidence.
// The single-request profile requires a scoped raw request and a complete raw
// HTTP response, including its declared body when present.
func completeNucleiResponse(event nucleiEvent, proxy *scopeProxy) bool {
	if event.Request == "" || event.Response == "" || !proxy.ResultAllowed("", event.Request) {
		return false
	}
	request, err := http.ReadRequest(bufio.NewReader(strings.NewReader(event.Request)))
	if err != nil {
		return false
	}
	defer request.Body.Close()
	response, err := http.ReadResponse(bufio.NewReader(strings.NewReader(event.Response)), request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxNucleiSavedResponse+1))
	return err == nil && len(body) <= maxNucleiSavedResponse && response.StatusCode >= 100
}

func hasNegativeBodyMatcher(rule rulelib.Rule) bool {
	for _, request := range rule.Definition.Requests {
		for _, matcher := range request.Matchers {
			if matcher.Negative && matcher.Part == "body" {
				return true
			}
		}
	}
	return false
}

func pocError(obs Observation, message string) Observation {
	obs.FindingStatus, obs.Error, obs.Evidence = "error", message, message
	return obs
}

func sanitizeNucleiCurl(raw string, proxy *scopeProxy) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if proxy != nil && proxy.server != nil {
		proxyURL := proxy.URL()
		for _, flag := range []string{" -x '" + proxyURL + "'", " -x \"" + proxyURL + "\"", " -x " + proxyURL, " --proxy '" + proxyURL + "'", " --proxy \"" + proxyURL + "\"", " --proxy " + proxyURL} {
			raw = strings.ReplaceAll(raw, flag, "")
		}
	}
	if len(raw) > 2048 {
		raw = raw[:2048]
	}
	return strings.TrimSpace(raw)
}
