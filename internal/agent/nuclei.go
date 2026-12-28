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
	nucleiSSLResponseProfile    = "nuclei-3.11.1-ssl-response-v1"
	nucleiDNSResponseProfile    = "nuclei-3.11.1-dns-response-v1"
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

type nucleiSocketSpec struct {
	executionProfile string
	evidenceProfile  string
	nucleiType       string
	rateLimit        string
	workDirPrefix    string
	requireSingleReq bool
}

var (
	nucleiTCPSpec = nucleiSocketSpec{
		executionProfile: rulelib.NucleiExecutionProfileTCPBasicV1,
		evidenceProfile:  nucleiTCPResponseProfile,
		nucleiType:       "tcp",
		rateLimit:        "3",
		workDirPrefix:    "scanplatform-nuclei-tcp-",
		requireSingleReq: true,
	}
	nucleiSSLSpec = nucleiSocketSpec{
		executionProfile: rulelib.NucleiExecutionProfileSSLBasicV1,
		evidenceProfile:  nucleiSSLResponseProfile,
		nucleiType:       "ssl",
		rateLimit:        "2",
		workDirPrefix:    "scanplatform-nuclei-ssl-",
		requireSingleReq: false,
	}
)

func (a *Agent) runNucleiTCPPoC(ctx context.Context, ep Endpoint, targetHost string, targetPort int, rule rulelib.Rule, obs Observation) Observation {
	return a.runNucleiSocketPoC(ctx, ep, targetHost, targetPort, rule, obs, nucleiTCPSpec)
}

func (a *Agent) runNucleiSSLPoC(ctx context.Context, ep Endpoint, targetHost string, targetPort int, rule rulelib.Rule, obs Observation) Observation {
	return a.runNucleiSocketPoC(ctx, ep, targetHost, targetPort, rule, obs, nucleiSSLSpec)
}

func (a *Agent) runNucleiSocketPoC(ctx context.Context, ep Endpoint, targetHost string, targetPort int, rule rulelib.Rule, obs Observation, spec nucleiSocketSpec) Observation {
	analysis, err := rulelib.AnalyzeNucleiOriginal([]byte(rule.Template))
	if err != nil {
		return pocError(obs, fmt.Sprintf("original %s nuclei template failed compatibility validation: %s", spec.nucleiType, err.Error()))
	}
	if rule.Nuclei == nil || rule.Nuclei.TemplateID != analysis.Plan.TemplateID ||
		rule.Nuclei.ContentSHA256 != analysis.Plan.ContentSHA256 || rule.Nuclei.ExecutionProfile != spec.executionProfile {
		return pocError(obs, fmt.Sprintf("original %s nuclei metadata does not match the dispatched template", spec.nucleiType))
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
	if obs.EngineVersion == "3.11.1" && (!spec.requireSingleReq || (analysis.Metadata.RequestCount != nil && *analysis.Metadata.RequestCount == 1)) {
		obs.EvidenceProfile = spec.evidenceProfile
	}
	digest := sha256.Sum256(templateBytes)
	obs.ContentSHA256 = fmt.Sprintf("%x", digest[:])
	workDir, err := os.MkdirTemp("", spec.workDirPrefix)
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
		return pocError(obs, fmt.Sprintf("write %s nuclei template: %s", spec.nucleiType, err.Error()))
	}
	written, err := os.ReadFile(templatePath)
	if err != nil {
		return pocError(obs, fmt.Sprintf("read back %s nuclei template: %s", spec.nucleiType, err.Error()))
	}
	readDigest := sha256.Sum256(written)
	if fmt.Sprintf("%x", readDigest[:]) != rule.Nuclei.ContentSHA256 {
		return pocError(obs, fmt.Sprintf("nuclei %s template digest changed before execution", spec.nucleiType))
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
		return pocError(obs, fmt.Sprintf("start %s nuclei scope proxy: %s", spec.nucleiType, err.Error()))
	}
	defer tcpProxy.Close()
	if obs.IP == "" {
		obs.IP = tcpProxy.TargetIP()
	}

	realHostPort := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	args := []string{
		"-target", tcpProxy.Addr(), "-templates", templatePath, "-type", spec.nucleiType,
		"-jsonl", "-silent", "-no-color", "-matcher-status", "-include-rr",
		"-disable-update-check", "-no-interactsh", "-no-httpx", "-no-stdin",
		"-auth=false",
		"-rate-limit", spec.rateLimit, "-bulk-size", "1", "-concurrency", "1", "-payload-concurrency", "1",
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
		return nucleiTCPError(obs, fmt.Sprintf("start %s nuclei: %s", spec.nucleiType, err.Error()), tcpProxy, realHostPort)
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
		return nucleiTCPError(obs, fmt.Sprintf("%s nuclei execution failed: %s", spec.nucleiType, detail), tcpProxy, realHostPort)
	}
	if stdout.overflow {
		return nucleiTCPError(obs, fmt.Sprintf("nuclei JSONL exceeded %d bytes", maxNucleiOutput), tcpProxy, realHostPort)
	}
	if scopeErr := tcpProxy.Err(); scopeErr != nil {
		return nucleiTCPError(obs, fmt.Sprintf("%s nuclei scope proxy: %s", spec.nucleiType, scopeErr.Error()), tcpProxy, realHostPort)
	}
	if data, readErr := os.ReadFile(errorLog); readErr == nil && strings.TrimSpace(string(data)) != "" {
		message, _ := truncateBytes(data, 64<<10)
		return nucleiTCPError(obs, fmt.Sprintf("nuclei %s request error: %s", spec.nucleiType, strings.TrimSpace(message)), tcpProxy, realHostPort)
	} else if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nucleiTCPError(obs, "read nuclei error log: "+readErr.Error(), tcpProxy, realHostPort)
	}
	return nucleiSocketOutcome(obs, expectedTemplateID, stdout.Bytes(), tcpProxy, targetHost, targetPort, negativeBody, spec)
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
		for _, prefix := range []string{"tcp://", "ssl://", "tls://", "https://"} {
			v = strings.TrimPrefix(v, prefix)
		}
		return strings.EqualFold(v, proxyAddr) ||
			strings.EqualFold(v, realHostPort) ||
			strings.EqualFold(v, realHost) ||
			v == "127.0.0.1"
	}
	return check(matchedAt) && check(host)
}

func nucleiSocketOutcome(obs Observation, expectedTemplateID string, output []byte, tcpProxy *tcpScopeProxy, targetHost string, targetPort int, negativeBody bool, spec nucleiSocketSpec) Observation {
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
			return nucleiTCPError(obs, fmt.Sprintf("nuclei %s request error: %s", spec.nucleiType, event.Error), tcpProxy, realHostPort)
		}
		if event.MatcherStatus == nil {
			return nucleiTCPError(obs, "nuclei JSONL omitted matcher-status", tcpProxy, realHostPort)
		}
		if !tcpResultAllowed(event.MatchedAt, event.Host, proxyAddr, realHostPort) {
			return nucleiTCPError(obs, fmt.Sprintf("nuclei returned out-of-scope %s result matched-at=%q host=%q", spec.nucleiType, event.MatchedAt, event.Host), tcpProxy, realHostPort)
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
		return pocError(obs, fmt.Sprintf("nuclei completed without issuing a scoped %s connection", spec.nucleiType))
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
		return nucleiTCPError(obs, fmt.Sprintf("nuclei %s response evidence was truncated; negative body matcher result is incomplete", spec.nucleiType), tcpProxy, realHostPort)
	}
	if !matched && obs.Truncated {
		return nucleiTCPError(obs, fmt.Sprintf("nuclei %s response evidence was truncated; negative result is incomplete", spec.nucleiType), tcpProxy, realHostPort)
	}
	if matched {
		obs.FindingStatus = "matched"
		obs.Evidence = fmt.Sprintf("nuclei %s matcher status matched", spec.nucleiType)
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
		obs.CanProveNoMatch = obs.EvidenceProfile == spec.evidenceProfile &&
			obs.EngineVersion == "3.11.1" && obs.ContentSHA256 != "" && obs.ResponseRaw != "" && (completeResponses || tcpProxy.ConnCount() > 0)
		if obs.Host == "" {
			obs.Host = targetHost
		}
		if obs.MatchedAt == "" {
			obs.MatchedAt = realHostPort
		}
		if !obs.CanProveNoMatch {
			obs.FindingStatus = "incomplete"
			obs.Evidence = fmt.Sprintf("nuclei returned no match, but this %s execution does not prove complete matcher coverage", spec.nucleiType)
			return obs
		}
		obs.FindingStatus = "not_matched"
		obs.Evidence = fmt.Sprintf("nuclei completed the scoped %s probe; matchers did not match", spec.nucleiType)
	}
	if jsonEvidence.Len() > 0 {
		obs.Evidence += "; JSONL: " + jsonEvidence.String()
	}
	return obs
}

func (a *Agent) runNucleiDNSPoC(ctx context.Context, ep Endpoint, rawDomain string, rule rulelib.Rule, obs Observation) Observation {
	analysis, err := rulelib.AnalyzeNucleiOriginal([]byte(rule.Template))
	if err != nil {
		return pocError(obs, "original dns nuclei template failed compatibility validation: "+err.Error())
	}
	if rule.Nuclei == nil || rule.Nuclei.TemplateID != analysis.Plan.TemplateID ||
		rule.Nuclei.ContentSHA256 != analysis.Plan.ContentSHA256 || rule.Nuclei.ExecutionProfile != rulelib.NucleiExecutionProfileDNSBasicV1 {
		return pocError(obs, "original dns nuclei metadata does not match the dispatched template")
	}
	domain, err := a.admitDNSTarget(ctx, ep, rawDomain)
	if err != nil {
		return pocError(obs, "dns target guard/rate-limit rejected target: "+err.Error())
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
	if obs.EngineVersion == "3.11.1" {
		obs.EvidenceProfile = nucleiDNSResponseProfile
	}
	digest := sha256.Sum256(templateBytes)
	obs.ContentSHA256 = fmt.Sprintf("%x", digest[:])
	workDir, err := os.MkdirTemp("", "scanplatform-nuclei-dns-")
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
		return pocError(obs, "write dns nuclei template: "+err.Error())
	}
	written, err := os.ReadFile(templatePath)
	if err != nil {
		return pocError(obs, "read back dns nuclei template: "+err.Error())
	}
	readDigest := sha256.Sum256(written)
	if fmt.Sprintf("%x", readDigest[:]) != rule.Nuclei.ContentSHA256 {
		return pocError(obs, "nuclei dns template digest changed before execution")
	}
	errorLog := filepath.Join(workDir, "errors.log")

	args := []string{
		"-t", templatePath, "-u", domain, "-type", "dns",
		"-jsonl", "-matcher-status", "-include-rr",
		"-no-interactsh", "-disable-update-check",
		"-silent", "-no-color", "-no-httpx", "-no-stdin", "-auth=false",
		"-rate-limit", "3", "-bulk-size", "1", "-concurrency", "1", "-payload-concurrency", "1",
		"-retries", "0", "-timeout", "30",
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
		return pocError(obs, "start dns nuclei: "+err.Error())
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
		return pocError(obs, "dns nuclei execution failed: "+detail)
	}
	if stdout.overflow {
		return pocError(obs, fmt.Sprintf("nuclei JSONL exceeded %d bytes", maxNucleiOutput))
	}
	if data, readErr := os.ReadFile(errorLog); readErr == nil && strings.TrimSpace(string(data)) != "" {
		message, _ := truncateBytes(data, 64<<10)
		return pocError(obs, "nuclei dns request error: "+strings.TrimSpace(message))
	} else if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return pocError(obs, "read nuclei error log: "+readErr.Error())
	}
	return nucleiDNSOutcome(obs, expectedTemplateID, stdout.Bytes(), domain, negativeBody)
}

func dnsResultAllowed(matchedAt, host, domain string) bool {
	check := func(v string) bool {
		v = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(v), "."))
		if v == "" {
			return true
		}
		v = strings.TrimPrefix(v, "dns://")
		if h, _, err := net.SplitHostPort(v); err == nil && h != "" {
			v = h
		}
		v = strings.TrimSuffix(v, ".")
		return v == domain || strings.HasSuffix(v, "."+domain)
	}
	return check(matchedAt) && check(host)
}

func nucleiDNSOutcome(obs Observation, expectedTemplateID string, output []byte, domain string, negativeBody bool) Observation {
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
			return pocError(obs, "invalid nuclei JSONL: "+err.Error())
		}
		if event.TemplateID != expectedTemplateID {
			return pocError(obs, fmt.Sprintf("nuclei returned unexpected template id %q", event.TemplateID))
		}
		if event.Error != "" {
			return pocError(obs, "nuclei dns request error: "+event.Error)
		}
		if event.MatcherStatus == nil {
			return pocError(obs, "nuclei JSONL omitted matcher-status")
		}
		if !dnsResultAllowed(event.MatchedAt, event.Host, domain) {
			return pocError(obs, fmt.Sprintf("nuclei returned out-of-scope dns result matched-at=%q host=%q", event.MatchedAt, event.Host))
		}
		if event.Response == "" {
			completeResponses = false
		}
		events++
		if obs.Host == "" && event.Host != "" {
			obs.Host = strings.TrimSuffix(strings.TrimSpace(event.Host), ".")
		}
		if obs.MatchedAt == "" && event.MatchedAt != "" {
			obs.MatchedAt = strings.TrimSuffix(strings.TrimSpace(event.MatchedAt), ".")
		}
		if obs.RuleName == "" && event.Info != nil && strings.TrimSpace(event.Info.Name) != "" {
			obs.RuleName = strings.TrimSpace(event.Info.Name)
		}
		if obs.Severity == "" && event.Info != nil && strings.TrimSpace(event.Info.Severity) != "" {
			obs.Severity = strings.ToLower(strings.TrimSpace(event.Info.Severity))
		}
		if *event.MatcherStatus {
			matched = true
			if event.MatchedAt != "" {
				matchedAt = strings.TrimSuffix(strings.TrimSpace(event.MatchedAt), ".")
			}
			if event.Host != "" {
				matchedHost = strings.TrimSuffix(strings.TrimSpace(event.Host), ".")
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
		}
		appendBounded(&requests, event.Request, maxRawRequest)
		appendBounded(&responses, event.Response, maxRawResponse)
		appendBounded(&jsonEvidence, string(line), 32<<10)
		truncated = truncated || len(event.Response) >= maxNucleiSavedResponse
	}
	if err := scanner.Err(); err != nil {
		return pocError(obs, "read nuclei JSONL: "+err.Error())
	}
	if events == 0 {
		return pocError(obs, "nuclei completed without a valid matcher-status event")
	}
	obs.RequestRaw, obs.ResponseRaw = requests.String(), responses.String()
	obs.Truncated = truncated || requests.Len() >= maxRawRequest || responses.Len() >= maxRawResponse
	if obs.Truncated && negativeBody {
		return pocError(obs, "nuclei dns response evidence was truncated; negative body matcher result is incomplete")
	}
	if !matched && obs.Truncated {
		return pocError(obs, "nuclei dns response evidence was truncated; negative result is incomplete")
	}
	if matched {
		obs.FindingStatus = "matched"
		obs.Evidence = "nuclei dns matcher status matched"
		if matchedAt != "" {
			obs.MatchedAt = matchedAt
		} else {
			obs.MatchedAt = domain
		}
		if matchedHost != "" {
			obs.Host = matchedHost
		} else {
			obs.Host = domain
		}
		if len(matcherNames) > 0 {
			obs.MatcherName = strings.Join(matcherNames, ", ")
		}
		if len(extractedResults) > 0 {
			obs.ExtractedResults = extractedResults
		}
	} else {
		obs.CanProveNoMatch = obs.EvidenceProfile == nucleiDNSResponseProfile &&
			obs.EngineVersion == "3.11.1" && obs.ContentSHA256 != "" && obs.ResponseRaw != "" && completeResponses
		if obs.Host == "" {
			obs.Host = domain
		}
		if obs.MatchedAt == "" {
			obs.MatchedAt = domain
		}
		if !obs.CanProveNoMatch {
			obs.FindingStatus = "incomplete"
			obs.Evidence = "nuclei returned no match, but this dns execution does not prove complete matcher coverage"
			return obs
		}
		obs.FindingStatus = "not_matched"
		obs.Evidence = "nuclei completed the scoped dns probe; matchers did not match"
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
