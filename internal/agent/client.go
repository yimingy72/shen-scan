package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"scanplatform/internal/rulelib"
)

const (
	maxControlResponse = 4 << 20
	maxRuleSetResponse = 16 << 20
)

type controlAPIError struct {
	status  int
	message string
}

func (e *controlAPIError) Error() string { return e.message }

// A fixed batch/completion body cannot repair a malformed, oversized or
// semantically invalid report. Keep other responses (including 408, 409 and
// 429) on the existing lease/execution-bounded retry path.
func invalidReport(err error) bool {
	var apiErr *controlAPIError
	return errors.As(err, &apiErr) && (apiErr.status == http.StatusBadRequest || apiErr.status == http.StatusRequestEntityTooLarge || apiErr.status == http.StatusUnprocessableEntity)
}

type Client struct {
	claimWaitVersion        int
	pipelineVersion         int
	concurrentConnect       bool
	serviceCapabilityOnce   sync.Once
	nmapBinary              string
	serviceProfile          string
	webCapabilityOnce       sync.Once
	webExecutionProfile     string
	passiveMatcherProfile   string
	webEnrichmentProfile    string
	webEvidenceProfile      string
	fingerprintBundle       string
	fingerprintBundleSchema string
	baseURL                 string
	joinToken               string
	workerToken             string
	control                 *http.Client
	upload                  *http.Client
}

func NewClient(baseURL, joinToken, caFile string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid control URL %q", baseURL)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read agent CA file: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("agent CA file contains no valid PEM certificates")
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	return &Client{
		baseURL: u.String(), joinToken: joinToken,
		control: &http.Client{Transport: transport, Timeout: 5 * time.Second},
		upload:  &http.Client{Transport: transport, Timeout: 30 * time.Second},
	}, nil
}

func (c *Client) Register(ctx context.Context, in RegisterRequest) (RegisterResponse, error) {
	var out RegisterResponse
	_, err := c.do(ctx, c.control, http.MethodPost, "/api/workers/register", c.joinToken, in, &out)
	if err == nil {
		if out.WorkerID == "" || out.WorkerToken == "" {
			return out, fmt.Errorf("register returned empty worker credentials")
		}
		c.workerToken = out.WorkerToken
		c.pipelineVersion = out.PipelineVersion
		c.claimWaitVersion = out.ClaimWaitVersion
	}
	return out, err
}

func (c *Client) Heartbeat(ctx context.Context, in HeartbeatRequest) (HeartbeatResponse, error) {
	var out HeartbeatResponse
	_, err := c.do(ctx, c.control, http.MethodPost, "/api/workers/heartbeat", c.workerToken, in, &out)
	return out, err
}

func (c *Client) Claim(ctx context.Context, workerID, sessionID, requestID string, types []string, supportsNucleiOriginal bool, portStartReserved ...bool) (*Task, error) {
	return c.claimPhase(ctx, workerID, sessionID, requestID, types, supportsNucleiOriginal, "", portStartReserved...)
}

func (c *Client) claimPhase(ctx context.Context, workerID, sessionID, requestID string, types []string, supportsNucleiOriginal bool, phase string, portStartReserved ...bool) (*Task, error) {
	var out struct {
		Task *Task `json:"task"`
	}
	reserved := len(portStartReserved) > 0 && portStartReserved[0]
	wantsService, wantsWeb := false, false
	for _, kind := range types {
		wantsService = wantsService || kind == "service"
		wantsWeb = wantsWeb || kind == "http"
	}
	if wantsService {
		c.serviceCapabilityOnce.Do(func() {
			binary := c.nmapBinary
			if binary == "" {
				binary = "nmap"
			}
			probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			cmd := exec.CommandContext(probeCtx, binary, "--version")
			cmd.Env = scanToolEnvironment()
			setProcessGroup(cmd)
			output, err := cmd.CombinedOutput()
			if err == nil && strings.Contains(string(output), "Nmap version ") {
				c.serviceProfile = "nmap-light-v1"
			}
		})
	}
	if wantsWeb {
		c.webCapabilityOnce.Do(func() {
			type reply struct {
				raw []byte
				err error
			}
			seen := map[string]reply{}
			identity := func(binary, argument string) ([]byte, error) {
				key := binary + "\x00" + argument
				if prior, ok := seen[key]; ok {
					return prior.raw, prior.err
				}
				raw, err := runHelperCapabilities(ctx, binary, argument)
				seen[key] = reply{raw, err}
				return raw, err
			}
			c.webEvidenceProfile, c.fingerprintBundle, c.fingerprintBundleSchema, c.webEnrichmentProfile = discoverWebCapabilitiesWith(identity)
			c.webExecutionProfile = discoverFullExecutionWith(identity)
			c.passiveMatcherProfile = discoverPassiveMatcherProfileWith(identity)
		})
	}
	claim := map[string]any{
		"worker_id": workerID, "session_id": sessionID, "request_id": requestID,
		"types": types, "use_rule_sets": true, "supports_httpx_cff": true,
		"supports_nuclei_http_original": supportsNucleiOriginal,
		"nuclei_cluster_profile":        nucleiClusterCapability(len(portStartReserved) > 1 && portStartReserved[1]),
		"supports_nuclei_http_batch":    len(portStartReserved) > 1 && portStartReserved[1],
		"supports_confirmed_stop":       true,
		"supports_http_request_budget":  true,
		"supports_web_scan_options":     true,
		"passive_matcher_profile":       c.passiveMatcherProfile,
		"service_profile":               c.serviceProfile,
		"supports_port_ranges":          true, "port_start_reserved": reserved,
		"web_execution_profile": c.webExecutionProfile,
		"http_phase":            phase, "web_browser_profile": "wapp-browser-v1",
		"web_evidence_profile": c.webEvidenceProfile, "fingerprint_bundle": c.fingerprintBundle,
		"fingerprint_bundle_schema": c.fingerprintBundleSchema,
	}
	if c.pipelineVersion >= 1 {
		claim["transient_empty_claims"] = true
		claim["concurrent_connect"] = c.concurrentConnect
		claim["concurrent_service_http"] = true
	}
	if c.webEnrichmentProfile != "" {
		claim["web_enrichment_profile"] = c.webEnrichmentProfile
	}
	path := "/api/tasks/claim"
	if wait, _ := ctx.Value(claimWaitKey{}).(bool); wait && c.claimWaitVersion >= 1 && c.pipelineVersion >= 1 {
		path += "?wait_ms=1000"
	}
	sentAt, err := c.do(ctx, c.control, http.MethodPost, path, c.workerToken, claim, &out)
	if out.Task != nil {
		out.Task.requestSentAt = sentAt
	}
	return out.Task, err
}

type ruleSetResponse struct {
	Ref   string         `json:"ref"`
	Kind  string         `json:"kind"`
	Rules []rulelib.Rule `json:"rules"`
}

func (c *Client) Rules(ctx context.Context, workerID, sessionID string, task Task) (ruleSetResponse, error) {
	var out ruleSetResponse
	query := url.Values{
		"worker_id":  []string{workerID},
		"session_id": []string{sessionID},
		"attempt_no": []string{fmt.Sprint(task.AttemptNo)},
	}
	rulesCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, err := c.doLimit(rulesCtx, c.upload, http.MethodGet, "/api/tasks/"+url.PathEscape(task.ID)+"/rules?"+query.Encode(), c.workerToken, nil, &out, maxRuleSetResponse)
	return out, err
}

func (c *Client) Renew(ctx context.Context, workerID, sessionID string, task Task) (renewResponse, time.Time, error) {
	var out renewResponse
	sentAt, err := c.do(ctx, c.control, http.MethodPost, "/api/tasks/"+url.PathEscape(task.ID)+"/renew", c.workerToken, map[string]any{
		"worker_id": workerID, "session_id": sessionID, "attempt_no": task.AttemptNo,
	}, &out)
	return out, sentAt, err
}

func (c *Client) Batch(ctx context.Context, workerID, sessionID string, task Task, seq int, items []Observation) error {
	var out struct {
		Accepted bool `json:"accepted"`
	}
	_, err := c.do(ctx, c.upload, http.MethodPost, "/api/tasks/"+url.PathEscape(task.ID)+"/batches", c.workerToken, map[string]any{
		"worker_id": workerID, "session_id": sessionID, "attempt_no": task.AttemptNo,
		"batch_seq": seq, "items": items,
	}, &out)
	if err == nil && !out.Accepted {
		return fmt.Errorf("batch %d was not accepted", seq)
	}
	return err
}

func (c *Client) Complete(ctx context.Context, workerID, sessionID string, task Task, lastSeq int) error {
	var out struct {
		Completed bool `json:"completed"`
	}
	_, err := c.do(ctx, c.upload, http.MethodPost, "/api/tasks/"+url.PathEscape(task.ID)+"/complete", c.workerToken, map[string]any{
		"worker_id": workerID, "session_id": sessionID, "attempt_no": task.AttemptNo, "last_batch_seq": lastSeq,
	}, &out)
	if err == nil && !out.Completed {
		return fmt.Errorf("task was not completed")
	}
	return err
}

func (c *Client) Release(ctx context.Context, workerID, sessionID string, task Task, reason string, retryable bool, failureClass string) error {
	var out struct {
		Released bool `json:"released"`
	}
	_, err := c.do(ctx, c.upload, http.MethodPost, "/api/tasks/"+url.PathEscape(task.ID)+"/release", c.workerToken, map[string]any{
		"worker_id": workerID, "session_id": sessionID, "attempt_no": task.AttemptNo,
		"reason": reason, "retryable": retryable, "failure_class": failureClass,
		"stopped": true,
	}, &out)
	if err == nil && !out.Released {
		return fmt.Errorf("task was not released")
	}
	return err
}

func (c *Client) do(ctx context.Context, client *http.Client, method, path, token string, in, out any) (time.Time, error) {
	return c.doLimit(ctx, client, method, path, token, in, out, maxControlResponse)
}

func (c *Client) doLimit(ctx context.Context, client *http.Client, method, requestPath, token string, in, out any, responseLimit int) (time.Time, error) {
	var body io.Reader
	if in != nil {
		encoded, err := json.Marshal(in)
		if err != nil {
			return time.Time{}, err
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+requestPath, body)
	if err != nil {
		return time.Time{}, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	sentAt := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return sentAt, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(responseLimit)+1))
	if err != nil {
		return sentAt, err
	}
	if len(data) > responseLimit {
		return sentAt, fmt.Errorf("control response exceeds %d bytes", responseLimit)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &apiErr) == nil && apiErr.Error != "" {
			return sentAt, &controlAPIError{resp.StatusCode, fmt.Sprintf("control API %s: %s", resp.Status, apiErr.Error)}
		}
		return sentAt, &controlAPIError{resp.StatusCode, fmt.Sprintf("control API %s: %s", resp.Status, strings.TrimSpace(string(data)))}
	}
	if out != nil && len(data) != 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return sentAt, fmt.Errorf("decode control response: %w", err)
		}
	}
	return sentAt, nil
}
